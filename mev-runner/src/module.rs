//! Loading the module library (design 7, 15.6, 28.2).
//!
//! The library is opened once, before the runner connects, so a broken
//! module costs no attach. It is never closed: the handle is deliberately
//! leaked on every path, including a missing symbol or a wrong ABI version,
//! because the `MevHost` table, its callbacks and anything the library's
//! constructors started must stay valid for the life of the process.
//!
//! Order: `mev_abi_version` is resolved and checked before any other symbol
//! ([`abi_mismatch`]: the runner's major, a minor not above the runner's);
//! then the three other required exports; then the optional
//! `mev_module_info`, whose absence is not an error.
//!
//! With `--module-sha256` (design 28.4, [`Verified`]) the file is opened
//! once, hashed through that descriptor and loaded through the same
//! descriptor, so a path renamed or replaced meanwhile changes nothing. What
//! this does not cover: whoever can write the file can still change it in
//! place after the hash, and the libraries it depends on are found by the
//! loader as usual and not hashed. The loader sees the module as
//! `/proc/self/fd/<n>`, so `$ORIGIN` in its run path does not name the
//! module's directory; such a dependency is not found there. Without the
//! flag the path goes to `dlopen` as it is.

use {
    core::ffi::{CStr, c_void},
    mev_api::abi::{
        DottedVersion, MEV_ABI_MAJOR, MEV_ABI_MINOR, MEV_ABI_VERSION, MevHost, MevModuleInfo,
        ModuleInfoFn, abi_compatible, raw_bytes,
    },
    solana_sha256_hasher::Hasher,
    std::{
        ffi::CString,
        fs::{File, OpenOptions},
        io::{ErrorKind, Read},
        os::{
            fd::IntoRawFd,
            unix::{ffi::OsStrExt, fs::OpenOptionsExt},
        },
        path::{Path, PathBuf},
    },
};

#[cfg(test)]
#[path = "../tests/e2e/module_so.rs"]
mod module_so;

/// Why this runner refuses a module's ABI version, naming both versions as
/// `major.minor`; `None` when the module is loadable ([`abi_compatible`]).
fn abi_mismatch(module: u32) -> Option<String> {
    if abi_compatible(MEV_ABI_VERSION, module) {
        return None;
    }
    let (runner, found) = (DottedVersion(MEV_ABI_VERSION), DottedVersion(module));
    Some(format!(
        "module ABI {found}, runner ABI {runner}: the module needs major {MEV_ABI_MAJOR} and \
         minor at most {MEV_ABI_MINOR}"
    ))
}

/// Longest part of a module's name or version this runner reads and shows.
const INFO_MAX_BYTES: usize = 64;

/// What this runner shows of one `(pointer, length)` view of
/// `MevModuleInfo`: at most the first [`INFO_MAX_BYTES`] bytes, every byte
/// outside printable ASCII (0x20 to 0x7E) replaced by `?`. `None` for a NULL
/// pointer with a non-zero length. The length is capped before any slice is
/// built, so only `min(len, 64)` bytes are read whatever `len` says.
///
/// # Safety
///
/// `len` 0, or `ptr` NULL, or `ptr` pointing to at least `min(len, 64)`
/// readable bytes that are not written during the call.
unsafe fn info_text(ptr: *const u8, len: usize) -> Option<String> {
    let shown = len.min(INFO_MAX_BYTES);
    // SAFETY: `shown` is at most 64, so within `isize::MAX`; NULL with a
    // non-zero length is refused before any read; otherwise the bytes are
    // readable by the caller's contract.
    let bytes = unsafe { raw_bytes(ptr, shown) }?;
    Some(
        bytes
            .iter()
            .map(|&byte| {
                if (0x20..=0x7E).contains(&byte) {
                    char::from(byte)
                } else {
                    '?'
                }
            })
            .collect(),
    )
}

pub type AbiVersionFn = unsafe extern "C" fn() -> u32;
pub type CreateFn =
    unsafe extern "C" fn(host: *const MevHost, cfg: *const u8, cfg_len: usize) -> *mut c_void;
pub type OnRecordFn = unsafe extern "C" fn(
    m: *mut c_void,
    kind: u16,
    flags: u16,
    seq: u64,
    ring_id: u32,
    payload: *const u8,
    len: usize,
);
pub type DestroyFn = unsafe extern "C" fn(m: *mut c_void);

/// What the module says about itself through the optional
/// `mev_module_info`, as the runner shows it: each value at most 64 bytes of
/// printable ASCII ([`info_text`]). `None` when the export is absent or the
/// view is a NULL pointer with a length.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleInfo {
    pub name: Option<String>,
    pub version: Option<String>,
}

impl ModuleInfo {
    /// Reads the two views once: at most 64 bytes of each.
    ///
    /// # Safety
    ///
    /// For each view: length 0, or a NULL pointer (then nothing is read and
    /// the value is unavailable), or a pointer to at least `min(len, 64)`
    /// readable bytes that are not written during the call.
    pub unsafe fn from_raw(info: MevModuleInfo) -> Self {
        // SAFETY: forwarded from the caller.
        unsafe {
            Self {
                name: info_text(info.name, info.name_len),
                version: info_text(info.version, info.version_len),
            }
        }
    }

    /// `module_name=<v> module_version=<v>`: a present value quoted with
    /// `"` (a `"` or `\` inside escaped with `\`), an absent one `-`. Meant
    /// to end a log line, after every numeric field.
    pub fn fields(&self) -> String {
        let show = |value: &Option<String>| match value {
            Some(text) => format!("{text:?}"),
            None => "-".to_string(),
        };
        format!(
            "module_name={} module_version={}",
            show(&self.name),
            show(&self.version)
        )
    }
}

/// The entry points of a loaded module whose ABI version is compatible,
/// and what it said about itself.
#[derive(Clone, Debug)]
pub struct Module {
    pub create: CreateFn,
    pub on_record: OnRecordFn,
    pub destroy: DestroyFn,
    /// What `mev_abi_version()` returned.
    pub abi_version: u32,
    pub info: ModuleInfo,
}

fn dl_error() -> String {
    // SAFETY: `dlerror` returns NULL or a NUL-terminated string that stays
    // valid until the next `dl*` call on this thread.
    let text = unsafe { libc::dlerror() };
    if text.is_null() {
        return "unknown error".to_string();
    }
    // SAFETY: non-null and NUL-terminated, see above.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// Looks `name` up in `handle`; NULL if it is not there.
fn lookup(handle: *mut c_void, name: &CStr) -> *mut c_void {
    // SAFETY: clears the pending error, as `dlsym` requires to tell a NULL
    // symbol from a failure.
    unsafe { libc::dlerror() };
    // SAFETY: `handle` is a live handle that is never closed; `name` is
    // NUL-terminated.
    unsafe { libc::dlsym(handle, name.as_ptr()) }
}

/// Looks up a required `name` in `handle`.
fn symbol(handle: *mut c_void, name: &CStr) -> Result<*mut c_void, String> {
    let address = lookup(handle, name);
    if address.is_null() {
        return Err(format!("symbol {}: {}", name.to_string_lossy(), dl_error()));
    }
    Ok(address)
}

/// Bytes hashed per read.
const HASH_CHUNK_BYTES: usize = 65_536;

/// A module file whose content had the expected SHA-256, still open.
#[derive(Debug)]
struct Verified {
    file: File,
    /// As configured, for messages only.
    path: PathBuf,
}

impl Verified {
    /// Opens `path` and hashes it. Only a regular file is read; opening
    /// anything else (a FIFO without a writer) does not block.
    fn open(path: &Path, expected: &[u8; 32]) -> Result<Self, String> {
        let shown = path.display();
        // `OpenOptions` adds `O_CLOEXEC`.
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| format!("open {shown}: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("stat {shown}: {error}"))?;
        if !metadata.is_file() {
            return Err(format!("{shown} is not a regular file"));
        }
        let mut hasher = Hasher::default();
        let mut chunk = vec![0u8; HASH_CHUNK_BYTES];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => hasher.hash(chunk.get(..read).unwrap_or_default()),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("read {shown}: {error}")),
            }
        }
        let found = hasher.result().to_bytes();
        if found != *expected {
            return Err(format!(
                "{shown}: SHA-256 is {}, --module-sha256 is {}",
                hex::encode(found),
                hex::encode(expected)
            ));
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Loads the file that was hashed, whatever its path names by now. The
    /// descriptor stays open for the life of the process: the loader knows
    /// the library by its number, which must not come to mean another file.
    fn load(self) -> Result<Module, String> {
        let fd = self.file.into_raw_fd();
        open_library(Path::new(&format!("/proc/self/fd/{fd}")), &self.path)
    }
}

/// Loads the module at `path` ([`open_library`]), with `sha256` only if its
/// file has that SHA-256 ([`Verified`]): on a mismatch nothing of it runs.
pub fn load(path: &Path, sha256: Option<&[u8; 32]>) -> Result<Module, String> {
    match sha256 {
        Some(expected) => Verified::open(path, expected)?.load(),
        None => open_library(path, path),
    }
}

/// Opens the library `name` with `RTLD_NOW | RTLD_LOCAL`, checks
/// `mev_abi_version()` before it resolves anything else, resolves the other
/// three required exports and reads the optional `mev_module_info`. Never
/// unloads it. `path` is what messages call it.
fn open_library(name: &Path, path: &Path) -> Result<Module, String> {
    let name = CString::new(name.as_os_str().as_bytes())
        .map_err(|_| format!("module path {} contains NUL", path.display()))?;
    // SAFETY: `name` is NUL-terminated. Running the library's constructors
    // is what loading a module means.
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("dlopen {}: {}", path.display(), dl_error()));
    }
    // From here on `handle` is never passed to `dlclose`.
    let version = symbol(handle, c"mev_abi_version")?;
    // SAFETY: the C declaration of `mev_abi_version` (design 7); a data
    // pointer and a function pointer have the same size on this target.
    let version = unsafe { core::mem::transmute::<*mut c_void, AbiVersionFn>(version) };
    // SAFETY: takes no arguments; the library stays loaded.
    let found = unsafe { version() };
    if let Some(mismatch) = abi_mismatch(found) {
        return Err(format!("{}: {mismatch}", path.display()));
    }
    let create = symbol(handle, c"mev_create")?;
    let on_record = symbol(handle, c"mev_on_record")?;
    let destroy = symbol(handle, c"mev_destroy")?;
    let info = match lookup(handle, c"mev_module_info") {
        address if address.is_null() => ModuleInfo::default(),
        address => {
            // SAFETY: the C declaration of the optional `mev_module_info`
            // in the header of a compatible ABI version.
            let info = unsafe { core::mem::transmute::<*mut c_void, ModuleInfoFn>(address) };
            // SAFETY: takes no arguments and returns views the module keeps
            // valid and unchanged for the life of the process; at most 64
            // bytes of each are read.
            unsafe { ModuleInfo::from_raw(info()) }
        }
    };
    // SAFETY: the C declarations of design 7, which a module with a
    // compatible ABI version exports.
    unsafe {
        Ok(Module {
            create: core::mem::transmute::<*mut c_void, CreateFn>(create),
            on_record: core::mem::transmute::<*mut c_void, OnRecordFn>(on_record),
            destroy: core::mem::transmute::<*mut c_void, DestroyFn>(destroy),
            abi_version: found,
            info,
        })
    }
}

/// The startup line for a loaded module: both ABI versions and what it
/// said about itself.
pub fn describe(path: &Path, module: &Module) -> String {
    format!(
        "mev-runner: loaded module {}: module ABI {}, runner ABI {} {}",
        path.display(),
        DottedVersion(module.abi_version),
        DottedVersion(MEV_ABI_VERSION),
        module.info.fields()
    )
}

#[cfg(test)]
mod tests {
    use {
        super::{
            module_so::{placeholder_so, probe_so},
            *,
        },
        std::{
            fs,
            os::{
                fd::AsRawFd,
                unix::fs::{DirBuilderExt, MetadataExt},
            },
        },
    };

    /// A new private directory, removed with its contents on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("mev-runner-unit-{}-{tag}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The SHA-256 of "abc" and of a million "a" (FIPS 180 examples); the
    /// second is many reads long.
    #[test]
    fn a_file_is_verified_against_its_sha256() {
        let dir = Dir::new("digest");
        let path = dir.0.join("file");
        for (content, digest) in [
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            fs::write(&path, content).unwrap();
            let mut expected = [0u8; 32];
            hex::decode_to_slice(digest, &mut expected).unwrap();
            Verified::open(&path, &expected).unwrap();
            let error = Verified::open(&path, &[0; 32]).unwrap_err();
            assert!(error.contains(&format!("SHA-256 is {digest}")), "{error}");
        }
        let error = Verified::open(&dir.0, &[0; 32]).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
    }

    /// The path gets another module after the hash and before the load, the
    /// two steps [`load`] runs back to back: the hashed file is loaded. The
    /// two modules are told apart by what they say about themselves.
    #[test]
    fn a_file_replaced_after_the_hash_is_not_what_gets_loaded() {
        let dir = Dir::new("replace");
        let path = dir.0.join("module.so");
        fs::copy(placeholder_so(), &path).unwrap();
        let expected = solana_sha256_hasher::hash(&fs::read(&path).unwrap()).to_bytes();
        let hashed_ino = fs::metadata(&path).unwrap().ino();

        let verified = Verified::open(&path, &expected).unwrap();
        let held = PathBuf::from(format!("/proc/self/fd/{}", verified.file.as_raw_fd()));
        let staged = dir.0.join("module.so.new");
        fs::copy(probe_so(), &staged).unwrap();
        fs::rename(&staged, &path).unwrap();
        assert_ne!(fs::metadata(&path).unwrap().ino(), hashed_ino);

        let module = verified.load().unwrap();
        assert_eq!(module.info.name.as_deref(), Some("mev-placeholder-module"));
        // Still the hashed file, for as long as this process lives.
        assert_eq!(fs::metadata(&held).unwrap().ino(), hashed_ino);

        // What the path names now: refused under the old digest, and the
        // probe, which says nothing about itself, without one.
        let error = load(&path, Some(&expected)).unwrap_err();
        assert!(error.contains("SHA-256 is "), "{error}");
        assert_eq!(load(&path, None).unwrap().info, ModuleInfo::default());
    }

    #[test]
    fn missing_library_is_a_load_error() {
        let missing = Path::new("/nonexistent/libmev-module.so");
        let error = load(missing, None).unwrap_err();
        assert!(error.contains("dlopen"), "{error}");
        let error = load(missing, Some(&[0; 32])).unwrap_err();
        assert!(error.contains("open /nonexistent/"), "{error}");
    }

    #[test]
    fn library_without_the_exports_is_a_load_error() {
        // The C library is always loadable and exports none of the four:
        // the version export is the first one looked for.
        let error = load(Path::new("libc.so.6"), None).unwrap_err();
        assert!(error.contains("mev_abi_version"), "{error}");
    }

    #[test]
    fn a_refused_version_names_both_as_major_dot_minor() {
        use mev_api::abi::mev_version;
        assert_eq!(abi_mismatch(MEV_ABI_VERSION), None);
        assert_eq!(abi_mismatch(mev_version(1, 0)), None);
        assert_eq!(abi_mismatch(mev_version(1, 1)), None);
        for (module, shown) in [
            (mev_version(1, 3), "1.3"),
            (mev_version(2, 0), "2.0"),
            // What a module built from the header before 1.0 returns.
            (1, "0.1"),
            (0, "0.0"),
        ] {
            let message = abi_mismatch(module).unwrap();
            assert!(
                message.starts_with(&format!("module ABI {shown}, runner ABI 1.2:")),
                "{message}"
            );
        }
    }

    fn info(name: &'static [u8], version: &'static [u8]) -> ModuleInfo {
        let raw = MevModuleInfo {
            name: name.as_ptr(),
            name_len: name.len(),
            version: version.as_ptr(),
            version_len: version.len(),
        };
        // SAFETY: views of two static byte strings.
        unsafe { ModuleInfo::from_raw(raw) }
    }

    #[test]
    fn module_info_is_capped_sanitised_and_quoted() {
        let plain = info(b"placeholder", b"4.5.0");
        assert_eq!(plain.name.as_deref(), Some("placeholder"));
        assert_eq!(
            plain.fields(),
            "module_name=\"placeholder\" module_version=\"4.5.0\""
        );

        // Spaces, quotes and backslashes are printable and kept; the quoting
        // escapes the latter two, so a value cannot end the field early.
        let tricky = info(b"a \"b\" \\ c", b"v=1 x=2");
        assert_eq!(tricky.name.as_deref(), Some("a \"b\" \\ c"));
        assert_eq!(
            tricky.fields(),
            r#"module_name="a \"b\" \\ c" module_version="v=1 x=2""#
        );

        // Everything outside 0x20..=0x7E, NUL, DEL and UTF-8 included, is
        // `?`; `~` (0x7E) and ` ` (0x20) are the edges that are kept.
        let control = info(b"x\0y\nz\x1B[31m\x7F\x1F", "caf\u{e9} ~".as_bytes());
        assert_eq!(control.name.as_deref(), Some("x?y?z?[31m??"));
        assert_eq!(control.version.as_deref(), Some("caf?? ~"));

        // Long values: real bytes, only the first 64 read and shown. Byte
        // 63 is the last one shown; the non-printable byte 64 is never read.
        static LONG: [u8; 300] = {
            let mut bytes = [b'n'; 300];
            bytes[63] = b'y';
            bytes[64] = b'\n';
            bytes
        };
        let edge = format!("{}y", "n".repeat(63));
        for len in [65, 100, 300] {
            let long = info(&LONG[..len], &LONG[..64]);
            assert_eq!(long.name.as_deref(), Some(edge.as_str()), "{len}");
            assert_eq!(long.version.as_deref(), Some(edge.as_str()));
        }
        let short = info(&LONG[..10], &LONG[..63]);
        assert_eq!(short.name.as_deref(), Some("n".repeat(10).as_str()));
        assert_eq!(short.version.as_deref(), Some("n".repeat(63).as_str()));

        let empty = info(b"", b"");
        assert_eq!(empty.fields(), "module_name=\"\" module_version=\"\"");
    }

    #[test]
    fn absent_or_unavailable_module_info_is_a_dash() {
        assert_eq!(
            ModuleInfo::default().fields(),
            "module_name=- module_version=-"
        );
        // A NULL pointer with a length is unavailable, never read; NULL with
        // length 0 is an empty value.
        let raw = MevModuleInfo {
            name: core::ptr::null(),
            name_len: 12,
            version: core::ptr::null(),
            version_len: 0,
        };
        // SAFETY: nothing is read through a NULL pointer.
        let partial = unsafe { ModuleInfo::from_raw(raw) };
        assert_eq!(partial.fields(), "module_name=- module_version=\"\"");
    }
}
