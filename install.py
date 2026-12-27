#!/usr/bin/env python3
"""Build the pinned Rino validator from source and, after a typed confirmation,
replace one existing agave-validator binary, keeping the old one for rollback.

With --dry-run it only builds and checks. It never stops or restarts anything,
never runs the old binary and never reads keys or the ledger.
"""
import argparse
import hashlib
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

FORK = "rino-jito"
PINS = {
    "rino-jito": "c299ceda60b6f3ba9f121b9d6193410126996729",
    "rino-agave": "20566d224afbd70cd7d02b9b406b43b164fbd16e",
}
VERSION = "4.5.2"
TAG = "v" + VERSION
NAME = "agave-validator"
PHRASE = "replace " + NAME
CAPS = {
    "copy": "cap_net_admin,cap_net_raw+eip",
    "zero-copy": "cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon+eip",
    "off": "",
}
XDP_FLAG = {"copy": "neither XDP flag", "zero-copy": "--xdp-zero-copy", "off": "--no-xdp"}
TRUSTED_BIN = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
SUDO_TOOLS = ("sudo", "mktemp", "install", "sha256sum", "stat", "setcap", "getcap",
              "ln", "mv", "unlink", "rmdir")
V2_FLAGS = {"cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3"}
DROP_ENV = {"CI_COMMIT", "AGAVE_GIT_COMMIT_HASH", "NO_RUSTUP_OVERRIDE", "RUST_STABLE_VERSION",
            "RUST_NIGHTLY_VERSION", "RUSTUP_TOOLCHAIN", "RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR",
            "CARGO_INCREMENTAL"}
DROP_PREFIX = ("GIT_", "CARGO_BUILD_", "CARGO_PROFILE_")
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
       "-c", "credential.helper="]


class Fail(Exception):
    pass


def run(argv, env=None, cwd=None, capture=False, check=True, quiet=False):
    """Run argv without a shell."""
    p = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, text=True,
                       stdout=subprocess.PIPE if capture else None,
                       stderr=subprocess.DEVNULL if quiet else None)
    if check and p.returncode:
        raise Fail(f"command failed with status {p.returncode}\n  {shlex.join(argv)}")
    return p


def tool(name):
    for d in TRUSTED_BIN:
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    raise Fail(f"{name} was not found in {' '.join(TRUSTED_BIN)}")


def sudo(cmd, *args, **kw):
    return run([tool("sudo"), tool(cmd), *args], **kw)


def lstat(path):
    try:
        return os.lstat(path)
    except OSError as e:
        raise Fail(f"cannot inspect {path} ({e.strerror})")


def is_tty():
    return sys.stdin.isatty() and sys.stdout.isatty()


def ask(text):
    print(text)
    try:
        return input("> ").strip()
    except EOFError:
        raise Fail("no answer given")


def clean_env():
    return {k: v for k, v in os.environ.items()
            if k not in DROP_ENV and not k.startswith(DROP_PREFIX)}


def cpu_flags():
    with open("/proc/cpuinfo") as f:
        for line in f:
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    return set()


def check_host():
    if sys.version_info < (3, 10):
        raise Fail("Python 3.10 or newer is required")
    if os.geteuid() == 0:
        raise Fail("run this as your normal user, not root. It asks for sudo only to install")
    if (platform.system(), platform.machine()) != ("Linux", "x86_64") \
            or platform.libc_ver()[0] != "glibc":
        raise Fail("this needs x86_64 Linux with glibc")
    missing = V2_FLAGS - cpu_flags()
    if missing:
        raise Fail("this CPU is below x86-64-v2, missing " + " ".join(sorted(missing)))
    for name in ("git", "rustup", "cc"):
        if not shutil.which(name):
            raise Fail(f"{name} is not installed. See the prerequisites in INSTALL.md")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_version(text):
    if not re.search(r"(?<![\w.-])" + re.escape(VERSION) + r"(?![\w.-])", text) \
            or not re.search(r"\bsrc:" + PINS[FORK][:8] + r"\b", text):
        raise Fail(f"unexpected version output {text.strip()!r}")


def build(tmp):
    """Clone the tag, verify the pin, build, smoke test. Return (binary, sha256)."""
    src, template, out = (os.path.join(tmp, d) for d in ("src", "template", "target"))
    os.mkdir(template)
    genv = dict(clean_env(), GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
                GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    url = f"https://github.com/RetsinaSoftware/{FORK}.git"
    run(GIT + ["clone", "--depth", "1", "--single-branch", "--branch", TAG,
               "--template", template, url, src], env=genv)
    head = run(GIT + ["-C", src, "rev-parse", "HEAD^{commit}"], env=genv, capture=True)
    if head.stdout.strip() != PINS[FORK]:
        raise Fail(f"{TAG} is at {head.stdout.strip()}, expected {PINS[FORK]}. Nothing was built")
    dirty = run(GIT + ["-C", src, "status", "--porcelain", "--untracked-files=all", "--ignored"],
                env=genv, capture=True)
    if dirty.stdout.strip():
        raise Fail("the checkout is not clean. Nothing was built")
    env = clean_env()
    run([os.path.join(src, "cargo"), "build", "--release", "--locked", "-p", NAME,
         "--target-dir", out], env=env, cwd=src)
    binary = os.path.join(out, "release", NAME)
    check_version(run([binary, "--version"], env=env, capture=True).stdout)
    return binary, sha256(binary)


def inspect(target):
    """Check the target and its directories without running it. Return (identity, sha256)."""
    if not target.startswith("/") or "//" in target or os.path.normpath(target) != target \
            or os.path.basename(target) != NAME or not target.isprintable():
        raise Fail(f"give the absolute real path of an existing file named {NAME}")
    parts = target.split("/")[1:-1]
    for i in range(len(parts) + 1):
        d = "/" + "/".join(parts[:i])
        st = lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise Fail(f"{d} must be a real directory owned by root and not writable by group "
                       "or others. Give the real path, or use the manual steps in INSTALL.md")
    if os.path.lexists(target + ".previous"):
        raise Fail(f"{target}.previous already exists. This script never overwrites a backup")
    st = lstat(target)
    if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111 or st.st_mode & 0o6022:
        raise Fail(f"{target} must be a regular executable file, not a symlink, not setuid or "
                   "setgid and not writable by group or others")
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise Fail(f"cannot read {target} ({e.strerror}). Use the manual steps in INSTALL.md")
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        fst = os.fstat(fd)
        head = f.read(4)
        h.update(head)
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or head != b"\x7fELF":
        raise Fail(f"{target} is not a stable ELF executable")
    ident = (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_size,
             st.st_mtime_ns, st.st_ctime_ns)
    return ident, h.hexdigest()


def inode(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def cap_names(text):
    return set(re.findall(r"cap_[a-z_]+", text))


def rollback_command(target):
    return "sudo mv -T " + shlex.quote(target + ".previous") + " " + shlex.quote(target)


def replace(new_bin, new_sha, target, before, mode):
    """Stage a verified copy, hard link the original to .previous, rename into place."""
    ident = before[0]
    orig, uid, gid, perm = ident[:2], ident[3], ident[4], stat.S_IMODE(ident[2])
    backup = target + ".previous"
    prefix = os.path.join(os.path.dirname(target), f".{NAME}.stage.")
    stage = sudo("mktemp", "-d", prefix + "XXXXXXXX", capture=True).stdout.strip()
    if not stage.startswith(prefix) or not stage[len(prefix):] or "/" in stage[len(prefix):]:
        raise Fail("mktemp returned an unexpected path. Nothing was replaced")
    staged = os.path.join(stage, NAME)
    linked = moved = False
    try:
        st = lstat(stage)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
            raise Fail(f"{stage} is not a private root directory")
        sudo("install", "-T", "-m", f"{perm:04o}", "-o", str(uid), "-g", str(gid),
             new_bin, staged)
        digest = sudo("sha256sum", staged, capture=True).stdout.split()[:1]
        meta = sudo("stat", "-c", "%u %g %f", staged, capture=True).stdout.strip()
        if digest != [new_sha] or meta != f"{uid} {gid} {stat.S_IFREG | perm:x}":
            raise Fail("the staged copy does not match the build")
        if CAPS[mode]:
            sudo("setcap", CAPS[mode], staged)
            sudo("setcap", "-v", CAPS[mode], staged)
        elif sudo("getcap", staged, capture=True).stdout.strip():
            raise Fail("the staged copy has unexpected capabilities")
        if inspect(target) != before:
            raise Fail(f"{target} changed since it was first checked")
        sudo("ln", "-T", target, backup)
        linked = True
        if inode(backup) != orig or inode(target) != orig:
            raise Fail("the backup link is not the original file")
        sudo("mv", "-T", staged, target)
        moved = True
    except BaseException:
        if inode(target) != orig:
            note = (f"{target} is no longer the original file. Check it and {backup} before the "
                    f"next start. If {backup} holds the original, roll back with\n"
                    f"  {rollback_command(target)}")
        elif linked and inode(backup) == orig \
                and not sudo("unlink", backup, check=False).returncode:
            note = "Nothing was replaced"
        elif os.path.lexists(backup):
            # Not known to be ours, for example after an interrupt during ln. Leave it.
            note = (f"Nothing was replaced. {backup} exists and was left alone. Check it "
                    "before you run this again")
        else:
            note = "Nothing was replaced"
        print(note, file=sys.stderr)
        raise
    finally:
        try:
            if not moved:
                sudo("unlink", staged, check=False, quiet=True)
            left = sudo("rmdir", stage, check=False).returncode
        except (Fail, OSError):
            left = True
        if left:
            print(f"Could not remove the staging directory {stage}", file=sys.stderr)
    try:
        st = lstat(target)
        ok = sha256(target) == new_sha and inode(backup) == orig \
            and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, perm)
    except (Fail, OSError):
        ok = False
    if not ok:
        raise Fail(f"{target} was replaced but the final check failed. Roll back with\n"
                   f"  {rollback_command(target)}")


def go(dry_run):
    check_host()
    if not dry_run:
        if not is_tty():
            raise Fail("installing needs a terminal. Use --dry-run or the manual steps")
        for name in SUDO_TOOLS:
            tool(name)
        print(f"This builds {FORK} {VERSION} and replaces one {NAME} that you name.\n"
              "It must be a readable regular executable. Its directories up to / must be\n"
              "owned by root and not writable by group or others.")
        target = ask(f"Absolute real path of the {NAME} to replace")
        before = inspect(target)
        mode = ask("XDP mode, one of copy, zero-copy or off. It must match your startup flags.\n"
                   "copy is for neither flag, zero-copy for --xdp-zero-copy, off for --no-xdp")
        if mode not in CAPS:
            raise Fail("the XDP mode must be copy, zero-copy or off. Nothing was changed")
    tmp = os.path.abspath(tempfile.mkdtemp(prefix=f"{FORK}-install-"))
    try:
        free = shutil.disk_usage(tmp).free / 2 ** 30
        print(f"Building in {tmp} with {free:.0f} GiB free. A release build needs many "
              "gigabytes and some time. Set TMPDIR to build elsewhere.")
        new_bin, new_sha = build(tmp)
        print(f"Built {FORK} {VERSION} from commit {PINS[FORK]}\nsha256 {new_sha}")
        if dry_run:
            print("Dry run passed. Nothing was installed and sudo was not used. The build "
                  "directory is removed. Rust caches under ~/.cargo and ~/.rustup stay.")
            return 0
        old = run([tool("getcap"), target], capture=True, check=False, quiet=True).stdout
        old_caps = old.replace(target, "", 1).strip(" =\n")
        print(f"\nTarget        {target}\n"
              f"Old sha256    {before[1]}\n"
              f"New sha256    {new_sha}\n"
              f"Backup        {target}.previous\n"
              f"Old caps      {old_caps or 'none'}\n"
              f"XDP mode      {mode}, for {XDP_FLAG[mode]}\n"
              f"New caps      {CAPS[mode] or 'none'}")
        if cap_names(old_caps) != cap_names(CAPS[mode]):
            print("WARNING the old capabilities differ from this XDP mode. Check your flags.")
        print("Nothing is stopped or restarted. The new binary runs from the next start of "
              "the validator, an automatic one included. sudo may ask for your password.")
        if ask(f'Type "{PHRASE}" to continue') != PHRASE:
            raise Fail("not confirmed. Nothing was changed")
        replace(new_bin, new_sha, target, before, mode)
        try:
            new_caps = run([tool("getcap"), target], capture=True, check=False, quiet=True).stdout
        except (Fail, OSError):
            new_caps = "unknown"
        print(f"\nInstalled {target}\nsha256 {new_sha}\n"
              f"Caps {new_caps.replace(target, '', 1).strip(' =' + chr(10)) or 'none'}\n"
              f"The old binary is kept as {target}.previous\n"
              "It takes effect on the next start of the validator. Restart it in a restart "
              f"window by your own procedure.\nTo roll back run\n  {rollback_command(target)}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="build and check only, with no sudo and no changes")
    args = ap.parse_args(argv)
    try:
        return go(args.dry_run)
    except (Fail, OSError) as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
