//! The data of accounts, read from the recording and the start file when
//! it is asked for.

use {
    crate::model::{Data, Key, Version},
    mev_feed_file::{
        read::Location,
        segment_name,
        start::{ACCOUNT_EXECUTABLE, ACCOUNT_STALE, Item, Reading, StartError},
    },
    std::{
        collections::HashMap,
        fs::File,
        io,
        os::unix::fs::FileExt,
        path::{Path, PathBuf},
        sync::{Arc, Mutex, PoisonError},
    },
};

/// Where bytes of `payload`, which is at `location`, are in the recording.
pub fn place(payload: &[u8], location: Location) -> impl Fn(&[u8]) -> Data + use<> {
    let start = payload.as_ptr().addr();
    move |data| {
        let within = data.as_ptr().addr().saturating_sub(start);
        Data::Recording {
            segment: location.segment,
            offset: location.offset.saturating_add(within as u64),
            len: u32::try_from(data.len()).unwrap_or(u32::MAX),
        }
    }
}

#[derive(Debug)]
pub struct Files {
    dir: PathBuf,
    recording: u64,
    segments: Mutex<HashMap<u32, Arc<File>>>,
    start: Option<File>,
    /// Offset and length in the start file.
    parts: Vec<(u64, u32)>,
}

impl Files {
    pub fn new(dir: &Path, recording: u64) -> Self {
        Self {
            dir: dir.to_path_buf(),
            recording,
            segments: Mutex::new(HashMap::new()),
            start: None,
            parts: Vec::new(),
        }
    }

    /// Takes in the start file, whose data can be read from then on, and
    /// gives every account and missing key of it to `give`, with the slot
    /// it is known for.
    pub fn load_start(
        &mut self,
        path: &Path,
        reading: &mut Reading,
        mut give: impl FnMut(Key, Version, u64),
    ) -> Result<(), StartError> {
        // The parts of the account being read begin here.
        let mut first = 0u32;
        while let Some(item) = reading.next_item()? {
            match item {
                Item::Account {
                    account,
                    data,
                    offset,
                } => {
                    let next = u32::try_from(self.parts.len()).unwrap_or(u32::MAX);
                    if account.at == 0 {
                        first = next;
                    }
                    if !data.is_empty() {
                        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                        self.parts.push((offset, len));
                    }
                    if account.at.saturating_add(data.len() as u64) < account.data_len {
                        continue;
                    }
                    let data = if account.data_len == 0 {
                        Data::Empty
                    } else {
                        let end = u32::try_from(self.parts.len()).unwrap_or(u32::MAX);
                        Data::Start {
                            first,
                            count: end.saturating_sub(first),
                        }
                    };
                    let executable = account.flags & ACCOUNT_EXECUTABLE != 0;
                    let version =
                        Version::read(Some((account.owner, account.lamports, executable, data)));
                    give(account.key, flagged(version, account.flags), account.as_of);
                }
                Item::Missing(missing) => give(
                    missing.key,
                    flagged(Version::read(None), missing.flags),
                    missing.as_of,
                ),
                Item::Unknown => {}
            }
        }
        let file = File::open(path).map_err(|error| {
            StartError::Read(mev_feed_file::read::ReadError::Io(
                path.to_path_buf(),
                error,
            ))
        })?;
        self.start = Some(file);
        Ok(())
    }

    fn segment(&self, segment: u32) -> io::Result<Arc<File>> {
        let mut segments = self.segments.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = segments.get(&segment) {
            return Ok(Arc::clone(file));
        }
        let file = File::open(self.dir.join(segment_name(self.recording, segment)))?;
        let file = Arc::new(file);
        segments.insert(segment, Arc::clone(&file));
        Ok(file)
    }

    /// Replaces `out` with the data.
    pub fn read(&self, data: &Data, out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        match *data {
            Data::Empty => Ok(()),
            Data::Unknown => Err(io::Error::other("data that is not known was asked for")),
            Data::Recording {
                segment,
                offset,
                len,
            } => {
                let file = self.segment(segment)?;
                append(&file, offset, len, out)
            }
            Data::Start { first, count } => {
                let file = self
                    .start
                    .as_ref()
                    .ok_or_else(|| io::Error::other("there is no start file"))?;
                for index in first..first.saturating_add(count) {
                    let part = usize::try_from(index)
                        .ok()
                        .and_then(|index| self.parts.get(index))
                        .ok_or_else(|| io::Error::other("no such part of the start file"))?;
                    append(file, part.0, part.1, out)?;
                }
                Ok(())
            }
        }
    }
}

fn flagged(version: Version, flags: u32) -> Version {
    if flags & ACCOUNT_STALE != 0 {
        version.stale()
    } else {
        version
    }
}

fn append(file: &File, offset: u64, len: u32, out: &mut Vec<u8>) -> io::Result<()> {
    let at = out.len();
    let len = usize::try_from(len).map_err(io::Error::other)?;
    out.resize(at.saturating_add(len), 0);
    file.read_exact_at(out.get_mut(at..).unwrap_or(&mut []), offset)
}
