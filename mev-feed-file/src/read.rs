//! Reading a recording, entry by entry, across its segments.

use {
    crate::{
        BLOCK_HEAD, BLOCK_MAGIC, BLOCK_MAX, ENTRY_HEAD, EntryHead, HEADER_MAX, Header, HeaderError,
        SYNC_BYTES, parse_segment_name, segment_name, sum_without, u16_at, u32_at, u64_at,
    },
    std::{
        collections::BTreeMap,
        fs::File,
        io::{self, Read, Seek, SeekFrom},
        ops::Range,
        path::{Path, PathBuf},
    },
};

/// Why a recording cannot be read, or not further.
#[derive(Debug)]
pub enum ReadError {
    Io(PathBuf, io::Error),
    Header(PathBuf, HeaderError),
    /// The segment does not belong where it was found.
    Segment(PathBuf, &'static str),
    /// A block is damaged, and not because the recording ends in it: more
    /// follows than an end leaves behind. `offset` is where it starts. A
    /// host that went down can leave this too, if a later block reached the
    /// disk and this one did not: the file does not tell the two apart.
    Damaged {
        path: PathBuf,
        offset: u64,
        what: &'static str,
    },
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Header(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Segment(path, what) => write!(f, "{}: {what}", path.display()),
            Self::Damaged { path, offset, what } => {
                write!(f, "{}: block at byte {offset}: {what}", path.display())
            }
        }
    }
}

impl std::error::Error for ReadError {}

/// How far the reader got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail {
    /// The files end behind a whole block.
    Whole,
    /// The last segment ends in a part of a block or a block that does not
    /// match its sum: the writer was ended while it wrote. `bytes` from
    /// `offset` on were not read. They are no more than one block, and no
    /// whole block is among them.
    Cut { offset: u64, bytes: u64 },
    /// The same with more than one block, but no more than a writer leaves
    /// that had not brought it to the disk: the host went down without
    /// writing it. No whole block is among them either. Also a last segment
    /// that begins with zeros in place of its header.
    NotSynced { offset: u64, bytes: u64 },
}

/// Most bytes [`Tail::NotSynced`] stands for: the writer syncs behind the
/// block that reaches [`SYNC_BYTES`], and one more block can be on its way.
const NOT_SYNCED_MAX: u64 = SYNC_BYTES + 2 * BLOCK_MAX as u64;

/// Where the payload of an entry is, for reading it again later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    pub segment: u32,
    /// From the start of the segment's file.
    pub offset: u64,
    pub len: u32,
}

/// One entry. The payload borrows from the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub head: EntryHead,
    pub payload: &'a [u8],
    pub location: Location,
}

/// The recordings in a directory: for each the number of its segments.
/// Segments from 0 on without a hole are counted; the rest is an error
/// when the recording is opened.
pub fn recordings(dir: &Path) -> Result<BTreeMap<u64, u32>, ReadError> {
    let io = |error| ReadError::Io(dir.to_path_buf(), error);
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        if let Some((id, _)) = name.to_str().and_then(parse_segment_name) {
            let count = found.entry(id).or_insert(0u32);
            *count = count.saturating_add(1);
        }
    }
    Ok(found)
}

/// Reads one recording from its first entry to its last.
pub struct Reader {
    dir: PathBuf,
    recording_id: u64,
    segments: u32,
    /// The segment being read, its path and the next byte of it.
    segment: u32,
    path: PathBuf,
    file: File,
    file_len: u64,
    offset: u64,
    first: Header,
    /// The entries of the current block, where they start in the file, and
    /// the next one.
    block: Vec<u8>,
    block_at: u64,
    at: usize,
    next_index: u64,
    tail: Option<Tail>,
}

/// What [`Reader::load_block`] found.
enum Loaded {
    Block,
    EndOfSegment,
    Cut(&'static str),
}

impl Reader {
    pub fn open(dir: &Path, recording_id: u64) -> Result<Self, ReadError> {
        let segments = recordings(dir)?.get(&recording_id).copied().unwrap_or(0);
        let path = dir.join(segment_name(recording_id, 0));
        let (file, file_len, header) = open_segment(&path)?;
        let (header, offset) = header.map_err(|error| ReadError::Header(path.clone(), error))?;
        check_header(&path, &header, recording_id, 0)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            recording_id,
            segments,
            segment: 0,
            path,
            file,
            file_len,
            offset,
            first: header,
            block: Vec::new(),
            block_at: 0,
            at: 0,
            next_index: 0,
            tail: None,
        })
    }

    /// Opens one file by its path, whatever its name: a start file, which
    /// has one segment.
    pub fn open_file(path: &Path) -> Result<Self, ReadError> {
        let (file, file_len, header) = open_segment(path)?;
        let (header, offset) =
            header.map_err(|error| ReadError::Header(path.to_path_buf(), error))?;
        Ok(Self {
            dir: PathBuf::new(),
            recording_id: header.recording_id,
            segments: 1,
            segment: 0,
            path: path.to_path_buf(),
            file,
            file_len,
            offset,
            first: header,
            block: Vec::new(),
            block_at: 0,
            at: 0,
            next_index: 0,
            tail: None,
        })
    }

    /// The header of the first segment.
    pub fn header(&self) -> &Header {
        &self.first
    }

    /// Set once [`Reader::next_entry`] has returned `None`.
    pub fn tail(&self) -> Option<Tail> {
        self.tail
    }

    /// The next entry; `None` at the end of the recording. Entries of
    /// every type are returned, also of one this crate does not know.
    pub fn next_entry(&mut self) -> Result<Option<Entry<'_>>, ReadError> {
        while self.at >= self.block.len() {
            if self.tail.is_some() || !self.next_block()? {
                return Ok(None);
            }
        }
        let start = self.at;
        let Some((head, len)) = parse_entry_head(self.block.get(start..).unwrap_or(&[])) else {
            return Err(self.damaged("an entry is longer than its block"));
        };
        let body = start.saturating_add(ENTRY_HEAD);
        self.at = body.saturating_add(len.next_multiple_of(8));
        let end = body.saturating_add(len);
        let offset = self
            .block_at
            .saturating_add(u64::try_from(body).unwrap_or(u64::MAX));
        Ok(Some(Entry {
            head,
            payload: self.block.get(body..end).unwrap_or(&[]),
            location: Location {
                segment: self.segment,
                offset,
                len: u32::try_from(len).unwrap_or(u32::MAX),
            },
        }))
    }

    fn damaged(&self, what: &'static str) -> ReadError {
        ReadError::Damaged {
            path: self.path.clone(),
            offset: self.offset,
            what,
        }
    }

    /// Loads the next block, from the next segment if need be. `false` at
    /// the end of the recording.
    fn next_block(&mut self) -> Result<bool, ReadError> {
        loop {
            match self.load_block()? {
                Loaded::Block => return Ok(true),
                Loaded::EndOfSegment if self.is_last() => {
                    // Set already if the last segment ends in its header.
                    self.tail.get_or_insert(Tail::Whole);
                    return Ok(false);
                }
                Loaded::EndOfSegment => self.next_segment()?,
                Loaded::Cut(what) if self.is_last() => {
                    let after = self.next_index.saturating_add(1);
                    let most = BLOCK_MAX as u64;
                    match tail_of(
                        &self.path,
                        &mut self.file,
                        self.offset..self.file_len,
                        after,
                        most,
                    )? {
                        Some(tail) => self.tail = Some(tail),
                        None => return Err(self.damaged(what)),
                    }
                    return Ok(false);
                }
                Loaded::Cut(what) => return Err(self.damaged(what)),
            }
        }
    }

    fn is_last(&self) -> bool {
        self.segment.saturating_add(1) >= self.segments
    }

    fn next_segment(&mut self) -> Result<(), ReadError> {
        let segment = self.segment.saturating_add(1);
        let path = self.dir.join(segment_name(self.recording_id, segment));
        let (mut file, file_len, header) = open_segment(&path)?;
        match header {
            Ok((header, offset)) => {
                check_header(&path, &header, self.recording_id, segment)?;
                (self.file, self.file_len, self.offset) = (file, file_len, offset);
            }
            // The writer was ended while it made the last segment, or the host
            // went down and the file has its length but not its first bytes.
            Err(error @ (HeaderError::Cut | HeaderError::Blank))
                if segment.saturating_add(1) >= self.segments =>
            {
                // No block is written before the whole header is.
                let most = if error == HeaderError::Cut {
                    HEADER_MAX as u64
                } else {
                    0
                };
                let tail = tail_of(&path, &mut file, 0..file_len, self.next_index, most)?
                    .ok_or(ReadError::Header(path.clone(), HeaderError::Length))?;
                (self.file, self.file_len, self.offset) = (file, 0, 0);
                self.tail = (tail != Tail::Whole).then_some(tail);
            }
            Err(error) => return Err(ReadError::Header(path, error)),
        }
        self.segment = segment;
        self.path = path;
        Ok(())
    }

    fn load_block(&mut self) -> Result<Loaded, ReadError> {
        if self.tail.is_some() {
            return Ok(Loaded::EndOfSegment);
        }
        let left = self.file_len.saturating_sub(self.offset);
        if left == 0 {
            return Ok(Loaded::EndOfSegment);
        }
        let mut head = [0u8; BLOCK_HEAD];
        if left < BLOCK_HEAD as u64 {
            return Ok(Loaded::Cut("cut off"));
        }
        let io = |error| ReadError::Io(self.path.clone(), error);
        self.file.read_exact(&mut head).map_err(io)?;
        let len = u32_at(&head, 4).and_then(|len| usize::try_from(len).ok());
        let whole = len
            .and_then(|len| len.checked_add(BLOCK_HEAD))
            .filter(|whole| *whole <= BLOCK_MAX);
        let (Some(whole), Some(BLOCK_MAGIC)) = (whole, u32_at(&head, 0)) else {
            return Ok(Loaded::Cut("no block begins here"));
        };
        if left < whole as u64 {
            return Ok(Loaded::Cut("cut off"));
        }
        self.block.clear();
        self.at = 0;
        self.block.extend_from_slice(&head);
        self.block.resize(whole, 0);
        let body = self.block.get_mut(BLOCK_HEAD..).unwrap_or(&mut []);
        self.file.read_exact(body).map_err(io)?;
        if u32_at(&head, crate::BLOCK_CRC) != Some(sum_without(&self.block, crate::BLOCK_CRC)) {
            self.block.clear();
            return Ok(Loaded::Cut("it does not match its sum"));
        }
        if u64_at(&head, 8) != Some(self.next_index) {
            self.block.clear();
            return Err(self.damaged("it is not the next block of the recording"));
        }
        self.next_index = self.next_index.saturating_add(1);
        self.block_at = self.offset;
        self.at = BLOCK_HEAD;
        self.offset = self.offset.saturating_add(whole as u64);
        Ok(Loaded::Block)
    }
}

/// What the last segment ends in, given that nothing whole begins where
/// `rest` does. `rest` ends where the file did when it was opened: a writer
/// that is still running may have gone on since. `most`: how many bytes an
/// ended writer can have left there. `None` if it is damage: there is more
/// than an end leaves, or a whole block of index `from` or later comes
/// behind it.
fn tail_of(
    path: &Path,
    file: &mut File,
    rest: Range<u64>,
    from: u64,
    most: u64,
) -> Result<Option<Tail>, ReadError> {
    let io = |error| ReadError::Io(path.to_path_buf(), error);
    let offset = rest.start;
    let bytes = rest.end.saturating_sub(offset);
    if bytes == 0 {
        return Ok(Some(Tail::Whole));
    }
    if bytes > NOT_SYNCED_MAX {
        return Ok(None);
    }
    let mut rest = Vec::new();
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    file.take(bytes).read_to_end(&mut rest).map_err(io)?;
    // Headers and blocks are multiples of 8 bytes long.
    let found = (0..rest.len())
        .step_by(8)
        .any(|at| whole_block(rest.get(at..).unwrap_or(&[])).is_some_and(|index| index >= from));
    Ok(match (found, bytes <= most) {
        (true, _) => None,
        (false, true) => Some(Tail::Cut { offset, bytes }),
        (false, false) => Some(Tail::NotSynced { offset, bytes }),
    })
}

/// The index of the block at the start of `bytes`, if it is whole.
fn whole_block(bytes: &[u8]) -> Option<u64> {
    if u32_at(bytes, 0)? != BLOCK_MAGIC {
        return None;
    }
    let len = usize::try_from(u32_at(bytes, 4)?).ok()?;
    let whole = len
        .checked_add(BLOCK_HEAD)
        .filter(|whole| *whole <= BLOCK_MAX)?;
    let block = bytes.get(..whole)?;
    (u32_at(block, crate::BLOCK_CRC)? == sum_without(block, crate::BLOCK_CRC))
        .then(|| u64_at(block, 8))?
}

/// The entry at the start of `bytes` and the length of its payload; `None`
/// if it does not end within `bytes`.
fn parse_entry_head(bytes: &[u8]) -> Option<(EntryHead, usize)> {
    let len = usize::try_from(u32_at(bytes, 0)?).ok()?;
    let padded = len.checked_next_multiple_of(8)?;
    if ENTRY_HEAD.checked_add(padded)? > bytes.len() {
        return None;
    }
    let head = EntryHead {
        entry_type: *bytes.get(4)?,
        kind: u16_at(bytes, 6)?,
        flags: u16_at(bytes, 8)?,
        ring: u32_at(bytes, 12)?,
        seq: u64_at(bytes, 16)?,
        recv_ns: u64_at(bytes, 24)?,
    };
    Some((head, len))
}

/// The header of a segment and its length, or what is wrong with it.
type Opened = Result<(Header, u64), HeaderError>;

/// Opens a segment. Its length is taken once, here: what a running writer
/// adds later is not looked at.
fn open_segment(path: &Path) -> Result<(File, u64, Opened), ReadError> {
    let io = |error| ReadError::Io(path.to_path_buf(), error);
    let mut file = File::open(path).map_err(io)?;
    let file_len = file.metadata().map_err(io)?.len();
    let mut start = [0u8; 16];
    if file_len < 16 {
        return Ok((file, file_len, Err(HeaderError::Cut)));
    }
    file.read_exact(&mut start).map_err(io)?;
    let len = match Header::announced_len(&start) {
        Ok(len) if file_len >= len as u64 => len,
        Ok(_) => return Ok((file, file_len, Err(HeaderError::Cut))),
        Err(error) => return Ok((file, file_len, Err(error))),
    };
    let mut bytes = start.to_vec();
    bytes.resize(len, 0);
    file.read_exact(bytes.get_mut(16..).unwrap_or(&mut []))
        .map_err(io)?;
    let header = Header::parse(&bytes).map(|header| (header, len as u64));
    Ok((file, file_len, header))
}

fn check_header(
    path: &Path,
    header: &Header,
    recording_id: u64,
    segment: u32,
) -> Result<(), ReadError> {
    if header.recording_id == recording_id && header.segment == segment {
        Ok(())
    } else {
        Err(ReadError::Segment(
            path.to_path_buf(),
            "the header names another recording or segment than the file name",
        ))
    }
}
