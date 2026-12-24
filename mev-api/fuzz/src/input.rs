//! Reading a fuzz input as a little script, and deriving a mutated copy of
//! a canonical encoding from it.

/// Cursor over the fuzz input. Every read is `None` once the input is used
/// up, which ends whatever the harness was doing.
pub struct Input<'a> {
    data: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.data.split_first_chunk::<N>()?;
        self.data = rest;
        Some(*head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.bytes().map(u8::from_le_bytes)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.bytes().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.bytes().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.bytes().map(u64::from_le_bytes)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.data)
    }
}

/// Copies `seed` into the fixed buffer `buf` and edits it as the input
/// says: up to eight single-byte edits, then an optional cut or extension of
/// at most 32 bytes. Returns the new length. With the input exhausted (or
/// two zero bytes) the seed is returned unchanged, so a short input already
/// reaches the inner readers.
pub fn mutate(buf: &mut [u8], seed: &[u8], input: &mut Input<'_>) -> usize {
    let mut len = seed.len().min(buf.len());
    buf[..len].copy_from_slice(&seed[..len]);
    let edits = input.u8().unwrap_or(0) % 9;
    for _ in 0..edits {
        let (Some(at), Some(value)) = (input.u16(), input.u8()) else {
            break;
        };
        if len != 0 {
            buf[usize::from(at) % len] = value;
        }
    }
    match input.u8() {
        Some(resize) if resize & 0x80 != 0 => {
            len = len.saturating_sub(usize::from(resize & 0x7F) % 33);
        }
        Some(resize) => {
            let end = (len + usize::from(resize) % 33).min(buf.len());
            let fill = input.u8().unwrap_or(0);
            buf[len..end].fill(fill);
            len = end;
        }
        None => {}
    }
    len
}

/// Deterministic generator for the native mutation sweeps.
pub struct XorShift(pub u64);

impl XorShift {
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A copy of `input` with a few bytes replaced, flipped, removed or
    /// appended.
    pub fn mutated(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        for _ in 0..1 + self.next_u64() % 4 {
            let choice = self.next_u64() % 8;
            let at = if out.is_empty() {
                0
            } else {
                (self.next_u64() % out.len() as u64) as usize
            };
            match choice {
                0..=2 if !out.is_empty() => out[at] = self.next_u64() as u8,
                3 | 4 if !out.is_empty() => out[at] ^= 1 << (self.next_u64() % 8),
                5 if !out.is_empty() => out.truncate(at),
                6 if !out.is_empty() => {
                    out.remove(at);
                }
                _ => out.push(self.next_u64() as u8),
            }
        }
        out
    }
}
