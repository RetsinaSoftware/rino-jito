//! CRC-32C (Castagnoli), eight bytes at a time from tables made at compile
//! time. Safe code and the same result on every processor.

/// The reflected polynomial.
const POLY: u32 = 0x82F6_3B78;

const TABLES: [[u32; 256]; 8] = tables();

// Every index is below the length; a wrong one would not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][byte] = crc;
        byte += 1;
    }
    let mut table = 1;
    while table < 8 {
        let mut byte = 0;
        while byte < 256 {
            let before = tables[table - 1][byte];
            tables[table][byte] = (before >> 8) ^ tables[0][(before & 0xFF) as usize];
            byte += 1;
        }
        table += 1;
    }
    tables
}

/// A running sum; [`Crc::finish`] gives the CRC of all bytes added.
#[derive(Clone, Copy, Debug)]
pub struct Crc(u32);

impl Crc {
    pub fn new() -> Self {
        Self(u32::MAX)
    }

    // Every index is a byte.
    #[allow(clippy::indexing_slicing)]
    pub fn add(&mut self, bytes: &[u8]) {
        let mut crc = self.0;
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk) ^ u64::from(crc);
            let [a, b, c, d, e, f, g, h] = word.to_le_bytes();
            crc = TABLES[7][usize::from(a)]
                ^ TABLES[6][usize::from(b)]
                ^ TABLES[5][usize::from(c)]
                ^ TABLES[4][usize::from(d)]
                ^ TABLES[3][usize::from(e)]
                ^ TABLES[2][usize::from(f)]
                ^ TABLES[1][usize::from(g)]
                ^ TABLES[0][usize::from(h)];
        }
        for byte in rest {
            let [low, ..] = crc.to_le_bytes();
            crc = (crc >> 8) ^ TABLES[0][usize::from(low ^ byte)];
        }
        self.0 = crc;
    }

    pub fn finish(self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc(parts: &[&[u8]]) -> u32 {
        let mut crc = Crc::new();
        for part in parts {
            crc.add(part);
        }
        crc.finish()
    }

    /// The check value of the CRC catalogue and the vectors of RFC 3720.
    #[test]
    fn known_values() {
        assert_eq!(crc(&[b"123456789"]), 0xE306_9283);
        assert_eq!(crc(&[&[0u8; 32]]), 0x8A91_36AA);
        assert_eq!(crc(&[&[0xFFu8; 32]]), 0x62A8_AB43);
        assert_eq!(crc(&[]), 0);
    }

    #[test]
    fn the_cut_into_parts_does_not_matter() {
        let bytes: Vec<u8> = (0..100u8).collect();
        for at in 0..=bytes.len() {
            let (a, b) = bytes.split_at(at);
            assert_eq!(crc(&[a, b]), crc(&[&bytes]), "cut at {at}");
        }
    }
}
