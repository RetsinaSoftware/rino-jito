//! The SHA-256 sums that the operator gives for archives, made where the
//! archives come from.
//!
//! The file is what `sha256sum` prints: a sum and a name on every line. An
//! archive is found in it by its file name alone, so the sums can be made
//! in another directory than the one the tool reads.

use {
    crate::archive::Archive,
    std::{collections::HashMap, fs, io, path::Path},
};

/// Sums by file name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sums(HashMap<String, [u8; 32]>);

impl Sums {
    pub fn read(path: &Path) -> io::Result<Self> {
        let mut sums = Self::default();
        sums.add(&fs::read_to_string(path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(sums)
    }

    fn add(&mut self, text: &str) -> Result<(), String> {
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let wrong = || format!("not a line of sha256sum: {line:?}");
            let (digits, name) = line.split_once(' ').ok_or_else(wrong)?;
            let mut sum = [0; 32];
            hex::decode_to_slice(digits, &mut sum).map_err(|_| wrong())?;
            // After the one blank comes another, or a star.
            let name = name
                .strip_prefix([' ', '*'])
                .and_then(|name| Path::new(name).file_name()?.to_str())
                .ok_or_else(wrong)?;
            if self
                .0
                .insert(name.to_owned(), sum)
                .is_some_and(|other| other != sum)
            {
                return Err(format!("two different sums for {name}"));
            }
        }
        if self.0.is_empty() {
            return Err("no sums".to_owned());
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<[u8; 32]> {
        self.0.get(name).copied()
    }

    /// The sum for the archive, by its file name.
    pub fn of(&self, archive: &Archive) -> Option<[u8; 32]> {
        self.get(archive.path().file_name()?.to_str()?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sums(text: &str) -> Result<Sums, String> {
        let mut sums = Sums::default();
        sums.add(text).map(|()| sums)
    }

    #[test]
    fn lines_of_sha256sum_are_read() {
        let (a, b) = ("ab".repeat(32), "CD".repeat(32));
        let found = sums(&format!("{a}  /some/where/one\n\n{b} *two\n{a}  one\n")).unwrap();
        assert_eq!(found.get("one"), Some([0xab; 32]));
        assert_eq!(found.get("two"), Some([0xcd; 32]));
        assert_eq!(found.get("/some/where/one"), None);
    }

    #[test]
    fn anything_else_is_refused() {
        let a = "ab".repeat(32);
        for text in [
            String::new(),
            "\n".to_owned(),
            a.clone(),
            format!("{a} one"),
            format!("{a}  "),
            format!("{}  one", "ab".repeat(31)),
            format!("{}  one", "xy".repeat(32)),
            // How sha256sum marks a name it had to change.
            format!("\\{a}  one"),
            format!("SHA256 (one) = {a}"),
            format!("{a}  one\n{}  one", "cd".repeat(32)),
        ] {
            assert!(sums(&text).is_err(), "{text:?}");
        }
    }
}
