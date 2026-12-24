//! Harness logic behind the libFuzzer targets in `fuzz_targets/`.
//!
//! Each module exposes `run(data)`, which a target calls with the raw fuzz
//! input and which the native tests here call with structured seeds and
//! deterministic mutations of them. `run` panics when an invariant breaks.
//!
//! # Seeds
//!
//! [`seed_corpus`] returns the structured seeds of every target. To write
//! them out as a starting corpus for a campaign:
//!
//! ```text
//! MEV_FUZZ_SEED_DIR=/some/dir cargo test write_seed_corpus -- --ignored
//! ```
//!
//! which creates `/some/dir/<target>/<seed name>`. Nothing is written into
//! the source tree.

pub mod control;
pub mod input;
pub mod ring;
pub mod wire;

/// `(target, seed name, input)` for every structured seed.
pub fn seed_corpus() -> Vec<(&'static str, String, Vec<u8>)> {
    let mut corpus = Vec::new();
    for seed in ring::seeds() {
        corpus.push(("ring", seed.name.to_string(), seed.input));
    }
    for (name, input) in wire::seeds() {
        corpus.push(("wire", name, input));
    }
    for (name, input) in control::seeds() {
        corpus.push(("control", name, input));
    }
    corpus
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    #[test]
    #[ignore = "writes files; set MEV_FUZZ_SEED_DIR"]
    fn write_seed_corpus() {
        let root = PathBuf::from(
            std::env::var_os("MEV_FUZZ_SEED_DIR").expect("MEV_FUZZ_SEED_DIR is not set"),
        );
        for (target, name, input) in super::seed_corpus() {
            let dir = root.join(target);
            fs::create_dir_all(&dir).expect("create the seed directory");
            fs::write(dir.join(name), input).expect("write the seed");
        }
    }
}
