fn main() {
    // `--cfg loom` builds the epochs for `tests/epoch_loom.rs`; declare it so
    // the workspace `unexpected_cfgs` lint accepts it.
    println!("cargo::rustc-check-cfg=cfg(loom)");
}
