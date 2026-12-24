fn main() {
    // `--cfg loom` selects the model-checked atomics; declare it so the
    // workspace `unexpected_cfgs` lint accepts it.
    println!("cargo::rustc-check-cfg=cfg(loom)");
}
