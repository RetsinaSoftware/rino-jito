//! Where Cargo put the module libraries the tests load. Shared by the
//! end-to-end harness and the unit tests of `src/module.rs`.

use std::{fs, path::PathBuf};

/// The `.so` of a module crate that is a dev-dependency built as `cdylib`
/// (`lib<stem>.so`). `env` overrides. Looked up next to this test binary
/// (`target/<profile>/deps`) and in its parent; a hashed name in `deps` is
/// the fallback, the newest first.
fn module_so(stem: &str, env: &str) -> PathBuf {
    if let Some(path) = std::env::var_os(env) {
        return PathBuf::from(path);
    }
    let name = format!("lib{stem}.so");
    let hashed_prefix = format!("lib{stem}-");
    let exe = std::env::current_exe().unwrap();
    let deps = exe.parent().unwrap();
    let mut tried = Vec::new();
    for dir in [Some(deps), deps.parent()].into_iter().flatten() {
        let path = dir.join(&name);
        if path.is_file() {
            return path;
        }
        tried.push(path);
    }
    let mut hashed: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(deps)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&hashed_prefix) && name.ends_with(".so"))
        })
        .filter_map(|path| Some((fs::metadata(&path).ok()?.modified().ok()?, path)))
        .collect();
    hashed.sort();
    hashed.pop().map(|(_, path)| path).unwrap_or_else(|| {
        panic!("{name} not found; tried {tried:?} and {hashed_prefix}*.so in {deps:?}; set {env}")
    })
}

/// The placeholder module (`mev-placeholder-module`).
pub fn placeholder_so() -> PathBuf {
    module_so("mev_placeholder_module", "MEV_PLACEHOLDER_SO")
}

/// The raw C-ABI probe module (`mev-probe-module`).
pub fn probe_so() -> PathBuf {
    module_so("mev_probe_module", "MEV_PROBE_SO")
}
