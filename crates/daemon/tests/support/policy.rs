// Policy sources for daemon tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// Writes `files`, relative paths and their contents, to a new directory under
/// Cargo's scratch directory for tests, and returns the directory.
pub fn files(files: &[(&str, &str)]) -> PathBuf {
    let directory = tempfile::Builder::new()
        .prefix("policy-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
        .keep();
    for (name, source) in files {
        let path = directory.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    directory
}

/// Writes `source` as the entry module of a new policy and returns its path.
pub fn entry(source: impl AsRef<str>) -> PathBuf {
    files(&[("main.ts", source.as_ref())]).join("main.ts")
}

pub fn main(directory: &Path) -> PathBuf {
    directory.join("main.ts")
}
