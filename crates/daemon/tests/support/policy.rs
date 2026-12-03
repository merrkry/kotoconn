// Policy sources for daemon tests.
#![allow(
    clippy::allow_attributes,
    dead_code,
    reason = "shared test support module"
)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

use std::path::{Path, PathBuf};

/// Keeps a temporary policy directory alive until the test finishes starting it.
pub struct PolicyFile {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl AsRef<Path> for PolicyFile {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Writes `files`, relative paths and their contents, to a new directory under
/// Cargo's scratch directory for tests, and returns the directory handle.
pub fn files(files: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("policy-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    for (name, source) in files {
        let path = directory.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    directory
}

/// Writes `source` as the entry module of a new policy and returns a guard whose
/// `AsRef<Path>` points to `main.ts`.
pub fn entry(source: impl AsRef<str>) -> PolicyFile {
    let dir = files(&[("main.ts", source.as_ref())]);
    let path = dir.path().join("main.ts");
    PolicyFile { _dir: dir, path }
}

pub fn main(directory: &Path) -> PathBuf {
    directory.join("main.ts")
}
