use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

fn collect_ts_files(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if path.is_dir() {
            collect_ts_files(&path, &rel, out)?;
            continue;
        }
        if !rel.ends_with(".ts") || rel.ends_with(".d.ts") {
            continue;
        }
        println!("cargo:rerun-if-changed={}", path.display());
        out.push((rel, path));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let api_root = manifest_dir.join("../../packages/api/src").canonicalize()?;

    let mut files = Vec::new();
    collect_ts_files(&api_root, "", &mut files)?;
    files.sort_by(|(a, _), (b, _)| a.cmp(b));
    if !files.iter().any(|(rel, _)| rel == "index.ts") {
        return Err("packages/api/src/index.ts must exist".into());
    }

    let mut generated = String::from("const API_SOURCES: &[(&str, &str)] = &[\n");
    for (rel, path) in files {
        let path_str = path
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()))?;
        generated.push_str(&format!("    ({rel:?}, include_str!({path_str:?})),\n"));
    }
    generated.push_str("];\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("api_sources.rs"), generated)?;
    Ok(())
}
