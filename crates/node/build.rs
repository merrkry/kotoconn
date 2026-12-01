//! Links libnode and the embedding shim that tools/libnode.py fetches.

fn main() {
    println!("cargo:rerun-if-env-changed=KOTOCONN_LIBNODE_DIR");
    let Some(directory) = std::env::var_os("KOTOCONN_LIBNODE_DIR") else {
        panic!(
            "KOTOCONN_LIBNODE_DIR is not set; build through tools/rust.py, which fetches libnode"
        );
    };
    let directory = std::path::PathBuf::from(directory);
    println!("cargo:rerun-if-changed={}", directory.display());
    println!("cargo:rustc-link-search=native={}", directory.display());
    println!("cargo:rustc-link-lib=dylib=kotoconn_node");
    // Node-API symbols, used by the Rust side of the bindings, come from libnode itself.
    println!("cargo:rustc-link-lib=dylib=node");
}
