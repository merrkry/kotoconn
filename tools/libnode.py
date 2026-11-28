"""Fetch libnode and its embedding shim, built by the libnode workflow.

Node.js publishes no shared library, so `.github/workflows/libnode.yml` builds one
for the glibc baseline in `rust.py` and publishes it as a release of this
repository. The shim exposes the C++ embedder API as a C ABI and must be built
with the same C++ standard library as libnode. After changing the version or the
shim source, run the workflow and pin the digests it reports.
"""

import argparse
import lzma
import os
import shutil
from pathlib import Path
from typing import BinaryIO

import fetch

ROOT = Path(__file__).resolve().parent.parent
VERSION = "26.13.1"
# The shared library name carries NODE_MODULE_VERSION.
SONAME = "libnode.so.147"
SHIM = "libkotoconn_node.so"
SHIM_SOURCE = ROOT / "crates/node/src/embed.cc"
RELEASE = f"libnode-v{VERSION}"
ARCHITECTURES = ("x86_64", "aarch64")

# Release asset digests by architecture.
LIBNODE = {
    "x86_64": "7817e81899e3d0cbd571f2924caaa2e7b46816664bab1703498df3413f5e29f2",
    "aarch64": "9e2b497a9d8615c45761f792183efe83936ce4ff75e15fc6999a2769d01601ce",
}
# The shim source these builds came from, and their digests by architecture.
SHIM_BUILT_FROM = "7476a2d02bd001ab"
SHIM_BUILDS = {
    "x86_64": "31ff4ae0a51da268ed26f9b59c8eb98a6fd386d9b89ade2d527a26e4043a635f",
    "aarch64": "41272730e285dce11a089d6c21a7f4f32ec996c090f2e81b6923f7aef52e0524",
}


def shim_id() -> str:
    return fetch.digest(SHIM_SOURCE)[:16]


def asset_names(architecture: str) -> tuple[str, str]:
    """Release assets for libnode and the current shim source."""
    return (
        f"libnode-v{VERSION}-linux-{architecture}.so.xz",
        f"kotoconn-node-{shim_id()}-linux-{architecture}.so",
    )


def library_dir(target: str) -> Path:
    architecture = target.split("-", 1)[0]
    if not target.endswith("-linux-gnu") or architecture not in ARCHITECTURES:
        raise ValueError(f"no libnode build for {target}")
    if shim_id() != SHIM_BUILT_FROM:
        raise ValueError(
            f"{SHIM_SOURCE.relative_to(ROOT)} changed since its builds were pinned; "
            "run the libnode workflow and pin the new digests in tools/libnode.py"
        )

    libnode_asset, shim_asset = asset_names(architecture)
    base = f"https://github.com/merrkry/kotoconn/releases/download/{RELEASE}"
    directory = ROOT / "target" / "libnode" / f"v{VERSION}-{shim_id()}" / target

    def decompress(source: BinaryIO, output: BinaryIO) -> None:
        with lzma.open(source) as unpacked:
            shutil.copyfileobj(unpacked, output)

    fetch.pinned(
        f"{base}/{libnode_asset}", LIBNODE[architecture], directory / SONAME, decompress
    )
    fetch.pinned(f"{base}/{shim_asset}", SHIM_BUILDS[architecture], directory / SHIM)
    # The linker finds libnode by its development name.
    link = directory / "libnode.so"
    if not link.is_symlink():
        link.symlink_to(SONAME)
    return directory


def environment(target: str, env: dict[str, str]) -> dict[str, str]:
    """Locate libnode for Cargo and at run time. A preset `KOTOCONN_LIBNODE_DIR`
    selects local builds, for example while changing the shim."""
    preset = env.get("KOTOCONN_LIBNODE_DIR")
    directory = Path(preset) if preset else library_dir(target)
    env = env | {"KOTOCONN_LIBNODE_DIR": str(directory)}
    env["LD_LIBRARY_PATH"] = os.pathsep.join(
        filter(None, [str(directory), env.get("LD_LIBRARY_PATH")])
    )
    return env


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Report what the libnode workflow builds."
    )
    parser.add_argument("query", choices=["version", "soname", "shim-id", "assets"])
    parser.add_argument("architecture", nargs="?", choices=ARCHITECTURES)
    args = parser.parse_args()

    if args.query == "version":
        print(VERSION)
    elif args.query == "soname":
        print(SONAME)
    elif args.query == "shim-id":
        print(shim_id())
    else:
        if args.architecture is None:
            parser.error("assets needs an architecture")
        print("\n".join(asset_names(args.architecture)))


if __name__ == "__main__":
    main()
