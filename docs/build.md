# Build and verification

Install [mise](https://mise.jdx.dev/getting-started.html), then run from
the repository root:

```sh
git submodule update --init --recursive
mise trust
mise install
mise exec -- moon run workspace:check
```

Use `mise exec -- moon tasks` to find tasks. Pass runner arguments after
`--`. For individual Cargo commands, use
`mise exec -- uv run --no-project python tools/rust.py <command>` to get the
workspace's target and native dependencies.

Linux builds fetch a prebuilt Cronet library for NaiveProxy, and the
Node.js shared library with its embedding shim for the policy runtime.
Install `libcronet.so`, `libnode.so.*` and `libkotoconn_node.so` on the
runtime's library search path when distributing the CLI. See the supported
targets in [Cronet](../tools/cronet.py) and [libnode](../tools/libnode.py),
which also explains how to rebuild libnode.

See [end-to-end tests](../e2e/README.md) for isolated network tests and
[benchmarks](../benchmarks/README.md) for performance measurements.
