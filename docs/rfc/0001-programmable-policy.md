# RFC 0001. Programmable and explicit policy

Proxy policies often grow beyond static routes to include health checks,
failover, and host-specific rules. A custom configuration language gains
conditionals and special cases as it takes on those jobs. Implicit behavior
keeps common configurations short, but makes it harder to predict what the
proxy will do when it interacts with an existing network.

## Write policy in TypeScript

Kotoconn uses TypeScript so users can express those decisions with ordinary
functions and modules. Policy decides how to route traffic, resolve names,
and manage resources. Policy functions run in one JavaScript context and
can share state. Rust carries traffic and owns protocol state.

Policy runs in an embedded Node.js environment, so it uses the Node.js
standard library and npm packages for general capabilities such as HTTP,
files, processes, host DNS, and timers. An entry module exports a default
function receiving a `Daemon` handle for side-effecting resource creation and
lifecycle control (`signal`, `stopped`, `ready`, `serve`), while pure value
constructors live as named exports on `@kotoconn/bindings`. Because the entry
function spans the daemon's lifetime, policy manages resources with standard
`await using` / `AsyncDisposable` unwinding and can swap backend generations
dynamically while serving traffic. Kotoconn does not grow its own versions of
capabilities that Node.js already provides. Traffic that policy sends itself
leaves through the host network, unless policy sends it through a kotoconn
inbound, for example as an HTTP proxy.

The low-level API exposes individual capabilities. The high-level API
composes those same public operations into helpers for common setups. Users
can use a helper as written, adapt it, or build their own.

## Make effects explicit

Routing host traffic into TUN and handling DNS are separate policy decisions.
Policy can install routes into TUN, leave the host's DNS settings in place,
and forward any captured DNS like other traffic. Answering captured DNS
through policy takes a separate routing decision.
