use crate::{data::*, dns::*, host, native::*};
use ts_rs::TS;

pub(crate) fn declarations() -> String {
    // These fail compilation when a handwritten native view no longer matches its methods.
    let _: fn(&IpAddr) -> u8 = IpAddr::version;
    let _: fn(&IpAddr, &IpAddr) -> bool = IpAddr::equals;
    let _: fn(&IpAddr) -> bool = IpAddr::is_private;
    let _: fn(&IpAddr) -> bool = IpAddr::is_loopback;
    let _: fn(&IpAddr) -> bool = IpAddr::is_link_local;
    let _: fn(&IpAddr) -> bool = IpAddr::is_multicast;
    let _: fn(&IpAddr) -> bool = IpAddr::is_unspecified;
    let _: fn(&IpAddr) -> String = IpAddr::display;
    let _: fn(&Cidr, &IpAddr) -> bool = Cidr::contains;
    let _: fn(&Cidr) -> String = Cidr::display;
    let _: fn(&Inbound, &Inbound) -> bool = Inbound::equals;
    let _: fn(&Outbound, &Outbound) -> bool = Outbound::equals;
    let _: fn(&DnsServiceRef, &DnsServiceRef) -> bool = DnsServiceRef::equals;
    let _: fn(&Outbound) -> f64 = Outbound::id;
    let _: fn(&Outbound) -> napi::Either<String, ()> = Outbound::label;
    let _: fn(&Outbound, napi::Env) -> crate::convert::Result<()> = Outbound::close;
    let _: for<'a> fn(
        &Outbound,
        napi::Env,
        Option<napi::bindgen_prelude::Unknown<'a>>,
    ) -> crate::convert::Result<()> = Outbound::drain;
    let _: fn(&Outbound, napi::Env) -> crate::convert::Result<napi::sys::napi_value> =
        Outbound::wait;
    let _: fn(&Timeout) -> f64 = Timeout::milliseconds;

    let _: fn(&Endpoint) -> u16 = Endpoint::port;
    let _: fn(&Endpoint) -> napi::Either<String, ()> = Endpoint::domain;
    let _: fn(&Endpoint) -> napi::Either<IpAddr, ()> = Endpoint::ip;

    let cfg = ts_rs::Config::default();
    let declarations = [
        IpAddr::decl(&cfg),
        Cidr::decl(&cfg),
        Endpoint::decl(&cfg),
        Timeout::decl(&cfg),
        Port::decl(&cfg),
        Mtu::decl(&cfg),
        Length::decl(&cfg),
        Byte::decl(&cfg),
        Bytes::decl(&cfg),
        Milliseconds::decl(&cfg),
        Outbound::decl(&cfg),
        Inbound::decl(&cfg),
        concat!(
            "interface Resource extends AsyncDisposable {\n",
            "  /** Unique numeric identifier for this resource. */\n",
            "  readonly id: number;\n",
            "  /** Non-unique human-readable label for logs and diagnostics. */\n",
            "  readonly label: string | undefined;\n",
            "  /**\n",
            "   * Stops admission and aborts in-flight work immediately.\n",
            "   * Throws while another open resource still depends on this one; close dependents first.\n",
            "   */\n",
            "  close(): void;\n",
            "  /**\n",
            "   * Stops admission and lets accepted work finish. Without `options.timeout`, accepted\n",
            "   * work runs until it completes on its own (bounded by the daemon's shutdown deadline).\n",
            "   * Throws while another open resource still depends on this one; close dependents first.\n",
            "   */\n",
            "  drain(options?: DrainOptions): void;\n",
            "  /** Resolves once the native resource and all of its accepted work have been released. */\n",
            "  wait(): Promise<void>;\n",
            "  /**\n",
            "   * Calls `drain()` with no timeout and awaits `wait()`. Declare dependent resources after\n",
            "   * their dependencies so `await using` disposes them in reverse order.\n",
            "   */\n",
            "  [Symbol.asyncDispose](): Promise<void>;\n",
            "}",
        ).into(),
        DrainOptions::decl(&cfg),
        ProbeOptions::decl(&cfg),
        ProbeResult::decl(&cfg),
        format!("type RoutePolicy = {};", host::RoutePolicy::name(&cfg)),
        format!("type ResolvePolicy = {};", host::ResolvePolicy::name(&cfg)),
        format!("type DnsPolicy = {};", host::DnsPolicy::name(&cfg)),
        DnsServiceRef::decl(&cfg),
        DnsServiceConfig::decl(&cfg),
        DnsUpstreamConfig::decl(&cfg),
        DnsListenerConfig::decl(&cfg),
        RecordType::decl(&cfg),
        ResponseCode::decl(&cfg),
        DnsRecord::decl(&cfg),
        Request::decl(&cfg),
        Response::decl(&cfg),
        Decision::decl(&cfg),
        DnsResult::decl(&cfg),
        InboundImpl::decl(&cfg),
        OutboundProtocol::decl(&cfg),
        Hysteria2InboundConfig::decl(&cfg),
        Hysteria2OutboundConfig::decl(&cfg),
        TlsClientConfig::decl(&cfg),
        TlsServerConfig::decl(&cfg),
        AnyTlsInboundConfig::decl(&cfg),
        AnyTlsOutboundConfig::decl(&cfg),
        HttpInboundConfig::decl(&cfg),
        Socks5InboundConfig::decl(&cfg),
        Shadowsocks2022InboundConfig::decl(&cfg),
        HttpOutboundConfig::decl(&cfg),
        NaiveInboundConfig::decl(&cfg),
        NaiveOutboundConfig::decl(&cfg),
        Shadowsocks2022OutboundConfig::decl(&cfg),
        SessionInfo::decl(&cfg),
        SniffConfig::decl(&cfg),
        SniffProtocol::decl(&cfg),
        SniffResult::decl(&cfg),
        TransportProtocol::decl(&cfg),
        SocketAddr::decl(&cfg),
        DirectInboundConfig::decl(&cfg),
        TunAddress::decl(&cfg),
        TunInboundConfig::decl(&cfg),
        DirectOutboundConfig::decl(&cfg),
        Socks5OutboundConfig::decl(&cfg),
        InboundConfig::decl(&cfg),
        OutboundConfig::decl(&cfg),
        OutboundVia::decl(&cfg),
        HostNetwork::decl(&cfg),
        HostNetworkConfig::decl(&cfg),
        crate::handler::Handler::<(), ()>::decl(&cfg),
        crate::log::LogLevel::decl(&cfg),
    ];

    format!(
        "// Generated by kotoconn-script. Run pnpm run generate-bindings to update.\n{}\n{}{}{}",
        declarations
            .into_iter()
            .map(|d| format!("export {d}"))
            .collect::<Vec<_>>()
            .join("\n"),
        host::exports_declaration(&cfg),
        host::daemon_declaration(&cfg),
        host::daemon_lifecycle_declaration(),
    )
}
