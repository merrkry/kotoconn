import {
  cidr,
  direct_outbound,
  domain_suffix,
  host_network,
  is_subdomain,
  route,
  type Daemon,
  type Inbound,
  type SessionInfo,
} from "../src/index.js";

export async function matches(
  daemon: Daemon,
  flow: SessionInfo,
  inbound: Inbound,
  domain: string,
): Promise<boolean> {
  const address = flow.source.address;
  const network = cidr("192.168.0.0/16");
  const flags: boolean[] = [
    address.is_private(),
    address.is_loopback(),
    address.is_link_local(),
    address.is_multicast(),
    address.is_unspecified(),
  ];
  const label: string = network.toString();

  // @ts-expect-error CIDRs accept native IP values rather than strings.
  network.contains("192.168.0.1");

  await using outbound = await daemon.outbound({
    label: "direct",
    via: host_network({}),
    resolve_server: () => [],
    protocol: direct_outbound({}),
  });
  const _id: number = outbound.id;
  const _label: string | undefined = outbound.label;

  const pending = daemon.outbound({
    via: outbound,
    resolve_server: () => [],
    protocol: direct_outbound({}),
  });
  // @ts-expect-error Creation resolves to a reference instead of returning one.
  route(pending, flow.destination);
  outbound.drain();
  outbound.drain({ timeout: { seconds: 1 } });
  outbound.drain({ timeout: "PT1S" });
  outbound.drain({ timeout: Temporal.Duration.from({ milliseconds: 500 }) });
  // @ts-expect-error Raw millisecond numbers are not accepted as durations.
  outbound.drain({ timeout: 1000 });
  const probed = await daemon.probe(outbound, {
    target: flow.destination,
    timeout: { seconds: 1 },
  });
  const _latency: Temporal.Duration = probed.latency;
  await outbound.wait();

  // @ts-expect-error Inbound references are distinct from outbound references.
  flow.inbound.equals(outbound);

  // @ts-expect-error Native references cannot be manufactured from an ID.
  const fake: Inbound = 1;

  // @ts-expect-error Native resources only implement AsyncDisposable, not synchronous Disposable.
  const _sync: Disposable = outbound;

  return (
    _id > 0 &&
    _label !== "" &&
    _latency.total("milliseconds") >= 0 &&
    Boolean(_sync) &&
    flow.inbound.equals(inbound) &&
    flow.source.port > 0 &&
    (flags.some(Boolean) ||
      network.contains(address) ||
      domain_suffix(domain, "example.com") ||
      is_subdomain(domain, "example.net")) &&
    label.length > 0 &&
    !flow.inbound.equals(fake)
  );
}
