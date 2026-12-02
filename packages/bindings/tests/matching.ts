import {
  cidr,
  directOutbound,
  domainSuffix,
  hostNetwork,
  isSubdomain,
  route,
  type Daemon,
  type Inbound,
  type Request,
  type Response,
  type SessionInfo,
} from "../src/index.js";

export async function matches(
  daemon: Daemon,
  flow: SessionInfo,
  inbound: Inbound,
  domain: string,
  request: Request,
  response: Response,
): Promise<boolean> {
  const address = flow.source.address;
  const network = cidr("192.168.0.0/16");
  const flags: boolean[] = [
    address.isPrivate(),
    address.isLoopback(),
    address.isLinkLocal(),
    address.isMulticast(),
    address.isUnspecified(),
  ];
  const label: string = network.toString();

  // @ts-expect-error CIDRs accept native IP values rather than strings.
  network.contains("192.168.0.1");

  await using outbound = await daemon.outbound({
    label: "direct",
    via: hostNetwork({}),
    resolveServer: () => [],
    protocol: directOutbound(),
  });
  const _id: number = outbound.id;
  const _label: string | undefined = outbound.label;

  const pending = daemon.outbound({
    via: outbound,
    resolveServer: () => [],
    protocol: directOutbound(),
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

  const _queryName: string = request.query.name;
  const _requestInbound: Inbound | undefined = request.inbound;
  const _responseCode = response.code;
  const _aRecord = response.answers.find((record) => record.type === "A");
  const _aVersion: 4 | undefined = _aRecord?.data.version;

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
    _queryName.length > 0 &&
    _requestInbound !== undefined &&
    _responseCode !== "SERVFAIL" &&
    _aVersion !== 4 &&
    Boolean(_sync) &&
    flow.inbound.equals(inbound) &&
    flow.source.port > 0 &&
    (flags.some(Boolean) ||
      network.contains(address) ||
      domainSuffix(domain, "example.com") ||
      isSubdomain(domain, "example.net")) &&
    label.length > 0 &&
    !flow.inbound.equals(fake)
  );
}
