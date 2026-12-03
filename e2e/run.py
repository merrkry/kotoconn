"""Run isolated protocol scenarios using only Python's standard library."""

import argparse
import concurrent.futures
import json
import logging
import os
import shlex
import signal
import subprocess
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anytls
import hysteria2
from lifecycle import has_event

if TYPE_CHECKING:
    from types import FrameType

LOGGER = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
KEY = "AAECAwQFBgcICQoLDA0ODw=="
PROTOCOLS = ("http", "socks5", "shadowsocks2022", "naive", "anytls") + hysteria2.SUITES
SUITES = (*PROTOCOLS, "naive-nested", "naive-quic", "nested", "typescript")


def sing_protocol(kind: str, server: str | None = None):
    result: dict[str, Any] = {
        "type": {"socks5": "socks", "shadowsocks2022": "shadowsocks"}.get(kind, kind)
    }
    if server:
        result.update(server=server, server_port=1080)
        if kind == "socks5":
            result["version"] = "5"
    else:
        result.update(listen="0.0.0.0", listen_port=1080)
        # Replies include 8 KiB datagrams, larger than a Docker bridge MTU.
        if kind not in ("http", "naive"):
            result["udp_fragment"] = True
    if kind == "shadowsocks2022":
        result.update(method="2022-blake3-aes-128-gcm", password=KEY)
    if kind == "naive":
        result["tls"] = {
            "enabled": True,
            "certificate_path": "/config/cert.pem",
        }
        if server:
            result.update(username="user", password="naive-test-password")
            result["tls"]["server_name"] = "proxy.test"
        else:
            result["users"] = [{"username": "user", "password": "naive-test-password"}]
            result["tls"]["key_path"] = "/config/key.pem"
    return result


def sing_config(inbounds: list[dict[str, Any]], outbound: dict[str, Any]):
    return {
        "log": {"level": "info"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": inbounds,
        # sing-box disables UDP fragmentation by default on outbound sockets.
        "outbounds": [dict(outbound, tag="out", udp_fragment=True)],
        "route": {"final": "out", "default_domain_resolver": "local"},
    }


def policy(
    inbound: str,
    chain: list[tuple[str, str] | tuple[str, str, int]],
    rewrite: bool = False,
    naive: dict[str, str] | None = None,
    quic: bool = False,
    obfuscated: bool = False,
):
    source = """import * as k from '@kotoconn/bindings';
import { lookup as hostLookup } from 'node:dns/promises';
import { destination } from './routing.ts';
const lookup = async (name: string) =>
    (await hostLookup(name, { all: true })).map(r => k.ip(r.address));
export default async function (daemon) {
const listenPort: number = await Promise.resolve(1080);
"""
    if naive is not None:
        auth = {"username": naive["username"], "password": naive["password"]}
        source += f"const naiveAuth = {json.dumps(auth)};\n"
        source += f"const naiveCert = {json.dumps(naive['certificate'])};\n"

    previous = "k.hostNetwork({})"
    for index, hop in enumerate(chain):
        kind, server = hop[:2]
        port = hop[2] if len(hop) == 3 else 1080
        if kind == "direct":
            config = "{}"
        else:
            source += f"const address{index} = (await lookup('{server}'))[0];\n"
            config = f"{{server: k.ipEndpoint(address{index}, {port})"
            if kind == "shadowsocks2022":
                config += f", password: '{KEY}'"
            if kind == "naive":
                config += (
                    ", ...naiveAuth, tls: {serverName: 'proxy.test', "
                    f"certificate: naiveCert}}, quic: {str(quic).lower()}"
                )
            config += hysteria2.policy_options(
                kind, outbound=True, obfuscated=obfuscated
            )
            config += "}"
        source += (
            f"const d{index} = await daemon.outbound({{via: {previous}, "
            f"protocol: k.{kind}Outbound({config})}});\n"
        )
        previous = f"d{index}"

    extra = hysteria2.policy_options(inbound, obfuscated=obfuscated)
    if inbound == "shadowsocks2022":
        extra += f", password: '{KEY}'"
    elif inbound == "naive" and naive is not None:
        extra = (
            ", ...naiveAuth, tls: {certificate: naiveCert, "
            f"privateKey: {json.dumps(naive['private_key'])}}}"
        )
    source += f"""const routing = async flow => {{
    {"if (flow.destination.port === 9002) return k.reject();" if rewrite else ""}
    const target = await destination(flow.destination);
    return flow.protocol === 'udp'
        ? k.routeUdp({previous}) : k.route({previous}, target);
}};
await daemon.inbound({{
    implementation: k.{inbound}Inbound({{
        listen: {{address: k.ip('0.0.0.0'), port: listenPort}}{extra}
    }}),
    route: routing, udpIdleTimeout: {{ seconds: 30 }}
}});
await daemon.serve();
}}
"""
    # The TypeScript suite changes the TCP destination. UDP cannot rewrite targets.
    routing = """import * as k from '@kotoconn/bindings';
import { lookup } from 'node:dns/promises';
export async function destination(target: {ip: ReturnType<typeof k.ip>, port: number}) {
    if (target.port === 9003) throw new Error('e2e handler failure');
    const port: number = REWRITE ? 9001 : target.port;
    const address = REWRITE ? k.ip((await lookup('echo')).address) : target.ip;
    return await Promise.resolve(k.ipEndpoint(address, port));
}
""".replace("REWRITE", "true" if rewrite else "false")
    return source, routing


def write_policy(
    directory: Path,
    inbound: str,
    chain: list[tuple[str, str] | tuple[str, str, int]],
    rewrite: bool = False,
    naive: dict[str, str] | None = None,
    quic: bool = False,
    obfuscated: bool = False,
):
    directory.mkdir(parents=True, exist_ok=True)
    main, routing = policy(inbound, chain, rewrite, naive, quic, obfuscated)
    (directory / "main.ts").write_text(main)
    (directory / "routing.ts").write_text(routing)


class Scenario:
    def __init__(self, args: argparse.Namespace, suite: str, direction: str):
        self.suite, self.direction = suite, direction
        self.nested = suite in ("nested", "naive-nested", "naive-quic")
        self.engine = shlex.split(args.engine)
        self.name = f"{suite}-{direction}"
        self.directory = args.output / self.name
        self.directory.mkdir(parents=True)
        self.env = dict(
            os.environ, CASE_DIR=str(self.directory), KOTOCONN_IMAGE=args.image
        )
        self.command = shlex.split(args.compose) + [
            "-p",
            f"koto-{args.run_id}-{self.name}",
            "-f",
            str(ROOT / "compose.yaml"),
        ]
        if suite in hysteria2.SUITES:
            self.command += ["-f", str(hysteria2.override(self.directory, direction))]
        if self.nested:
            override = self.directory / "compose.json"
            override.write_text(
                json.dumps({"services": {"peer": {"network_mode": "service:gateway"}}})
            )
            self.command += ["-f", str(override), "--profile", "nested"]

    def compose(self, *args: str, check: bool = True, timeout: float = 120):
        result = subprocess.run(
            self.command + list(args),
            env=self.env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        with (self.directory / "runner.log").open("a") as log:
            log.write(f"$ {' '.join(args)}\n{result.stdout}\n")
        if check and result.returncode:
            raise RuntimeError(
                f"{self.name}: {' '.join(args)} failed:\n{result.stdout}"
            )
        return result

    def ready(self, service: str):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            logs = self.compose("logs", "--no-color", "--no-log-prefix", service).stdout
            ready = (
                has_event(logs.splitlines(), "daemon_ready")
                if service in ("kotoconn", "gateway")
                else "sing-box started" in logs
            )
            if self.suite in hysteria2.SUITES and service == (
                "peer" if self.direction == "client" else "entry"
            ):
                ready = hysteria2.ready(logs, self.direction)
            if ready:
                return
            status = self.compose("ps", "--all", "--format", "json", service).stdout
            # Docker Compose emits either a JSON array or one object per line.
            rows = (
                json.loads(status)
                if status.lstrip().startswith("[")
                else [
                    json.loads(line)
                    for line in status.splitlines()
                    if line.startswith("{")
                ]
            )
            if any(row.get("State") in ("exited", "dead") for row in rows):
                raise RuntimeError(
                    f"{self.name}: {service} exited before readiness:\n{logs}"
                )
            # Poll external state; readiness is established by the startup event.
            time.sleep(0.1)
        raise TimeoutError(f"{self.name}: {service} did not become ready")

    def configure(self, target: str):
        naive = None
        if self.suite.startswith("naive"):
            self.compose(
                "exec",
                "-T",
                "echo",
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-days",
                "1",
                "-subj",
                "/CN=proxy.test",
                "-addext",
                "subjectAltName=DNS:proxy.test",
                "-out",
                "/tmp/cert.pem",
                "-keyout",
                "/tmp/key.pem",
            )
            for name in ("cert.pem", "key.pem"):
                value = self.compose("exec", "-T", "echo", "cat", f"/tmp/{name}").stdout
                (self.directory / name).write_text(value)
            naive = {
                "username": "user",
                "password": "naive-test-password",
                "certificate": (self.directory / "cert.pem").read_text(),
                "private_key": (self.directory / "key.pem").read_text(),
            }
        obfuscated = self.suite == "hysteria2-salamander"
        if self.suite in hysteria2.SUITES:
            hysteria2.configure(self.directory, target, obfuscated)
            kind = "hysteria2"
        elif naive is not None:
            kind = "naive"
        elif self.suite in PROTOCOLS:
            kind = self.suite
        else:
            kind = "socks5"

        inbound = kind if self.direction == "server" else "socks5"
        chain: list[tuple[str, str] | tuple[str, str, int]]
        if self.suite == "nested":
            chain = [("shadowsocks2022", "gateway"), ("socks5", "127.0.0.1", 1081)]
            write_policy(
                self.directory / "gateway", "shadowsocks2022", [("direct", "")]
            )
        elif self.nested:
            chain = [("socks5", "gateway"), ("naive", "127.0.0.1", 1081)]
            write_policy(self.directory / "gateway", "socks5", [("direct", "")])
        elif self.direction == "server" or self.suite == "typescript":
            chain = [("direct", "")]
        else:
            chain = [(kind, "peer")]
        write_policy(
            self.directory / "kotoconn",
            inbound,
            chain,
            self.suite == "typescript",
            naive,
            self.suite == "naive-quic",
            obfuscated,
        )
        if self.suite in hysteria2.SUITES and self.direction == "server":
            return
        entry = sing_config(
            [
                {
                    "type": "direct",
                    "listen": "0.0.0.0",
                    "listen_port": 10080 + index,
                    "override_address": target,
                    "override_port": 9000 + index,
                }
                for index in range(4 if self.suite == "typescript" else 2)
            ],
            sing_protocol(inbound, "kotoconn"),
        )
        (self.directory / "entry.json").write_text(json.dumps(entry, indent=2))
        if self.suite in hysteria2.SUITES:
            return
        peer_inbound = sing_protocol(kind)
        if self.nested:
            # Only the gateway can reach this loopback listener. Ignoring the
            # configured lower carrier must fail instead of silently going direct.
            peer_inbound.update(listen="127.0.0.1", listen_port=1081)
        if self.suite == "naive-quic":
            # UDP-only listener makes an accidental HTTP/2 fallback fail.
            peer_inbound["network"] = "udp"
        peer = sing_config([peer_inbound], {"type": "direct"})
        (self.directory / "peer.json").write_text(json.dumps(peer, indent=2))

    def run(self):
        print(f"START {self.name}", flush=True)
        try:
            self.compose("up", "-d", "--wait", "--wait-timeout", "45", "echo")
            target = self.compose(
                "exec",
                "-T",
                "echo",
                "python",
                "-c",
                "import socket; print(socket.gethostbyname(socket.gethostname()))",
            ).stdout.strip()
            self.configure(target)
            services = (
                (["gateway"] if self.nested else [])
                + (["peer"] if self.direction == "client" or self.nested else [])
                + ["kotoconn", "entry"]
            )
            for service in services:
                self.compose("up", "-d", service)
                self.ready(service)
            for transport in ("tcp", "udp"):
                if transport == "udp" and (
                    self.suite == "http" or self.suite.startswith("naive")
                ):
                    continue  # HTTP CONNECT has no UDP support.
                command = [
                    "exec",
                    "-T",
                    "echo",
                    "python",
                    "/tests/traffic.py",
                    transport,
                    "--egress",
                    "gateway"
                    if self.nested
                    else "peer"
                    if self.direction == "client"
                    else "kotoconn",
                ]
                if self.suite in hysteria2.SUITES and transport == "udp":
                    # Official Hysteria uses 4 KiB UDP buffers, including headers.
                    command += ["--udp-payload-size", "2048"]
                if self.suite == "typescript" and transport == "tcp":
                    command.append("--rewrite")
                result = self.compose(*command, timeout=90)
                print(f"{self.name}: {result.stdout.strip()}", flush=True)
            if self.suite == "typescript":
                self.compose(
                    "exec", "-T", "echo", "python", "/tests/traffic.py", "reject"
                )
                # A rejected request or throwing handler must not stop the daemon.
                self.compose(
                    "exec",
                    "-T",
                    "echo",
                    "python",
                    "/tests/traffic.py",
                    "tcp",
                    "--rewrite",
                )
            if self.suite == "nested":
                peer_logs = self.compose("logs", "--no-color", "peer").stdout
                for connection in ("connection", "packet connection"):
                    for port in (9000, 9001):
                        expected = (
                            f"inbound/socks[0]: inbound {connection} to {target}:{port}"
                        )
                        if expected not in peer_logs:
                            raise AssertionError(
                                f"nested SOCKS hop was not used: {expected}"
                            )
            self.compose("stop", "-t", "8", "entry")
            # Exercise actual CLI signal handling and successful process exit.
            for service in ("kotoconn", "gateway") if self.nested else ("kotoconn",):
                self.compose("stop", "-t", "8", service)
                logs = self.compose(
                    "logs", "--no-color", "--no-log-prefix", service
                ).stdout
                if not has_event(logs.splitlines(), "daemon_stopped"):
                    raise AssertionError(f"{service} did not shut down cleanly")
                container = self.compose(
                    "ps", "--all", "--quiet", service
                ).stdout.strip()
                inspect = subprocess.run(
                    self.engine
                    + ["inspect", "--format", "{{.State.ExitCode}}", container],
                    text=True,
                    capture_output=True,
                    check=True,
                    timeout=15,
                )
                if inspect.stdout.strip() != "0":
                    raise AssertionError(f"{service} exit code: {inspect.stdout}")
            if self.suite == "typescript":
                for index, (source, expected) in enumerate(
                    (
                        (
                            "throw new Error('e2e startup failure');",
                            "e2e startup failure",
                        ),
                        ("import './missing.ts';", "missing.ts"),
                    )
                ):
                    (self.directory / "kotoconn" / f"failure{index}.ts").write_text(
                        source
                    )
                    result = self.compose(
                        "run",
                        "--rm",
                        "--no-deps",
                        "kotoconn",
                        "run",
                        "--config",
                        f"/config/failure{index}.ts",
                        check=False,
                        timeout=30,
                    )
                    if result.returncode == 0 or expected not in result.stdout:
                        raise AssertionError(
                            f"startup error not propagated: {result.stdout}"
                        )
            print(f"PASS {self.name}", flush=True)
        finally:
            try:
                logs = self.compose("logs", "--no-color", check=False).stdout
                (self.directory / "containers.log").write_text(logs)
            finally:
                self.compose("down", "--volumes", "--remove-orphans", timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suites", nargs="*", choices=SUITES)
    parser.add_argument("--image", default="kotoconn-e2e:local")
    parser.add_argument("--anytls-image", default="kotoconn-anytls-interop:local")
    parser.add_argument(
        "--compose",
        default="docker compose",
        help="Compose command, e.g. docker-compose",
    )
    parser.add_argument(
        "--engine",
        default="docker",
        help="Container engine command",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=os.cpu_count() or 1,
        help="Maximum concurrent scenarios, defaults to CPU count or 1 if unknown",
    )
    parser.add_argument("--output", type=Path, default=ROOT.parent / "target" / "e2e")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if len(set(args.suites)) != len(args.suites):
        parser.error("specify each suite only once")
    args.run_id = uuid.uuid4().hex[:12]
    args.output = args.output.resolve() / args.run_id
    print(f"Artifacts: {args.output}", flush=True)

    def interrupted(signum: int, frame: FrameType | None):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    scenarios = [
        anytls.Scenario(args, direction)
        if suite == "anytls"
        else Scenario(args, suite, direction)
        for suite in (args.suites or SUITES)
        for direction in (("client", "server") if suite in PROTOCOLS else ("both",))
    ]
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(scenario.run): scenario.name for scenario in scenarios}
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as error:
                LOGGER.exception("Scenario %s failed", futures[future])
                failures.append(futures[future])
                print(f"FAIL {futures[future]}: {error}", flush=True)
    if failures:
        raise SystemExit(f"Failed: {', '.join(failures)}; artifacts: {args.output}")


if __name__ == "__main__":
    main()
