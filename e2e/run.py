"""Run isolated protocol scenarios using only Python's standard library."""

import argparse
import concurrent.futures
import json
import logging
import os
import shlex
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anytls
import hysteria2
from lifecycle import has_event

if TYPE_CHECKING:
    from types import FrameType

LOGGER = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
POLICY_DIR = ROOT / "policy"
KEY = "AAECAwQFBgcICQoLDA0ODw=="
NAIVE_AUTH = {"username": "user", "password": "naive-test-password"}


@dataclass(frozen=True)
class ProtocolSpec:
    # HTTP CONNECT (used by http and naive) has no UDP support.
    udp: bool = True
    # Official Hysteria uses 4 KiB UDP buffers, including headers.
    udp_payload_size: int | None = None


PROTOCOL_SPECS: dict[str, ProtocolSpec] = {
    "http": ProtocolSpec(udp=False),
    "socks5": ProtocolSpec(),
    "shadowsocks2022": ProtocolSpec(),
    "naive": ProtocolSpec(udp=False),
    "hysteria2": ProtocolSpec(udp_payload_size=2048),
}


@dataclass(frozen=True)
class SuiteSpec:
    kind: str
    directions: tuple[str, ...] = ("client", "server")
    nested_gateway_kind: str | None = None
    quic: bool = False
    obfuscated: bool = False
    rewrite: bool = False

    @property
    def protocol(self) -> ProtocolSpec:
        return PROTOCOL_SPECS[self.kind]

    @property
    def nested(self) -> bool:
        return self.nested_gateway_kind is not None

    @property
    def hysteria(self) -> bool:
        return self.kind == "hysteria2"

    @property
    def naive_tls(self) -> bool:
        return self.kind == "naive"


SUITE_SPECS: dict[str, SuiteSpec] = {
    "http": SuiteSpec(kind="http"),
    "socks5": SuiteSpec(kind="socks5"),
    "shadowsocks2022": SuiteSpec(kind="shadowsocks2022"),
    "naive": SuiteSpec(kind="naive"),
    "hysteria2": SuiteSpec(kind="hysteria2"),
    "hysteria2-salamander": SuiteSpec(kind="hysteria2", obfuscated=True),
    "naive-nested": SuiteSpec(
        kind="naive", directions=("both",), nested_gateway_kind="socks5"
    ),
    "naive-quic": SuiteSpec(
        kind="naive", directions=("both",), nested_gateway_kind="socks5", quic=True
    ),
    "nested": SuiteSpec(
        kind="socks5", directions=("both",), nested_gateway_kind="shadowsocks2022"
    ),
    "typescript": SuiteSpec(kind="socks5", directions=("both",), rewrite=True),
}

SUITES = (*SUITE_SPECS, "anytls")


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
            result.update(NAIVE_AUTH)
            result["tls"]["server_name"] = "proxy.test"
        else:
            result["users"] = [dict(NAIVE_AUTH)]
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


def protocol_options(
    kind: str,
    *,
    outbound: bool,
    naive: dict[str, str] | None = None,
    quic: bool = False,
    obfuscated: bool = False,
) -> dict[str, Any]:
    if kind == "shadowsocks2022":
        return {"password": KEY}
    if kind == "hysteria2":
        return hysteria2.policy_options(outbound=outbound, obfuscated=obfuscated)
    if kind == "naive" and naive is not None:
        if outbound:
            return {
                **NAIVE_AUTH,
                "tls": {
                    "serverName": "proxy.test",
                    "certificate": naive["certificate"],
                },
                "quic": quic,
            }
        return {
            **NAIVE_AUTH,
            "tls": {
                "certificate": naive["certificate"],
                "privateKey": naive["private_key"],
            },
        }
    return {}


def write_policy(
    directory: Path,
    inbound: str,
    chain: list[tuple[str, str] | tuple[str, str, int]],
    *,
    rewrite: bool = False,
    naive: dict[str, str] | None = None,
    quic: bool = False,
    obfuscated: bool = False,
):
    directory.mkdir(parents=True, exist_ok=True)
    hops: list[dict[str, Any]] = []
    for hop in chain:
        kind, server = hop[:2]
        port = hop[2] if len(hop) == 3 else 1080
        if kind == "direct":
            hops.append({"kind": "direct"})
        else:
            hops.append(
                {
                    "kind": kind,
                    "server": server,
                    "port": port,
                    **protocol_options(
                        kind,
                        outbound=True,
                        naive=naive,
                        quic=quic,
                        obfuscated=obfuscated,
                    ),
                }
            )
    config = {
        "inbound": {
            "kind": inbound,
            **protocol_options(
                inbound,
                outbound=False,
                naive=naive,
                quic=quic,
                obfuscated=obfuscated,
            ),
        },
        "chain": hops,
        "rewrite": rewrite,
    }
    (directory / "policy.json").write_text(json.dumps(config, indent=2))
    for name in ("main.ts", "routing.ts"):
        shutil.copy2(POLICY_DIR / name, directory / name)


class Scenario:
    def __init__(self, args: argparse.Namespace, suite: str, direction: str):
        self.suite, self.direction = suite, direction
        self.spec = SUITE_SPECS[suite]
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
        if self.spec.hysteria:
            self.command += ["-f", str(hysteria2.override(self.directory, direction))]
        if self.spec.nested:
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
            if self.spec.hysteria and service == (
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

    def generate_naive_tls(self) -> dict[str, str]:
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
        return {
            "certificate": (self.directory / "cert.pem").read_text(),
            "private_key": (self.directory / "key.pem").read_text(),
        }

    def configure(self, target: str):
        naive = self.generate_naive_tls() if self.spec.naive_tls else None
        if self.spec.hysteria:
            hysteria2.configure(self.directory, target, self.spec.obfuscated)

        kind = self.spec.kind
        inbound = kind if self.direction == "server" else "socks5"
        chain: list[tuple[str, str] | tuple[str, str, int]]
        if self.spec.nested_gateway_kind is not None:
            gateway_kind = self.spec.nested_gateway_kind
            chain = [(gateway_kind, "gateway"), (kind, "127.0.0.1", 1081)]
            write_policy(self.directory / "gateway", gateway_kind, [("direct", "")])
        elif self.direction == "server" or self.spec.rewrite:
            chain = [("direct", "")]
        else:
            chain = [(kind, "peer")]

        write_policy(
            self.directory / "kotoconn",
            inbound,
            chain,
            rewrite=self.spec.rewrite,
            naive=naive,
            quic=self.spec.quic,
            obfuscated=self.spec.obfuscated,
        )
        if self.spec.hysteria and self.direction == "server":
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
                for index in range(4 if self.spec.rewrite else 2)
            ],
            sing_protocol(inbound, "kotoconn"),
        )
        (self.directory / "entry.json").write_text(json.dumps(entry, indent=2))
        if self.spec.hysteria:
            return
        peer_inbound = sing_protocol(kind)
        if self.spec.nested:
            # Only the gateway can reach this loopback listener. Ignoring the
            # configured lower carrier must fail instead of silently going direct.
            peer_inbound.update(listen="127.0.0.1", listen_port=1081)
        if self.spec.quic:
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
                (["gateway"] if self.spec.nested else [])
                + (["peer"] if self.direction == "client" or self.spec.nested else [])
                + ["kotoconn", "entry"]
            )
            for service in services:
                self.compose("up", "-d", service)
                self.ready(service)
            egress = (
                "gateway"
                if self.spec.nested
                else "peer"
                if self.direction == "client"
                else "kotoconn"
            )
            for transport in ("tcp", "udp"):
                if transport == "udp" and not self.spec.protocol.udp:
                    continue
                command = [
                    "exec",
                    "-T",
                    "echo",
                    "python",
                    "/tests/traffic.py",
                    transport,
                    "--egress",
                    egress,
                ]
                if (
                    self.spec.protocol.udp_payload_size is not None
                    and transport == "udp"
                ):
                    command += [
                        "--udp-payload-size",
                        str(self.spec.protocol.udp_payload_size),
                    ]
                if self.spec.rewrite and transport == "tcp":
                    command.append("--rewrite")
                result = self.compose(*command, timeout=90)
                print(f"{self.name}: {result.stdout.strip()}", flush=True)
            if self.spec.rewrite:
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
            for service in (
                ("kotoconn", "gateway") if self.spec.nested else ("kotoconn",)
            ):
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
            if self.spec.rewrite:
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
        for direction in (
            ("client", "server") if suite == "anytls" else SUITE_SPECS[suite].directions
        )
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
