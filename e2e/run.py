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
from typing import TYPE_CHECKING, Any, override

import anytls
import hysteria2
from lifecycle import Cancellation, CancelledError, has_event

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

LOGGER = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
POLICY_DIR = ROOT / "policy"
KEY = "AAECAwQFBgcICQoLDA0ODw=="
NAIVE_AUTH = {"username": "user", "password": "naive-test-password"}
ANYTLS_PASSWORD = "anytls-test-password"


@dataclass(frozen=True)
class TlsMaterial:
    ca_certificate: str
    certificate: str
    private_key: str


@dataclass(frozen=True)
class SuiteSpec:
    kind: str
    directions: tuple[str, ...] = ("client", "server")
    nested_gateway_kind: str | None = None
    quic: bool = False
    peer_network: str | None = None
    obfuscated: bool = False
    rewrite: bool = False
    verify_peer_logs: Callable[[str, str], None] | None = None

    @property
    def protocol(self) -> Protocol:
        return PROTOCOLS[self.kind]

    @property
    def nested(self) -> bool:
        return self.nested_gateway_kind is not None


def sing_config(
    inbounds: list[dict[str, Any]], outbound: dict[str, Any]
) -> dict[str, Any]:
    return {
        "log": {"level": "info"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": inbounds,
        # sing-box disables UDP fragmentation by default on outbound sockets.
        "outbounds": [dict(outbound, tag="out", udp_fragment=True)],
        "route": {"final": "out", "default_domain_resolver": "local"},
    }


def write_sing_entry(
    directory: Path, target: str, inbound_kind: str, *, rewrite: bool
) -> None:
    entry = sing_config(
        [
            {
                "type": "direct",
                "listen": "0.0.0.0",
                "listen_port": 10080 + index,
                "override_address": target,
                "override_port": 9000 + index,
            }
            for index in range(4 if rewrite else 2)
        ],
        PROTOCOLS[inbound_kind].sing_outbound("kotoconn"),
    )
    (directory / "entry.json").write_text(json.dumps(entry, indent=2))


class Protocol:
    """Protocol-specific configuration, Compose overrides, and readiness hooks."""

    udp: bool = True
    udp_payload_size: int | None = None
    needs_tls_cert: bool = False

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def compose_args(self, directory: Path, direction: str) -> list[str]:
        return []

    def policy_options(
        self,
        *,
        outbound: bool,
        tls: TlsMaterial | None,
        suite: SuiteSpec,
    ) -> dict[str, Any]:
        return {}

    def sing_inbound(self) -> dict[str, Any]:
        config: dict[str, Any] = {
            "type": self.kind,
            "listen": "0.0.0.0",
            "listen_port": 1080,
        }
        if self.udp:
            # Replies include 8 KiB datagrams, larger than a Docker bridge MTU.
            config["udp_fragment"] = True
        return config

    def sing_outbound(self, server: str) -> dict[str, Any]:
        return {"type": self.kind, "server": server, "server_port": 1080}

    def configure_fixtures(
        self,
        directory: Path,
        target: str,
        direction: str,
        suite: SuiteSpec,
        inbound: str,
    ) -> None:
        write_sing_entry(directory, target, inbound, rewrite=suite.rewrite)
        peer_inbound = self.sing_inbound()
        if suite.nested:
            # Only the gateway can reach this loopback listener. Ignoring the
            # configured lower carrier must fail instead of silently going direct.
            peer_inbound.update(listen="127.0.0.1", listen_port=1081)
        if suite.peer_network is not None:
            # Restricting the listener network makes an unintended fallback fail.
            peer_inbound["network"] = suite.peer_network
        peer = sing_config([peer_inbound], {"type": "direct"})
        (directory / "peer.json").write_text(json.dumps(peer, indent=2))

    def is_ready(self, service: str, logs: str, direction: str) -> bool:
        if service == "echo":
            return "Echo ready" in logs
        if service in ("kotoconn", "gateway"):
            return has_event(logs.splitlines(), "daemon_ready")
        return "sing-box started" in logs


class HttpProtocol(Protocol):
    udp = False

    def __init__(self) -> None:
        super().__init__("http")


class Socks5Protocol(Protocol):
    def __init__(self) -> None:
        super().__init__("socks5")

    @override
    def sing_inbound(self) -> dict[str, Any]:
        config = super().sing_inbound()
        config["type"] = "socks"
        return config

    @override
    def sing_outbound(self, server: str) -> dict[str, Any]:
        config = super().sing_outbound(server)
        config["type"] = "socks"
        config["version"] = "5"
        return config


class Shadowsocks2022Protocol(Protocol):
    def __init__(self) -> None:
        super().__init__("shadowsocks2022")

    @override
    def policy_options(
        self,
        *,
        outbound: bool,
        tls: TlsMaterial | None,
        suite: SuiteSpec,
    ) -> dict[str, Any]:
        return {"password": KEY}

    @override
    def sing_inbound(self) -> dict[str, Any]:
        config = super().sing_inbound()
        config.update(
            type="shadowsocks", method="2022-blake3-aes-128-gcm", password=KEY
        )
        return config

    @override
    def sing_outbound(self, server: str) -> dict[str, Any]:
        config = super().sing_outbound(server)
        config.update(
            type="shadowsocks", method="2022-blake3-aes-128-gcm", password=KEY
        )
        return config


class NaiveProtocol(Protocol):
    udp = False
    needs_tls_cert = True

    def __init__(self) -> None:
        super().__init__("naive")

    @override
    def policy_options(
        self,
        *,
        outbound: bool,
        tls: TlsMaterial | None,
        suite: SuiteSpec,
    ) -> dict[str, Any]:
        assert tls is not None
        if outbound:
            return {
                **NAIVE_AUTH,
                "tls": {
                    "serverName": "proxy.test",
                    "certificate": tls.ca_certificate,
                },
                "quic": suite.quic,
            }
        return {
            **NAIVE_AUTH,
            "tls": {
                "certificate": tls.certificate,
                "privateKey": tls.private_key,
            },
        }

    @override
    def sing_inbound(self) -> dict[str, Any]:
        config = super().sing_inbound()
        config["users"] = [dict(NAIVE_AUTH)]
        config["tls"] = {
            "enabled": True,
            "certificate_path": "/config/cert.pem",
            "key_path": "/config/key.pem",
        }
        return config

    @override
    def sing_outbound(self, server: str) -> dict[str, Any]:
        config = super().sing_outbound(server)
        config.update(NAIVE_AUTH)
        config["tls"] = {
            "enabled": True,
            "server_name": "proxy.test",
            "certificate_path": "/config/ca.pem",
        }
        return config


class AnyTlsProtocol(Protocol):
    needs_tls_cert = True

    def __init__(self) -> None:
        super().__init__("anytls")

    @override
    def policy_options(
        self,
        *,
        outbound: bool,
        tls: TlsMaterial | None,
        suite: SuiteSpec,
    ) -> dict[str, Any]:
        assert tls is not None
        if outbound:
            return {
                "password": ANYTLS_PASSWORD,
                "tls": {
                    "serverName": "proxy.test",
                    "certificate": tls.ca_certificate,
                },
            }
        return {
            "password": ANYTLS_PASSWORD,
            "tls": {
                "certificate": tls.certificate,
                "privateKey": tls.private_key,
            },
        }

    @override
    def sing_inbound(self) -> dict[str, Any]:
        config = super().sing_inbound()
        config["users"] = [{"name": "user", "password": ANYTLS_PASSWORD}]
        config["tls"] = {
            "enabled": True,
            "certificate_path": "/config/cert.pem",
            "key_path": "/config/key.pem",
        }
        return config

    @override
    def sing_outbound(self, server: str) -> dict[str, Any]:
        config = super().sing_outbound(server)
        config["password"] = ANYTLS_PASSWORD
        config["tls"] = {
            "enabled": True,
            "server_name": "proxy.test",
            "certificate_path": "/config/ca.pem",
        }
        return config


class Hysteria2Protocol(Protocol):
    # Official Hysteria uses 4 KiB UDP buffers, including headers.
    udp_payload_size = 2048

    def __init__(self) -> None:
        super().__init__("hysteria2")

    @override
    def compose_args(self, directory: Path, direction: str) -> list[str]:
        return ["-f", str(hysteria2.override(directory, direction))]

    @override
    def policy_options(
        self,
        *,
        outbound: bool,
        tls: TlsMaterial | None,
        suite: SuiteSpec,
    ) -> dict[str, Any]:
        return hysteria2.policy_options(outbound=outbound, obfuscated=suite.obfuscated)

    @override
    def configure_fixtures(
        self,
        directory: Path,
        target: str,
        direction: str,
        suite: SuiteSpec,
        inbound: str,
    ) -> None:
        hysteria2.configure(directory, target, suite.obfuscated)
        if direction == "client":
            write_sing_entry(directory, target, inbound, rewrite=suite.rewrite)

    @override
    def is_ready(self, service: str, logs: str, direction: str) -> bool:
        peer_service = "peer" if direction == "client" else "entry"
        if service == peer_service:
            return hysteria2.ready(logs, direction)
        return super().is_ready(service, logs, direction)


PROTOCOLS: dict[str, Protocol] = {
    "http": HttpProtocol(),
    "socks5": Socks5Protocol(),
    "shadowsocks2022": Shadowsocks2022Protocol(),
    "naive": NaiveProtocol(),
    "anytls": AnyTlsProtocol(),
    "hysteria2": Hysteria2Protocol(),
}


def verify_nested_socks_hop(peer_logs: str, target: str) -> None:
    for connection in ("connection", "packet connection"):
        for port in (9000, 9001):
            expected = f"inbound/socks[0]: inbound {connection} to {target}:{port}"
            if expected not in peer_logs:
                raise AssertionError(f"nested SOCKS hop was not used: {expected}")


SUITE_SPECS: dict[str, SuiteSpec] = {
    "http": SuiteSpec(kind="http"),
    "socks5": SuiteSpec(kind="socks5"),
    "shadowsocks2022": SuiteSpec(kind="shadowsocks2022"),
    "naive": SuiteSpec(kind="naive"),
    "anytls-daemon": SuiteSpec(kind="anytls"),
    "hysteria2": SuiteSpec(kind="hysteria2"),
    "hysteria2-salamander": SuiteSpec(kind="hysteria2", obfuscated=True),
    "naive-nested": SuiteSpec(
        kind="naive", directions=("both",), nested_gateway_kind="socks5"
    ),
    "naive-quic": SuiteSpec(
        kind="naive",
        directions=("both",),
        nested_gateway_kind="socks5",
        quic=True,
        peer_network="udp",
    ),
    "nested": SuiteSpec(
        kind="socks5",
        directions=("both",),
        nested_gateway_kind="shadowsocks2022",
        verify_peer_logs=verify_nested_socks_hop,
    ),
    "typescript": SuiteSpec(kind="socks5", directions=("both",), rewrite=True),
}

SUITES = (*SUITE_SPECS, "anytls")


def write_policy(
    directory: Path,
    inbound: str,
    chain: list[tuple[str, str] | tuple[str, str, int]],
    *,
    suite: SuiteSpec,
    tls: TlsMaterial | None = None,
) -> None:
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
                    **PROTOCOLS[kind].policy_options(
                        outbound=True, tls=tls, suite=suite
                    ),
                }
            )
    config = {
        "inbound": {
            "kind": inbound,
            **PROTOCOLS[inbound].policy_options(outbound=False, tls=tls, suite=suite),
        },
        "chain": hops,
        "rewrite": suite.rewrite,
    }
    (directory / "policy.json").write_text(json.dumps(config, indent=2))
    for name in ("main.ts", "routing.ts"):
        shutil.copy2(POLICY_DIR / name, directory / name)


class Scenario:
    def __init__(
        self,
        args: argparse.Namespace,
        suite: str,
        direction: str,
        cancellation: Cancellation | None = None,
    ):
        self.suite, self.direction = suite, direction
        self.spec = SUITE_SPECS[suite]
        self.protocol = self.spec.protocol
        self.engine = shlex.split(args.engine)
        self.name = f"{suite}-{direction}"
        self.project = f"koto-{args.run_id}-{self.name}"
        self.directory = args.output / self.name
        self.directory.mkdir(parents=True)
        self.cancellation = cancellation or Cancellation()
        self.env = dict(
            os.environ,
            CASE_DIR=str(self.directory),
            KOTOCONN_IMAGE=args.image,
            KOTOCONN_RUNTIME_IMAGE=args.runtime_image,
        )
        metadata = {
            "scenario": self.name,
            "suite": self.suite,
            "direction": self.direction,
            "compose_project": self.project,
            "image": args.image,
            "runtime_image": args.runtime_image,
        }
        (self.directory / "scenario.json").write_text(
            json.dumps(metadata, indent=2) + "\n"
        )
        self.command = shlex.split(args.compose) + [
            "-p",
            self.project,
            "-f",
            str(ROOT / "compose.yaml"),
        ]
        self.command += self.protocol.compose_args(self.directory, direction)
        if self.spec.nested:
            override = self.directory / "compose.json"
            override.write_text(
                json.dumps({"services": {"peer": {"network_mode": "service:gateway"}}})
            )
            self.command += ["-f", str(override), "--profile", "nested"]

    def _log(self, line: str) -> None:
        with (self.directory / "runner.log").open("a") as log:
            log.write(line)

    def compose(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 120,
        log_output: bool = True,
        allow_cancelled: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        result = self.cancellation.run(
            self.command + list(args),
            env=self.env,
            timeout=timeout,
            allow_cancelled=allow_cancelled,
        )
        if log_output or result.returncode:
            self._log(f"$ {' '.join(args)}\n{result.stdout}\n")
        if check and result.returncode:
            raise RuntimeError(
                f"{self.name}: {' '.join(args)} failed:\n{result.stdout}"
            )
        return result

    def ready(self, service: str) -> None:
        self._log(f"# waiting for {service}\n")
        deadline = time.monotonic() + 45
        last_logs = ""
        while time.monotonic() < deadline:
            if self.cancellation.requested:
                raise CancelledError("interrupted")
            last_logs = self.compose(
                "logs", "--no-color", "--no-log-prefix", service, log_output=False
            ).stdout
            if self.protocol.is_ready(service, last_logs, self.direction):
                self._log(f"# ready: {service}\n")
                return
            status = self.compose(
                "ps", "--all", "--format", "json", service, log_output=False
            ).stdout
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
                self._log(f"# {service} exited before readiness:\n{last_logs}\n")
                raise RuntimeError(
                    f"{self.name}: {service} exited before readiness:\n{last_logs}"
                )
            # Poll external state; readiness is established by the startup event.
            if self.cancellation.event.wait(0.25):
                raise CancelledError("interrupted")
        self._log(f"# {service} timed out waiting for readiness:\n{last_logs}\n")
        raise TimeoutError(f"{self.name}: {service} did not become ready")

    def generate_tls(self) -> TlsMaterial:
        # Generate a test CA and a CA-signed end-entity certificate so strict
        # verifiers such as rustls-webpki accept the server leaf (CA:FALSE)
        # while trusting the separate CA anchor (CA:TRUE).
        script = (
            "set -eu\n"
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256"
            " -noenc -days 1 -subj /CN=kotoconn-e2e-ca"
            " -addext basicConstraints=critical,CA:TRUE"
            " -addext keyUsage=critical,keyCertSign,cRLSign"
            " -out /tmp/ca.pem -keyout /tmp/ca.key 2>/dev/null\n"
            "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256"
            " -noenc -subj /CN=proxy.test"
            " -out /tmp/leaf.csr -keyout /tmp/key.pem 2>/dev/null\n"
            "printf '%s\\n'"
            " 'basicConstraints=critical,CA:FALSE'"
            " 'keyUsage=critical,digitalSignature'"
            " 'extendedKeyUsage=serverAuth'"
            " 'subjectAltName=DNS:proxy.test'"
            " > /tmp/leaf.ext\n"
            "openssl x509 -req -in /tmp/leaf.csr"
            " -CA /tmp/ca.pem -CAkey /tmp/ca.key -CAcreateserial"
            " -days 1 -extfile /tmp/leaf.ext -out /tmp/cert.pem 2>/dev/null\n"
            "python3 -c 'import json; from pathlib import Path; "
            'print(json.dumps({n: Path("/tmp/" + n).read_text() '
            'for n in ("ca.pem", "cert.pem", "key.pem")}))\'\n'
        )
        raw = self.compose("exec", "-T", "echo", "sh", "-c", script, log_output=False)
        material: dict[str, str] = json.loads(raw.stdout)
        for name, value in material.items():
            (self.directory / name).write_text(value)
        return TlsMaterial(
            ca_certificate=material["ca.pem"],
            certificate=material["cert.pem"],
            private_key=material["key.pem"],
        )

    def configure(self, target: str) -> None:
        tls = self.generate_tls() if self.protocol.needs_tls_cert else None
        kind = self.spec.kind
        inbound = kind if self.direction == "server" else "socks5"
        chain: list[tuple[str, str] | tuple[str, str, int]]
        if self.spec.nested_gateway_kind is not None:
            gateway_kind = self.spec.nested_gateway_kind
            chain = [(gateway_kind, "gateway"), (kind, "127.0.0.1", 1081)]
            write_policy(
                self.directory / "gateway",
                gateway_kind,
                [("direct", "")],
                suite=self.spec,
            )
        elif self.direction == "server" or self.spec.rewrite:
            chain = [("direct", "")]
        else:
            chain = [(kind, "peer")]

        write_policy(
            self.directory / "kotoconn",
            inbound,
            chain,
            suite=self.spec,
            tls=tls,
        )
        self.protocol.configure_fixtures(
            self.directory, target, self.direction, self.spec, inbound
        )

    def run(self) -> None:
        print(f"START {self.name}", flush=True)
        try:
            self.compose("up", "-d", "echo")
            self.ready("echo")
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
                if transport == "udp" and not self.protocol.udp:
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
                if self.protocol.udp_payload_size is not None and transport == "udp":
                    command += [
                        "--udp-payload-size",
                        str(self.protocol.udp_payload_size),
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
            if self.spec.verify_peer_logs is not None:
                peer_logs = self.compose("logs", "--no-color", "peer").stdout
                self.spec.verify_peer_logs(peer_logs, target)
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
                inspect = self.cancellation.run(
                    self.engine
                    + ["inspect", "--format", "{{.State.ExitCode}}", container],
                    timeout=15,
                )
                if inspect.returncode:
                    raise RuntimeError(
                        f"{self.name}: inspect {service} failed:\n{inspect.stdout}"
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
                logs = self.compose(
                    "logs",
                    "--no-color",
                    check=False,
                    timeout=15,
                    log_output=False,
                    allow_cancelled=True,
                ).stdout
                (self.directory / "containers.log").write_text(logs)
            finally:
                try:
                    self.compose(
                        "down",
                        "--volumes",
                        "--remove-orphans",
                        check=False,
                        timeout=60,
                        allow_cancelled=True,
                    )
                except subprocess.TimeoutExpired as error:
                    self._log(f"# compose down timed out: {error}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suites", nargs="*", choices=SUITES)
    parser.add_argument("--image", default="kotoconn-e2e:local")
    parser.add_argument("--runtime-image", default="kotoconn-tun:local")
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
        default=min(os.cpu_count() or 1, 6),
        help="Maximum concurrent scenarios, defaults to min(CPU count, 6)",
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

    cancellation = Cancellation()
    interrupted_signal: int | None = None

    def interrupted(signum: int, _frame: FrameType | None) -> None:
        nonlocal interrupted_signal
        interrupted_signal = signum
        raise KeyboardInterrupt(f"signal {signum}")

    previous_sigterm = signal.signal(signal.SIGTERM, interrupted)
    scenarios = [
        anytls.Scenario(args, direction, cancellation)
        if suite == "anytls"
        else Scenario(args, suite, direction, cancellation)
        for suite in (args.suites or SUITES)
        for direction in (
            ("client", "server") if suite == "anytls" else SUITE_SPECS[suite].directions
        )
    ]
    failures: list[str] = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs)
    try:
        futures = {pool.submit(scenario.run): scenario.name for scenario in scenarios}
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except CancelledError:
                continue
            except Exception as error:
                LOGGER.exception("Scenario %s failed", futures[future])
                failures.append(futures[future])
                print(f"FAIL {futures[future]}: {error}", flush=True)
    except KeyboardInterrupt:
        cancellation.terminate_all()
        pool.shutdown(wait=True, cancel_futures=True)
        code = 128 + interrupted_signal if interrupted_signal is not None else 130
        raise SystemExit(code) from None
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        pool.shutdown(wait=True)
    if failures:
        raise SystemExit(f"Failed: {', '.join(failures)}; artifacts: {args.output}")


if __name__ == "__main__":
    main()
