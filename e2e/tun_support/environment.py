"""Run TUN workloads inside disposable Docker containers with no host network or bus."""

import argparse
import hashlib
import itertools
import json
import os
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from types import FrameType

    from e2e.tun_support.packets import Injector
    from e2e.tun_support.spec import TrafficSpec

ROOT = Path(__file__).resolve().parents[2]
TUN_POLICY = ROOT / "e2e/policy/tun.ts"
NAME = "ktest0"
CLIENT = ("192.0.2.2", "fd00::2")
REMOTE = ("198.18.0.1", "2001:db8::1")
SERVER_PORTS = range(12000, 20000)
PORTS = itertools.count(SERVER_PORTS.start)


def isolated():
    parent = os.environ.get("KOTOCONN_TUN_PARENT_NETNS")
    container = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
    if (
        not container
        or os.environ.get("KOTOCONN_TUN_CONTAINER") != "1"
        or not parent
        or str(Path("/proc/self/ns/net").readlink()) == parent
        or Path("/run/dbus/system_bus_socket").exists()
    ):
        raise RuntimeError(
            "TUN workloads require the Docker launcher, "
            "a private network, and no host D-Bus"
        )


def command(*argv: str, check: bool = True):
    return subprocess.run(argv, check=check, text=True, capture_output=True, timeout=15)


def ip(*argv: str):
    isolated()
    return command("ip", *argv).stdout


def staged_binary_mounts(
    binary: Path, target: str, *, include_libraries: bool = True
) -> list[str]:
    """Build read-only Docker bind-mount flags for a binary and its staged libraries."""
    resolved = binary.resolve(strict=True)
    mounts = ["--mount", f"type=bind,source={resolved},target={target},readonly"]
    if include_libraries:
        target_path = Path(target)
        for native in sorted(resolved.parent.glob("lib*.so*")):
            mounts += [
                "--mount",
                f"type=bind,source={native},target={target_path.with_name(native.name)},readonly",
            ]
    return mounts


def enter(
    args: argparse.Namespace,
    script: Path,
    category: str,
    *,
    sysctls: dict[str, str] | None = None,
):
    """Start one container per run; only its unique artifact directory is writable."""
    if args.inside:
        isolated()
        # Keep nested artifacts writable by the directory's inherited group.
        os.umask(0o002)
        return False
    base = (args.output or ROOT / "target" / category).resolve()
    base.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="tun-", dir=base))
    # Rootful Docker's UID 0 differs from the host runner. Grant the directory's
    # group write access and inherit that group for files created by either side.
    directory.chmod(0o2770)
    image = command(
        "docker", "image", "inspect", args.container_image, "--format", "{{.Id}}"
    )
    metadata = {
        "image": args.container_image,
        "image_id": image.stdout.strip(),
        "engine": command("docker", "--version").stdout.strip(),
        "source_commit": command(
            "git", "-C", str(ROOT), "rev-parse", "HEAD"
        ).stdout.strip(),
        "source_status": command(
            "git", "-C", str(ROOT), "status", "--porcelain"
        ).stdout,
        "smoltcp": command(
            "git", "-C", str(ROOT), "submodule", "status"
        ).stdout.strip(),
    }
    cidfile = directory / "container.cid"
    container_name = f"kotoconn-{directory.name}-{os.getpid()}"
    argv = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--network",
        "none",
        "--read-only",
        "--name",
        container_name,
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_ADMIN",
        "--cap-add",
        "NET_RAW",
        "--group-add",
        str(directory.stat().st_gid),
        "--device",
        "/dev/net/tun",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev",
        "--cidfile",
        str(cidfile),
        "--env",
        "KOTOCONN_TUN_CONTAINER=1",
        "--env",
        f"KOTOCONN_TUN_PARENT_NETNS={Path('/proc/self/ns/net').readlink()!s}",
        "--mount",
        f"type=bind,source={ROOT},target=/workspace,readonly",
        "--mount",
        f"type=bind,source={directory},target=/artifacts",
    ]
    settings = {
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.default.rp_filter": "0",
        "net.ipv4.conf.all.accept_local": "1",
        "net.ipv4.conf.default.accept_local": "1",
        "net.ipv4.tcp_tw_reuse": "1",
        "net.ipv4.ip_local_port_range": f"{SERVER_PORTS.stop} 65535",
        "net.ipv4.ip_local_reserved_ports": "22222-22224",
        **(sysctls or {}),
    }
    for name, value in settings.items():
        argv += ["--sysctl", f"{name}={value}"]
    # Preserve an explicit generator affinity while leaving daemon affinity
    # independently selectable inside the same container CPU allowance.
    generator_cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))))
    overrides: list[str] = []
    for option in ("binary", "traffic_binary", "sing_box"):
        binary = getattr(args, option, None)
        if binary is None:
            continue
        target = f"/inputs/{option}"
        argv += staged_binary_mounts(
            binary, target, include_libraries=option == "binary"
        )
        overrides += ["--" + option.replace("_", "-"), target]
    argv += [
        "--entrypoint",
        "taskset",
        args.container_image,
        "-c",
        generator_cpus,
        "python3",
        str(Path("/workspace") / script.relative_to(ROOT)),
        *sys.argv[1:],
        *overrides,
        "--inside",
        "--output",
        "/artifacts",
    ]
    metadata.update(command=argv, sysctls=settings)
    (directory / "container.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"Artifacts: {directory}", flush=True)
    child = subprocess.Popen(argv, start_new_session=True)

    def interrupted(_signal: int, _frame: FrameType | None):
        raise KeyboardInterrupt

    # SIGTERM must run the same child cleanup as Ctrl-C, including in CI.
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        code = child.wait()
    finally:
        signal.signal(signal.SIGTERM, previous)
        # Stop the launcher before cleanup so cancellation during startup cannot
        # leave it creating a container after we checked for its cidfile.
        if child.poll() is None:
            child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
        # The unique name also identifies a container cancelled before its ID
        # was written. Never search by image or target another run's container.
        command("docker", "rm", "--force", container_name, check=False)
    if code:
        raise SystemExit(code)
    return True


def configure_network():
    isolated()
    ip("link", "set", "lo", "up")
    for index, family in enumerate(("-4", "-6")):
        for address in (CLIENT[index], REMOTE[index]):
            ip(
                family,
                "addr",
                "add",
                address + ("/32" if index == 0 else "/128"),
                "dev",
                "lo",
                *([] if index == 0 else ["nodad"]),
            )
        ip(family, "rule", "add", "priority", "1000", "lookup", "local")
        ip(family, "rule", "del", "priority", "0")
        # Source rules retain the proxy route for kernel-generated TIME_WAIT ACKs.
        ip(
            family,
            "rule",
            "add",
            "priority",
            "100",
            "from",
            CLIENT[index],
            "lookup",
            "100",
        )


def configure_routes():
    for family in ("-4", "-6"):
        ip(family, "route", "replace", "default", "dev", NAME, "table", "100")


# Fixed values of the automatic routing preset, as the lifecycle case checks them.
ROUTE_TABLE = 2022
ROUTE_PRIORITIES = (9000, 9001, 9002)
ROUTE_MARK = 0x2022


def policy(
    directory: Path,
    mtu: int,
    idle_ms: int = 30000,
    outbound: str = "direct",
    auto_route: bool = False,
    *,
    duplicate_tun: bool = False,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    config: dict[str, object] = {
        "name": NAME,
        "mtu": mtu,
        "idleMs": idle_ms,
        "outbound": outbound,
    }
    if auto_route:
        config["autoRoute"] = {
            "mark": ROUTE_MARK,
            "table": ROUTE_TABLE,
            "priority": ROUTE_PRIORITIES[0],
        }
    if duplicate_tun:
        config["duplicateTun"] = True
    (directory / "policy.json").write_text(json.dumps(config, indent=2) + "\n")
    target = directory / "tun.ts"
    target.write_text(TUN_POLICY.read_text())
    return target


class Process:
    def __init__(
        self,
        argv: list[str],
        log: Path,
        *,
        json_output: bool = False,
        env: dict[str, str] | None = None,
    ):
        self.events: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.log = log.open("w")
        self.process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log if json_output else subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=env,
        )

        # SAFETY: Popen creates both streams because stdin and stdout use PIPE.
        assert self.process.stdin is not None and self.process.stdout is not None
        self.stdin = self.process.stdin
        self.stdout = self.process.stdout

        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        try:
            for line in self.stdout:
                self.log.write(line)
                self.log.flush()
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict) and (
                    "event" in value
                    or (
                        isinstance(value.get("fields"), dict)
                        and "event" in value["fields"]
                    )
                ):
                    self.events.put(value)
        finally:
            self.events.put(None)

    def event(self, name: str, timeout: float = 30):
        end = time.monotonic() + timeout
        while True:
            try:
                value = self.events.get(timeout=max(0, end - time.monotonic()))
            except queue.Empty as error:
                raise TimeoutError(
                    f"process did not report {name}; see {self.log.name}"
                ) from error
            if value is None:
                raise RuntimeError(f"process exited before {name}; see {self.log.name}")
            if value.get("event", value.get("fields", {}).get("event")) == name:
                return value

    def send(self, value: str):
        self.stdin.write(value + "\n")
        self.stdin.flush()

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.thread.join(timeout=5)
        self.stdin.close()
        self.stdout.close()
        self.log.close()


def daemon_environment(binary: Path, *, rust_log: str = "info,kotoconn_tun=debug"):
    # Load the native library staged beside the daemon.
    return dict(
        os.environ,
        RUST_LOG=rust_log,
        LD_LIBRARY_PATH=str(binary.parent),
    )


class Daemon(Process):
    def __init__(
        self,
        binary: Path,
        directory: Path,
        mtu: int,
        *,
        cpus: str | None = None,
        shutdown_timeout: int = 5,
        idle_ms: int = 30000,
        outbound: str = "direct",
        auto_route: bool = False,
        rust_log: str = "info,kotoconn_tun=debug",
    ):
        directory.mkdir(parents=True, exist_ok=False)
        config_path = policy(directory, mtu, idle_ms, outbound, auto_route)
        argv = [
            str(binary),
            "--log-format",
            "json",
            "run",
            "--config",
            str(config_path),
            "--shutdown-timeout",
            str(shutdown_timeout),
        ]
        if cpus:
            argv = ["taskset", "--cpu-list", cpus, *argv]
        super().__init__(
            argv,
            directory / "daemon.log",
            env=daemon_environment(binary, rust_log=rust_log),
        )
        try:
            self.event("daemon_ready")
            configure_routes()
        except BaseException:
            self.close()
            raise

    def finish(self, forced: bool = False):
        self.process.send_signal(signal.SIGTERM)
        self.event("daemon_stopping")
        code = self.process.wait(timeout=15)
        if (code != 0) != forced:
            raise RuntimeError(f"unexpected shutdown exit {code}; see {self.log.name}")
        if not forced:
            self.event("daemon_stopped")
        self.assert_removed()

    @staticmethod
    def assert_removed():
        if any(item["ifname"] == NAME for item in json.loads(ip("-j", "link", "show"))):
            raise AssertionError("TUN survived daemon exit")


def digest(path: Path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def network_snapshot():
    return {
        "links": json.loads(ip("-j", "-s", "-d", "link", "show")),
        "rules_v4": ip("-4", "rule", "show"),
        "rules_v6": ip("-6", "rule", "show"),
        "tcp": command("ss", "-tin").stdout,
        "snmp": Path("/proc/net/snmp").read_text(),
        "snmp6": Path("/proc/net/snmp6").read_text(),
    }


def resource(pid: int):
    root = Path(f"/proc/{pid}")
    fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
    status = dict(
        line.split(":", 1) for line in (root / "status").read_text().splitlines()
    )
    try:
        rollup = (root / "smaps_rollup").read_text().splitlines()
        pss = next(
            int(line.split()[1]) * 1024 for line in rollup if line.startswith("Pss:")
        )
    except PermissionError:
        pss = None
    return {
        "user_seconds": int(fields[11]) / os.sysconf("SC_CLK_TCK"),
        "system_seconds": int(fields[12]) / os.sysconf("SC_CLK_TCK"),
        "rss_bytes": int(status["VmRSS"].split()[0]) * 1024,
        "pss_bytes": pss,
        "peak_rss_bytes": int(status["VmHWM"].split()[0]) * 1024,
        "threads": int(status["Threads"]),
        "fds": len(list((root / "fd").iterdir())),
        "voluntary_switches": int(status["voluntary_ctxt_switches"]),
        "involuntary_switches": int(status["nonvoluntary_ctxt_switches"]),
    }


def reserve_server_port():
    port = next(PORTS)
    if port not in SERVER_PORTS:
        raise ValueError(
            f"run exhausted its {len(SERVER_PORTS)} reserved traffic server ports"
        )
    return port


def traffic(
    binary: Path,
    daemon: Process,
    directory: Path,
    spec: TrafficSpec,
    *,
    inject: Injector | None = None,
):
    # TCP needs fresh tuple space after TIME_WAIT. UDP warmup and measurement
    # can explicitly share a server port to reuse their live associations.
    spec = spec.copy()
    if "port" not in spec:
        spec["port"] = reserve_server_port()
    if spec["port"] not in SERVER_PORTS:
        raise ValueError(
            f"run exhausted its {len(SERVER_PORTS)} reserved traffic server ports"
        )
    if inject:
        inject.port = spec["port"]
    argv = [str(binary), "--controlled"]
    if inject:
        argv += ["--expect-positive-control"]
    for key, value in spec.items():
        argv += ["--" + key.replace("_", "-")]
        if value is not True:
            argv += [str(value)]
    tool = Process(argv, directory / "traffic.log", json_output=True)
    stop = threading.Event()
    samples = []
    errors = []

    def sample():
        try:
            if inject:
                inject.send()
            while not stop.wait(0.1):
                try:
                    daemon_res = resource(daemon.process.pid)
                    generator_res = resource(tool.process.pid)
                except FileNotFoundError, ProcessLookupError:
                    break
                samples.append(
                    {
                        "seconds": time.monotonic() - started,
                        "daemon": daemon_res,
                        "generator": generator_res,
                    }
                )
                if inject:
                    inject.send()
        except BaseException as error:  # noqa: BLE001 - re-raised in the controlling thread
            errors.append(error)

    thread = None
    try:
        tool.event("ready")
        before = {
            "daemon": resource(daemon.process.pid),
            "generator": resource(tool.process.pid),
        }
        network_before = network_snapshot()
        started = time.monotonic()
        tool.send("start")
        thread = threading.Thread(target=sample, daemon=True)
        thread.start()
        complete_timeout = (
            spec.get("duration_ms", 0) / 1000
            + spec.get("timeout", 30) * (2 if inject else 1)
            + 10
        )
        result = tool.event("complete", timeout=complete_timeout)
        wall = time.monotonic() - started
        after = {
            "daemon": resource(daemon.process.pid),
            "generator": resource(tool.process.pid),
        }
        stop.set()
        thread.join()
        if errors:
            raise errors[0]
        result.update(
            wall_seconds=wall,
            resources={"before": before, "after": after, "samples": samples},
            network_before=network_before,
            network_after=network_snapshot(),
            spec=spec,
        )
        tool.send("finish")
        if tool.process.wait(timeout=5):
            raise RuntimeError(f"traffic process failed; see {tool.log.name}")
        (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result
    finally:
        stop.set()
        if thread:
            thread.join(timeout=5)
        tool.close()


def add_arguments(parser: argparse.ArgumentParser, *, release: bool = False):
    profile = "release" if release else "debug"
    parser.add_argument(
        "--binary", type=Path, default=ROOT / "target/tun" / profile / "kotoconn"
    )
    parser.add_argument(
        "--traffic-binary",
        type=Path,
        default=ROOT / "target/tun" / profile / "kotoconn-tun-traffic",
    )
    parser.add_argument(
        "--output", type=Path, help="parent directory; each run gets a unique child"
    )
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--container-image",
        default="kotoconn-tun:local",
        help="runtime image built with moon run docker:build-runtime",
    )
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--daemon-cpus",
        default=",".join(str(cpu) for cpu in sorted(os.sched_getaffinity(0))[:2]),
        help="process CPU affinity, without reserving host CPUs",
    )
