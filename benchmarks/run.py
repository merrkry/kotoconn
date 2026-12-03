"""Measure verified TUN workloads in a Docker container."""

import argparse
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e2e.tun_support.comparison import SingBox
from e2e.tun_support.environment import (
    CLIENT,
    REMOTE,
    SERVER_PORTS,
    Daemon,
    Process,
    add_arguments,
    command,
    configure_network,
    enter,
    reserve_server_port,
    traffic,
)
from e2e.tun_support.measurement import (
    comparisons,
    metadata,
    metrics,
    resource_metrics,
    save,
    write_csv,
)
from e2e.tun_support.packets import Injector

if TYPE_CHECKING:
    from collections.abc import Iterator

    from e2e.tun_support.spec import TrafficSpec


class TrafficRunner(Protocol):
    def __call__(
        self,
        binary: Path,
        daemon: Process,
        directory: Path,
        spec: TrafficSpec,
        *,
        inject: Injector | None = None,
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class BenchmarkOptions:
    binary: Path
    traffic_binary: Path
    output: Path
    seed: int
    daemon_cpus: str
    udp_server_receive_buffer: int
    udp_echo_batch: int
    traffic_workers: int
    profile: str = "quick"
    mtu: tuple[int, ...] = (1500, 9000)
    family: tuple[int, ...] = (4,)
    case: tuple[str, ...] = ()
    duration: float = 3.0
    warmup: float = 1.0
    repetitions: int = 3
    udp_rate: int = 10000
    sing_box: Path | None = None
    reference_version: str | None = None


def cases(options: BenchmarkOptions) -> Iterator[tuple[str, str, TrafficSpec]]:
    recipes: list[tuple[str, TrafficSpec]] = [
        ("tcp-bulk-1", {"connections": 1, "direction": "duplex"}),
        ("tcp-bulk-4", {"connections": 4, "direction": "duplex"}),
        ("tcp-churn", {"workload": "churn", "connections": 8}),
        ("tcp-sparse", {"workload": "sparse", "connections": 64}),
        (
            "udp-paced",
            {
                "protocol": "udp",
                "connections": 4,
                "rate": options.udp_rate,
                "allow_loss": True,
            },
        ),
        (
            "mixed-malformed",
            {
                "workload": "mixed",
                "connections": 16,
                "rate": options.udp_rate,
                "allow_loss": True,
            },
        ),
    ]
    if options.profile == "full":
        recipes += [
            ("tcp-upload-1", {"direction": "upload"}),
            ("tcp-download-1", {"direction": "download"}),
            ("tcp-upload-16", {"direction": "upload", "connections": 16}),
            ("tcp-download-16", {"direction": "download", "connections": 16}),
            ("tcp-sparse-256", {"workload": "sparse", "connections": 256}),
            (
                "udp-paced-1",
                {"protocol": "udp", "rate": options.udp_rate, "allow_loss": True},
            ),
            (
                "udp-small",
                {
                    "protocol": "udp",
                    "rate": options.udp_rate,
                    "datagram_bytes": 64,
                    "allow_loss": True,
                },
            ),
            (
                "udp-large-1",
                {
                    "protocol": "udp",
                    "rate": options.udp_rate,
                    "datagram_bytes": 8192,
                    "allow_loss": True,
                },
            ),
            (
                "udp-large",
                {
                    "protocol": "udp",
                    "connections": 4,
                    "rate": options.udp_rate,
                    "datagram_bytes": 8192,
                    "allow_loss": True,
                },
            ),
            ("udp-churn", {"protocol": "udp", "workload": "churn", "connections": 8}),
            (
                "udp-sparse",
                {"protocol": "udp", "workload": "sparse", "connections": 64},
            ),
            ("udp-boundaries", {"protocol": "udp", "workload": "boundaries"}),
            (
                "mixed-clean",
                {
                    "workload": "mixed",
                    "connections": 16,
                    "rate": options.udp_rate,
                    "allow_loss": True,
                },
            ),
        ]
    for mtu in options.mtu:
        for family in options.family:
            for name, spec in recipes:
                if options.case and name not in options.case:
                    continue
                yield (
                    f"mtu{mtu}-v{family}-{name}",
                    name,
                    {
                        "source": CLIENT[int(family == 6)],
                        "target": REMOTE[int(family == 6)],
                        "mtu": mtu,
                        "bytes": 1048577,
                        "close_mode": "exchange",
                        "duration_ms": round(options.duration * 1000),
                        "worker_threads": options.traffic_workers,
                        "udp_echo_batch": options.udp_echo_batch,
                        "udp_server_receive_buffer": options.udp_server_receive_buffer,
                        **spec,
                    },
                )


def implementations(options: BenchmarkOptions, case_name: str) -> list[str]:
    names = ["candidate"]
    if options.sing_box and case_name != "mixed-malformed":
        names.append("sing-box-go")
    return names


def run(options: BenchmarkOptions, *, traffic_fn: TrafficRunner = traffic) -> None:
    configure_network()
    binaries = {"candidate": options.binary}
    if options.sing_box:
        binaries["sing-box-go"] = options.sing_box
    result: dict[str, Any] = {
        "schema_version": 2,
        "suite": "tun-workloads",
        "status": "running",
        "metadata": metadata(binaries, options.traffic_binary),
        "settings": {
            "duration_seconds": options.duration,
            "warmup_seconds": options.warmup,
            "repetitions": options.repetitions,
            "seed": options.seed,
            "daemon_cpus": options.daemon_cpus,
            "traffic_workers": options.traffic_workers,
            "udp_echo_batch": options.udp_echo_batch,
            "udp_server_receive_buffer": options.udp_server_receive_buffer,
            "udp_rate_per_flow": options.udp_rate,
        },
        "runs": [],
    }
    if options.sing_box:
        result["metadata"]["reference_version"] = options.reference_version
        result["metadata"]["reference_scope"] = "clean traffic only"
        result["metadata"]["reference_cleanup"] = (
            "process killed after verified measurement"
        )
    path = options.output / "results.json"
    try:
        for case_id, name, spec in cases(options):
            # Compare the mixed flow set without raw injection in mixed-clean.
            names = implementations(options, name)
            for repetition in range(options.repetitions):
                # Alternate order within each pair; every sample starts a fresh daemon.
                order = names if repetition % 2 == 0 else list(reversed(names))
                for implementation in order:
                    directory = (
                        options.output / f"{case_id}-{repetition}-{implementation}"
                    )
                    directory.mkdir()
                    # JSON entries contain mixed metrics and failure details.
                    entry: dict[str, Any] = {
                        "case": case_id,
                        "implementation": implementation,
                        "repetition": repetition,
                        "status": "running",
                        "result": str(
                            (directory / "measure" / "result.json").relative_to(
                                options.output
                            )
                        ),
                    }
                    result["runs"].append(entry)
                    save(path, result)
                    daemon = None
                    try:
                        if implementation == "sing-box-go":
                            daemon = SingBox(
                                binaries[implementation],
                                directory / "daemon",
                                spec["mtu"],
                                options.daemon_cpus,
                            )
                        else:
                            # Match sing-box's warn level while keeping CLI events.
                            daemon = Daemon(
                                binaries[implementation],
                                directory / "daemon",
                                spec["mtu"],
                                cpus=options.daemon_cpus,
                                rust_log="warn,kotoconn=info",
                            )
                        sample_spec: TrafficSpec = {
                            **spec,
                            "seed": options.seed + repetition,
                        }
                        if spec.get("protocol") == "udp":
                            # UDP has no FIN. Warmup associations retain outbound
                            # ports until idle expiry; changing the destination
                            # doubles that population and can exhaust Linux's
                            # ephemeral range before measurement completes.
                            sample_spec["port"] = reserve_server_port()
                        if options.warmup:
                            warmup = directory / "warmup"
                            warmup.mkdir()
                            traffic_fn(
                                options.traffic_binary,
                                daemon,
                                warmup,
                                {
                                    **sample_spec,
                                    "duration_ms": round(options.warmup * 1000),
                                },
                            )
                        measure = directory / "measure"
                        measure.mkdir()
                        injector = (
                            Injector(
                                spec["source"] == CLIENT[1], seed=sample_spec["seed"]
                            )
                            if name == "mixed-malformed"
                            else None
                        )
                        try:
                            sample = traffic_fn(
                                options.traffic_binary,
                                daemon,
                                measure,
                                sample_spec,
                                inject=injector,
                            )
                            if injector:
                                if (
                                    not injector.counts["positive-control"]
                                    or not sample["positive_controls"]
                                ):
                                    raise RuntimeError(
                                        "mixed raw input did not reach "
                                        "the traffic server"
                                    )
                                entry["injected"] = dict(injector.counts)
                        finally:
                            if injector:
                                injector.close()
                        entry.update(
                            status="passed",
                            metrics=metrics(sample),
                            resources=resource_metrics(sample),
                        )
                        delivered = entry["metrics"]["confirmed_bidirectional_bytes"]
                        goodput = entry["metrics"][
                            "confirmed_bidirectional_bytes_per_second"
                        ]
                        entry["resources"]["daemon"]["cpu_ns_per_confirmed_byte"] = (
                            entry["resources"]["daemon"]["cpu_seconds"]
                            * 1e9
                            / delivered
                            if delivered
                            else None
                        )
                        daemon.finish()
                        print(
                            f"{case_id} {implementation} {repetition}: "
                            f"{goodput * 8 / 1e9:.3f} Gbit/s, "
                            f"lost={entry['metrics']['totals']['lost_datagrams']}",
                            flush=True,
                        )
                    except BaseException as error:
                        entry.update(status="failed", error=str(error))
                        raise
                    finally:
                        if daemon:
                            daemon.close()
                        save(path, result)
        if not result["runs"]:
            raise ValueError("no matching benchmark cases")
        result.update(status="passed", comparisons=comparisons(result["runs"]))
    except BaseException:
        result["status"] = "failed"
        raise
    finally:
        save(path, result)
        write_csv(options.output / "samples.csv", result["runs"])
    print(f"Results: {path}", flush=True)


def add_traffic_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--udp-server-receive-buffer",
        type=int,
        default=1048576,
        help="echo SO_RCVBUF request in bytes; 0 inherits the host default",
    )
    parser.add_argument("--udp-echo-batch", type=int, choices=range(1, 33), default=32)
    parser.add_argument("--traffic-workers", type=int, choices=range(1, 65), default=4)


def add_common_arguments(
    parser: argparse.ArgumentParser, *, release: bool = False
) -> None:
    add_arguments(parser, release=release)
    add_traffic_arguments(parser)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_arguments(parser, release=True)
    parser.add_argument("--profile", choices=("quick", "full"), default="quick")
    parser.add_argument(
        "--mtu", action="append", type=int, choices=(1280, 1500, 9000, 65535)
    )
    parser.add_argument("--family", action="append", type=int, choices=(4, 6))
    parser.add_argument("--case", action="append")
    parser.add_argument("--duration", type=float, default=3)
    parser.add_argument("--warmup", type=float, default=1)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument(
        "--udp-rate", type=int, default=10000, help="offered datagrams/s per UDP flow"
    )
    parser.add_argument(
        "--sing-box",
        type=Path,
        help="optional sing-box 1.15 reference with the go TUN stack",
    )
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    args.traffic_binary = args.traffic_binary.resolve(strict=True)
    if args.sing_box:
        args.sing_box = args.sing_box.resolve(strict=True)
    mtu = tuple(dict.fromkeys(args.mtu or [1500, 9000]))
    family = tuple(
        dict.fromkeys(args.family or ([4, 6] if args.profile == "full" else [4]))
    )
    case = tuple(args.case or ())
    if (
        args.duration < 0.2
        or args.warmup < 0
        or args.repetitions < 1
        or args.udp_rate < 1
        or not 0 <= args.udp_server_receive_buffer <= 2147483647
    ):
        parser.error(
            "duration must be >= 0.2s, warmup >= 0, repetitions and UDP rate positive; "
            "receive buffer must be in 0..2147483647"
        )
    options = BenchmarkOptions(
        binary=args.binary,
        traffic_binary=args.traffic_binary,
        output=args.output or Path(),
        seed=args.seed,
        daemon_cpus=args.daemon_cpus,
        udp_server_receive_buffer=args.udp_server_receive_buffer,
        udp_echo_batch=args.udp_echo_batch,
        traffic_workers=args.traffic_workers,
        profile=args.profile,
        mtu=mtu,
        family=family,
        case=case,
        duration=args.duration,
        warmup=args.warmup,
        repetitions=args.repetitions,
        udp_rate=args.udp_rate,
        sing_box=args.sing_box,
    )
    selected = list(cases(options))
    if not selected:
        parser.error("no matching benchmark cases")
    required_ports = (
        sum(len(implementations(options, name)) for _, name, _ in selected)
        * options.repetitions
        * (1 + bool(options.warmup))
    )
    if required_ports > len(SERVER_PORTS):
        parser.error(
            f"selected matrix needs {required_ports} traffic server ports; "
            f"only {len(SERVER_PORTS)} are available; "
            "reduce repetitions or select fewer cases"
        )
    if not enter(args, Path(__file__).resolve(), "benchmarks"):
        reference_version = None
        if args.sing_box:
            reference_version = command(str(args.sing_box), "version").stdout.strip()
            if not reference_version.startswith("sing-box version 1.15."):
                parser.error(
                    "the reference must be sing-box 1.15 with the go TUN stack"
                )
        run(
            replace(
                options,
                output=args.output,
                reference_version=reference_version,
            )
        )


if __name__ == "__main__":
    main()
