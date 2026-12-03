"""Verify UDP benchmark warmup reuse with only 64 outbound ephemeral ports."""

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks import run as benchmark
from e2e.tun_support.environment import Process, enter, traffic

if TYPE_CHECKING:
    from e2e.tun_support.packets import Injector
    from e2e.tun_support.spec import TrafficSpec


def fixed_work(
    binary: Path,
    daemon: Process,
    directory: Path,
    spec: TrafficSpec,
    *,
    inject: Injector | None = None,
):
    # Complete many port cycles in each phase regardless of machine speed.
    return traffic(
        binary,
        daemon,
        directory,
        {
            **spec,
            "duration_ms": 0,
            "rounds": 512,
            "timeout": 5,
            # Client binds must not occupy the proxy's 60000..60063 budget.
            # Eight disjoint eight-port cycles create exactly 64 associations.
            "udp_source_ports": "50000-50063",
        },
        inject=inject,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    benchmark.add_common_arguments(parser, release=False)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    args.traffic_binary = args.traffic_binary.resolve(strict=True)
    if enter(
        args,
        Path(__file__).resolve(),
        "benchmarks",
        sysctls={"net.ipv4.ip_local_port_range": "60000 60063"},
    ):
        return

    options = benchmark.BenchmarkOptions(
        binary=args.binary,
        traffic_binary=args.traffic_binary,
        output=args.output,
        seed=args.seed,
        daemon_cpus=args.daemon_cpus,
        udp_server_receive_buffer=args.udp_server_receive_buffer,
        udp_echo_batch=args.udp_echo_batch,
        traffic_workers=args.traffic_workers,
        profile="full",
        mtu=(1500,),
        family=(4, 6),
        case=("udp-churn",),
        duration=1,
        warmup=1,
        repetitions=1,
        udp_rate=10000,
    )
    benchmark.run(options, traffic_fn=fixed_work)

    for family in options.family:
        sample = options.output / f"mtu1500-v{family}-udp-churn-0-candidate"
        warmup = json.loads((sample / "warmup/result.json").read_text())
        measure = json.loads((sample / "measure/result.json").read_text())
        assert warmup["spec"]["port"] == measure["spec"]["port"]
        for phase in (warmup, measure):
            assert phase["spec"]["udp_source_ports"] == "50000-50063"
            assert len(phase["flows"]) == 8
            assert all(flow["connections"] == 512 for flow in phase["flows"])
            assert sum(flow["operations"] for flow in phase["flows"]) == 4096
            assert all(flow["lost_datagrams"] == 0 for flow in phase["flows"])
    print("PASS UDP warmup and measurement reuse across IPv4 and IPv6")


if __name__ == "__main__":
    main()
