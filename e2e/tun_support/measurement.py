"""Preserve samples and compare like-for-like completed workload windows."""

import csv
import json
import math
import os
import platform
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

from .environment import digest


def metadata(binaries: dict[str, Path], traffic_binary: Path):
    container = json.loads(Path("/artifacts/container.json").read_text())
    cpu = next(
        (
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        platform.machine(),
    )
    return {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu_model": cpu,
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "netns": str(Path("/proc/self/ns/net").readlink()),
        "parent_netns": os.environ["KOTOCONN_TUN_PARENT_NETNS"],
        "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip()
        if Path("/sys/fs/cgroup/cpu.max").exists()
        else None,
        "source_commit": container["source_commit"],
        "source_status": container["source_status"],
        "smoltcp": container["smoltcp"],
        "container": container,
        "binaries": {
            name: {"path": str(path), "sha256": digest(path)}
            for name, path in binaries.items()
        },
        "traffic_binary_sha256": digest(traffic_binary),
    }


def distribution(histograms: list[dict[str, list[tuple[int, int]]]]):
    # Merge histogram counts, never average per-flow percentiles.
    buckets: Counter[int] = Counter()
    for histogram in histograms:
        for upper, count in histogram["buckets"]:
            buckets[upper] += count

    count = sum(buckets.values())
    result: dict[str, int | list[tuple[int, int]] | None] = {
        "count": count,
        "buckets": sorted(buckets.items()),
    }

    for name, quantile in (("p50", 0.5), ("p95", 0.95), ("p99", 0.99)):
        cumulative = 0
        result[name] = None
        for upper, number in sorted(buckets.items()):
            cumulative += number
            if cumulative >= math.ceil(count * quantile):
                result[name] = upper
                break
    return result


def measurement_seconds(result: dict[str, Any]) -> float:
    """Return the active workload window, excluding post-loss idle drain."""
    wall = float(result["wall_seconds"])
    active = result.get("active_seconds")
    seconds = result.get("seconds")
    if active is None or seconds is None:
        return wall
    idle_drain = max(0.0, float(seconds) - float(active))
    return max(float(active), wall - idle_drain)


def metrics(result: dict[str, Any]):
    flows = result["flows"]
    window = measurement_seconds(result)
    totals = {
        field: sum(flow[field] for flow in flows)
        for field in (
            "sent_bytes",
            "received_bytes",
            "operations",
            "connections",
            "sent_datagrams",
            "received_datagrams",
            "lost_datagrams",
            "duplicates",
            "reordered",
        )
    }
    delivered = totals["sent_bytes"] + totals["received_bytes"]
    # For UDP, a lost round trip does not prove delivery at the server.
    delivered -= sum(
        (flow["sent_bytes"] - flow["received_bytes"])
        for flow in flows
        if flow["kind"].startswith("udp")
    )
    result = {
        "totals": totals,
        "measurement_seconds": window,
        "confirmed_bidirectional_bytes": delivered,
        "confirmed_bidirectional_bytes_per_second": delivered / window,
        "operations_per_second": totals["operations"] / window,
        "connections_per_second": totals["connections"] / window,
        "latency_by_kind": {
            kind: distribution(
                [flow["latency_us"] for flow in flows if flow["kind"] == kind]
            )
            for kind in sorted({flow["kind"] for flow in flows})
        },
        "scheduled_latency_us": distribution(
            [flow["scheduled_latency_us"] for flow in flows]
        ),
    }
    result["connect_us"] = distribution([flow["connect_us"] for flow in flows])
    result["first_response_us"] = distribution(
        [flow["first_response_us"] for flow in flows]
    )
    return result


def resource_metrics(result: dict[str, Any]):
    window = measurement_seconds(result)
    metrics = {}
    for name in ("daemon", "generator"):
        before = result["resources"]["before"][name]
        after = result["resources"]["after"][name]
        cpu = sum(
            after[field] - before[field] for field in ("user_seconds", "system_seconds")
        )
        observed = [
            before,
            after,
            *(sample[name] for sample in result["resources"]["samples"]),
        ]
        metrics[name] = {
            "cpu_seconds": cpu,
            "cpu_cores": cpu / window,
            "observed_peak_rss_bytes": max(sample["rss_bytes"] for sample in observed),
            "rss_before": before["rss_bytes"],
            "rss_after": after["rss_bytes"],
            "fds_before": before["fds"],
            "fds_after": after["fds"],
        }
        pss = [
            sample["pss_bytes"]
            for sample in observed
            if sample["pss_bytes"] is not None
        ]
        metrics[name]["observed_peak_pss_bytes"] = max(pss) if pss else None
    return metrics


def comparisons(runs: list[dict[str, Any]]):
    result = []
    for case in sorted({run["case"] for run in runs}):
        samples = {}
        for run in runs:
            if run["case"] == case and run["status"] == "passed":
                samples.setdefault(run["implementation"], []).append(
                    run["metrics"]["confirmed_bidirectional_bytes_per_second"]
                )
        medians = {name: statistics.median(values) for name, values in samples.items()}
        candidate = medians.get("candidate")
        result.append(
            {
                "case": case,
                "throughput_medians": medians,
                "throughput_samples": samples,
                "candidate_relative_change": {
                    name: candidate / value - 1
                    for name, value in medians.items()
                    if name != "candidate" and value and candidate is not None
                },
            }
        )
    return result


def save(path: Path, value: object):
    path.write_text(json.dumps(value, indent=2) + "\n")


def write_csv(path: Path, runs: list[dict[str, Any]]):
    with path.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            [
                "case",
                "implementation",
                "repetition",
                "bytes_per_second",
                "operations_per_second",
                "daemon_cpu_cores",
                "generator_cpu_cores",
                "daemon_peak_rss_bytes",
                "udp_lost",
                "p99_us_by_kind",
            ]
        )
        for run in runs:
            if run["status"] != "passed":
                continue
            metric = run["metrics"]
            daemon = run["resources"]["daemon"]
            writer.writerow(
                [
                    run["case"],
                    run["implementation"],
                    run["repetition"],
                    metric["confirmed_bidirectional_bytes_per_second"],
                    metric["operations_per_second"],
                    daemon["cpu_cores"],
                    run["resources"]["generator"]["cpu_cores"],
                    daemon["observed_peak_rss_bytes"],
                    metric["totals"]["lost_datagrams"],
                    json.dumps(
                        {
                            kind: histogram["p99"]
                            for kind, histogram in metric["latency_by_kind"].items()
                        }
                    ),
                ]
            )
