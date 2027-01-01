#!/usr/bin/env python3
"""
Estimate Cutos cluster storage, compute, and ingestion sizing from target EPS.

Useful for customer trials, capacity planning, and TCO comparisons.
"""
from __future__ import annotations

import argparse
import json
import math
from typing import Any

SECONDS_PER_DAY = 86_400
BYTES_PER_GB = 1024 ** 3


def estimate_sizing(
    *,
    eps: int,
    avg_event_bytes: int = 850,
    compression_ratio: float = 8.0,
    hot_days: int = 7,
    warm_days: int = 30,
    cold_days: int = 180,
    replication_factor: int = 2,
) -> dict[str, Any]:
    """Calculate raw ingestion volume, tiered storage, and recommended node counts."""
    if eps <= 0:
        raise ValueError("eps must be > 0")
    if avg_event_bytes <= 0:
        raise ValueError("avg_event_bytes must be > 0")
    if compression_ratio < 1.0:
        raise ValueError("compression_ratio must be >= 1.0")
    if hot_days < 0 or warm_days < 0 or cold_days < 0:
        raise ValueError("retention days must be >= 0")
    if replication_factor < 1:
        raise ValueError("replication_factor must be >= 1")

    raw_gb_per_day = (eps * SECONDS_PER_DAY * avg_event_bytes) / BYTES_PER_GB
    compressed_gb_per_day = raw_gb_per_day / compression_ratio

    hot_gb = compressed_gb_per_day * hot_days * replication_factor
    warm_gb = compressed_gb_per_day * warm_days * replication_factor
    cold_gb = compressed_gb_per_day * cold_days

    ch_nodes = max(2, math.ceil(eps / 25_000))
    if replication_factor >= 2 and ch_nodes % 2 != 0:
        ch_nodes += 1
    redpanda_partitions = max(6, math.ceil(eps / 5_000) * 3)
    triage_replicas = max(2, math.ceil(eps / 15_000))
    hunter_replicas = max(1, math.ceil(eps / 30_000))

    return {
        "inputs": {
            "eps": eps,
            "avg_event_bytes": avg_event_bytes,
            "compression_ratio": compression_ratio,
            "hot_days": hot_days,
            "warm_days": warm_days,
            "cold_days": cold_days,
            "replication_factor": replication_factor,
        },
        "ingestion": {
            "events_per_day": eps * SECONDS_PER_DAY,
            "raw_gb_per_day": round(raw_gb_per_day, 2),
            "compressed_gb_per_day": round(compressed_gb_per_day, 2),
        },
        "storage_gb": {
            "hot": round(hot_gb, 2),
            "warm": round(warm_gb, 2),
            "cold_object_storage": round(cold_gb, 2),
            "total": round(hot_gb + warm_gb + cold_gb, 2),
        },
        "topology": {
            "clickhouse_nodes": ch_nodes,
            "clickhouse_keeper_nodes": 3,
            "redpanda_partitions": redpanda_partitions,
            "triage_replicas": triage_replicas,
            "hunter_replicas": hunter_replicas,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Estimate Cutos sizing for a target EPS.")
    parser.add_argument("--eps", type=int, required=True, help="Target events per second")
    parser.add_argument("--avg-bytes", type=int, default=850)
    parser.add_argument("--compression", type=float, default=8.0)
    parser.add_argument("--hot-days", type=int, default=7)
    parser.add_argument("--warm-days", type=int, default=30)
    parser.add_argument("--cold-days", type=int, default=180)
    parser.add_argument("--replication", type=int, default=2)
    args = parser.parse_args()

    result = estimate_sizing(
        eps=args.eps,
        avg_event_bytes=args.avg_bytes,
        compression_ratio=args.compression,
        hot_days=args.hot_days,
        warm_days=args.warm_days,
        cold_days=args.cold_days,
        replication_factor=args.replication,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
