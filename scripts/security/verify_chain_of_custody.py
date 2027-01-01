"""
Verify chain of custody integrity by re-computing Merkle roots
from raw event hashes and comparing with stored evidence_anchors.
"""
import argparse
from pathlib import Path
import os
import hashlib
import json
import math
import re
import base64
from datetime import datetime, timedelta, timezone
import urllib.request


CH_URL = os.getenv("CLICKHOUSE_URL", "http://127.0.0.1:8123/")
CH_USER = os.getenv("CLICKHOUSE_USER", "clif_admin")
CH_DB = "clif_logs"


def ch_query(sql):
    """Execute a ClickHouse query via HTTP."""
    url = f"{CH_URL}?database={CH_DB}&default_format=JSON"
    req = urllib.request.Request(
        url, data=sql.encode(), method="POST",
        headers={
            "X-ClickHouse-User": CH_USER,
            "X-ClickHouse-Key": os.environ["CLICKHOUSE_PASSWORD"],
            "Content-Type": "text/plain",
        },
    )
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


def sha256_hex(data):
    return hashlib.sha256(data.encode()).hexdigest()


def build_merkle_tree(leaf_hashes):
    if not leaf_hashes:
        return sha256_hex("EMPTY_BATCH"), 0
    n = len(leaf_hashes)
    depth = max(1, math.ceil(math.log2(n))) if n > 1 else 1
    target = 2 ** depth
    padded = leaf_hashes + [leaf_hashes[-1]] * (target - n)
    level = padded
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha256_hex(level[i] + level[i + 1]))
        level = next_level
    return level[0], depth


# Hash expressions per table (same as merkle_anchor.py)
HASH_EXPRS = {
    "raw_logs": "hex(SHA256(concat(toString(event_id), toString(timestamp), toString(source), toString(level), message)))",
    "security_events": "hex(SHA256(concat(toString(event_id), toString(timestamp), toString(severity), toString(category), toString(source), description, toString(mitre_tactic), toString(mitre_technique))))",
    "process_events": "hex(SHA256(concat(toString(event_id), toString(timestamp), hostname, toString(pid), toString(ppid), binary_path, arguments)))",
    "network_events": "hex(SHA256(concat(toString(event_id), toString(timestamp), hostname, IPv4NumToString(src_ip), IPv4NumToString(dst_ip), toString(src_port), toString(dst_port), protocol)))",
    "triage_scores": "hex(SHA256(concat(toString(event_id), toString(timestamp), source_type, hostname, toString(adjusted_score), toString(action), mitre_tactic, mitre_technique)))",
    "hunter_investigations": "hex(SHA256(concat(toString(investigation_id), toString(started_at), hostname, source_ip, toString(severity), finding_type, summary)))",
    "verifier_results": "hex(SHA256(concat(toString(verification_id), toString(started_at), toString(verdict), toString(confidence), toString(priority), analyst_summary)))",
}

TS_COLS = {
    "hunter_investigations": "started_at",
    "verifier_results": "started_at",
}

ID_COLS = {
    "hunter_investigations": "investigation_id",
    "verifier_results": "verification_id",
    "triage_scores": "score_id",
}


def verify_batch(batch):
    table = batch["table_name"]
    t0 = batch["time_from"]
    t1 = batch["time_to"]
    stored_root = batch["merkle_root"]
    stored_count = int(batch["event_count"])
    prev_root = batch.get("prev_merkle_root", "")

    hash_expr = HASH_EXPRS[table]
    ts_col = TS_COLS.get(table, "timestamp")
    id_col = ID_COLS.get(table, "event_id")

    sql = (
        f"SELECT {hash_expr} AS h FROM {table} "
        f"WHERE {ts_col} >= '{t0}' AND {ts_col} < '{t1}' "
        f"ORDER BY {id_col}"
    )
    result = ch_query(sql)
    hashes = [row["h"] for row in result["data"]]
    raw_root, depth = build_merkle_tree(hashes)

    # Apply chain hash (same as merkle_anchor.py)
    if prev_root:
        computed_root = sha256_hex(prev_root + raw_root)
    else:
        computed_root = raw_root

    match = computed_root == stored_root
    count_match = len(hashes) == stored_count

    return {
        "batch_id": batch["batch_id"],
        "table": table,
        "stored_count": stored_count,
        "recomputed_count": len(hashes),
        "count_match": count_match,
        "stored_root": stored_root[:16] + "...",
        "computed_root": computed_root[:16] + "...",
        "root_match": match,
        "depth": depth,
        "chained": bool(prev_root),
    }


def bundle_root(records):
    """Bind format, record count and order so padding cannot conceal duplicates."""
    if not isinstance(records, list) or not 1 <= len(records) <= 10000:
        raise ValueError("Expected 1 to 10000 records")
    leaves = [sha256_hex(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False))
              for row in records]
    root, _ = build_merkle_tree(leaves)
    return sha256_hex(f"cutos-export-v1:{len(records)}:{root}")


def read_export(path):
    with path.open("rb") as stream:
        data = stream.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("Export exceeds 16 MiB")
    if data.startswith(b"PAR1"):
        import pyarrow as pa
        import pyarrow.parquet as pq
        parquet = pq.ParquetFile(pa.BufferReader(data))
        info = parquet.metadata
        if (not 1 <= info.num_rows <= 10000 or info.num_columns != 6
                or sum(info.row_group(i).total_byte_size for i in range(info.num_row_groups)) > 32 << 20):
            raise ValueError("Unexpected snapshot size")
        table = parquet.read()
        if table.column_names != ["event_id", "trace", "time", "model", "rules_digest", "record"]:
            raise ValueError("Unexpected snapshot columns")
        records = []
        for projection in table.to_pylist():
            row = json.loads(projection.pop("record"))
            if any(row[k] != v for k, v in projection.items()):
                raise ValueError("Snapshot projection mismatch")
            records.append(row)
        if (table.schema.metadata or {}).get(b"cutos-export-v1") != bundle_root(records).encode():
            raise ValueError("Snapshot digest mismatch")
        return records
    return json.loads(data)


def verify_export(path, expected_root):
    return bundle_root(read_export(path)) == expected_root


def snapshot(records, expected_root):
    """Freeze the verified exported projection and validate its Parquet round trip."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    if bundle_root(records) != expected_root:
        raise ValueError("Export root mismatch")
    for row in records:
        if not row.get("model") or not re.fullmatch("[a-f0-9]{64}", row.get("rules_digest") or ""):
            raise ValueError("Missing active rules or model version")
    columns = {k: [row[k] for row in records] for k in
               ("event_id", "trace", "time", "model", "rules_digest")}
    columns["record"] = [json.dumps(row, sort_keys=True, allow_nan=False) for row in records]
    table = pa.table(columns).replace_schema_metadata({"cutos-export-v1": expected_root})
    sink = pa.BufferOutputStream()
    pq.write_table(table, sink, compression="zstd")
    data = sink.getvalue()
    restored = pq.read_table(pa.BufferReader(data))
    if not restored.equals(table, check_metadata=True):
        raise ValueError("Parquet round trip failed")
    return data.to_pybytes()


def archive(client, bucket, data, root, days):
    """Write once. A missing retention confirmation is a failure even if PUT succeeded."""
    checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
    key = f"incidents/{root}.parquet"
    until = datetime.now(timezone.utc) + timedelta(days=days)
    response = client.put_object(Bucket=bucket, Key=key, Body=data, IfNoneMatch="*",
                                 ChecksumSHA256=checksum, ObjectLockMode="COMPLIANCE",
                                 ObjectLockRetainUntilDate=until)
    version = response["VersionId"]
    head = client.head_object(Bucket=bucket, Key=key, VersionId=version, ChecksumMode="ENABLED")
    if (head.get("ObjectLockMode") != "COMPLIANCE" or head.get("ChecksumSHA256") != checksum
            or head["ObjectLockRetainUntilDate"] < until - timedelta(seconds=1)):
        raise ValueError("Storage did not confirm checksum and retention")
    return version


def verify_live():
    # Fetch all evidence anchors
    print("=" * 70)
    print("  CLIF Chain of Custody — Merkle Integrity Verification")
    print("=" * 70)

    anchors = ch_query(
        "SELECT batch_id, table_name, event_count, merkle_root, merkle_depth, "
        "status, time_from, time_to, prev_merkle_root "
        "FROM evidence_anchors ORDER BY table_name, time_from"
    )

    total = len(anchors["data"])
    passed = 0
    failed = 0
    count_mismatch = 0

    for batch in anchors["data"]:
        try:
            r = verify_batch(batch)
            if r["root_match"] and r["count_match"]:
                status = "PASS"
                passed += 1
            elif not r["count_match"]:
                status = "COUNT_CHANGED"
                count_mismatch += 1
            else:
                status = "FAIL"
                failed += 1
            print(
                f"\n[{status}] {r['batch_id']}"
                f"\n       table={r['table']}, events={r['stored_count']}/{r['recomputed_count']}, "
                f"depth={r['depth']}, chained={r['chained']}"
                f"\n       stored_root ={r['stored_root']}"
                f"\n       computed_root={r['computed_root']}"
                f"\n       count_match={r['count_match']}, root_match={r['root_match']}"
            )
        except Exception as e:
            failed += 1
            print(f"\n[ERROR] {batch['batch_id']}: {e}")

    print("\n" + "=" * 70)
    print(f"  RESULT: {passed}/{total} batches verified OK")
    if count_mismatch:
        print(f"  COUNT_CHANGED: {count_mismatch} batches (new data added to anchored windows)")
    if failed:
        print(f"  INTEGRITY FAILURES: {failed} batches (root mismatch with same count)")
    return bool(total and not failed and not count_mismatch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--root", help="Export digest saved independently when creating the bundle")
    parser.add_argument("--parquet", type=Path, help="Create a new verified incident snapshot")
    parser.add_argument("--lock-bucket", help="Explicitly archive snapshot under S3 COMPLIANCE lock")
    parser.add_argument("--lock-days", type=int, help="Irreversible retention period in days")
    args = parser.parse_args()
    if args.parquet and not args.bundle:
        parser.error("--parquet requires --bundle and --root")
    if args.lock_bucket is not None or args.lock_days is not None:
        if not args.lock_bucket or not args.parquet or not args.lock_days or not 1 <= args.lock_days <= 3650:
            parser.error("locking requires --parquet, --lock-bucket and --lock-days (1 to 3650)")
    if (args.bundle is None) != (args.root is None):
        parser.error("--bundle and --root must be supplied together")
    if args.parquet:
        data = snapshot(read_export(args.bundle), args.root)
        with args.parquet.open("xb") as output:
            output.write(data)
        if args.lock_bucket:
            import boto3
            print("Confirmed version", archive(boto3.client("s3"), args.lock_bucket, data,
                                               args.root, args.lock_days))
        ok = True
    else:
        ok = verify_export(args.bundle, args.root) if args.bundle else verify_live()
    print("Verified" if ok else "Verification failed")
    raise SystemExit(0 if ok else 1)
