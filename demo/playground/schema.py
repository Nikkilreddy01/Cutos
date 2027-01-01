"""Produce the local-only playground schema from Cutos DDL. Never apply to a cluster."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def local_schema():
    yield "CREATE DATABASE IF NOT EXISTS clif_logs"
    for name in ("schema.sql", "hunter_schema.sql"):
        text = (ROOT / "clickhouse" / name).read_text()
        text = re.sub(r"--[^\n]*", "", text).replace(" ON CLUSTER 'clif_cluster'", "")
        for statement in text.split(";"):
            ddl = statement.strip()
            if not ddl.startswith(("CREATE TABLE", "CREATE MATERIALIZED VIEW", "CREATE VIEW")):
                continue
            if "ENGINE = Distributed(" in ddl:
                continue
            # Keep original column types, sorting keys and replacing versions.
            ddl = re.sub(r"Replicated(\w*MergeTree)\(\s*'[^']+',\s*'\{replica\}',?\s*", r"\1(", ddl)
            ddl = re.sub(r"\nTTL\s+.*?(?=\nSETTINGS|$)", "", ddl, flags=re.S)
            ddl = re.sub(r"\s*storage_policy\s*=\s*'clif_tiered',", "", ddl)
            if "Replicated" in ddl or " ON CLUSTER " in ddl:
                raise ValueError(f"Unhandled replication DDL in {name}")
            yield ddl


if __name__ == "__main__":
    for query in local_schema():
        print(query + ";")
