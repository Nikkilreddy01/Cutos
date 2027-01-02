"""Measure selective token filtering on disposable local ClickHouse parts."""
import json
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from chdb.session import Session


def benchmark(db, rows=500000):
    results = {}
    for table, index in [("plain", ""), ("indexed", ", INDEX idx_message message TYPE tokenbf_v1(30720, 2, 0) GRANULARITY 1")]:
        db.query(f"CREATE TABLE {table} (id UInt64, message String {index}) ENGINE=MergeTree ORDER BY id")
        start = perf_counter()
        db.query(f"""INSERT INTO {table} SELECT number,
            concat('Service audit ', toString(number % 1000), ' node ', toString(number % 73),
                   if(number % 100000 = 0, ' raretoken', ' routine'))
            FROM numbers({rows}) SETTINGS max_threads=1""")
        elapsed = perf_counter() - start
        size = int(str(db.query(f"SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND table='{table}'", "TabSeparated")))
        query = f"SELECT count() FROM {table} WHERE hasToken(message, 'raretoken')"
        plan = str(db.query("EXPLAIN indexes=1 " + query, "TabSeparated"))
        times = []
        for _ in range(6):
            start = perf_counter()
            hits = int(str(db.query(query, "TabSeparated")))
            times.append(perf_counter() - start)
            if hits != (rows+99999)//100000:
                raise RuntimeError("Search result mismatch")
        results[table] = dict(rows=rows, insert_eps=round(rows/elapsed), bytes=size,
                              warm_ms=round(1000*median(times[1:]), 3), hits=hits,
                              skip_index="idx_message" in plan)
    if not results["indexed"]["skip_index"]:
        raise RuntimeError("Expected token index in query plan")
    return results


if __name__ == "__main__":
    with TemporaryDirectory() as directory, Session(directory) as db:
        print(json.dumps(benchmark(db), indent=2))
