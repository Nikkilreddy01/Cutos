"""Collect a fixed audit window. Reuse its state until every page is acknowledged."""
import argparse
from datetime import datetime
import hashlib
import json
import os
import re
import sqlite3
import urllib.parse as url
import urllib.request as http

from scripts.ops.collect_exports import normalize, publish

SOURCES = ("cloudtrail", "vpc", "github", "okta", "workspace", "entra")


class RejectRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def validate_link(base, link):
    a, b = url.urlsplit(base), url.urlsplit(link)
    if (b.scheme != "https" or not b.hostname or b.username is not None or b.fragment
            or a.netloc != b.netloc or a.path != b.path or len(link) > 16384):
        raise ValueError("Unexpected audit endpoint")
    return link


def api_page(source, base, cursor):
    target = base
    if cursor:
        if source == "workspace":
            target += ("&" if "?" in base else "?") + url.urlencode({"pageToken": cursor})
        else:
            target = cursor
    validate_link(base, target)
    scheme = "SSWS" if source == "okta" else "Bearer"
    headers = {"Authorization": scheme + " " + os.environ["CUTOS_AUDIT_TOKEN"],
               "Accept": "application/json"}
    with http.build_opener(RejectRedirect()).open(http.Request(target, headers=headers), timeout=20) as resp:
        data = resp.read(8388609)
        if len(data) > 8388608:
            raise ValueError("Audit response exceeds 8 MiB")
        body = json.loads(data)
        links = resp.headers.get("Link", "")
    if source == "workspace":
        rows = [event for item in body.get("items", []) for event in item["events"]]
        return rows, body.get("nextPageToken")
    if source == "entra":
        rows, nxt = body["value"], body.get("@odata.nextLink")
    else:
        match = re.search(r'<([^>]+)>\s*;\s*rel="next"', links)
        rows, nxt = body, match.group(1) if match else None
    return rows, validate_link(base, nxt) if nxt else None


def aws_page(source, config, cursor, client):
    start, end = [datetime.fromisoformat(config[k]) for k in ("start", "end")]
    if not start.tzinfo or not end.tzinfo or start >= end:
        raise ValueError("Expected ordered timestamps with time zones")
    if source == "cloudtrail":
        page = client.lookup_events(StartTime=start, EndTime=end, MaxResults=50,
                                    **({"NextToken": cursor} if cursor else {}))
        return [{"eventName": row["EventName"]} for row in page["Events"]], page.get("NextToken")
    page = client.filter_log_events(logGroupName=config["group"], limit=500,
        startTime=int(start.timestamp()*1000), endTime=int(end.timestamp()*1000),
        **({"nextToken": cursor} if cursor else {}))
    result = []
    for row in page["events"]:
        fields = row["message"].split()
        if len(fields) != 14 or fields[0] != "2":
            raise ValueError("Expected default VPC flow format version 2")
        result.append({"action": fields[12] if fields[13] == "OK" else fields[13]})
    return result, page.get("nextToken")


def collect_pages(source, config, state, producer, fetch, limit):
    key = hashlib.sha256(json.dumps([source, config], sort_keys=True).encode()).hexdigest()
    db = sqlite3.connect(state if producer else ":memory:")
    total = 0
    try:
        db.execute("CREATE TABLE IF NOT EXISTS windows (id TEXT PRIMARY KEY, token TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS seen_pages (id TEXT PRIMARY KEY)")
        for _ in range(limit):
            with db:
                db.execute("BEGIN IMMEDIATE")
                prior = db.execute("SELECT token FROM windows WHERE id=?", (key,)).fetchone()
                if prior == (None,):
                    return total, True
                cursor = prior[0] if prior else None
                rows, nxt = fetch(cursor)
                if not isinstance(rows, list) or len(rows) > 5000:
                    raise ValueError("Invalid audit page")
                if nxt is not None:
                    if not isinstance(nxt, str) or not 0 < len(nxt) <= 16384:
                        raise ValueError("Invalid cursor")
                    marker = hashlib.sha256((key + nxt).encode()).hexdigest()
                    db.execute("INSERT INTO seen_pages VALUES (?)", (marker,))
                for index, row in enumerate(rows):
                    identity = hashlib.sha256(json.dumps([key, cursor, index, row], sort_keys=True).encode()).hexdigest()
                    event = normalize(source, row, identity)
                    if producer:
                        publish(producer, "raw-logs", json.dumps(event).encode(), identity)
                total += len(rows)
                db.execute("INSERT OR REPLACE INTO windows VALUES (?,?)", (key, nxt))
                if nxt is None:
                    return total, True
        return total, False
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=SOURCES)
    parser.add_argument("--state")
    parser.add_argument("--send", action="store_true")
    parser.add_argument("--pages", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.pages <= 100 or (args.send and not args.state):
        parser.error("Supply 1–100 pages and durable --state with --send")
    os.umask(0o077)
    config = json.loads(os.environ["CUTOS_AUDIT_WINDOW"])
    if not config.get("account"):
        parser.error("Set a unique account label")
    if args.source in ("cloudtrail", "vpc"):
        import boto3
        client = boto3.client("cloudtrail" if args.source == "cloudtrail" else "logs",
                              region_name=config["region"])
        fetch = lambda cursor: aws_page(args.source, config, cursor, client)
    else:
        fetch = lambda cursor: api_page(args.source, config["url"], cursor)
    producer = None
    if args.send:
        from confluent_kafka import Producer
        producer = Producer({**json.loads(os.environ["CUTOS_KAFKA_CONFIG"]), "acks": "all",
                             "enable.idempotence": True, "message.timeout.ms": 12000})
    count, complete = collect_pages(args.source, config, args.state, producer, fetch, args.pages)
    print(json.dumps({"sent" if args.send else "validated": count, "complete": complete}))


if __name__ == "__main__":
    main()
