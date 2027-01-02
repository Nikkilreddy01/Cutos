"""Initialize just the topics used by the single-broker replay."""
import os
import time
from confluent_kafka import KafkaException
from confluent_kafka.admin import AdminClient, NewTopic

TOPICS = ("raw-logs", "security-events", "process-events", "network-events", "triage-scores",
          "anomaly-alerts", "hunter-tasks", "hunter-results", "verifier-results", "feedback-labels",
          "dead-letter")


# Waiting for the HTTP servers alone can race Kafka group assignment on cold start.
REQUIRED = {
    "clif-clickhouse-consumer": {"raw-logs", "triage-scores", "hunter-results", "verifier-results"},
    "clif-triage-agent": {"raw-logs"},
    "clif-hunter-agent": {"hunter-tasks"},
    "clif-verifier-agent": {"hunter-results"},
}


def wait_for_readers(timeout=75):
    admin = AdminClient({"bootstrap.servers": os.environ["KAFKA_BROKERS"]})
    deadline = time.monotonic() + timeout
    pending = set(REQUIRED)
    while time.monotonic() < deadline:
        pending = set(REQUIRED)
        groups = admin.describe_consumer_groups(list(REQUIRED), request_timeout=3)
        for name, future in groups.items():
            try:
                members = future.result().members
            except KafkaException:
                continue  # A cold group may have no coordinator yet.
            assigned = {tp.topic for member in members for tp in member.assignment.topic_partitions}
            if REQUIRED[name] <= assigned:
                pending.remove(name)
        if not pending:
            return
        time.sleep(1)
    raise TimeoutError(f"Missing topic assignments for {sorted(pending)}")


def create_topics():
    admin = AdminClient({"bootstrap.servers": os.environ["KAFKA_BROKERS"]})
    existing = admin.list_topics(timeout=8).topics
    missing = [NewTopic(t, 1, 1, config={"retention.bytes": "134217728", "segment.bytes": "33554432"})
               for t in TOPICS if t not in existing]
    if missing:
        for result in admin.create_topics(missing, request_timeout=15).values():
            result.result()


if __name__ == "__main__":
    create_topics()
