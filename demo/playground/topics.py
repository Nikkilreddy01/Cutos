"""Initialize just the topics used by the single-broker replay."""
import os
from confluent_kafka.admin import AdminClient, NewTopic

TOPICS = ("raw-logs", "security-events", "process-events", "network-events", "triage-scores",
          "anomaly-alerts", "hunter-tasks", "hunter-results", "verifier-results", "feedback-labels",
          "dead-letter")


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
