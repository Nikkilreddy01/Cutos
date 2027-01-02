"""Evaluate a candidate trigger-score calibration against later analyst reviews."""
import json
import math
from agents.hunter.monitoring.drift_math import evaluate_drift
from scripts.ops.control_drift import fetch_rows

QUERY = """
SELECT event_id, tupleElement(review, 1) AS outcome, tupleElement(review, 2) AS score,
       toUnixTimestamp64Milli(reviewed_at) AS reviewed_ms
FROM (
    SELECT event_id, argMax(tuple(toString(label), original_combined), tuple(timestamp, feedback_id)) AS review,
           max(timestamp) AS reviewed_at
    FROM clif_logs.feedback_labels
    WHERE timestamp >= now() - INTERVAL 90 DAY AND timestamp <= now64(3) AND analyst_id != ''
    GROUP BY event_id
)
WHERE outcome IN ('true_positive', 'false_positive')
ORDER BY reviewed_at DESC, event_id LIMIT 20000
SETTINGS max_execution_time=10, max_threads=2, max_rows_to_read=2000000, max_memory_usage=268435456
FORMAT JSONEachRow
"""


def evaluate(rows):
    samples = sorted((int(r["reviewed_ms"]), float(r["score"]), int(r["outcome"] == "true_positive"))
                     for r in rows)
    if any(not math.isfinite(x) or not 0 <= x <= 1 for _, x, _ in samples):
        raise ValueError("Out-of-range trigger score")
    result = dict(samples=len(samples), mode="shadow", status="insufficient_labels")
    if len(samples) < 200:
        return result
    cutoff = samples[len(samples)*3//4][0]
    train = [row for row in samples if row[0] < cutoff]
    test = [row for row in samples if row[0] >= cutoff]
    if len(train) < 150 or min(sum(y == label for _, _, y in group)
                               for group in (train, test) for label in (0, 1)) < 10:
        return result

    # Pool adjacent violators on the training split, grouping ties before fitting.
    blocks = []
    for _, score, label in sorted(train, key=lambda row: row[1]):
        if blocks and blocks[-1][0] == score:
            blocks[-1][1] += label
            blocks[-1][2] += 1
        else:
            blocks.append([score, label, 1])
    fitted = []
    for block in blocks:
        fitted.append(block)
        while len(fitted) > 1:
            a, b = fitted[-2:]
            if a[1]*b[2] <= b[1]*a[2]:
                break
            fitted[-2:] = [[b[0], a[1]+b[1], a[2]+b[2]]]

    from bisect import bisect_left
    bounds = [x for x, _, _ in fitted]
    rates = [positive/count for _, positive, count in fitted]

    def candidate(score):
        return rates[min(bisect_left(bounds, score), len(rates)-1)]

    result.update(status="evaluated", train=len(train), holdout=len(test), cutoff_ms=cutoff,
                  blocks=len(fitted), drift=evaluate_drift([x for _, x, _ in train], [x for _, x, _ in test]),
                  baseline_brier=sum((x-y)**2 for _, x, y in test)/len(test),
                  candidate_brier=sum((candidate(x)-y)**2 for _, x, y in test)/len(test))
    return result


if __name__ == "__main__":
    print(json.dumps(evaluate(fetch_rows(QUERY)), sort_keys=True))
