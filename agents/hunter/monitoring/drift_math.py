"""
Pure-Python statistical helpers for Hunter model drift evaluation.

Provides PSI (Population Stability Index), symmetric KL divergence, and
threshold evaluation without requiring NumPy, enabling fast unit testing
and lightweight monitoring scripts.
"""
from __future__ import annotations

import math
from typing import Sequence

_EPS = 1e-8


def _histogram(values: Sequence[float], lo: float, hi: float, bins: int) -> list[int]:
    counts = [0] * bins
    span = max(hi - lo, _EPS)
    for val in values:
        idx = int(((val - lo) / span) * bins)
        if idx < 0:
            idx = 0
        elif idx >= bins:
            idx = bins - 1
        counts[idx] += 1
    return counts


def psi(expected: Sequence[float], actual: Sequence[float], bins: int = 10) -> float:
    """Compute Population Stability Index between baseline and current samples."""
    if not expected or not actual:
        raise ValueError("expected and actual must be non-empty")
    if bins < 2:
        raise ValueError("bins must be >= 2")

    lo = min(min(expected), min(actual))
    hi = max(max(expected), max(actual))
    e_counts = _histogram(expected, lo, hi, bins)
    a_counts = _histogram(actual, lo, hi, bins)
    e_total = float(len(expected))
    a_total = float(len(actual))

    score = 0.0
    for e_c, a_c in zip(e_counts, a_counts):
        e_frac = (e_c / e_total) or _EPS
        a_frac = (a_c / a_total) or _EPS
        score += (a_frac - e_frac) * math.log(a_frac / e_frac)
    return score


def symmetric_kl_divergence(
    p: Sequence[float],
    q: Sequence[float],
    bins: int = 10,
) -> float:
    """Compute symmetric KL divergence between two 1-D numeric distributions."""
    if not p or not q:
        raise ValueError("p and q must be non-empty")
    if bins < 2:
        raise ValueError("bins must be >= 2")

    lo = min(min(p), min(q))
    hi = max(max(p), max(q))
    p_counts = _histogram(p, lo, hi, bins)
    q_counts = _histogram(q, lo, hi, bins)
    p_total = float(len(p))
    q_total = float(len(q))

    kl_pq = 0.0
    kl_qp = 0.0
    for p_c, q_c in zip(p_counts, q_counts):
        p_prob = (p_c / p_total) + _EPS
        q_prob = (q_c / q_total) + _EPS
        kl_pq += p_prob * math.log(p_prob / q_prob)
        kl_qp += q_prob * math.log(q_prob / p_prob)
    return (kl_pq + kl_qp) / 2.0


def evaluate_drift(
    baseline_scores: Sequence[float],
    current_scores: Sequence[float],
    *,
    psi_threshold: float = 0.2,
    kl_threshold: float = 0.15,
    mean_threshold: float = 0.1,
    bins: int = 10,
) -> dict[str, float | bool]:
    """Return drift metrics and overall boolean flag for a single score series."""
    psi_val = psi(baseline_scores, current_scores, bins=bins)
    kl_val = symmetric_kl_divergence(baseline_scores, current_scores, bins=bins)
    b_mean = sum(baseline_scores) / len(baseline_scores)
    c_mean = sum(current_scores) / len(current_scores)
    mean_shift = abs(b_mean - c_mean)
    return {
        "psi": round(psi_val, 6),
        "kl_divergence": round(kl_val, 6),
        "mean_shift": round(mean_shift, 6),
        "drift_detected": bool(
            psi_val > psi_threshold
            or kl_val > kl_threshold
            or mean_shift > mean_threshold
        ),
    }
