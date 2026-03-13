"""
CLIF XAI Backend Service (port 8200)
=====================================
FastAPI service providing SHAP-based explanations for the dashboard.

Endpoints:
  GET  /xai/status       → service health + model metadata
  GET  /model/features   → global feature importance (Gini impurity)
  POST /explain          → per-event SHAP attribution + classification
"""
from __future__ import annotations

import json
import logging
import os
import pickle
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-8s %(name)s — %(message)s",
)
logger = logging.getLogger("clif.xai")

# ── Configuration ────────────────────────────────────────────────────────────

MODEL_DIR = os.getenv("MODEL_DIR", "/models")
MODEL_LGBM_PATH = os.getenv("MODEL_LGBM_PATH", f"{MODEL_DIR}/lgbm_v6.0.0.onnx")
FEATURE_COLS_PATH = os.getenv("FEATURE_COLS_PATH", f"{MODEL_DIR}/feature_cols.pkl")
MANIFEST_PATH = os.getenv("MANIFEST_PATH", f"{MODEL_DIR}/manifest.json")
LGBM_TXT_PATH = os.getenv("LGBM_TXT_PATH", f"{MODEL_DIR}/lgbm_v6.0.0.txt")
TOP_K = int(os.getenv("SHAP_TOP_K", "10"))
HOST = os.getenv("XAI_HOST", "0.0.0.0")
PORT = int(os.getenv("XAI_PORT", "8200"))

# ── Feature display names ────────────────────────────────────────────────────

DISPLAY_NAMES = {
    "hour_of_day": "Hour of Day",
    "day_of_week": "Day of Week",
    "severity_numeric": "Severity Level",
    "source_type_numeric": "Source Type",
    "src_bytes": "Source Bytes",
    "dst_bytes": "Destination Bytes",
    "event_freq_1m": "Event Frequency (1m)",
    "protocol": "Protocol",
    "dst_port": "Destination Port",
    "threat_intel_flag": "Threat Intel Match",
    "duration": "Duration",
    "same_srv_rate": "Same Service Rate",
    "diff_srv_rate": "Different Service Rate",
    "serror_rate": "SYN Error Rate",
    "rerror_rate": "REJ Error Rate",
    "count": "Connection Count",
    "srv_count": "Service Count",
    "dst_host_count": "Dest Host Count",
    "dst_host_srv_count": "Dest Host Service Count",
}

FEATURE_CATEGORIES = {
    "hour_of_day": "temporal",
    "day_of_week": "temporal",
    "severity_numeric": "metadata",
    "source_type_numeric": "metadata",
    "src_bytes": "traffic",
    "dst_bytes": "traffic",
    "event_freq_1m": "frequency",
    "protocol": "network",
    "dst_port": "network",
    "threat_intel_flag": "threat_intel",
    "duration": "temporal",
    "same_srv_rate": "behavior",
    "diff_srv_rate": "behavior",
    "serror_rate": "error",
    "rerror_rate": "error",
    "count": "frequency",
    "srv_count": "frequency",
    "dst_host_count": "behavior",
    "dst_host_srv_count": "behavior",
}

# ── Global state ─────────────────────────────────────────────────────────────

app = FastAPI(title="CLIF XAI Service", version="1.0.0")

_lgbm_session = None
_lgbm_input_name: str = ""
_feature_cols: List[str] = []
_manifest: Dict[str, Any] = {}
_feature_importance: Dict[str, int] = {}
_ready = False


def _load_models() -> None:
    """Load ONNX model, feature columns, manifest, and feature importances."""
    global _lgbm_session, _lgbm_input_name, _feature_cols, _manifest
    global _feature_importance, _ready

    import onnxruntime as ort

    # Feature columns
    fc_path = Path(FEATURE_COLS_PATH)
    if fc_path.exists():
        with open(fc_path, "rb") as f:
            _feature_cols = pickle.load(f)
        logger.info("Feature columns loaded: %d", len(_feature_cols))
    else:
        logger.warning("feature_cols.pkl not found — using hardcoded defaults")
        _feature_cols = list(DISPLAY_NAMES.keys())

    # Manifest
    mp = Path(MANIFEST_PATH)
    if mp.exists():
        with open(mp) as f:
            _manifest = json.load(f)
        logger.info("Manifest loaded: %s", _manifest.get("version", "?"))

    # LightGBM ONNX
    lgbm_path = Path(MODEL_LGBM_PATH)
    if not lgbm_path.exists():
        logger.error("LightGBM ONNX not found: %s", MODEL_LGBM_PATH)
        return

    opts = ort.SessionOptions()
    opts.inter_op_num_threads = 1
    opts.intra_op_num_threads = 2
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    _lgbm_session = ort.InferenceSession(
        str(lgbm_path), providers=["CPUExecutionProvider"], sess_options=opts,
    )
    _lgbm_input_name = _lgbm_session.get_inputs()[0].name
    logger.info("LightGBM ONNX loaded: %s", lgbm_path)

    # Feature importance from LightGBM text model
    txt_path = Path(LGBM_TXT_PATH)
    if txt_path.exists():
        _parse_feature_importance(txt_path)
    else:
        logger.warning("LightGBM text file not found — no global importance")

    _ready = True
    logger.info("XAI service ready (features=%d, top_k=%d)", len(_feature_cols), TOP_K)


def _parse_feature_importance(txt_path: Path) -> None:
    """Parse feature_importances section from LightGBM text model file."""
    global _feature_importance
    in_section = False
    for line in txt_path.read_text().splitlines():
        if line.strip() == "feature_importances:":
            in_section = True
            continue
        if in_section:
            m = re.match(r"^(\w+)=(\d+)$", line.strip())
            if m:
                _feature_importance[m.group(1)] = int(m.group(2))
            else:
                break  # End of section
    logger.info("Parsed %d feature importances", len(_feature_importance))


def _predict(X: np.ndarray) -> np.ndarray:
    """Run LightGBM inference. Returns anomaly probability array."""
    if X.dtype != np.float32:
        X = X.astype(np.float32)
    results = _lgbm_session.run(None, {_lgbm_input_name: X})
    if len(results) >= 2:
        return np.array(
            [d.get(1, d.get("1", 0.0)) for d in results[1]], dtype=np.float64,
        )
    return np.clip(np.array(results[0], dtype=np.float64).flatten(), 0.0, 1.0)


def _shap_explain(X_single: np.ndarray) -> Dict[str, Any]:
    """Perturbation-based SHAP attribution for a single event."""
    base_score = float(_predict(X_single)[0])
    contributions = []
    for i, fname in enumerate(_feature_cols):
        perturbed = X_single.copy()
        perturbed[0, i] = 0.0
        delta = base_score - float(_predict(perturbed)[0])
        contributions.append((fname, delta, float(X_single[0, i])))

    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    top = contributions[:TOP_K]

    # Build structured output
    features_out = []
    category_agg: Dict[str, float] = {}
    for name, delta, raw_val in top:
        cat = FEATURE_CATEGORIES.get(name, "other")
        features_out.append({
            "feature": name,
            "display_name": DISPLAY_NAMES.get(name, name),
            "shap_value": round(delta, 6),
            "abs_shap_value": round(abs(delta), 6),
            "feature_value": round(raw_val, 4),
            "raw_value": round(raw_val, 4),
            "impact": "positive" if delta > 0 else "negative",
            "category": cat,
        })
        category_agg[cat] = category_agg.get(cat, 0) + abs(delta)

    # Waterfall data
    waterfall = {
        "base_value": 0.5,
        "output_value": round(base_score, 6),
        "features": [
            {"feature": DISPLAY_NAMES.get(n, n), "value": round(d, 6)}
            for n, d, _ in top
        ],
    }

    # Human-readable summary
    parts = [
        f"{DISPLAY_NAMES.get(n, n)}={v:.2f} ({'+' if d > 0 else ''}{d:.4f})"
        for n, d, v in top[:5]
    ]
    drivers = f"Score {base_score:.4f} driven by: {', '.join(parts)}" if parts else ""

    return {
        "top_features": features_out,
        "waterfall": waterfall,
        "prediction_drivers": drivers,
        "category_attribution": {k: round(v, 6) for k, v in category_agg.items()},
        "model_type": "LightGBM (Binary)",
        "explainer_type": "Perturbation-based",
    }


def _classify_score(score: float) -> Dict[str, Any]:
    """Classify an anomaly score into attack/benign with category + severity."""
    is_attack = score >= 0.5
    if score >= 0.95:
        severity = "critical"
        category = "High-Confidence Attack"
    elif score >= 0.85:
        severity = "high"
        category = "Likely Attack"
    elif score >= 0.70:
        severity = "medium"
        category = "Suspicious Activity"
    elif score >= 0.50:
        severity = "low"
        category = "Possible Anomaly"
    else:
        severity = "info"
        category = "Normal" if score < 0.3 else "Low-Risk"
    return {
        "is_attack": is_attack,
        "confidence": round(score if is_attack else (1.0 - score), 4),
        "category": category,
        "severity": severity,
    }


# ── Startup ──────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    _load_models()


# ── Endpoints ────────────────────────────────────────────────────────────────

@app.get("/xai/status")
async def xai_status():
    lgbm_info = _manifest.get("lgbm", {})
    return {
        "available": _ready,
        "explainer_type": "Perturbation-based (per-feature zeroing)",
        "feature_count": len(_feature_cols),
        "top_k": TOP_K,
        "model_types": {
            "binary": "LightGBMClassifier",
            "multiclass": "N/A",
        },
        "model_version": _manifest.get("version", "unknown"),
        "trained_at": _manifest.get("trained_at"),
        "metrics": lgbm_info.get("metrics", {}),
    }


@app.get("/model/features")
async def model_features():
    total_imp = max(sum(_feature_importance.values()), 1)
    features = []
    for fname in _feature_cols:
        imp = _feature_importance.get(fname, 0)
        features.append({
            "feature": fname,
            "display_name": DISPLAY_NAMES.get(fname, fname),
            "importance": round(imp / total_imp, 6),
            "category": FEATURE_CATEGORIES.get(fname, "other"),
        })
    features.sort(key=lambda f: f["importance"], reverse=True)
    return {"features": features, "total_features": len(_feature_cols)}


@app.post("/explain")
async def explain_event(request: Request):
    if not _ready:
        return JSONResponse(
            {"error": "XAI service not ready"}, status_code=503,
        )

    body = await request.json()

    # Build feature vector from request body
    vals = []
    for fname in _feature_cols:
        v = body.get(fname, 0.0)
        try:
            vals.append(float(v))
        except (TypeError, ValueError):
            vals.append(0.0)

    X = np.array([vals], dtype=np.float32)
    score = float(_predict(X)[0])

    classification = _classify_score(score)
    xai_data = _shap_explain(X)

    return {
        **classification,
        "explanation": xai_data["prediction_drivers"],
        "xai": xai_data,
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "ready": _ready}


# ── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT, log_level="info")
