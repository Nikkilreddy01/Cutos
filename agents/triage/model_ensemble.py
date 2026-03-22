"""
CLIF Triage Agent v8 — 2-Model Ensemble
==========================================
Loads and runs batched inference on:
  1. LightGBM  (ONNX)  — supervised classifier  (weight 0.85)
  2. Autoencoder (ONNX) — reconstruction anomaly  (weight 0.15)

Both models expect a 60-feature vector in canonical order (7 layers).

v8 changes:
  - 60-feature vector (Shared Core 9, Network 15, Auth 8, DNS 8, Web 7, Email 7, Cloud 6)
  - LightGBM: 742 trees, F1=0.9447, AUC=0.9957, ONNX=4.32MB
  - Autoencoder: 60→192→128→16→128→192→60, 77,004 params, AUC-ROC=0.8052
  - No AE feature masking (all features stateless, no EWMA in feature vector)
  - Single-call batch inference (no row-by-row loop)
  - Feature scaler loaded from JSON (same scaler used in training)
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

import config
from feature_extractor import FEATURE_NAMES, NUM_FEATURES

logger = logging.getLogger("clif.triage.ensemble")


# ── Feature Scaler ──────────────────────────────────────────────────────────

class FeatureScaler:
    """
    Z-score feature normalization with per-feature mean/std.
    Both LightGBM and Autoencoder were trained on z-scored features,
    so all models must receive scaled inputs at inference time.
    """

    def __init__(self, scaler_path: str):
        path = Path(scaler_path)
        if not path.exists():
            logger.warning("Feature scaler not found at %s — using identity", scaler_path)
            self._mean = np.zeros(NUM_FEATURES, dtype=np.float32)
            self._std = np.ones(NUM_FEATURES, dtype=np.float32)
            self._loaded = False
            return

        with open(path, "r") as f:
            data = json.load(f)

        self._mean = np.array(data["mean"], dtype=np.float32)
        self._std = np.array(data["std"], dtype=np.float32)
        # Avoid division by zero
        self._std[self._std < 1e-8] = 1.0
        self._loaded = True

        if len(self._mean) != NUM_FEATURES:
            raise ValueError(
                f"Scaler has {len(self._mean)} features but expected {NUM_FEATURES}"
            )
        logger.info("Feature scaler loaded from %s (%d features)", scaler_path, NUM_FEATURES)

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Scale features: (X - mean) / std. Input shape: (N, 60)."""
        return (X - self._mean) / self._std

    @property
    def is_loaded(self) -> bool:
        return self._loaded


# ── LightGBM ONNX ──────────────────────────────────────────────────────────

class LightGBMONNX:
    """
    LightGBM served via ONNX Runtime for deterministic, batched inference.
    Outputs anomaly probability in [0, 1].
    """

    def __init__(self, model_path: str):
        import onnxruntime as ort

        if not Path(model_path).exists():
            raise FileNotFoundError(f"LightGBM ONNX model not found: {model_path}")

        self._session = ort.InferenceSession(
            model_path,
            providers=["CPUExecutionProvider"],
            sess_options=self._session_options(),
        )
        self._input_name = self._session.get_inputs()[0].name
        logger.info(
            "LightGBM ONNX loaded: %s (input=%s)",
            model_path, self._input_name,
        )

    @staticmethod
    def _session_options():
        import onnxruntime as ort
        import multiprocessing

        opts = ort.SessionOptions()
        num_cores = multiprocessing.cpu_count()
        opts.inter_op_num_threads = max(2, num_cores // 2)
        opts.intra_op_num_threads = max(2, num_cores // 2)
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        return opts

    def predict_batch(self, X: np.ndarray) -> np.ndarray:
        """
        Predict anomaly probabilities for a batch.

        Args:
            X: shape (N, 60), float32

        Returns:
            scores: shape (N,), float64, probability of class=1 (anomalous)
        """
        if X.dtype != np.float32:
            X = X.astype(np.float32)

        results = self._session.run(None, {self._input_name: X})

        # ONNX LightGBM classifiers output [labels, probabilities_list]
        if len(results) >= 2:
            prob_list = results[1]
            scores = np.array(
                [d.get(1, d.get("1", 0.0)) for d in prob_list],
                dtype=np.float64,
            )
        else:
            scores = np.array(results[0], dtype=np.float64).flatten()

        return np.clip(scores, 0.0, 1.0)


# ── Autoencoder ONNX ────────────────────────────────────────────────────────

class AutoencoderONNX:
    """
    Autoencoder anomaly detector served via ONNX Runtime.

    Architecture (trained):
        60 → 192 → 128 → 16 → 128 → 192 → 60  (77,004 params)

    Anomaly score = reconstruction_error / p99_training_error
    Per-source-type calibration normalizes across log heterogeneity.
    """

    def __init__(
        self,
        model_path: str,
        calibration_path: str,
        masked_indices: tuple = (),
    ):
        import onnxruntime as ort

        if not Path(model_path).exists():
            raise FileNotFoundError(f"Autoencoder ONNX not found: {model_path}")

        self._session = ort.InferenceSession(
            model_path,
            providers=["CPUExecutionProvider"],
            sess_options=self._session_options(),
        )
        self._input_name = self._session.get_inputs()[0].name
        self._n_features = self._session.get_inputs()[0].shape[-1] or 60

        # Precompute boolean mask for unmasked features used in MSE.
        # Masked (stateful) features are zeroed before inference and must
        # be excluded from the reconstruction error to avoid artificial
        # score inflation.
        self._unmasked_mask = np.ones(self._n_features, dtype=bool)
        if masked_indices:
            self._unmasked_mask[list(masked_indices)] = False
        self._n_unmasked = int(self._unmasked_mask.sum())

        # Load per-source-type calibration
        self._calibration = self._load_calibration(calibration_path)

        logger.info(
            "Autoencoder ONNX loaded: %s (calibration types: %d, "
            "unmasked features: %d/%d)",
            model_path, len(self._calibration),
            self._n_unmasked, self._n_features,
        )

    @staticmethod
    def _session_options():
        import onnxruntime as ort
        import multiprocessing

        opts = ort.SessionOptions()
        num_cores = multiprocessing.cpu_count()
        opts.inter_op_num_threads = max(2, num_cores // 2)
        opts.intra_op_num_threads = max(2, num_cores // 2)
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        return opts

    @staticmethod
    def _load_calibration(path: str) -> Dict[str, Dict[str, float]]:
        """
        Load per-source-type calibration: {source_type: {p99_error, p50_error}}.
        Falls back to a global default if file not found.
        """
        cal_path = Path(path)
        if not cal_path.exists():
            logger.warning(
                "AE calibration not found at %s — using default p99=0.05", path
            )
            return {"_default": {"p99_error": 0.05, "p50_error": 0.01}}

        with open(cal_path, "r") as f:
            data = json.load(f)

        # Validate structure
        if "_default" not in data:
            data["_default"] = {"p99_error": 0.05, "p50_error": 0.01}

        return data

    def predict_batch(
        self,
        X_scaled: np.ndarray,
        source_types: Optional[List[str]] = None,
    ) -> np.ndarray:
        """
        Predict anomaly scores via reconstruction error.

        Args:
            X_scaled: shape (N, 60), float32 — ALREADY z-scaled
            source_types: list of N source type strings for calibration

        Returns:
            scores: shape (N,), float64 in [0, 1]
        """
        if X_scaled.dtype != np.float32:
            X_scaled = X_scaled.astype(np.float32)

        # Forward pass: input → reconstruction
        results = self._session.run(None, {self._input_name: X_scaled})
        reconstructed = results[0]  # shape (N, 32)

        # MSE per-sample — only on unmasked features.
        # Masked features are zeroed in the input but the AE reconstructs
        # them to non-zero values, creating artificial error that saturates
        # scores to 1.0 for attack events.
        diff_sq = (X_scaled - reconstructed) ** 2
        if self._n_unmasked < self._n_features:
            mse = diff_sq[:, self._unmasked_mask].mean(axis=1)
        else:
            mse = diff_sq.mean(axis=1)  # no masking — original behaviour

        # Per-source-type calibration
        # Uses log-based normalization instead of linear (MSE/p99).
        # Linear normalization clips to 1.0 when MSE > p99, destroying
        # all discriminative power for OOD data.  Log-based preserves
        # relative ordering: score = log1p(MSE/p99) / log1p(100).
        #   MSE ≈ 0    → score ≈ 0.00
        #   MSE = p99   → score ≈ 0.15
        #   MSE = 10×p99 → score ≈ 0.52  (meaningful spread)
        #   MSE ≥ 100×p99 → score = 1.00
        _LOG1P_100 = np.log1p(100.0)
        n = len(mse)
        scores = np.zeros(n, dtype=np.float64)
        default_cal = self._calibration["_default"]

        if source_types and len(source_types) == n:
            for i in range(n):
                cal = self._calibration.get(source_types[i], default_cal)
                p99 = cal.get("p99_error", default_cal["p99_error"])
                if p99 < 1e-10:
                    p99 = default_cal["p99_error"]
                raw_ratio = mse[i] / p99
                scores[i] = min(1.0, np.log1p(raw_ratio) / _LOG1P_100)
        else:
            p99 = default_cal["p99_error"]
            raw_ratios = mse / max(p99, 1e-10)
            scores = np.minimum(1.0, np.log1p(raw_ratios) / _LOG1P_100)

        return np.clip(scores, 0.0, 1.0)

    def get_reconstruction_errors(self, X_scaled: np.ndarray) -> np.ndarray:
        """Return raw MSE per sample (for calibration and monitoring)."""
        if X_scaled.dtype != np.float32:
            X_scaled = X_scaled.astype(np.float32)
        results = self._session.run(None, {self._input_name: X_scaled})
        reconstructed = results[0]
        diff_sq = (X_scaled - reconstructed) ** 2
        if self._n_unmasked < self._n_features:
            return diff_sq[:, self._unmasked_mask].mean(axis=1)
        return diff_sq.mean(axis=1)


# ── Model Manifest ──────────────────────────────────────────────────────────

def load_manifest(manifest_path: str) -> Dict[str, Any]:
    """
    Load model manifest with version, feature list, training metadata.
    Used for version tracking and train/serve skew detection.
    """
    path = Path(manifest_path)
    if not path.exists():
        logger.warning("Model manifest not found at %s", manifest_path)
        return {
            "version": "v8-unknown",
            "features": FEATURE_NAMES,
            "num_features": NUM_FEATURES,
        }

    with open(path, "r") as f:
        manifest = json.load(f)

    # Validate feature list matches
    manifest_features = manifest.get("features", [])
    if manifest_features and manifest_features != FEATURE_NAMES:
        logger.error(
            "TRAIN/SERVE SKEW: Manifest features (%d) != extractor features (%d)",
            len(manifest_features), NUM_FEATURES,
        )
        mismatched = [
            (i, mf, ef)
            for i, (mf, ef) in enumerate(zip(manifest_features, FEATURE_NAMES))
            if mf != ef
        ]
        for idx, mf, ef in mismatched[:5]:
            logger.error("  Feature %d: manifest=%s, extractor=%s", idx, mf, ef)

    return manifest


# ── Ensemble Orchestrator ───────────────────────────────────────────────────

class ModelEnsemble:
    """
    2-model ensemble: LightGBM + Autoencoder.

    Provides batch inference with weighted score fusion.
    Score fusion post-processing (kill-chain, cross-host, IOC)
    is handled by the ScoreFusion class.
    """

    def __init__(self):
        self._lgbm: Optional[LightGBMONNX] = None
        self._autoencoder: Optional[AutoencoderONNX] = None
        self._scaler: Optional[FeatureScaler] = None
        self._manifest: Dict[str, Any] = {}
        self._ready = False
        self._load_time_ms = 0.0

    def load(self) -> None:
        """Load all models, scaler, and manifest. Called once at startup."""
        t0 = time.monotonic()

        # Load manifest first (for version validation)
        self._manifest = load_manifest(config.MANIFEST_PATH)
        logger.info("Model manifest: version=%s", self._manifest.get("version", "?"))

        # Feature scaler (required for autoencoder)
        self._scaler = FeatureScaler(config.FEATURE_SCALER_PATH)

        # LightGBM
        self._lgbm = LightGBMONNX(config.MODEL_LGBM_PATH)

        # Autoencoder (pass masked indices so MSE excludes zeroed features)
        self._autoencoder = AutoencoderONNX(
            config.MODEL_AUTOENCODER_PATH,
            config.MODEL_AE_CALIBRATION_PATH,
            masked_indices=config.AE_MASKED_INDICES,
        )

        self._load_time_ms = (time.monotonic() - t0) * 1000
        self._ready = True
        logger.info("Ensemble loaded in %.1f ms", self._load_time_ms)

    def predict_batch(
        self,
        X: np.ndarray,
        source_types: Optional[List[str]] = None,
    ) -> Dict[str, np.ndarray]:
        """
        Run both models on a batch of 60-feature vectors.

        Args:
            X: shape (N, 60), float32 — raw (unscaled) feature matrix
            source_types: list of N source type strings for AE calibration

        Returns:
            Dict with:
                "lgbm_scores":  (N,) float64
                "ae_scores":    (N,) float64
                "combined":     (N,) float64 — weighted sum
        """
        if not self._ready:
            raise RuntimeError("ModelEnsemble.load() not called")

        n = X.shape[0]

        # Z-score scale once — both models were trained on scaled features
        X_scaled = self._scaler.transform(X)

        # LightGBM: trained on z-scored features (extract_features_v8.py scales before saving)
        lgbm_scores = self._lgbm.predict_batch(X_scaled)

        # Autoencoder: also uses z-scaled features, with masked indices zeroed
        X_ae = X_scaled.copy()
        if config.AE_MASKED_INDICES:
            X_ae[:, config.AE_MASKED_INDICES] = 0.0
        ae_scores = self._autoencoder.predict_batch(X_ae, source_types)

        # Cap AE scores to prevent saturation dominating the combined score
        ae_scores = np.clip(ae_scores, 0.0, config.AE_SCORE_CAP)

        # Weighted combination
        combined = (
            lgbm_scores * config.LGBM_WEIGHT
            + ae_scores * config.AUTOENCODER_WEIGHT
        )
        combined = np.clip(combined, 0.0, 1.0)

        return {
            "lgbm_scores": lgbm_scores,
            "ae_scores": ae_scores,
            "combined": combined,
        }

    def selftest(self) -> bool:
        """
        Run a self-test with synthetic data to verify model loading.
        Called at startup before accepting Kafka messages.
        """
        try:
            X_test = np.random.randn(10, NUM_FEATURES).astype(np.float32)
            result = self.predict_batch(X_test)

            for key in ("lgbm_scores", "ae_scores", "combined"):
                assert key in result, f"Missing key: {key}"
                assert result[key].shape == (10,), f"Bad shape for {key}"
                assert np.all(np.isfinite(result[key])), f"Non-finite in {key}"

            logger.info(
                "Selftest passed: lgbm=[%.4f,%.4f], ae=[%.4f,%.4f], combined=[%.4f,%.4f]",
                result["lgbm_scores"].min(), result["lgbm_scores"].max(),
                result["ae_scores"].min(), result["ae_scores"].max(),
                result["combined"].min(), result["combined"].max(),
            )
            return True

        except Exception as e:
            logger.error("Selftest FAILED: %s", e, exc_info=True)
            return False

    @property
    def is_ready(self) -> bool:
        return self._ready

    @property
    def manifest(self) -> Dict[str, Any]:
        return self._manifest

    def get_stats(self) -> Dict[str, Any]:
        return {
            "ready": self._ready,
            "load_time_ms": self._load_time_ms,
            "manifest_version": self._manifest.get("version", "unknown"),
            "scaler_loaded": self._scaler.is_loaded if self._scaler else False,
            "feature_count": NUM_FEATURES,
            "lgbm_weight": config.LGBM_WEIGHT,
            "ae_weight": config.AUTOENCODER_WEIGHT,
        }
