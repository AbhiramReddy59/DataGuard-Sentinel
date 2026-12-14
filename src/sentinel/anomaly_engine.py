from collections import defaultdict, deque
from dataclasses import dataclass
from time import time

import numpy as np
from joblib import dump, load
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.sentinel.policy_engine import POLICIES


FEATURE_COUNT = 5
DRIFT_WINDOW_SIZE = 10


@dataclass
class AnomalyResult:
    score: float
    severity: str
    rule_code: str | None
    summary: str
    triggered: bool


class AnomalyEngine:
    def __init__(self, artifact_path: str | None = None) -> None:
        self.scaler: StandardScaler | None = None
        self.model: IsolationForest | None = None
        self.decision_threshold: float | None = None
        self.baselines: dict[str, deque[tuple[float, np.ndarray]]] = defaultdict(
            lambda: deque(maxlen=1800)
        )
        self.references: dict[str, tuple[np.ndarray, np.ndarray]] = {}
        if artifact_path:
            try:
                artifact = load(artifact_path)
                self.scaler = artifact["scaler"]
                self.model = artifact["model"]
                self.decision_threshold = artifact["decision_threshold"]
            except (FileNotFoundError, OSError, KeyError):
                self.fit_fallback()

    def fit_fallback(self) -> None:
        rng = np.random.default_rng(42)
        rows = rng.integers(20, 220, 1500)
        rpm = rng.uniform(8, 45, 1500)
        offset = rng.integers(0, 800, 1500)
        unique_ids = rng.integers(2, 150, 1500)
        off_hours = rng.integers(0, 2, 1500)
        baseline = np.column_stack([rows, rpm, offset, unique_ids, off_hours]).astype(float)
        self.scaler = StandardScaler().fit(baseline)
        self.model = IsolationForest(
            contamination=0.01,
            random_state=42,
            n_estimators=100,
        ).fit(self.scaler.transform(baseline))
        self.decision_threshold = float(
            self.model.decision_function(self.scaler.transform(baseline)).min()
        )

    def save(self, artifact_path: str) -> None:
        if self.scaler is None or self.model is None:
            self.fit_fallback()
        dump(
            {
                "scaler": self.scaler,
                "model": self.model,
                "decision_threshold": self.decision_threshold,
            },
            artifact_path,
        )

    def score(self, service_id: str, rows: int, requests_per_min: float,
              pagination_depth: int, unique_ids: int, off_hours: bool = False) -> AnomalyResult:
        vector = np.array(
            [[rows, requests_per_min, pagination_depth, unique_ids, int(off_hours)]],
            dtype=float,
        )

        policy = POLICIES.get(service_id)
        if policy and (rows > policy.max_rows * 3 or pagination_depth > 10_000):
            return AnomalyResult(
                score=1.0,
                severity="CRITICAL",
                rule_code="VOLUME_CEILING",
                summary="Deterministic row or pagination ceiling exceeded",
                triggered=True,
            )

        now = time()
        window = self.baselines[service_id]
        cutoff = now - 3600
        while window and window[0][0] < cutoff:
            window.popleft()
        reference = self.references.get(service_id)
        if reference is None:
            window.append((now, vector[0]))
            if len(window) >= 10:
                baseline = np.vstack([item[1] for item in window])
                self.references[service_id] = (
                    baseline.mean(axis=0),
                    baseline.std(axis=0),
                )
        else:
            means, stds = reference
            window.append((now, vector[0]))
            recent = np.vstack([item[1] for item in list(window)[-DRIFT_WINDOW_SIZE:]])
            deviations = np.abs(recent.mean(axis=0) - means)
            if np.any(deviations > 8 * np.maximum(stds, 1e-9)):
                drift_result = AnomalyResult(
                    score=float(np.max(deviations / np.maximum(stds, 1e-9))),
                    severity="WARNING",
                    rule_code="ROLLING_DRIFT",
                    summary="A behavioral feature exceeded the per-service 8-sigma drift gate",
                    triggered=True,
                )
                return drift_result

        self._ensure_model()
        score = float(self.score_batch(vector)[0])
        triggered = score > 0
        if triggered:
            return AnomalyResult(
                score=score,
                severity="WARNING",
                rule_code="ISOLATION_FOREST",
                summary="The multivariate behavioral vector differs from the calibrated baseline",
                triggered=True,
            )
        return AnomalyResult(score=score, severity="NOMINAL", rule_code=None,
                             summary="Behavior within calibrated range", triggered=False)

    def reset_baselines(self) -> None:
        self.baselines.clear()
        self.references.clear()

    def _ensure_model(self) -> None:
        if self.scaler is None or self.model is None or self.decision_threshold is None:
            self.fit_fallback()

    def fit_baseline(self, vectors: np.ndarray) -> None:
        if vectors.shape[1] != FEATURE_COUNT:
            raise ValueError("baseline must contain five behavioral features")
        self.scaler = StandardScaler().fit(vectors)
        self.model = IsolationForest(
            contamination=0.01,
            random_state=42,
            n_estimators=100,
        ).fit(self.scaler.transform(vectors))
        self.decision_threshold = float(
            self.model.decision_function(self.scaler.transform(vectors)).min()
        )

    def score_batch(self, vectors: np.ndarray) -> np.ndarray:
        self._ensure_model()
        transformed = self.scaler.transform(vectors)
        decisions = self.model.decision_function(transformed)
        return np.clip(
            (self.decision_threshold - decisions) / max(abs(self.decision_threshold), 1e-9),
            0.0,
            1.0,
        )
