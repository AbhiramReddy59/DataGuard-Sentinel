import sys
from pathlib import Path
import os

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.sentinel.anomaly_engine import AnomalyEngine


def generate_baseline(seed: int = 42, event_count: int = 15_000) -> np.ndarray:
    rng = np.random.default_rng(seed)
    hour = rng.integers(0, 24, event_count)
    workday_factor = np.where((hour >= 8) & (hour <= 18), 1.0, 0.28)
    rows = rng.normal(180 * workday_factor, 35 * workday_factor).clip(20, 500)
    rpm = rng.normal(30 * workday_factor, 8 * workday_factor).clip(2, 90)
    pagination = rng.normal(120 * workday_factor, 90).clip(0, 900)
    unique_ids = rng.normal(80 * workday_factor, 25 * workday_factor).clip(1, 300)
    off_hours = ((hour < 7) | (hour >= 20)).astype(int)
    return np.column_stack([rows, rpm, pagination, unique_ids, off_hours])


def main() -> None:
    os.makedirs("models", exist_ok=True)
    engine = AnomalyEngine()
    engine.fit_baseline(generate_baseline())
    engine.save("models/anomaly_baseline.joblib")
    print("Generated models/anomaly_baseline.joblib from 15,000 deterministic events")


if __name__ == "__main__":
    main()
