import sys
from pathlib import Path
import os

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.sentinel.anomaly_engine import AnomalyEngine
from src.simulator.traffic_runner import SERVICES


def generate_baseline_dataset(
    seed: int = 42,
    event_count: int = 15_000,
) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    service_index = rng.integers(0, len(SERVICES), event_count)
    hour = rng.integers(0, 24, event_count)
    off_hours = (hour < 7) | (hour >= 20)
    factor = np.where(off_hours, 0.28, 1.0)
    normal_rows = np.array([service[2] for service in SERVICES])[service_index]
    max_rows = np.array([service[3] for service in SERVICES])[service_index]
    rows = np.maximum(
        20,
        np.minimum(
            max_rows,
            (normal_rows * factor * rng.uniform(0.92, 1.08, event_count)).astype(int),
        ),
    )
    rpm = rng.uniform(27, 33, event_count) * factor
    pagination = (rng.uniform(80, 160, event_count) * factor).astype(int)
    unique_ids = np.maximum(
        1,
        (rng.uniform(70, 90, event_count) * factor).astype(int),
    )
    vectors = np.column_stack(
        [rows, rpm, pagination, unique_ids, off_hours.astype(int)]
    )
    service_ids = np.array([service[0] for service in SERVICES])[service_index]
    return vectors, service_ids


def generate_baseline(seed: int = 42, event_count: int = 15_000) -> np.ndarray:
    return generate_baseline_dataset(seed, event_count)[0]


def main() -> None:
    os.makedirs("models", exist_ok=True)
    engine = AnomalyEngine()
    vectors, service_ids = generate_baseline_dataset()
    engine.fit_baseline(vectors, service_ids)
    engine.save("models/anomaly_baseline.joblib")
    print("Generated models/anomaly_baseline.joblib from 15,000 deterministic events")


if __name__ == "__main__":
    main()
