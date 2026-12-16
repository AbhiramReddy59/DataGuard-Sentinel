import random

from scripts.train_baseline import generate_baseline_dataset
from src.sentinel.anomaly_engine import AnomalyEngine
from src.sentinel.pii_scanner import scan_and_redact
from src.sentinel.policy_engine import enforce_policy
from src.simulator.traffic_runner import SERVICES, baseline_query


def test_nominal_simulator_traffic_stays_inside_all_gates(tmp_path):
    engine = AnomalyEngine()
    vectors, service_ids = generate_baseline_dataset()
    engine.fit_baseline(vectors, service_ids)
    artifact_path = tmp_path / "baseline.joblib"
    engine.save(str(artifact_path))
    engine = AnomalyEngine(str(artifact_path))

    for service_id, _, _, _ in SERVICES:
        assert engine.has_reference(service_id, False)
        assert engine.has_reference(service_id, True)
    rng = random.Random(42)

    for off_hours in (False, True):
        for _ in range(20):
            for service_id, domain, normal_rows, max_rows in SERVICES:
                query = baseline_query(
                    service_id,
                    domain,
                    normal_rows,
                    max_rows,
                    off_hours,
                    rng,
                )
                allowed, rule_code, _ = enforce_policy(
                    query["service_id"],
                    query["target_domain"],
                    query["row_count"],
                )
                _, _, findings = scan_and_redact(query["sample_payload"])
                anomaly = engine.score(
                    service_id,
                    query["row_count"],
                    query["requests_per_min"],
                    query["pagination_offset"],
                    query["unique_ids_queried"],
                    off_hours,
                )

                assert allowed
                assert rule_code is None
                assert findings == []
                assert not anomaly.triggered

    engine.reset_baselines()
    assert all(
        engine.has_reference(service_id, off_hours)
        for service_id, _, _, _ in SERVICES
        for off_hours in (False, True)
    )
