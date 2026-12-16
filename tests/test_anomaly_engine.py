from scripts.train_baseline import generate_baseline
from src.sentinel.anomaly_engine import AnomalyEngine


def test_training_replay_has_zero_nominal_false_flags():
    engine = AnomalyEngine()
    replay = generate_baseline()
    engine.fit_baseline(replay)
    scores = engine.score_batch(replay)
    volume_exceeded = (replay[:, 0] > 750).any() or (replay[:, 2] > 10_000).any()
    assert len(replay) == 15_000
    assert not volume_exceeded.any()
    assert scores.shape == (15_000,)
    assert (scores > 0).sum() == 0


def test_volume_ceiling_triggers_immediately():
    engine = AnomalyEngine()
    result = engine.score(
        "support_portal_svc",
        rows=151,
        requests_per_min=10,
        pagination_depth=20,
        unique_ids=10,
    )
    assert result.triggered
    assert result.severity == "CRITICAL"
    assert result.rule_code == "VOLUME_CEILING"
    assert result.threat_type == "BEHAVIORAL_ANOMALY"


def test_pagination_ceiling_triggers_immediately():
    engine = AnomalyEngine()
    result = engine.score(
        "loyalty_api_svc",
        rows=100,
        requests_per_min=10,
        pagination_depth=10_001,
        unique_ids=10,
    )
    assert result.rule_code == "VOLUME_CEILING"


def test_slow_drift_warning_after_calibration_window():
    engine = AnomalyEngine()
    for index in range(20):
        baseline_offset = index % 5 - 2
        engine.score(
            "loyalty_api_svc",
            100,
            20 + baseline_offset,
            100,
            50,
            False,
        )
    result = None
    for requests_per_min in range(22, 60):
        result = engine.score(
            "loyalty_api_svc",
            100,
            requests_per_min,
            100,
            50,
            False,
        )
        if result.rule_code == "ROLLING_DRIFT":
            break
    assert result is not None
    assert result.triggered
    assert result.rule_code == "ROLLING_DRIFT"
    assert result.threat_type == "BEHAVIORAL_DRIFT"
