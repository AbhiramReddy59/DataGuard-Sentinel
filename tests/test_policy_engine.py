from fastapi.testclient import TestClient

from src.api.main import app
from src.sentinel.policy_engine import enforce_policy


def test_cross_domain_policy_is_denied():
    allowed, code, _ = enforce_policy(
        "loyalty_api_svc",
        "identity_vault",
        20,
    )
    assert not allowed
    assert code == "CROSS_DOMAIN_FORBIDDEN"


def test_row_limit_is_reported():
    allowed, code, detail = enforce_policy("support_portal_svc", "ticket_history", 51)
    assert allowed
    assert code == "ROW_LIMIT_WARNING"
    assert "50" in detail


def test_cross_domain_api_returns_rfc7807_403():
    with TestClient(app) as client:
        response = client.post("/api/v1/proxy/query", json={
            "service_id": "loyalty_api_svc",
            "target_domain": "identity_vault",
            "row_count": 10,
            "pagination_offset": 0,
        })
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["status"] == 403
