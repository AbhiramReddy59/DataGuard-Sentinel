import asyncio
import os
import random
from datetime import datetime, timezone

import httpx


SERVICES = [
    ("loyalty_api_svc", "loyalty_points", 180, 250),
    ("warehouse_sync_svc", "inventory_stock", 180, 1000),
    ("analytics_bi_svc", "aggregated_metrics", 180, 5000),
    ("support_portal_svc", "ticket_history", 35, 50),
]

NORMAL_PAYLOADS = {
    "loyalty_api_svc": {"loyalty_tier": "gold", "points_balance": 680},
    "warehouse_sync_svc": {"order_count": 12, "warehouse": "SYD-01"},
    "analytics_bi_svc": {"metric": "conversion_rate", "value": 0.37},
    "support_portal_svc": {
        "ticket_status": "open",
        "priority": "normal",
        "category": "billing",
    },
}


def sample_payload(service_id: str) -> dict:
    return NORMAL_PAYLOADS[service_id].copy()


def baseline_query(
    service_id: str,
    domain: str,
    normal_rows: int,
    max_rows: int,
    off_hours: bool,
    rng: random.Random,
) -> dict:
    factor = 0.28 if off_hours else 1.0
    rows = max(
        20,
        min(max_rows, int(normal_rows * factor * rng.uniform(0.92, 1.08))),
    )
    return {
        "service_id": service_id,
        "target_domain": domain,
        "row_count": rows,
        "pagination_offset": int(rng.uniform(80, 160) * factor),
        "sample_payload": sample_payload(service_id),
        "requests_per_min": round(rng.uniform(27, 33) * factor, 2),
        "unique_ids_queried": max(1, int(rng.uniform(70, 90) * factor)),
    }


async def run() -> None:
    api_url = os.getenv("SENTINEL_API_URL", "http://sentinel-api:8000")
    rng = random.Random()
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            hour = datetime.now(timezone.utc).hour
            off_hours = hour < 7 or hour >= 20
            for service_id, domain, normal_rows, max_rows in SERVICES:
                payload = baseline_query(
                    service_id,
                    domain,
                    normal_rows,
                    max_rows,
                    off_hours,
                    rng,
                )
                try:
                    await client.post(f"{api_url}/api/v1/proxy/query", json=payload)
                except httpx.HTTPError:
                    pass
            await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(run())
