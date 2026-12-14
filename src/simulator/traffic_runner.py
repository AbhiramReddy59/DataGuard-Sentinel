import asyncio
import os
import random
from datetime import datetime, timezone

import httpx


SERVICES = [
    ("loyalty_api_svc", "loyalty_points", 180, 0),
    ("warehouse_sync_svc", "inventory_stock", 600, 0),
    ("analytics_bi_svc", "aggregated_metrics", 1000, 0),
    ("support_portal_svc", "ticket_history", 35, 0),
]


def sample_payload(service_id: str) -> dict:
    if service_id == "loyalty_api_svc":
        return {"email": "customer@example.com", "loyalty_id": "123456789012"}
    if service_id == "support_portal_svc":
        return {"phone": "+61 412 345 678", "postcode": "3000"}
    if service_id == "analytics_bi_svc":
        return {"metric": "conversion_rate", "value": round(random.random(), 3)}
    return {"order_count": random.randint(1, 100), "warehouse": "SYD-01"}


async def run() -> None:
    api_url = os.getenv("SENTINEL_API_URL", "http://sentinel-api:8000")
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            hour = datetime.now(timezone.utc).hour
            off_hour_factor = 0.35 if 7 <= hour < 20 else 1.35
            for service_id, domain, normal_rows, _ in SERVICES:
                rows = max(1, int(normal_rows * off_hour_factor * random.uniform(0.75, 1.25)))
                payload = {
                    "service_id": service_id,
                    "target_domain": domain,
                    "row_count": rows,
                    "pagination_offset": random.randint(0, 500),
                    "sample_payload": sample_payload(service_id),
                    "requests_per_min": round(random.uniform(8, 35) * off_hour_factor, 2),
                    "unique_ids_queried": random.randint(5, 180),
                }
                try:
                    await client.post(f"{api_url}/api/v1/proxy/query", json=payload)
                except httpx.HTTPError:
                    pass
            await asyncio.sleep(2)


if __name__ == "__main__":
    asyncio.run(run())
