from dataclasses import dataclass


@dataclass(frozen=True)
class Policy:
    permitted_domains: frozenset[str]
    denied_domains: frozenset[str]
    max_rows: int


POLICIES = {
    "loyalty_api_svc": Policy(
        frozenset({"loyalty_points", "offer_catalog"}),
        frozenset({"identity_vault", "hr_staff_records"}),
        250,
    ),
    "warehouse_sync_svc": Policy(
        frozenset({"inventory_stock", "fulfillment_orders"}),
        frozenset({"identity_vault", "loyalty_points"}),
        1000,
    ),
    "analytics_bi_svc": Policy(
        frozenset({"aggregated_metrics"}),
        frozenset({"identity_vault", "loyalty_points", "inventory_stock", "fulfillment_orders", "hr_staff_records", "bulk_exports"}),
        5000,
    ),
    "support_portal_svc": Policy(
        frozenset({"ticket_history", "masked_profiles"}),
        frozenset({"hr_staff_records", "bulk_exports"}),
        50,
    ),
}


def enforce_policy(service_id: str, target_domain: str, row_count: int) -> tuple[bool, str | None, str | None]:
    policy = POLICIES.get(service_id)
    if policy is None:
        return False, "UNKNOWN_SERVICE", f"Unknown service account: {service_id}"
    if target_domain not in policy.permitted_domains:
        return False, "CROSS_DOMAIN_FORBIDDEN", f"{service_id} cannot access {target_domain}"
    if row_count > policy.max_rows:
        return True, "ROW_LIMIT_WARNING", f"Query requests {row_count} rows; account limit is {policy.max_rows}"
    return True, None, None
