"""Deterministic, explainable criticality scoring and asset categorisation."""

FACTOR_WEIGHTS = [
    ("customer_facing", "Customer-Facing", 3),
    ("confidential_or_secret_data", "Confidential/Secret Data", 3),
    ("production_environment", "Production Environment", 2),
    ("third_party_hosted", "Third-Party Hosted", 1),
    ("financial_transaction_capability", "Financial Transaction Capability", 3),
]


def score_to_tier(score: int) -> str:
    if score >= 10:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def compute_criticality(asset: dict) -> dict:
    breakdown = []
    total = 0
    for field, label, weight in FACTOR_WEIGHTS:
        active = bool(asset[field])
        contribution = weight if active else 0
        total += contribution
        breakdown.append({
            "factor": field,
            "label": label,
            "weight": weight,
            "active": active,
            "contribution": contribution,
        })
    tier = score_to_tier(total)
    return {"score": total, "tier": tier, "breakdown": breakdown}


# ---------------------------------------------------------------------------
# Asset Categorization (M2): rule-based category derivation from the
# questionnaire answers, kept separate from the criticality *tier* above.
# A category drives which risk templates get suggested (risk_engine.py).
# ---------------------------------------------------------------------------
def derive_category(asset: dict) -> str:
    if asset.get("financial_transaction_capability") and asset.get("customer_facing"):
        return "Customer-Facing Financial Assistant"
    if asset.get("customer_facing"):
        return "Customer-Facing Conversational AI"
    if asset.get("third_party_hosted") and not asset.get("confidential_or_secret_data"):
        return "Third-Party Hosted Internal Tool"
    if asset.get("confidential_or_secret_data"):
        return "Internal AI Handling Sensitive Data"
    return "General Internal AI Tool"
