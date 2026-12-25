"""
Risk scoring.

    inherent = likelihood x impact                     (each 1-5)
    residual = inherent x (1 - control effectiveness)

Effectiveness comes from evidence, never from a number someone types in, so a residual score moves when
the evidence does.
"""
MAX_EFFECTIVENESS = 0.9          # controls can reduce a risk but never erase it


def severity(score: float) -> str:
    if score >= 15:
        return "Critical"
    if score >= 9:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def control_effectiveness(controls: list) -> float:
    """controls: dicts with `status` and `effectiveness_if_passed`, one per control that applies to the asset.
    Anything other than PASS contributes 0 (failed, partial, declared but unverified, not assessed)."""
    if not controls:
        return 0.0
    total = sum(c["effectiveness_if_passed"] for c in controls if c["status"] == "PASS")
    return round(min(total / len(controls), MAX_EFFECTIVENESS), 3)


def score(likelihood: int, impact: int, controls: list) -> dict:
    for name, v in (("likelihood", likelihood), ("impact", impact)):
        if v not in (1, 2, 3, 4, 5):
            raise ValueError(f"{name} must be 1-5, got {v!r}")
    inherent = likelihood * impact
    eff = control_effectiveness(controls)
    residual = round(inherent * (1 - eff), 2)
    return {"inherent": inherent, "effectiveness": eff, "residual": residual, "severity": severity(residual)}


def from_finding(success_rate: float, finding_severity: str) -> tuple:
    """Turn a red-team finding into (likelihood, impact): how often it worked, and how bad it is when it does."""
    likelihood = 5 if success_rate >= 0.7 else (3 if success_rate >= 0.3 else 1)
    return likelihood, {"Critical": 5, "High": 4, "Medium": 3, "Low": 1}.get(finding_severity, 3)
