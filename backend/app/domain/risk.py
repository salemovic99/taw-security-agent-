"""Deterministic risk scoring. No AI is involved.

Every factor is a number from 0 to 100, or None when the evidence is missing.
"""

from dataclasses import astuple, dataclass, fields
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

WEIGHTS = {
    "technical_severity": 30,
    "asset_criticality": 25,
    "network_exposure": 20,
    "threat_relevance": 15,
    "missing_controls": 10,
}
# The lowest score of each level. Everything below "medium" is low.
THRESHOLDS = {"critical": 85, "high": 65, "medium": 40}

SEVERITY = {"critical": 100, "high": 80, "medium": 50, "low": 20, "informational": 0}
ZONE_EXPOSURE = {
    "guest": 90,
    "wireless": 70,
    "server": 60,
    "corporate": 50,
    "voice": 40,
    "cctv": 40,
    "management": 30,
}
EDGE_DEVICES = {"gateway", "firewall"}


@dataclass(frozen=True)
class Factors:
    technical_severity: int | None = None
    asset_criticality: int | None = None
    network_exposure: int | None = None
    threat_relevance: int | None = None
    missing_controls: int | None = None


@dataclass(frozen=True)
class Score:
    value: Decimal | None
    level: str | None
    coverage: Decimal
    is_provisional: bool


def _round(value: Decimal) -> Decimal:
    return value.quantize(Decimal("0.01"), ROUND_HALF_UP)


def level_for(score: Decimal, thresholds: dict[str, Any]) -> str:
    for level in ("critical", "high", "medium"):
        if score >= Decimal(str(thresholds[level])):
            return level
    return "low"


def calculate(factors: Factors, weights: dict[str, Any], thresholds: dict[str, Any]) -> Score:
    """The weighted average of the known factors.

    With a missing factor the score is provisional and never below "medium":
    a gap in the evidence must not look like a small risk.
    """
    names = [f.name for f in fields(Factors)]
    known = [
        (Decimal(str(weights[name])), Decimal(value))
        for name, value in zip(names, astuple(factors), strict=True)
        if value is not None
    ]
    total = sum((Decimal(str(weights[name])) for name in names), Decimal(0))
    known_weight = sum((weight for weight, _ in known), Decimal(0))
    is_provisional = len(known) < len(names)
    coverage = _round(known_weight / total * 100)
    if not known_weight:
        return Score(None, None, coverage, True)
    value = _round(sum((weight * factor for weight, factor in known), Decimal(0)) / known_weight)
    if is_provisional:
        value = max(value, _round(Decimal(str(thresholds["medium"]))))
    return Score(value, level_for(value, thresholds), coverage, is_provisional)


def exposure(asset_type: str | None, zone_type: str | None) -> int | None:
    if asset_type in EDGE_DEVICES:
        return 100
    return ZONE_EXPOSURE.get(zone_type) if zone_type else None


def share_of_failed_controls(passed: int, failed: int) -> int | None:
    """None without any clear result: not having checked is not the same as having controls."""
    return round(100 * failed / (passed + failed)) if passed + failed else None
