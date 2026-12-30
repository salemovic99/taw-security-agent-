"""Phase 3 rules that need no database."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.db.base import FINDING_STATUSES
from app.domain.lifecycle import FINDING_CHANGES, NEEDS_REASON, TASK_CHANGES
from app.domain.permissions import ALL_PERMISSIONS
from app.domain.policy import RULE, Applicability, Facts, Observed, evaluate
from app.domain.risk import (
    THRESHOLDS,
    WEIGHTS,
    Factors,
    calculate,
    exposure,
    level_for,
    share_of_failed_controls,
)
from app.domain.vulnerability import is_affected, parse_version

NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)
STALE = timedelta(hours=72)


# --- Risk --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "level"),
    [
        ("100", "critical"),
        ("85", "critical"),
        ("84.99", "high"),
        ("65", "high"),
        ("64.99", "medium"),
        ("40", "medium"),
        ("39.99", "low"),
        ("0", "low"),
    ],
)
def test_risk_level_boundaries(score, level):
    assert level_for(Decimal(score), THRESHOLDS) == level


def test_weights_are_those_of_the_specification():
    assert list(WEIGHTS.values()) == [30, 25, 20, 15, 10]


def test_score_is_the_weighted_sum_and_repeatable():
    factors = Factors(80, 60, 50, 20, 100)
    score = calculate(factors, WEIGHTS, THRESHOLDS)
    assert score.value == Decimal("62.00")  # 24 + 15 + 10 + 3 + 10
    assert (score.level, score.coverage, score.is_provisional) == ("medium", Decimal("100.00"), False)
    assert calculate(factors, WEIGHTS, THRESHOLDS) == score


def test_complete_evidence_may_give_a_low_risk():
    score = calculate(Factors(0, 0, 0, 0, 0), WEIGHTS, THRESHOLDS)
    assert (score.value, score.level, score.is_provisional) == (0, "low", False)


@pytest.mark.parametrize("missing", list(WEIGHTS))
def test_missing_evidence_is_never_low(missing):
    values = dict.fromkeys(WEIGHTS, 0) | {missing: None}
    score = calculate(Factors(**values), WEIGHTS, THRESHOLDS)
    assert score.is_provisional
    assert score.level == "medium"
    assert score.coverage == 100 - WEIGHTS[missing]


def test_no_evidence_gives_no_score():
    score = calculate(Factors(), WEIGHTS, THRESHOLDS)
    assert (score.value, score.level, score.coverage, score.is_provisional) == (None, None, 0, True)


def test_unknown_factors_stay_unknown():
    assert exposure("laptop", None) is None
    assert exposure("gateway", None) == 100
    assert exposure("laptop", "guest") > exposure("laptop", "management")
    assert share_of_failed_controls(0, 0) is None
    assert share_of_failed_controls(3, 1) == 25


# --- Versions ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "ranges", "expected"),
    [
        ("9.9", [{"before": "10.0"}], True),  # numbers, not text
        ("10.0", [{"before": "10.0"}], False),
        ("10.0.0", [{"exact": "10"}], True),
        ("5.9", [{"from": "6.0", "before": "6.5"}], False),
        ("6.0", [{"from": "6.0", "before": "6.5"}], True),
        ("3.0", [{"before": "2.0"}, {"exact": "3.0"}], True),
        ("7.0-beta", [{"before": "8.0"}], None),
        (None, [{"before": "8.0"}], None),
        ("7.0", [], None),
        ("7.0", [{"before": "unknown"}], None),
        ("7.0", [{}], None),
    ],
)
def test_affected_versions(version, ranges, expected):
    assert is_affected(version, ranges) is expected


def test_version_parsing():
    assert parse_version("v1.2.3") == (1, 2, 3)
    assert parse_version("1.2a") is None


# --- Policies ----------------------------------------------------------------


def observed(value, age=timedelta(hours=1)):
    return Observed(value, NOW - age, uuid4())


def result(rule, facts, **scope):
    return evaluate(RULE.validate_python(rule), Applicability(**scope), facts, NOW, STALE).result


ENCRYPTION = {"check": "compliance", "field": "encryption_status", "allowed": ["enabled"]}


def test_compliance_rule():
    assert result(ENCRYPTION, Facts("laptop", compliance={"encryption_status": observed("Enabled")})) == "pass"
    assert result(ENCRYPTION, Facts("laptop", compliance={"encryption_status": observed("disabled")})) == "fail"
    assert result(ENCRYPTION, Facts("laptop")) == "unknown"


@pytest.mark.parametrize("value", ["enabled", "disabled"])
def test_old_information_decides_nothing(value):
    facts = Facts("laptop", compliance={"encryption_status": observed(value, timedelta(days=4))})
    assert result(ENCRYPTION, facts) == "unknown"


def test_applicability():
    facts = Facts("printer", compliance={"encryption_status": observed("disabled")})
    assert result(ENCRYPTION, facts, asset_types=["laptop"]) == "not_applicable"
    assert result(ENCRYPTION, facts, zone_types=["guest"]) == "unknown"  # its zone is not known
    facts.zone_type = "guest"
    assert result(ENCRYPTION, facts, zone_types=["guest"]) == "fail"


def test_configuration_rule():
    facts = Facts("switch", configuration=observed(["hostname demo", " service  telnet", "ntp server 192.0.2.1"]))

    def check(contain=(), exclude=()):
        rule = {"check": "configuration", "must_contain": list(contain), "must_not_contain": list(exclude)}
        return result(rule, facts)

    assert check(exclude=["service telnet"]) == "fail"
    assert check(exclude=["service tel"]) == "pass"  # whole words only
    assert check(contain=["NTP server"]) == "pass"
    assert check(contain=["logging host"]) == "fail"


def test_software_rule():
    rule = {"check": "software", "product": "Demo Browser", "minimum_version": "130.0"}

    def check(*versions):
        return result(rule, Facts("laptop", software={"demo browser": [observed(v) for v in versions]}))

    assert check("130.0") == "pass"
    assert check("131.0", "99.0") == "fail"
    assert check("131.0", "nightly") == "unknown"
    assert result(rule, Facts("laptop")) == "unknown"
    assert result(rule, Facts("laptop", software={"other": [observed("1")]})) == "not_applicable"


@pytest.mark.parametrize(
    "rule",
    [
        {"check": "shell", "command": "id"},
        ENCRYPTION | {"command": "id"},
        ENCRYPTION | {"field": "password"},
        ENCRYPTION | {"allowed": []},
        {"check": "configuration"},
        {"check": "software", "product": "x", "minimum_version": "latest"},
    ],
)
def test_other_rules_are_refused(rule):
    with pytest.raises(ValidationError):
        RULE.validate_python(rule)


# --- Lifecycle ---------------------------------------------------------------


def test_lifecycle_is_complete_and_uses_known_permissions():
    assert set(FINDING_CHANGES) == set(FINDING_STATUSES)
    for changes in (*FINDING_CHANGES.values(), *TASK_CHANGES.values()):
        assert set(changes.values()) <= ALL_PERMISSIONS
    assert {s for changes in FINDING_CHANGES.values() for s in changes} <= set(FINDING_STATUSES)


def test_important_paths():
    into = {s: {start for start, c in FINDING_CHANGES.items() if s in c} for s in FINDING_STATUSES}
    assert into["resolved"] == {"awaiting_validation"}
    assert into["risk_accepted"] == set()  # only through an approved exception
    assert "resolved" in NEEDS_REASON
