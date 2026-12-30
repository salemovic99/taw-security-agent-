"""The policy language and its evaluation.

A policy version contains one check from a fixed list. Policies are data: they
cannot contain code, commands or regular expressions.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, model_validator

from app.domain.inventory import AssetType, ZoneType, freshness
from app.domain.vulnerability import compare, parse_version

Result = Literal["pass", "fail", "unknown", "not_applicable"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _known_version(value: str) -> str:
    if parse_version(value) is None:
        raise ValueError("use a version such as 130.0")
    return value


Value = Annotated[str, StringConstraints(min_length=1, max_length=100)]
Line = Annotated[str, StringConstraints(min_length=2, max_length=255)]
Values = Annotated[list[Value], Field(min_length=1, max_length=20)]
Lines = Annotated[list[Line], Field(max_length=50)]


class ComplianceRule(_Strict):
    check: Literal["compliance"]
    field: Literal[
        "compliance_status",
        "enrollment_status",
        "protection_status",
        "firewall_status",
        "encryption_status",
        "update_status",
    ]
    allowed: Values


class AssetRule(_Strict):
    check: Literal["asset"]
    field: Literal["management_status", "availability_status", "operating_system"]
    allowed: Values


class ConfigurationRule(_Strict):
    """Compares the beginning of lines, ignoring case and indentation."""

    check: Literal["configuration"]
    must_contain: Lines = []
    must_not_contain: Lines = []

    @model_validator(mode="after")
    def _not_empty(self) -> "ConfigurationRule":
        if not self.must_contain and not self.must_not_contain:
            raise ValueError("enter at least one line")
        return self


class SoftwareRule(_Strict):
    check: Literal["software"]
    product: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    minimum_version: Annotated[Value, AfterValidator(_known_version)]


Rule = Annotated[ComplianceRule | AssetRule | ConfigurationRule | SoftwareRule, Field(discriminator="check")]
RULE: TypeAdapter[Rule] = TypeAdapter(Rule)


class Applicability(_Strict):
    """Empty lists mean every asset."""

    asset_types: list[AssetType] = []
    zone_types: list[ZoneType] = []


@dataclass(frozen=True)
class Observed:
    value: Any
    observed_at: datetime | None
    evidence_id: UUID | None


@dataclass
class Facts:
    asset_type: str
    zone_type: str | None = None
    asset: dict[str, Observed] = field(default_factory=dict)
    compliance: dict[str, Observed] = field(default_factory=dict)
    configuration: Observed | None = None
    # Product name in lower case. A product can be reported more than once.
    software: dict[str, list[Observed]] = field(default_factory=dict)


@dataclass(frozen=True)
class Outcome:
    result: Result
    message: str
    observed: Observed | None = None


def applies(scope: Applicability, facts: Facts) -> bool | None:
    """None: the zone matters but is not known."""
    if scope.asset_types and facts.asset_type not in scope.asset_types:
        return False
    if not scope.zone_types:
        return True
    return None if facts.zone_type is None else facts.zone_type in scope.zone_types


def _one_of(observed: Observed | None, name: str, allowed: Iterable[str]) -> Outcome:
    if observed is None:
        return Outcome("unknown", f"No source reports the {name}.")
    accepted = str(observed.value).casefold() in {value.casefold() for value in allowed}
    return Outcome("pass" if accepted else "fail", f"The {name} is '{observed.value}'.", observed)


def _configuration(rule: ConfigurationRule, observed: Observed | None) -> Outcome:
    if observed is None:
        return Outcome("unknown", "No configuration has been imported.")
    lines = [" ".join(str(line).casefold().split()) for line in observed.value]

    def present(wanted: str) -> bool:
        text = " ".join(wanted.casefold().split())
        return any(line == text or line.startswith(f"{text} ") for line in lines)

    missing = [line for line in rule.must_contain if not present(line)]
    forbidden = [line for line in rule.must_not_contain if present(line)]
    # Not the whole configuration: the evaluation only needs the lines that matter.
    found = Observed({"missing": missing, "forbidden": forbidden}, observed.observed_at, observed.evidence_id)
    if not missing and not forbidden:
        return Outcome("pass", "The configuration matches the policy.", found)
    parts = [f"missing: {', '.join(missing)}"] if missing else []
    parts += [f"not allowed: {', '.join(forbidden)}"] if forbidden else []
    return Outcome("fail", f"Configuration lines {'; '.join(parts)}.", found)


def _software(rule: SoftwareRule, facts: Facts) -> Outcome:
    if not facts.software:
        return Outcome("unknown", "No source reports the software of this asset.")
    installed = facts.software.get(rule.product.casefold())
    if not installed:
        return Outcome("not_applicable", f"{rule.product} is not reported on this asset.")
    minimum = parse_version(rule.minimum_version)
    unclear = None
    for item in installed:
        version = parse_version(item.value)
        if version is None or minimum is None:
            unclear = item
        elif compare(version, minimum) < 0:
            message = f"{rule.product} {item.value} is older than {rule.minimum_version}."
            return Outcome("fail", message, item)
    if unclear:
        return Outcome("unknown", f"The version of {rule.product} cannot be compared.", unclear)
    return Outcome("pass", f"{rule.product} is recent enough.", installed[0])


def evaluate(rule: Rule, scope: Applicability, facts: Facts, now: datetime, stale_after: timedelta) -> Outcome:
    """Missing or old information gives "unknown", never "pass" or "fail"."""
    in_scope = applies(scope, facts)
    if in_scope is False:
        return Outcome("not_applicable", "The policy does not cover this asset.")
    if in_scope is None:
        return Outcome("unknown", "The network zone of the asset is not known.")
    if isinstance(rule, ComplianceRule):
        outcome = _one_of(facts.compliance.get(rule.field), rule.field.replace("_", " "), rule.allowed)
    elif isinstance(rule, AssetRule):
        outcome = _one_of(facts.asset.get(rule.field), rule.field.replace("_", " "), rule.allowed)
    elif isinstance(rule, ConfigurationRule):
        outcome = _configuration(rule, facts.configuration)
    else:
        outcome = _software(rule, facts)
    if outcome.observed and freshness(outcome.observed.observed_at, now, stale_after) != "current":
        return Outcome("unknown", "The latest information is too old for a decision.", outcome.observed)
    return outcome
