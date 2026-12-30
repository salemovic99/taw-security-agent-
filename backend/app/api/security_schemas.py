"""Request and response bodies of the policy, vulnerability, finding, risk and remediation endpoints."""

from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, PlainSerializer, StringConstraints

from app.api.schemas import In, Out
from app.domain.policy import Applicability, Rule

Severity = Literal["critical", "high", "medium", "low", "informational"]
RiskLevel = Literal["critical", "high", "medium", "low"]
FindingStatus = Literal[
    "new",
    "in_review",
    "confirmed",
    "remediation_planned",
    "in_progress",
    "awaiting_validation",
    "resolved",
    "false_positive",
    "risk_accepted",
    "reopened",
]
TaskStatus = Literal["open", "in_progress", "completed", "verified", "cancelled"]
Number = Annotated[Decimal, PlainSerializer(float, return_type=float)]
Title = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Name200 = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Text50 = Annotated[str, StringConstraints(min_length=1, max_length=50)]
LongText = Annotated[str, StringConstraints(min_length=1, max_length=5000)]
Reason = Annotated[str, StringConstraints(min_length=5, max_length=2000)]
Factor = Annotated[int, Field(ge=0, le=100)]


# --- Policies ----------------------------------------------------------------


class VersionContent(In):
    rule: Rule
    applicability: Applicability = Applicability()
    default_severity: Severity
    change_summary: Annotated[str, StringConstraints(max_length=2000)] | None = None

    def columns(self) -> dict[str, Any]:
        return {
            "expected_state": self.rule.model_dump(mode="json"),
            "applicability": self.applicability.model_dump(mode="json"),
            "default_severity": self.default_severity,
            "change_summary": self.change_summary,
        }


class PolicyCreate(VersionContent):
    site_id: UUID | None = None
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9_-]{1,99}$")]
    name: Name200
    category: Text50 = "general"
    description: LongText | None = None
    framework_reference: Annotated[str, StringConstraints(max_length=150)] | None = None


class PolicyUpdate(In):
    name: Name200 = ""
    category: Text50 = "general"
    description: LongText | None = None
    framework_reference: Annotated[str, StringConstraints(max_length=150)] | None = None


class PolicyOut(Out):
    id: UUID
    site_id: UUID | None
    code: str
    name: str
    category: str | None
    description: str | None
    status: str | None
    framework_reference: str | None


class VersionOut(Out):
    id: UUID
    policy_id: UUID
    version: int
    expected_state: dict[str, Any] | None
    applicability: dict[str, Any] | None
    default_severity: str | None
    change_summary: str | None
    status: str | None
    created_by: UUID | None
    approved_by: UUID | None
    published_at: datetime | None


class EvaluationOut(Out):
    id: UUID
    site_id: UUID
    asset_id: UUID
    policy_version_id: UUID
    evidence_id: UUID | None
    result: str
    expected_value: dict[str, Any] | None
    observed_value: dict[str, Any] | None
    evaluation_message: str | None
    evaluated_at: datetime
    asset_name: str = ""
    policy_name: str = ""
    policy_version: int = 0


class RunRequest(In):
    site_id: UUID


class RunResult(Out):
    message: str


# --- Vulnerabilities ---------------------------------------------------------


class AdvisoryOut(Out):
    id: UUID
    advisory_identifier: str
    source: str
    title: str | None
    vendor: str | None
    product: str | None
    affected_versions: list[Any] | None
    severity: str | None
    cvss_score: Number | None
    reference_url: str | None
    remediation_summary: str | None
    published_at: datetime | None


class MatchOut(Out):
    id: UUID
    asset_id: UUID
    evidence_id: UUID
    match_status: str
    review_status: str | None
    confidence: str | None
    matching_reason: str | None
    first_observed_at: datetime | None
    last_observed_at: datetime | None
    asset_name: str = ""
    site_id: UUID | None = None
    advisory: AdvisoryOut | None = None


class MatchReview(In):
    match_status: Literal["confirmed", "rejected"]


# --- Findings ----------------------------------------------------------------


class FindingOut(Out):
    id: UUID
    site_id: UUID
    asset_id: UUID | None
    finding_code: str
    title: str
    category: str | None
    severity: str
    confidence: str | None
    status: str
    source_type: str | None
    owner_id: UUID | None
    occurrence_count: int
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    due_at: datetime | None
    resolved_at: datetime | None
    asset_name: str | None = None
    # The adjusted score if there is one, otherwise the calculated score.
    risk_score: Number | None = None
    risk_level: str | None = None
    risk_is_provisional: bool | None = None


class LinkedEvidence(Out):
    evidence_id: UUID
    evidence_type: str | None
    relationship_type: str | None
    observed_at: datetime | None


class HistoryOut(Out):
    id: UUID
    previous_status: str | None
    new_status: str | None
    action: str | None
    reason: str | None
    changed_at: datetime
    actor_name: str | None = None


class CommentOut(Out):
    id: UUID
    comment: str
    created_at: datetime
    author_name: str | None = None


class FindingDetail(FindingOut):
    description: str | None
    owner_name: str | None
    # Status changes that the signed-in user may make now.
    allowed_changes: list[str]
    evidence: list[LinkedEvidence]
    history: list[HistoryOut]
    comments: list[CommentOut]


class FindingUpdate(In):
    owner_id: UUID | None = None
    due_at: AwareDatetime | None = None


class FindingStatusChange(In):
    status: FindingStatus
    reason: Reason | None = None
    evidence_id: UUID | None = None


class CommentCreate(In):
    comment: LongText


# --- Risk --------------------------------------------------------------------


class ScoringVersionOut(Out):
    version: int
    name: str | None
    factor_weights: dict[str, Any]
    severity_thresholds: dict[str, Any]
    status: str | None


class AssessmentOut(Out):
    id: UUID
    finding_id: UUID
    technical_severity: int | None
    asset_criticality: int | None
    network_exposure: int | None
    threat_relevance: int | None
    missing_controls: int | None
    calculated_score: Number | None
    adjusted_score: Number | None
    confidence: str | None
    evidence_coverage: Number | None
    risk_level: str | None
    is_provisional: bool
    justification: str | None
    reviewed_by: UUID | None
    assessed_at: datetime


class AssessmentCreate(In):
    """Omitted factors are calculated."""

    finding_id: UUID
    network_exposure: Factor | None = None
    threat_relevance: Factor | None = None
    missing_controls: Factor | None = None
    adjusted_score: Annotated[Decimal, Field(ge=0, le=100, decimal_places=2)] | None = None
    justification: Reason


class ExceptionCreate(In):
    finding_id: UUID
    justification: Reason
    compensating_controls: LongText | None = None
    expires_at: AwareDatetime


class ExceptionDecision(In):
    decision: Literal["approved", "rejected", "revoked"]
    reason: Reason


class ExceptionOut(Out):
    id: UUID
    finding_id: UUID
    requested_by: UUID
    approved_by: UUID | None
    justification: str
    compensating_controls: str | None
    status: str
    starts_at: datetime | None
    expires_at: datetime
    created_at: datetime
    finding_code: str = ""
    finding_title: str = ""
    site_id: UUID | None = None
    requested_by_name: str | None = None


# --- Remediation -------------------------------------------------------------


class PersonOut(Out):
    id: UUID
    display_name: str | None
    email: str


class TaskCreate(In):
    finding_id: UUID
    title: Title
    description: LongText | None = None
    recommended_action: LongText | None = None
    assigned_to: UUID | None = None
    priority: RiskLevel = "medium"
    change_ticket_reference: Annotated[str, StringConstraints(max_length=100)] | None = None
    due_at: AwareDatetime | None = None


class TaskUpdate(In):
    title: Title = ""
    description: LongText | None = None
    recommended_action: LongText | None = None
    assigned_to: UUID | None = None
    priority: RiskLevel = "medium"
    change_ticket_reference: Annotated[str, StringConstraints(max_length=100)] | None = None
    due_at: AwareDatetime | None = None


class TaskStatusChange(In):
    status: TaskStatus
    comment: Reason | None = None
    evidence_id: UUID | None = None


class TaskOut(Out):
    id: UUID
    finding_id: UUID
    task_code: str
    title: str
    description: str | None
    recommended_action: str | None
    assigned_to: UUID | None
    priority: str | None
    status: str | None
    change_ticket_reference: str | None
    due_at: datetime | None
    completed_at: datetime | None
    verified_at: datetime | None
    finding_code: str = ""
    finding_title: str = ""
    site_id: UUID | None = None
    assigned_name: str | None = None
    allowed_changes: list[str] = []
