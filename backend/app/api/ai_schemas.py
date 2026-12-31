from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import Field, StringConstraints

from app.api.schemas import In, Out
from app.domain.ai import FindingAgent, SiteAgent

ReviewStatus = Literal["pending", "accepted", "rejected"]
Classification = Literal["internal", "confidential"]
DocumentType = Literal["policy", "procedure", "guideline", "reference"]
DocumentStatus = Literal["draft", "approved", "rejected", "retired"]
MAX_DOCUMENT_CHARS = 200_000


class RunOut(Out):
    id: UUID
    site_id: UUID
    finding_id: UUID | None
    agent_type: str | None
    status: str | None
    error_message: str | None
    input_tokens: int | None
    output_tokens: int | None
    duration_ms: int | None
    started_at: datetime | None
    completed_at: datetime | None
    actor_name: str | None = None
    analysis_id: UUID | None = None


class AnalysisCreate(In):
    agent_type: FindingAgent | SiteAgent
    finding_id: UUID | None = None
    site_id: UUID | None = None


class AnalysisOut(Out):
    id: UUID
    finding_id: UUID | None
    summary: str | None
    confidence: str | None
    review_status: str | None
    created_at: datetime
    agent_type: str | None = None
    site_id: UUID | None = None
    requested_by_name: str | None = None


class AnalysisDetail(AnalysisOut):
    observed_facts: list[Any] | None
    business_impact: str | None
    recommendations: list[Any] | None
    unknowns: list[Any] | None
    summary_sources: list[str] = []
    inconsistencies: list[Any] = []
    sources: list[dict[str, Any]] = []
    suspicious_sources: list[str] = []
    model_name: str | None = None
    prompt_version: str | None = None
    reviewed_by_name: str | None = None


class AnalysisReview(In):
    decision: Literal["accepted", "rejected"]


class ConversationCreate(In):
    site_id: UUID


class ConversationUpdate(In):
    title: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    status: Literal["active", "archived"] | None = None


class ConversationOut(Out):
    id: UUID
    site_id: UUID
    title: str | None
    status: str | None
    created_at: datetime
    updated_at: datetime


class MessageCreate(In):
    conversation_id: UUID
    content: Annotated[str, StringConstraints(min_length=3, max_length=1500)]


class MessageOut(Out):
    id: UUID
    conversation_id: UUID
    message_role: str
    content: str | None
    created_at: datetime
    # Of the question: how far the answer is.
    run_status: str | None = None
    run_error: str | None = None
    # Of the answer.
    statements: list[Any] = []
    recommendations: list[Any] = []
    unknowns: list[Any] = []
    confidence: str | None = None
    suspicious_sources: list[str] = []
    sources: list[dict[str, Any]] = []


class DocumentCreate(In):
    title: Annotated[str, Field(min_length=1, max_length=255)]
    site_id: UUID | None = None
    document_type: DocumentType
    classification: Classification = "internal"
    version: Annotated[str, Field(min_length=1, max_length=50)]
    source_reference: Annotated[str, Field(max_length=500)] | None = None
    content: Annotated[str, Field(min_length=1, max_length=MAX_DOCUMENT_CHARS)]


class DocumentDecision(In):
    decision: Literal["approved", "rejected"]


class DocumentOut(Out):
    id: UUID
    site_id: UUID | None
    title: str | None
    document_type: str | None
    classification: str | None
    version: str | None
    status: str | None
    source_reference: str | None
    created_by: UUID | None
    created_at: datetime
    updated_at: datetime
    # False until the AI worker has prepared the document.
    is_searchable: bool = False


class DocumentDetail(DocumentOut):
    content: str
