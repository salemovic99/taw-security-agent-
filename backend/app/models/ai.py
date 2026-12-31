"""Module H: AI and knowledge base (tables 35-42)."""

import uuid
from datetime import datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import (
    CONFIDENCES,
    Base,
    Created,
    Identified,
    Json,
    JsonList,
    Timestamps,
    actor,
    bigint,
    fk,
    flag,
    idx,
    one_of,
    str20,
    str30,
    str50,
    str100,
    str128,
    str150,
    str255,
)


class AiModel(Identified, Timestamps, Base):
    __tablename__ = "ai_models"

    name: Mapped[str150 | None]
    provider: Mapped[str50 | None]
    model_identifier: Mapped[str150]
    model_version: Mapped[str100 | None]
    configuration: Mapped[Json | None]
    is_active: Mapped[bool] = flag(False)


class AiRun(Identified, Base):
    __tablename__ = "ai_runs"

    site_id: Mapped[uuid.UUID] = fk("sites")
    actor_id: Mapped[uuid.UUID | None] = actor()
    model_id: Mapped[uuid.UUID] = fk("ai_models")
    finding_id: Mapped[uuid.UUID | None] = fk("security_findings")
    agent_type: Mapped[str50 | None]
    workflow_name: Mapped[str100 | None]
    workflow_version: Mapped[str50 | None]
    prompt_version: Mapped[str50 | None]
    status: Mapped[str30 | None]
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    duration_ms: Mapped[bigint | None]
    error_message: Mapped[str | None]
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]


class AiAnalysis(Identified, Created, Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (one_of("confidence", CONFIDENCES),)

    ai_run_id: Mapped[uuid.UUID] = fk("ai_runs")
    finding_id: Mapped[uuid.UUID | None] = fk("security_findings")
    summary: Mapped[str | None]
    observed_facts: Mapped[JsonList | None]
    business_impact: Mapped[str | None]
    recommendations: Mapped[JsonList | None]
    unknowns: Mapped[JsonList | None]
    structured_output: Mapped[Json | None]
    confidence: Mapped[str20 | None]
    review_status: Mapped[str30 | None]
    reviewed_by: Mapped[uuid.UUID | None] = actor()


class AiAnalysisEvidence(Identified, Created, Base):
    __tablename__ = "ai_analysis_evidence"
    __table_args__ = (UniqueConstraint("analysis_id", "evidence_id"),)

    analysis_id: Mapped[uuid.UUID] = fk("ai_analyses", index=False)
    evidence_id: Mapped[uuid.UUID] = fk("evidence")
    reference_label: Mapped[str100 | None]


class AiConversation(Identified, Timestamps, Base):
    __tablename__ = "ai_conversations"

    site_id: Mapped[uuid.UUID] = fk("sites")
    user_id: Mapped[uuid.UUID] = fk("users")
    title: Mapped[str255 | None]
    status: Mapped[str30 | None]


class AiMessage(Identified, Created, Base):
    __tablename__ = "ai_messages"
    __table_args__ = (
        idx("ai_messages", "conversation_id", "created_at"),
        one_of("message_role", ("user", "assistant", "system")),
    )

    conversation_id: Mapped[uuid.UUID] = fk("ai_conversations", index=False)
    ai_run_id: Mapped[uuid.UUID | None] = fk("ai_runs", index=False)
    message_role: Mapped[str20]
    content: Mapped[str | None]
    evidence_references: Mapped[JsonList | None]
    metadata_: Mapped[Json | None] = mapped_column("metadata")


class KnowledgeDocument(Identified, Timestamps, Base):
    __tablename__ = "knowledge_documents"
    __table_args__ = (CheckConstraint("approved_by <> created_by", name="separate_approver"),)

    organization_id: Mapped[uuid.UUID] = fk("organizations")
    site_id: Mapped[uuid.UUID | None] = fk("sites")
    title: Mapped[str255 | None]
    document_type: Mapped[str50 | None]
    source_reference: Mapped[str | None]
    content_hash: Mapped[str128 | None]
    classification: Mapped[str30 | None]
    version: Mapped[str50 | None]
    status: Mapped[str30 | None]
    created_by: Mapped[uuid.UUID | None] = actor()
    approved_by: Mapped[uuid.UUID | None] = actor()


class KnowledgeChunk(Identified, Created, Base):
    __tablename__ = "knowledge_chunks"
    __table_args__ = (UniqueConstraint("document_id", "chunk_index"),)

    document_id: Mapped[uuid.UUID] = fk("knowledge_documents", index=False)
    chunk_index: Mapped[int]
    content: Mapped[str]
    # No fixed dimensions and no approximate index: the model is configurable, and an exact search is
    # fast enough for some thousand parts and never loses results to the permission filter.
    embedding: Mapped[Any | None] = mapped_column(Vector())
    embedding_model: Mapped[str150 | None]
    metadata_: Mapped[Json | None] = mapped_column("metadata")
