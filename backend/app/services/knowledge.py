"""Knowledge documents: who may read them, approval, and search by meaning."""

from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, and_, or_, select, true
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.domain.access import Access
from app.domain.knowledge import split_text
from app.domain.sanitize import content_hash, sanitize_string
from app.models.ai import KnowledgeChunk, KnowledgeDocument
from app.models.identity import User
from app.services import audit
from app.services.ai_model import LanguageModel

READ = "knowledge:read"
EDITORS = ("knowledge:manage", "knowledge:approve")
MAX_RESULTS = 5
# Cosine distance. Parts further away have little to do with the question.
MAX_DISTANCE = 0.65
EMBED_BATCH = 16


def visible(access: Access, organization_id: UUID) -> ColumnElement[bool]:
    """The one rule for reading documents, for lists and for the AI alike.

    Readers see approved documents of their sites and of the whole organization.
    Drafts and confidential documents are only for people who edit or approve there.
    """

    def in_scope(*permissions: str) -> ColumnElement[bool]:
        scopes = [access.sites_for(permission) for permission in permissions]
        if None in scopes:
            return true()
        return KnowledgeDocument.site_id.in_([site for scope in scopes if scope for site in scope])

    readable = in_scope(READ)
    if access.allows_somewhere(READ):
        readable = or_(readable, KnowledgeDocument.site_id.is_(None))
    return and_(
        KnowledgeDocument.organization_id == organization_id,
        or_(
            in_scope(*EDITORS),
            and_(
                readable,
                KnowledgeDocument.status == "approved",
                KnowledgeDocument.classification.is_distinct_from("confidential"),
            ),
        ),
    )


def _record(db: Session, actor: User, document: KnowledgeDocument, action: str, **values: Any) -> None:
    audit.record(
        db,
        organization_id=document.organization_id,
        site_id=document.site_id,
        actor_id=actor.id,
        action=f"knowledge_document.{action}",
        resource_type="knowledge_document",
        resource_id=document.id,
        **values,
    )


def add(
    db: Session, organization_id: UUID, content: str, *, created_by: UUID | None = None, **values: Any
) -> KnowledgeDocument:
    text = sanitize_string(content)
    chunks = split_text(text)
    if not chunks:
        raise AppError(422, "empty_document", "The document has no text.")
    document = KnowledgeDocument(
        organization_id=organization_id, created_by=created_by, content_hash=content_hash(text), **values
    )
    db.add(document)
    db.flush()
    db.add_all(
        KnowledgeChunk(document_id=document.id, chunk_index=index, content=chunk)
        for index, chunk in enumerate(chunks)
    )
    db.flush()
    return document


def create(db: Session, actor: User, content: str, values: dict[str, Any]) -> KnowledgeDocument:
    document = add(db, actor.organization_id, content, created_by=actor.id, status="draft", **values)
    _record(db, actor, document, "created", new=values)
    return document


def decide(db: Session, actor: User, document: KnowledgeDocument, decision: str) -> None:
    if document.status != "draft":
        raise AppError(409, "already_decided", "Only a draft can be approved or rejected.")
    if document.created_by == actor.id and decision == "approved":
        raise AppError(403, "own_document", "Somebody else must approve your document.")
    document.status = decision
    if decision == "approved":
        document.approved_by = actor.id
    _record(db, actor, document, decision)
    db.flush()


def retire(db: Session, actor: User, document: KnowledgeDocument) -> None:
    if document.status != "approved":
        raise AppError(409, "not_approved", "Only an approved document can be retired.")
    document.status = "retired"
    _record(db, actor, document, "retired")
    db.flush()


def content(db: Session, document: KnowledgeDocument) -> str:
    chunks = db.scalars(
        select(KnowledgeChunk.content)
        .where(KnowledgeChunk.document_id == document.id)
        .order_by(KnowledgeChunk.chunk_index)
    )
    return "\n\n".join(chunks)


def embed_pending(db: Session, model: LanguageModel, model_name: str) -> int:
    """Prepares approved documents for search. Commits each batch; safe to repeat.

    Also replaces vectors of another model, because those cannot be compared.
    """
    count = 0
    while True:
        chunks = db.scalars(
            select(KnowledgeChunk)
            .join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.document_id)
            .where(
                KnowledgeDocument.status == "approved",
                KnowledgeChunk.embedding.is_(None) | KnowledgeChunk.embedding_model.is_distinct_from(model_name),
            )
            .order_by(KnowledgeChunk.document_id, KnowledgeChunk.chunk_index)
            .limit(EMBED_BATCH)
        ).all()
        db.commit()  # no open transaction while the model works
        if not chunks:
            return count
        for chunk, vector in zip(chunks, model.embed([chunk.content for chunk in chunks]), strict=True):
            chunk.embedding = vector
            chunk.embedding_model = model_name
        db.commit()
        count += len(chunks)


def search(
    db: Session, access: Access, organization_id: UUID, site_id: UUID, vector: list[float], model_name: str
) -> list[tuple[KnowledgeDocument, str]]:
    """The best matching parts. Permissions are part of the query, so nothing else is ever loaded."""
    distance = KnowledgeChunk.embedding.cosine_distance(vector)
    rows = db.execute(
        select(KnowledgeDocument, KnowledgeChunk.content)
        .join(KnowledgeChunk, KnowledgeChunk.document_id == KnowledgeDocument.id)
        .where(
            visible(access, organization_id),
            KnowledgeDocument.status == "approved",
            or_(KnowledgeDocument.site_id == site_id, KnowledgeDocument.site_id.is_(None)),
            KnowledgeChunk.embedding_model == model_name,
        )
        .order_by(distance)
        .add_columns(distance.label("distance"))
        .limit(MAX_RESULTS)
    ).all()
    return [(document, text) for document, text, gap in rows if gap is not None and gap <= MAX_DISTANCE]


def is_searchable(db: Session, documents: list[UUID], model_name: str) -> set[UUID]:
    """Documents whose parts all have a vector of the current model."""
    pending = db.scalars(
        select(KnowledgeChunk.document_id)
        .where(
            KnowledgeChunk.document_id.in_(documents),
            KnowledgeChunk.embedding.is_(None) | KnowledgeChunk.embedding_model.is_distinct_from(model_name),
        )
        .distinct()
    )
    return set(documents) - set(pending)
