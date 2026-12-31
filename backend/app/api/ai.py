"""AI analyses, conversations and knowledge documents.

Nothing here waits for the language model: requests are stored and handed to the AI worker.
"""

from collections.abc import Callable
from contextlib import suppress
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from kombu.exceptions import OperationalError
from sqlalchemy import ColumnElement, and_, false, or_, select

from app.api.ai_schemas import (
    AnalysisCreate,
    AnalysisDetail,
    AnalysisOut,
    AnalysisReview,
    ConversationCreate,
    ConversationOut,
    ConversationUpdate,
    DocumentCreate,
    DocumentDecision,
    DocumentDetail,
    DocumentOut,
    DocumentStatus,
    MessageCreate,
    MessageOut,
    ReviewStatus,
    RunOut,
)
from app.api.deps import Config, CurrentPrincipal, Db, Principal, authorize, require_somewhere
from app.api.listing import Paging, check_site, fetch_page, in_scope, load
from app.api.schemas import Page
from app.core.errors import AppError, not_found
from app.domain.ai import FindingAgent, SiteAgent
from app.models.ai import AiAnalysis, AiConversation, AiMessage, AiModel, AiRun, KnowledgeDocument
from app.models.findings import SecurityFinding
from app.models.identity import User
from app.services import ai as service
from app.services import knowledge

router = APIRouter()
Pages = Annotated[Paging, Depends()]
Search = Annotated[str | None, Query(max_length=100)]
UseAi = Annotated[Principal, Depends(require_somewhere("ai:use"))]
ReadKnowledge = Annotated[Principal, Depends(require_somewhere(knowledge.READ))]


def _page(items: list[Any], total: int, paging: Paging) -> Any:
    return Page(items=items, total=total, limit=paging.limit, offset=paging.offset)


# Imported inside the functions so that the API does not need a broker to start.


def get_ai_queue() -> Callable[[UUID], None]:
    def enqueue(run_id: UUID) -> None:
        from app.worker import AI_QUEUE_SECONDS, run_ai

        run_ai.apply_async(args=[str(run_id)], expires=AI_QUEUE_SECONDS, retry=False)

    return enqueue


def get_document_queue() -> Callable[[], None]:
    def enqueue() -> None:
        from app.worker import AI_QUEUE_SECONDS, embed_documents

        embed_documents.apply_async(expires=AI_QUEUE_SECONDS, retry=False)

    return enqueue


AiQueue = Annotated[Callable[[UUID], None], Depends(get_ai_queue)]


def _start(db: Db, principal: Principal, run_id: UUID, enqueue: Callable[[UUID], None]) -> None:
    """After the commit: the worker must find the run."""
    try:
        enqueue(run_id)
    except OperationalError as exc:
        service.fail_unqueued(db, run_id, principal.user.organization_id)
        raise AppError(503, "queue_unavailable", "The analysis could not be started. Try again later.") from exc


# --- Analyses ----------------------------------------------------------------


def _readable(principal: Principal) -> ColumnElement[bool]:
    """An analysis repeats its sources, so a reader needs the permission for each of them at that site."""
    access = principal.access
    needed = AiAnalysis.structured_output["permissions"]
    in_organization = in_scope(principal, "ai:use", AiRun.site_id)
    everywhere = access.organization_wide
    conditions = [needed.contained_by(sorted(everywhere))] if "ai:use" in everywhere else []
    for site_id, codes in access.by_site.items():
        allowed = codes | everywhere
        if "ai:use" in allowed:
            conditions.append(and_(AiRun.site_id == site_id, needed.contained_by(sorted(allowed))))
    findings = or_(AiAnalysis.finding_id.is_(None), in_scope(principal, "findings:read", AiRun.site_id))
    return and_(in_organization, findings, or_(false(), *conditions))


def _run_out(run: AiRun, name: str | None, analysis_id: UUID | None) -> RunOut:
    return RunOut.model_validate(run).model_copy(update={"actor_name": name, "analysis_id": analysis_id})


@router.post("/ai/analyses", status_code=202, tags=["ai"])
def request_analysis(
    body: AnalysisCreate, principal: CurrentPrincipal, db: Db, settings: Config, enqueue: AiQueue
) -> RunOut:
    finding = None
    if body.finding_id:
        finding = load(db, principal, SecurityFinding, body.finding_id, "findings:read")
        if body.site_id not in (None, finding.site_id):
            raise AppError(422, "wrong_site", "The finding belongs to another site.")
    site_id = finding.site_id if finding else body.site_id
    if site_id is None:
        raise AppError(422, "wrong_subject", "Choose a finding or a site.")
    check_site(db, principal, site_id, "ai:use")
    run = service.request_analysis(db, principal.user, settings, body.agent_type, site_id, finding)
    db.commit()
    _start(db, principal, run.id, enqueue)
    return _run_out(run, principal.user.display_name, None)


@router.get("/ai/runs", tags=["ai"])
def list_runs(
    principal: UseAi,
    db: Db,
    paging: Pages,
    site_id: UUID | None = None,
    finding_id: UUID | None = None,
    status: Literal["queued", "running", "completed", "failed"] | None = None,
) -> Page[RunOut]:
    """Own runs. People who review AI results see those of others too, without questions to the assistant."""
    others = and_(in_scope(principal, "ai:review", AiRun.site_id), AiRun.agent_type != "assistant")
    query = (
        select(AiRun, User.display_name, AiAnalysis.id)
        .outerjoin(User, User.id == AiRun.actor_id)
        .outerjoin(AiAnalysis, AiAnalysis.ai_run_id == AiRun.id)
        .where(in_scope(principal, "ai:use", AiRun.site_id), or_(AiRun.actor_id == principal.user.id, others))
        .order_by(AiRun.started_at.desc().nulls_last(), AiRun.id)
    )
    for column, value in ((AiRun.site_id, site_id), (AiRun.finding_id, finding_id), (AiRun.status, status)):
        if value is not None:
            query = query.where(column == value)
    rows, total = fetch_page(db, query, paging)
    return _page([_run_out(*row) for row in rows], total, paging)


def _analysis_query(principal: Principal) -> Any:
    return (
        select(AiAnalysis, AiRun, User.display_name)
        .join(AiRun, AiRun.id == AiAnalysis.ai_run_id)
        .outerjoin(User, User.id == AiRun.actor_id)
        .where(_readable(principal))
    )


def _analysis_out(analysis: AiAnalysis, run: AiRun, name: str | None) -> AnalysisOut:
    return AnalysisOut.model_validate(analysis).model_copy(
        update={"agent_type": run.agent_type, "site_id": run.site_id, "requested_by_name": name}
    )


@router.get("/ai/analyses", tags=["ai"])
def list_analyses(
    principal: UseAi,
    db: Db,
    paging: Pages,
    site_id: UUID | None = None,
    finding_id: UUID | None = None,
    agent_type: FindingAgent | SiteAgent | None = None,
    review_status: ReviewStatus | None = None,
    sort: Literal["created_at"] = "created_at",
) -> Page[AnalysisOut]:
    query = _analysis_query(principal)
    for column, value in (
        (AiRun.site_id, site_id),
        (AiAnalysis.finding_id, finding_id),
        (AiRun.agent_type, agent_type),
        (AiAnalysis.review_status, review_status),
    ):
        if value is not None:
            query = query.where(column == value)
    rows, total = fetch_page(db, query.order_by(paging.sorted(getattr(AiAnalysis, sort)), AiAnalysis.id), paging)
    return _page([_analysis_out(*row) for row in rows], total, paging)


def _analysis_detail(db: Db, principal: Principal, analysis_id: UUID) -> AnalysisDetail:
    row = db.execute(_analysis_query(principal).where(AiAnalysis.id == analysis_id)).one_or_none()
    if row is None:
        raise not_found("The analysis")
    analysis, run, name = row
    extra = analysis.structured_output or {}
    return AnalysisDetail(
        **_analysis_out(analysis, run, name).model_dump(),
        observed_facts=analysis.observed_facts,
        business_impact=analysis.business_impact,
        recommendations=analysis.recommendations,
        unknowns=analysis.unknowns,
        summary_sources=extra.get("summary_sources", []),
        inconsistencies=extra.get("inconsistencies", []),
        sources=extra.get("sources", []),
        suspicious_sources=extra.get("suspicious_sources", []),
        model_name=db.scalar(select(AiModel.model_identifier).where(AiModel.id == run.model_id)),
        prompt_version=run.prompt_version,
        reviewed_by_name=db.scalar(select(User.display_name).where(User.id == analysis.reviewed_by)),
    )


@router.get("/ai/analyses/{analysis_id}", tags=["ai"])
def read_analysis(analysis_id: UUID, principal: UseAi, db: Db) -> AnalysisDetail:
    return _analysis_detail(db, principal, analysis_id)


@router.post("/ai/analyses/{analysis_id}/review", tags=["ai"])
def review_analysis(analysis_id: UUID, body: AnalysisReview, principal: UseAi, db: Db) -> AnalysisDetail:
    query = _analysis_query(principal).where(AiAnalysis.id == analysis_id).with_for_update(of=AiAnalysis)
    row = db.execute(query).one_or_none()
    if row is None:
        raise not_found("The analysis")
    analysis, run, _ = row
    authorize(db, principal, "ai:review", run.site_id)
    service.review(db, principal.user, analysis, run.site_id, body.decision)
    db.commit()
    return _analysis_detail(db, principal, analysis_id)


# --- Conversations -----------------------------------------------------------
# Private: only the person who started a conversation can read it.


def _conversation(db: Db, principal: Principal, conversation_id: UUID, *, lock: bool = False) -> AiConversation:
    query = select(AiConversation).where(
        AiConversation.id == conversation_id,
        AiConversation.user_id == principal.user.id,
        in_scope(principal, "ai:use", AiConversation.site_id),
    )
    conversation = db.scalar(query.with_for_update() if lock else query)
    if conversation is None:
        raise not_found("The conversation")
    return conversation


@router.get("/ai/conversations", tags=["ai"])
def list_conversations(
    principal: UseAi, db: Db, paging: Pages, status: Literal["active", "archived"] = "active"
) -> Page[ConversationOut]:
    query = (
        select(AiConversation)
        .where(
            AiConversation.user_id == principal.user.id,
            in_scope(principal, "ai:use", AiConversation.site_id),
            AiConversation.status == status,
        )
        .order_by(AiConversation.updated_at.desc(), AiConversation.id)
    )
    rows, total = fetch_page(db, query, paging)
    return _page([ConversationOut.model_validate(c) for (c,) in rows], total, paging)


@router.post("/ai/conversations", status_code=201, tags=["ai"])
def create_conversation(body: ConversationCreate, principal: CurrentPrincipal, db: Db) -> ConversationOut:
    check_site(db, principal, body.site_id, "ai:use")
    conversation = service.create_conversation(db, principal.user, body.site_id)
    db.commit()
    return ConversationOut.model_validate(conversation)


@router.patch("/ai/conversations/{conversation_id}", tags=["ai"])
def update_conversation(
    conversation_id: UUID, body: ConversationUpdate, principal: UseAi, db: Db
) -> ConversationOut:
    conversation = _conversation(db, principal, conversation_id, lock=True)
    for name, value in body.model_dump(exclude_none=True).items():
        setattr(conversation, name, value)
    db.commit()
    db.refresh(conversation)
    return ConversationOut.model_validate(conversation)


def _message_out(message: AiMessage, run: AiRun | None, *, readable: bool = True) -> MessageOut:
    out = MessageOut.model_validate(message)
    if not readable:
        return out.model_copy(update={"content": "You no longer have permission for the sources of this answer."})
    if message.message_role == "user":
        return out.model_copy(
            update={"run_status": run.status if run else None, "run_error": run.error_message if run else None}
        )
    extra = message.metadata_ or {}
    names = ("statements", "recommendations", "unknowns", "confidence", "suspicious_sources")
    return out.model_copy(
        update={name: extra[name] for name in names if name in extra} | {"sources": message.evidence_references or []}
    )


@router.get("/ai/messages", tags=["ai"])
def list_messages(conversation_id: UUID, principal: UseAi, db: Db) -> list[MessageOut]:
    """The whole conversation. Its length is limited when messages are added."""
    conversation = _conversation(db, principal, conversation_id)
    rows = db.execute(
        select(AiMessage, AiRun)
        .outerjoin(AiRun, AiRun.id == AiMessage.ai_run_id)
        .where(AiMessage.conversation_id == conversation_id)
        .order_by(AiMessage.created_at, AiMessage.id)
    )
    return [
        _message_out(message, run, readable=service.may_read(principal.access, conversation.site_id, message))
        for message, run in rows
    ]


@router.post("/ai/messages", status_code=202, tags=["ai"])
def ask(body: MessageCreate, principal: UseAi, db: Db, settings: Config, enqueue: AiQueue) -> MessageOut:
    conversation = _conversation(db, principal, body.conversation_id, lock=True)
    check_site(db, principal, conversation.site_id, "ai:use")  # the site can have been closed
    message = service.ask(db, principal.user, settings, conversation, body.content)
    db.commit()
    if message.ai_run_id:
        _start(db, principal, message.ai_run_id, enqueue)
    return _message_out(message, db.get(AiRun, message.ai_run_id))


# --- Knowledge documents -----------------------------------------------------


def _document(db: Db, principal: Principal, document_id: UUID, *, lock: bool = False) -> KnowledgeDocument:
    query = select(KnowledgeDocument).where(
        KnowledgeDocument.id == document_id,
        knowledge.visible(principal.access, principal.user.organization_id),
    )
    document = db.scalar(query.with_for_update() if lock else query)
    if document is None:
        raise not_found("The document")
    return document


def _documents_out(db: Db, documents: list[KnowledgeDocument], model_name: str) -> list[DocumentOut]:
    ready = knowledge.is_searchable(db, [document.id for document in documents], model_name)
    return [
        DocumentOut.model_validate(d).model_copy(
            update={"is_searchable": d.status == "approved" and d.id in ready}
        )
        for d in documents
    ]


def _document_detail(db: Db, document: KnowledgeDocument, model_name: str) -> DocumentDetail:
    out = _documents_out(db, [document], model_name)[0]
    return DocumentDetail(**out.model_dump(), content=knowledge.content(db, document))


@router.get("/knowledge-documents", tags=["knowledge"])
def list_documents(
    principal: ReadKnowledge,
    db: Db,
    settings: Config,
    paging: Pages,
    q: Search = None,
    site_id: UUID | None = None,
    status: DocumentStatus | None = None,
    sort: Literal["title", "updated_at"] = "title",
) -> Page[DocumentOut]:
    query = select(KnowledgeDocument).where(knowledge.visible(principal.access, principal.user.organization_id))
    if q:
        query = query.where(KnowledgeDocument.title.icontains(q, autoescape=True))
    if site_id:
        query = query.where(KnowledgeDocument.site_id == site_id)
    if status:
        query = query.where(KnowledgeDocument.status == status)
    ordered = query.order_by(paging.sorted(getattr(KnowledgeDocument, sort)), KnowledgeDocument.id)
    rows, total = fetch_page(db, ordered, paging)
    return _page(_documents_out(db, [d for (d,) in rows], settings.ai_embedding_model), total, paging)


@router.post("/knowledge-documents", status_code=201, tags=["knowledge"])
def create_document(body: DocumentCreate, principal: CurrentPrincipal, db: Db, settings: Config) -> DocumentDetail:
    if body.site_id:
        check_site(db, principal, body.site_id, "knowledge:manage")
    else:
        authorize(db, principal, "knowledge:manage")  # for the whole organization
    document = knowledge.create(db, principal.user, body.content, body.model_dump(exclude={"content"}))
    db.commit()
    return _document_detail(db, document, settings.ai_embedding_model)


@router.get("/knowledge-documents/{document_id}", tags=["knowledge"])
def read_document(document_id: UUID, principal: ReadKnowledge, db: Db, settings: Config) -> DocumentDetail:
    return _document_detail(db, _document(db, principal, document_id), settings.ai_embedding_model)


@router.post("/knowledge-documents/{document_id}/decision", tags=["knowledge"])
def decide_document(
    document_id: UUID,
    body: DocumentDecision,
    principal: ReadKnowledge,
    db: Db,
    settings: Config,
    enqueue: Annotated[Callable[[], None], Depends(get_document_queue)],
) -> DocumentDetail:
    document = _document(db, principal, document_id, lock=True)
    authorize(db, principal, "knowledge:approve", document.site_id)
    knowledge.decide(db, principal.user, document, body.decision)
    db.commit()
    if body.decision == "approved":
        # Not essential: the AI worker also prepares documents when it starts and before each question.
        with suppress(OperationalError):
            enqueue()
    return _document_detail(db, document, settings.ai_embedding_model)


@router.post("/knowledge-documents/{document_id}/retire", tags=["knowledge"])
def retire_document(document_id: UUID, principal: ReadKnowledge, db: Db, settings: Config) -> DocumentDetail:
    document = _document(db, principal, document_id, lock=True)
    authorize(db, principal, "knowledge:approve", document.site_id)
    knowledge.retire(db, principal.user, document)
    db.commit()
    return _document_detail(db, document, settings.ai_embedding_model)
