"""AI runs, analyses and conversations. Requests are stored here and carried out by the AI worker."""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import AppError
from app.domain import ai
from app.domain.access import Access
from app.domain.sanitize import sanitize
from app.models.ai import AiAnalysis, AiAnalysisEvidence, AiConversation, AiMessage, AiModel, AiRun
from app.models.findings import SecurityFinding
from app.models.identity import Site, User
from app.services import ai_workflow, audit, identity, knowledge
from app.services.ai_model import AiError, LanguageModel
from app.services.ai_workflow import Job, Outcome

logger = logging.getLogger("taw.ai")

UNFINISHED = ("queued", "running")
MAX_UNFINISHED = 3
# Longer than the message in the queue and the time limit of the job in worker.py.
QUEUE_LIMIT = timedelta(minutes=70)
RUN_LIMIT = timedelta(minutes=20)
MAX_MESSAGES = 100
HISTORY_MESSAGES = 6


def _record(
    db: Session, actor_id: UUID | None, organization_id: UUID, site_id: UUID, action: str, **values: Any
) -> None:
    audit.record(
        db, organization_id=organization_id, site_id=site_id, actor_id=actor_id, action=f"ai.{action}", **values
    )


# --- Requests ----------------------------------------------------------------


def _current_model(db: Session, settings: Settings) -> AiModel:
    """The configured model. A changed setting becomes a new row, so old runs keep their model."""
    model = db.scalar(
        select(AiModel)
        .where(AiModel.provider == "ollama", AiModel.model_identifier == settings.ai_model)
        .order_by(AiModel.created_at)
        .limit(1)
    )
    if model is None:
        model = AiModel(name=settings.ai_model, provider="ollama", model_identifier=settings.ai_model)
        db.add(model)
    if not model.is_active:
        for other in db.scalars(select(AiModel).where(AiModel.is_active)):
            other.is_active = False
        model.is_active = True
    model.configuration = {"temperature": 0, "context_tokens": settings.ai_context_tokens}
    db.flush()
    return model


def _new_run(db: Session, actor: User, settings: Settings, site_id: UUID, agent: str, finding_id: UUID | None) -> AiRun:
    # One request at a time per user, so that the limit below holds.
    db.execute(select(User.id).where(User.id == actor.id).with_for_update())
    waiting = db.scalar(
        select(func.count()).select_from(AiRun).where(AiRun.actor_id == actor.id, AiRun.status.in_(UNFINISHED))
    )
    if (waiting or 0) >= MAX_UNFINISHED:
        raise AppError(429, "too_many_runs", "Wait until your earlier AI requests are finished.")
    run = AiRun(
        site_id=site_id,
        actor_id=actor.id,
        model_id=_current_model(db, settings).id,
        finding_id=finding_id,
        agent_type=agent,
        workflow_name=ai_workflow.NAME,
        workflow_version=ai_workflow.VERSION,
        prompt_version=ai_workflow.PROMPT_VERSION,
        status="queued",
        started_at=datetime.now(UTC),  # the time of the request, until the worker begins
    )
    db.add(run)
    db.flush()
    return run


def request_analysis(
    db: Session, actor: User, settings: Settings, agent: str, site_id: UUID, finding: SecurityFinding | None
) -> AiRun:
    if (agent in ai.FINDING_AGENTS) != (finding is not None):
        raise AppError(422, "wrong_subject", "This analysis needs a finding, or a site without a finding.")
    finding_id = finding.id if finding else None
    duplicate = db.scalar(
        select(AiRun.id)
        .where(
            AiRun.actor_id == actor.id,
            AiRun.site_id == site_id,
            AiRun.agent_type == agent,
            AiRun.finding_id.is_not_distinct_from(finding_id),
            AiRun.status.in_(UNFINISHED),
        )
        .limit(1)
    )
    if duplicate:
        raise AppError(409, "already_running", "You have already requested this analysis. Wait for the result.")
    run = _new_run(db, actor, settings, site_id, agent, finding_id)
    _record(
        db,
        actor.id,
        actor.organization_id,
        site_id,
        "analysis_requested",
        resource_type="ai_run",
        resource_id=run.id,
        new={"agent": agent, "finding_id": str(finding_id) if finding_id else None},
    )
    return run


def create_conversation(db: Session, actor: User, site_id: UUID) -> AiConversation:
    conversation = AiConversation(site_id=site_id, user_id=actor.id, status="active")
    db.add(conversation)
    db.flush()
    _record(
        db,
        actor.id,
        actor.organization_id,
        site_id,
        "conversation_created",
        resource_type="ai_conversation",
        resource_id=conversation.id,
    )
    return conversation


def ask(db: Session, actor: User, settings: Settings, conversation: AiConversation, question: str) -> AiMessage:
    """The caller holds a lock on the conversation."""
    if conversation.status != "active":
        raise AppError(409, "archived", "This conversation is archived.")
    here = AiMessage.conversation_id == conversation.id
    if (db.scalar(select(func.count()).select_from(AiMessage).where(here)) or 0) >= MAX_MESSAGES:
        raise AppError(409, "conversation_full", "This conversation is too long. Start a new one.")
    open_run = select(AiRun.id).join(AiMessage, AiMessage.ai_run_id == AiRun.id)
    if db.scalar(open_run.where(here, AiRun.status.in_(UNFINISHED)).limit(1)):
        raise AppError(409, "already_running", "Wait for the answer to your last question.")
    run = _new_run(db, actor, settings, conversation.site_id, ai.ASSISTANT, None)
    message = AiMessage(
        conversation_id=conversation.id,
        ai_run_id=run.id,
        message_role="user",
        content=sanitize(question),
        created_at=datetime.now(UTC),
    )
    db.add(message)
    if not conversation.title:
        conversation.title = message.content[:80]
    conversation.updated_at = datetime.now(UTC)
    db.flush()
    # The text of the question is private and stays out of the audit log.
    _record(
        db,
        actor.id,
        actor.organization_id,
        conversation.site_id,
        "question_asked",
        resource_type="ai_conversation",
        resource_id=conversation.id,
        new={"run_id": str(run.id)},
    )
    return message


def review(db: Session, actor: User, analysis: AiAnalysis, site_id: UUID, decision: str) -> None:
    if analysis.review_status != "pending":
        raise AppError(409, "already_reviewed", "This analysis has already been reviewed.")
    analysis.review_status = decision
    analysis.reviewed_by = actor.id
    _record(
        db,
        actor.id,
        actor.organization_id,
        site_id,
        "analysis_reviewed",
        resource_type="ai_analysis",
        resource_id=analysis.id,
        new={"decision": decision},
    )
    db.flush()


# --- Carrying out a run ------------------------------------------------------


def may_read(access: Access, site_id: UUID, message: AiMessage) -> bool:
    """An answer repeats its sources, so reading it later still needs the permission for each of them."""
    if message.message_role == "user":
        return True
    needed = (message.metadata_ or {}).get("permissions")
    return needed is not None and all(access.allows(code, site_id) for code in needed)


def _question(db: Session, run: AiRun) -> tuple[AiMessage | None, list[dict[str, str]]]:
    message = db.scalar(select(AiMessage).where(AiMessage.ai_run_id == run.id, AiMessage.message_role == "user"))
    if message is None:
        return None, []
    earlier = db.scalars(
        select(AiMessage)
        .where(AiMessage.conversation_id == message.conversation_id, AiMessage.created_at < message.created_at)
        .order_by(AiMessage.created_at.desc())
        .limit(HISTORY_MESSAGES)
    )
    actor = db.get(User, run.actor_id) if run.actor_id else None
    access = identity.load_access(db, actor) if actor else Access()
    history: list[dict[str, str]] = []
    used = 0
    for item in earlier:
        if not may_read(access, run.site_id, item):
            continue
        text = (item.content or "")[:800]
        used += len(text)
        if used > ai.MAX_HISTORY_CHARS:
            break
        history.append({"role": item.message_role, "text": text})
    return message, history[::-1]


def execute(
    db: Session,
    run_id: UUID,
    model: LanguageModel,
    settings: Settings,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> str | None:
    """Carries out one run. Commits. A repeated job finds nothing to do and returns None."""
    row = db.execute(
        select(AiRun, Site.organization_id)
        .join(Site, Site.id == AiRun.site_id)
        .where(AiRun.id == run_id, AiRun.status == "queued", Site.status == "active")
        .with_for_update(of=AiRun, skip_locked=True)
    ).one_or_none()
    if row is None:
        db.rollback()
        return None
    run, organization_id = row
    started = clock()
    run.status, run.started_at = "running", started
    message, history = _question(db, run)
    actor_id = run.actor_id
    db.commit()

    def load_access() -> Access:
        actor = db.get(User, actor_id, populate_existing=True) if actor_id else None
        if actor is None or not actor.is_active or actor.organization_id != organization_id:
            raise AiError("The user who asked for this is no longer active.")
        return identity.load_access(db, actor)

    def store(outcome: Outcome) -> None:
        # Closed in the meantime by close_abandoned()? Then the result comes too late.
        current = db.scalar(select(AiRun.status).where(AiRun.id == run.id).with_for_update())
        if current != "running":
            raise AiError("The analysis took too long.")
        run.input_tokens, run.output_tokens = outcome.input_tokens, outcome.output_tokens
        if message is not None:
            _store_answer(db, run, message, outcome)
        else:
            _store_analysis(db, run, outcome)
        db.flush()

    def present() -> None:
        _finish(db, run, organization_id, "completed", None, started, clock())
        db.commit()

    try:
        if message is not None:  # normally there is nothing left to do
            knowledge.embed_pending(db, model, settings.ai_embedding_model)
        ai_workflow.execute(
            Job(
                db=db,
                run=run,
                organization_id=organization_id,
                model=model,
                embedding_model=settings.ai_embedding_model,
                load_access=load_access,
                store=store,
                present=present,
                now=started,
                stale_after=timedelta(hours=settings.stale_after_hours),
                question=message.content if message else None,
                history=history,
            )
        )
    except AiError as exc:
        # The cause can be a connection problem. It belongs in the log, not on the page.
        logger.warning("AI run %s failed: %s (%r)", run_id, exc, exc.__cause__)
        _fail(db, run_id, organization_id, str(exc), started, clock())
    except SoftTimeLimitExceeded:
        _fail(db, run_id, organization_id, "The analysis took too long.", started, clock())
    except Exception:
        logger.exception("AI run %s failed", run_id)
        text = "An unexpected error occurred. The AI worker log has the details."
        _fail(db, run_id, organization_id, text, started, clock())
    return db.scalar(select(AiRun.status).where(AiRun.id == run_id))


def _finish(
    db: Session,
    run: AiRun,
    organization_id: UUID,
    status: str,
    error: str | None,
    started: datetime,
    ended: datetime,
) -> None:
    run.status = status
    run.error_message = error
    run.completed_at = ended
    run.duration_ms = max(0, int((ended - started).total_seconds() * 1000))
    _record(
        db,
        run.actor_id,
        organization_id,
        run.site_id,
        "run_finished",
        resource_type="ai_run",
        resource_id=run.id,
        result="success" if status == "completed" else "failure",
        new={"agent": run.agent_type, "status": status, "duration_ms": run.duration_ms},
    )


def _fail(db: Session, run_id: UUID, organization_id: UUID, error: str, started: datetime, ended: datetime) -> None:
    db.rollback()
    run = db.scalar(
        select(AiRun)
        .where(AiRun.id == run_id, AiRun.status.in_(UNFINISHED))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if run is not None:
        _finish(db, run, organization_id, "failed", error, started, ended)
    db.commit()


def _unknowns(outcome: Outcome) -> list[str]:
    """What the platform knows to be missing always appears, whether the model mentions it or not."""
    return list(dict.fromkeys([*outcome.gaps, *(sanitize(text) for text in outcome.draft.unknowns)]))


def _base(outcome: Outcome) -> dict[str, Any]:
    return {
        "sources": [source.reference() for source in outcome.sources],
        # A reader needs all of these, because the text can contain any of the sources.
        "permissions": sorted({source.permission for source in outcome.sources}),
        "suspicious_sources": outcome.suspicious,
    }


def _store_analysis(db: Session, run: AiRun, outcome: Outcome) -> None:
    draft, advice = outcome.draft, outcome.advice
    if not isinstance(draft, ai.AnalysisDraft) or advice is None:
        raise TypeError("An analysis needs a draft and recommendations")
    analysis = AiAnalysis(
        ai_run_id=run.id,
        finding_id=run.finding_id,
        summary=sanitize(draft.summary.text),
        observed_facts=sanitize([item.model_dump() for item in draft.observed_facts]),
        business_impact=sanitize(advice.business_impact),
        recommendations=sanitize([item.model_dump() for item in advice.recommendations]),
        unknowns=_unknowns(outcome),
        structured_output=_base(outcome)
        | {
            "summary_sources": draft.summary.sources,
            "inconsistencies": sanitize([item.model_dump() for item in draft.inconsistencies]),
        },
        confidence=ai.limit_confidence(draft.confidence, outcome.gaps),
        review_status="pending",
    )
    db.add(analysis)
    db.flush()
    cited = ai.cited_labels([draft.summary, *draft.observed_facts, *draft.inconsistencies])
    linked: set[UUID] = set()
    for source in outcome.sources:
        # Several sources can come from the same evidence. It is linked once.
        if source.label in cited and source.evidence_id and source.evidence_id not in linked:
            linked.add(source.evidence_id)
            db.add(
                AiAnalysisEvidence(
                    analysis_id=analysis.id, evidence_id=source.evidence_id, reference_label=source.label
                )
            )


def _store_answer(db: Session, run: AiRun, question: AiMessage, outcome: Outcome) -> None:
    draft = outcome.draft
    if not isinstance(draft, ai.AnswerDraft):
        raise TypeError("An answer needs an answer draft")
    statements = sanitize([item.model_dump() for item in draft.statements])
    cited = ai.cited_labels(draft.statements)
    base = _base(outcome)
    lines = [item["text"] for item in statements] or ["The available information does not answer this question."]
    db.add(
        AiMessage(
            conversation_id=question.conversation_id,
            ai_run_id=run.id,
            message_role="assistant",
            content="\n".join(lines),
            evidence_references=[item for item in base["sources"] if item["label"] in cited],
            metadata_={
                "statements": statements,
                "recommendations": sanitize(draft.recommendations),
                "unknowns": _unknowns(outcome),
                "confidence": ai.limit_confidence(draft.confidence, outcome.gaps) if statements else "low",
                "suspicious_sources": outcome.suspicious,
                "permissions": base["permissions"],
            },
            created_at=datetime.now(UTC),
        )
    )


# --- Housekeeping ------------------------------------------------------------


def fail_unqueued(db: Session, run_id: UUID, organization_id: UUID) -> None:
    """The job could not be handed to the worker."""
    now = datetime.now(UTC)
    _fail(db, run_id, organization_id, "The analysis could not be started.", now, now)


def close_abandoned(db: Session, now: datetime, limit: int = 200) -> int:
    """Ends runs whose worker stopped or never existed. Commits."""
    rows = db.execute(
        select(AiRun, Site.organization_id)
        .join(Site, Site.id == AiRun.site_id)
        .where(
            or_(
                (AiRun.status == "queued") & (AiRun.started_at < now - QUEUE_LIMIT),
                (AiRun.status == "running") & (AiRun.started_at < now - RUN_LIMIT),
            )
        )
        .limit(limit)
        .with_for_update(of=AiRun, skip_locked=True)
    ).all()
    for run, organization_id in rows:
        waiting = run.status == "queued"
        text = "The AI worker is not running." if waiting else "The analysis was interrupted."
        _finish(db, run, organization_id, "failed", text, run.started_at or now, now)
    db.commit()
    return len(rows)
