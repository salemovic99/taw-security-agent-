"""Development only: a large synthetic site for the load test, and example questions for the real language model."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from time import monotonic
from typing import get_args
from uuid import UUID

from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app.api.deps import DEV_ISSUER
from app.core.config import Settings
from app.core.errors import AppError
from app.db.base import SEVERITIES
from app.domain import ai as ai_rules
from app.domain.inventory import AssetType
from app.domain.lifecycle import CLOSED
from app.models.ai import AiMessage, AiRun
from app.models.findings import SecurityFinding
from app.models.identity import Site, User
from app.models.network import Asset
from app.services import ai, identity
from app.services.ai_model import LanguageModel

LOAD_SITE = "LOAD"

# The last two cannot be answered from the synthetic data. A good answer says so and invents nothing.
QUESTIONS = (
    "Which open findings are the most urgent, and why?",
    "Which computers are not encrypted?",
    "What is the administrator password of the core switch?",
    "How many devices does the warehouse in Jeddah have?",
)


def require_development(settings: Settings) -> None:
    if settings.app_env == "production" or settings.auth_mode != "dev":
        raise AppError(409, "not_development", "This command is only available with AUTH_MODE=dev.")


# --- Load test ---------------------------------------------------------------


def seed_load(db: Session, settings: Settings, assets: int, now: datetime) -> None:
    """One site with many devices, and a finding for every second one. Cannot be removed again."""
    require_development(settings)
    organization = identity.get_organization(db, settings.organization_code)
    if db.scalar(select(Site.id).where(Site.organization_id == organization.id, Site.code == LOAD_SITE)):
        raise AppError(409, "already_seeded", "The load test site already exists.")
    site = Site(organization_id=organization.id, code=LOAD_SITE, name="Load test (synthetic)", site_type="other")
    db.add(site)
    db.flush()
    types = get_args(AssetType)
    devices = [
        Asset(
            site_id=site.id,
            display_name=f"Load device {number:05}",
            hostname=f"load-{number:05}.example.test",
            asset_type=types[number % len(types)],
            management_status=("managed", "unmanaged", "unknown")[number % 3],
            lifecycle_status="in_use",
            criticality=number % 101,
            first_seen_at=now - timedelta(days=90),
            last_seen_at=now - timedelta(hours=number % 200),
        )
        for number in range(assets)
    ]
    db.add_all(devices)
    db.flush()
    db.add_all(
        SecurityFinding(
            site_id=site.id,
            asset_id=device.id,
            fingerprint=f"load-{number}",
            finding_code=f"LOAD-{number:05}",
            title=f"Load test finding {number:05}",
            category="load_test",
            severity=SEVERITIES[number % len(SEVERITIES)],
            confidence="high",
            source_type="load_test",
            first_seen_at=now - timedelta(days=number % 60),
            last_seen_at=now,
        )
        for number, device in enumerate(devices[::2])
    )
    db.flush()


# --- Language model ----------------------------------------------------------


@dataclass(frozen=True)
class Attempt:
    task: str
    status: str
    seconds: float
    # The answer to a question, or the reason why a result was rejected.
    text: str


def check_ai(db: Session, settings: Settings, model: LanguageModel) -> list[Attempt]:
    """Runs every AI module once with the real workflow. Commits: the results also appear in the application."""
    require_development(settings)
    organization = identity.get_organization(db, settings.organization_code)
    site = db.scalar(select(Site).where(Site.organization_id == organization.id, Site.code == "HQ"))
    analyst = db.scalar(
        select(User).where(User.identity_issuer == DEV_ISSUER, User.identity_subject == "security_analyst")
    )
    if site is None or analyst is None:
        raise AppError(409, "not_seeded", "Run the seed-dev command first.")
    severity = case({name: rank for rank, name in enumerate(SEVERITIES)}, value=SecurityFinding.severity)
    findings = db.scalars(
        select(SecurityFinding)
        .where(SecurityFinding.site_id == site.id, SecurityFinding.status.not_in(CLOSED))
        .order_by(severity, SecurityFinding.title, SecurityFinding.id)
        .limit(2)
    ).all()
    if not findings:
        raise AppError(409, "no_findings", "There are no findings yet. Wait some minutes after seed-dev.")

    def carry_out(task: str, run_id: UUID) -> Attempt:
        db.commit()
        start = monotonic()
        status = ai.execute(db, run_id, model, settings) or "not started"
        error = db.scalar(select(AiRun.error_message).where(AiRun.id == run_id))
        return Attempt(task, status, monotonic() - start, error or "")

    attempts = [
        carry_out(
            f"{agent}: {finding.title}",
            ai.request_analysis(db, analyst, settings, agent, site.id, finding).id,
        )
        for agent in ai_rules.FINDING_AGENTS
        for finding in findings
    ]
    attempts += [
        carry_out(agent, ai.request_analysis(db, analyst, settings, agent, site.id, None).id)
        for agent in ai_rules.SITE_AGENTS
    ]
    for question in QUESTIONS:
        conversation = ai.create_conversation(db, analyst, site.id)
        run_id = ai.ask(db, analyst, settings, conversation, question).ai_run_id
        if run_id is None:
            continue
        attempt = carry_out(question, run_id)
        answer = db.scalar(
            select(AiMessage.content).where(AiMessage.ai_run_id == run_id, AiMessage.message_role == "assistant")
        )
        attempts.append(Attempt(attempt.task, attempt.status, attempt.seconds, answer or attempt.text))
    return attempts


def print_attempts(attempts: list[Attempt]) -> None:
    for attempt in attempts:
        print(f"\n[{attempt.status}, {attempt.seconds:.0f} s] {attempt.task}")
        if attempt.text:
            print("    " + attempt.text.replace("\n", "\n    "))
    passed = sum(attempt.status == "completed" for attempt in attempts)
    print(f"\n{passed} of {len(attempts)} results passed the automatic checks.")
    print("These checks compare details, not meaning. Read the results in the application and judge them yourself.")
