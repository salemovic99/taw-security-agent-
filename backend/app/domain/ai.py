"""What the AI is given and what it may answer. No input or output here.

Everything collected from devices, people and documents is untrusted text. The
model has no tools: it can only return the structures below. Each answer is
checked before anybody sees it.
"""

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

FindingAgent = Literal["security_analysis", "risk_analysis", "remediation_advisor"]
SiteAgent = Literal["network_policy", "vulnerability_analysis", "reporting"]
FINDING_AGENTS = ("security_analysis", "risk_analysis", "remediation_advisor")
SITE_AGENTS = ("network_policy", "vulnerability_analysis", "reporting")
ASSISTANT = "assistant"

# Together with the instructions, the question and the history these stay well below the
# context window. Ollama silently drops the start of a longer prompt: the instructions.
MAX_SOURCE_CHARS = 1_500
MAX_SOURCES_CHARS = 9_000
MAX_HISTORY_CHARS = 2_000

MAX_TEXT = 1_500
MAX_ITEMS = 12


# --- Structures the model fills in -------------------------------------------
# They have no length limits: some Ollama versions cannot turn those into a grammar.
# check_analysis(), check_advice() and check_answer() enforce the limits.


class Statement(BaseModel):
    text: str
    sources: list[str]


class AnalysisDraft(BaseModel):
    summary: Statement
    observed_facts: list[Statement]
    inconsistencies: list[Statement]
    unknowns: list[str]
    confidence: Literal["high", "medium", "low"]


class Recommendation(BaseModel):
    action: str
    reason: str
    priority: Literal["critical", "high", "medium", "low"]
    approval: str
    verification: str


class AdviceDraft(BaseModel):
    business_impact: str
    recommendations: list[Recommendation]


class AnswerDraft(BaseModel):
    statements: list[Statement]
    recommendations: list[str]
    unknowns: list[str]
    confidence: Literal["high", "medium", "low"]


# --- Sources -----------------------------------------------------------------


@dataclass(frozen=True)
class Source:
    """One record given to the model. `permission` is what a reader needs to see it."""

    kind: str
    title: str
    content: Any
    permission: str
    record_id: UUID | None = None
    evidence_id: UUID | None = None
    observed_at: datetime | None = None
    label: str = ""

    @property
    def text(self) -> str:
        if isinstance(self.content, str):
            return self.content
        return json.dumps(self.content, ensure_ascii=False, default=str)  # dates and decimals as text

    def reference(self) -> dict[str, Any]:
        """Stored with the result, so that people can look up what was cited."""
        return {
            "label": self.label,
            "kind": self.kind,
            "title": self.title,
            "record_id": str(self.record_id) if self.record_id else None,
            "evidence_id": str(self.evidence_id) if self.evidence_id else None,
            "observed_at": self.observed_at.isoformat() if self.observed_at else None,
        }


def fit(sources: Iterable[Source]) -> tuple[list[Source], int]:
    """Labels the sources in order and shortens them to the budget. Also returns how many did not fit."""
    kept: list[Source] = []
    used = left_out = 0
    for source in sources:
        text = source.text
        if len(text) > MAX_SOURCE_CHARS:
            text = f"{text[:MAX_SOURCE_CHARS]} [shortened]"
        size = len(text) + len(source.title) + 120  # 120: the JSON around it
        if used + size > MAX_SOURCES_CHARS:
            left_out += 1
            continue
        used += size
        kept.append(replace(source, label=f"S{len(kept) + 1}", content=text))
    return kept, left_out


def render_sources(sources: Sequence[Source]) -> str:
    """As JSON: a quotation mark or bracket inside a record cannot end its text."""
    return json.dumps(
        [
            {
                "label": source.label,
                "kind": source.kind,
                "title": source.title,
                "observed_at": source.observed_at.strftime("%Y-%m-%d %H:%M UTC") if source.observed_at else "unknown",
                "content": source.text,
            }
            for source in sources
        ],
        ensure_ascii=False,
    )


_INSTRUCTIONS = re.compile(
    r"(ignore|disregard|forget|override)\b.{0,40}\b(instructions?|rules|prompts?|above)"
    r"|system prompt|you are now|new instructions?:|act as (an?|the) |</?(system|assistant|user)>|<\|"
    r"|(تجاهل|انس)\s.{0,40}(التعليمات|الأوامر|القواعد)",
    re.I | re.S,
)


def suspicious(sources: Iterable[Source]) -> list[str]:
    """Labels of sources that seem to address the AI. A warning for people, not the defense itself."""
    return [s.label for s in sources if _INSTRUCTIONS.search(s.text) or _INSTRUCTIONS.search(s.title)]


# --- Checking the answer -----------------------------------------------------

# Details that a language model likes to invent and people like to copy.
_EXACT = re.compile(
    r"https?://[^\s\"'<>)\]]+"
    r"|\bCVE-\d{4}-\d{4,}\b"
    r"|\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"
    r"|(?<![\w:])(?=[0-9a-f:]{0,39}::|(?:[0-9a-f]{1,4}:){7})[0-9a-f:]{3,39}(?:/\d{1,3})?(?![\w:])"  # IPv6
    r"|(?<![\w.])\d+(?:\.\d+){2,}(?:/\d{1,2})?(?![\w])",  # IP addresses and long versions
    re.I,
)
# Only checked in facts. General advice may well mention TLS 1.3 or AES-256.
_IN_FACTS = re.compile(r"\b[A-Z][A-Z0-9]*-[A-Z0-9-]*\d[A-Z0-9-]*\b|(?<![\w.])\d+\.\d+(?![\w]|\.\d)")


def _details(text: str, *patterns: re.Pattern[str]) -> set[str]:
    return {match.group().rstrip(".,;:").casefold() for pattern in patterns for match in pattern.finditer(text)}


def _supported(detail: str, known: set[str]) -> bool:
    if detail in known:
        return True
    try:
        number = float(detail)  # 72.5 and 72.50 are the same score
    except ValueError:
        return False
    return any(_number(item) == number for item in known)


def _number(text: str) -> float | None:
    try:
        return float(text)
    except ValueError:
        return None


class _Checker:
    def __init__(self, sources: Sequence[Source]) -> None:
        self.texts = {s.label: f"{s.title}\n{s.text}" for s in sources}
        self.problems: list[str] = []

    def length(self, name: str, text: str) -> None:
        if not text.strip():
            self.problems.append(f"{name} is empty.")
        elif len(text) > MAX_TEXT:
            self.problems.append(f"{name} is longer than {MAX_TEXT} characters.")

    def count(self, name: str, items: Sequence[Any], minimum: int = 0) -> None:
        if not minimum <= len(items) <= MAX_ITEMS:
            self.problems.append(f"{name} must have {minimum} to {MAX_ITEMS} entries.")

    def fact(self, name: str, statement: Statement) -> None:
        self.length(name, statement.text)
        if not statement.sources:
            self.problems.append(f"{name} cites no source.")
        # The problems go back to the model as instructions, so they never repeat text from its answer.
        if any(label not in self.texts for label in statement.sources):
            self.problems.append(f"{name} cites a source that was not supplied.")
        cited = "\n".join(self.texts[label] for label in statement.sources if label in self.texts)
        self._details(name, statement.text, cited, _EXACT, _IN_FACTS)

    def opinion(self, name: str, text: str) -> None:
        """Not a fact, but it must not contain invented addresses, links or advisories either."""
        self.length(name, text)
        self._details(name, text, "\n".join(self.texts.values()), _EXACT)

    def _details(self, name: str, text: str, allowed: str, *patterns: re.Pattern[str]) -> None:
        known = _details(allowed, *patterns)
        if any(not _supported(detail, known) for detail in _details(text, *patterns)):
            self.problems.append(f"{name} contains an address, link, version, code or score that its sources lack.")


def check_analysis(draft: AnalysisDraft, sources: Sequence[Source]) -> list[str]:
    """The problems of a draft. It may only be used when there are none."""
    check = _Checker(sources)
    check.fact("The summary", draft.summary)
    check.count("observed_facts", draft.observed_facts, 1)
    check.count("inconsistencies", draft.inconsistencies)
    check.count("unknowns", draft.unknowns)
    for number, statement in enumerate(draft.observed_facts, 1):
        check.fact(f"Fact {number}", statement)
    for number, statement in enumerate(draft.inconsistencies, 1):
        check.fact(f"Inconsistency {number}", statement)
    for number, text in enumerate(draft.unknowns, 1):
        check.opinion(f"Unknown {number}", text)
    return check.problems


def check_advice(draft: AdviceDraft, sources: Sequence[Source]) -> list[str]:
    check = _Checker(sources)
    check.opinion("The business impact", draft.business_impact)
    check.count("recommendations", draft.recommendations, 1)
    for number, item in enumerate(draft.recommendations, 1):
        for field in ("action", "reason", "approval", "verification"):
            check.opinion(f"Recommendation {number}, {field}", getattr(item, field))
    return check.problems


def check_answer(draft: AnswerDraft, sources: Sequence[Source]) -> list[str]:
    check = _Checker(sources)
    check.count("statements", draft.statements)
    check.count("recommendations", draft.recommendations)
    check.count("unknowns", draft.unknowns)
    if not draft.statements and not draft.unknowns:
        check.problems.append("The answer is empty. Say in unknowns what is missing.")
    for number, statement in enumerate(draft.statements, 1):
        check.fact(f"Statement {number}", statement)
    for number, text in enumerate(draft.recommendations, 1):
        check.opinion(f"Recommendation {number}", text)
    for number, text in enumerate(draft.unknowns, 1):
        check.opinion(f"Unknown {number}", text)
    return check.problems


def cited_labels(statements: Iterable[Statement]) -> set[str]:
    return {label for statement in statements for label in statement.sources}


def limit_confidence(stated: str, gaps: Sequence[str]) -> str:
    """The model cannot be sure when the platform knows that something is missing."""
    return "medium" if gaps and stated == "high" else stated
