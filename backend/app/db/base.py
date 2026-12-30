"""Declarative base, shared column types and constraint helpers."""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    MetaData,
    Numeric,
    SmallInteger,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, MACADDR
from sqlalchemy.orm import DeclarativeBase, Mapped, MappedColumn, mapped_column

str20 = Annotated[str, 20]
str30 = Annotated[str, 30]
str50 = Annotated[str, 50]
str100 = Annotated[str, 100]
str128 = Annotated[str, 128]
str150 = Annotated[str, 150]
str200 = Annotated[str, 200]
str255 = Annotated[str, 255]
inet = Annotated[str, "inet"]
cidr = Annotated[str, "cidr"]
macaddr = Annotated[str, "macaddr"]
smallint = Annotated[int, "smallint"]
bigint = Annotated[int, "bigint"]
percent = Annotated[Decimal, "5,2"]
cvss = Annotated[Decimal, "3,1"]
Json = dict[str, Any]
JsonList = list[Any]


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "pk": "%(table_name)s_pkey",
            "fk": "%(table_name)s_%(column_0_N_name)s_fkey",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ix": "ix_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
        }
    )
    type_annotation_map = {
        str: Text(),
        str20: String(20),
        str30: String(30),
        str50: String(50),
        str100: String(100),
        str128: String(128),
        str150: String(150),
        str200: String(200),
        str255: String(255),
        inet: INET(),
        cidr: CIDR(),
        macaddr: MACADDR(),
        smallint: SmallInteger(),
        bigint: BigInteger(),
        percent: Numeric(5, 2),
        cvss: Numeric(3, 1),
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB(),
        list[Any]: JSONB(),
    }


class Identified:
    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"), sort_order=-1
    )


class Created:
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), sort_order=100)


class Timestamps(Created):
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), sort_order=101
    )


def fk(target: str, *, index: bool = True) -> MappedColumn[Any]:
    return mapped_column(ForeignKey(f"{target}.id"), index=index)


def actor() -> MappedColumn[Any]:
    """Reference to the user who did something. Not indexed: it is not a lookup path."""
    return fk("users", index=False)


def flag(default: bool) -> MappedColumn[Any]:
    return mapped_column(default=default, server_default=text(str(default).lower()))


def same_site(column: str, table: str) -> ForeignKeyConstraint:
    """Composite key: the database itself rejects a reference to another site's record."""
    return ForeignKeyConstraint(["site_id", column], [f"{table}.site_id", f"{table}.id"])


def idx(table: str, *columns: str) -> Index:
    return Index(f"ix_{table}_{'_'.join(columns)}", *columns)


def one_of(column: str, values: tuple[str, ...]) -> CheckConstraint:
    allowed = ", ".join(f"'{value}'" for value in values)
    return CheckConstraint(f"{column} IN ({allowed})", name=column)


def between(column: str, low: int, high: int) -> CheckConstraint:
    return CheckConstraint(f"{column} BETWEEN {low} AND {high}", name=column)


SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCES = ("high", "medium", "low", "unknown")
RISK_LEVELS = ("critical", "high", "medium", "low")
FINDING_STATUSES = (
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
)
EVALUATION_RESULTS = ("pass", "fail", "unknown", "not_applicable")
MATCH_STATUSES = ("candidate", "confirmed", "rejected", "insufficient_evidence")
