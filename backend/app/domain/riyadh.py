"""Dates for people. Stored times are UTC."""

from datetime import datetime, timedelta, timezone

RIYADH = timezone(timedelta(hours=3))  # no daylight saving time


def riyadh(value: datetime | None) -> str:
    return value.astimezone(RIYADH).strftime("%Y-%m-%d %H:%M") if value else "Unknown"
