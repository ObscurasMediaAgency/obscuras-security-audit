"""Investigation time range parsing.

All times are handled as naive host-local datetimes, matching journalctl and
traditional syslog semantics. Values with an explicit UTC offset are converted
to host-local time.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

JOURNAL_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO date/time string into a naive host-local datetime."""
    text = str(value).strip()
    if not text:
        raise ValueError("Empty date/time value.")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"Invalid date/time {text!r}; use ISO format, e.g. 2026-12-04 00:00:00."
        ) from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


@dataclass(frozen=True)
class TimeRange:
    since: datetime
    until: datetime

    def contains(self, moment: datetime) -> bool:
        return self.since <= moment <= self.until

    def contains_epoch(self, epoch: float) -> bool:
        return self.contains(datetime.fromtimestamp(epoch))

    def journal_args(self) -> list[str]:
        return [
            "--since", self.since.strftime(JOURNAL_FORMAT),
            "--until", self.until.strftime(JOURNAL_FORMAT),
        ]

    def as_dict(self) -> dict[str, str]:
        return {
            "since": self.since.isoformat(sep=" "),
            "until": self.until.isoformat(sep=" "),
            "timezone": "host-local",
        }


def resolve_time_range(
    since: str | None, until: str | None, config: dict[str, Any]
) -> TimeRange:
    """Build the investigation range from CLI values, falling back to configuration."""
    audit = config.get("audit", {})
    since_value = since or audit.get("investigation_since")
    until_value = until or audit.get("investigation_until")
    if not since_value or not until_value:
        raise ValueError("An investigation range (--since/--until or configuration) is required.")
    time_range = TimeRange(parse_timestamp(since_value), parse_timestamp(until_value))
    if time_range.since >= time_range.until:
        raise ValueError("Investigation start must be before investigation end.")
    return time_range
