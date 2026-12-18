"""Best-effort redaction of secrets before evidence is persisted."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            # A BEGIN marker without END (e.g. truncated output) redacts to the end of the text.
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*\Z)",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    (
        re.compile(
            r"(?i)(\b[\w.-]*?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|mysql_pwd)"
            r"[a-z_]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
        ),
        r"\1" + REDACTED,
    ),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)\S+"), r"\1" + REDACTED),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1" + REDACTED + "@"),
    # MySQL-style "-pSECRET" (case-sensitive -p; -P is the port option).
    (
        re.compile(r"((?i:\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b)[^\n]*?\s-p)(?=\S)\S+"),
        r"\1" + REDACTED,
    ),
    (re.compile(r"(--password[= ])\S+"), r"\1" + REDACTED),
    (re.compile(r"(\bcurl\b[^\n]*?\s(?:-u\s*|--user[= ]))([^\s:]+:)\S+"), r"\1\2" + REDACTED),
    (re.compile(r"(\bsshpass\b[^\n]*?\s-p\s*)\S+"), r"\1" + REDACTED),
)


def redact(text: str) -> tuple[str, int]:
    """Return the redacted text and the number of replacements made."""
    total = 0
    for pattern, replacement in _PATTERNS:
        text, count = pattern.subn(replacement, text)
        total += count
    return text, total
