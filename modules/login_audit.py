from __future__ import annotations

import glob
import gzip
import os
import re
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from core.fileinfo import open_binary_stream
from core.findings import Finding
from core.timerange import TimeRange
from modules.base import AuditContext, BaseAuditModule, ModuleResult

AUTH_TERMS = (
    "Accepted ", "Failed password", "Failed publickey", "Invalid user",
    "authentication failure", "session opened", "session closed",
    "Received disconnect", "maximum authentication attempts",
)
MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
)}
SYSLOG_TS_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s")
ISO_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s")
ACCEPTED_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
FAILED_RE = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")


def parse_log_timestamp(line: str, reference: datetime) -> datetime | None:
    """Parse traditional syslog or RFC 3339 timestamps into naive host-local time.

    Traditional syslog lines carry no year; it is inferred from ``reference``
    (the log file's modification time).
    """
    match = SYSLOG_TS_RE.match(line)
    if match:
        month = MONTHS.get(match.group("mon"))
        if month is None:
            return None
        year = reference.year - 1 if month > reference.month else reference.year
        try:
            return datetime.strptime(
                f"{year}-{month:02d}-{int(match.group('day')):02d} {match.group('time')}",
                "%Y-%m-%d %H:%M:%S",
            )
        except ValueError:
            return None
    match = ISO_TS_RE.match(line)
    if match:
        try:
            parsed = datetime.fromisoformat(match.group("ts").replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.astimezone().replace(tzinfo=None) if parsed.tzinfo else parsed
    return None


class AuthStats:
    """Aggregated authentication events for one log source, bounded in cardinality."""

    def __init__(self, max_entries: int = 10000) -> None:
        self.max_entries = max_entries
        self.dropped = 0
        self.accepted: Counter[tuple[str, str, str]] = Counter()
        self.failed_by_ip: Counter[str] = Counter()
        self.failed_by_user: Counter[str] = Counter()

    def _bump(self, counter: Counter, key: object) -> None:
        if key in counter or len(counter) < self.max_entries:
            counter[key] += 1
        else:
            self.dropped += 1

    def add(self, line: str) -> None:
        if match := ACCEPTED_RE.search(line):
            self._bump(self.accepted, (match["user"], match["ip"], match["method"]))
        elif match := FAILED_RE.search(line):
            self._bump(self.failed_by_ip, match["ip"])
            self._bump(self.failed_by_user, match["user"])

    def summary(self, label: str) -> list[str]:
        lines = [f"[{label}] successful logins (user, source, method: count):"]
        lines += [f"  {u} {ip} {m}: {n}" for (u, ip, m), n in sorted(self.accepted.items())]
        lines.append(f"[{label}] failed attempts by source (top 20):")
        lines += [f"  {ip}: {n}" for ip, n in self.failed_by_ip.most_common(20)]
        lines.append(f"[{label}] failed attempts by account (top 20):")
        lines += [f"  {u}: {n}" for u, n in self.failed_by_user.most_common(20)]
        if self.dropped:
            lines.append(f"[{label}] {self.dropped} event(s) not counted: max_tracked_entries reached.")
        return lines


class ReadBudgetExceeded(Exception):
    """Raised when the total secure-log read budget is exhausted."""


def _iter_log_lines(handle: BinaryIO, max_line_bytes: int, budget: list[int]) -> Iterator[str | None]:
    """Yield decoded lines; ``None`` marks a line skipped for exceeding ``max_line_bytes``.

    ``budget`` is a one-element list holding the remaining byte allowance.
    """
    while True:
        chunk = handle.readline(max_line_bytes + 1)
        if not chunk:
            return
        budget[0] -= len(chunk)
        if len(chunk) > max_line_bytes and not chunk.endswith(b"\n"):
            while chunk and not chunk.endswith(b"\n"):
                if budget[0] < 0:
                    raise ReadBudgetExceeded
                chunk = handle.readline(max_line_bytes + 1)
                budget[0] -= len(chunk)
            yield None
        else:
            yield chunk.decode("utf-8", errors="replace")
        if budget[0] < 0:
            raise ReadBudgetExceeded


def _mtime_or_zero(path: str) -> float:
    try:
        return os.lstat(path).st_mtime
    except OSError:
        return 0.0


def _is_auth_line(line: str) -> bool:
    return any(term in line for term in AUTH_TERMS)


class LoginAudit(BaseAuditModule):
    name = "login"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        time_range = context.time_range
        max_lines = context.config["audit"]["max_log_lines"]

        journal_lines, journal_stats, journal_total = self._collect_journal(context, max_lines, result)
        secure_lines, secure_stats, secure_total = self._collect_secure_logs(context, time_range, max_lines, result)

        if journal_total == 0 and secure_total == 0:
            result.errors.append(
                "No SSH authentication records found in the investigation range; collection may be "
                "incomplete (retention, rotation, journald persistence, permissions, or tampering)."
            )

        evidence_text = "\n".join([
            f"Investigation range (host-local): {time_range.since} through {time_range.until}",
            f"journalctl matches: {journal_total} (stored: {len(journal_lines)})",
            f"secure log matches: {secure_total} (stored: {len(secure_lines)})",
            *journal_stats.summary("journal"),
            *secure_stats.summary("secure"),
            "--- journal lines ---",
            *journal_lines,
            "--- secure log lines ---",
            *secure_lines,
        ])
        evidence_id = context.evidence.add_text(
            self.name, "filtered SSH authentication journal and secure logs", evidence_text,
            method="journalctl -u sshd (bounded range); streamed /var/log/secure* filtered by range",
        )
        result.findings.append(Finding(
            module=self.name,
            category="authentication",
            title="SSH authentication log review completed",
            description=(
                f"Collected {journal_total} journal and {secure_total} secure-log authentication line(s) "
                "for the requested period (both sources usually contain the same events). Log coverage "
                "may be incomplete due to retention, rotation, journald configuration, or prior tampering."
            ),
            severity="INFO",
            confidence="CONFIRMED",
            evidence_ids=[evidence_id],
            recommendation="Correlate successful logins with approved administrator activity and provider records.",
        ))
        self._analysis_findings(context, [journal_stats, secure_stats], evidence_id, result)
        return result

    def _collect_journal(
        self, context: AuditContext, max_lines: int, result: ModuleResult
    ) -> tuple[list[str], AuthStats, int]:
        stats = AuthStats(context.config["login"]["max_tracked_entries"])
        output = context.run_command(
            ["journalctl", "-u", "sshd", *context.time_range.journal_args(), "--no-pager", "-o", "short-iso"]
        )
        if not output.ok:
            result.errors.append(f"journalctl: {output.describe_error()}")
        if output.truncated:
            result.errors.append(
                "journalctl output exceeded max_command_output_bytes; later records are missing. "
                "Narrow the investigation range or raise the limit."
            )
        kept, total = self._filter(output.stdout.splitlines(), stats, max_lines)
        if total > max_lines:
            result.errors.append(
                f"journalctl: {total} matches exceeded max_log_lines; only the last {max_lines} stored."
            )
        if stats.dropped:
            result.errors.append(f"journalctl: {stats.dropped} event(s) not counted (login.max_tracked_entries).")
        return kept, stats, total

    def _filter(self, lines: Iterable[str], stats: AuthStats, max_lines: int) -> tuple[list[str], int]:
        kept: deque[str] = deque(maxlen=max_lines)
        total = 0
        for line in lines:
            if _is_auth_line(line):
                total += 1
                stats.add(line)
                kept.append(line.rstrip())
        return list(kept), total

    def _collect_secure_logs(
        self, context: AuditContext, time_range: TimeRange, max_lines: int, result: ModuleResult
    ) -> tuple[list[str], AuthStats, int]:
        login_cfg = context.config["login"]
        stats = AuthStats(login_cfg["max_tracked_entries"])
        kept: deque[str] = deque(maxlen=max_lines)
        total = 0
        budget = [login_cfg["max_read_bytes"]]
        log_glob = context.config["paths"]["secure_log_glob"]
        paths = sorted(glob.glob(str(context.host_path(log_glob))))
        if not paths:
            result.errors.append(f"No files matched secure_log_glob {log_glob!r}.")
        if len(paths) > login_cfg["max_files"]:
            result.errors.append(
                f"secure logs: {len(paths)} files matched; only the {login_cfg['max_files']} most recently "
                "modified were read (login.max_files)."
            )
            paths = sorted(sorted(paths, key=_mtime_or_zero, reverse=True)[: login_cfg["max_files"]])
        for path_str in paths:
            path = Path(path_str)
            display = context.display_path(path)
            unparsed = overlong = 0
            try:
                with open_binary_stream(path) as raw:
                    reference = datetime.fromtimestamp(os.fstat(raw.fileno()).st_mtime)
                    handle: BinaryIO = gzip.GzipFile(fileobj=raw) if path.suffix == ".gz" else raw
                    for line in _iter_log_lines(handle, login_cfg["max_line_bytes"], budget):
                        if line is None:
                            overlong += 1
                            continue
                        if not _is_auth_line(line):
                            continue
                        moment = parse_log_timestamp(line, reference)
                        if moment is None:
                            unparsed += 1
                            continue
                        if not time_range.contains(moment):
                            continue
                        total += 1
                        stats.add(line)
                        kept.append(f"{display}: {line.rstrip()}")
            except ReadBudgetExceeded:
                result.errors.append(
                    f"{display}: login.max_read_bytes exhausted; this and remaining secure logs not fully read."
                )
                break
            except (OSError, EOFError) as exc:
                result.errors.append(f"{display}: {type(exc).__name__}: {exc}")
            if unparsed:
                result.errors.append(
                    f"{display}: {unparsed} authentication line(s) with unparseable timestamp skipped."
                )
            if overlong:
                result.errors.append(f"{display}: {overlong} line(s) longer than login.max_line_bytes skipped.")
        if total > max_lines:
            result.errors.append(
                f"secure logs: {total} matches exceeded max_log_lines; only the last {max_lines} stored."
            )
        if stats.dropped:
            result.errors.append(f"secure logs: {stats.dropped} event(s) not counted (login.max_tracked_entries).")
        return list(kept), stats, total

    def _analysis_findings(
        self, context: AuditContext, sources: list[AuthStats], evidence_id: str, result: ModuleResult
    ) -> None:
        known = set(context.config.get("known_administrators", []))
        threshold = context.config["login"]["failed_attempts_threshold"]
        accepted = {key for stats in sources for key in stats.accepted}
        failed_by_ip: Counter[str] = Counter()
        for stats in sources:
            # Sources overlap, so take the per-source maximum instead of summing.
            for ip, count in stats.failed_by_ip.items():
                failed_by_ip[ip] = max(failed_by_ip[ip], count)

        unknown_users = sorted({(u, ip) for u, ip, _ in accepted if u not in known})
        if unknown_users:
            result.findings.append(Finding(
                module=self.name,
                category="authentication",
                title="Successful SSH logins by accounts not listed in known_administrators",
                description=(
                    "Observed successful logins (account from source): "
                    + ", ".join(f"{u} from {ip}" for u, ip in unknown_users[:50])
                    + ". These may be legitimate (e.g. hosting customers); validation required."
                ),
                severity="MEDIUM",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation="Confirm each account/source pair with the account owner and provider records.",
            ))

        password_logins = sorted({(u, ip) for u, ip, m in accepted if m in ("password", "keyboard-interactive/pam")})
        if password_logins:
            result.findings.append(Finding(
                module=self.name,
                category="authentication",
                title="Password-based SSH logins observed",
                description=(
                    "Successful password/keyboard-interactive logins: "
                    + ", ".join(f"{u} from {ip}" for u, ip in password_logins[:50]) + "."
                ),
                severity="LOW",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Verify these logins; consider key-only authentication for administrative access.",
            ))

        suspicious = sorted(
            {(u, ip) for u, ip, _ in accepted if failed_by_ip[ip] >= threshold},
            key=lambda item: -failed_by_ip[item[1]],
        )
        if suspicious:
            result.findings.append(Finding(
                module=self.name,
                category="authentication",
                title="Successful login from a source that also produced repeated failed attempts",
                description=(
                    ", ".join(f"{u} from {ip} ({failed_by_ip[ip]} failures)" for u, ip in suspicious[:50])
                    + ". This pattern can indicate a successful password-guessing attack, but also "
                    "administrator typing errors or shared NAT addresses."
                ),
                severity="HIGH",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation="Prioritize validation of these logins and review subsequent session activity.",
            ))
