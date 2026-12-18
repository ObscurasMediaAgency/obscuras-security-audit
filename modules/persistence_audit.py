"""Persistence mechanisms: cron, systemd units, shell init files, sudoers, ld.so.preload."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from pathlib import Path

from core import fileinfo
from core.fileinfo import file_metadata
from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

LOCATIONS: dict[str, tuple[str, ...]] = {
    "cron": (
        "/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*", "/etc/cron.hourly/*",
        "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
        "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/at.allow", "/var/spool/at/*",
    ),
    "systemd": (
        "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
        "/etc/systemd/system/*.socket", "/etc/systemd/system/*.path",
        "/etc/systemd/system/*/*.service", "/etc/systemd/system/*/*.timer",
        "/etc/systemd/system/*.d/*.conf", "/etc/systemd/user/*.service",
    ),
    "shell-init": (
        "/etc/rc.d/rc.local", "/etc/rc.local", "/etc/profile", "/etc/profile.d/*",
        "/etc/bashrc", "/etc/environment", "/root/.bashrc", "/root/.bash_profile",
        "/root/.profile", "/root/.bash_logout",
    ),
    "sudoers": ("/etc/sudoers", "/etc/sudoers.d/*"),
    "preload": ("/etc/ld.so.preload",),
    "pam": ("/etc/pam.d/sshd", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"),
}

# (label, pattern, severity, confidence)
SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    ("download piped to a shell", re.compile(r"\b(curl|wget)\b[^\n|;]*\|\s*(ba|da|z)?sh\b"), "HIGH", "MEDIUM"),
    ("/dev/tcp or /dev/udp redirection", re.compile(r"/dev/(tcp|udp)/"), "HIGH", "MEDIUM"),
    ("netcat with command execution", re.compile(r"\b(nc|ncat|netcat)\b[^\n]*\s-[ec]\b"), "HIGH", "MEDIUM"),
    ("base64 decoding", re.compile(r"base64\s+(-d|--decode)\b"), "MEDIUM", "LOW"),
    ("interpreter one-liner", re.compile(r"\b(python[23]?|perl|php|ruby)\s+-[cer]\s"), "MEDIUM", "LOW"),
    ("temporary-directory reference", re.compile(r"(^|[\s'\"=;|&])(/tmp|/var/tmp|/dev/shm)/"), "LOW", "LOW"),
    (
        "PAM module from non-standard path",
        re.compile(r"^\s*-?\w+\s+\S+\s+/(?!usr/lib64/security/|lib64/security/)\S+\.so"),
        "HIGH",
        "MEDIUM",
    ),
)
MAX_REPORTED = 30
MAX_LINE_CHARS = 500


def _clip(line: str) -> str:
    return line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + " ...[clipped]"


def content_lines(data: bytes) -> list[str]:
    """Return non-empty, non-comment lines."""
    text = data.decode("utf-8", errors="replace")
    return [line.rstrip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


class PersistenceAudit(BaseAuditModule):
    name = "persistence"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        settings = context.config["persistence"]
        max_files, max_bytes = settings["max_files"], settings["max_file_bytes"]

        records: list[str] = []
        matches: dict[str, list[str]] = {}
        changed: list[str] = []
        preload_entries: list[str] = []
        inspected = 0
        limit_reached = False

        for category, patterns in LOCATIONS.items():
            for path in self._expand(context, patterns, max_files, result.errors):
                if inspected >= max_files:
                    limit_reached = True
                    break
                inspected += 1
                display = context.display_path(path)
                try:
                    info = path.lstat()
                    meta = file_metadata(path)
                except OSError as exc:
                    result.errors.append(f"Cannot inspect {display}: {type(exc).__name__}: {exc}")
                    continue
                if meta["type"] == "directory":
                    continue
                if context.time_range.contains_epoch(info.st_mtime) or context.time_range.contains_epoch(info.st_ctime):
                    changed.append(display)
                if stat.S_ISLNK(info.st_mode) and info.st_uid not in fileinfo.TRUSTED_SYMLINK_OWNERS:
                    records.append(f"[{category}] {display} {meta}")
                    result.errors.append(f"{display}: symlink owned by uid {info.st_uid} not followed.")
                    continue
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                    records.append(f"[{category}] {display} {meta}")
                    continue
                try:
                    data, truncated, digest = fileinfo.read_regular_file(path, max_bytes)
                except OSError as exc:
                    records.append(f"[{category}] {display} {meta}")
                    result.errors.append(f"Cannot read {display}: {type(exc).__name__}: {exc}")
                    continue
                meta["sha256"] = digest or "not computed (truncated)"
                records.append(f"[{category}] {display} {meta}")
                if truncated:
                    result.errors.append(
                        f"{display}: larger than max_file_bytes; only the first {max_bytes} bytes inspected."
                    )
                lines = content_lines(data)
                if category == "preload":
                    preload_entries.extend(lines)
                    records.extend(f"  | {_clip(line)}" for line in lines)
                for line in lines:
                    for label, pattern, _, _ in SUSPICIOUS_PATTERNS:
                        if pattern.search(line):
                            matches.setdefault(label, []).append(display)
                            # Only matching lines are kept; full file content is not persisted.
                            records.append(f"  ! [{label}] {_clip(line)}")
            if limit_reached:
                result.errors.append(f"max_files ({max_files}) reached; remaining persistence locations not inspected.")
                break

        evidence_id = context.evidence.add_text(
            self.name, "persistence locations (metadata, hashes, and indicator-matching lines)", "\n".join(records),
            method="lstat; bounded read following only root-owned symlinks; pattern matching",
        )
        self._findings(matches, changed, preload_entries, inspected, evidence_id, result)
        return result

    @staticmethod
    def _expand(context: AuditContext, patterns: tuple[str, ...], limit: int, errors: list[str]) -> list[Path]:
        """Expand glob patterns with bounded os.scandir; wildcard directories are never symlinks."""
        paths: list[Path] = []
        for pattern in patterns:
            parts = pattern.strip("/").split("/")
            current = [context.host_path("/")]
            for index, part in enumerate(parts):
                last = index == len(parts) - 1
                following: list[Path] = []
                for base in current:
                    if not any(ch in part for ch in "*?["):
                        candidate = base / part
                        if os.path.lexists(candidate):
                            following.append(candidate)
                        continue
                    try:
                        with os.scandir(base) as entries:
                            for entry in entries:
                                if len(following) > limit:
                                    shown = context.display_path(base)
                                    errors.append(f"{shown}: more than {limit} matching entries; truncated.")
                                    break
                                if not fnmatch.fnmatchcase(entry.name, part):
                                    continue
                                if last or entry.is_dir(follow_symlinks=False):
                                    following.append(Path(entry.path))
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        errors.append(f"Cannot list {context.display_path(base)}: {type(exc).__name__}: {exc}")
                current = sorted(following)
            paths.extend(current)
            if len(paths) > limit:
                break
        return paths

    def _findings(
        self,
        matches: dict[str, list[str]],
        changed: list[str],
        preload_entries: list[str],
        inspected: int,
        evidence_id: str,
        result: ModuleResult,
    ) -> None:
        if preload_entries:
            result.findings.append(Finding(
                module=self.name,
                category="persistence",
                title="/etc/ld.so.preload contains entries",
                description=(
                    f"Preloaded libraries: {', '.join(preload_entries[:MAX_REPORTED])}. ld.so.preload is "
                    "rarely used legitimately and is a known userland-rootkit technique."
                ),
                severity="HIGH",
                confidence="MEDIUM",
                evidence_ids=[evidence_id],
                recommendation="Identify the package/owner of each library; analyze offline from a trusted system.",
            ))
        for label, _, severity, confidence in SUSPICIOUS_PATTERNS:
            files = sorted(set(matches.get(label, [])))
            if files:
                result.findings.append(Finding(
                    module=self.name,
                    category="persistence",
                    title=f"Persistence location contains pattern: {label}",
                    description=(
                        f"Pattern '{label}' observed in: {', '.join(files[:MAX_REPORTED])}. "
                        "The pattern is an indicator and can also occur in legitimate administration scripts."
                    ),
                    severity=severity,
                    confidence=confidence,
                    evidence_ids=[evidence_id],
                    recommendation="Review the matching lines in the evidence and confirm their origin.",
                ))
        if changed:
            result.findings.append(Finding(
                module=self.name,
                category="persistence",
                title="Persistence locations changed during the investigation period",
                description=(
                    f"{len(changed)} path(s) with mtime/ctime in range: {', '.join(changed[:MAX_REPORTED])}"
                    + (" ..." if len(changed) > MAX_REPORTED else "")
                    + ". Package updates and Plesk also modify these locations."
                ),
                severity="LOW",
                confidence="LOW",
                evidence_ids=[evidence_id],
                recommendation="Correlate with package (rpm -V / dnf history) and Plesk change records.",
            ))
        if not result.findings:
            result.findings.append(Finding(
                module=self.name,
                category="persistence",
                title="Persistence locations reviewed",
                description=(
                    f"Inspected {inspected} path(s); no indicator matched in the checked scope. Persistence "
                    "outside these locations (e.g. binaries, kernel modules, web applications) is not covered."
                ),
                severity="INFO",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Review the collected cron/systemd entries against expected configuration.",
            ))
