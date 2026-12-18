"""Running processes with deleted, temporary, or memory-only executables."""

from __future__ import annotations

import os

from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108 - detection only
DELETED_SUFFIX = " (deleted)"


def classify_executable(target: str) -> str | None:
    """Return 'memory', 'temporary', 'deleted', or None for an /proc/<pid>/exe target."""
    path = target.removesuffix(DELETED_SUFFIX)
    if path.startswith("/memfd:"):
        return "memory"
    if path.startswith(TEMP_PREFIXES):
        return "temporary"
    if target.endswith(DELETED_SUFFIX):
        return "deleted"
    return None


class ProcessAudit(BaseAuditModule):
    name = "processes"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        max_processes = context.config["processes"]["max_processes"]
        proc_root = context.host_path("/proc")
        flagged: dict[str, list[str]] = {"memory": [], "temporary": [], "deleted": []}
        inspected = denied = 0

        try:
            pids = sorted((p for p in os.listdir(proc_root) if p.isdigit()), key=int)
        except OSError as exc:
            result.status = "failed"
            result.errors.append(f"Cannot list /proc: {exc}")
            return result
        if len(pids) > max_processes:
            result.errors.append(f"{len(pids)} processes exceed max_processes; only {max_processes} inspected.")
            pids = pids[:max_processes]

        for pid in pids:
            try:
                target = os.readlink(proc_root / pid / "exe")
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue  # kernel threads and exited processes have no exe link
            inspected += 1
            kind = classify_executable(target)
            if kind:
                flagged[kind].append(f"pid={pid} comm={self._comm(proc_root / pid)} exe={target}")

        if denied:
            result.errors.append(f"{denied} process(es) could not be inspected (root required).")

        evidence_id = context.evidence.add_text(
            self.name, "processes with unusual executable locations",
            "\n".join([f"Inspected processes: {inspected}", *(f"[{k}] {e}" for k, v in flagged.items() for e in v)]),
            method="readlink /proc/<pid>/exe; read /proc/<pid>/comm",
        )
        rules = (
            ("memory", "Processes running from memory-only (memfd) executables", "HIGH", "MEDIUM",
             "Fileless execution is uncommon for server software and a known malware technique."),
            ("temporary", "Processes running from temporary directories", "HIGH", "MEDIUM",
             "Executables in /tmp, /var/tmp, or /dev/shm are a common malware staging location."),
            ("deleted", "Processes whose executable was deleted or replaced", "LOW", "LOW",
             "This commonly occurs after package updates without a service restart, but can also "
             "indicate malware that removed its binary."),
        )
        for kind, title, severity, confidence, explanation in rules:
            if flagged[kind]:
                result.findings.append(Finding(
                    module=self.name,
                    category="processes",
                    title=title,
                    description=f"{'; '.join(flagged[kind][:30])}. {explanation}",
                    severity=severity,
                    confidence=confidence,
                    evidence_ids=[evidence_id],
                    recommendation=(
                        "Do not terminate yet: preserve memory/process state per the incident process, "
                        "then identify the owning package or origin."
                    ),
                ))
        if not result.findings:
            result.findings.append(Finding(
                module=self.name,
                category="processes",
                title="No unusual process executable locations observed by these checks",
                description=(
                    f"Inspected {inspected} process(es). Rootkits can hide processes from /proc; "
                    "this check does not cover that."
                ),
                severity="INFO",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Review the process list against expected services.",
            ))
        return result

    @staticmethod
    def _comm(pid_dir: os.PathLike) -> str:
        try:
            with open(os.path.join(pid_dir, "comm"), encoding="utf-8", errors="replace") as handle:
                return handle.read().strip()
        except OSError:
            return "?"
