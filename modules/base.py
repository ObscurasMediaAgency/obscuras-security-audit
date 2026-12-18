from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.commands import CommandResult, run_command
from core.evidence import EvidenceStore
from core.findings import Finding
from core.timerange import TimeRange


@dataclass
class AuditContext:
    config: dict[str, Any]
    evidence: EvidenceStore
    logger: logging.Logger
    time_range: TimeRange
    # Filesystem root of the inspected host; overridden only in tests.
    root: Path = Path("/")
    command_runner: Callable[..., CommandResult] = run_command

    def host_path(self, path: str | Path) -> Path:
        """Map a host-absolute path (e.g. "/etc/passwd") below the inspected root."""
        return self.root / str(path).lstrip("/")

    def display_path(self, path: Path) -> str:
        """Return the host-absolute representation of a path below the inspected root."""
        try:
            return "/" + str(path.relative_to(self.root)).lstrip("/")
        except ValueError:
            return str(path)

    def run_command(self, args: Sequence[str]) -> CommandResult:
        audit = self.config["audit"]
        return self.command_runner(
            list(args),
            timeout=audit["command_timeout_seconds"],
            max_output_bytes=audit["max_command_output_bytes"],
        )


@dataclass
class ModuleResult:
    module: str
    status: str = "completed"
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class BaseAuditModule:
    """Interface for read-only audit modules.

    Modules record collection problems in ``ModuleResult.errors``; the auditor
    marks such results as ``completed_with_warnings``.
    """

    name = "base"

    def run(self, context: AuditContext) -> ModuleResult:
        raise NotImplementedError
