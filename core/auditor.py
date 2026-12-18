from __future__ import annotations

import importlib
import logging
import os
import platform
import socket
import traceback
from datetime import UTC, datetime
from typing import Any

from core import __version__
from core.evidence import EvidenceStore
from core.redaction import redact
from core.registry import MODULES
from core.timerange import TimeRange
from modules.base import AuditContext, BaseAuditModule

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _load_class(spec: str) -> type[BaseAuditModule]:
    module_name, class_name = spec.split(":")
    return getattr(importlib.import_module(module_name), class_name)


class Auditor:
    def __init__(
        self,
        config: dict[str, Any],
        evidence: EvidenceStore,
        logger: logging.Logger,
        time_range: TimeRange,
    ):
        self.config = config
        self.logger = logger
        self.context = AuditContext(config, evidence, logger, time_range)

    def run(self, selected: str) -> dict[str, Any]:
        """Run the selected module (or all) and build the report structure."""
        explicit = selected != "all"
        if explicit and selected not in MODULES:
            raise ValueError(f"Unknown audit module: {selected}")
        names = [selected] if explicit else list(MODULES)
        results: list[dict[str, Any]] = []
        all_findings = []

        for name in names:
            enabled = self.config.get("modules", {}).get(name, True)
            if not enabled and not explicit:
                self.logger.warning("Module disabled by configuration (not covered): %s", name)
                results.append(self._result(name, "skipped", ["Disabled by configuration; not covered."], []))
                continue
            if not enabled:
                self.logger.info("Module %s explicitly requested; running despite configuration.", name)
            self.logger.info("Running module: %s", name)
            try:
                result = _load_class(MODULES[name])().run(self.context)
                status = result.status
                if status == "completed" and result.errors:
                    status = "completed_with_warnings"
                result.errors = [redact(error)[0] for error in result.errors]
                for error in result.errors:
                    self.logger.warning("[%s] %s", name, error)
                results.append(self._result(
                    result.module, status, result.errors,
                    [item.to_dict() for item in result.findings],
                ))
                all_findings.extend(result.findings)
            except Exception as exc:  # isolate module failures
                details = redact("".join(traceback.format_exception(exc)))[0]
                self.logger.error("Module failed: %s\n%s", name, details)
                message = redact(f"{type(exc).__name__}: {exc}")[0]
                results.append(self._result(name, "failed", [message], []))

        euid = os.geteuid()
        limitations = [
            "No findings do not prove that the system is uncompromised.",
            "Local logs and evidence may be incomplete or altered.",
            "Findings are indicators that require validation by an administrator.",
        ]
        if euid != 0:
            limitations.append(
                "Not executed as root: several checks could not read protected files; collection incomplete."
            )
        statuses = [r["status"] for r in results]
        return {
            "tool": {"name": "Obscuras Security Audit", "version": __version__},
            "generated_at": datetime.now(UTC).isoformat(),
            "system": {
                "hostname": socket.gethostname(),
                "platform": platform.platform(),
            },
            "execution": {"effective_uid": euid, "privileged": euid == 0},
            "scope": {
                "modules_requested": names,
                "investigation_range": self.context.time_range.as_dict(),
            },
            "results": results,
            "summary": {
                "modules_completed": sum(s in ("completed", "completed_with_warnings") for s in statuses),
                "modules_with_warnings": statuses.count("completed_with_warnings"),
                "modules_failed": statuses.count("failed"),
                "modules_skipped": statuses.count("skipped"),
                "coverage_complete": all(s == "completed" for s in statuses) and euid == 0,
                "finding_count": len(all_findings),
                "severity_counts": {
                    severity: sum(f.severity == severity for f in all_findings)
                    for severity in SEVERITY_ORDER
                },
            },
            "limitations": limitations,
        }

    @staticmethod
    def _result(module: str, status: str, errors: list[str], findings: list[dict]) -> dict[str, Any]:
        return {"module": module, "status": status, "errors": errors, "findings": findings}
