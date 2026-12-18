from __future__ import annotations

import json
import platform
import socket

from core.fileinfo import read_regular_file
from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

MAX_READ_BYTES = 64 * 1024


class SystemAudit(BaseAuditModule):
    name = "system"

    def _read(self, context: AuditContext, path: str, result: ModuleResult) -> str:
        try:
            data, truncated, _ = read_regular_file(context.host_path(path), MAX_READ_BYTES)
        except OSError as exc:
            result.errors.append(f"{path}: {type(exc).__name__}: {exc}")
            return ""
        if truncated:
            result.errors.append(f"{path}: truncated at {MAX_READ_BYTES} bytes.")
        return data.decode("utf-8", errors="replace").strip()

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        details: dict[str, object] = {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "uname": platform.uname()._asdict(),
            "os_release": self._read(context, "/etc/os-release", result),
            "uptime_seconds": self._read(context, "/proc/uptime", result).split(" ")[0],
        }
        commands = {
            "timedatectl": ["timedatectl"],
            "running_services": ["systemctl", "--type=service", "--state=running", "--no-pager", "--plain"],
            "failed_units": ["systemctl", "--failed", "--no-pager", "--plain"],
        }
        for key, args in commands.items():
            output = context.run_command(args)
            details[key] = output.stdout
            if not output.ok:
                result.errors.append(output.describe_error())
            elif output.truncated:
                result.errors.append(f"{args[0]}: output truncated at configured limit.")

        evidence_id = context.evidence.add_text(
            self.name, "system inventory (minimized)", json.dumps(details, indent=2),
            method="read /etc/os-release, /proc/uptime; timedatectl; systemctl",
        )
        result.findings.append(Finding(
            module=self.name,
            category="inventory",
            title="System inventory collected",
            description=(
                "Collected basic host, OS, kernel, uptime, time configuration, "
                "running-service, and failed-unit information. This is informational "
                "and is not a compromise assessment."
            ),
            severity="INFO",
            confidence="CONFIRMED",
            evidence_ids=[evidence_id],
            recommendation="Review system lifecycle and patch status separately.",
        ))
        return result
