"""Listening sockets and established connections (via ss)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from core.findings import Finding
from modules.base import AuditContext, BaseAuditModule, ModuleResult

ADDRESS_RE = re.compile(r"^(?P<addr>.+):(?P<port>\d+|\*)$")
PROCESS_RE = re.compile(r'"([^"]*)",pid=(\d+)')


@dataclass(frozen=True)
class Socket:
    protocol: str
    local_address: str
    local_port: str
    peer: str
    processes: tuple[tuple[str, int], ...]

    @property
    def is_loopback(self) -> bool:
        addr = self.local_address.strip("[]")
        return addr.startswith("127.") or addr in ("::1", "::ffff:127.0.0.1") or addr.endswith("%lo")

    def describe(self) -> str:
        procs = ", ".join(f"{name}(pid {pid})" for name, pid in self.processes) or "process unknown"
        return f"{self.protocol} {self.local_address}:{self.local_port} -> {self.peer} [{procs}]"


def parse_ss(output: str, default_protocol: str = "tcp") -> list[Socket]:
    """Parse ``ss -H -n -p`` output tolerant to optional Netid/State columns."""
    sockets = []
    for line in output.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        protocol = tokens[0] if tokens[0] in ("tcp", "udp", "tcp6", "udp6") else default_protocol
        addresses = [t for t in tokens if ADDRESS_RE.match(t) and not t.startswith("users:")]
        if not addresses:
            continue
        local = ADDRESS_RE.match(addresses[0])
        peer = addresses[1] if len(addresses) > 1 else "*"
        process_field = " ".join(t for t in tokens if t.startswith("users:"))
        processes = tuple((name, int(pid)) for name, pid in PROCESS_RE.findall(process_field))
        sockets.append(Socket(protocol, local["addr"], local["port"], peer, processes))
    return sockets


class NetworkAudit(BaseAuditModule):
    name = "network"

    def run(self, context: AuditContext) -> ModuleResult:
        result = ModuleResult(module=self.name)
        listening_out = context.run_command(["ss", "-H", "-tulnp"])
        established_out = context.run_command(["ss", "-H", "-tnp", "state", "established"])
        for output in (listening_out, established_out):
            if not output.ok:
                result.errors.append(output.describe_error())
            elif output.truncated:
                result.errors.append("ss: output truncated at configured limit.")

        listening = parse_ss(listening_out.stdout)
        established = parse_ss(established_out.stdout)
        if listening and not any(s.processes for s in listening):
            result.errors.append("ss returned no process information (root required); process attribution incomplete.")

        evidence_id = context.evidence.add_text(
            self.name, "listening sockets and established TCP connections",
            "\n".join([
                "Listening sockets:", *(s.describe() for s in listening),
                "Established TCP connections:", *(s.describe() for s in established),
            ]),
            method="ss -H -tulnp; ss -H -tnp state established",
        )

        expected = {str(p) for p in context.config["network"]["expected_listening_ports"]}
        exposed = [s for s in listening if not s.is_loopback]
        if not expected:
            result.findings.append(Finding(
                module=self.name,
                category="network",
                title="Listening sockets collected (no expected-port list configured)",
                description=(
                    f"Collected {len(listening)} listening socket(s), {len(exposed)} on non-loopback "
                    "addresses. network.expected_listening_ports is empty, so no comparison was made."
                ),
                severity="INFO",
                confidence="CONFIRMED",
                evidence_ids=[evidence_id],
                recommendation="Configure expected_listening_ports and review the evidence.",
            ))
        else:
            unexpected = [s for s in exposed if s.local_port not in expected]
            if unexpected:
                result.findings.append(Finding(
                    module=self.name,
                    category="network",
                    title="Listening services on ports not in the expected list",
                    description=(
                        "Non-loopback listeners outside network.expected_listening_ports: "
                        + "; ".join(s.describe() for s in unexpected[:50])
                        + ". Unexpected listeners can be legitimate services or backdoors; validation required."
                    ),
                    severity="MEDIUM",
                    confidence="LOW",
                    evidence_ids=[evidence_id],
                    recommendation="Identify the owning package/service of each listener.",
                ))
            else:
                result.findings.append(Finding(
                    module=self.name,
                    category="network",
                    title="No unexpected non-loopback listeners observed by these checks",
                    description=(
                        f"All {len(exposed)} non-loopback listener(s) use expected ports. A backdoor can "
                        "use an expected port or no listening socket at all."
                    ),
                    severity="INFO",
                    confidence="CONFIRMED",
                    evidence_ids=[evidence_id],
                    recommendation="Review established connections in the evidence for unknown peers.",
                ))

        result.findings.append(Finding(
            module=self.name,
            category="network",
            title="Established TCP connections collected",
            description=(
                f"Collected {len(established)} established connection(s) at audit time (point-in-time snapshot)."
            ),
            severity="INFO",
            confidence="CONFIRMED",
            evidence_ids=[evidence_id],
            recommendation="Review remote peers of unexpected processes (e.g. shells, interpreters).",
        ))
        return result
