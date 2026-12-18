from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
CONFIDENCES = {"CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Finding:
    module: str
    category: str
    title: str
    description: str
    severity: str = "INFO"
    confidence: str = "UNKNOWN"
    recommendation: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now)
    finding_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        self.confidence = self.confidence.upper()
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"Unsupported confidence: {self.confidence}")

    def to_dict(self) -> dict:
        return asdict(self)
