from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.redaction import redact

_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _redact_tree(value: Any) -> tuple[Any, int]:
    """Redact every string in a JSON-like structure; returns (copy, replacement count)."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        total = 0
        result = {}
        for key, item in value.items():
            result[key], count = _redact_tree(item)
            total += count
        return result, total
    if isinstance(value, (list, tuple)):
        total = 0
        items = []
        for item in value:
            redacted, count = _redact_tree(item)
            items.append(redacted)
            total += count
        return items, total
    return value, 0


class EvidenceStore:
    """Stores minimized, redacted evidence representations and a hash manifest.

    Run directories are created with mode 0700 and files with mode 0600 because
    evidence may contain account names, addresses, and log excerpts. Existing
    output is never overwritten.

    This is an integrity aid, not tamper-proof forensic storage. Export results
    to trusted external storage when investigating a potentially compromised host.
    """

    def __init__(self, root: str | Path, run_id: str):
        root_path = Path(root)
        root_path.mkdir(parents=True, exist_ok=True)
        self.run_dir = root_path / run_id
        self.run_dir.mkdir(mode=_DIR_MODE, exist_ok=False)
        os.chmod(self.run_dir, _DIR_MODE)
        self.items: list[dict[str, Any]] = []
        self.artifacts: list[dict[str, Any]] = []

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, _FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)

    def add_text(self, module: str, source: str, content: str, method: str = "") -> str:
        """Redact and store a text evidence item; returns its evidence ID."""
        evidence_id = str(uuid4())
        safe_module = "".join(c if c.isalnum() or c in "-_" else "_" for c in module)
        directory = self.run_dir / safe_module
        directory.mkdir(mode=_DIR_MODE, exist_ok=True)
        os.chmod(directory, _DIR_MODE)
        path = directory / f"{evidence_id}.txt"
        redacted, redaction_count = redact(content)
        data = redacted.encode("utf-8", errors="replace")
        self._write_private(path, data)
        self.items.append({
            "evidence_id": evidence_id,
            "module": module,
            "source": source,
            "method": method,
            "collected_at": datetime.now(UTC).isoformat(),
            "stored_path": str(path),
            "sha256": self.sha256_bytes(data),
            "size_bytes": len(data),
            "representation": "minimized_text",
            "redactions": redaction_count,
        })
        return evidence_id

    def write_artifact(self, name: str, payload: Any) -> Path:
        """Write a JSON artifact (e.g. the report) and record its hash for the manifest."""
        path = self.run_dir / name
        payload, redactions = _redact_tree(payload)
        data = json.dumps(payload, indent=2).encode("utf-8")
        self._write_private(path, data)
        self.artifacts.append({
            "name": name,
            "stored_path": str(path),
            "sha256": self.sha256_bytes(data),
            "size_bytes": len(data),
            "redactions": redactions,
        })
        return path

    def write_manifest(self) -> tuple[Path, str]:
        """Write the manifest; returns its path and SHA-256 for out-of-band recording."""
        path = self.run_dir / "manifest.json"
        payload = {
            "created_at": datetime.now(UTC).isoformat(),
            "evidence_items": self.items,
            "artifacts": self.artifacts,
            "notice": (
                "Local evidence storage is not tamper-proof. A compromised root "
                "account may alter this directory and its manifest. Record the "
                "manifest SHA-256 out of band and export the run directory."
            ),
        }
        data = json.dumps(payload, indent=2).encode("utf-8")
        self._write_private(path, data)
        return path, self.sha256_bytes(data)
