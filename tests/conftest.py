from __future__ import annotations

import logging
from datetime import datetime

import pytest

from core.commands import CommandResult
from core.config import DEFAULT_CONFIG, deep_merge
from core.evidence import EvidenceStore
from core.timerange import TimeRange
from modules.base import AuditContext

# Synthetic investigation window far in the past so real ctimes never fall inside.
RANGE = TimeRange(datetime(2020, 1, 1), datetime(2020, 2, 1))
IN_RANGE_EPOCH = datetime(2020, 1, 15, 12, 0).timestamp()
OUT_OF_RANGE_EPOCH = datetime(2019, 6, 1).timestamp()


class FakeRunner:
    """Returns canned CommandResults keyed by command name; records calls."""

    def __init__(self, responses: dict[str, CommandResult] | None = None):
        self.responses = responses or {}
        self.calls: list[list[str]] = []

    def __call__(self, args, timeout, max_output_bytes):
        self.calls.append(list(args))
        if args[0] in self.responses:
            return self.responses[args[0]]
        return CommandResult(tuple(args), "", f"{args[0]}: not found", 127)


def ok(stdout: str, truncated: bool = False) -> CommandResult:
    return CommandResult(("cmd",), stdout, "", 0, truncated=truncated)


@pytest.fixture
def evidence_store(tmp_path):
    return EvidenceStore(tmp_path / "evidence", "test-run")


@pytest.fixture
def host_root(tmp_path):
    root = tmp_path / "host"
    root.mkdir()
    return root


@pytest.fixture
def make_context(evidence_store, host_root):
    def factory(runner=None, config=None, time_range=RANGE):
        return AuditContext(
            config=deep_merge(DEFAULT_CONFIG, config or {}),
            evidence=evidence_store,
            logger=logging.getLogger("test"),
            time_range=time_range,
            root=host_root,
            command_runner=runner or FakeRunner(),
        )
    return factory


def write(root, path: str, content: str = "", mtime: float | None = None, mode: int | None = None):
    """Create a file below the synthetic host root."""
    import os

    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(target, mode)
    if mtime is not None:
        os.utime(target, (mtime, mtime))
    return target


def evidence_text(store: EvidenceStore, evidence_id: str) -> str:
    item = next(i for i in store.items if i["evidence_id"] == evidence_id)
    with open(item["stored_path"], encoding="utf-8") as handle:
        return handle.read()


def all_evidence_text(store: EvidenceStore) -> str:
    return "\n".join(evidence_text(store, item["evidence_id"]) for item in store.items)


def titles(result) -> list[str]:
    return [f.title for f in result.findings]
