import logging

import core.auditor as auditor_module
from core.auditor import Auditor
from core.config import DEFAULT_CONFIG, deep_merge
from modules.base import BaseAuditModule, ModuleResult
from tests.conftest import RANGE


class Broken(BaseAuditModule):
    name = "broken"

    def run(self, context):
        raise RuntimeError("boom")


class Partial(BaseAuditModule):
    name = "partial"

    def run(self, context):
        return ModuleResult(module=self.name, errors=["permission denied"])


def make(monkeypatch, evidence_store, config=None):
    monkeypatch.setattr(auditor_module, "MODULES", {"broken": "x:Broken", "partial": "x:Partial", "off": "x:Partial"})
    monkeypatch.setattr(auditor_module, "_load_class", lambda spec: {"x:Broken": Broken, "x:Partial": Partial}[spec])
    cfg = deep_merge(DEFAULT_CONFIG, config or {})
    return Auditor(cfg, evidence_store, logging.getLogger("test"), RANGE)


def test_failures_are_isolated_and_disabled_modules_reported(monkeypatch, evidence_store):
    report = make(monkeypatch, evidence_store, {"modules": {"off": False}}).run("all")
    statuses = {r["module"]: r["status"] for r in report["results"]}
    assert statuses == {"broken": "failed", "partial": "completed_with_warnings", "off": "skipped"}
    summary = report["summary"]
    assert summary["modules_failed"] == 1 and summary["modules_skipped"] == 1
    assert summary["modules_completed"] == 1 and summary["coverage_complete"] is False


def test_explicitly_requested_module_runs_even_if_disabled(monkeypatch, evidence_store):
    report = make(monkeypatch, evidence_store, {"modules": {"off": False}}).run("off")
    assert report["results"][0]["status"] == "completed_with_warnings"
