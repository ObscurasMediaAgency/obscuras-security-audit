import pytest

from core.findings import Finding


def test_finding_serializes():
    finding = Finding(
        module="test", category="unit", title="Example",
        description="Example description", severity="info", confidence="unknown",
    )
    data = finding.to_dict()
    assert data["severity"] == "INFO"
    assert data["confidence"] == "UNKNOWN"
    assert data["finding_id"]


def test_invalid_severity_rejected():
    with pytest.raises(ValueError):
        Finding(
            module="test", category="unit", title="Bad",
            description="Bad severity", severity="urgent",
        )
