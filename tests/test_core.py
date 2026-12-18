import json
import os
import stat
import sys

import pytest

from core.commands import run_command
from core.config import DEFAULT_CONFIG, ConfigError, load_config
from core.evidence import EvidenceStore
from core.redaction import redact
from core.registry import MODULES
from core.timerange import parse_timestamp, resolve_time_range


def test_command_output_is_bounded():
    result = run_command([sys.executable, "-c", "print('x' * 100000)"], timeout=10, max_output_bytes=100)
    assert result.truncated and result.ok
    assert len(result.stdout) == 100


def test_command_timeout_is_reported():
    result = run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.3)
    assert result.timed_out and not result.ok
    assert "timed out" in result.describe_error()


def test_missing_command_is_not_raised():
    result = run_command(["definitely-not-a-command-xyz"])
    assert not result.ok and result.returncode == 127


def test_time_range_rejects_inverted_and_invalid_values():
    with pytest.raises(ValueError):
        resolve_time_range("2026-12-18", "2026-12-04", DEFAULT_CONFIG)
    with pytest.raises(ValueError):
        resolve_time_range("yesterday", None, DEFAULT_CONFIG)


def test_time_range_cli_overrides_config_and_converts_offsets():
    tr = resolve_time_range("2026-12-10T00:00:00+00:00", None, DEFAULT_CONFIG)
    assert tr.since == parse_timestamp("2026-12-10T00:00:00Z")
    assert tr.since.tzinfo is None
    assert tr.until == parse_timestamp(DEFAULT_CONFIG["audit"]["investigation_until"])


@pytest.mark.parametrize("text, secret", [
    ("db_password=hunter2", "hunter2"),
    ("COMMAND=/usr/bin/mysql -uadmin -pS3cret -P3306", "S3cret"),
    ("url https://user:pa55@example.org/x", "pa55"),
    ("Authorization: Bearer abc.def", "abc.def"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", "AAAA"),
    ("-----BEGIN RSA PRIVATE KEY-----\nAAAA truncated", "AAAA"),
    ("export PGPASSWORD=s3cr3t", "s3cr3t"),
    ("MYSQL_PWD='s3cr3t' mysql", "s3cr3t"),
    ("curl -s -u admin:s3cr3t https://x", "s3cr3t"),
    ("curl --user admin:s3cr3t https://x", "s3cr3t"),
    ("sshpass -p s3cr3t ssh host", "s3cr3t"),
])
def test_redaction_removes_secrets(text, secret):
    redacted, count = redact(text)
    assert secret not in redacted and count >= 1


def test_redaction_keeps_ordinary_log_fields():
    line = "sudo: admin : PWD=/root ; USER=root ; COMMAND=/usr/bin/passwd bob -P3306"
    assert redact(line) == (line, 0)


def test_evidence_is_private_redacted_and_hashed(tmp_path):
    store = EvidenceStore(tmp_path, "run")
    evidence_id = store.add_text("mod", "src", "token=abc123")
    item = store.items[0]
    data = open(item["stored_path"], "rb").read()
    assert b"abc123" not in data and item["redactions"] == 1
    assert item["sha256"] == EvidenceStore.sha256_bytes(data)
    assert stat.S_IMODE(os.stat(item["stored_path"]).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.run_dir).st_mode) == 0o700
    assert evidence_id == item["evidence_id"]


def test_command_stderr_is_bounded_and_does_not_block():
    code = "import sys; sys.stderr.write('e' * 500000); print('done')"
    result = run_command([sys.executable, "-c", code], timeout=10)
    assert result.ok and result.stdout.strip() == "done"
    assert 0 < len(result.stderr) <= 10_000


def test_report_artifact_is_redacted(tmp_path):
    store = EvidenceStore(tmp_path, "run")
    path = store.write_artifact("report.json", {"errors": ["cmd failed: token=abc123"], "n": [1, "x"]})
    assert b"abc123" not in path.read_bytes()
    assert store.artifacts[0]["redactions"] == 1


def test_report_artifact_is_listed_in_manifest_and_runs_never_overwrite(tmp_path):
    store = EvidenceStore(tmp_path, "run")
    store.write_artifact("report.json", {"a": 1})
    manifest_path, digest = store.write_manifest()
    manifest = json.loads(manifest_path.read_text())
    assert manifest["artifacts"][0]["name"] == "report.json"
    assert digest == EvidenceStore.sha256_bytes(manifest_path.read_bytes())
    with pytest.raises(FileExistsError):
        EvidenceStore(tmp_path, "run")


def test_config_load_and_merge(tmp_path):
    config_file = tmp_path / "audit.yaml"
    config_file.write_text("known_administrators: [root, operator]\nmodules:\n  ssh: false\n", encoding="utf-8")
    config = load_config(config_file)
    assert config["known_administrators"] == ["root", "operator"]
    assert config["modules"]["ssh"] is False
    assert config["modules"]["system"] is True
    assert DEFAULT_CONFIG["modules"]["ssh"] is True


def test_config_validation_reports_all_problems(tmp_path):
    config_file = tmp_path / "audit.yaml"
    config_file.write_text(
        "audit: {command_timeout_seconds: '15'}\nknown_administrators: root\n"
        "modules: {bogus: true, ssh: 'yes'}\nnetwork: {expected_listening_ports: [70000]}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as info:
        load_config(config_file)
    message = str(info.value)
    for fragment in ("command_timeout_seconds", "known_administrators", "modules.bogus",
                     "modules.ssh", "expected_listening_ports"):
        assert fragment in message


def test_shipped_config_is_valid():
    config = load_config("config/audit.yaml")
    assert set(config["modules"]) == set(MODULES)


def test_safe_open_follows_only_trusted_symlinks(tmp_path, monkeypatch):
    from core import fileinfo

    real = tmp_path / "real"
    real.mkdir()
    (real / "f").write_text("data")
    os.symlink("real", tmp_path / "dirlink")
    os.symlink(real / "f", tmp_path / "filelink")
    assert fileinfo.read_regular_file(tmp_path / "dirlink" / "f", 10)[0] == b"data"
    assert fileinfo.read_regular_file(tmp_path / "filelink", 2)[:2] == (b"da", True)

    monkeypatch.setattr(fileinfo, "TRUSTED_SYMLINK_OWNERS", frozenset({-1}))
    for path in (tmp_path / "dirlink" / "f", tmp_path / "filelink"):
        with pytest.raises(fileinfo.UnsafePathError):
            fileinfo.read_regular_file(path, 10)
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(fileinfo.UnsafePathError):
        fileinfo.read_regular_file(tmp_path / "fifo", 10)
