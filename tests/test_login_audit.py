import gzip
from datetime import datetime

from modules.login_audit import LoginAudit, parse_log_timestamp
from tests.conftest import IN_RANGE_EPOCH, FakeRunner, evidence_text, ok, titles, write

SECURE = """\
Jan 10 08:00:00 web sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2
Jan 10 08:00:01 web sshd[1]: Failed password for root from 203.0.113.9 port 4001 ssh2
Jan 10 08:00:02 web sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4002 ssh2
Jan 10 08:00:05 web sshd[1]: Accepted password for root from 203.0.113.9 port 4003 ssh2
Jan 11 09:00:00 web sshd[2]: Accepted publickey for webuser from 198.51.100.7 port 5000 ssh2: ED25519 SHA256:x
Mar 01 09:00:00 web sshd[3]: Accepted publickey for root from 192.0.2.1 port 1 ssh2: outside-range
garbage line mentioning Accepted without timestamp
"""


def test_syslog_year_is_inferred_from_reference():
    reference = datetime(2021, 1, 5)
    assert parse_log_timestamp("Dec 31 23:59:59 h sshd: x", reference) == datetime(2020, 12, 31, 23, 59, 59)
    assert parse_log_timestamp("Jan  2 00:00:00 h sshd: x", reference) == datetime(2021, 1, 2)
    assert parse_log_timestamp("2021-01-02T03:04:05 h sshd: x", reference) == datetime(2021, 1, 2, 3, 4, 5)
    assert parse_log_timestamp("no timestamp", reference) is None


def test_secure_log_is_filtered_by_range_and_analyzed(make_context, host_root):
    write(host_root, "/var/log/secure", SECURE, mtime=IN_RANGE_EPOCH)
    context = make_context(config={"login": {"failed_attempts_threshold": 3}})
    result = LoginAudit().run(context)

    text = evidence_text(context.evidence, result.findings[0].evidence_ids[0])
    assert "webuser" in text and "outside-range" not in text
    assert any("unparseable timestamp" in e for e in result.errors)
    found = titles(result)
    assert "Successful SSH logins by accounts not listed in known_administrators" in found
    assert "Password-based SSH logins observed" in found
    assert "Successful login from a source that also produced repeated failed attempts" in found


def test_rotated_gzip_logs_are_read(make_context, host_root):
    path = host_root / "var/log/secure-20200120.gz"
    path.parent.mkdir(parents=True)
    with gzip.open(path, "wt") as handle:
        handle.write(SECURE)
    import os
    os.utime(path, (IN_RANGE_EPOCH, IN_RANGE_EPOCH))
    result = LoginAudit().run(make_context())
    assert "Successful SSH logins by accounts not listed in known_administrators" in titles(result)


def test_missing_records_and_truncated_journal_are_warnings(make_context):
    runner = FakeRunner({"journalctl": ok("", truncated=True)})
    result = LoginAudit().run(make_context(runner=runner))
    joined = " ".join(result.errors)
    assert "No SSH authentication records" in joined
    assert "max_command_output_bytes" in joined
    assert "No files matched" in joined
    assert "--since" in runner.calls[0] and "2020-01-01 00:00:00" in runner.calls[0]


def test_journal_lines_are_bounded(make_context):
    lines = "\n".join(f"2020-01-10T00:00:{i:02d}+0000 h sshd[1]: Invalid user u{i} from 10.0.0.1" for i in range(30))
    context = make_context(runner=FakeRunner({"journalctl": ok(lines)}), config={"audit": {"max_log_lines": 10}})
    result = LoginAudit().run(context)
    text = evidence_text(context.evidence, result.findings[0].evidence_ids[0])
    assert "u29" in text and "u0 " not in text
    assert any("exceeded max_log_lines" in e for e in result.errors)


def test_secure_log_limits_are_reported(make_context, host_root):
    long_line = "Jan 10 08:00:00 web sshd[1]: Accepted password for x from 1.2.3.4 port 1 " + "A" * 200 + "\n"
    write(host_root, "/var/log/secure", long_line + SECURE, mtime=IN_RANGE_EPOCH)
    write(host_root, "/var/log/secure-1", SECURE, mtime=IN_RANGE_EPOCH)
    config = {"login": {"max_line_bytes": 150, "max_read_bytes": len(SECURE) + 300, "max_files": 1}}
    context = make_context(config=config)
    result = LoginAudit().run(context)
    assert any("max_line_bytes" in e for e in result.errors)
    assert any("max_files" in e for e in result.errors)
    assert "webuser" in evidence_text(context.evidence, result.findings[0].evidence_ids[0])

    context = make_context(config={"login": {"max_read_bytes": 100}})
    result = LoginAudit().run(context)
    assert any("max_read_bytes" in e for e in result.errors)


def test_secure_log_fifo_is_refused(make_context, host_root):
    import os

    (host_root / "var/log").mkdir(parents=True)
    os.mkfifo(host_root / "var/log/secure")
    result = LoginAudit().run(make_context())
    assert any("Not a regular file" in e for e in result.errors)
