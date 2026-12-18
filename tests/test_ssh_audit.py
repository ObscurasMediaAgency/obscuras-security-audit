import os
import pwd

import pytest

from core import fileinfo
from core.commands import CommandResult
from modules import ssh_audit
from modules.ssh_audit import SSHAudit, expand_authorized_keys, parse_authorized_keys, parse_sshd_settings
from tests.conftest import IN_RANGE_EPOCH, OUT_OF_RANGE_EPOCH, FakeRunner, all_evidence_text, ok, titles, write

# Fingerprint verified with `ssh-keygen -lf`.
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIA2TKOlMleRnXHDn2bmCV8YDCmfm+mtN+eWw++2bHRCf"
KEY_FP = "SHA256:zWS/DX/WGOjQ6PnuG8suEqOx4ov02um358tk+W1LuD8"
KEY_LINE = f"ssh-ed25519 {KEY_BLOB} admin@example\n"


def user(name, uid, home):
    return pwd.struct_passwd((name, "x", uid, uid, "", home, "/bin/bash"))


@pytest.fixture
def users(monkeypatch):
    entries = [user("root", 0, "/root"), user("web", 1000, "/var/www/vhosts/example.com")]
    monkeypatch.setattr(ssh_audit.pwd, "getpwall", lambda: entries)
    return entries


def test_authorized_keys_are_fingerprinted_in_process():
    text = f'# comment\n\ncommand="/bin/true",no-pty {KEY_LINE}garbage line\nssh-rsa {KEY_BLOB}\n'
    keys, unparsed = parse_authorized_keys(text)
    assert keys == [{"type": "ssh-ed25519", "fingerprint": KEY_FP,
                     "options": 'command="/bin/true",no-pty', "comment": "admin@example"}]
    # The garbage line and the type/blob mismatch are both rejected.
    assert unparsed == 2


def test_authorized_keys_tokens_are_expanded():
    patterns = ["%h/.ssh/k", ".ssh/authorized_keys", "/etc/ssh/keys/%u", "none"]
    paths = expand_authorized_keys(patterns, "bob", 5, "/home/bob")
    assert paths == ["/home/bob/.ssh/k", "/home/bob/.ssh/authorized_keys", "/etc/ssh/keys/bob"]


def test_sshd_settings_are_parsed():
    settings = parse_sshd_settings("permitrootlogin yes\nport 22\nport 2222\nciphers x\n")
    assert settings == {"permitrootlogin": "yes", "port": "22 2222"}


def test_plesk_vhost_home_keys_are_checked_and_weak_permissions_flagged(make_context, host_root, users):
    write(host_root, "/var/www/vhosts/example.com/.ssh/authorized_keys", KEY_LINE,
          mtime=OUT_OF_RANGE_EPOCH, mode=0o666)
    context = make_context(runner=FakeRunner({}), config={"authorized_ssh_fingerprints": ["knownKEY"]})
    result = SSHAudit().run(context)
    found = titles(result)
    text = all_evidence_text(context.evidence)
    assert KEY_FP in text and KEY_BLOB not in text
    assert "SSH public-key fingerprints are not in the configured allowlist" in found
    assert "authorized_keys files or directories with unsafe ownership, permissions, or symlinks" in found
    assert "authorized_keys files modified during the investigation period" not in found
    assert any("sshd -T" in e for e in result.errors)


def test_untrusted_symlinks_are_not_followed_and_recent_changes_flagged(
    make_context, host_root, users, monkeypatch
):
    # Simulate an audit run by root: symlinks owned by the test user are untrusted.
    monkeypatch.setattr(fileinfo, "TRUSTED_SYMLINK_OWNERS", frozenset({0}))
    monkeypatch.setattr(ssh_audit, "TRUSTED_SYMLINK_OWNERS", frozenset({0}))
    write(host_root, "/root/.ssh/authorized_keys", KEY_LINE, mtime=IN_RANGE_EPOCH, mode=0o600)
    secret = write(host_root, "/etc/secret", "ssh-ed25519 " + KEY_BLOB + " leaked\n")
    link = host_root / "var/www/vhosts/example.com/.ssh/authorized_keys"
    link.parent.mkdir(parents=True)
    os.symlink(secret, link)
    runner = FakeRunner({"sshd": ok("permitrootlogin yes\n")})
    context = make_context(runner=runner, config={"authorized_ssh_fingerprints": [KEY_FP]})
    result = SSHAudit().run(context)
    found = titles(result)
    assert "authorized_keys files modified during the investigation period" in found
    assert "SSH permits root login with password" in found
    assert "authorized_keys files or directories with unsafe ownership, permissions, or symlinks" in found
    assert "leaked" not in all_evidence_text(context.evidence)
    assert any("not followed" in e for e in result.errors)


def test_truncated_sshd_output_is_reported(make_context, users):
    truncated = CommandResult(("sshd", "-T"), "port 22\n", "", 0, truncated=True)
    result = SSHAudit().run(make_context(runner=FakeRunner({"sshd": truncated})))
    assert any("truncated" in e for e in result.errors)
