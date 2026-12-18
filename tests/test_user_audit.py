import grp
import pwd

from modules import user_audit
from modules.user_audit import UserAudit
from tests.conftest import titles


def test_primary_group_members_and_uid_zero_are_reported(make_context, monkeypatch):
    entries = [
        pwd.struct_passwd(("root", "x", 0, 0, "", "/root", "/bin/bash")),
        pwd.struct_passwd(("toor", "x", 0, 0, "", "/root", "/bin/bash")),
        pwd.struct_passwd(("mallory", "x", 1001, 10, "", "/home/m", "/bin/bash")),
    ]
    monkeypatch.setattr(user_audit.pwd, "getpwall", lambda: entries)
    groups = {"wheel": grp.struct_group(("wheel", "x", 10, []))}

    def getgrnam(name):
        return groups[name]

    monkeypatch.setattr(user_audit.grp, "getgrnam", getgrnam)
    result = UserAudit().run(make_context(config={"administrative_groups": ["wheel", "sudo"]}))
    found = titles(result)
    assert "Additional UID 0 account(s) found" in found
    wheel = next(f for f in result.findings if f.title.endswith(": wheel"))
    assert "mallory" in wheel.description
