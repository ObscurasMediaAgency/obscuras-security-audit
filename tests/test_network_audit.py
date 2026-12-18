from modules.network_audit import NetworkAudit, parse_ss
from tests.conftest import FakeRunner, ok, titles

LISTENING = """\
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))
tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:(("mariadbd",pid=950,fd=20))
tcp LISTEN 0 5 [::]:31337 [::]:* users:(("python3",pid=4242,fd=3))
udp UNCONN 0 0 127.0.0.1%lo:53 0.0.0.0:*
"""
ESTABLISHED = '0 0 192.0.2.10:22 198.51.100.7:51000 users:(("sshd",pid=1200,fd=4))\n'


def test_parse_ss_handles_optional_columns():
    listening = parse_ss(LISTENING)
    assert [s.local_port for s in listening] == ["22", "3306", "31337", "53"]
    assert listening[2].processes == (("python3", 4242),)
    assert [s.is_loopback for s in listening] == [False, True, False, True]
    established = parse_ss(ESTABLISHED)
    assert established[0].peer == "198.51.100.7:51000"


def test_unexpected_public_listener_is_flagged(make_context):
    runner = FakeRunner({"ss": ok(LISTENING)})
    result = NetworkAudit().run(make_context(runner=runner, config={"network": {"expected_listening_ports": [22]}}))
    finding = next(f for f in result.findings if f.title.startswith("Listening services on ports not"))
    assert "31337" in finding.description and "3306" not in finding.description


def test_missing_ss_is_a_warning(make_context):
    result = NetworkAudit().run(make_context())
    assert result.errors and "Listening sockets collected" in titles(result)[0]
