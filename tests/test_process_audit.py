import os

from modules.process_audit import ProcessAudit, classify_executable
from tests.conftest import titles


def test_classify_executable():
    assert classify_executable("/memfd:x (deleted)") == "memory"
    assert classify_executable("/dev/shm/.x") == "temporary"
    assert classify_executable("/usr/sbin/nginx (deleted)") == "deleted"
    assert classify_executable("/usr/sbin/sshd") is None


def test_unusual_process_executables_are_flagged(make_context, host_root):
    for pid, exe in (("1", "/usr/lib/systemd/systemd"), ("4242", "/tmp/.x/miner"), ("77", "/memfd: (deleted)")):
        directory = host_root / "proc" / pid
        directory.mkdir(parents=True)
        os.symlink(exe, directory / "exe")
        (directory / "comm").write_text("name\n")
    (host_root / "proc" / "2").mkdir()  # kernel thread without exe
    (host_root / "proc" / "self").mkdir()
    result = ProcessAudit().run(make_context())
    found = titles(result)
    assert "Processes running from temporary directories" in found
    assert "Processes running from memory-only (memfd) executables" in found
    assert not result.errors
