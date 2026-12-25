import json
import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
PYTHON = str(Path(sys.executable))


def run_safebox(args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=10,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


def test_user_ns_creates_distinct_namespace_and_runs_python():
    parent_ns = os.readlink("/proc/self/ns/user")
    rc, data = run_safebox([
        "--user-ns", "--", PYTHON, "-c",
        "import os; print(os.readlink('/proc/self/ns/user')); print('hello from user_ns')",
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["exited"] is True
    assert data["exit_code"] == 0
    assert data["isolation"]["user_ns"] is True
    # Other namespaces and restrictions must still report false.
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["pid_ns"] is False
    assert data["isolation"]["net_ns"] is False
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False

    lines = data["stdout"].splitlines()
    assert lines[0] != parent_ns, "child remained in parent user namespace"
    assert lines[1] == "hello from user_ns"


def test_user_ns_default_uid_gid_mapping_and_setgroups_deny():
    host_uid = os.geteuid()
    host_gid = os.getegid()
    script = (
        "import json, os; "
        "print(json.dumps({"
        "'uid': os.getuid(), 'euid': os.geteuid(), "
        "'gid': os.getgid(), 'egid': os.getegid(), "
        "'uid_map': open('/proc/self/uid_map').read().strip(), "
        "'gid_map': open('/proc/self/gid_map').read().strip(), "
        "'setgroups': open('/proc/self/setgroups').read().strip()"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True

    info = json.loads(data["stdout"])
    assert info["uid"] == host_uid
    assert info["euid"] == host_uid
    assert info["gid"] == host_gid
    assert info["egid"] == host_gid
    assert info["uid"] != 0
    assert info["setgroups"] == "deny"
    assert info["uid_map"].split() == [str(host_uid), str(host_uid), "1"]
    assert info["gid_map"].split() == [str(host_gid), str(host_gid), "1"]


def test_user_ns_custom_nonroot_inside_uid_gid_mapping():
    host_uid = os.geteuid()
    host_gid = os.getegid()
    inside_uid = 12345
    inside_gid = 12346
    script = (
        "import json, os; "
        "print(json.dumps({"
        "'uid': os.getuid(), 'gid': os.getgid(), "
        "'uid_map': open('/proc/self/uid_map').read().strip(), "
        "'gid_map': open('/proc/self/gid_map').read().strip()"
        "}))"
    )
    rc, data = run_safebox([
        "--user-ns",
        "--user-ns-uid", str(inside_uid),
        "--user-ns-gid", str(inside_gid),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["isolation"]["user_ns"] is True

    info = json.loads(data["stdout"])
    assert info["uid"] == inside_uid
    assert info["gid"] == inside_gid
    assert info["uid_map"].split() == [str(inside_uid), str(host_uid), "1"]
    assert info["gid_map"].split() == [str(inside_gid), str(host_gid), "1"]


def test_user_ns_mapping_failure_fails_closed():
    # Pick a host UID different from our euid so unprivileged uid_map write
    # fails with EPERM. Candidate code must never execute.
    bad_host_uid = os.geteuid() + 1
    rc, data = run_safebox([
        "--user-ns",
        "--user-ns-host-uid", str(bad_host_uid),
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "uid_map" in data["error"]


def test_user_ns_child_setup_failure_fails_closed():
    rc, data = run_safebox([
        "--user-ns",
        "--cwd", "/nonexistent/safebox-cwd-does-not-exist",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "child setup failed inside user namespace" in data["error"]


def test_user_ns_timeout_kills_child_and_grandchild():
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox([
        "--user-ns", "--timeout-ms", "250",
        "--", PYTHON, "-c", code,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["elapsed_ms"] < 2000
