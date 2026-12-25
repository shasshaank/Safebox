import json
import os
from pathlib import Path
import subprocess
import sys
import time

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


def wait_until_gone(pid: int, timeout_s: float = 1.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.02)
    return False


def test_pid_ns_with_user_and_mount_ns_succeeds_and_is_distinct():
    host_user_ns = os.readlink("/proc/self/ns/user")
    host_mnt_ns = os.readlink("/proc/self/ns/mnt")
    host_pid_ns = os.readlink("/proc/self/ns/pid")
    script = (
        "import json, os; "
        "print(json.dumps({"
        "'user_ns': os.readlink('/proc/self/ns/user'), "
        "'mnt_ns': os.readlink('/proc/self/ns/mnt'), "
        "'pid_ns': os.readlink('/proc/self/ns/pid')"
        "}))"
    )
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["isolation"]["net_ns"] is False
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False

    info = json.loads(data["stdout"])
    assert info["user_ns"] != host_user_ns
    assert info["mnt_ns"] != host_mnt_ns
    assert info["pid_ns"] != host_pid_ns


def test_pid_ns_candidate_is_pid_1_and_differs_from_parent_pid():
    script = (
        "import json, os; "
        "status = dict(line.split(':', 1) for line in open('/proc/self/status').read().splitlines() if ':' in line); "
        "nspid = [int(x) for x in status['NSpid'].split()]; "
        "print(json.dumps({"
        "'pid': os.getpid(), "
        "'ppid': os.getppid(), "
        "'nspid': nspid, "
        "'pid_ns': os.readlink('/proc/self/ns/pid')"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--pid-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["pid_ns"] is True
    assert data["child_pid"] > 1

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    assert info["ppid"] == 0
    assert info["pid"] != data["child_pid"]
    assert info["pid_ns"] != os.readlink("/proc/self/ns/pid")
    assert info["nspid"][-1] == 1
    assert info["nspid"][0] == data["child_pid"]


def test_pid_ns_child_process_sees_namespace_hierarchy():
    host_pid_ns = os.readlink("/proc/self/ns/pid")
    script = (
        "import json, os, subprocess, sys; "
        "child_code = \"import json, os; print(json.dumps({'pid': os.getpid(), 'ppid': os.getppid(), 'pid_ns': os.readlink('/proc/self/ns/pid')}))\"; "
        "proc = subprocess.Popen([sys.executable, '-c', child_code], stdout=subprocess.PIPE, text=True); "
        "out, _ = proc.communicate(); "
        "print(json.dumps({"
        "'self_pid': os.getpid(), "
        "'self_ns': os.readlink('/proc/self/ns/pid'), "
        "'popen_pid': proc.pid, "
        "'child': json.loads(out)"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--pid-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["pid_ns"] is True

    info = json.loads(data["stdout"])
    assert info["self_pid"] == 1
    assert info["self_ns"] != host_pid_ns
    assert info["child"]["pid_ns"] == info["self_ns"]
    assert info["child"]["ppid"] == 1
    assert info["child"]["pid"] > 1
    assert info["child"]["pid"] == info["popen_pid"]


def test_pid_ns_cleans_up_detached_descendant_on_exit(tmp_path: Path):
    marker = tmp_path / "descendant_host_pid.txt"
    script = f"""
import os, subprocess, sys
r, w = os.pipe()
grandchild_code = f'''
import os, time
from pathlib import Path
status = dict(line.split(":", 1) for line in open("/proc/self/status").read().splitlines() if ":" in line)
host_pid = int(status["NSpid"].split()[0])
Path({str(marker)!r}).write_text(str(host_pid))
os.write({{w}}, b"1")
os.close({{w}})
time.sleep(30)
'''
child = subprocess.Popen(
    [sys.executable, "-c", grandchild_code.format(w=w)],
    start_new_session=True,
    pass_fds=(w,),
)
os.close(w)
assert os.read(r, 1) == b"1"
os.close(r)
# Exit PID 1 immediately without waiting on or signaling the detached descendant.
# The kernel must SIGKILL all remaining processes in the PID namespace.
"""
    rc, data = run_safebox(["--user-ns", "--pid-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["elapsed_ms"] < 2000

    descendant_host_pid = int(marker.read_text().strip())
    assert descendant_host_pid > 1
    assert wait_until_gone(descendant_host_pid), f"detached descendant {descendant_host_pid} survived PID 1 exit"


def test_pid_ns_timeout_kills_pid_1_even_when_sigterm_ignored(tmp_path: Path):
    marker = tmp_path / "timeout_descendant_host_pid.txt"
    script = f"""
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
r, w = os.pipe()
grandchild_code = f'''
import os, time
from pathlib import Path
status = dict(line.split(":", 1) for line in open("/proc/self/status").read().splitlines() if ":" in line)
host_pid = int(status["NSpid"].split()[0])
Path({str(marker)!r}).write_text(str(host_pid))
os.write({{w}}, b"1")
os.close({{w}})
time.sleep(30)
'''
subprocess.Popen(
    [sys.executable, "-c", grandchild_code.format(w=w)],
    start_new_session=True,
    pass_fds=(w,),
)
os.close(w)
assert os.read(r, 1) == b"1"
os.close(r)
time.sleep(30)
"""
    rc, data = run_safebox([
        "--user-ns", "--pid-ns", "--timeout-ms", "250",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["elapsed_ms"] < 2000

    descendant_host_pid = int(marker.read_text().strip())
    assert wait_until_gone(data["child_pid"]), f"PID 1 host pid {data['child_pid']} survived timeout"
    assert wait_until_gone(descendant_host_pid), f"detached descendant {descendant_host_pid} survived timeout"


def test_pid_ns_without_user_ns_fails_closed():
    rc, data = run_safebox([
        "--pid-ns",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["child_pid"] == -1
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["pid_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "enable_user_ns" in data["error"]


def test_pid_ns_mount_failure_reports_partial_state_and_does_not_run_candidate():
    rc, data = run_safebox([
        "--user-ns",
        "--mount-ns",
        "--pid-ns",
        "--mount-tmpfs", "/nonexistent/safebox-mount-target",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["pid_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "mount namespace setup failed" in data["error"]


def test_pid_ns_user_ns_mapping_failure_fails_closed():
    bad_host_uid = os.geteuid() + 1
    rc, data = run_safebox([
        "--user-ns",
        "--pid-ns",
        "--user-ns-host-uid", str(bad_host_uid),
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["pid_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "uid_map" in data["error"]
