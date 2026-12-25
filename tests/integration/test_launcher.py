import json
import os
from pathlib import Path
import signal
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
PYTHON = str(Path(sys.executable))


def run_safebox(args: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, dict]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


def test_python_stdout_stderr_and_exit_code():
    rc, data = run_safebox([
        "--", PYTHON, "-c",
        "import sys; print('hello stdout'); print('hello stderr', file=sys.stderr)",
    ])
    assert rc == 0
    assert data["ok"] is True
    assert data["exited"] is True
    assert data["exit_code"] == 0
    assert data["signaled"] is False
    assert data["timed_out"] is False
    assert data["stdout"] == "hello stdout\n"
    assert data["stderr"] == "hello stderr\n"
    assert all(v is False for v in data["isolation"].values())


def test_nonzero_exit_code():
    rc, data = run_safebox(["--", PYTHON, "-c", "import sys; sys.exit(42)"])
    assert rc == 42
    assert data["ok"] is True
    assert data["exited"] is True
    assert data["exit_code"] == 42


def test_signal_reporting():
    rc, data = run_safebox(["--", PYTHON, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"])
    assert rc == 128 + signal.SIGKILL
    assert data["ok"] is True
    assert data["exited"] is False
    assert data["signaled"] is True
    assert data["term_signal"] == signal.SIGKILL


def test_timeout_kills_child_and_grandchild():
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox(["--timeout-ms", "250", "--", PYTHON, "-c", code])
    assert rc == 124
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["elapsed_ms"] < 2000


def test_environment_is_sanitized():
    rc, data = run_safebox(
        ["--env", "SAFEBOX_EXPLICIT=allowed", "--", PYTHON, "-c",
         "import os, json; print(json.dumps(dict(os.environ)))"],
        extra_env={"HOST_SECRET_TOKEN": "super-secret-value"},
    )
    assert rc == 0
    child_env = json.loads(data["stdout"])
    assert "HOST_SECRET_TOKEN" not in child_env
    assert child_env["SAFEBOX_EXPLICIT"] == "allowed"


def test_missing_executable_fails_cleanly():
    rc, data = run_safebox(["--", "/nonexistent/safebox-does-not-exist"])
    assert rc == 125
    assert data["ok"] is False
    assert "execve" in data["error"]


def test_output_truncation_cap():
    rc, data = run_safebox([
        "--max-output-bytes", "1024",
        "--", PYTHON, "-c", "print('A' * 200000)",
    ])
    assert rc == 0
    assert data["ok"] is True
    assert data["stdout_truncated"] is True
    assert len(data["stdout"]) == 1024
