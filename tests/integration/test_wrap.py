import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    )
    return res.stdout.strip()


def make_repo(path: Path) -> Path:
    (path / "src").mkdir(parents=True)
    (path / "tests").mkdir()
    (path / "src" / "math_util.py").write_text("def double(x):\n    return x * 1\n")
    (path / "tests" / "test_math.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.math_util import double\n"
        "assert double(3) == 6\n"
        "print('BASELINE_DOUBLE_OK')\n"
    )
    git(path, "init", "-b", "main")
    git(path, "add", ".")
    git(path, "commit", "-m", "baseline")
    return path


def write_policy(path: Path, overrides: dict | None = None) -> Path:
    policy = {
        "policy_id": "wrap-policy-v1",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
        "max_output_bytes": 65536,
        "allow_network": False,
        "writable_workspace": False,
        "require_isolation": True,
        "enable_cgroups": True,
        "require_cgroups": False,
        "memory_bytes": 128 * 1024 * 1024,
        "cpu_seconds": 5,
        "max_pids": 32,
        "max_open_files": 64,
        "max_file_size_bytes": 1024 * 1024,
        "max_core_bytes": 0,
    }
    if overrides:
        policy.update(overrides)
    path.write_text(json.dumps(policy))
    return path


def test_wrap_agent_runs_sandboxed_and_never_modifies_original_repo(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev_dir = tmp_path / "evidence"
    key_file = tmp_path / "secret.pem"
    key_file.write_text("TOP_SECRET_SIGNING_KEY")

    agent_script = (
        "import os, pathlib, socket\n"
        "assert os.getpid() == 1, f'expected pid 1 inside pid_ns, got {os.getpid()}'\n"
        f"assert not os.path.exists({str(key_file)!r}), 'signing key leaked!'\n"
        f"assert not os.path.exists({str(ev_dir)!r}), 'evidence dir leaked!'\n"
        f"assert not os.path.exists({str(policy)!r}), 'policy file leaked!'\n"
        f"assert not os.path.exists({str(repo)!r}), 'original repo leaked!'\n"
        "# Verify network isolation (no non-loopback route / no external connect).\n"
        "routes = pathlib.Path('/proc/net/route').read_text().strip().splitlines()\n"
        "assert len(routes) <= 1, f'unexpected host routes: {routes}'\n"
        "try:\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    s.settimeout(0.2)\n"
        "    s.connect(('1.1.1.1', 53))\n"
        "    raise AssertionError('external network unexpectedly reachable')\n"
        "except OSError:\n"
        "    pass\n"
        "# Modify candidate workspace only.\n"
        "pathlib.Path('/workspace/src/math_util.py').write_text('def double(x):\\n    return x * 2\\n')\n"
        "print('AGENT_FINISHED_OK')\n"
    )

    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--", REAL_PYTHON, "-c", agent_script,
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
    data = json.loads(proc.stdout)
    assert data["ok"] is True
    assert data["workflow_mode"] == "wrap"
    assert data["lifecycle_state"] == "awaiting_approval"
    assert data["failure_state"] == "none"
    assert data["agent"]["executed"] is True
    assert data["agent"]["security_enforcement_ok"] is True
    assert data["agent"]["exit_code"] == 0
    assert data["changes_count"] == 1
    assert data["summary"]["independent_baseline_passed"] == 1
    assert data["run_status"] == "verified"

    # Original trusted repo MUST remain untouched!
    assert "return x * 1" in (repo / "src" / "math_util.py").read_text()

    # Lifecycle history must include agent_running and candidate_captured.
    state = json.loads((ev_dir / "lifecycle_state.json").read_text())
    visited = [ev["to"] for ev in state["history"]]
    assert "agent_running" in visited
    assert "candidate_captured" in visited
    assert "awaiting_approval" in visited

    # Agent stdout artifact persisted.
    assert "AGENT_FINISHED_OK" in (ev_dir / "logs" / "agent.stdout").read_text()


def test_wrap_agent_nonzero_exit_and_timeout_recorded(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json", {"timeout_ms": 400})

    # Non-zero exit.
    ev_fail = tmp_path / "ev_fail"
    proc_fail = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_fail),
            "--", REAL_PYTHON, "-c", "import sys; print('BOOM', file=sys.stderr); sys.exit(7)",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc_fail.returncode == 1
    data_fail = json.loads(proc_fail.stdout)
    assert data_fail["ok"] is False
    assert data_fail["failure_state"] == "agent_failure"
    assert data_fail["agent"]["exit_code"] == 7
    assert "BOOM" in (ev_fail / "logs" / "agent.stderr").read_text()

    # Timeout.
    ev_to = tmp_path / "ev_to"
    proc_to = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_to),
            "--agent-timeout-ms", "300",
            "--", REAL_PYTHON, "-c", "import time; time.sleep(30)",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc_to.returncode == 1
    data_to = json.loads(proc_to.stdout)
    assert data_to["ok"] is False
    assert data_to["failure_state"] == "agent_failure"
    assert data_to["agent"]["timed_out"] is True
    assert data_to["agent"]["duration_ms"] < 3000


def test_wrap_fails_closed_on_missing_executable_or_relative_path(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")

    ev_missing = tmp_path / "ev_missing"
    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_missing),
            "--", "/nonexistent/safebox-missing-agent",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["ok"] is False
    assert data["agent"]["executed"] is False
    assert data["failure_state"] in ("infrastructure_failure", "security_enforcement_failure")

    # Relative executable path refused without executing anything.
    ev_rel = tmp_path / "ev_rel"
    proc_rel = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_rel),
            "--", "python3", "-c", "print('SHOULD_NOT_RUN')",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc_rel.returncode == 2
    assert json.loads(proc_rel.stdout)["ok"] is False
