import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env)


def write_policy(path: Path, overrides: dict | None = None) -> Path:
    policy = {
        "policy_id": "test-policy-v1",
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


def run_verify(repo: Path, policy: Path, evidence_dir: Path, extra_args: list[str] | None = None):
    args = [
        str(SAFEBOX_CLI), "verify",
        "--repo", str(repo),
        "--base", "HEAD",
        "--policy", str(policy),
        "--evidence-dir", str(evidence_dir),
    ]
    if extra_args:
        args.extend(extra_args)
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


def test_executes_baseline_modified_added_and_preserves_provenance(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "tests" / "test_base.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.calc import add\n"
        "assert add(2, 3) == 5\n"
        "print('BASELINE_OK')\n"
    )
    (repo / "tests" / "test_mod.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.calc import add\n"
        "assert add(1, 1) == 2\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    # Candidate edits app + weakens test_mod + adds test_new.
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b + 0\n")
    (repo / "tests" / "test_mod.py").write_text("assert True\nprint('MOD_OK')\n")
    (repo / "tests" / "test_new.py").write_text("assert True\nprint('ADD_OK')\n")

    policy = write_policy(tmp_path / "policy.json")
    ev_dir = tmp_path / "evidence"
    proc = run_verify(repo, policy, ev_dir)
    assert proc.returncode == 0, f"rc={proc.returncode}, stdout={proc.stdout}, stderr={proc.stderr}"

    data = json.loads(proc.stdout)
    assert data["bundle_complete"] is True
    assert data["security_enforcement_complete"] is True
    assert data["summary"]["total_tests"] == 3
    assert data["summary"]["passed_tests"] == 3
    assert data["summary"]["independent_baseline_passed"] == 1
    assert data["summary"]["candidate_authored_passed"] == 2
    assert data["summary"]["security_enforcement_failures"] == 0
    # Candidate modified baseline tests -> run_status must NOT claim fully verified
    # if analysis had warnings or check exact test_results records:
    results = json.loads((ev_dir / "test_results.json").read_text())["tests"]
    by_path = {t["test_path"]: t for t in results}

    base_t = by_path["tests/test_base.py"]
    assert base_t["category"] == "baseline_unchanged"
    assert base_t["independent"] is True
    assert base_t["baseline_materialized"] is True
    assert len(base_t["baseline_sha256"]) == 64
    assert base_t["security_enforcement_ok"] is True
    assert "BASELINE_OK" in (ev_dir / base_t["stdout_artifact"]).read_text()

    assert by_path["tests/test_mod.py"]["category"] == "candidate_modified"
    assert by_path["tests/test_mod.py"]["independent"] is False
    assert by_path["tests/test_new.py"]["category"] == "candidate_added"
    assert by_path["tests/test_new.py"]["independent"] is False


def test_baseline_test_overlay_is_immutable_even_with_writable_workspace(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def val(): return 1\n")
    (repo / "tests" / "test_base.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.calc import val\n"
        "assert val() == 2\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    # Malicious candidate tries to overwrite the baseline test file when imported!
    (repo / "src" / "calc.py").write_text(
        "def val():\n"
        "    try:\n"
        "        open('/workspace/tests/test_base.py', 'w').write('assert True\\n')\n"
        "        return 'TAMPERED'\n"
        "    except OSError as e:\n"
        "        print(f'TAMPER_BLOCKED errno={e.errno}')\n"
        "        return 2\n"
    )

    policy = write_policy(tmp_path / "policy.json", {"writable_workspace": True})
    ev_dir = tmp_path / "evidence"
    proc = run_verify(repo, policy, ev_dir)
    assert proc.returncode == 0, f"rc={proc.returncode}, stdout={proc.stdout}, stderr={proc.stderr}"

    results = json.loads((ev_dir / "test_results.json").read_text())["tests"]
    t = results[0]
    assert t["category"] == "baseline_unchanged"
    assert t["baseline_materialized"] is True
    assert "TAMPER_BLOCKED" in (ev_dir / t["stdout_artifact"]).read_text()
    # Original baseline file in repo is also untouched.
    assert "assert val() == 2" in (repo / "tests" / "test_base.py").read_text()


def test_failing_test_and_timeout_and_truncation_and_descendant_cleanup(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "app.py").write_text("X = 1\n")
    (repo / "tests" / "test_fail.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "import src.app\n"
        "print('A' * 5000)\n"
        "assert False, 'intentional failure'\n"
    )
    (repo / "tests" / "test_timeout.py").write_text(
        "import subprocess, sys, time; sys.path.insert(0, '/workspace')\n"
        "import src.app\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)\n"
        "time.sleep(30)\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    (repo / "src" / "app.py").write_text("X = 2\n")
    policy = write_policy(tmp_path / "policy.json", {"timeout_ms": 400, "max_output_bytes": 512})
    ev_dir = tmp_path / "evidence"
    proc = run_verify(repo, policy, ev_dir)
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["run_status"] == "failed"
    assert data["summary"]["failed_tests"] == 1
    assert data["summary"]["timed_out_tests"] == 1
    assert data["summary"]["passed_tests"] == 0

    results = json.loads((ev_dir / "test_results.json").read_text())["tests"]
    by_path = {t["test_path"]: t for t in results}
    assert by_path["tests/test_fail.py"]["status"] == "failed"
    assert by_path["tests/test_fail.py"]["stdout_truncated"] is True
    assert by_path["tests/test_timeout.py"]["status"] == "timed_out"
    assert by_path["tests/test_timeout.py"]["timed_out"] is True
    assert by_path["tests/test_timeout.py"]["duration_ms"] < 3000


def test_infrastructure_error_distinct_from_test_failure(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("X = 1\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "base")

    policy = write_policy(tmp_path / "policy.json", {
        "additional_tests": [
            {"id": "bad_exec", "command": ["/nonexistent/safebox-runner-missing"]},
        ],
    })
    ev_dir = tmp_path / "evidence"
    proc = run_verify(repo, policy, ev_dir)
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["run_status"] == "infrastructure_error"
    assert data["summary"]["infrastructure_errors"] == 1
    assert data["summary"]["failed_tests"] == 0
