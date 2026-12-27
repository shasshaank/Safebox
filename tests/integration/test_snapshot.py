import json
import os
from pathlib import Path
import subprocess
import threading
import time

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


def write_policy(path: Path, overrides: dict | None = None) -> Path:
    policy = {
        "policy_id": "snap-policy-v1",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
        "max_output_bytes": 65536,
        "allow_network": False,
        "writable_workspace": True,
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


def test_snapshot_captures_staged_unstaged_untracked_deletions_and_symlinks(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "a.py").write_text("VAL = 1\n")
    (repo / "src" / "b.py").write_text("B = 'old'\n")
    (repo / "src" / "drop.py").write_text("DROP = True\n")
    (repo / "tests" / "test_snap.py").write_text(
        "import os, sys; sys.path.insert(0, '/workspace')\n"
        "from src.a import VAL\n"
        "from src.b import B\n"
        "assert VAL == 10\n"
        "assert B == 'new'\n"
        "assert not os.path.exists('/workspace/src/drop.py')\n"
        "assert open('/workspace/src/new.txt').read() == 'hello'\n"
        "assert os.path.islink('/workspace/src/link_a.py')\n"
        "assert os.readlink('/workspace/src/link_a.py') == 'a.py'\n"
        f"assert not os.path.exists({str(repo)!r}), 'original repo leaked into snapshot sandbox!'\n"
        "# Writing inside writable /workspace must NOT alter the original repo.\n"
        "open('/workspace/src/sandbox_only.txt', 'w').write('isolated')\n"
        "print('SNAPSHOT_OK')\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    # 1. Staged modification.
    (repo / "src" / "a.py").write_text("VAL = 10\n")
    git(repo, "add", "src/a.py")
    # 2. Unstaged modification.
    (repo / "src" / "b.py").write_text("B = 'new'\n")
    # 3. Deletion.
    (repo / "src" / "drop.py").unlink()
    # 4. Untracked file + relative symlink.
    (repo / "src" / "new.txt").write_text("hello")
    (repo / "src" / "link_a.py").symlink_to("a.py")

    policy = write_policy(tmp_path / "policy.json")
    ev_dir = tmp_path / "evidence"
    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
    data = json.loads(proc.stdout)
    assert data["workflow_mode"] == "snapshot"
    assert data["lifecycle_state"] == "awaiting_approval"
    assert data["failure_state"] == "none"
    assert len(data["candidate_id"]) == 64
    assert data["summary"]["independent_baseline_passed"] == 1

    # Original working tree must be completely untouched (no sandbox_only.txt, no git reset/clean).
    assert not (repo / "src" / "sandbox_only.txt").exists()
    assert (repo / "src" / "a.py").read_text() == "VAL = 10\n"
    assert (repo / "src" / "b.py").read_text() == "B = 'new'\n"
    assert not (repo / "src" / "drop.py").exists()
    assert (repo / "src" / "new.txt").read_text() == "hello"
    assert (repo / "src" / "link_a.py").is_symlink()

    # Lifecycle history must NOT contain agent_running in snapshot mode!
    state = json.loads((ev_dir / "lifecycle_state.json").read_text())
    visited = [ev["to"] for ev in state["history"]]
    assert "agent_running" not in visited
    assert "candidate_captured" in visited


def test_snapshot_detects_concurrent_repo_modification_and_fails_safely(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "app.py").write_text("X = 1\n")
    (repo / "tests" / "test_app.py").write_text("assert True\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")
    (repo / "src" / "app.py").write_text("X = 2\n")

    policy = write_policy(tmp_path / "policy.json")
    ev_dir = tmp_path / "evidence"

    def mutate_repo():
        time.sleep(0.15)
        (repo / "src" / "app.py").write_text("X = 999  # concurrent edit\n")

    t = threading.Thread(target=mutate_repo)
    t.start()
    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--snapshot-delay-ms", "500",
        ],
        capture_output=True, text=True, timeout=30,
    )
    t.join()

    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["ok"] is False
    assert data["failure_state"] == "snapshot_failure"
    assert "concurrent" in data["error"].lower()
    assert not (ev_dir / "manifest.json").exists()
