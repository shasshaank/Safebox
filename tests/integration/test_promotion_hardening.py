import json
import os
from pathlib import Path
import shutil
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e",
    })
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    ).stdout.strip()


def make_repo(path: Path) -> Path:
    (path / "src").mkdir(parents=True)
    (path / "tests").mkdir()
    (path / "src" / "app.py").write_text("X = 1\n")
    (path / "src" / "mod.py").write_text("M = 1\n")
    (path / "tests" / "test_app.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.app import X\n"
        "assert X == 2\n"
    )
    git(path, "init", "-b", "main")
    git(path, "add", ".")
    git(path, "commit", "-m", "base")
    return path


def write_policy(path: Path) -> Path:
    path.write_text(json.dumps({
        "schema_version": "1.0",
        "policy_id": "prom-hardening",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
    }))
    return path


def test_promotion_post_apply_preserves_exec_mode_and_unrelated_files(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"
    unrelated = repo / "LOCAL_NOTES.md"
    unrelated.write_text("untouched\n")

    agent = (
        "import os, pathlib\n"
        "pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
        "p = pathlib.Path('/workspace/src/tool.sh')\n"
        "p.write_text('#!/bin/sh\\necho hi\\n')\n"
        "os.chmod(p, 0o755)\n"
        "os.symlink('app.py', '/workspace/src/app_link.py')\n"
        "os.unlink('/workspace/src/mod.py')\n"
    )
    w = subprocess.run(
        [str(SAFEBOX_CLI), "wrap", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev),
         "--", REAL_PYTHON, "-c", agent],
        capture_output=True, text=True, timeout=30,
    )
    assert w.returncode == 0, w.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev)], check=True, capture_output=True)
    p = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                       capture_output=True, text=True, timeout=15)
    assert p.returncode == 0, p.stdout
    assert (repo / "src" / "app.py").read_text() == "X = 2\n"
    assert ((repo / "src" / "tool.sh").stat().st_mode & 0o777) == 0o755
    assert (repo / "src" / "app_link.py").is_symlink()
    assert os.readlink(repo / "src" / "app_link.py") == "app.py"
    assert not (repo / "src" / "mod.py").exists()
    assert unrelated.read_text() == "untouched\n"


def test_promotion_rejects_head_drift_and_symlinked_parent_for_added_file(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"
    outside = tmp_path / "outside"
    outside.mkdir()

    agent = (
        "import pathlib\n"
        "pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
        "pathlib.Path('/workspace/extra').mkdir()\n"
        "pathlib.Path('/workspace/extra/new.txt').write_text('created\\n')\n"
    )
    w = subprocess.run(
        [str(SAFEBOX_CLI), "wrap", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev),
         "--", REAL_PYTHON, "-c", agent],
        capture_output=True, text=True, timeout=30,
    )
    assert w.returncode == 0, w.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev)], check=True, capture_output=True)

    # 1. Symlinked parent directory for an ADDED file MUST be rejected!
    (repo / "extra").symlink_to(outside)
    p_sym = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                           capture_output=True, text=True, timeout=15)
    assert p_sym.returncode != 0
    assert json.loads(p_sym.stdout)["failure_state"] == "promotion_conflict"
    assert not (outside / "new.txt").exists()
    assert (repo / "src" / "app.py").read_text() == "X = 1\n"
    (repo / "extra").unlink()

    # 2. HEAD drift after verification MUST be rejected!
    (repo / "DRIFT.txt").write_text("newer commit\n")
    git(repo, "add", "DRIFT.txt")
    git(repo, "commit", "-m", "drift")
    p_drift = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                             capture_output=True, text=True, timeout=15)
    assert p_drift.returncode != 0
    assert json.loads(p_drift.stdout)["failure_state"] == "promotion_conflict"
    assert (repo / "src" / "app.py").read_text() == "X = 1\n"


def test_promotion_backup_failure_on_special_file_leaves_repo_clean(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"

    agent = "import pathlib; pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
    w = subprocess.run(
        [str(SAFEBOX_CLI), "wrap", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev),
         "--", REAL_PYTHON, "-c", agent],
        capture_output=True, text=True, timeout=30,
    )
    assert w.returncode == 0, w.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev)], check=True, capture_output=True)

    # Replace target with a FIFO (special file) -> must be rejected cleanly.
    (repo / "src" / "app.py").unlink()
    os.mkfifo(repo / "src" / "app.py")
    p = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                       capture_output=True, text=True, timeout=15)
    assert p.returncode != 0
    assert json.loads(p.stdout)["failure_state"] == "promotion_conflict"
    assert (repo / "src" / "app.py").is_fifo()


def test_promotion_rollback_cleans_up_new_files_and_restores_modified(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"

    agent = (
        "import pathlib\n"
        "pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
        "pathlib.Path('/workspace/src/added.py').write_text('A = 1\\n')\n"
        "pathlib.Path('/workspace/rodir').mkdir()\n"
        "pathlib.Path('/workspace/rodir/fail.py').write_text('F = 1\\n')\n"
    )
    w = subprocess.run(
        [str(SAFEBOX_CLI), "wrap", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev),
         "--", REAL_PYTHON, "-c", agent],
        capture_output=True, text=True, timeout=30,
    )
    assert w.returncode == 0, w.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev)], check=True, capture_output=True)

    rodir = repo / "rodir"
    rodir.mkdir()
    rodir.chmod(0o555)
    try:
        p = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                           capture_output=True, text=True, timeout=15)
        assert p.returncode != 0
        data = json.loads(p.stdout)
        assert data["failure_state"] == "promotion_failure"
        assert data["rolled_back"] is True
        assert (repo / "src" / "app.py").read_text() == "X = 1\n"
        assert not (repo / "src" / "added.py").exists()
        assert not (rodir / "fail.py").exists()
    finally:
        rodir.chmod(0o755)


def test_snapshot_verify_approve_promote_uses_full_baseline_oid(tmp_path: Path):
    """Regression test: git diff --raw must emit full OIDs (--no-abbrev)."""
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"

    (repo / "src" / "app.py").write_text("X = 2\n")
    v = subprocess.run(
        [str(SAFEBOX_CLI), "verify", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev)],
        capture_output=True, text=True, timeout=30,
    )
    assert v.returncode == 0, v.stdout
    cc = json.loads((ev / "candidate_changes.json").read_text())
    assert len(cc["changes"][0]["baseline_oid"]) == 40

    # Reset working tree to baseline, approve, and promote!
    (repo / "src" / "app.py").write_text("X = 1\n")
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev)], check=True, capture_output=True)
    p = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev), "--repo", str(repo)],
                       capture_output=True, text=True, timeout=15)
    assert p.returncode == 0, p.stdout
    assert (repo / "src" / "app.py").read_text() == "X = 2\n"
