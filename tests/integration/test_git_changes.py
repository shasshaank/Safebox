import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"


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
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return res.stdout


def init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "initial")
    return repo


def analyze(repo: Path, base: str = "HEAD", extra_args: list[str] | None = None) -> dict:
    args = [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", base, "--format", "json"]
    if extra_args:
        args.extend(extra_args)
    res = subprocess.run(args, capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, f"safebox analyze failed: rc={res.returncode}, stderr={res.stderr}"
    return json.loads(res.stdout)


def test_clean_repo_has_no_changes(tmp_path: Path):
    repo = init_repo(tmp_path)
    data = analyze(repo)
    assert data["change_set"] == []
    assert data["verification_plan"]["empty"] is True
    assert data["verification_plan"]["tests_executed"] is False


def test_staged_unstaged_combined_and_untracked(tmp_path: Path):
    repo = init_repo(tmp_path)
    (repo / "staged_only.py").write_text("x = 1\n")
    git(repo, "add", "staged_only.py")

    (repo / "app.py").write_text("def add(a, b):\n    return a + b + 0\n")  # unstaged only

    (repo / "both.py").write_text("v = 1\n")
    git(repo, "add", "both.py")
    (repo / "both.py").write_text("v = 2\n")  # staged + unstaged

    (repo / "untracked.py").write_text("u = 3\n")

    data = analyze(repo)
    by_path = {c["path"]: c for c in data["change_set"]}

    assert by_path["staged_only.py"]["type"] == "added"
    assert by_path["staged_only.py"]["staged"] is True
    assert by_path["staged_only.py"]["unstaged"] is False
    assert by_path["staged_only.py"]["untracked"] is False

    assert by_path["app.py"]["type"] == "modified"
    assert by_path["app.py"]["staged"] is False
    assert by_path["app.py"]["unstaged"] is True
    assert by_path["app.py"]["baseline_oid"] != by_path["app.py"]["candidate_oid"]

    assert by_path["both.py"]["type"] == "added"
    assert by_path["both.py"]["staged"] is True
    assert by_path["both.py"]["unstaged"] is True

    assert by_path["untracked.py"]["type"] == "added"
    assert by_path["untracked.py"]["untracked"] is True
    assert by_path["untracked.py"]["candidate_oid"] != ""


def test_deleted_renamed_binary_and_mode_change(tmp_path: Path):
    repo = init_repo(tmp_path)
    (repo / "to_delete.py").write_text("bye = True\n")
    (repo / "old_name.py").write_text("def keep():\n    return 'same content line 1'\n" * 5)
    (repo / "script.sh").write_text("#!/bin/sh\necho hi\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "fixtures")

    (repo / "to_delete.py").unlink()
    git(repo, "mv", "old_name.py", "new_name.py")
    (repo / "data.bin").write_bytes(b"\x00\x01\x02\xff\x00binary")
    (repo / "script.sh").chmod(0o755)

    data = analyze(repo)
    by_path = {c["path"]: c for c in data["change_set"]}

    assert by_path["to_delete.py"]["type"] == "deleted"
    assert by_path["to_delete.py"]["baseline_oid"] != ""

    assert by_path["new_name.py"]["type"] == "renamed"
    assert by_path["new_name.py"]["old_path"] == "old_name.py"
    assert by_path["new_name.py"]["baseline_oid"] == by_path["new_name.py"]["candidate_oid"]

    assert by_path["data.bin"]["is_binary"] is True
    assert by_path["data.bin"]["untracked"] is True

    assert by_path["script.sh"]["mode_changed"] is True
    assert by_path["script.sh"]["candidate_mode"] == "100755"


def test_unusual_filenames_handled_safely(tmp_path: Path):
    repo = init_repo(tmp_path)
    weird_name = "file with spaces & 'quotes'\tand\nnewline.py"
    dash_name = "-dashfile.py"
    (repo / weird_name).write_text("a = 1\n")
    (repo / dash_name).write_text("b = 2\n")

    data = analyze(repo)
    by_path = {c["path"]: c for c in data["change_set"]}
    assert weird_name in by_path
    assert dash_name in by_path
    assert by_path[weird_name]["untracked"] is True
    assert by_path[dash_name]["candidate_oid"] != ""


def test_malicious_git_config_never_executes_and_repo_is_unmodified(tmp_path: Path):
    repo = init_repo(tmp_path)
    pwn_marker = tmp_path / "pwned.txt"
    git(repo, "config", "core.fsmonitor", f"touch {pwn_marker}")
    git(repo, "config", "diff.external", f"touch {pwn_marker}")
    git(repo, "config", "filter.evil.clean", f"touch {pwn_marker}; cat")
    (repo / ".gitattributes").write_text("*.py filter=evil diff=evil\n")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b + 1\n")

    status_before = git(
        repo,
        "-c", "core.fsmonitor=false",
        "-c", "core.attributesFile=/dev/null",
        "-c", "diff.external=",
        "status", "--porcelain=v1",
    )
    assert not pwn_marker.exists()
    data = analyze(repo)
    status_after = git(
        repo,
        "-c", "core.fsmonitor=false",
        "-c", "core.attributesFile=/dev/null",
        "-c", "diff.external=",
        "status", "--porcelain=v1",
    )

    assert not pwn_marker.exists(), "malicious git config command executed!"
    assert status_before == status_after
    assert any(c["path"] == "app.py" for c in data["change_set"])


def test_invalid_baseline_and_non_git_directory_fail_closed(tmp_path: Path):
    repo = init_repo(tmp_path)
    r1 = subprocess.run(
        [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", "does-not-exist", "--format", "json"],
        capture_output=True, text=True,
    )
    assert r1.returncode != 0

    r2 = subprocess.run(
        [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", "--output=/tmp/evil", "--format", "json"],
        capture_output=True, text=True,
    )
    assert r2.returncode != 0

    non_git = tmp_path / "not_a_repo"
    non_git.mkdir()
    r3 = subprocess.run(
        [str(SAFEBOX_CLI), "analyze", "--repo", str(non_git), "--base", "HEAD", "--format", "json"],
        capture_output=True, text=True,
    )
    assert r3.returncode != 0
