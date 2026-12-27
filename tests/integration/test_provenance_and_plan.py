import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"


def git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env)


def analyze(repo: Path, base: str = "HEAD", extra_args: list[str] | None = None) -> dict:
    args = [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", base, "--format", "json"]
    if extra_args:
        args.extend(extra_args)
    res = subprocess.run(args, capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def test_provenance_classification_and_verification_plan(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "src" / "untested.py").write_text("def foo():\n    return 1\n")
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import add\ndef test_add(): assert add(1, 2) == 3\n"
    )
    (repo / "tests" / "test_weakened.py").write_text(
        "from src.calc import add\ndef test_w(): assert add(2, 2) == 4\n"
    )
    (repo / "tests" / "test_deleted.py").write_text("def test_old(): assert True\n")
    (repo / "tests" / "test_rename_me.py").write_text(
        "def test_r():\n" + "    assert 1 == 1\n" * 6
    )
    (repo / "tests" / "helpers.py").write_text("CONST = 42\n")

    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    # Candidate changes:
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b + 0\n")
    (repo / "tests" / "test_weakened.py").write_text(
        "from src.calc import add\ndef test_w(): assert True\n"
    )
    (repo / "tests" / "test_new.py").write_text(
        "from src.calc import add\ndef test_new(): assert add(0, 0) == 0\n"
    )
    (repo / "tests" / "test_deleted.py").unlink()
    git(repo, "mv", "tests/test_rename_me.py", "tests/test_renamed.py")

    data = analyze(repo)
    prov = {e["path"]: e for e in data["test_provenance"]}

    assert prov["tests/test_calc.py"]["status"] == "baseline_unchanged"
    assert prov["tests/test_calc.py"]["independent"] is True
    assert prov["tests/test_calc.py"]["content_changed"] is False

    assert prov["tests/test_weakened.py"]["status"] == "candidate_modified"
    assert prov["tests/test_weakened.py"]["independent"] is False
    assert prov["tests/test_weakened.py"]["content_changed"] is True

    assert prov["tests/test_new.py"]["status"] == "candidate_added"
    assert prov["tests/test_new.py"]["independent"] is False

    assert prov["tests/test_deleted.py"]["status"] == "candidate_deleted"
    assert prov["tests/test_deleted.py"]["independent"] is False

    assert prov["tests/test_renamed.py"]["status"] == "renamed"
    assert prov["tests/test_renamed.py"]["baseline_path"] == "tests/test_rename_me.py"
    assert prov["tests/test_renamed.py"]["content_changed"] is False
    assert prov["tests/test_renamed.py"]["independent"] is False

    # Helpers file inside tests/ must NOT be misclassified as a test.
    assert "tests/helpers.py" not in prov

    plan = data["verification_plan"]
    assert plan["empty"] is False
    assert plan["tests_executed"] is False
    assert [t["path"] for t in plan["recommended_baseline_tests"]] == ["tests/test_calc.py"]
    assert [t["path"] for t in plan["candidate_modified_tests"]] == ["tests/test_weakened.py"]
    assert [t["path"] for t in plan["candidate_added_tests"]] == ["tests/test_new.py"]
    assert [t["path"] for t in plan["deleted_tests"]] == ["tests/test_deleted.py"]
    assert [t["path"] for t in plan["renamed_tests"]] == ["tests/test_renamed.py"]
    assert any("modified existing baseline tests" in w for w in plan["uncertainty_warnings"])
    assert any("deleted by candidate" in w for w in plan["uncertainty_warnings"])


def test_text_output_format_and_empty_plan(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("x = 1\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "base")

    res = subprocess.run(
        [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", "HEAD", "--format", "text"],
        capture_output=True, text=True, timeout=15,
    )
    assert res.returncode == 0
    assert "no tests executed" in res.stdout
    assert "empty" in res.stdout
    assert "Changes:    0" in res.stdout


def test_suggested_additional_tests_when_no_baseline_test_covers_change(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "orphan.py").write_text("def f(): return 1\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "base")

    (repo / "orphan.py").write_text("def f(): return 2\n")
    data = analyze(repo)
    plan = data["verification_plan"]
    assert plan["recommended_baseline_tests"] == []
    assert any("orphan.py" in s for s in plan["suggested_additional_tests"])
