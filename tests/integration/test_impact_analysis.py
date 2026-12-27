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


def analyze(repo: Path, base: str = "HEAD") -> dict:
    res = subprocess.run(
        [str(SAFEBOX_CLI), "analyze", "--repo", str(repo), "--base", base, "--format", "json"],
        capture_output=True, text=True, timeout=15,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def test_direct_transitive_relative_circular_and_test_discovery(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pkg" / "__init__.py").write_text("")
    (repo / "pkg" / "core.py").write_text("from . import cycle_b\nVALUE = 1\n")
    (repo / "pkg" / "cycle_b.py").write_text("from .core import VALUE\n")
    (repo / "pkg" / "service.py").write_text("from .core import VALUE\n")
    (repo / "pkg" / "api.py").write_text("from pkg.service import VALUE\n")
    (repo / "tests" / "test_api.py").write_text("import pkg.api\ndef test_ok(): assert True\n")
    (repo / "tests" / "helpers.py").write_text("HELPER = 1\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "base")

    # Modify core.py only; must discover cycle_b + service (direct), api (transitive),
    # and test_api.py (affected test), WITHOUT classifying tests/helpers.py as a test.
    (repo / "pkg" / "core.py").write_text("from . import cycle_b\nVALUE = 2\n")

    data = analyze(repo)
    impact = data["impact"]
    assert "pkg/core.py" in impact["directly_changed"]
    assert "pkg/service.py" in impact["directly_affected"]
    assert "pkg/cycle_b.py" in impact["directly_affected"]
    assert "pkg/api.py" in impact["transitively_affected"]
    assert "tests/test_api.py" in impact["affected_tests"]
    assert "tests/helpers.py" not in impact["affected_tests"]


def test_unresolved_dynamic_imports_config_and_unsupported_languages(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import nonexistent_pkg\n"
        "import importlib\n"
        "mod = importlib.import_module(dynamic_name)\n"
    )
    (repo / "native.rs").write_text("fn main() {}\n")
    (repo / "pyproject.toml").write_text("[project]\nname='demo'\n")
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "base")

    (repo / "app.py").write_text(
        "import nonexistent_pkg\n"
        "import importlib\n"
        "mod = importlib.import_module(dynamic_name)\n"
        "# touched\n"
    )
    (repo / "native.rs").write_text("fn main() { println!(\"hi\"); }\n")
    (repo / "pyproject.toml").write_text("[project]\nname='demo'\nversion='0.2'\n")

    data = analyze(repo)
    impact = data["impact"]
    assert impact["analysis_complete"] is False
    assert "pyproject.toml" in impact["config_changes"]
    assert any(e["confidence"] == "unresolved" for e in impact["unresolved_dependencies"])
    assert any(item["language"] == "rust" for item in impact["incomplete_analysis"])
    assert any("dynamic import" in item["reason"] for item in impact["incomplete_analysis"])
    assert len(impact["uncertainty_notes"]) > 0
