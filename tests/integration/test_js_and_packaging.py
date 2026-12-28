import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
NODE_BIN = os.path.realpath("/usr/bin/node") if os.path.exists("/usr/bin/node") else None

sys.path.insert(0, str(REPO_ROOT / "python"))
from safebox import BinaryNotFoundError, SafeBox  # noqa: E402
from safebox.cli import main as py_cli_main  # noqa: E402


def test_pyproject_metadata_and_cli_binary_resolution(tmp_path: Path, monkeypatch, capsys):
    meta = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    assert meta["project"]["name"] == "safebox-sdk"
    assert meta["project"]["version"] == "0.1.0rc1"
    assert meta["project"]["license"] == "Apache-2.0"
    assert "LICENSE" in meta["project"]["license-files"]
    assert meta["project"]["dependencies"] == []
    assert meta["project"]["scripts"]["safebox-py"] == "safebox.cli:main"

    # SAFEBOX_BINARY env resolution works.
    monkeypatch.setenv("SAFEBOX_BINARY", str(SAFEBOX_CLI))
    sb = SafeBox()
    assert sb.binary == str(SAFEBOX_CLI)

    # Missing SAFEBOX_BINARY fails closed clearly (no silent download).
    monkeypatch.setenv("SAFEBOX_BINARY", str(tmp_path / "missing-safebox"))
    try:
        SafeBox()
        raise AssertionError("expected BinaryNotFoundError")
    except BinaryNotFoundError:
        pass

    assert py_cli_main(["version"]) == 0
    assert "0.1.0rc1" in capsys.readouterr().out


def test_nodejs_project_executes_and_passes_inside_full_sandbox(tmp_path: Path):
    if not NODE_BIN:
        return
    repo = tmp_path / "js_repo"
    repo.mkdir()
    (repo / "calc.js").write_text("module.exports = { add: (a, b) => a + b };\n")
    (repo / "test_calc.js").write_text(
        "const assert = require('assert');\n"
        "const { add } = require('./calc');\n"
        "assert.strictEqual(add(2, 3), 5);\n"
        "console.log('NODE_TEST_OK');\n"
    )
    proc = subprocess.run(
        [
            str(SAFEBOX_RUN),
            "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
            "--rootfs",
            "--rootfs-bind-rx", "/usr:/usr",
            "--rootfs-bind-ro", "/etc/ld.so.cache:/etc/ld.so.cache",
            "--rootfs-bind-ro", f"{repo}:/workspace",
            "--rootfs-symlink", "/bin:usr/bin",
            "--rootfs-symlink", "/lib:usr/lib",
            "--rootfs-symlink", "/lib64:usr/lib64",
            "--cwd", "/workspace",
            "--landlock",
            "--landlock-rx", "/usr",
            "--landlock-ro", "/etc/ld.so.cache",
            "--landlock-rw", "/dev",
            "--landlock-ro", "/proc",
            "--landlock-rw", "/tmp",
            "--landlock-ro", "/workspace",
            "--seccomp",
            "--rlimits",
            "--max-open-files", "128",
            "--max-core-bytes", "0",
            "--", NODE_BIN, "/workspace/test_calc.js",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
    data = json.loads(proc.stdout)
    assert data["exited"] is True and data["exit_code"] == 0
    assert "NODE_TEST_OK" in data["stdout"]
    assert data["isolation"]["seccomp"] is True
    assert data["isolation"]["landlock"] is True
    assert data["isolation"]["rootfs"] is True
