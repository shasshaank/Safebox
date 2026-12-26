import json
import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
PYTHON = str(Path(sys.executable))
VENV_DIR = str(REPO_ROOT / ".venv")


def run_safebox(args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=10,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


def base_python_landlock_args() -> list[str]:
    return [
        "--landlock-rx", "/usr",
        "--landlock-rx", VENV_DIR,
        "--landlock-ro", "/etc/ld.so.cache",
        "--landlock-ro", "/dev/null",
        "--landlock-ro", "/dev/urandom",
    ]


def test_landlock_enforces_ro_rw_and_denies_other_paths(tmp_path: Path):
    ro_dir = tmp_path / "readonly"
    rw_dir = tmp_path / "writable"
    secret_dir = tmp_path / "secret"
    outside_dir = tmp_path / "outside"
    for d in (ro_dir, rw_dir, secret_dir, outside_dir):
        d.mkdir()

    (ro_dir / "allowed.txt").write_text("readable-data")
    (secret_dir / "secret.txt").write_text("top-secret")

    controller_probe = REPO_ROOT / "runtime" / "safebox_landlock_should_not_exist.tmp"
    if controller_probe.exists():
        controller_probe.unlink()

    script = f"""
import errno, json
from pathlib import Path

ro_file = Path({str(ro_dir / 'allowed.txt')!r})
ro_write = Path({str(ro_dir / 'blocked_write.txt')!r})
rw_file = Path({str(rw_dir / 'ok.txt')!r})
secret_file = Path({str(secret_dir / 'secret.txt')!r})
outside_write = Path({str(outside_dir / 'escaped.txt')!r})
controller_file = Path({str(controller_probe)!r})
symlink_escape = Path({str(rw_dir / 'sym_secret')!r})

def try_read(p):
    try:
        return ("ok", p.read_text())
    except OSError as exc:
        return ("err", exc.errno)

def try_write(p, text):
    try:
        p.write_text(text)
        return ("ok", text)
    except OSError as exc:
        return ("err", exc.errno)

symlink_escape.symlink_to(secret_file)

print(json.dumps({{
    "ro_read": try_read(ro_file),
    "ro_write": try_write(ro_write, "nope"),
    "rw_write": try_write(rw_file, "hello-rw"),
    "rw_overwrite": try_write(rw_file, "updated-rw"),
    "rw_read": try_read(rw_file),
    "secret_read": try_read(secret_file),
    "symlink_read": try_read(symlink_escape),
    "outside_write": try_write(outside_write, "escape"),
    "controller_write": try_write(controller_file, "tamper"),
}}))
"""
    args = [
        *base_python_landlock_args(),
        "--landlock-ro", str(ro_dir),
        "--landlock-rw", str(rw_dir),
        "--cwd", str(rw_dir),
        "--", PYTHON, "-c", script,
    ]
    rc, data = run_safebox(args)
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    assert data["isolation"]["landlock"] is True
    assert data["landlock_abi"] >= 1
    assert data["isolation"]["seccomp"] is False

    res = json.loads(data["stdout"])
    assert res["ro_read"] == ["ok", "readable-data"]
    assert res["ro_write"][0] == "err"
    assert res["rw_write"] == ["ok", "hello-rw"]
    assert res["rw_overwrite"] == ["ok", "updated-rw"]
    assert res["rw_read"] == ["ok", "updated-rw"]
    assert res["secret_read"][0] == "err"
    assert res["symlink_read"][0] == "err"
    assert res["outside_write"][0] == "err"
    assert res["controller_write"][0] == "err"

    # Double-check on the host filesystem.
    assert (rw_dir / "ok.txt").read_text() == "updated-rw"
    assert not (ro_dir / "blocked_write.txt").exists()
    assert not (outside_dir / "escaped.txt").exists()
    assert not controller_probe.exists()


def test_landlock_missing_policy_path_fails_closed():
    rc, data = run_safebox([
        *base_python_landlock_args(),
        "--landlock-ro", "/nonexistent/safebox-landlock-missing",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["landlock"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "does not exist" in data["error"]


def test_landlock_relative_policy_path_fails_closed():
    rc, data = run_safebox([
        "--landlock-ro", "relative/path",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["landlock"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "absolute path" in data["error"]


def test_landlock_unsupported_abi_fails_closed():
    rc, data = run_safebox([
        *base_python_landlock_args(),
        "--landlock-min-abi", "99",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["landlock"] is False
    assert data["landlock_abi"] >= 1
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "Landlock setup failed" in data["error"]


def test_landlock_partial_status_with_user_ns_when_landlock_fails():
    rc, data = run_safebox([
        "--user-ns",
        *base_python_landlock_args(),
        "--landlock-min-abi", "99",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["landlock"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]


def test_landlock_works_with_all_namespaces(tmp_path: Path):
    rw_dir = tmp_path / "work"
    secret_dir = tmp_path / "secret"
    rw_dir.mkdir()
    secret_dir.mkdir()
    (secret_dir / "s.txt").write_text("hidden")

    script = f"""
import json, os
from pathlib import Path
try:
    Path({str(secret_dir / 's.txt')!r}).read_text()
    secret_ok = True
except PermissionError:
    secret_ok = False
Path({str(rw_dir / 'out.txt')!r}).write_text("ok")
print(json.dumps({{"pid": os.getpid(), "secret_ok": secret_ok}}))
"""
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
        *base_python_landlock_args(),
        "--landlock-rw", str(rw_dir),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert data["isolation"]["landlock"] is True
    assert data["isolation"]["seccomp"] is False

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    assert info["secret_ok"] is False
    assert (rw_dir / "out.txt").read_text() == "ok"


def test_landlock_timeout_kills_child_and_grandchild(tmp_path: Path):
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox([
        *base_python_landlock_args(),
        "--timeout-ms", "250",
        "--", PYTHON, "-c", code,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["landlock"] is True
    assert data["elapsed_ms"] < 2000
