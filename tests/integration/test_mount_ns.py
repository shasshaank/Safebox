import json
import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
PYTHON = str(Path(sys.executable))


def run_safebox(args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=10,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


def parse_mountinfo_lines(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_fields = left.split()
        right_fields = right.split()
        entries.append({
            "mountpoint": left_fields[4],
            "optional": left_fields[6:],
            "fstype": right_fields[0],
        })
    return entries


def test_mount_ns_creates_distinct_namespaces_and_private_propagation():
    host_user_ns = os.readlink("/proc/self/ns/user")
    host_mnt_ns = os.readlink("/proc/self/ns/mnt")
    script = (
        "import json, os; "
        "print(json.dumps({"
        "'user_ns': os.readlink('/proc/self/ns/user'), "
        "'mnt_ns': os.readlink('/proc/self/ns/mnt'), "
        "'mountinfo': open('/proc/self/mountinfo').read()"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--mount-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is False
    assert data["isolation"]["net_ns"] is False
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False

    info = json.loads(data["stdout"])
    assert info["user_ns"] != host_user_ns
    assert info["mnt_ns"] != host_mnt_ns

    mounts = parse_mountinfo_lines(info["mountinfo"])
    assert mounts, "mountinfo should not be empty"
    shared_mounts = [
        m["mountpoint"]
        for m in mounts
        if any(opt.startswith("shared:") for opt in m["optional"])
    ]
    assert shared_mounts == [], f"expected no shared mounts after MS_REC|MS_PRIVATE, got {shared_mounts}"


def test_mount_ns_tmpfs_isolated_from_host(tmp_path: Path):
    target = tmp_path / "sandbox_tmpfs"
    target.mkdir()
    host_mountinfo_before = Path("/proc/self/mountinfo").read_text()

    script = f"""
import json
from pathlib import Path

target = Path({str(target)!r})
marker = target / "child_only.txt"
marker.write_text("inside private tmpfs")
print(json.dumps({{
    "content": marker.read_text(),
    "mountinfo": Path("/proc/self/mountinfo").read_text(),
}}))
"""
    rc, data = run_safebox([
        "--user-ns",
        "--mount-ns",
        "--mount-tmpfs", str(target),
        "--cwd", str(target),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True

    info = json.loads(data["stdout"])
    assert info["content"] == "inside private tmpfs"

    child_mounts = parse_mountinfo_lines(info["mountinfo"])
    tmpfs_entries = [m for m in child_mounts if m["mountpoint"] == str(target)]
    assert len(tmpfs_entries) == 1, f"expected tmpfs at {target} in child mountinfo"
    assert tmpfs_entries[0]["fstype"] == "tmpfs"

    # Host filesystem and mount table must remain untouched.
    assert not (target / "child_only.txt").exists()
    assert list(target.iterdir()) == []
    host_mountinfo_after = Path("/proc/self/mountinfo").read_text()
    assert str(target) not in host_mountinfo_after
    assert str(target) not in host_mountinfo_before


def test_mount_ns_without_user_ns_fails_closed():
    rc, data = run_safebox([
        "--mount-ns",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["mount_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "enable_user_ns" in data["error"]


def test_mount_ns_tmpfs_failure_reports_partial_state_and_fails_closed():
    rc, data = run_safebox([
        "--user-ns",
        "--mount-ns",
        "--mount-tmpfs", "/nonexistent/safebox-mount-target",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "mount namespace setup failed" in data["error"]


def test_mount_ns_rejects_root_tmpfs_target():
    rc, data = run_safebox([
        "--user-ns",
        "--mount-ns",
        "--mount-tmpfs", "/",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["mount_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "non-root" in data["error"]


def test_mount_ns_timeout_kills_child_and_grandchild():
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--timeout-ms", "250",
        "--", PYTHON, "-c", code,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["elapsed_ms"] < 2000
