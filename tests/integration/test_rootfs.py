import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
REAL_PYTHON = os.path.realpath(sys.executable)


def run_safebox(args: list[str], timeout_s: float = 15.0) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


def base_rootfs_args(workspace: Path) -> list[str]:
    return [
        "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
        "--rootfs",
        "--rootfs-bind-rx", "/usr:/usr",
        "--rootfs-bind-ro", "/etc/ld.so.cache:/etc/ld.so.cache",
        "--rootfs-bind-rw", f"{workspace}:/workspace",
        "--rootfs-symlink", "/bin:usr/bin",
        "--rootfs-symlink", "/lib:usr/lib",
        "--rootfs-symlink", "/lib64:usr/lib64",
        "--cwd", "/workspace",
    ]


def wait_until_gone(pid: int, timeout_s: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.02)
    return False


def test_rootfs_layout_workspace_isolation_and_old_root_detached(tmp_path: Path):
    workspace = tmp_path / "workspace"
    secret_dir = tmp_path / "host_secret"
    workspace.mkdir()
    secret_dir.mkdir()
    (workspace / "input.txt").write_text("candidate-input")
    secret_file = secret_dir / "secret.txt"
    secret_file.write_text("do-not-expose")

    home_dir = str(Path.home())
    controller_file = str(REPO_ROOT / "runtime" / "CMakeLists.txt")

    script = f"""
import errno, json, os
from pathlib import Path

root_entries = sorted(os.listdir("/"))

# Workspace is readable and writable.
ws_input = Path("/workspace/input.txt").read_text()
Path("/workspace/output.txt").write_text("candidate-output")

# Read-only dependency mount (/usr) must reject writes.
try:
    Path("/usr/safebox_ro_probe").write_text("nope")
    usr_writable = True
except OSError as exc:
    usr_writable = False
    usr_err = exc.errno

# Unapproved host paths, home, /sys, controller, and /.old_root must not exist.
def exists(p):
    return os.path.lexists(p)

# Writing outside writable locations (e.g. /nope.txt on read-only? Wait: / is tmpfs owned by user;
# check host secret, home, sys, controller, old_root).
mountinfo = Path("/proc/self/mountinfo").read_text()

# Verify fresh procfs matches PID namespace.
proc_self = os.readlink("/proc/self")
proc_pids = sorted(int(x) for x in os.listdir("/proc") if x.isdigit())

# Verify isolated /tmp.
Path("/tmp/isolated_tmp.txt").write_text("tmp-only")

# Verify minimal /dev entries only.
dev_entries = sorted(os.listdir("/dev"))
with open("/dev/null", "wb") as f:
    f.write(b"discard")
with open("/dev/zero", "rb") as f:
    zeros = f.read(8)
with open("/dev/urandom", "rb") as f:
    rand_u = f.read(8)
with open("/dev/random", "rb") as f:
    rand_r = f.read(8)

print(json.dumps({{
    "root_entries": root_entries,
    "ws_input": ws_input,
    "usr_writable": usr_writable,
    "usr_err": usr_err,
    "host_secret_exists": exists({str(secret_file)!r}),
    "home_exists": exists({home_dir!r}),
    "sys_exists": exists("/sys"),
    "controller_exists": exists({controller_file!r}),
    "old_root_exists": exists("/.old_root"),
    "old_root_in_mountinfo": ".old_root" in mountinfo,
    "pid": os.getpid(),
    "proc_self": proc_self,
    "proc_pids": proc_pids,
    "host_pid_visible": {os.getpid()} in proc_pids,
    "dev_entries": dev_entries,
    "zeros_len": len(zeros),
    "zeros_all_zero": zeros == b"\\x00" * 8,
    "rand_u_len": len(rand_u),
    "rand_r_len": len(rand_r),
}}))
"""
    rc, data = run_safebox([
        *base_rootfs_args(workspace),
        "--", REAL_PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert data["isolation"]["rootfs"] is True
    assert data["rootfs_staging_cleaned_up"] is True
    assert not Path(data["rootfs_staging_dir"]).exists()

    info = json.loads(data["stdout"])
    assert ".old_root" not in info["root_entries"]
    assert info["old_root_exists"] is False
    assert info["old_root_in_mountinfo"] is False
    assert info["ws_input"] == "candidate-input"
    assert (workspace / "output.txt").read_text() == "candidate-output"
    assert info["usr_writable"] is False
    assert info["usr_err"] in (30, 13)  # EROFS or EACCES
    assert info["host_secret_exists"] is False
    assert info["home_exists"] is False
    assert info["sys_exists"] is False
    assert info["controller_exists"] is False

    # Fresh procfs reflects candidate PID namespace (PID 1 only, no host PIDs).
    assert info["pid"] == 1
    assert info["proc_self"] == "1"
    assert info["proc_pids"] == [1]
    assert info["host_pid_visible"] is False

    # Minimal /dev only.
    assert info["dev_entries"] == ["null", "random", "urandom", "zero"]
    assert info["zeros_len"] == 8 and info["zeros_all_zero"] is True
    assert info["rand_u_len"] == 8
    assert info["rand_r_len"] == 8

    # Isolated /tmp must not appear on the host /tmp.
    assert not Path("/tmp/isolated_tmp.txt").exists()


def test_rootfs_symlink_cannot_escape_to_host(tmp_path: Path):
    workspace = tmp_path / "workspace"
    host_secret = tmp_path / "secret.txt"
    workspace.mkdir()
    host_secret.write_text("host-only")

    script = f"""
import os
from pathlib import Path
link = Path("/workspace/escape_link")
link.symlink_to({str(host_secret)!r})
try:
    link.read_text()
    print("ESCAPED")
except FileNotFoundError:
    print("BLOCKED_ENOENT")
"""
    rc, data = run_safebox([
        *base_rootfs_args(workspace),
        "--", REAL_PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["stdout"].strip() == "BLOCKED_ENOENT"


def test_rootfs_full_stack_with_landlock_seccomp_and_resources(tmp_path: Path):
    workspace = tmp_path / "workspace"
    ro_data = tmp_path / "ro_data"
    workspace.mkdir()
    ro_data.mkdir()
    (ro_data / "config.txt").write_text("readonly-cfg")

    # Probe whether host delegates cgroups v2 (skip only cgroup flag if unavailable).
    _, probe = run_safebox(["--cgroups", "--", REAL_PYTHON, "-c", "pass"])
    cg_args: list[str] = []
    expect_cgroups = False
    if probe["resources"]["cgroup_delegated"] and "memory" in probe["resources"]["cgroup_controllers"].split():
        cg_args = ["--require-cgroups", "--memory-bytes", str(128 * 1024 * 1024), "--max-pids", "32"]
        expect_cgroups = True

    script = """
import ctypes, errno, json, os, resource
from pathlib import Path

# Confirm workspace writable, /ro_data read-only (enforced by both mount & Landlock),
# and /tmp denied by Landlock (because we did NOT grant --landlock-rw /tmp!).
Path("/workspace/written.txt").write_text("full-stack-ok")
cfg = Path("/ro_data/config.txt").read_text()

try:
    Path("/tmp/ll_blocked.txt").write_text("nope")
    tmp_ll_ok = True
except PermissionError:
    tmp_ll_ok = False

libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
unshare_rc = libc.syscall(272, 0x10000000)
unshare_err = ctypes.get_errno()

print(json.dumps({
    "pid": os.getpid(),
    "cfg": cfg,
    "tmp_ll_ok": tmp_ll_ok,
    "unshare_rc": unshare_rc,
    "unshare_err": unshare_err,
    "core": resource.getrlimit(resource.RLIMIT_CORE),
    "nofile": resource.getrlimit(resource.RLIMIT_NOFILE),
}))
"""
    rc, data = run_safebox([
        *base_rootfs_args(workspace),
        "--rootfs-bind-ro", f"{ro_data}:/ro_data",
        # Landlock paths are evaluated INSIDE the new rootfs after pivot_root!
        "--landlock-rx", "/usr",
        "--landlock-ro", "/etc/ld.so.cache",
        "--landlock-ro", "/dev",
        "--landlock-ro", "/proc",
        "--landlock-ro", "/ro_data",
        "--landlock-rw", "/workspace",
        "--seccomp",
        "--max-core-bytes", "0",
        "--max-open-files", "64",
        "--cpu-seconds", "5",
        *cg_args,
        "--", REAL_PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    for layer in ("user_ns", "mount_ns", "pid_ns", "net_ns", "rootfs", "landlock", "seccomp", "rlimits"):
        assert data["isolation"][layer] is True, f"expected {layer}=True, got {data['isolation']}"
    assert data["isolation"]["cgroups"] is expect_cgroups
    assert data["rootfs_staging_cleaned_up"] is True
    assert not Path(data["rootfs_staging_dir"]).exists()

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    assert info["cfg"] == "readonly-cfg"
    assert info["tmp_ll_ok"] is False
    assert info["unshare_rc"] == -1
    assert info["unshare_err"] == errno.EPERM
    assert info["core"] == [0, 0]
    assert info["nofile"] == [64, 64]
    assert (workspace / "written.txt").read_text() == "full-stack-ok"


def test_rootfs_requires_user_mount_and_pid_for_proc():
    rc1, data1 = run_safebox(["--rootfs", "--", REAL_PYTHON, "-c", "print('NO')"])
    assert rc1 == 125
    assert data1["ok"] is False
    assert data1["isolation"]["rootfs"] is False
    assert "NO" not in data1["stdout"]

    rc2, data2 = run_safebox([
        "--user-ns", "--mount-ns", "--rootfs",
        "--", REAL_PYTHON, "-c", "print('NO')",
    ])
    assert rc2 == 125
    assert data2["ok"] is False
    assert data2["isolation"]["rootfs"] is False
    assert "enable_pid_ns" in data2["error"]
    assert "NO" not in data2["stdout"]


def test_rootfs_missing_dependency_fails_closed_and_cleans_up():
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns",
        "--rootfs",
        "--rootfs-bind-ro", "/nonexistent/safebox-dep:/dep",
        "--", REAL_PYTHON, "-c", "print('NO')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["rootfs"] is False
    assert "NO" not in data["stdout"]


def test_rootfs_rejects_path_traversal_destination():
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns",
        "--rootfs",
        "--rootfs-bind-ro", "/usr:/foo/../escape",
        "--", REAL_PYTHON, "-c", "print('NO')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["rootfs"] is False
    assert ".." in data["error"]
    assert "NO" not in data["stdout"]


def test_rootfs_timeout_and_detached_descendant_cleanup(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    marker = workspace / "detached.txt"

    script = """
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
r, w = os.pipe()
code = '''
import os, time
from pathlib import Path
Path("/workspace/detached.txt").write_text(str(os.getpid()))
os.write({w}, b"1")
os.close({w})
time.sleep(30)
'''.format(w=w)
subprocess.Popen([sys.executable, "-c", code], start_new_session=True, pass_fds=(w,))
os.close(w)
assert os.read(r, 1) == b"1"
os.close(r)
time.sleep(30)
"""
    rc, data = run_safebox([
        *base_rootfs_args(workspace),
        "--timeout-ms", "300",
        "--", REAL_PYTHON, "-c", script,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["timed_out"] is True
    assert data["isolation"]["rootfs"] is True
    assert data["rootfs_staging_cleaned_up"] is True
    assert not Path(data["rootfs_staging_dir"]).exists()
    assert marker.exists()
    assert data["elapsed_ms"] < 2000
    assert wait_until_gone(data["child_pid"])
    # Check no safebox-root staging dirs remain in /tmp from this run.
    assert not any(Path("/tmp").glob(Path(data["rootfs_staging_dir"]).name))
