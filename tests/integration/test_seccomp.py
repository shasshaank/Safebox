import errno
import json
from pathlib import Path
import signal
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


def run_safebox_raw(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_seccomp_enables_filter_and_runs_ordinary_python():
    script = """
import ctypes, json
libc = ctypes.CDLL(None, use_errno=True)
PR_GET_SECCOMP = 21
PR_GET_NO_NEW_PRIVS = 39
print(json.dumps({
    "seccomp": libc.prctl(PR_GET_SECCOMP, 0, 0, 0, 0),
    "no_new_privs": libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0),
    "hello": "ok",
}))
"""
    rc, data = run_safebox(["--seccomp", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    assert data["isolation"]["seccomp"] is True
    assert data["isolation"]["landlock"] is False
    info = json.loads(data["stdout"])
    assert info["seccomp"] == 2
    assert info["no_new_privs"] == 1
    assert info["hello"] == "ok"


def test_seccomp_blocks_namespaces_mounts_and_privileged_syscalls():
    script = """
import ctypes, errno, json

libc = ctypes.CDLL(None, use_errno=True)

SYS_clone = 56
SYS_ptrace = 101
SYS_mount = 165
SYS_umount2 = 166
SYS_init_module = 175
SYS_keyctl = 250
SYS_unshare = 272
SYS_setns = 308
SYS_seccomp = 317
SYS_bpf = 321

CLONE_NEWUSER = 0x10000000
SIGCHLD = 17
PR_SET_SECCOMP = 22
SECCOMP_MODE_DISABLED = 0
SECCOMP_SET_MODE_FILTER = 1

def call(fn, *args):
    ctypes.set_errno(0)
    rc = fn(*args)
    return {"rc": rc, "errno": ctypes.get_errno()}

results = {
    "unshare": call(libc.syscall, SYS_unshare, CLONE_NEWUSER),
    "setns": call(libc.syscall, SYS_setns, -1, 0),
    "clone_newuser": call(libc.syscall, SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0),
    "mount": call(libc.syscall, SYS_mount, 0, b"/", 0, 0, 0),
    "umount2": call(libc.syscall, SYS_umount2, b"/", 0),
    "ptrace": call(libc.syscall, SYS_ptrace, 0, 0, 0, 0),
    "bpf": call(libc.syscall, SYS_bpf, 0, 0, 0),
    "keyctl": call(libc.syscall, SYS_keyctl, 0, 0, 0, 0, 0),
    "init_module": call(libc.syscall, SYS_init_module, 0, 0, b""),
    "prctl_disable_seccomp": call(libc.prctl, PR_SET_SECCOMP, SECCOMP_MODE_DISABLED, 0, 0, 0),
    "seccomp_replace": call(libc.syscall, SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, 0),
}
print(json.dumps(results))
"""
    rc, data = run_safebox(["--seccomp", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["isolation"]["seccomp"] is True

    results = json.loads(data["stdout"])
    for name, res in results.items():
        assert res["rc"] == -1, f"{name} unexpectedly succeeded: {res}"
        assert res["errno"] == errno.EPERM, f"{name} returned errno={res['errno']} instead of EPERM"


def test_seccomp_rejects_x32_syscall_abi():
    script = """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
SYS_getpid = 39
X32_BIT = 0x40000000
libc.syscall(SYS_getpid | X32_BIT)
print("SHOULD_NOT_REACH")
"""
    rc, data = run_safebox(["--seccomp", "--", PYTHON, "-c", script])
    assert data["ok"] is True
    assert data["isolation"]["seccomp"] is True
    assert data["signaled"] is True
    assert data["term_signal"] == signal.SIGSYS
    assert rc == 128 + signal.SIGSYS
    assert "SHOULD_NOT_REACH" not in data["stdout"]


def test_seccomp_inherited_across_subprocess_and_execve():
    child_script = """
import ctypes, errno, json
libc = ctypes.CDLL(None, use_errno=True)
PR_GET_SECCOMP = 21
SYS_unshare = 272
CLONE_NEWUSER = 0x10000000
ctypes.set_errno(0)
unshare_rc = libc.syscall(SYS_unshare, CLONE_NEWUSER)
unshare_err = ctypes.get_errno()
print(json.dumps({
    "seccomp": libc.prctl(PR_GET_SECCOMP, 0, 0, 0, 0),
    "unshare_rc": unshare_rc,
    "unshare_errno": unshare_err,
}))
"""
    parent_script = f"""
import subprocess, sys
out = subprocess.check_output([sys.executable, "-c", {child_script!r}], text=True)
print(out, end="")
"""
    rc, data = run_safebox(["--seccomp", "--", PYTHON, "-c", parent_script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["isolation"]["seccomp"] is True

    info = json.loads(data["stdout"])
    assert info["seccomp"] == 2
    assert info["unshare_rc"] == -1
    assert info["unshare_errno"] == errno.EPERM


def test_seccomp_invalid_profile_fails_closed():
    proc = run_safebox_raw(["--seccomp-profile", "nonexistent", "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')"])
    assert proc.returncode == 2
    assert "SHOULD_NOT_RUN" not in proc.stdout


def test_seccomp_partial_status_when_landlock_fails():
    rc, data = run_safebox([
        "--user-ns",
        "--landlock-rx", "/usr",
        "--landlock-min-abi", "99",
        "--seccomp",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]


def test_seccomp_with_landlock_and_all_namespaces(tmp_path: Path):
    rw_dir = tmp_path / "work"
    secret_dir = tmp_path / "secret"
    rw_dir.mkdir()
    secret_dir.mkdir()
    (secret_dir / "s.txt").write_text("hidden")

    script = f"""
import ctypes, errno, json, os
from pathlib import Path

libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
unshare_rc = libc.syscall(272, 0x10000000)
unshare_err = ctypes.get_errno()

try:
    Path({str(secret_dir / 's.txt')!r}).read_text()
    secret_ok = True
except PermissionError:
    secret_ok = False

Path({str(rw_dir / 'done.txt')!r}).write_text("all-layers-ok")
print(json.dumps({{
    "pid": os.getpid(),
    "secret_ok": secret_ok,
    "unshare_rc": unshare_rc,
    "unshare_errno": unshare_err,
}}))
"""
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
        "--landlock-rx", "/usr",
        "--landlock-rx", VENV_DIR,
        "--landlock-ro", "/etc/ld.so.cache",
        "--landlock-ro", "/dev/null",
        "--landlock-ro", "/dev/urandom",
        "--landlock-rw", str(rw_dir),
        "--seccomp",
        "--cwd", str(rw_dir),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}, stderr={data.get('stderr')!r}"
    assert data["ok"] is True
    for layer in ("user_ns", "mount_ns", "pid_ns", "net_ns", "landlock", "seccomp"):
        assert data["isolation"][layer] is True, f"expected {layer}=True, got {data['isolation']}"
    assert data["isolation"]["cgroups"] is False
    assert data["isolation"]["rlimits"] is False

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    assert info["secret_ok"] is False
    assert info["unshare_rc"] == -1
    assert info["unshare_errno"] == errno.EPERM
    assert (rw_dir / "done.txt").read_text() == "all-layers-ok"


def test_seccomp_timeout_kills_child_and_grandchild():
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox([
        "--seccomp", "--timeout-ms", "250",
        "--", PYTHON, "-c", code,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["seccomp"] is True
    assert data["elapsed_ms"] < 2000
