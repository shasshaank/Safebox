import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_RUN = REPO_ROOT / "build" / "safebox-run"
PYTHON = str(Path(sys.executable))
VENV_DIR = str(REPO_ROOT / ".venv")


def run_safebox(args: list[str], timeout_s: float = 15.0) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(SAFEBOX_RUN), *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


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


def probe_host_cgroups() -> dict:
    _, data = run_safebox(["--cgroups", "--", PYTHON, "-c", "pass"])
    return data["resources"]


def test_rlimits_applied_and_cannot_be_raised():
    script = """
import json, resource
limits = {
    "cpu": resource.getrlimit(resource.RLIMIT_CPU),
    "nofile": resource.getrlimit(resource.RLIMIT_NOFILE),
    "fsize": resource.getrlimit(resource.RLIMIT_FSIZE),
    "core": resource.getrlimit(resource.RLIMIT_CORE),
    "as": resource.getrlimit(resource.RLIMIT_AS),
}
raise_blocked = False
try:
    resource.setrlimit(resource.RLIMIT_CORE, (1024, 1024))
except ValueError:
    raise_blocked = True
print(json.dumps({"limits": limits, "raise_blocked": raise_blocked}))
"""
    rc, data = run_safebox([
        "--cpu-seconds", "5",
        "--max-open-files", "64",
        "--max-file-size-bytes", "65536",
        "--max-core-bytes", "0",
        "--address-space-bytes", str(512 * 1024 * 1024),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["isolation"]["rlimits"] is True
    lim = data["resources"]["limits"]
    assert lim["rlimit_cpu"] == "applied"
    assert lim["rlimit_nofile"] == "applied"
    assert lim["rlimit_fsize"] == "applied"
    assert lim["rlimit_core"] == "applied"
    assert lim["rlimit_as"] == "applied"
    assert lim["rlimit_nproc"] == "not_requested"

    info = json.loads(data["stdout"])
    assert info["limits"]["cpu"] == [5, 5]
    assert info["limits"]["nofile"] == [64, 64]
    assert info["limits"]["fsize"] == [65536, 65536]
    assert info["limits"]["core"] == [0, 0]
    assert info["limits"]["as"] == [512 * 1024 * 1024, 512 * 1024 * 1024]
    assert info["raise_blocked"] is True


def test_rlimit_cpu_terminates_cpu_burner():
    rc, data = run_safebox([
        "--cpu-seconds", "1",
        "--timeout-ms", "8000",
        "--", PYTHON, "-c", "x = 0\nwhile True:\n x += 1",
    ])
    assert data["ok"] is True
    assert data["resources"]["limits"]["rlimit_cpu"] == "applied"
    assert data["timed_out"] is False
    assert data["signaled"] is True
    assert data["term_signal"] in (signal.SIGXCPU, signal.SIGKILL)


def test_rlimit_as_blocks_large_allocation():
    script = """
try:
    buf = bytearray(256 * 1024 * 1024)
    print("ALLOC_OK")
except MemoryError:
    print("MEMORY_ERROR")
"""
    rc, data = run_safebox([
        "--address-space-bytes", str(128 * 1024 * 1024),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["resources"]["limits"]["rlimit_as"] == "applied"
    assert data["stdout"].strip() == "MEMORY_ERROR"


def test_rlimit_nofile_enforced():
    script = """
import errno
fds = []
err = None
try:
    for _ in range(100):
        fds.append(open("/dev/null", "rb"))
except OSError as exc:
    err = exc.errno
finally:
    for f in fds:
        f.close()
print(f"count={len(fds)} err={err}")
"""
    rc, data = run_safebox([
        "--max-open-files", "32",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["resources"]["limits"]["rlimit_nofile"] == "applied"
    assert f"err={errno.EMFILE}" in data["stdout"]


def test_rlimit_fsize_enforced(tmp_path: Path):
    out_file = tmp_path / "big.bin"
    script = f"""
import errno, signal
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
err = None
try:
    with open({str(out_file)!r}, "wb") as f:
        f.write(b"X" * 4096)
        f.flush()
except OSError as exc:
    err = exc.errno
print(f"err={{err}}")
"""
    rc, data = run_safebox([
        "--max-file-size-bytes", "1024",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["resources"]["limits"]["rlimit_fsize"] == "applied"
    assert f"err={errno.EFBIG}" in data["stdout"]
    assert out_file.stat().st_size <= 1024


def test_wall_clock_timeout_still_works_with_rlimits():
    rc, data = run_safebox([
        "--cpu-seconds", "10",
        "--max-core-bytes", "0",
        "--timeout-ms", "250",
        "--", PYTHON, "-c", "import time; time.sleep(30)",
    ])
    assert rc == 124
    assert data["timed_out"] is True
    assert data["resources"]["limits"]["rlimit_cpu"] == "applied"
    assert data["elapsed_ms"] < 2000


def test_cgroup_detection_and_invalid_parent_fails_closed():
    rc, data = run_safebox([
        "--require-cgroups",
        "--cgroup-parent", "/sys/fs/cgroup/nonexistent-safebox-parent",
        "--max-pids", "16",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["cgroups"] is False
    assert data["resources"]["cgroup_delegated"] is False
    assert data["resources"]["limits"]["cgroup_pids_max"] == "unavailable"
    assert "SHOULD_NOT_RUN" not in data["stdout"]


def test_cgroup_unsupported_cpu_reported_and_require_fails_closed():
    info = probe_host_cgroups()
    if not info["cgroup_delegated"]:
        pytest.skip(f"cgroup delegation unavailable: {info['cgroup_unavailable_reason']}")
    if "cpu" in info["cgroup_controllers"].split():
        pytest.skip("cpu controller is delegated on this host")

    # Non-required mode reports partial enforcement accurately.
    rc, data = run_safebox([
        "--cgroups",
        "--cpu-quota-us", "50000",
        "--max-core-bytes", "0",
        "--", PYTHON, "-c", "print('ran-ok')",
    ])
    assert rc == 0
    assert data["stdout"].strip() == "ran-ok"
    assert data["resources"]["limits"]["cgroup_cpu_max"] == "unsupported"
    assert data["resources"]["limits"]["rlimit_core"] == "applied"
    assert data["isolation"]["cgroups"] is False
    assert data["isolation"]["rlimits"] is True

    # Required mode fails closed without executing candidate code.
    rc2, data2 = run_safebox([
        "--require-cgroups",
        "--cpu-quota-us", "50000",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc2 == 125
    assert data2["ok"] is False
    assert data2["resources"]["limits"]["cgroup_cpu_max"] == "unsupported"
    assert "SHOULD_NOT_RUN" not in data2["stdout"]


def test_cgroup_memory_limit_and_cleanup():
    info = probe_host_cgroups()
    if not info["cgroup_delegated"] or "memory" not in info["cgroup_controllers"].split():
        pytest.skip(f"delegated memory controller unavailable: {info['cgroup_unavailable_reason']}")

    # Allocate 96 MiB in chunks under a 32 MiB memory.max (swap=0) limit.
    script = """
chunks = []
for _ in range(96):
    chunks.append(bytearray(1024 * 1024))
print("ALLOC_COMPLETED")
"""
    rc, data = run_safebox([
        "--require-cgroups",
        "--memory-bytes", str(32 * 1024 * 1024),
        "--timeout-ms", "5000",
        "--", PYTHON, "-c", script,
    ])
    res = data["resources"]
    assert res["cgroup_cleaned_up"] is True
    assert not Path(res["cgroup_path"]).exists()
    assert res["limits"]["cgroup_memory_max"] == "applied"
    assert res["limits"]["cgroup_memory_swap_max"] == "applied"
    assert data["isolation"]["cgroups"] is True
    assert "ALLOC_COMPLETED" not in data["stdout"]
    assert res["telemetry"]["oom_killed"] is True or data["signaled"] is True


def test_cgroup_pids_max_and_detached_descendant_cleanup(tmp_path: Path):
    info = probe_host_cgroups()
    if not info["cgroup_delegated"] or "pids" not in info["cgroup_controllers"].split():
        pytest.skip(f"delegated pids controller unavailable: {info['cgroup_unavailable_reason']}")

    # Verify child lives inside the created cgroup and pids.max blocks excess forks.
    script = """
import json, subprocess, sys
cg = open("/proc/self/cgroup").read().strip()
procs = []
blocked = False
try:
    for _ in range(20):
        procs.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"]))
except BlockingIOError:
    blocked = True
except OSError:
    blocked = True
finally:
    for p in procs:
        p.kill()
        p.wait()
print(json.dumps({"cgroup": cg, "blocked": blocked, "spawned": len(procs)}))
"""
    rc, data = run_safebox([
        "--require-cgroups",
        "--max-pids", "5",
        "--timeout-ms", "5000",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    res = data["resources"]
    assert res["limits"]["cgroup_pids_max"] == "applied"
    assert res["cgroup_cleaned_up"] is True
    assert not Path(res["cgroup_path"]).exists()

    out = json.loads(data["stdout"])
    cg_name = Path(res["cgroup_path"]).name
    assert cg_name in out["cgroup"]
    assert out["blocked"] is True
    assert res["telemetry"]["pids_max_hit"] is True

    # Verify detached (setsid) descendant is terminated via cgroup.kill on exit.
    marker = tmp_path / "cg_detached_pid.txt"
    detach_script = f"""
import os, subprocess, sys
r, w = os.pipe()
code = '''
import os, time
from pathlib import Path
Path({str(marker)!r}).write_text(str(os.getpid()))
os.write({{w}}, b"1")
os.close({{w}})
time.sleep(30)
'''.format(w=w)
subprocess.Popen([sys.executable, "-c", code], start_new_session=True, pass_fds=(w,))
os.close(w)
assert os.read(r, 1) == b"1"
os.close(r)
"""
    rc2, data2 = run_safebox([
        "--cgroups",
        "--max-pids", "16",
        "--timeout-ms", "5000",
        "--", PYTHON, "-c", detach_script,
    ])
    assert rc2 == 0, f"expected success, got rc={rc2}, error={data2.get('error')!r}"
    assert data2["resources"]["cgroup_cleaned_up"] is True
    assert data2["resources"]["cgroup_kill_used"] is True
    assert data2["elapsed_ms"] < 2000
    desc_pid = int(marker.read_text().strip())
    assert wait_until_gone(desc_pid), f"detached descendant {desc_pid} survived cgroup teardown"


def test_resources_combined_with_all_isolation_layers(tmp_path: Path):
    info = probe_host_cgroups()
    if not info["cgroup_delegated"]:
        pytest.skip(f"delegated cgroup unavailable: {info['cgroup_unavailable_reason']}")

    work = tmp_path / "work"
    work.mkdir()
    script = """
import json, os, resource
print(json.dumps({
    "pid": os.getpid(),
    "core": resource.getrlimit(resource.RLIMIT_CORE),
    "nofile": resource.getrlimit(resource.RLIMIT_NOFILE),
}))
"""
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
        "--landlock-rx", "/usr",
        "--landlock-rx", VENV_DIR,
        "--landlock-ro", "/etc/ld.so.cache",
        "--landlock-ro", "/dev/null",
        "--landlock-ro", "/dev/urandom",
        "--landlock-rw", str(work),
        "--seccomp",
        "--require-cgroups",
        "--memory-bytes", str(128 * 1024 * 1024),
        "--max-pids", "32",
        "--max-core-bytes", "0",
        "--max-open-files", "64",
        "--cpu-seconds", "5",
        "--cwd", str(work),
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    for layer in ("user_ns", "mount_ns", "pid_ns", "net_ns", "landlock", "seccomp", "cgroups", "rlimits"):
        assert data["isolation"][layer] is True, f"expected {layer}=True, got {data['isolation']}"
    assert data["isolation"]["rootfs"] is False
    assert data["resources"]["cgroup_cleaned_up"] is True
    out = json.loads(data["stdout"])
    assert out["pid"] == 1
    assert out["core"] == [0, 0]
    assert out["nofile"] == [64, 64]
