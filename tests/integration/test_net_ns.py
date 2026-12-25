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


def parse_proc_net_dev(text: str) -> list[str]:
    ifaces = []
    for line in text.splitlines()[2:]:
        if ":" in line:
            ifaces.append(line.split(":", 1)[0].strip())
    return ifaces


def parse_proc_net_route(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()[1:] if line.strip()]


def test_net_ns_succeeds_with_distinct_namespace_id():
    host_net_ns = os.readlink("/proc/self/ns/net")
    host_user_ns = os.readlink("/proc/self/ns/user")
    script = (
        "import json, os; "
        "print(json.dumps({"
        "'net_ns': os.readlink('/proc/self/ns/net'), "
        "'user_ns': os.readlink('/proc/self/ns/user')"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--net-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["pid_ns"] is False
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False

    info = json.loads(data["stdout"])
    assert info["user_ns"] != host_user_ns
    assert info["net_ns"] != host_net_ns


def test_net_ns_hides_host_interfaces_and_routes():
    host_ifaces = parse_proc_net_dev(Path("/proc/net/dev").read_text())
    host_non_lo = [name for name in host_ifaces if name != "lo"]
    host_routes = parse_proc_net_route(Path("/proc/net/route").read_text())

    script = (
        "import json; "
        "from pathlib import Path; "
        "ipv6_path = Path('/proc/net/ipv6_route'); "
        "print(json.dumps({"
        "'dev': Path('/proc/net/dev').read_text(), "
        "'route': Path('/proc/net/route').read_text(), "
        "'ipv6_route': ipv6_path.read_text() if ipv6_path.exists() else ''"
        "}))"
    )
    rc, data = run_safebox(["--user-ns", "--net-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["net_ns"] is True

    info = json.loads(data["stdout"])
    child_ifaces = parse_proc_net_dev(info["dev"])
    child_routes = parse_proc_net_route(info["route"])
    child_ipv6_routes = [line.strip() for line in info["ipv6_route"].splitlines() if line.strip()]

    assert child_ifaces == ["lo"], f"expected only 'lo' in child net_ns, got {child_ifaces}"
    for host_iface in host_non_lo:
        assert host_iface not in child_ifaces
    assert child_routes == [], f"expected no IPv4 routes in child net_ns, got {child_routes}"
    # Confirm no non-loopback IPv6 routes leak (if host had IPv4 routes, child differs).
    assert not any(not line.endswith(" lo") for line in child_ipv6_routes), (
        f"unexpected non-loopback IPv6 routes: {child_ipv6_routes}"
    )
    if host_routes:
        assert child_routes != host_routes


def test_net_ns_default_loopback_is_down_and_connect_fails():
    script = """
import errno, fcntl, json, socket, struct

SIOCGIFFLAGS = 0x8913
IFF_UP = 0x1

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    res = fcntl.ioctl(s.fileno(), SIOCGIFFLAGS, struct.pack("256s", b"lo"))
flags = struct.unpack("H", res[16:18])[0]

ext_err = None
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(1.0)
        tcp.connect(("192.0.2.1", 80))
except OSError as exc:
    ext_err = exc.errno

lo_err = None
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(1.0)
        tcp.connect(("127.0.0.1", 1))
except OSError as exc:
    lo_err = exc.errno

print(json.dumps({
    "lo_flags": flags,
    "lo_up": bool(flags & IFF_UP),
    "ext_err": ext_err,
    "ext_err_name": errno.errorcode.get(ext_err),
    "lo_err": lo_err,
    "lo_err_name": errno.errorcode.get(lo_err),
}))
"""
    rc, data = run_safebox(["--user-ns", "--net-ns", "--", PYTHON, "-c", script])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["net_ns"] is True

    info = json.loads(data["stdout"])
    assert info["lo_up"] is False, f"expected loopback DOWN by default, got flags={info['lo_flags']:#x}"
    assert info["ext_err"] is not None, "external connect unexpectedly succeeded"
    assert info["lo_err"] is not None, "loopback connect unexpectedly succeeded"


def test_net_ns_without_user_ns_fails_closed():
    rc, data = run_safebox([
        "--net-ns",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["child_pid"] == -1
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["net_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "enable_user_ns" in data["error"]


def test_net_ns_user_ns_mapping_failure_fails_closed():
    bad_host_uid = os.geteuid() + 1
    rc, data = run_safebox([
        "--user-ns",
        "--net-ns",
        "--user-ns-host-uid", str(bad_host_uid),
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is False
    assert data["isolation"]["net_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "uid_map" in data["error"]


def test_net_ns_mount_failure_reports_partial_state():
    rc, data = run_safebox([
        "--user-ns",
        "--mount-ns",
        "--net-ns",
        "--mount-tmpfs", "/nonexistent/safebox-mount-target",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["net_ns"] is False
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "mount namespace setup failed" in data["error"]


def test_net_ns_cwd_failure_reports_established_namespaces():
    rc, data = run_safebox([
        "--user-ns",
        "--net-ns",
        "--cwd", "/nonexistent/safebox-cwd-does-not-exist",
        "--", PYTHON, "-c", "print('SHOULD_NOT_RUN')",
    ])
    assert rc == 125
    assert data["ok"] is False
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert "SHOULD_NOT_RUN" not in data["stdout"]
    assert "child setup failed" in data["error"]


def test_net_ns_combined_with_mount_ns():
    host_mnt_ns = os.readlink("/proc/self/ns/mnt")
    host_net_ns = os.readlink("/proc/self/ns/net")
    script = (
        "import json, os; "
        "from pathlib import Path; "
        "print(json.dumps({"
        "'mnt_ns': os.readlink('/proc/self/ns/mnt'), "
        "'net_ns': os.readlink('/proc/self/ns/net'), "
        "'dev': Path('/proc/net/dev').read_text()"
        "}))"
    )
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--net-ns",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is False
    assert data["isolation"]["net_ns"] is True

    info = json.loads(data["stdout"])
    assert info["mnt_ns"] != host_mnt_ns
    assert info["net_ns"] != host_net_ns
    assert parse_proc_net_dev(info["dev"]) == ["lo"]


def test_net_ns_combined_with_pid_ns():
    host_pid_ns = os.readlink("/proc/self/ns/pid")
    host_net_ns = os.readlink("/proc/self/ns/net")
    script = (
        "import json, os; "
        "from pathlib import Path; "
        "print(json.dumps({"
        "'pid': os.getpid(), "
        "'pid_ns': os.readlink('/proc/self/ns/pid'), "
        "'net_ns': os.readlink('/proc/self/ns/net'), "
        "'dev': Path('/proc/net/dev').read_text()"
        "}))"
    )
    rc, data = run_safebox([
        "--user-ns", "--pid-ns", "--net-ns",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is False
    assert data["isolation"]["pid_ns"] is True
    assert data["isolation"]["net_ns"] is True

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    assert info["pid_ns"] != host_pid_ns
    assert info["net_ns"] != host_net_ns
    assert parse_proc_net_dev(info["dev"]) == ["lo"]


def test_net_ns_combined_with_user_mount_and_pid_ns():
    host_ns = {
        name: os.readlink(f"/proc/self/ns/{name}")
        for name in ("user", "mnt", "pid", "net")
    }
    script = (
        "import json, os; "
        "from pathlib import Path; "
        "print(json.dumps({"
        "'pid': os.getpid(), "
        "'ns': {k: os.readlink(f'/proc/self/ns/{k}') for k in ('user', 'mnt', 'pid', 'net')}, "
        "'mountinfo': Path('/proc/self/mountinfo').read_text(), "
        "'dev': Path('/proc/net/dev').read_text(), "
        "'route': Path('/proc/net/route').read_text()"
        "}))"
    )
    rc, data = run_safebox([
        "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
        "--", PYTHON, "-c", script,
    ])
    assert rc == 0, f"expected success, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["mount_ns"] is True
    assert data["isolation"]["pid_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert data["isolation"]["landlock"] is False
    assert data["isolation"]["seccomp"] is False

    info = json.loads(data["stdout"])
    assert info["pid"] == 1
    for name, host_val in host_ns.items():
        assert info["ns"][name] != host_val, f"{name} ns matched host"
    assert parse_proc_net_dev(info["dev"]) == ["lo"]
    assert parse_proc_net_route(info["route"]) == []
    assert "shared:" not in info["mountinfo"]


def test_net_ns_timeout_kills_child_and_descendant():
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    rc, data = run_safebox([
        "--user-ns", "--net-ns", "--timeout-ms", "250",
        "--", PYTHON, "-c", code,
    ])
    assert rc == 124, f"expected timeout rc=124, got rc={rc}, error={data.get('error')!r}"
    assert data["ok"] is True
    assert data["timed_out"] is True
    assert data["isolation"]["user_ns"] is True
    assert data["isolation"]["net_ns"] is True
    assert data["elapsed_ms"] < 2000
