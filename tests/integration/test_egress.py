import http.server
import json
import os
from pathlib import Path
import subprocess
import threading

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def make_repo(path: Path) -> Path:
    (path / "src").mkdir(parents=True)
    (path / "tests").mkdir()
    (path / "src" / "app.py").write_text("VALUE = 1\n")
    (path / "tests" / "test_app.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.app import VALUE\n"
        "assert VALUE == 2\n"
    )
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e",
    })
    for cmd in (["init", "-b", "main"], ["add", "."], ["commit", "-m", "base"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True, env=env, capture_output=True)
    return path


class SimpleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            import time
            time.sleep(2.0)
        if self.path == "/big":
            body = b"X" * 200000
        else:
            body = b"HELLO_FROM_UPSTREAM"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass


def start_local_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SimpleHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def test_egress_allows_approved_host_denies_unlisted_and_logs_audit(tmp_path: Path):
    srv, port = start_local_server()
    try:
        repo = make_repo(tmp_path / "repo")
        ev_dir = tmp_path / "evidence"
        policy = tmp_path / "policy.json"
        policy.write_text(json.dumps({
            "schema_version": "1.0",
            "policy_id": "egress-test",
            "test_command_prefix": [REAL_PYTHON],
            "timeout_ms": 5000,
            "allow_network": False,
            "writable_workspace": False,
            "require_isolation": True,
            "enable_cgroups": True,
            "require_cgroups": False,
            "egress": {
                "enabled": True,
                "allowed_hosts": ["127.0.0.1"],
                "allowed_ports": [port],
                "allow_ip_literals": True,
                "allow_private_ips": True,
                "connect_timeout_ms": 1000,
                "request_timeout_ms": 2000,
                "max_request_bytes": 4096,
                "max_response_bytes": 65536,
                "max_connections": 10,
            },
        }))

        agent_code = (
            "import os, pathlib, socket\n"
            "sock_path = os.environ['SAFEBOX_EGRESS_SOCKET']\n"
            "def req(raw: bytes) -> bytes:\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(3)\n"
            "    s.connect(sock_path)\n"
            "    s.sendall(raw)\n"
            "    chunks = []\n"
            "    while True:\n"
            "        d = s.recv(4096)\n"
            "        if not d: break\n"
            "        chunks.append(d)\n"
            "    s.close()\n"
            "    return b''.join(chunks)\n"
            "# 1. Direct AF_INET bypass must fail inside CLONE_NEWNET!\n"
            "try:\n"
            "    d = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "    d.settimeout(0.3)\n"
            f"    d.connect(('127.0.0.1', {port}))\n"
            "    raise AssertionError('direct AF_INET bypass succeeded!')\n"
            "except OSError:\n"
            "    pass\n"
            "# 2. Allowed host+port succeeds.\n"
            f"r_ok = req(b'GET http://127.0.0.1:{port}/ok HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "assert b'200 OK' in r_ok and b'HELLO_FROM_UPSTREAM' in r_ok, r_ok\n"
            "# 3. Denied host blocked with 403.\n"
            "r_deny_h = req(b'GET http://evil.example.com/ HTTP/1.1\\r\\nHost: evil.example.com\\r\\n\\r\\n')\n"
            "assert b'403 Forbidden' in r_deny_h, r_deny_h\n"
            "# 4. Denied port blocked with 403.\n"
            "r_deny_p = req(b'GET http://127.0.0.1:22/ HTTP/1.1\\r\\nHost: 127.0.0.1:22\\r\\n\\r\\n')\n"
            "assert b'403 Forbidden' in r_deny_p, r_deny_p\n"
            "# 5. Host header mismatch blocked with 400.\n"
            f"r_mm = req(b'GET http://127.0.0.1:{port}/ HTTP/1.1\\r\\nHost: evil.example.com\\r\\n\\r\\n')\n"
            "assert b'400 Bad Request' in r_mm, r_mm\n"
            "# 6. Smuggling header (CL + TE) blocked with 400.\n"
            f"r_sm = req(b'GET http://127.0.0.1:{port}/ HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\nContent-Length: 0\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n')\n"
            "assert b'400 Bad Request' in r_sm, r_sm\n"
            "# 7. Oversized response truncated/stopped cleanly.\n"
            f"r_big = req(b'GET http://127.0.0.1:{port}/big HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "assert len(r_big) < 100000, f'response not capped: {len(r_big)}'\n"
            "pathlib.Path('/workspace/src/app.py').write_text('VALUE = 2\\n')\n"
        )
        proc = subprocess.run(
            [
                str(SAFEBOX_CLI), "wrap",
                "--repo", str(repo),
                "--base", "HEAD",
                "--policy", str(policy),
                "--evidence-dir", str(ev_dir),
                "--", REAL_PYTHON, "-c", agent_code,
            ],
            capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["egress"]["enabled"] is True
        assert data["egress"]["allowed_connections"] >= 2
        assert data["egress"]["denied_connections"] >= 4
        assert data["egress"]["audit_artifact"] == "logs/egress_audit.jsonl"

        audit_lines = (ev_dir / "logs" / "egress_audit.jsonl").read_text().strip().splitlines()
        events = [json.loads(line) for line in audit_lines]
        assert any(e["decision"] == "allow" for e in events)
        assert any(e["decision"] == "deny" and e["host"] == "evil.example.com" for e in events)
    finally:
        srv.shutdown()


def test_egress_blocks_private_loopback_ips_by_default(tmp_path: Path):
    srv, port = start_local_server()
    try:
        repo = make_repo(tmp_path / "repo")
        ev_dir = tmp_path / "evidence"
        # allow_private_ips=False (default!) must block loopback/internal IP targets.
        policy = tmp_path / "policy.json"
        policy.write_text(json.dumps({
            "schema_version": "1.0",
            "policy_id": "egress-no-private",
            "test_command_prefix": [REAL_PYTHON],
            "timeout_ms": 5000,
            "allow_network": False,
            "egress": {
                "enabled": True,
                "allowed_hosts": ["127.0.0.1"],
                "allowed_ports": [port],
                "allow_ip_literals": True,
                "allow_private_ips": False,
            },
        }))
        agent_code = (
            "import os, pathlib, socket\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.settimeout(3)\n"
            "s.connect(os.environ['SAFEBOX_EGRESS_SOCKET'])\n"
            f"s.sendall(b'GET http://127.0.0.1:{port}/ HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "resp = s.recv(4096)\n"
            "s.close()\n"
            "assert b'403 Forbidden' in resp, resp\n"
            "pathlib.Path('/workspace/src/app.py').write_text('VALUE = 2\\n')\n"
        )
        proc = subprocess.run(
            [
                str(SAFEBOX_CLI), "wrap",
                "--repo", str(repo),
                "--base", "HEAD",
                "--policy", str(policy),
                "--evidence-dir", str(ev_dir),
                "--", REAL_PYTHON, "-c", agent_code,
            ],
            capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
        audit = (ev_dir / "logs" / "egress_audit.jsonl").read_text()
        assert "prohibited IP range" in audit
    finally:
        srv.shutdown()


def test_egress_enforces_connection_limit_and_timeout(tmp_path: Path):
    srv, port = start_local_server()
    try:
        repo = make_repo(tmp_path / "repo")
        ev_dir = tmp_path / "evidence"
        policy = tmp_path / "policy.json"
        policy.write_text(json.dumps({
            "schema_version": "1.0",
            "policy_id": "egress-limits",
            "test_command_prefix": [REAL_PYTHON],
            "timeout_ms": 5000,
            "allow_network": False,
            "egress": {
                "enabled": True,
                "allowed_hosts": ["127.0.0.1"],
                "allowed_ports": [port],
                "allow_ip_literals": True,
                "allow_private_ips": True,
                "connect_timeout_ms": 500,
                "request_timeout_ms": 300,
                "max_connections": 2,
            },
        }))
        agent_code = (
            "import os, pathlib, socket\n"
            "sock_path = os.environ['SAFEBOX_EGRESS_SOCKET']\n"
            "def req(raw: bytes) -> bytes:\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(3)\n"
            "    s.connect(sock_path)\n"
            "    s.sendall(raw)\n"
            "    out = b''\n"
            "    while True:\n"
            "        d = s.recv(4096)\n"
            "        if not d: break\n"
            "        out += d\n"
            "    s.close()\n"
            "    return out\n"
            "# Conn 1: slow endpoint times out cleanly.\n"
            f"r1 = req(b'GET http://127.0.0.1:{port}/slow HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "assert b'HELLO_FROM_UPSTREAM' not in r1, r1\n"
            "# Conn 2: ok.\n"
            f"r2 = req(b'GET http://127.0.0.1:{port}/ok HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "assert b'200 OK' in r2, r2\n"
            "# Conn 3: exceeds max_connections=2 -> 429.\n"
            f"r3 = req(b'GET http://127.0.0.1:{port}/ok HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n\\r\\n')\n"
            "assert b'429' in r3, r3\n"
            "pathlib.Path('/workspace/src/app.py').write_text('VALUE = 2\\n')\n"
        )
        proc = subprocess.run(
            [
                str(SAFEBOX_CLI), "wrap",
                "--repo", str(repo),
                "--base", "HEAD",
                "--policy", str(policy),
                "--evidence-dir", str(ev_dir),
                "--", REAL_PYTHON, "-c", agent_code,
            ],
            capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
    finally:
        srv.shutdown()
