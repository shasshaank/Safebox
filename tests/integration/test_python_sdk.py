import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "python"))

from safebox import (  # noqa: E402
    BinaryNotFoundError,
    ExecutionError,
    InvalidConfigError,
    LocalEgressBridge,
    SafeBox,
    SafeBoxTimeoutError,
)

SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e",
    })
    subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)


def make_repo(path: Path) -> Path:
    (path / "src").mkdir(parents=True)
    (path / "tests").mkdir()
    (path / "src" / "app.py").write_text("X = 1\n")
    (path / "tests" / "test_app.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.app import X\n"
        "assert X == 2\n"
    )
    git(path, "init", "-b", "main")
    git(path, "add", ".")
    git(path, "commit", "-m", "base")
    return path


def test_python_sdk_error_handling_and_redaction(tmp_path: Path):
    with pytest.raises(BinaryNotFoundError):
        SafeBox(binary=tmp_path / "does-not-exist")
    with pytest.raises(InvalidConfigError):
        SafeBox(binary=SAFEBOX_CLI, default_timeout=0)

    sb = SafeBox(binary=SAFEBOX_CLI)
    with pytest.raises(InvalidConfigError):
        sb.wrap(tmp_path, tmp_path / "p.json", tmp_path / "e", [])

    # Signing-key path must be redacted in errors if subprocess fails/times out.
    secret_key = tmp_path / "super-secret-ed25519.pem"
    secret_key.write_text("NOT_A_KEY")
    repo = make_repo(tmp_path / "repo")
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({
        "schema_version": "1.0",
        "policy_id": "py-test",
        "test_command_prefix": [REAL_PYTHON],
    }))
    vr = sb.verify(repo, pol, tmp_path / "ev", signing_key=secret_key)
    assert not vr.ok
    assert str(secret_key) not in vr.error

    # Timeout raises SafeBoxTimeoutError.
    with pytest.raises(SafeBoxTimeoutError):
        sb.wrap(repo, pol, tmp_path / "ev_to", [REAL_PYTHON, "-c", "import time; time.sleep(5)"], timeout=0.05)

    # Policy helpers work cleanly.
    defaults = sb.policy_defaults()
    assert defaults["schema_version"] == "1.0"
    assert sb.validate_policy(pol).ok is True
    assert len(sb.policy_id(pol)) == 64
    tmpl = sb.policy_template("strict-offline")
    assert tmpl["egress"]["enabled"] is False

    # Fake binary returning invalid JSON raises ExecutionError.
    bad_bin = tmp_path / "bad_safebox"
    bad_bin.write_text("#!/bin/sh\necho 'NOT JSON'\n")
    bad_bin.chmod(0o755)
    with pytest.raises(ExecutionError):
        SafeBox(binary=bad_bin).verify_evidence(tmp_path)


def test_python_sdk_full_lifecycle_never_auto_approves(tmp_path: Path):
    sb = SafeBox(binary=SAFEBOX_CLI)
    repo = make_repo(tmp_path / "repo")
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({
        "schema_version": "1.0",
        "policy_id": "py-lifecycle",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
    }))
    ev = tmp_path / "ev"

    # Analyze
    an = sb.analyze(repo, base="HEAD")
    assert an.ok and an.changes_count == 0

    # Wrap
    wr = sb.wrap(
        repo, pol, ev,
        [REAL_PYTHON, "-c", "import pathlib; pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')"],
    )
    assert wr.ok and wr.status == "verified"
    assert wr.lifecycle_state == "awaiting_approval"

    # Review shows NOT approved (no auto-approval).
    rev = sb.review(ev)
    assert rev.ok and rev.evidence_valid and not rev.approved

    # Verify-evidence
    ve = sb.verify_evidence(ev)
    assert ve.ok and ve.artifacts_valid

    # Promote without approve fails cleanly.
    p_un = sb.promote(ev, repo)
    assert not p_un.ok and p_un.failure_state == "approval_rejected"

    # Explicit approve then promote succeeds.
    ap = sb.approve(ev, approver="carol", note="verified via SDK")
    assert ap.ok
    pr = sb.promote(ev, repo)
    assert pr.ok and pr.applied_changes == 1
    assert (repo / "src" / "app.py").read_text() == "X = 2\n"


def test_local_egress_bridge_supports_http_and_connect_and_enforces_termination(tmp_path: Path):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"BRIDGE_OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A002
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    up_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    # Create a fake trusted AF_UNIX proxy implementing HTTP + CONNECT allowlist check.
    sock_path = str(tmp_path / "egress.sock")
    unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix_srv.bind(sock_path)
    unix_srv.listen(8)
    unix_srv.settimeout(0.1)
    stop_ev = threading.Event()

    def serve_unix():
        while not stop_ev.is_set():
            try:
                c, _ = unix_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            raw = c.recv(4096)
            if b"CONNECT allowed.local:" in raw:
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            elif b"http://127.0.0.1:" in raw:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nBRIDGE_OK")
            else:
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nDENIED")
            c.close()

    ut = threading.Thread(target=serve_unix, daemon=True)
    ut.start()

    try:
        with LocalEgressBridge(sock_path, timeout=2.0) as bridge:
            env = bridge.proxy_env()
            assert env["HTTP_PROXY"] == bridge.proxy_url
            assert env["HTTPS_PROXY"] == bridge.proxy_url

            # 1. HTTP proxy request
            s1 = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            s1.sendall(f"GET http://127.0.0.1:{up_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode())
            assert b"BRIDGE_OK" in s1.recv(4096)
            s1.close()

            # 2. HTTPS CONNECT tunnel handshake
            s2 = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            s2.sendall(b"CONNECT allowed.local:443 HTTP/1.1\r\nHost: allowed.local:443\r\n\r\n")
            assert b"200 Connection Established" in s2.recv(4096)
            s2.close()

            # 3. Denied destination passes through proxy policy
            s3 = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            s3.sendall(b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            assert b"403 Forbidden" in s3.recv(4096)
            s3.close()
    finally:
        stop_ev.set()
        unix_srv.close()
        srv.shutdown()
        ut.join(timeout=2)
