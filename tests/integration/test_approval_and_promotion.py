import json
import os
from pathlib import Path
import shutil
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    )
    return res.stdout.strip()


def generate_ed25519_keypair(key_dir: Path) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / "private.pem"
    pub = key_dir / "public.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True, capture_output=True,
    )
    priv.chmod(0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True, capture_output=True,
    )
    return priv, pub


def make_repo_and_policy(tmp_path: Path, name: str = "repo") -> tuple[Path, Path]:
    repo = tmp_path / name
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "tests" / "test_calc.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.calc import add\n"
        "assert add(2, 3) == 5\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")

    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "policy_id": "approval-policy-v1",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
        "allow_network": False,
        "writable_workspace": False,
        "require_isolation": True,
        "enable_cgroups": True,
        "require_cgroups": False,
        "memory_bytes": 128 * 1024 * 1024,
        "cpu_seconds": 5,
        "max_pids": 32,
        "max_open_files": 64,
        "max_core_bytes": 0,
    }))
    return repo, policy


def test_full_wrap_review_approve_promote_preserves_unrelated_changes(tmp_path: Path):
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    repo, policy = make_repo_and_policy(tmp_path)
    ev_dir = tmp_path / "evidence"

    # Unrelated user edit in repo must survive promotion untouched.
    unrelated = repo / "NOTES.md"
    unrelated.write_text("keep my local notes\n")

    agent_code = (
        "import pathlib\n"
        "pathlib.Path('/workspace/src/calc.py').write_text('def add(a, b):\\n    return int(a) + int(b)\\n')\n"
        "pathlib.Path('/workspace/src/helper.py').write_text('HELP = 1\\n')\n"
    )
    p_wrap = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--signing-key", str(priv),
            "--", REAL_PYTHON, "-c", agent_code,
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert p_wrap.returncode == 0, f"stdout={p_wrap.stdout}, stderr={p_wrap.stderr}"
    wrap_data = json.loads(p_wrap.stdout)
    assert wrap_data["lifecycle_state"] == "awaiting_approval"

    # Promote without explicit approval MUST fail.
    p_no_app = subprocess.run(
        [
            str(SAFEBOX_CLI), "promote", str(ev_dir),
            "--repo", str(repo),
            "--public-key", str(pub),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_no_app.returncode != 0
    assert json.loads(p_no_app.stdout)["failure_state"] == "approval_rejected"
    assert "return a + b" in (repo / "src" / "calc.py").read_text()

    # Review works in both text and JSON formats.
    p_rev = subprocess.run(
        [str(SAFEBOX_CLI), "review", str(ev_dir), "--public-key", str(pub)],
        capture_output=True, text=True, timeout=15,
    )
    assert p_rev.returncode == 0
    assert "independent baseline passed: 1" in p_rev.stdout
    assert "signature=valid" in p_rev.stdout
    assert "not yet approved" in p_rev.stdout

    # Explicit human approval succeeds.
    p_app = subprocess.run(
        [
            str(SAFEBOX_CLI), "approve", str(ev_dir),
            "--public-key", str(pub),
            "--require-signature",
            "--approver", "alice",
            "--note", "LGTM",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_app.returncode == 0, f"stdout={p_app.stdout}, stderr={p_app.stderr}"
    app_data = json.loads(p_app.stdout)
    assert app_data["signature_verified"] is True
    assert app_data["candidate_id"] == wrap_data["candidate_id"]

    # Promote applies candidate changes and preserves unrelated user edits.
    p_prom = subprocess.run(
        [
            str(SAFEBOX_CLI), "promote", str(ev_dir),
            "--repo", str(repo),
            "--public-key", str(pub),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_prom.returncode == 0, f"stdout={p_prom.stdout}, stderr={p_prom.stderr}"
    prom_data = json.loads(p_prom.stdout)
    assert prom_data["ok"] is True
    assert prom_data["applied_changes"] == 2
    assert "return int(a) + int(b)" in (repo / "src" / "calc.py").read_text()
    assert (repo / "src" / "helper.py").read_text() == "HELP = 1\n"
    assert unrelated.read_text() == "keep my local notes\n"

    state = json.loads((ev_dir / "lifecycle_state.json").read_text())
    assert state["current_state"] == "promoted"


def test_unsigned_and_tampered_evidence_rejected_for_approval_and_reuse(tmp_path: Path):
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    repo, policy = make_repo_and_policy(tmp_path)

    # Candidate A (unsigned).
    ev_unsigned = tmp_path / "ev_unsigned"
    subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_unsigned),
            "--", REAL_PYTHON, "-c",
            "import pathlib; pathlib.Path('/workspace/src/calc.py').write_text('def add(a,b): return a+b+0\\n')",
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    p_req = subprocess.run(
        [
            str(SAFEBOX_CLI), "approve", str(ev_unsigned),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_req.returncode != 0
    assert json.loads(p_req.stdout)["ok"] is False

    # Candidate A (signed & approved).
    ev_a = tmp_path / "ev_a"
    subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_a),
            "--signing-key", str(priv),
            "--", REAL_PYTHON, "-c",
            "import pathlib; pathlib.Path('/workspace/src/calc.py').write_text('def add(a,b): return a+b+0\\n')",
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    subprocess.run(
        [
            str(SAFEBOX_CLI), "approve", str(ev_a),
            "--public-key", str(pub),
            "--require-signature",
        ],
        check=True, capture_output=True, text=True, timeout=15,
    )

    # Candidate B (different change) — attempting to reuse Candidate A's approval MUST fail.
    ev_b = tmp_path / "ev_b"
    subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_b),
            "--signing-key", str(priv),
            "--", REAL_PYTHON, "-c",
            "import pathlib; pathlib.Path('/workspace/src/calc.py').write_text('def add(a,b): return (a+b)\\n')",
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    shutil.copyfile(ev_a / "approval.json", ev_b / "approval.json")
    p_reuse = subprocess.run(
        [
            str(SAFEBOX_CLI), "promote", str(ev_b),
            "--repo", str(repo),
            "--public-key", str(pub),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_reuse.returncode != 0
    assert json.loads(p_reuse.stdout)["failure_state"] == "approval_rejected"

    # Modifying evidence after approval invalidates promotion.
    mf = ev_a / "manifest.json"
    mf.chmod(0o600)
    mf.write_text(mf.read_text() + " ")
    p_tamper = subprocess.run(
        [
            str(SAFEBOX_CLI), "promote", str(ev_a),
            "--repo", str(repo),
            "--public-key", str(pub),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_tamper.returncode != 0
    assert json.loads(p_tamper.stdout)["failure_state"] == "evidence_integrity_failure"


def test_promotion_refuses_on_repo_drift_and_rolls_back_on_partial_failure(tmp_path: Path):
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    repo, policy = make_repo_and_policy(tmp_path)
    ev_dir = tmp_path / "evidence"

    # Candidate modifies src/calc.py and creates sub/new_file.py.
    agent_code = (
        "import pathlib\n"
        "pathlib.Path('/workspace/src/calc.py').write_text('def add(a, b):\\n    return a + b + 0\\n')\n"
        "pathlib.Path('/workspace/sub').mkdir()\n"
        "pathlib.Path('/workspace/sub/new_file.py').write_text('OK = True\\n')\n"
    )
    subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--signing-key", str(priv),
            "--", REAL_PYTHON, "-c", agent_code,
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    subprocess.run(
        [
            str(SAFEBOX_CLI), "approve", str(ev_dir),
            "--public-key", str(pub),
            "--require-signature",
        ],
        check=True, capture_output=True, text=True, timeout=15,
    )

    # 1. Local edit to affected file causes promotion_conflict.
    orig_calc = (repo / "src" / "calc.py").read_text()
    (repo / "src" / "calc.py").write_text("# local user edit\ndef add(a, b): return a + b\n")
    p_conflict = subprocess.run(
        [
            str(SAFEBOX_CLI), "promote", str(ev_dir),
            "--repo", str(repo),
            "--public-key", str(pub),
            "--require-signature",
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert p_conflict.returncode != 0
    assert json.loads(p_conflict.stdout)["failure_state"] == "promotion_conflict"
    assert "# local user edit" in (repo / "src" / "calc.py").read_text()

    # 2. Restore calc.py and make repo/sub a read-only directory (0555) so
    # conflict/backup checks see sub/new_file.py as absent, src/calc.py is
    # replaced atomically, and creating sub/new_file.py fails with EACCES ->
    # triggering full rollback of src/calc.py!
    (repo / "src" / "calc.py").write_text(orig_calc)
    state_p = ev_dir / "lifecycle_state.json"
    st = json.loads(state_p.read_text())
    st["failure_state"] = "none"
    state_p.write_text(json.dumps(st, indent=2) + "\n")

    ro_sub = repo / "sub"
    ro_sub.mkdir()
    ro_sub.chmod(0o555)
    try:
        p_rb = subprocess.run(
            [
                str(SAFEBOX_CLI), "promote", str(ev_dir),
                "--repo", str(repo),
                "--public-key", str(pub),
                "--require-signature",
            ],
            capture_output=True, text=True, timeout=15,
        )
        assert p_rb.returncode != 0
        rb_data = json.loads(p_rb.stdout)
        assert rb_data["failure_state"] == "promotion_failure"
        assert rb_data["rolled_back"] is True
        assert (repo / "src" / "calc.py").read_text() == orig_calc
        assert not (ro_sub / "new_file.py").exists()
    finally:
        ro_sub.chmod(0o755)


def test_failed_verification_cannot_be_approved(tmp_path: Path):
    repo, policy = make_repo_and_policy(tmp_path)
    ev_dir = tmp_path / "evidence"
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a - b\n")
    p_ver = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert p_ver.returncode == 1
    p_app = subprocess.run(
        [str(SAFEBOX_CLI), "approve", str(ev_dir)],
        capture_output=True, text=True, timeout=15,
    )
    assert p_app.returncode != 0
    assert json.loads(p_app.stdout)["ok"] is False
