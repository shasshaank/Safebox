import json
import os
from pathlib import Path
import stat
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env)


def generate_ed25519_keypair(key_dir: Path, name: str = "safebox") -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / f"{name}-private.pem"
    pub = key_dir / f"{name}.pub"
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


def setup_repo_and_policy(tmp_path: Path, priv_key: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "app.py").write_text("def f(): return 42\n")
    # Candidate test tries to inspect signing key path — must NOT be accessible!
    (repo / "tests" / "test_app.py").write_text(
        "import os, sys; sys.path.insert(0, '/workspace')\n"
        "from src.app import f\n"
        f"assert not os.path.exists({str(priv_key)!r}), 'signing key leaked!'\n"
        "assert f() == 42\n"
    )
    git(repo, "init", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "baseline")
    (repo / "src" / "app.py").write_text("def f(): return 42  # updated\n")

    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "policy_id": "evidence-test-policy",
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


def verify_ev(ev_dir: Path, pub_key: Path | None = None) -> tuple[int, dict]:
    args = [str(SAFEBOX_CLI), "verify-evidence", str(ev_dir)]
    if pub_key is not None:
        args.extend(["--public-key", str(pub_key)])
    proc = subprocess.run(args, capture_output=True, text=True, timeout=15)
    return proc.returncode, json.loads(proc.stdout)


def test_signed_evidence_bundle_lifecycle_and_tamper_detection(tmp_path: Path):
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    _, wrong_pub = generate_ed25519_keypair(tmp_path / "wrong_keys", "other")
    repo, policy = setup_repo_and_policy(tmp_path, priv)
    ev_dir = tmp_path / "evidence"

    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--signing-key", str(priv),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
    summary = json.loads(proc.stdout)
    assert summary["signed"] is True
    assert summary["bundle_complete"] is True
    assert summary["run_status"] == "verified"

    # Restrictive permissions on evidence directory and manifest.
    assert stat.S_IMODE(ev_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((ev_dir / "manifest.json").stat().st_mode) == 0o400
    assert stat.S_IMODE((ev_dir / "manifest.sig").stat().st_mode) == 0o400

    # Private key material must never appear in any evidence file.
    priv_marker = priv.read_text().strip().splitlines()[1]
    for p in ev_dir.rglob("*"):
        if p.is_file():
            assert priv_marker not in p.read_text()

    # 1. Valid bundle + valid public key succeeds.
    rc, ver = verify_ev(ev_dir, pub)
    assert rc == 0
    assert ver["ok"] is True
    assert ver["manifest_valid"] is True
    assert ver["schema_supported"] is True
    assert ver["artifacts_valid"] is True
    assert ver["signature_status"] == "valid"

    # 2. Wrong public key rejected.
    rc_wrong, ver_wrong = verify_ev(ev_dir, wrong_pub)
    assert rc_wrong != 0
    assert ver_wrong["ok"] is False
    assert ver_wrong["signature_status"] == "invalid"

    # 3. Verify honest resource telemetry fields exist.
    res_json = json.loads((ev_dir / "resource_usage.json").read_text())["resources"][0]
    if not res_json["cgroup_delegated"]:
        assert res_json["memory_peak_bytes"] is None
        assert res_json["oom_killed"] is None
    else:
        assert isinstance(res_json["memory_peak_bytes"], int)

    # 4. Tampered artifact rejected.
    art = ev_dir / "test_results.json"
    orig_art = art.read_bytes()
    art.chmod(0o600)
    art.write_bytes(orig_art + b" ")
    rc_art, ver_art = verify_ev(ev_dir, pub)
    assert rc_art != 0
    assert ver_art["artifacts_valid"] is False
    art.write_bytes(orig_art)

    # 5. Missing artifact rejected.
    art.unlink()
    rc_miss, ver_miss = verify_ev(ev_dir, pub)
    assert rc_miss != 0
    assert ver_miss["artifacts_valid"] is False
    art.write_bytes(orig_art)

    # 6. Tampered manifest rejected (invalid signature).
    mf = ev_dir / "manifest.json"
    orig_mf = mf.read_bytes()
    mf.chmod(0o600)
    mf.write_bytes(orig_mf.replace(b'"verified"', b'"tampered"'))
    rc_mf, ver_mf = verify_ev(ev_dir, pub)
    assert rc_mf != 0
    assert ver_mf["signature_status"] == "invalid"

    # 7. Unsupported schema version rejected.
    mf_json = json.loads(orig_mf.decode())
    mf_json["schema_version"] = "99.0"
    mf.write_text(json.dumps(mf_json, indent=2) + "\n")
    rc_sv, ver_sv = verify_ev(ev_dir, pub)
    assert rc_sv != 0
    assert ver_sv["schema_supported"] is False

    # 8. Incomplete bundle rejected.
    mf_json["schema_version"] = "1.0"
    mf_json["bundle_complete"] = False
    mf.write_text(json.dumps(mf_json, indent=2) + "\n")
    rc_inc, ver_inc = verify_ev(ev_dir, pub)
    assert rc_inc != 0
    assert ver_inc["bundle_complete"] is False


def test_signing_failure_never_reports_signed(tmp_path: Path):
    priv, _ = generate_ed25519_keypair(tmp_path / "keys")
    repo, policy = setup_repo_and_policy(tmp_path, priv)
    ev_dir = tmp_path / "evidence"
    bad_key = tmp_path / "missing-private.pem"

    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--signing-key", str(bad_key),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["ok"] is False
    assert data["signed"] is False
    assert not (ev_dir / "manifest.sig").exists()


def test_invalid_signature_rejected(tmp_path: Path):
    priv, pub = generate_ed25519_keypair(tmp_path / "keys")
    repo, policy = setup_repo_and_policy(tmp_path, priv)
    ev_dir = tmp_path / "evidence"

    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "verify",
            "--repo", str(repo),
            "--base", "HEAD",
            "--policy", str(policy),
            "--evidence-dir", str(ev_dir),
            "--signing-key", str(priv),
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0
    sig = ev_dir / "manifest.sig"
    sig.chmod(0o600)
    sig.write_text("AAAA\n")
    rc, ver = verify_ev(ev_dir, pub)
    assert rc != 0
    assert ver["signature_status"] == "invalid"
