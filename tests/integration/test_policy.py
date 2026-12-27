import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def run_cli(*args: str):
    return subprocess.run(
        [str(SAFEBOX_CLI), *args],
        capture_output=True, text=True, timeout=15,
    )


def test_policy_defaults_and_all_templates_validate_cleanly(tmp_path: Path):
    p_def = run_cli("policy", "defaults")
    assert p_def.returncode == 0
    defaults = json.loads(p_def.stdout)
    assert defaults["schema_version"] == "1.0"
    assert defaults["allow_network"] is False
    assert defaults["egress"]["enabled"] is False
    assert defaults["require_isolation"] is True

    for name in ("strict-offline", "local-development", "remote-agent", "test-verification"):
        p_tmpl = run_cli("policy", "template", name)
        assert p_tmpl.returncode == 0, f"{name}: {p_tmpl.stderr}"
        tfile = tmp_path / f"{name}.json"
        tfile.write_text(p_tmpl.stdout)
        p_val = run_cli("policy", "validate", str(tfile))
        assert p_val.returncode == 0, f"{name}: {p_val.stdout} {p_val.stderr}"
        vdata = json.loads(p_val.stdout)
        assert vdata["ok"] is True
        assert vdata["schema_version"] == "1.0"
        assert len(vdata["policy_sha256"]) == 64
        assert vdata["migrated_from_legacy"] is False

    # Unknown template rejected.
    assert run_cli("policy", "template", "nonexistent").returncode == 2


def test_policy_deterministic_id_ignores_key_order_and_host_case(tmp_path: Path):
    p1 = tmp_path / "p1.json"
    p2 = tmp_path / "p2.json"
    p1.write_text(json.dumps({
        "schema_version": "1.0",
        "policy_id": "demo",
        "timeout_ms": 5000,
        "egress": {
            "enabled": True,
            "allowed_hosts": ["API.Example.COM", "b.example.org"],
            "allowed_ports": [443, 8443],
        },
    }))
    p2.write_text(json.dumps({
        "egress": {
            "allowed_ports": [8443, 443],
            "allowed_hosts": ["b.example.org", "api.example.com"],
            "enabled": True,
        },
        "timeout_ms": 5000,
        "policy_id": "demo",
        "schema_version": "1.0",
    }))
    id1 = run_cli("policy", "id", str(p1))
    id2 = run_cli("policy", "id", str(p2))
    assert id1.returncode == 0 and id2.returncode == 0
    assert id1.stdout.strip() == id2.stdout.strip()
    assert len(id1.stdout.strip()) == 64


def test_policy_rejects_unknown_fields_bad_types_ranges_and_conflicts(tmp_path: Path):
    cases = [
        ("unknown_top", {"schema_version": "1.0", "bypass_sandbox": True}, "$.bypass_sandbox"),
        ("bad_schema", {"schema_version": "99.0"}, "$.schema_version"),
        ("bad_timeout", {"schema_version": "1.0", "timeout_ms": 0}, "$.timeout_ms"),
        ("conflict_cgroup", {"schema_version": "1.0", "enable_cgroups": False, "require_cgroups": True}, "$.require_cgroups"),
        ("conflict_net_egress", {
            "schema_version": "1.0",
            "allow_network": True,
            "egress": {"enabled": True, "allowed_hosts": ["api.example.com"]},
        }, "$.egress.enabled"),
        ("empty_egress_hosts", {
            "schema_version": "1.0",
            "egress": {"enabled": True, "allowed_hosts": []},
        }, "$.egress.allowed_hosts"),
        ("bad_wildcard", {
            "schema_version": "1.0",
            "egress": {"enabled": True, "allowed_hosts": ["*.com"]},
        }, "$.egress.allowed_hosts[0]"),
        ("ip_literal_default_denied", {
            "schema_version": "1.0",
            "egress": {"enabled": True, "allowed_hosts": ["127.0.0.1"]},
        }, "$.egress.allowed_hosts[0]"),
        ("bad_mount_dest", {
            "schema_version": "1.0",
            "extra_ro_mounts": [{"source": "/usr", "destination": "/.old_root"}],
        }, "$.extra_ro_mounts[0].destination"),
    ]
    for name, payload, expected_path in cases:
        f = tmp_path / f"{name}.json"
        f.write_text(json.dumps(payload))
        p = run_cli("policy", "validate", str(f))
        assert p.returncode == 1, f"{name}: expected rc=1, got {p.returncode}, out={p.stdout}"
        data = json.loads(p.stdout)
        assert data["ok"] is False
        assert any(expected_path in e for e in data["errors"]), f"{name}: errors={data['errors']}"


def test_legacy_unversioned_policy_migrates_with_warning(tmp_path: Path):
    f = tmp_path / "legacy.json"
    f.write_text(json.dumps({"policy_id": "legacy-v0", "timeout_ms": 5000}))
    p = run_cli("policy", "validate", str(f))
    assert p.returncode == 0
    data = json.loads(p.stdout)
    assert data["ok"] is True
    assert data["migrated_from_legacy"] is True
    assert data["schema_version"] == "1.0"
    assert any("migrated legacy" in w for w in data["warnings"])


def test_policy_sha256_bound_in_manifest_approval_and_promotion(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "app.py").write_text("X = 1\n")
    (repo / "tests" / "test_app.py").write_text("import sys; sys.path.insert(0, '/workspace')\nimport src.app\nassert src.app.X == 2\n")
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e",
    })
    for cmd in (["init", "-b", "main"], ["add", "."], ["commit", "-m", "base"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True, env=env, capture_output=True)
    (repo / "src" / "app.py").write_text("X = 2\n")

    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({
        "schema_version": "1.0",
        "policy_id": "bound-policy",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
    }))
    expected_sha = run_cli("policy", "id", str(pol)).stdout.strip()
    ev = tmp_path / "evidence"
    pv = run_cli("verify", "--repo", str(repo), "--base", "HEAD", "--policy", str(pol), "--evidence-dir", str(ev))
    assert pv.returncode == 0, f"{pv.stdout} {pv.stderr}"
    manifest = json.loads((ev / "manifest.json").read_text())
    assert manifest["policy_sha256"] == expected_sha
    assert manifest["policy_schema_version"] == "1.0"

    pa = run_cli("approve", str(ev), "--approver", "bob")
    assert pa.returncode == 0
    approval = json.loads((ev / "approval.json").read_text())
    assert approval["policy_sha256"] == expected_sha

    # Tampering policy_sha256 in approval must block promotion!
    (ev / "approval.json").chmod(0o600)
    approval["policy_sha256"] = "0" * 64
    (ev / "approval.json").write_text(json.dumps(approval, indent=2) + "\n")
    pp = run_cli("promote", str(ev), "--repo", str(repo))
    assert pp.returncode != 0
    assert json.loads(pp.stdout)["failure_state"] == "approval_rejected"
