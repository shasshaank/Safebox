import json
import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFEBOX_CLI = REPO_ROOT / "build" / "safebox"
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")


def git(repo: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@e",
    })
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    ).stdout.strip()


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


def write_policy(path: Path, overrides: dict | None = None) -> Path:
    p = {
        "schema_version": "1.0",
        "policy_id": "adv-policy",
        "test_command_prefix": [REAL_PYTHON],
        "timeout_ms": 5000,
        "allow_network": False,
        "writable_workspace": False,
        "require_isolation": True,
        "enable_cgroups": True,
        "require_cgroups": False,
    }
    if overrides:
        p.update(overrides)
    path.write_text(json.dumps(p))
    return path


def test_evidence_rejects_duplicate_keys_nul_surrogates_and_symlink_substitution(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    (repo / "src" / "app.py").write_text("X = 2\n")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"
    p = subprocess.run(
        [str(SAFEBOX_CLI), "verify", "--repo", str(repo), "--base", "HEAD",
         "--policy", str(policy), "--evidence-dir", str(ev)],
        capture_output=True, text=True, timeout=30,
    )
    assert p.returncode == 0, p.stdout

    # 1. Symlinked evidence directory rejected.
    ev_link = tmp_path / "ev_link"
    ev_link.symlink_to(ev)
    v_link = subprocess.run([str(SAFEBOX_CLI), "verify-evidence", str(ev_link)],
                            capture_output=True, text=True, timeout=15)
    assert v_link.returncode != 0
    assert json.loads(v_link.stdout)["ok"] is False

    # 2. Duplicate JSON keys rejected.
    ev_dup = tmp_path / "ev_dup"
    ev_dup.mkdir(mode=0o700)
    (ev_dup / "manifest.json").write_text('{"schema_version": "1.0", "schema_version": "1.0"}\n')
    v_dup = subprocess.run([str(SAFEBOX_CLI), "verify-evidence", str(ev_dup)],
                           capture_output=True, text=True, timeout=15)
    assert v_dup.returncode != 0

    # 3. Embedded \u0000 and lone UTF-16 surrogates rejected.
    for bad_json in (
        '{"schema_version": "1.0\\u0000"}',
        '{"schema_version": "\\uD800"}',
    ):
        ev_bad = tmp_path / "ev_bad"
        ev_bad.mkdir(exist_ok=True, mode=0o700)
        (ev_bad / "manifest.json").write_text(bad_json)
        vr = subprocess.run([str(SAFEBOX_CLI), "verify-evidence", str(ev_bad)],
                            capture_output=True, text=True, timeout=15)
        assert vr.returncode != 0

    # 4. Symlink substitution of an artifact inside logs/ rejected.
    art = ev / "change_set.json"
    orig = art.read_bytes()
    art.chmod(0o600)
    art.unlink()
    art.symlink_to("/etc/hostname")
    v_sym = subprocess.run([str(SAFEBOX_CLI), "verify-evidence", str(ev)],
                           capture_output=True, text=True, timeout=15)
    assert v_sym.returncode != 0
    assert json.loads(v_sym.stdout)["artifacts_valid"] is False
    art.unlink()
    art.write_bytes(orig)


def test_promotion_refuses_escaping_symlink_and_parent_dir_symlink_swap(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")

    # 1. Agent creates escaping symlink -> promote MUST refuse!
    ev_esc = tmp_path / "ev_esc"
    p_wrap = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo), "--base", "HEAD",
            "--policy", str(policy), "--evidence-dir", str(ev_esc),
            "--", REAL_PYTHON, "-c",
            "import os, pathlib\n"
            "pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
            "os.symlink('../../etc/passwd', '/workspace/src/escape')\n",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert p_wrap.returncode == 0, p_wrap.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev_esc)], check=True, capture_output=True)
    p_prom = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev_esc), "--repo", str(repo)],
                            capture_output=True, text=True, timeout=15)
    assert p_prom.returncode != 0
    assert "escaping" in json.loads(p_prom.stdout)["error"].lower()

    # 2. Parent directory swapped to symlink before promote -> openat(O_NOFOLLOW) MUST refuse!
    repo2 = make_repo(tmp_path / "repo2")
    outside = tmp_path / "outside"
    outside.mkdir()
    ev_sw = tmp_path / "ev_sw"
    p_wrap2 = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo2), "--base", "HEAD",
            "--policy", str(policy), "--evidence-dir", str(ev_sw),
            "--", REAL_PYTHON, "-c",
            "import pathlib; pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert p_wrap2.returncode == 0, p_wrap2.stdout
    subprocess.run([str(SAFEBOX_CLI), "approve", str(ev_sw)], check=True, capture_output=True)
    # Replace repo2/src with symlink pointing outside repo!
    import shutil
    shutil.rmtree(repo2 / "src")
    (repo2 / "src").symlink_to(outside)
    p_prom2 = subprocess.run([str(SAFEBOX_CLI), "promote", str(ev_sw), "--repo", str(repo2)],
                             capture_output=True, text=True, timeout=15)
    assert p_prom2.returncode != 0
    assert not (outside / "app.py").exists()


def test_agent_cannot_escape_rootfs_or_bypass_seccomp_or_access_host_sys(tmp_path: Path):
    repo = make_repo(tmp_path / "repo")
    policy = write_policy(tmp_path / "policy.json")
    ev = tmp_path / "ev"
    probe = (
        "import ctypes, os, pathlib\n"
        "# 1. /.old_root detached, /sys absent, host /etc/shadow absent.\n"
        "assert not os.path.exists('/.old_root')\n"
        "assert not os.path.exists('/sys')\n"
        "assert not os.path.exists('/etc/shadow')\n"
        "# 2. Only minimal devices under /dev.\n"
        "assert set(os.listdir('/dev')).issubset({'null', 'zero', 'random', 'urandom'})\n"
        "# 3. Seccomp active and cannot be weakened; unshare blocked with EPERM.\n"
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
        "assert libc.prctl(21, 0, 0, 0, 0) == 2  # PR_GET_SECCOMP == SECCOMP_MODE_FILTER\n"
        "ctypes.set_errno(0)\n"
        "assert libc.unshare(0x10000000) == -1 and ctypes.get_errno() == 1  # EPERM\n"
        "pathlib.Path('/workspace/src/app.py').write_text('X = 2\\n')\n"
    )
    proc = subprocess.run(
        [
            str(SAFEBOX_CLI), "wrap",
            "--repo", str(repo), "--base", "HEAD",
            "--policy", str(policy), "--evidence-dir", str(ev),
            "--", REAL_PYTHON, "-c", probe,
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}, stderr={proc.stderr}"
