#!/usr/bin/env python3
"""Repeatable SafeBox benchmark suite (run directly on the target RHEL 9 host)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
SAFEBOX_RUN = str(REPO_ROOT / "build" / "safebox-run")
SAFEBOX_CLI = str(REPO_ROOT / "build" / "safebox")
REAL_PYTHON = os.path.realpath("/usr/bin/python3.12")
SAMPLES = 15


def measure(label: str, fn, samples: int = SAMPLES) -> dict:
    # 1 warmup run (not recorded) to distinguish warm cache behavior.
    fn()
    times_ms: list[float] = []
    for _ in range(samples):
        t0 = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    times_ms.sort()
    p95_idx = min(len(times_ms) - 1, int(round(0.95 * (len(times_ms) - 1))))
    return {
        "workload": label,
        "samples": samples,
        "median_ms": round(statistics.median(times_ms), 2),
        "p95_ms": round(times_ms[p95_idx], 2),
        "min_ms": round(times_ms[0], 2),
        "max_ms": round(times_ms[-1], 2),
    }


def run_ok(args: list[str]) -> None:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"Benchmark command failed rc={proc.returncode}: {args}\n{proc.stdout}\n{proc.stderr}")


def make_git_repo(root: Path, file_count: int = 1) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    for i in range(file_count):
        (root / "src" / f"m{i}.py").write_text(f"V{i} = 1\n")
    (root / "tests" / "test_app.py").write_text(
        "import sys; sys.path.insert(0, '/workspace')\n"
        "from src.m0 import V0\n"
        "assert V0 == 2\n"
    )
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Bench", "GIT_AUTHOR_EMAIL": "bench@example.com",
        "GIT_COMMITTER_NAME": "Bench", "GIT_COMMITTER_EMAIL": "bench@example.com",
    })
    for cmd in (["init", "-b", "main"], ["add", "."], ["commit", "-m", "base"]):
        subprocess.run(["git", "-C", str(root), *cmd], check=True, env=env, capture_output=True)


def main() -> int:
    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="safebox-bench-") as td:
        tmp = Path(td)
        ws = tmp / "ws"
        ws.mkdir()

        # 1. Direct Python baseline vs safebox-run incremental layers.
        results.append(measure(
            "Direct python3.12 -c pass",
            lambda: run_ok([REAL_PYTHON, "-c", "pass"]),
        ))
        results.append(measure(
            "safebox-run launcher only",
            lambda: run_ok([SAFEBOX_RUN, "--", REAL_PYTHON, "-c", "pass"]),
        ))
        results.append(measure(
            "safebox-run + 4 namespaces (user/mount/pid/net)",
            lambda: run_ok([
                SAFEBOX_RUN, "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
                "--", REAL_PYTHON, "-c", "pass",
            ]),
        ))
        results.append(measure(
            "safebox-run + 4 ns + pivot_root rootfs",
            lambda: run_ok([
                SAFEBOX_RUN, "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
                "--rootfs", "--rootfs-bind-rx", "/usr:/usr",
                "--rootfs-bind-ro", "/etc/ld.so.cache:/etc/ld.so.cache",
                "--rootfs-bind-rw", f"{ws}:/workspace",
                "--rootfs-symlink", "/bin:usr/bin",
                "--rootfs-symlink", "/lib:usr/lib",
                "--rootfs-symlink", "/lib64:usr/lib64",
                "--cwd", "/workspace",
                "--", REAL_PYTHON, "-c", "pass",
            ]),
        ))
        results.append(measure(
            "safebox-run full stack (4 ns + rootfs + Landlock + seccomp + rlimits + cgroups)",
            lambda: run_ok([
                SAFEBOX_RUN, "--user-ns", "--mount-ns", "--pid-ns", "--net-ns",
                "--rootfs", "--rootfs-bind-rx", "/usr:/usr",
                "--rootfs-bind-ro", "/etc/ld.so.cache:/etc/ld.so.cache",
                "--rootfs-bind-rw", f"{ws}:/workspace",
                "--rootfs-symlink", "/bin:usr/bin",
                "--rootfs-symlink", "/lib:usr/lib",
                "--rootfs-symlink", "/lib64:usr/lib64",
                "--cwd", "/workspace",
                "--landlock", "--landlock-rx", "/usr", "--landlock-ro", "/etc/ld.so.cache",
                "--landlock-rw", "/dev", "--landlock-ro", "/proc",
                "--landlock-rw", "/tmp", "--landlock-rw", "/workspace",
                "--seccomp", "--cgroups", "--rlimits", "--memory-bytes", str(128 * 1024 * 1024),
                "--max-pids", "32", "--max-open-files", "64", "--max-core-bytes", "0",
                "--", REAL_PYTHON, "-c", "pass",
            ]),
        ))

        # 2. Snapshot + verify + evidence (unsigned vs Ed25519 signed).
        repo1 = tmp / "repo1"
        make_git_repo(repo1, 1)
        (repo1 / "src" / "m0.py").write_text("V0 = 2\n")
        policy = tmp / "policy.json"
        policy.write_text(json.dumps({
            "schema_version": "1.0",
            "policy_id": "bench-policy",
            "test_command_prefix": [REAL_PYTHON],
            "timeout_ms": 5000,
        }))
        priv = tmp / "priv.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
        priv.chmod(0o600)

        counter = [0]

        def bench_verify(signed: bool):
            counter[0] += 1
            ev = tmp / f"ev_{counter[0]}"
            cmd = [SAFEBOX_CLI, "verify", "--repo", str(repo1), "--base", "HEAD",
                   "--policy", str(policy), "--evidence-dir", str(ev)]
            if signed:
                cmd.extend(["--signing-key", str(priv)])
            run_ok(cmd)

        results.append(measure("safebox verify (snapshot + 1 baseline test + unsigned evidence)", lambda: bench_verify(False), samples=8))
        results.append(measure("safebox verify (snapshot + 1 baseline test + Ed25519 signed evidence)", lambda: bench_verify(True), samples=8))

        # 3. Promotion time (1 file vs 20 files).
        def bench_promote(n_files: int) -> None:
            counter[0] += 1
            r = tmp / f"prom_repo_{counter[0]}"
            make_git_repo(r, n_files)
            for i in range(n_files):
                (r / "src" / f"m{i}.py").write_text(f"V{i} = 2\n")
            ev = tmp / f"prom_ev_{counter[0]}"
            run_ok([SAFEBOX_CLI, "verify", "--repo", str(r), "--base", "HEAD",
                    "--policy", str(policy), "--evidence-dir", str(ev)])
            run_ok([SAFEBOX_CLI, "approve", str(ev), "--approver", "bench"])
            # Reset files back to baseline before timing promote only.
            for i in range(n_files):
                (r / "src" / f"m{i}.py").write_text(f"V{i} = 1\n")
            t0 = time.perf_counter()
            run_ok([SAFEBOX_CLI, "promote", str(ev), "--repo", str(r)])
            return (time.perf_counter() - t0) * 1000.0

        for n in (1, 20):
            ts = sorted(bench_promote(n) for _ in range(5))
            results.append({
                "workload": f"safebox promote ({n} modified file{'s' if n != 1 else ''}, anchored dir-FD transaction)",
                "samples": 5,
                "median_ms": round(statistics.median(ts), 2),
                "p95_ms": round(ts[-1], 2),
                "min_ms": round(ts[0], 2),
                "max_ms": round(ts[-1], 2),
            })

    report = {
        "host": {
            "platform": platform.platform(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpus": os.cpu_count(),
        },
        "benchmarks": results,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
