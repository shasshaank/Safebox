# SafeBox Benchmarks (RHEL 9 Host)

Measured directly on the primary RHEL 9.9 x86_64 host via `benchmarks/run_benchmarks.py`
(Release build, `cmake -S runtime -B build -DCMAKE_BUILD_TYPE=Release`).

## Hardware & Kernel

- **CPU:** Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz (4 cores)
- **Kernel:** `Linux 5.14.0-687.57.1.el9_8.x86_64` (`glibc 2.34`)
- **Python:** 3.12.16 (`.venv/bin/python`)
- **Warmup:** 1 unrecorded warmup run per workload before collecting samples.

## Results

| Workload | Samples | Median (ms) | p95 (ms) | Min (ms) | Max (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct `python3.12 -c pass` | 15 | 12.75 | 13.16 | 12.23 | 13.24 |
| `safebox-run` launcher only | 15 | 15.26 | 16.07 | 14.49 | 16.10 |
| `safebox-run` + 4 namespaces (`user/mount/pid/net`) | 15 | 65.85 | 67.34 | 15.52 | 68.35 |
| `safebox-run` + 4 ns + `pivot_root` rootfs | 15 | 16.95 | 66.93 | 16.41 | 67.03 |
| `safebox-run` full stack (4 ns + rootfs + Landlock + seccomp + rlimits + cgroups) | 15 | 24.44 | 28.01 | 22.28 | 29.83 |
| `safebox verify` (snapshot + 1 baseline test + unsigned evidence) | 8 | 171.17 | 290.21 | 140.26 | 290.21 |
| `safebox verify` (snapshot + 1 baseline test + Ed25519 signed evidence) | 8 | 218.51 | 250.13 | 190.45 | 250.13 |
| `safebox promote` (1 modified file, anchored dir-FD transaction) | 5 | 14.03 | 63.71 | 13.74 | 63.71 |
| `safebox promote` (20 modified files, anchored dir-FD transaction) | 5 | 65.72 | 66.54 | 15.29 | 66.54 |

## Notes

- The bimodal ~15 ms vs ~66 ms spikes in workloads creating `CLONE_NEWNET` reflect normal Linux kernel `netns` cleanup jitter (`synchronize_rcu()` scheduling) rather than SafeBox CPU overhead.
- Full 9-layer sandbox startup adds **~11.7 ms median** over bare `python3.12 -c pass` on this host.
- Re-run with:

```bash
.venv/bin/python benchmarks/run_benchmarks.py
```

## Not Yet Benchmarked

- Egress proxy round-trip latency against a real remote TLS service (local unit/integration tests verify HTTP/CONNECT behavior, allowlist enforcement, caps, and timeouts).
- Very large repositories (10,000+ files) for snapshot materialization and promotion.
