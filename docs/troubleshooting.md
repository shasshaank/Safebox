# Troubleshooting

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `clone(...): Function not implemented (errno=38)` | Outer container / CI / agent shell has a seccomp filter blocking nested `CLONE_NEW*` syscalls. | Run integration tests directly on the RHEL 9 host (or a self-hosted runner without nested-namespace seccomp blocks). SafeBox fails closed by design. |
| `cgroup_cpu_max: unsupported` | `cpu` cgroup v2 controller is not delegated rootlessly on this host (`DelegateControllers=memory pids`). | Normal on RHEL 9 default `user@1000.service`; rely on `cpu_seconds` (`RLIMIT_CPU`) and parent wall-clock timeout, or omit `require_cgroups: true`. |
| `promotion_conflict: target repository HEAD (...) does not match verified baseline` | Target repo moved forward after verification. | Re-run `safebox verify` against the new `HEAD` and review/approve again. |
| `promotion_conflict: target file modified since baseline verification` | An affected file has conflicting local edits. | Save/revert the conflicting local edit (unrelated files are preserved) and retry. |
| `EgressProxy` returns `403 Forbidden` | Hostname not in `allowed_hosts`, port not in `allowed_ports`, IP literal disallowed, or resolved IP is loopback/RFC1918/link-local. | Update `egress` allowlist in your trusted policy file and re-validate with `safebox policy validate`. |
| `EgressProxy` returns `429 Too Many Requests` | `max_connections` exceeded. | Raise `egress.max_connections` in policy or reduce agent concurrency. |
| `cannot find /usr/lib64/libasan.so.6.0.0` when building `-DSAFEBOX_ENABLE_SANITIZERS=ON` | Runtime sanitizer RPMs are not installed. | Install `libasan libubsan` on RHEL 9 (or run `.github/workflows/sanitizers.yml` on Ubuntu LTS). |
| `BinaryNotFoundError` from Python SDK | `safebox` binary not found in explicit arg, `SAFEBOX_BINARY`, `PATH`, or `./build/safebox`. | Build with `cmake -S runtime -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j` or set `SAFEBOX_BINARY`. |
