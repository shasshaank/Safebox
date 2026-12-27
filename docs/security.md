# SafeBox Security Architecture, Egress & Policy Reference

> SafeBox provides defense-in-depth **OS-level process isolation** on Linux (not VM-level isolation).
> It does not claim immunity against Linux kernel vulnerabilities.

## 1. Trust Boundaries

Trusted (outside the candidate sandbox):
- `safebox` / `safebox-run` controller binary
- Original Git repository and baseline commits
- Policy JSON files (`policy_sha256` bound into evidence & approvals)
- Evidence directories (`0700` dir, `0400` finalized artifacts), Ed25519 private signing keys, `approval.json`
- Host-side `EgressProxy` (when enabled) and its JSONL audit log (`logs/egress_audit.jsonl`)

Untrusted (inside the candidate sandbox):
- Wrapped AI coding agent executables and their descendants
- Candidate workspace (`/workspace`, isolated copy without `.git/`)
- Candidate-authored or candidate-modified tests (labelled `independent: false`)

## 2. Isolation Stack (Applied in Order)

1. `CLONE_NEWUSER` — rootless UID/GID mapping (`setgroups=deny`)
2. `CLONE_NEWNS` — recursively private mount namespace (`MS_REC | MS_PRIVATE`)
3. `CLONE_NEWPID` — dedicated PID namespace (candidate runs as PID 1)
4. `CLONE_NEWNET` — isolated network namespace (loopback stays **DOWN**, zero host routes/interfaces)
5. `cgroups v2` (`memory.max`, `memory.swap.max`, `pids.max`, `cgroup.kill`) + POSIX `rlimits`
6. Controlled `pivot_root(2)` rootfs — bounded `tmpfs`, explicit RO runtime mounts, minimal `/dev` (`null`, `zero`, `random`, `urandom`), fresh PID-namespace `/proc`, detached `/.old_root`
7. Landlock ABI-aware filesystem restrictions (runtime ABI 6 on RHEL 9)
8. `PR_SET_NO_NEW_PRIVS` + classic BPF seccomp allowlist (x86_64 check, x32 kill, `clone3` → `ENOSYS`, `clone(CLONE_NEW*)` → `EPERM`, `prctl` allowlist)

## 3. Controlled Network Egress (`AF_UNIX` Proxy)

- **Deny-by-default**: `allow_network: false`, `egress.enabled: false`.
- **Architecture**: When `egress.enabled: true` in `safebox wrap`:
  - The trusted host-side `EgressProxy` binds a private `AF_UNIX` `SOCK_STREAM` socket (`0600` in `0700` temp dir).
  - The socket is bind-mounted into the isolated rootfs at `/run/safebox/egress.sock` and exposed via `SAFEBOX_EGRESS_SOCKET`.
  - The candidate stays inside `CLONE_NEWNET` with loopback **DOWN**, so direct `AF_INET`/`AF_INET6` connections fail with `ENETUNREACH` — proxy bypass over IP networking is impossible inside the kernel.
- **Controls enforced by the proxy**:
  - Explicit hostname allowlist (`exact` or strict `*.domain.tld`; raw IP literals rejected unless `allow_ip_literals: true`).
  - Explicit destination port allowlist (`1..65535`).
  - DNS resolution strictly inside the trusted host proxy (`getaddrinfo`).
  - Every resolved IP checked against prohibited ranges (`0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.168/16`, `198.18/15`, `224+/4`, `::`, `::1`, `::ffff:*`, `fc00::/7`, `fe80::/10`, `ff00::/8`) unless `allow_private_ips: true`.
  - Direct `connect()` to the validated `sockaddr` (eliminates DNS rebinding TOCTOU).
  - Rejects `Host` header mismatches, `Content-Length` + `Transfer-Encoding` smuggling, and non-HTTP/non-`CONNECT` protocols.
  - Enforces `connect_timeout_ms`, `request_timeout_ms`, `max_request_bytes`, `max_response_bytes`, and `max_connections`.
  - Records every allow/deny decision to `logs/egress_audit.jsonl` (`0400`, SHA-256 hashed in `manifest.json`).
- **Important HTTPS / TLS Limitation**:
  - SafeBox does **not** perform TLS interception. For `CONNECT host:port`, encrypted bytes are relayed verbatim after verifying hostname, port, and validated IP. Filtering is therefore **hostname/port/byte-volume level**, not application-layer request inspection.
  - Remote agents that only speak `HTTPS_PROXY=http://127.0.0.1:...` need an adapter forwarding over `SAFEBOX_EGRESS_SOCKET` because loopback remains intentionally disabled inside `CLONE_NEWNET`.

## 4. Policy Schema (`schema_version = "1.0"`)

- Strict JSON parser rejects duplicate keys, trailing garbage, floating-point numbers, embedded `\u0000`, and lone UTF-16 surrogates.
- Unknown fields (including unknown security-sensitive keys) are rejected with explicit JSON field paths (e.g. `$.bypass_sandbox`).
- Unversioned legacy policies are migrated to `"1.0"` with an explicit warning.
- Canonical sorted-key JSON yields a deterministic SHA-256 digest (`policy_sha256`), recorded in `manifest.json`, bound into `approval.json`, and re-verified on `promote`.
- Commands:
  - `safebox policy validate <file>`
  - `safebox policy show <file>`
  - `safebox policy id <file>`
  - `safebox policy defaults`
  - `safebox policy template <strict-offline|local-development|remote-agent|test-verification>`
- Starting templates live in `examples/policies/`.

## 5. Race-Resistant Promotion Transaction

`promote_candidate()` follows a 9-step transaction anchored exclusively to an already-open `repo_root_fd` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`):

1. Validate evidence bundle, optional/required Ed25519 signature, manifest SHA-256, and approval bindings (`run_id`, `baseline_oid`, `candidate_id`, `policy_id`, `policy_sha256`, `manifest_sha256`).
2. Open and anchor `repo_root_fd` (and `ev_dir_fd` for evidence reads).
3. Verify target repository `HEAD == baseline_oid`.
4. Validate every affected path via step-by-step `openat(O_DIRECTORY | O_NOFOLLOW)` + `fstatat(..., AT_SYMLINK_NOFOLLOW)` (rejects symlinked parents, escaping symlinks, conflicts, and non-regular/non-symlink special files).
5. Capture trusted backups storing anchored `(parent_fd, base_name, dev, ino, mode, bytes/target)`.
6. Immediately revalidate `(dev, ino)` / existence against backup before mutating each path; apply via `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` + `fchmod` + `renameat` / `symlinkat` + `renameat` / `unlinkat` / `mkdirat`.
7. Post-apply verify every affected path via `repo_root_fd` (exact SHA-256 content, symlink target, POSIX mode, or `ENOENT` for deletions/old rename paths).
8. Finalize `lifecycle_state.json` → `promoted`.
9. On any error, roll back using the anchored `(parent_fd, base_name)` backups and remove newly created files/directories via `unlinkat(..., AT_REMOVEDIR)`.

> **Crash-consistency limitation:** POSIX does not provide a single atomic kernel transaction across multiple files. SafeBox minimizes TOCTOU windows and rolls back cleanly on in-process errors, but a sudden kernel panic or `SIGKILL` mid-apply can leave partial updates (mitigated by keeping backups in memory/temp state and preserving unrelated user files).

## 6. Known Limitations

- No VM/hypervisor isolation (shared Linux kernel).
- `cpu` cgroup controller is not delegated rootlessly on the current RHEL 9 host (`DelegateControllers=memory pids`); CPU time falls back to `RLIMIT_CPU`.
- No TLS payload inspection in `EgressProxy`.
- `promote` caps embedded payloads at 8 MiB/file (32 MiB total) and refuses non-fast-forward HEAD drift, conflicting local edits, and escaping symlinks rather than auto-merging.
- Candidate-authored tests are executed if enabled, but never counted as independent verification.
- Multi-file promotion is race-resistant and rollback-capable on errors, not crash-atomic against power loss/`SIGKILL`.
- Extended Clang libFuzzer fuzzing requires `clang++` (not installed on default RHEL 9 host); GCC ASan/UBSan builds and corpus runs are verified locally.
