# SafeBox Verified Environment

This document records the build, runtime, and kernel environment on the target
RHEL 9 x86_64 host, separating **runtime-verified capabilities** from
**configuration-only features** that have not yet been exercised by the SafeBox
runtime.

> **Security boundary note:** SafeBox is a Linux kernel-namespace / Landlock /
> seccomp sandbox. It shares the host kernel and does **not** provide VM-level
> isolation.

## System Summary

| Component | Version / Value | Verification Status |
| --- | --- | --- |
| Operating System | Red Hat Enterprise Linux 9.9 (Plow), x86_64 | Verified via `/etc/os-release` |
| Kernel | `5.14.0-687.57.1.el9_8.x86_64` | Verified via `uname -r` |
| Compiler | GCC 11.5.0 (`g++` 11.5.0-17) | Verified; C++20 builds enabled |
| Build System | CMake 3.31.8, GNU Make | Verified |
| Project Python | Python 3.12.16 (in `.venv/bin/python`) | Verified |
| System Python | Python 3.9.25 (`/usr/bin/python3`) | Verified (do not assume system Python is 3.12) |
| Test Runner | pytest 9.2.0 (in `.venv/bin/pytest`) | Verified |
| Sanitizers | GCC 11.5 `-fsanitize=address,undefined` compiles cleanly; runtime RPMs (`libasan`, `libubsan`) not installed | `/usr/lib64/libasan.so.6.0.0` missing on host; install `libasan libubsan` to link `-DSAFEBOX_ENABLE_SANITIZERS=ON` |
| Clang / libFuzzer | Not installed on host | `-DSAFEBOX_ENABLE_FUZZING=ON` ready for hosts with `clang++` + libFuzzer |
| Kernel Headers | `linux/landlock.h`, `linux/seccomp.h`, `linux/audit.h`, `linux/filter.h`, `sched.h`, `sys/mount.h`, `sys/prctl.h` | Verified present under `/usr/include` |

## Isolation Feature Matrix

### Tested / Runtime-Verified

| Feature | Status | Details |
| --- | --- | --- |
| User namespace (`CLONE_NEWUSER`) | Verified in SafeBox runtime | Implemented via `clone(2)` with UID/GID mapping and `setgroups=deny`; verified on the RHEL 9 host (`/proc/sys/user/max_user_namespaces` is `2147483647`). |
| Mount namespace (`CLONE_NEWNS`) | Verified in SafeBox runtime | Implemented with recursive `MS_REC \| MS_PRIVATE` propagation and optional bounded `tmpfs` mount; verified on the RHEL 9 host. Does not hide host files by itself. |
| PID namespace (`CLONE_NEWPID`) | Verified in SafeBox runtime | Candidate runs as PID 1 inside the namespace (`getppid() == 0`), supervised from outside by ancestor PID; verified on the RHEL 9 host. `/proc` is not remounted yet. |
| Network namespace (`CLONE_NEWNET`) | Verified in SafeBox runtime | Verified on the RHEL 9 host via `tests/integration/test_net_ns.py`: distinct `/proc/self/ns/net` `(st_dev, st_ino)`, only `lo` present in `/proc/net/dev`, no host IPv4/IPv6 routes, loopback left **DOWN** (`IFF_LOOPBACK` only, flags `0x8`, `IFF_UP` unset), and TCP `connect()` to both `192.0.2.1:80` and `127.0.0.1:1` fails with `ENETUNREACH`. No veth/NAT/bridge/DNS or controlled network access is implemented. |
| Controlled rootfs (`pivot_root(2)`) | Verified in SafeBox runtime | Implemented in `runtime/src/rootfs.cpp`: bounded `tmpfs` root staged under `/tmp/safebox-root-XXXXXX` (private mount namespace), explicit non-recursive read-only/writable bind mounts (preserving locked mount flags on `MS_REMOUNT`), explicit symlinks (e.g., `/bin -> usr/bin`, `/lib -> usr/lib`, `/lib64 -> usr/lib64`), isolated `/tmp`, optional `/run`, minimal `/dev` (`null`, `zero`, `random`, `urandom` only), fresh PID-namespace `procfs` mounted before `pivot_root(2)`, and verified detachment/removal of `/.old_root` via `umount2(MNT_DETACH)` + `rmdir(2)`. Verified on the RHEL 9 host via `tests/integration/test_rootfs.py` (including full 9-layer stack with Landlock, seccomp, cgroups v2, and rlimits). |
| Landlock ABI version & rules | Verified in SafeBox runtime | `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` returns ABI **6** (`errno = 0`). Implemented ABI-aware ruleset creation/sizing and explicit `--landlock-ro`/`--landlock-rw`/`--landlock-rx`/`--landlock-rwx` policy (no implicit grant of `/`, `$HOME`, or controller dir). Verified on the RHEL 9 host via `tests/integration/test_landlock.py` (including symlink escape denial, controller write denial, ABI mismatch fail-closed, and combined execution with all four namespaces). When `--rootfs` is enabled, Landlock rules are validated inside the new root *after* `pivot_root(2)`. Landlock `handled_access_net` (ABI ≥ 4) and `scoped` (ABI ≥ 6) are currently left unset (`0`). |
| `seccomp` / `seccomp-bpf` | Verified in SafeBox runtime | Implemented as a classic BPF default-deny x86_64 allowlist (no `libseccomp` dependency) using `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`. Enforces `AUDIT_ARCH_X86_64` and rejects the x32 ABI bit (`0x40000000`) with `SECCOMP_RET_KILL_PROCESS`, blocks `clone3` (`ENOSYS` fallback to `clone`), rejects `CLONE_NEW*` flags in `clone(2)`, restricts `prctl(2)` to safe metadata ops (blocking `PR_SET_SECCOMP`), and denies all unlisted syscalls with `EPERM`. Verified on the RHEL 9 host via `tests/integration/test_seccomp.py` (both standalone and combined with Landlock and all four namespaces). Note: inside the development tool shell, an outer `SECCOMP_MODE_FILTER` already exists (`PR_GET_SECCOMP == 2`), blocking nested `clone(CLONE_NEW*)` with `ENOSYS`. |

### Enabled in Kernel Config or Present Only (Not Yet Exercised by SafeBox)

| Feature | Status | Details |
| --- | --- | --- |
| `cpu` cgroup v2 controller | Present at root only | Not delegated to `user@1000.service` (`DelegateControllers=memory pids`). SafeBox reports `cgroup_cpu_max` as `unsupported` and fails closed under `--require-cgroups`. |
| Kernel config file (`/boot/config-*`) | Not readable in restricted shell | Host verification previously confirmed `seccomp` and `seccomp-bpf` in kernel config. |

## Resource Enforcement Status (cgroups v2 + rlimits)

Actual host probe (`systemctl show` and `/sys/fs/cgroup`):

- **cgroups v2:** Mounted (`cgroup2fs`) at `/sys/fs/cgroup`.
- **`user-1000.slice`:** `Delegate=no`, `DelegateControllers=` (empty).
- **`user@1000.service`:** **`Delegate=yes`, `DelegateControllers=memory pids`**.
- **Auto-discovered delegated parent:** `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice` (writable by `shashaank`, `cgroup.subtree_control = memory pids`, `cgroup.kill` available).
- **Note on systemd single-writer rule:** SafeBox does not alter host systemd configuration. Writing directly under `app.slice` works rootlessly on this host, though for strict systemd compliance in production you can pass `--cgroup-parent` pointing at a dedicated `Delegate=yes` scope (e.g., created with `systemd-run --user -p Delegate=yes`).

| Limit | Mechanism | Scope | Notes / Limitations |
| --- | --- | --- | --- |
| `memory_bytes` / `memory_swap_bytes` | cgroup v2 `memory.max`, `memory.swap.max`, `memory.oom.group=1` | Aggregate workload | Swap defaults to `0` when `memory_bytes` is set so swap cannot bypass `memory.max`. |
| `max_pids` | cgroup v2 `pids.max` | Aggregate workload | Preferred over `RLIMIT_NPROC`. |
| `cpu_quota_us` / `cpu_period_us` | cgroup v2 `cpu.max` | Aggregate workload | **Unsupported** rootlessly on this host (`cpu` controller not delegated). Fails closed with `--require-cgroups`. |
| `cpu_seconds` | `RLIMIT_CPU` | Per-process | Measures **CPU time**, not wall-clock time. Soft == hard so candidate cannot raise it. |
| `address_space_bytes` | `RLIMIT_AS` | Per-process | Limits **virtual address space**, not resident memory (RSS); not equivalent to `memory.max`. |
| `rlimit_nproc` | `RLIMIT_NPROC` | Per real UID | Counts **all** processes of the same host UID across the system; not equivalent to `pids.max`. |
| `max_open_files` | `RLIMIT_NOFILE` | Per-process | Applied after Landlock setup and before seccomp/`execve`. |
| `max_file_size_bytes` | `RLIMIT_FSIZE` | Per-process | Triggers `SIGXFSZ` (or `EFBIG` if ignored). |
| `max_core_bytes` | `RLIMIT_CORE` | Per-process | `0` disables core dumps. |
| Wall-clock timeout | Parent `steady_clock` + `poll(2)` | Entire workload | Terminates via `cgroup.kill` (when active) + `kill(-pid, SIGKILL)`. |

When cgroup delegation is unavailable (for example, inside a read-only container/tool shell), SafeBox reports `cgroup_delegated=false` and marks requested cgroup limits `unavailable`. Under `--cgroups`, execution proceeds with any applied rlimits and warnings; under `--require-cgroups`, SafeBox fails closed without executing candidate code.

## Security Setup Ordering

Inside the child process (`child_entry`), isolation is applied in strict order before `execve(2)`:

1. `setpgid(0, 0)` and close unused pipe descriptors (`O_CLOEXEC` also set on all internal pipes).
2. User namespace handshake (`'R'` → parent writes `uid_map`, `setgroups=deny`, `gid_map` → `'G'` → child verifies `getuid`/`geteuid`/`getgid`/`getegid` → `'U'`).
3. Mount namespace setup (`MS_REC | MS_PRIVATE`, optional bounded `tmpfs` → `'M'`).
4. PID namespace check (`getpid() == 1` → `'P'`).
5. Network namespace check (`/proc/self/ns/net` `(st_dev, st_ino)` differs from parent → `'N'`).
6. Controlled rootfs via `pivot_root(2)` (optional: `tmpfs` root, explicit non-recursive bind mounts with preserved locked flags, symlinks, `/tmp`, `/run`, minimal `/dev`, fresh PID-namespace `procfs` mounted before `pivot_root(2)`, `umount2("/.old_root", MNT_DETACH)` + `rmdir` + verify `ENOENT` → `'F'`).
7. Redirect `stdin` to `/dev/null` (from the new root when `mount_dev` is enabled); `dup2` `stdout`/`stderr`; `chdir`.
8. Landlock (`prctl(PR_SET_NO_NEW_PRIVS, 1)` → create ruleset → add `O_PATH` rules inside the active root → `landlock_restrict_self(2)` → `'L'`).
9. POSIX rlimits (`setrlimit(2)` with soft == hard → `'r'` + bitmask).
10. Seccomp-BPF (`prctl(PR_SET_NO_NEW_PRIVS, 1)` → `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)` → `'S'`).
11. Final confirmation (`'C'`), close `ready_write`, and call `execve(2)`.

Enforcement is opt-in per flag, and whenever a flag is enabled it is **required and fail-closed**: failure prevents `execve(2)` and reports accurate partial status for earlier layers.

## Limitations & Remaining Attack Surfaces

- **Shared host kernel:** SafeBox is not VM-level isolation; kernel vulnerabilities remain in scope.
- **No delegated `cpu` cgroup controller:** Rootless `memory.max`, `memory.swap.max`, `pids.max`, and `cgroup.kill` work on this host; `cpu.max` is not delegated to `user@1000.service` (use `RLIMIT_CPU` for CPU time and parent timeout for wall-clock time).
- **No built-in language runtime profiles or container images:** Callers must explicitly pass dependency bind mounts (e.g., `/usr`, `/etc/ld.so.cache`, symlinks for merged-`/usr`).
- **Root tmpfs is user-owned unless constrained by Landlock:** When `--rootfs` is used *without* Landlock, the candidate can create files inside the root `tmpfs` itself (still bounded by `root_size_mb` and completely invisible to the host). Pair `--rootfs` with `--landlock-*` to deny writes outside `/workspace` (and `/tmp` if omitted).
- **Permissive baseline seccomp syscalls:** The default allowlist permits `socket`/`connect`/`bind`/`listen`, `memfd_create`, `ioctl`, and `clone`/`fork`/`execve` (without `CLONE_NEW*`) to support general Python/pytest workloads. Tighter per-profile filters can be added later.
- **Landlock `net`/`scope` unused:** `handled_access_net` and `scoped` are left `0` (network isolation relies on `CLONE_NEWNET`).

## Important Operational Notes

1. **Always use `.venv/bin/python` and `.venv/bin/pytest`** for project tooling;
   the host default `/usr/bin/python3` is Python 3.9.25.
2. **Fail closed:** Because nested namespace creation may be blocked in some
   outer sandboxed environments (such as CI containers or agent shells with
   strict seccomp policies), SafeBox must abort with a clear error rather than
   falling back to running candidate code unrestricted.
3. **Host security policy:** Do not modify sysctls, SELinux policy, or systemd
   `Delegate=` settings automatically to make tests pass.
