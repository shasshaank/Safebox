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
| Kernel Headers | `linux/landlock.h`, `linux/seccomp.h`, `linux/audit.h`, `linux/filter.h`, `sched.h`, `sys/mount.h`, `sys/prctl.h` | Verified present under `/usr/include` |

## Isolation Feature Matrix

### Tested / Runtime-Verified

| Feature | Status | Details |
| --- | --- | --- |
| User namespace (`CLONE_NEWUSER`) | Verified in SafeBox runtime | Implemented via `clone(2)` with UID/GID mapping and `setgroups=deny`; verified on the RHEL 9 host (`/proc/sys/user/max_user_namespaces` is `2147483647`). |
| Mount namespace (`CLONE_NEWNS`) | Verified in SafeBox runtime | Implemented with recursive `MS_REC \| MS_PRIVATE` propagation and optional bounded `tmpfs` mount; verified on the RHEL 9 host. Does not hide host files by itself. |
| PID namespace (`CLONE_NEWPID`) | Verified in SafeBox runtime | Candidate runs as PID 1 inside the namespace (`getppid() == 0`), supervised from outside by ancestor PID; verified on the RHEL 9 host. `/proc` is not remounted yet. |
| Network namespace (`CLONE_NEWNET`) | Verified in SafeBox runtime | Verified on the RHEL 9 host via `tests/integration/test_net_ns.py`: distinct `/proc/self/ns/net` `(st_dev, st_ino)`, only `lo` present in `/proc/net/dev`, no host IPv4/IPv6 routes, loopback left **DOWN** (`IFF_LOOPBACK` only, flags `0x8`, `IFF_UP` unset), and TCP `connect()` to both `192.0.2.1:80` and `127.0.0.1:1` fails with `ENETUNREACH`. No veth/NAT/bridge/DNS or controlled network access is implemented. |
| Landlock ABI version | Verified at runtime | `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` returns ABI **6** (`errno = 0`). Optional ABI rights must still be queried/masked against the runtime-returned ABI version. SafeBox Landlock rules are not yet implemented. |

### Enabled in Kernel Config or Present Only (Not Yet Exercised by SafeBox)

| Feature | Status | Details |
| --- | --- | --- |
| `seccomp` / `seccomp-bpf` | Kernel config enabled only | Confirmed enabled in host kernel configuration; SafeBox BPF filter is not yet implemented or tested. Inside the development tool shell, `PR_GET_SECCOMP` reports mode `2` (`SECCOMP_MODE_FILTER`), which also explains why nested `unshare(2)` returns `ENOSYS` inside that shell. |
| cgroups v2 | Mounted (`cgroup2fs`) | Filesystem is present at `/sys/fs/cgroup`, but SafeBox does not yet enforce cgroup limits. |
| systemd user slice delegation | `Delegate=no` | Currently prevents unprivileged processes from creating delegated cgroup v2 subtrees under the user slice. Do **not** alter host systemd policy silently; document and approve any change explicitly if resource limits are added later. |
| Kernel config file (`/boot/config-*`) | Not readable in restricted shell | Host verification previously confirmed `seccomp` and `seccomp-bpf` in kernel config. |

## Important Operational Notes

1. **Always use `.venv/bin/python` and `.venv/bin/pytest`** for project tooling;
   the host default `/usr/bin/python3` is Python 3.9.25.
2. **Fail closed:** Because nested namespace creation may be blocked in some
   outer sandboxed environments (such as CI containers or agent shells with
   strict seccomp policies), SafeBox must abort with a clear error rather than
   falling back to running candidate code unrestricted.
3. **Host security policy:** Do not modify sysctls, SELinux policy, or systemd
   `Delegate=` settings automatically to make tests pass.
