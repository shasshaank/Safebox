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
| User namespace (`CLONE_NEWUSER`) | Verified by host check | Creation tested successfully on the host outside restricted agent shells. `/proc/sys/user/max_user_namespaces` is `2147483647`. |
| Mount namespace (`CLONE_NEWNS`) | Verified by host check | Creation tested successfully on the host. |
| PID namespace (`CLONE_NEWPID`) | Verified by host check | Creation tested successfully on the host. |
| Network namespace (`CLONE_NEWNET`) | Verified by host check | Creation tested successfully on the host. |
| Landlock ABI version | Verified at runtime | `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` returns ABI **6** (`errno = 0`). Optional ABI rights must still be queried/masked against the runtime-returned ABI version. |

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
