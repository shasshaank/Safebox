# Contributing to SafeBox

## Prerequisites

- Linux host (RHEL 9 x86_64 primary; Ubuntu 24.04 LTS secondary)
- GCC 11+ (C++20), CMake 3.20+, OpenSSL `Crypto` dev headers, Git, OpenSSL CLI
- Python 3.10+ (`.venv` uses 3.12 on the primary RHEL 9 host)

## Development Workflow

```bash
cmake -S runtime -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
.venv/bin/pytest -v tests/integration/
```

## Security Rules

- Maintain strict compiler warnings (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow`) with zero new warnings.
- Never weaken isolation layers, add silent unsandboxed fallback, or bypass fail-closed checks.
- Keep trusted state (policies, evidence, signing keys, approvals) outside candidate-controlled storage.
- Never use shell string concatenation (`system()`, `shell=True`).
- Always run namespace/Landlock/seccomp/cgroup tests on a real host kernel and distinguish restricted CI/tool-shell `ENOSYS` errors from product bugs.
