# SafeBox

[![CI](https://github.com/shasshaank/Safebox/actions/workflows/ci.yml/badge.svg)](https://github.com/shasshaank/Safebox/actions/workflows/ci.yml)
[![Sanitizers & Fuzzing](https://github.com/shasshaank/Safebox/actions/workflows/sanitizers.yml/badge.svg)](https://github.com/shasshaank/Safebox/actions/workflows/sanitizers.yml)

SafeBox is a rootless Linux sandbox runtime, deterministic verification pipeline, and tamper-evident evidence system for safely running and verifying AI-generated code changes.

> **Security boundary:** SafeBox provides defense-in-depth **OS-level process isolation** (namespaces + `pivot_root` + Landlock + seccomp-BPF + cgroups v2 / rlimits). It shares the Linux kernel and does **not** provide VM-level isolation.

## Architecture

- **C++20 native runtime** (`runtime/`):
  - `safebox-run`: rootless process launcher (`CLONE_NEWUSER`, `CLONE_NEWNS`, `CLONE_NEWPID`, `CLONE_NEWNET`, `pivot_root(2)`, Landlock ABI-aware rules, classic BPF seccomp allowlist, cgroups v2 + POSIX rlimits).
  - `safebox`: full lifecycle CLI (`analyze`, `verify`, `wrap`, `review`, `approve`, `promote`, `policy`, `verify-evidence`).
  - `safebox::net::EgressProxy`: optional host-side HTTP/HTTPS-`CONNECT` proxy over a private `AF_UNIX` socket (`/run/safebox/egress.sock`).
- **Python SDK & proxy bridge** (`python/safebox/`, package `safebox-sdk`): thin typed facade over the native `safebox` binary (never bypasses C++ enforcement or auto-approves).
- **Documentation**:
  - [docs/environment.md](docs/environment.md) · [docs/security.md](docs/security.md)
  - [docs/agent-compatibility.md](docs/agent-compatibility.md) · [docs/benchmarks.md](docs/benchmarks.md)
  - [docs/troubleshooting.md](docs/troubleshooting.md) · [docs/release-checklist.md](docs/release-checklist.md)
  - [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)

## Installation

### 1. Build the C++20 native binaries

```bash
cmake -S runtime -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

### 2. Install the Python SDK (`safebox-sdk`)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/safebox-py version
```

Binary discovery order (never downloads anything automatically):
1. Explicit `SafeBox(binary=...)`
2. `SAFEBOX_BINARY` environment variable
3. `safebox` on `PATH`
4. `./build/safebox` relative to current working directory

## Policy Templates

```bash
./build/safebox policy defaults
./build/safebox policy template strict-offline
./build/safebox policy template local-development
./build/safebox policy template remote-agent
./build/safebox policy template test-verification
./build/safebox policy validate ./examples/policies/strict-offline.json
./build/safebox policy id ./examples/policies/strict-offline.json
```

## Python SDK End-to-End Example

After installing `safebox-sdk` (e.g. `pip install -e ".[dev]"`):

```python
from safebox import SafeBox

sb = SafeBox(binary="./build/safebox")

# 1. Run an agent inside an isolated candidate workspace (original repo untouched).
wrapped = sb.wrap(
    repo="./my-project",
    base="HEAD",
    policy="./examples/policies/local-development.json",
    evidence_dir="./evidence/run-001",
    agent_command=["/usr/bin/python3.12", "-c", "..."],
)
print(wrapped.status, wrapped.lifecycle_state, wrapped.evidence_dir)

# 2. Review evidence before any human decision (never auto-approved).
review = sb.review("./evidence/run-001")
print(review.run_status, review.approved)

# 3. Explicitly approve, then promote safely to target repo.
approval = sb.approve("./evidence/run-001", approver="alice", note="reviewed diff & logs")
if approval.ok:
    promoted = sb.promote("./evidence/run-001", repo="./my-project")
    print(promoted.ok, promoted.applied_paths)
```

For quick use directly from a source checkout without installing the package, run with `PYTHONPATH=python python3 ...`.

## Fuzzing & Sanitizers

- **GCC ASan + UBSan build** (compiles cleanly on RHEL 9 with GCC 11.5; linking and running require the `libasan` and `libubsan` runtime packages, which are not installed on the default test host — executed in CI via `.github/workflows/sanitizers.yml`):

```bash
cmake -S runtime -B build-asan \
  -DSAFEBOX_ENABLE_SANITIZERS=ON \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build-asan -j
./build-asan/safebox_fuzz_parser ./tests/fuzz/corpus/json
./build-asan/safebox_fuzz_paths ./tests/fuzz/corpus/paths
./build-asan/safebox_fuzz_evidence ./tests/fuzz/corpus/evidence
```

- **Clang libFuzzer build** (requires `clang++` + libFuzzer runtime; not installed on default RHEL 9 host):

```bash
cmake -S runtime -B build-fuzz \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DSAFEBOX_ENABLE_FUZZING=ON \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build-fuzz -j
./build-fuzz/safebox_fuzz_parser -max_total_time=300 ./tests/fuzz/corpus/json
```

## Agent Proxy Compatibility

Agents that understand `HTTP_PROXY` / `HTTPS_PROXY` can use `python/safebox/egress.py` (`LocalEgressBridge` or `python -m safebox.egress -- <cmd>`) to bridge local loopback requests to `SAFEBOX_EGRESS_SOCKET` (`AF_UNIX`) **without opening any listener on the host network**. All allowlist, port, DNS, anti-rebinding, byte-limit, timeout, and audit-log enforcement remains inside the native C++ `EgressProxy`.

> Note: Inside `CLONE_NEWNET`, loopback (`lo`) starts intentionally **DOWN**. Using `LocalEgressBridge` *inside* the sandbox requires bringing `lo` up inside that private network namespace (no host connectivity). Native `AF_UNIX` clients using `SAFEBOX_EGRESS_SOCKET` work directly with `lo` left **DOWN**.

## Integration Tests

Run on the actual RHEL 9 host (outer restricted shells may return `ENOSYS` on `clone(CLONE_NEW*)`):

```bash
.venv/bin/pytest -v tests/integration/
```

## License

SafeBox is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for copyright information and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for external system and development dependency licenses.
