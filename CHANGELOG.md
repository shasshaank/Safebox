# Changelog

All notable changes to SafeBox are documented in this file.

## [0.1.0-rc1] - 2026-12-27

### Added
- Rootless C++20 sandbox runtime (`safebox-run`): `CLONE_NEWUSER`, `CLONE_NEWNS`, `CLONE_NEWPID`, `CLONE_NEWNET` (loopback down), `pivot_root(2)` rootfs, ABI-aware Landlock, classic BPF seccomp allowlist, cgroups v2 + POSIX rlimits.
- Git change detection (hardened against malicious repo configs/filters/`gitattributes`), static Python dependency/impact analysis, test provenance classification, and deterministic verification planning (`safebox analyze`).
- Isolated test execution with immutable baseline-test overlays, tamper-evident evidence bundles (`0700`/`0400`, SHA-256 manifest), and Ed25519 signing/verification (`safebox verify`, `safebox verify-evidence`).
- Complete candidate lifecycle (`safebox wrap`, snapshot-based `safebox verify`, `safebox review`, `safebox approve`, `safebox promote`) with auditable `lifecycle_state.json`.
- Fully directory-FD-anchored 9-step promotion transaction with `(dev, ino)` revalidation, post-apply verification, and rollback.
- Controlled host-side `AF_UNIX` HTTP/HTTPS-`CONNECT` egress proxy (`safebox::net::EgressProxy`) with allowlists, DNS/anti-rebinding checks, prohibited-IP filtering, byte/connection limits, timeouts, and hashed JSONL audit logs.
- Versioned policy validation (`schema_version = "1.0"`), canonical `policy_sha256` binding, CLI (`safebox policy validate|show|id|defaults|template`), and 4 templates in `examples/policies/`.
- Fuzz targets (`safebox_fuzz`, `safebox_fuzz_parser`, `safebox_fuzz_paths`, `safebox_fuzz_evidence`), CMake ASan/UBSan & libFuzzer options, and seeded corpus in `tests/fuzz/corpus/`.
- Installable Python SDK (`safebox-sdk 0.1.0rc1`, `pyproject.toml`, `safebox-py` CLI, `py.typed`, `LocalEgressBridge`). Native C++ evidence manifests report core version `kSafeboxVersion = "0.1.0"`.
- Apache License 2.0 (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`).
- GitHub Actions CI & sanitizer workflows, benchmark suite (`benchmarks/run_benchmarks.py`), and documentation.

### Fixed
- Emitted full Git object IDs (`--no-abbrev`) in `git diff --raw` so snapshot `verify → approve → promote` validates baseline blob OIDs reliably.
- Fixed `/run` `tmpfs` mount order shadowing `/run/safebox/egress.sock` in `rootfs.cpp`.
- Fixed mutex self-deadlock on deny paths and HTTP half-close deadlock / `429` RST in `EgressProxy`.
- Hardened JSON parser against `\u0000`, lone UTF-16 surrogates, and >64 MiB inputs; hardened evidence verifier with `openat(O_DIRECTORY | O_NOFOLLOW)`.
