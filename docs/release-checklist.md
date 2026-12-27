# SafeBox Release Candidate Checklist

- [ ] Clean Release build succeeds with zero warnings (`cmake -S runtime -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j`).
- [ ] All integration tests pass on the primary RHEL 9 host (`.venv/bin/pytest -v tests/integration/`).
- [ ] Deterministic fuzz corpus passes (`./build/safebox_fuzz`, `safebox_fuzz_parser`, `safebox_fuzz_paths`, `safebox_fuzz_evidence`).
- [ ] ASan + UBSan build and fuzz corpus pass in an environment with `libasan`/`libubsan` (or via GitHub Actions `sanitizers.yml`).
- [ ] Bounded Clang `libFuzzer` campaign run and any crash inputs saved under `tests/fuzz/corpus/`.
- [ ] `python/safebox` installed in a clean virtualenv (`pip install .` / `pip install -e ".[dev]"`) with `setuptools` + `wheel` available and `safebox-py version` verified.
- [ ] Evidence signing, verification, wrap, snapshot, approval, promotion, and egress tests verified.
- [ ] Benchmarks recorded on target hardware (`benchmarks/run_benchmarks.py` → `docs/benchmarks.md`).
- [ ] No leaked `/tmp/safebox-*` directories or `safebox-*` cgroups.
- [ ] No secrets, private keys, or generated build directories (`build/`, `build-asan/`, `build-fuzz/`) tracked in git.
- [ ] Maintainer confirms open-source license choice and adds `LICENSE`.
- [ ] Maintainer updates `CHANGELOG.md` and creates the signed Git tag / release manually.
