from pathlib import Path
import random
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build"
CORPUS_DIR = REPO_ROOT / "tests" / "fuzz" / "corpus"


def test_fuzz_targets_pass_regression_corpus_and_randomized_inputs(tmp_path: Path):
    targets = [
        ("safebox_fuzz", None),
        ("safebox_fuzz_parser", CORPUS_DIR / "json"),
        ("safebox_fuzz_paths", CORPUS_DIR / "paths"),
        ("safebox_fuzz_evidence", CORPUS_DIR / "evidence"),
    ]
    for name, corpus in targets:
        exe = BUILD_DIR / name
        assert exe.is_file(), f"missing fuzz binary: {exe}"
        args = [str(exe)]
        if corpus is not None:
            args.append(str(corpus))
        proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, f"{name}: rc={proc.returncode}, stderr={proc.stderr}"

    # Generate randomized hostile inputs (deep nesting, random bytes, unicode, paths).
    rand_dir = tmp_path / "rand"
    rand_dir.mkdir()
    rng = random.Random(42)
    (rand_dir / "deep.json").write_text("{" * 120 + "}" * 120)
    (rand_dir / "huge_int.json").write_text('{"timeout_ms": ' + "9" * 400 + "}")
    (rand_dir / "bad_utf8.json").write_bytes(b'{"k":"\xff\xfe\x80\x00"}')
    for i in range(25):
        (rand_dir / f"rnd_{i}.bin").write_bytes(rng.randbytes(rng.randint(1, 512)))

    for name in ("safebox_fuzz_parser", "safebox_fuzz_paths", "safebox_fuzz_evidence"):
        proc = subprocess.run(
            [str(BUILD_DIR / name), str(rand_dir)],
            capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode == 0, f"{name} crashed on randomized inputs: {proc.stderr}"
