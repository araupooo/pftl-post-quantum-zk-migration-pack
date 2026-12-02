"""Mutation tests: deliberately broken parameters must FAIL the checks.

Each test patches one value in model/parameters.py, then runs the
fail-closed checks (check_parameter_tables + cross_check) against the
COMMITTED outputs/results.json, and asserts the checks fail with the
expected marker. A mutation the checks do not catch means the
fail-closed wiring is broken, and this script exits non-zero.

Why the checks run against committed results instead of re-running
the benchmarks: the benchmarks take ~2 minutes (the toy DLP brute
force is hundreds of milliseconds per rep). The cross-checks are pure
functions of the results dict plus the parameter tables, so running
them against the committed results exercises exactly the logic that
guards the pipeline, in under a second per mutation. The full
pipeline (benchmarks + these same checks) is what
scripts/run_all.sh runs.

Mutations (each targets one of the checks in model/run.py):
  1. groth16_bytes_wrong -- Groth16 BN254 proof bytes 128 -> 129.
     Must trip tables/groth16-128.
  2. bulletproofs_range_wrong -- Bulletproofs 64-bit range proof
     672 -> 671. Must trip tables/bulletproofs-672.
  3. labrador_2_20_wrong -- LaBRADOR 2^20 proof bytes 58000 -> 57000.
     Must trip tables/labrador-58k-2^20.
  4. assumption_flip -- Groth16 shor_vulnerable True -> False (a
     wrong assumption label). Must trip tables/registry-flag-Groth16.
  5. ligero_anchor_wrong -- Ligero SHA-256 anchor 44000 -> 45000.
     Must trip tables/ligero-anchor-44k.
  6. timing_label_source_flipped -- the timing label in
     model/parameters.py changed to claim the toy-model timings are
     production performance. Must trip xcheck/timing-label-source
     (the check compares the label against the REQUIRED literal in
     model/run.py, not against itself).
  7. timing_label_source_fresh_process -- same label flip as (6),
     but applied to a COPY of model/parameters.py and exercised in
     a FRESH interpreter that imports model/run.py against the
     mutated copy, so the check cannot agree with itself from
     shared in-memory state. Must trip xcheck/timing-label-source.
  8. timing_label_results_flipped -- the timing label recorded in
     the COMMITTED outputs/results.json changed to claim production
     performance. Must trip xcheck/timing-label (the check compares
     the recorded label against the REQUIRED literal).

Usage: python3 scripts/mutation_tests.py   (run from the pack directory)
Writes nothing into the pack; every run is in-memory except test 7,
which builds a temp copy of model/ (deleted afterwards). Exit 0 iff
every mutation is detected (a check fails with the expected marker);
exit 1 otherwise.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Never write interpreter bytecode into the pack, including when this
# script is run standalone (run_all.sh also exports PYTHONDONTWRITEBYTECODE).
sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK))
sys.path.insert(0, str(PACK / "model"))

import run as runner  # noqa: E402
# Import the SAME top-level `parameters` module object run.py uses
# (run.py does `import parameters` after inserting model/ on
# sys.path). Importing `model.parameters` instead would create a
# second module object and the mutations below would not be visible
# to the checks — that exact bug made tests 1-6 NOT DETECTED.
import parameters as P  # noqa: E402


def _run_checks_mutated(results: dict) -> tuple[bool, list[str]]:
    """Run both check suites; return (all_passed, failed_check_names)."""
    runner.CHECKS = []
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok_tables = runner.check_parameter_tables()
        ok_xcheck = runner.cross_check(results)
    failed = [name for name, passed, _ in runner.CHECKS if not passed]
    return bool(ok_tables and ok_xcheck), failed


def _test(name: str, marker: str, mutate) -> bool:
    """Apply `mutate`, run the checks, restore; return True iff the
    mutation was detected with the expected marker."""
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    saved = mutate()
    try:
        all_passed, failed = _run_checks_mutated(results)
    finally:
        saved()
    detected = (not all_passed) and (marker in failed)
    print(f"  {'DETECTED' if detected else 'NOT DETECTED'} {name}: "
          f"failed checks: {failed if failed else '(none)'} "
          f"(expected marker: {marker})")
    return detected


def _groth16_bytes_wrong():
    old = P.SCHEMES["Groth16"]["proof_bytes_bn254_compressed"]
    P.SCHEMES["Groth16"]["proof_bytes_bn254_compressed"] = old + 1

    def restore():
        P.SCHEMES["Groth16"]["proof_bytes_bn254_compressed"] = old
    return restore


def _bulletproofs_range_wrong():
    old = P.SCHEMES["Bulletproofs"]["proof_bytes_64bit_range"]
    P.SCHEMES["Bulletproofs"]["proof_bytes_64bit_range"] = old - 1

    def restore():
        P.SCHEMES["Bulletproofs"]["proof_bytes_64bit_range"] = old
    return restore


def _labrador_2_20_wrong():
    old = P.SCHEMES["LaBRADOR"]["proof_bytes_2_20"]
    P.SCHEMES["LaBRADOR"]["proof_bytes_2_20"] = old - 1000

    def restore():
        P.SCHEMES["LaBRADOR"]["proof_bytes_2_20"] = old
    return restore


def _assumption_flip():
    old = P.SCHEMES["Groth16"]["shor_vulnerable"]
    P.SCHEMES["Groth16"]["shor_vulnerable"] = not old

    def restore():
        P.SCHEMES["Groth16"]["shor_vulnerable"] = old
    return restore


def _ligero_anchor_wrong():
    old = P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"]
    P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"] = old + 1000

    def restore():
        P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"] = old
    return restore


def _timing_label_source_flipped():
    old = P.TIMING_LABEL
    P.TIMING_LABEL = "production performance (C-equivalent)"

    def restore():
        P.TIMING_LABEL = old
    return restore


def _fresh_process_label_test() -> bool:
    """Test 7: flip the label in a COPY of model/parameters.py and
    run cross_check in a FRESH interpreter importing run.py against
    the mutated copy. The in-process test (6) cannot prove the
    invariant holds across processes: a fresh run's own label would
    agree with itself if the check compared the two. The fresh
    process must fail with xcheck/timing-label-source."""
    tmp = Path(tempfile.mkdtemp(prefix="zk-mut-label-"))
    try:
        shutil.copytree(PACK / "model", tmp / "model",
                        ignore=shutil.ignore_patterns("__pycache__"))
        params = tmp / "model" / "parameters.py"
        text = params.read_text()
        label = "toy-model local timings"
        assert label in text, "required label literal not found in copy"
        params.write_text(
            text.replace(label, "production performance (C-equivalent)", 1))
        code = (
            "import sys, json; "
            f"sys.path.insert(0, {str(tmp / 'model')!r}); "
            "import run as runner; "
            f"results = json.load(open({str(PACK / 'outputs' / 'results.json')!r})); "
            "ok = runner.cross_check(results); "
            "print('FRESH cross_check returned', ok); "
            "sys.exit(0 if not ok else 1)"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
                 "PYTHONHASHSEED": "0"})
        out = proc.stdout + proc.stderr
        detected = (proc.returncode == 0
                    and "xcheck/timing-label-source" in out)
        print(f"  {'DETECTED' if detected else 'NOT DETECTED'} "
              f"timing_label_source_fresh_process: "
              f"fresh-process exit {proc.returncode} "
              f"(expected marker: xcheck/timing-label-source)")
        if not detected:
            print("  fresh-process output (tail):")
            print("\n".join(out.strip().splitlines()[-8:]))
        return detected
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _results_label_flipped() -> bool:
    """Test 8: flip the label recorded in the COMMITTED results
    (in-memory copy only) and assert cross_check fails with
    xcheck/timing-label."""
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    results["timing_label"] = "production performance (C-equivalent)"
    runner.CHECKS = []
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok = runner.cross_check(results)
    failed = [name for name, passed, _ in runner.CHECKS if not passed]
    detected = (not ok) and ("xcheck/timing-label" in failed)
    print(f"  {'DETECTED' if detected else 'NOT DETECTED'} "
          f"timing_label_results_flipped: failed checks: "
          f"{failed if failed else '(none)'} "
          f"(expected marker: xcheck/timing-label)")
    return detected


def main() -> int:
    print("=== mutation tests (broken parameters must FAIL) ===")
    tests = [
        ("groth16_bytes_wrong (BN254 proof 128 -> 129)",
         "tables/groth16-128", _groth16_bytes_wrong),
        ("bulletproofs_range_wrong (64-bit range 672 -> 671)",
         "tables/bulletproofs-672", _bulletproofs_range_wrong),
        ("labrador_2_20_wrong (58,000 -> 57,000)",
         "tables/labrador-58k-2^20", _labrador_2_20_wrong),
        ("assumption_flip (Groth16 shor_vulnerable True -> False)",
         "tables/registry-flag-Groth16", _assumption_flip),
        ("ligero_anchor_wrong (SHA-256 anchor 44,000 -> 45,000)",
         "tables/ligero-anchor-44k", _ligero_anchor_wrong),
        ("timing_label_source_flipped (label claims production performance)",
         "xcheck/timing-label-source", _timing_label_source_flipped),
    ]
    results = []
    for name, marker, mutate in tests:
        results.append(_test(name, marker, mutate))
    # Tests 7-8 do not fit the _test() shape (fresh process; results
    # mutation) and run separately.
    results.append(_fresh_process_label_test())
    results.append(_results_label_flipped())
    print("")
    if all(results):
        print(f"RESULT: all {len(results)} mutations DETECTED")
        return 0
    print(f"RESULT: FAIL — {results.count(False)} of {len(results)} "
          "mutations NOT detected")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
