"""Benchmark runner: published proof-size tables + local toy-model demos.

Produces, in the output directory given on the command line:
  results.json    — DETERMINISTIC: proof-size tables computed from
                    published parameters, scaling factors, assumption
                    registry, toy-demo outcomes (Merkle / polynomial
                    opening / toy-curve DLP). Byte-compared across runs.
  sizes_table.txt — DETERMINISTIC human-readable size table.
  timings.json    — NON-DETERMINISTIC: local wall-clock medians for
                    the toy models only. Snapshot-hashed, never
                    byte-compared.
  provenance.json — NON-DETERMINISTIC: live environment of the run.

Then runs the fail-closed checks (check_parameter_tables +
cross_check). Exit 0 iff every check passes; the runner prints
"RESULT: all N checks PASSED" on success and fails closed otherwise.

Usage: python3 model/run.py <outdir>   (run from the pack directory)
"""

from __future__ import annotations

import json
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import parameters as P  # noqa: E402
import proof_demo as D  # noqa: E402
import zk_models as Z  # noqa: E402

# Fail-closed anchor: the timing label recorded in results.json and
# in parameters.py must equal this literal exactly. The mutation
# tests flip the label in either place and must trip the checks.
REQUIRED_TIMING_LABEL = (
    "toy-model local timings (pure-Python SHA-256 Merkle and "
    "small-field elliptic-curve demos); NOT production prover performance"
)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


# ---------------------------------------------------------------------------
# Fail-closed checks
# ---------------------------------------------------------------------------

def check_parameter_tables() -> bool:
    """Published anchors vs the closed-form formulas (no results yet)."""
    print("--- parameter-table checks ---")
    g, _ = Z.groth16_proof_bytes()
    check("tables/groth16-128",
          g == P.SCHEMES["Groth16"]["proof_bytes_bn254_compressed"],
          f"formula {g} vs table "
          f"{P.SCHEMES['Groth16']['proof_bytes_bn254_compressed']}")
    p, _ = Z.plonk_proof_bytes()
    check("tables/plonk-480",
          p == P.SCHEMES["PLONK"]["proof_bytes_gwc19_256bit"],
          f"formula {p}")
    b, _ = Z.bulletproofs_proof_bytes(64)
    check("tables/bulletproofs-672",
          b == P.SCHEMES["Bulletproofs"]["proof_bytes_64bit_range"],
          f"formula {b}")
    lb20, _ = Z.labrador_proof_bytes(2 ** 20)
    check("tables/labrador-58k-2^20",
          lb20 == 58_000
          and P.SCHEMES["LaBRADOR"]["proof_bytes_2_20"] == 58_000,
          f"formula {lb20} vs published 58,000 (CRYPTO 2023)")
    lb10, _ = Z.labrador_proof_bytes(2 ** 10)
    check("tables/labrador-47k-2^10",
          lb10 == 47_000
          and P.SCHEMES["LaBRADOR"]["proof_bytes_2_10"] == 47_000,
          f"formula {lb10} vs published 47,000 (CRYPTO 2023)")
    lig, _ = Z.ligero_proof_bytes(27_000)
    check("tables/ligero-anchor-44k",
          lig == 44_000
          and P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"]
          == 44_000,
          f"formula {lig} vs published 44,000 (CCS'17)")
    check("tables/ligero-extended-35k",
          P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_extended"]
          == 35_000,
          "extended version refines the SHA-256 preimage proof to "
          "35,000 bytes (ePrint 2022/1608)")
    g_sap, _ = Z.groth16_sapling_proof_bytes()
    check("tables/groth16-sapling-192",
          g_sap == 192
          and P.SCHEMES["Groth16"]["proof_bytes_bls12381_sapling"] == 192,
          f"formula {g_sap} vs table 192 (2xG1 48B + 1xG2 96B, "
          "BLS12-381)")
    check("tables/plonk-impl-range-768-928",
          P.SCHEMES["PLONK"]["proof_bytes_impl_range"] == (768, 928),
          "common implementations 768-928 bytes (spark.money "
          "glossaries)")
    check("tables/labrador-unmodelled-beyond-2^20",
          Z.labrador_proof_bytes(2 ** 24)[0] is None,
          "no figure is asserted past the last published anchor")
    check("tables/scaling-bulletproofs-not-applicable",
          Z.scaling_factor("Bulletproofs", 2 ** 10, 2 ** 24) is None,
          "a fixed-size 64-bit range proof has no constraint-count "
          "scaling factor")
    check("tables/scaling-ligero-32x-2^20",
          abs(Z.scaling_factor("Ligero", 2 ** 10, 2 ** 20) - 32.0) < 1e-9,
          "model-derived sqrt law")
    check("tables/scaling-labrador-1.23x-2^20",
          abs(Z.scaling_factor("LaBRADOR", 2 ** 10, 2 ** 20)
              - 58_000 / 47_000) < 1e-9,
          "ratio of the interpolated model sizes within the anchors")
    check("tables/scaling-stark-illustrative-5.76x",
          abs(Z.scaling_factor("STARK", 2 ** 10, 2 ** 24) - 5.76) < 1e-9,
          "illustrative asymptotic O(log^2 n) ratio on the band")
    lo, hi = P.SCHEMES["STARK"]["proof_bytes_production_range"]
    check("tables/stark-band-50-200KB", (lo, hi) == (50_000, 200_000))
    check("tables/aurora-bound-250KB",
          P.SCHEMES["Aurora"]["proof_bytes_upper_bound_128bit"] == 250_000)
    check("tables/shockwave-smaller-than-ligero",
          P.SHOCKWAVE_R1CS["proof_bytes"]
          < P.SHOCKWAVE_R1CS["ligero_proof_bytes_same_size"],
          f"{P.SHOCKWAVE_R1CS['proof_bytes']} < "
          f"{P.SHOCKWAVE_R1CS['ligero_proof_bytes_same_size']}")
    check("tables/schemes-count-7", len(P.SCHEMES) == 7)
    for name, s in P.SCHEMES.items():
        check(f"tables/registry-flag-{name}",
              Z.shor_vulnerable(s["assumption_class"])
              == s["shor_vulnerable"],
              f"class={s['assumption_class']}")
    check("tables/timing-label-source",
          P.TIMING_LABEL == REQUIRED_TIMING_LABEL)
    return all(ok for _, ok, _ in CHECKS)


def cross_check(results: dict) -> bool:
    """Recorded results vs recomputation from parameters.py."""
    print("--- cross-checks against results.json ---")
    start = len(CHECKS)
    # Proof sizes recomputed per scheme and circuit size.
    for n in P.CIRCUIT_SIZES:
        table = Z.proof_size_table(n)
        recorded = results["sizes"][str(n)]
        for scheme, entry in table.items():
            rec = recorded[scheme]
            check(f"xcheck/size-{scheme}-{n}",
                  rec["bytes"] == entry["bytes"]
                  and rec["kind"] == entry["kind"],
                  f"recorded {rec['bytes']} vs recomputed {entry['bytes']}")
    # Scaling factors recomputed. Bulletproofs must be ABSENT from
    # constraint-count scaling (fixed-size range proof); LaBRADOR
    # past its anchors records null (unmodelled, not invented).
    scaling = results["scaling_from_2_10"]
    check("xcheck/scaling-bulletproofs-absent",
          "Bulletproofs" not in scaling,
          "Bulletproofs has no constraint-count scaling factor")
    for scheme, factors in scaling.items():
        for n in P.CIRCUIT_SIZES[1:]:
            expected = Z.scaling_factor(scheme, P.CIRCUIT_SIZES[0], n)
            recorded = factors[str(n)]
            if expected is None:
                check(f"xcheck/scaling-{scheme}-{n}",
                      recorded is None,
                      f"recorded {recorded}, expected unmodelled")
            else:
                check(f"xcheck/scaling-{scheme}-{n}",
                      recorded is not None
                      and abs(recorded - expected) < 1e-12,
                      f"recorded {recorded} vs {expected}")
    for scheme, basis in Z.SCALING_BASIS.items():
        check(f"xcheck/scaling-basis-{scheme}",
              results["scaling_basis"][scheme] == basis,
              f"recorded {results['scaling_basis'].get(scheme)!r}")
    # Assumption registry: recorded flags must match BOTH the
    # derivation and the parameter literals.
    for name, s in P.SCHEMES.items():
        rec = results["assumption_registry"][name]
        check(f"xcheck/assumption-shor-{name}",
              rec["shor_vulnerable"] == Z.shor_vulnerable(s["assumption_class"])
              and rec["shor_vulnerable"] == s["shor_vulnerable"],
              f"class={s['assumption_class']}")
        check(f"xcheck/assumption-setup-{name}",
              rec["setup"] == s["setup"])
    # Toy-demo outcomes recorded in results.json.
    for n in P.TOY_CONFIG["merkle_leaves"]:
        d = results["demos"]["merkle"][str(n)]
        check(f"xcheck/merkle-verify-{n}", d["verify_ok"] is True)
        check(f"xcheck/merkle-tamper-leaf-{n}",
              d["tamper_leaf_verifies"] is False)
        check(f"xcheck/merkle-tamper-proof-{n}",
              d["tamper_proof_verifies"] is False)
        check(f"xcheck/merkle-wrong-root-{n}",
              d["wrong_root_verifies"] is False)
        check(f"xcheck/merkle-proof-len-{n}",
              d["proof_len"] == n.bit_length() - 1)
    poly = results["demos"]["poly_commit"]
    check("xcheck/poly-opening-verifies", poly["opening_verifies"] is True)
    check("xcheck/poly-tamper-fails",
          poly["tampered_evaluation_verifies"] is False)
    dlp = results["demos"]["dlp"]
    check("xcheck/dlp-recovered", dlp["dlp_recovered_equals_secret"] is True)
    check("xcheck/dlp-beyond-bound-not-found",
          dlp["dlp_beyond_bound_found"] is None)
    check("xcheck/group-law-ok", dlp["group_law_commutativity_ok"] is True)
    # Migration costs recomputed.
    for n in P.CIRCUIT_SIZES:
        costs = Z.migration_costs(n)
        recorded = results["migration_costs"][str(n)]
        for scheme, entry in costs.items():
            check(f"xcheck/migration-{scheme}-{n}",
                  recorded[scheme]["calldata_gas_at_16_per_byte"]
                  == entry["calldata_gas_at_16_per_byte"])
            if "calldata_gas_range" in entry:
                check(f"xcheck/migration-range-{scheme}-{n}",
                      recorded[scheme].get("calldata_gas_range")
                      == entry["calldata_gas_range"],
                      f"recorded "
                      f"{recorded[scheme].get('calldata_gas_range')} vs "
                      f"{entry['calldata_gas_range']}")
    # Published anchors recorded in results.json (claim pointers
    # for the compound claims C01, C02b, C05).
    anchors = results["anchors"]
    g_sap, g_sap_basis = Z.groth16_sapling_proof_bytes()
    check("xcheck/anchor-groth16-sapling-192",
          anchors["groth16_sapling_bytes"]["bytes"] == g_sap == 192,
          f"recorded {anchors['groth16_sapling_bytes']['bytes']}")
    check("xcheck/anchor-plonk-impl-range",
          anchors["plonk_proof_bytes_impl_range"]["bytes"]
          == list(P.SCHEMES["PLONK"]["proof_bytes_impl_range"]),
          "768-928 bytes in common implementations")
    check("xcheck/anchor-ligero-ccs17-44k",
          anchors["ligero_sha256_preimage_bytes_ccs17"]["bytes"]
          == P.SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"]
          == 44_000)
    check("xcheck/anchor-ligero-extended-35k",
          anchors["ligero_sha256_preimage_bytes_extended"]["bytes"]
          == P.SCHEMES["Ligero"]
          ["sha256_preimage_proof_bytes_extended"] == 35_000)
    # Timing labels: recorded label and source label vs the anchor.
    check("xcheck/timing-label-source",
          P.TIMING_LABEL == REQUIRED_TIMING_LABEL)
    check("xcheck/timing-label",
          results["timing_label"] == REQUIRED_TIMING_LABEL)
    return all(ok for _, ok, _ in CHECKS[start:])


def compute_rankings(timings: dict) -> dict:
    """Fastest/slowest toy-model operation by median wall clock.

    Reused by scripts/check_narrative.py so the reports' ranking
    claims are recomputed from the committed timings, never hardcoded.
    """
    order = sorted(
        ({"op": op, "median_ms": v["median_ms"]}
         for op, v in timings.items()),
        key=lambda e: e["median_ms"],
    )
    return {"fastest": order[0], "slowest": order[-1], "order": order}


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _time_op(fn, reps: int) -> dict:
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "reps": reps,
        "samples_ms": samples,
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }


def measure_timings() -> dict:
    cfg = P.TOY_CONFIG
    timings: dict = {}
    leaves_1024 = D.merkle_leaves(1024)
    root_1024 = D.merkle_root(leaves_1024)
    proof_1024 = D.merkle_proof(leaves_1024, 0)
    leaves_16384 = D.merkle_leaves(16384)
    root_16384 = D.merkle_root(leaves_16384)
    proof_16384 = D.merkle_proof(leaves_16384, 0)

    timings["merkle_build_1024"] = _time_op(
        lambda: D.merkle_root(D.merkle_leaves(1024)), cfg["merkle_reps"])
    timings["merkle_build_16384"] = _time_op(
        lambda: D.merkle_root(D.merkle_leaves(16384)), cfg["merkle_reps"])
    timings["merkle_prove_1024"] = _time_op(
        lambda: D.merkle_proof(leaves_1024, 0), cfg["merkle_reps"])
    timings["merkle_verify_1024"] = _time_op(
        lambda: D.merkle_verify(leaves_1024[0], 0, proof_1024, root_1024),
        cfg["merkle_reps"])
    timings["merkle_verify_16384"] = _time_op(
        lambda: D.merkle_verify(leaves_16384[0], 0, proof_16384, root_16384),
        cfg["merkle_reps"])
    timings["poly_commit_open_1024"] = _time_op(
        lambda: D.poly_commit_demo(), cfg["poly_reps"])
    curve = D.ToyCurve(cfg["toy_curve_p"], cfg["toy_curve_a"],
                       cfg["toy_curve_b"])
    gen = curve.generator()
    timings["ec_scalar_mul"] = _time_op(
        lambda: curve.mul(cfg["dlp_secret"], gen), cfg["merkle_reps"])
    timings[f"dlp_bruteforce_{cfg['dlp_search_bound']}"] = _time_op(
        lambda: D.dlp_bruteforce(curve, gen,
                                 curve.mul(cfg["dlp_secret"], gen),
                                 cfg["dlp_search_bound"]),
        cfg["dlp_reps"])
    # Fiat-Shamir: time 1000 challenges, report per-call milliseconds.
    t0 = time.perf_counter()
    for i in range(1000):
        D.fiat_shamir_challenge(b"bench:%d" % i)
    per_call = (time.perf_counter() - t0) * 1000.0 / 1000
    timings["fiat_shamir_per_call"] = {
        "reps": 1,
        "samples_ms": [per_call],
        "median_ms": per_call,
        "min_ms": per_call,
        "max_ms": per_call,
        "note": "1000 challenges timed together, per-call value reported",
    }
    return timings


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

def build_results() -> dict:
    cfg = P.TOY_CONFIG
    sizes = {}
    for n in P.CIRCUIT_SIZES:
        sizes[str(n)] = Z.proof_size_table(n)
    scaling = {}
    for scheme in P.SCHEMES:
        # Bulletproofs is NOT in constraint-count scaling: a 64-bit
        # range proof is fixed-size and does not scale with R1CS
        # constraint count.
        if scheme == "Bulletproofs":
            continue
        scaling[scheme] = {
            str(n): Z.scaling_factor(scheme, P.CIRCUIT_SIZES[0], n)
            for n in P.CIRCUIT_SIZES
        }
    g_sap, g_sap_basis = Z.groth16_sapling_proof_bytes()
    demos = {
        "merkle": {str(n): D.merkle_demo(n, 0)
                   for n in cfg["merkle_leaves"]},
        "poly_commit": D.poly_commit_demo(),
        "dlp": D.dlp_demo(cfg["toy_curve_p"], cfg["toy_curve_a"],
                          cfg["toy_curve_b"], cfg["dlp_secret"],
                          cfg["dlp_search_bound"]),
    }
    return {
        "sizes": sizes,
        "scaling_from_2_10": scaling,
        "scaling_basis": dict(Z.SCALING_BASIS),
        "anchors": {
            "groth16_sapling_bytes": {
                "bytes": g_sap,
                "basis": g_sap_basis,
            },
            "plonk_proof_bytes_impl_range": {
                "bytes": list(P.SCHEMES["PLONK"]
                              ["proof_bytes_impl_range"]),
                "basis": "common implementations, 768-928 bytes "
                         "(spark.money glossaries; CITATIONS.md #22)",
            },
            "ligero_sha256_preimage_bytes_ccs17": {
                "bytes": P.SCHEMES["Ligero"]
                ["sha256_preimage_proof_bytes_ccs17"],
                "basis": "SHA-256 preimage proof, CCS'17 "
                         "(Ames et al.)",
            },
            "ligero_sha256_preimage_bytes_extended": {
                "bytes": P.SCHEMES["Ligero"]
                ["sha256_preimage_proof_bytes_extended"],
                "basis": "SHA-256 preimage proof, extended version "
                         "(ePrint 2022/1608)",
            },
        },
        "assumption_registry": Z.assumption_registry(),
        "migration_costs": {str(n): Z.migration_costs(n)
                            for n in P.CIRCUIT_SIZES},
        "demos": demos,
        "shockwave_r1cs": {
            "constraints": P.SHOCKWAVE_R1CS["constraints"],
            "proof_bytes": P.SHOCKWAVE_R1CS["proof_bytes"],
            "ligero_proof_bytes_same_size":
                P.SHOCKWAVE_R1CS["ligero_proof_bytes_same_size"],
            "source": P.SHOCKWAVE_R1CS["paper"],
        },
        "timing_label": P.TIMING_LABEL,
        "labels": {
            "sizes": "COMPUTED-FROM-PUBLISHED: arithmetic on published "
                     "anchors and formulas; not new measurements",
            "demos": "MEASURED (outcomes): toy models run locally; "
                     "deterministic, no wall clock involved",
            "timings": "MEASURED (wall clock): see outputs/timings.json; "
                       "toy models only, NOT production performance",
        },
    }


def sizes_table_text(results: dict) -> str:
    lines = [
        "Proof sizes by circuit size (bytes; from published parameters)",
        "===============================================================",
        "",
        "Kinds: point = closed-form published figure; range = published",
        "production band; upper-bound = published upper bound only;",
        "model = anchored scaling model (see basis column);",
        "unmodelled = beyond the published anchors; no figure asserted.",
        "Bulletproofs is a 64-bit range proof, not a general-circuit",
        "proof; its row is the range-proof size at that bit length.",
        "",
    ]
    header = f"{'scheme':<14}{'2^10':>16}{'2^16':>16}{'2^20':>16}{'2^24':>16}  kind"
    lines.append(header)
    lines.append("-" * len(header))
    for scheme in P.SCHEMES:
        cells = []
        for n in P.CIRCUIT_SIZES:
            entry = results["sizes"][str(n)][scheme]
            b = entry["bytes"]
            if b is None:
                cells.append("unmodelled")
            elif isinstance(b, int):
                cells.append(f"{b:,}")
            else:
                cells.append(f"{b[0]:,}-{b[1]:,}")
        kind = results["sizes"][str(P.CIRCUIT_SIZES[0])][scheme]["kind"]
        lines.append(f"{scheme:<14}" + "".join(f"{c:>16}" for c in cells)
                     + f"  {kind}")
    lines.append("")
    lines.append("Bases:")
    for scheme in P.SCHEMES:
        basis = results["sizes"][str(P.CIRCUIT_SIZES[0])][scheme]["basis"]
        lines.append(f"  {scheme}: {basis}")
    lines.append("")
    lines.append("Scaling factors from 2^10 constraints "
                 "(bases differ per scheme — see below):")
    for scheme in P.SCHEMES:
        if scheme not in results["scaling_from_2_10"]:
            lines.append(
                f"  {scheme}: n/a — fixed-size 64-bit range proof; "
                "does not scale with constraint count")
            continue
        factors = "  ".join(
            f"{n}=x{results['scaling_from_2_10'][scheme][str(n)]:.2f}"
            if results["scaling_from_2_10"][scheme][str(n)] is not None
            else f"{n}=unmodelled"
            for n in P.CIRCUIT_SIZES)
        lines.append(f"  {scheme}: {factors}")
    lines.append("")
    lines.append("Scaling bases:")
    for scheme in P.SCHEMES:
        lines.append(f"  {scheme}: {results['scaling_basis'][scheme]}")
    lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 model/run.py <outdir>")
        return 2
    outdir = Path(argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    print("=== zero-knowledge proof-system benchmark ===")
    print(f"python: {sys.version.split()[0]}")
    print("")

    print("--- 1. compute proof-size tables from published parameters ---")
    results = build_results()
    (outdir / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")
    (outdir / "sizes_table.txt").write_text(sizes_table_text(results))
    print("wrote results.json, sizes_table.txt")
    print("")

    print("--- 2. run toy-model demos (deterministic outcomes) ---")
    for n, d in results["demos"]["merkle"].items():
        print(f"merkle {n} leaves: verify={d['verify_ok']} "
              f"tamper_leaf={d['tamper_leaf_verifies']} "
              f"tamper_proof={d['tamper_proof_verifies']} "
              f"wrong_root={d['wrong_root_verifies']}")
    print(f"poly opening: verifies={results['demos']['poly_commit']['opening_verifies']} "
          f"tampered={results['demos']['poly_commit']['tampered_evaluation_verifies']}")
    print(f"toy DLP: recovered={results['demos']['dlp']['dlp_recovered']} "
          f"secret={results['demos']['dlp']['secret']}")
    print("")

    print("--- 3. measure toy-model timings (wall clock, snapshot only) ---")
    timings = measure_timings()
    for op, stats in timings.items():
        print(f"{op}: median {stats['median_ms']:.3f} ms "
              f"(reps {stats['reps']})")
    (outdir / "timings.json").write_text(json.dumps(
        {"timings": timings,
         "rankings": compute_rankings(timings),
         "label": P.TIMING_LABEL}, indent=2, sort_keys=True) + "\n")
    provenance = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "pack": "zero-knowledge post-quantum migration evidence pack",
    }
    (outdir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    print("wrote timings.json, provenance.json")
    print("")

    ok_tables = check_parameter_tables()
    print("")
    ok_xcheck = cross_check(results)
    print("")
    n_total = len(CHECKS)
    n_pass = sum(1 for _, ok, _ in CHECKS if ok)
    if ok_tables and ok_xcheck and n_pass == n_total:
        print(f"RESULT: all {n_total} checks PASSED")
        return 0
    print(f"RESULT: FAIL — {n_total - n_pass} of {n_total} checks FAILED")
    for name, ok, detail in CHECKS:
        if not ok:
            print(f"  FAILED: {name} — {detail}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
