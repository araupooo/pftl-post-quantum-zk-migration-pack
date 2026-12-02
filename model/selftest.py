"""KAT-style self-tests for the zero-knowledge toy models.

Deterministic: PASS/FAIL counts only, no timings, no wall clock, no
absolute paths. The log written to outputs/kat_selftest.log is
byte-compared across runs by scripts/clean_reproduce.sh.

Usage: python3 model/selftest.py > outputs/kat_selftest.log
Exit 0 iff every test passes.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import parameters as P  # noqa: E402
import proof_demo as D  # noqa: E402
import zk_models as Z  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


def main() -> int:
    print("=== zero-knowledge toy-model self-tests ===")
    print("")

    # --- 1. Merkle tree: valid proof verifies, all tampers fail ---
    demo = D.merkle_demo(1024, 0)
    check("merkle/valid-proof-verifies", demo["verify_ok"])
    check("merkle/tampered-leaf-fails", not demo["tamper_leaf_verifies"])
    check("merkle/tampered-proof-fails", not demo["tamper_proof_verifies"])
    check("merkle/wrong-root-fails", not demo["wrong_root_verifies"])
    check("merkle/proof-len-log2", demo["proof_len"] == 10,
          f"proof_len={demo['proof_len']} for 1024 leaves")
    demo16 = D.merkle_demo(16, 5)
    check("merkle/proof-len-16", demo16["proof_len"] == 4)
    check("merkle/root-stable-across-index",
          D.merkle_demo(1024, 777)["root_hex"] == demo["root_hex"])

    # --- 2. Polynomial commitment opening ---
    poly = D.poly_commit_demo()
    check("poly/opening-verifies", poly["opening_verifies"])
    check("poly/tampered-evaluation-fails",
          not poly["tampered_evaluation_verifies"])
    check("poly/challenge-in-domain",
          0 <= poly["challenge_point"] < poly["n_evals"])

    # --- 3. Fiat-Shamir: deterministic, transcript-sensitive ---
    c1 = D.fiat_shamir_challenge(b"transcript-A")
    c2 = D.fiat_shamir_challenge(b"transcript-A")
    c3 = D.fiat_shamir_challenge(b"transcript-B")
    check("fiat-shamir/deterministic", c1 == c2)
    check("fiat-shamir/transcript-sensitive", c1 != c3)

    # --- 4. Toy elliptic curve: group law + brute-force DLP ---
    cfg = P.TOY_CONFIG
    dlp = D.dlp_demo(cfg["toy_curve_p"], cfg["toy_curve_a"],
                     cfg["toy_curve_b"], cfg["dlp_secret"],
                     cfg["dlp_search_bound"])
    check("toy-curve/group-law-commutativity",
          dlp["group_law_commutativity_ok"])
    check("toy-curve/dlp-recovered", dlp["dlp_recovered_equals_secret"],
          f"recovered={dlp['dlp_recovered']} secret={cfg['dlp_secret']}")
    check("toy-curve/dlp-beyond-bound-not-found",
          dlp["dlp_beyond_bound_found"] is None)
    curve = D.ToyCurve(cfg["toy_curve_p"], cfg["toy_curve_a"],
                       cfg["toy_curve_b"])
    gen = curve.generator()
    check("toy-curve/generator-on-curve", curve.on_curve(gen))
    check("toy-curve/identity", curve.add(None, gen) == gen)
    check("toy-curve/inverse-is-infinity",
          curve.add(gen, (gen[0], (-gen[1]) % cfg["toy_curve_p"])) is None)

    # --- 5. Proof-size formulas against published anchors ---
    g, _ = Z.groth16_proof_bytes()
    check("formula/groth16-128-bytes", g == 128, f"got {g}")
    check("formula/groth16-sapling-192-bytes",
          P.SCHEMES["Groth16"]["proof_bytes_bls12381_sapling"] == 192)
    p, _ = Z.plonk_proof_bytes()
    check("formula/plonk-480-bytes", p == 480, f"got {p}")
    b, _ = Z.bulletproofs_proof_bytes(64)
    check("formula/bulletproofs-672-bytes", b == 672, f"got {b}")
    b32, _ = Z.bulletproofs_proof_bytes(32)
    check("formula/bulletproofs-32bit-608-bytes", b32 == 608, f"got {b32}")
    lb20, _ = Z.labrador_proof_bytes(2 ** 20)
    check("formula/labrador-58KB-at-2^20", lb20 == 58_000, f"got {lb20}")
    lb10, _ = Z.labrador_proof_bytes(2 ** 10)
    check("formula/labrador-47KB-at-2^10", lb10 == 47_000, f"got {lb10}")
    lig, _ = Z.ligero_proof_bytes(27_000)
    check("formula/ligero-anchor-44KB", lig == 44_000, f"got {lig}")
    # Scaling monotonicity: Ligero sqrt growth, STARK log^2 growth.
    check("formula/ligero-grows-with-n",
          Z.ligero_proof_bytes(2 ** 20)[0] > Z.ligero_proof_bytes(2 ** 10)[0])
    check("formula/scaling-groth16-constant",
          Z.scaling_factor("Groth16", 2 ** 10, 2 ** 24) == 1.0)
    check("formula/scaling-ligero-sqrt16",
          abs(Z.scaling_factor("Ligero", 2 ** 10, 2 ** 18) - 16.0) < 1e-9)
    check("formula/scaling-stark-log2-squared",
          abs(Z.scaling_factor("STARK", 2 ** 10, 2 ** 20)
              - (20 / 10) ** 2) < 1e-9)
    # Scaling rework: Sapling size is computed, LaBRADOR is
    # unmodelled past its anchors, Bulletproofs has no
    # constraint-count scaling factor.
    check("formula/groth16-sapling-192-bytes-computed",
          Z.groth16_sapling_proof_bytes()[0] == 192)
    check("formula/labrador-unmodelled-beyond-2^20",
          Z.labrador_proof_bytes(2 ** 24)[0] is None)
    check("formula/scaling-bulletproofs-not-applicable",
          Z.scaling_factor("Bulletproofs", 2 ** 10, 2 ** 24) is None)
    check("formula/scaling-labrador-2^20-ratio",
          abs(Z.scaling_factor("LaBRADOR", 2 ** 10, 2 ** 20)
              - 58_000 / 47_000) < 1e-9)

    # --- 6. Assumption registry: derivation matches the literals ---
    reg = Z.assumption_registry()
    for name, entry in reg.items():
        literal = P.SCHEMES[name]["shor_vulnerable"]
        check(f"registry/{name}-shor-flag-agrees",
              entry["shor_vulnerable"] == literal,
              f"class={entry['assumption_class']}")
    check("registry/dlp-systems-vulnerable",
          all(reg[s]["shor_vulnerable"]
              for s in ("Groth16", "PLONK", "Bulletproofs")))
    check("registry/hash-lattice-systems-safe",
          not any(reg[s]["shor_vulnerable"]
                  for s in ("STARK", "Ligero", "Aurora", "LaBRADOR")))
    check("registry/groth16-setup-per-circuit",
          reg["Groth16"]["setup"] == "per-circuit trusted")
    check("registry/stark-setup-none",
          reg["STARK"]["setup"] == "none (transparent)")
    check("registry/plonk-setup-universal",
          reg["PLONK"]["setup"] == "universal updatable trusted (SRS)")

    # --- 7. Wrong-assumption-label detection (the registry must catch it) ---
    mutated = dict(reg["Groth16"])
    mutated["assumption_class"] = "hash"
    caught = Z.shor_vulnerable(mutated["assumption_class"]) != \
        P.SCHEMES["Groth16"]["shor_vulnerable"]
    check("registry/wrong-label-caught", caught,
          "Groth16 relabelled as hash-based is caught by the derivation")

    print("")
    n_pass = sum(1 for _, ok, _ in RESULTS if ok)
    n_total = len(RESULTS)
    if n_pass == n_total:
        print(f"RESULT: all {n_total} KAT self-tests PASSED")
        return 0
    print(f"RESULT: FAIL — {n_total - n_pass} of {n_total} self-tests FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
