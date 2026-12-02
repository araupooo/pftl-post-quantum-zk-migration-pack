"""Proof-size models and the hardness-assumption registry.

Two kinds of output live here, kept strictly apart:

1. CLOSED-FORM formulas evaluated from the published anchors in
   parameters.py (label: COMPUTED-FROM-PUBLISHED). Each returns the
   byte count and the basis string naming the formula and anchor.
2. The assumption registry, which maps each scheme to its hardness
   class and derives Shor vulnerability from the class
   (pairing-dlp / discrete-log -> vulnerable; hash / lattice -> not).
   The derivation is cross-checked against the literal flags in
   parameters.py by run.py; a mismatch fails the pipeline.

Scaling models (used for the growth-factor table only). The five
schemes do NOT share one kind of number, and the table must not
pretend they do:
  Groth16 / PLONK: O(1) — constant proof size (closed-form model).
  Ligero: O(sqrt n) — the pack's anchored model scales as sqrt(n),
    so the growth factor from n1 to n2 is sqrt(n2/n1), derived
    from the model itself (the ratio of the truncated model
    outputs is 32.00x / 128.01x; the sqrt law gives exactly
    32x / 128x).
  LaBRADOR: anchored to the two published table points (47 KB @ 2^10,
    58 KB @ 2^20) with log-linear interpolation between them;
    growth factors are the ratios of the interpolated model sizes,
    and the model is UNMODELLED beyond 2^20 — no flat extrapolation
    past the last published anchor.
  STARK / Aurora: O(log^2 n) — ILLUSTRATIVE asymptotic ratios only.
    STARK sizes are a production band and Aurora an upper bound,
    so no point growth exists to measure; the ratios are the
    pure-math consequence of the papers' complexity claims,
    labelled as such wherever they appear.
  Bulletproofs: NOT in constraint-count scaling at all. A 64-bit
    range proof is fixed-size (672 bytes) and does not scale with
    R1CS constraint count; the old O(log n) factor treated the
    bit-length as if it were the constraint count, which it is not.
"""

from __future__ import annotations

import math

from parameters import (
    BLS12_381_G1_COMPRESSED,
    BLS12_381_G2_COMPRESSED,
    BN254_G1_COMPRESSED,
    BN254_G2_COMPRESSED,
    SCHEMES,
    SECP256K1_ELEMENT,
    SHOCKWAVE_R1CS,
)

# Assumption classes Shor's algorithm breaks. Shor solves factoring
# and discrete logarithms (including ECDLP) in polynomial time; it
# does not break collision-resistant hashing (Grover only) or
# Module-SIS / Module-LWE.
SHOR_BREAKS = {"pairing-dlp", "discrete-log"}


def shor_vulnerable(assumption_class: str) -> bool:
    """Derive Shor vulnerability from the hardness class."""
    return assumption_class in SHOR_BREAKS


def assumption_registry() -> dict:
    """Scheme -> {assumption, class, shor_vulnerable, setup}."""
    out = {}
    for name, s in SCHEMES.items():
        out[name] = {
            "assumption": s["assumption"],
            "assumption_class": s["assumption_class"],
            "shor_vulnerable": shor_vulnerable(s["assumption_class"]),
            "setup": s["setup"],
        }
    return out


# ---------------------------------------------------------------------------
# Proof-size formulas. Each returns (bytes, basis).
# ---------------------------------------------------------------------------

def groth16_proof_bytes() -> tuple[int, str]:
    size = 2 * BN254_G1_COMPRESSED + BN254_G2_COMPRESSED
    return size, "3 group elements: 2xG1(32B) + 1xG2(64B) compressed BN254 (ePrint 2016/260)"


def groth16_sapling_proof_bytes() -> tuple[int, str]:
    size = 2 * BLS12_381_G1_COMPRESSED + BLS12_381_G2_COMPRESSED
    return size, (
        "3 group elements: 2xG1(48B) + 1xG2(96B) on BLS12-381 "
        "(Zcash Protocol Specification, Sapling)")


def plonk_proof_bytes() -> tuple[int, str]:
    return 480, "GWC19 original construction over a 256-bit field (ePrint 2019/953, Tables 1-2)"


def bulletproofs_proof_bytes(n_bits: int) -> tuple[int, str]:
    elements = 2 * int(math.log2(n_bits)) + 9
    return elements * SECP256K1_ELEMENT, (
        f"(2*log2({n_bits})+9) elements x 32B (ePrint 2017/1066 abstract)")


def stark_proof_bytes(n_constraints: int) -> tuple[int, str]:
    # No closed form is published; the paper gives asymptotics
    # O(log^2 n) and production systems publish a 50-200 KB band.
    # Return the band, not a point estimate.
    lo, hi = SCHEMES["STARK"]["proof_bytes_production_range"]
    return (lo, hi), (
        "production band 50-200 KB (StarkNet/Cairo, Plonky2/3); "
        "asymptotic O(log^2 n) (ePrint 2018/046)")


def ligero_proof_bytes(n_constraints: int) -> tuple[int, str]:
    # Anchor: 44 KB for a SHA-256 preimage circuit at 2^-40 soundness
    # (CCS'17). SHA-256 preimage is ~27,000 gates; model proof size as
    # proportional to sqrt(gates) from that anchor. Labelled MODEL.
    anchor_bytes = SCHEMES["Ligero"]["sha256_preimage_proof_bytes_ccs17"]
    anchor_gates = 27_000
    size = anchor_bytes * math.sqrt(n_constraints / anchor_gates)
    return int(size), (
        "MODEL: sqrt-scaling from CCS'17 anchor (44 KB @ ~27k-gate "
        "SHA-256 preimage, 2^-40 soundness)")


def aurora_proof_bytes(n_constraints: int) -> tuple[int, str]:
    # Published upper bound only: <250 KB at 128-bit security for
    # several million constraints. Return the bound, not a point.
    bound = SCHEMES["Aurora"]["proof_bytes_upper_bound_128bit"]
    return bound, (
        "upper bound <250 KB @ 128-bit security for several-million "
        "constraints (EUROCRYPT 2019 abstract)")


def labrador_proof_bytes(n_constraints: int) -> tuple[int | None, str]:
    # Log-linear interpolation between the two published table points
    # (47 KB @ 2^10, 58 KB @ 2^20). Beyond 2^20 the model returns
    # None: the published anchors end there, and no figure is
    # asserted past them (no flat extrapolation — the old flat
    # 58,000-byte figure at 2^24 was invented, not published).
    lo_n, lo_b = 2 ** 10, SCHEMES["LaBRADOR"]["proof_bytes_2_10"]
    hi_n, hi_b = 2 ** 20, SCHEMES["LaBRADOR"]["proof_bytes_2_20"]
    if n_constraints > hi_n:
        return None, (
            "UNMODELLED beyond published anchors "
            "(47 KB @ 2^10, 58 KB @ 2^20, CRYPTO 2023)")
    if n_constraints <= lo_n:
        size, note = lo_b, "at/below published 2^10 point"
    elif n_constraints >= hi_n:
        size, note = hi_b, "at published 2^20 point"
    else:
        frac = ((math.log2(n_constraints) - math.log2(lo_n))
                / (math.log2(hi_n) - math.log2(lo_n)))
        size = int(lo_b + frac * (hi_b - lo_b))
        note = "log-linear interpolation between published points"
    return size, (
        f"MODEL: {note} (47 KB @ 2^10, 58 KB @ 2^20, CRYPTO 2023)")


def proof_size_table(n_constraints: int) -> dict:
    """Proof size for every scheme at one circuit size.

    Returns {scheme: {"bytes": int | [lo, hi] | None, "basis": str,
    "kind": "point" | "range" | "upper-bound" | "model" |
    "unmodelled"}}. Bulletproofs is a range proof, not a
    general-circuit proof, so its entry is keyed by bit-length 64
    and marked as such. A None byte count means the scheme is
    unmodelled at this size (LaBRADOR beyond its published
    anchors); no figure is asserted there.
    """
    g, g_basis = groth16_proof_bytes()
    p, p_basis = plonk_proof_bytes()
    b, b_basis = bulletproofs_proof_bytes(64)
    s, s_basis = stark_proof_bytes(n_constraints)
    l, l_basis = ligero_proof_bytes(n_constraints)
    a, a_basis = aurora_proof_bytes(n_constraints)
    lb, lb_basis = labrador_proof_bytes(n_constraints)
    return {
        "Groth16": {"bytes": g, "basis": g_basis, "kind": "point"},
        "PLONK": {"bytes": p, "basis": p_basis, "kind": "point"},
        "Bulletproofs": {"bytes": b, "basis": b_basis,
                         "kind": "point-range-proof-64bit"},
        "STARK": {"bytes": list(s), "basis": s_basis, "kind": "range"},
        "Ligero": {"bytes": l, "basis": l_basis, "kind": "model"},
        "Aurora": {"bytes": a, "basis": a_basis, "kind": "upper-bound"},
        "LaBRADOR": {"bytes": lb, "basis": lb_basis,
                     "kind": "model" if lb is not None else "unmodelled"},
    }


# Basis of each scheme's growth factor in the scaling table, so a
# reader (and the checkers) can tell which numbers are derived from
# the pack's own size models, which are illustrative asymptotics,
# and which do not exist at all.
SCALING_BASIS = {
    "Groth16": "constant: closed-form proof size is independent of "
               "constraint count",
    "PLONK": "constant: closed-form proof size is independent of "
             "constraint count",
    "Bulletproofs": "not applicable: a 64-bit range proof is "
                    "fixed-size and does not scale with R1CS "
                    "constraint count",
    "STARK": "illustrative only: asymptotic O(log^2 n) ratio on the "
             "production band, not a measured or model-derived "
             "point growth",
    "Ligero": "model-derived: sqrt-scaling law of the pack's "
              "anchored Ligero model (ratio sqrt(n2/n1))",
    "Aurora": "illustrative only: asymptotic O(log^2 n) ratio on "
              "the published upper bound, not a measured or "
              "model-derived point growth",
    "LaBRADOR": "model-derived within the published anchors "
                "(47,000 at 2^10, 58,000 at 2^20); unmodelled "
                "beyond 2^20",
}


def scaling_factor(scheme: str, n1: int, n2: int) -> float | None:
    """Proof-size growth factor from n1 to n2 constraints.

    Returns None where no growth factor exists: Bulletproofs (a
    fixed-size 64-bit range proof does not scale with constraint
    count) and LaBRADOR past its published anchors (unmodelled,
    not invented). Every returned number is derived from the
    pack's own concrete size models where they exist
    (Groth16/PLONK 1x; Ligero sqrt(n2/n1); LaBRADOR the ratio of
    the interpolated model sizes); STARK/Aurora ratios are
    illustrative asymptotic O(log^2 n) ratios on a band/bound,
    labelled as such in SCALING_BASIS — never presented as
    measured or model-derived point growth.
    """
    if scheme in ("Groth16", "PLONK"):
        return 1.0
    if scheme == "Ligero":
        return math.sqrt(n2 / n1)
    if scheme == "LaBRADOR":
        b1, _ = labrador_proof_bytes(n1)
        b2, _ = labrador_proof_bytes(n2)
        if b1 is None or b2 is None:
            return None
        return b2 / b1
    if scheme in ("STARK", "Aurora"):
        # Illustrative only: the asymptotic ratio, not a point model.
        return (math.log2(n2) / math.log2(n1)) ** 2
    if scheme == "Bulletproofs":
        return None
    raise ValueError(f"unknown scheme: {scheme}")


def migration_costs(n_constraints: int) -> dict:
    """On-chain cost sketch at one circuit size.

    Proof bytes multiplied by a flat 16 gas/byte calldata rate
    (EIP-2028: 16 gas per non-zero calldata byte) — a transparent,
    WORST-CASE sketch, not a measured gas figure: it assumes every
    calldata byte is non-zero, so 16 gas/byte is the maximum per
    byte (zero bytes cost 4 gas). Groth16/PLONK verification also
    needs pairing operations; the sketch covers calldata only and
    says so. A scheme unmodelled at this size (LaBRADOR beyond
    2^20) gets null costs, not an invented figure. A band entry
    (STARK) also records the gas range computed from the band.
    """
    table = proof_size_table(n_constraints)
    out = {}
    for name, entry in table.items():
        b = entry["bytes"]
        if b is None:
            out[name] = {
                "proof_bytes_point": None,
                "calldata_gas_at_16_per_byte": None,
                "kind": "unmodelled",
            }
            continue
        point = b if isinstance(b, int) else sum(b) // 2
        cost = {
            "proof_bytes_point": point,
            "calldata_gas_at_16_per_byte": point * 16,
            "kind": entry["kind"],
        }
        if isinstance(b, list):
            cost["calldata_gas_range"] = [b[0] * 16, b[1] * 16]
        out[name] = cost
    return out
