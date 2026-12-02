"""Published parameters for zero-knowledge proof systems.

Every number in this module is a SECONDARY figure: taken from the
paper or specification named in the ``source`` field, not measured in
this environment. The benchmark runner (model/run.py) computes proof
sizes from these published anchors and formulas; the results are
labelled COMPUTED-FROM-PUBLISHED in outputs/results.json. The only
MEASURED figures in this pack are the toy-model timings in
outputs/timings.json (Merkle commitments, polynomial openings, toy
elliptic-curve discrete logs), which are produced locally by
model/proof_demo.py.

Curve / element sizes used by the formulas:
  BN254 compressed: G1 = 32 B, G2 = 64 B (Groth16 proof = 2*32 + 64).
  BLS12-381: G1 = 48 B, G2 = 96 B (Zcash Sapling Groth16 = 192 B).
  secp256k1 compressed point / 256-bit scalar: 32 B (Bulletproofs).
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Scheme registry: hardness assumption, setup, Shor exposure.
# ---------------------------------------------------------------------------
# assumption_class: one of "pairing-dlp", "discrete-log", "hash",
#   "lattice".  shor_vulnerable is derived from the class in
#   zk_models.py and cross-checked there; the literal below is the
#   human-readable record and must agree with the derivation.
SCHEMES = {
    "Groth16": {
        "family": "pairing SNARK",
        "paper": "Groth, EUROCRYPT 2016",
        "eprint": "2016/260",
        "url": "https://eprint.iacr.org/2016/260",
        "assumption": "discrete logarithm / pairing (generic bilinear group model)",
        "assumption_class": "pairing-dlp",
        "shor_vulnerable": True,
        "setup": "per-circuit trusted",
        "proof_elements": 3,
        "proof_bytes_bn254_compressed": 128,
        "proof_bytes_bls12381_sapling": 192,
        "verifier": "constant: 3 pairings, ~1.5 ms (ZKP MOOC Lecture 2)",
        "prover": "quasilinear in constraints",
        "deployed": "Zcash Sapling, Filecoin, Tornado Cash, Semaphore",
    },
    "PLONK": {
        "family": "universal SNARK (KZG)",
        "paper": "Gabizon, Williamson, Ciobotaru, 2019",
        "eprint": "2019/953",
        "url": "https://eprint.iacr.org/2019/953",
        "assumption": "discrete logarithm (KZG polynomial commitments)",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "setup": "universal updatable trusted (SRS)",
        "proof_elements": None,
        "proof_bytes_gwc19_256bit": 480,
        "proof_bytes_impl_range": (768, 928),
        "verifier": "constant: O(1) pairings",
        "prover": "quasilinear in constraints",
        "deployed": "Aztec, zkSync Era, Polygon zkEVM, Scroll",
    },
    "Bulletproofs": {
        "family": "discrete-log range proof (IPA)",
        "paper": "Bunz, Bootle, Boneh, Poelstra, Wuille, Maxwell, IEEE S&P 2018",
        "eprint": "2017/1066",
        "url": "https://eprint.iacr.org/2017/1066",
        "assumption": "discrete logarithm (Pedersen commitments)",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "setup": "none",
        "proof_elements_formula": "2*log2(n) + 9",
        "proof_bytes_64bit_range": 672,
        "proof_bytes_plus_64bit": 576,
        "proof_bytes_plusplus_64bit": 416,
        "verifier": "linear in n",
        "prover": "linear in n",
        "deployed": "Monero (since Oct 2018)",
        "privacy_note": "Pedersen commitments are perfectly hiding: privacy "
                        "survives a discrete-log break; soundness does not.",
    },
    "STARK": {
        "family": "hash-based transparent argument (FRI)",
        "paper": "Ben-Sasson, Bentov, Horesh, Riabzev, 2018",
        "eprint": "2018/046",
        "url": "https://eprint.iacr.org/2018/046",
        "assumption": "collision-resistant hash function",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "setup": "none (transparent)",
        "proof_bytes_production_range": (50_000, 200_000),
        "verifier": "polylogarithmic O(log^2 n)",
        "prover": "O(n log n)",
        "deployed": "StarkNet/Cairo, Plonky2/3, Risc0, Polygon",
    },
    "Ligero": {
        "family": "hash-based sublinear argument (MPC-in-the-head)",
        "paper": "Ames, Hazay, Ishai, Venkitasubramaniam, ACM CCS 2017",
        "eprint": "2022/1608",
        "doi": "10.1145/3133956.3134104",
        "url": "https://eprint.iacr.org/2022/1608",
        "assumption": "collision-resistant hash function",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "setup": "none (transparent)",
        "sha256_preimage_proof_bytes_ccs17": 44_000,
        "sha256_preimage_proof_bytes_extended": 35_000,
        "sha256_preimage_prover_ms": 140,
        "sha256_preimage_verifier_ms": 62,
        "soundness_error": "2^-40",
        "verifier": "sublinear O(sqrt n)",
        "prover": "O(n) with small constants",
        "deployed": "Ligetron zkVM (Ligero IOP)",
    },
    "Aurora": {
        "family": "hash-based transparent SNARG (FRI / univariate sumcheck)",
        "paper": "Ben-Sasson, Chiesa, Riabzev, Spooner, Virza, Ward, EUROCRYPT 2019",
        "eprint": "2018/828",
        "url": "https://eprint.iacr.org/2018/828",
        "assumption": "hash function in the random-oracle model",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "setup": "none (transparent)",
        "proof_bytes_upper_bound_128bit": 250_000,
        "verifier": "O(n)",
        "prover": "O(n log n) field operations",
        "deployed": "libiop reference implementation",
    },
    "LaBRADOR": {
        "family": "lattice-based recursive argument (Module-SIS)",
        "paper": "Beullens, Seiler, CRYPTO 2023",
        "eprint": "2022/1341",
        "url": "https://eprint.iacr.org/2022/1341",
        "assumption": "Module-SIS (Module Short Integer Solution)",
        "assumption_class": "lattice",
        "shor_vulnerable": False,
        "setup": "none (transparent)",
        "proof_bytes_2_10": 47_000,
        "proof_bytes_2_20": 58_000,
        "security_bits": 128,
        "r1cs_modulus": "2^64+1",
        "verifier": "O(n) modular multiplications",
        "prover": "O(n) modular multiplications",
        "deployed": "research implementations; IBM CCS 2026 zero-knowledge variant",
        "maturity_note": "Wang & Xiang (IACR News 19 Nov 2026): concrete "
                         "parameter selection can fail completeness; "
                         "parameters must be re-derived, not copied.",
    },
}

# Lattice R1CS reference point (Gajland et al., ePrint 2022/1048):
# proof 10.79 MB for 2^24 constraints vs Ligero 31.83 MB at the same
# size — the "lattice wins only at large sizes" data point.
SHOCKWAVE_R1CS = {
    "paper": "Gajland et al., ePrint 2022/1048",
    "url": "https://eprint.iacr.org/2022/1048",
    "constraints": 2 ** 24,
    "proof_bytes": 10_790_000,
    "ligero_proof_bytes_same_size": 31_830_000,
}

# Representative circuit sizes (R1CS constraints) for the size table.
CIRCUIT_SIZES = [2 ** 10, 2 ** 16, 2 ** 20, 2 ** 24]

# Element sizes (bytes) used by the closed-form proof-size formulas.
BN254_G1_COMPRESSED = 32
BN254_G2_COMPRESSED = 64
BLS12_381_G1_COMPRESSED = 48
BLS12_381_G2_COMPRESSED = 96
SECP256K1_ELEMENT = 32  # compressed point or 256-bit scalar

# ---------------------------------------------------------------------------
# Timing label: the local toy-model timings are NOT production
# performance. This literal is the fail-closed anchor: run.py's
# cross-check compares the recorded label against REQUIRED_TIMING_LABEL
# (defined in run.py), and the mutation tests flip this value and must
# trip xcheck/timing-label-source.
# ---------------------------------------------------------------------------
TIMING_LABEL = "toy-model local timings (pure-Python SHA-256 Merkle and small-field elliptic-curve demos); NOT production prover performance"

# Local toy-model benchmark configuration (deterministic sample counts).
TOY_CONFIG = {
    "merkle_leaves": [1024, 4096, 16384],
    "merkle_reps": 5,
    "poly_domain": 1024,
    "poly_reps": 5,
    # Toy elliptic curve: y^2 = x^3 + 7x + 11 over F_p, p = 2**31 - 1
    # (Mersenne prime, small enough for brute-force DLP in ms).
    "toy_curve_p": 2 ** 31 - 1,
    "toy_curve_a": 7,
    "toy_curve_b": 11,
    "dlp_secret": 150000,
    "dlp_search_bound": 200000,
    "dlp_reps": 3,
    "fiat_shamir_reps": 5,
}
