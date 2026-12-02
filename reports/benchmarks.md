# Benchmarks

Methodology, published proof-size tables, and measured toy-model
results. Read the labels: every timing in this document is a
**toy-model local timing, NOT production performance**. No production
prover was run in this environment; the only code executed locally
is the standard-library toy models in `model/proof_demo.py`
(SHA-256 Merkle trees, a miniature polynomial opening, and a toy
elliptic curve over a 31-bit field). What the pack can honestly
compare is the *structure* — proof-size formulas from published
parameters, scaling laws, tamper behaviour, and the assumption
registry — not production prover speed.

## 1. Methodology

- Harness: `model/run.py` (entry point), `model/parameters.py`
  (published tables with sources), `model/zk_models.py` (proof-size
  formulas and the assumption registry), `model/proof_demo.py`
  (toy models). Standard library only; nothing is installed at
  reproduce time.
- Machine: this VM. Python: CPython 3.12.3. The live-collected
  environment of any run is recorded in `outputs/provenance.json`,
  never in `outputs/results.json` — a fresh runner must not be
  misidentified as this machine.
- Repetitions: fixed counts per operation, never derived from a
  wall-clock probe (a timing-derived count would make the timing
  structure itself non-reproducible). Merkle operations 5 reps;
  polynomial commit/open 5 reps; toy-curve scalar multiplication
  5 reps; DLP brute force 3 reps; Fiat-Shamir 1,000 challenges
  timed together with the per-call value reported. Every reported
  figure states its reps. Median and the full sample list are
  recorded in `outputs/timings.json`.
- Deterministic outputs (`outputs/results.json`,
  `outputs/sizes_table.txt`, `outputs/kat_selftest.log`) reproduce
  byte-for-byte; wall-clock artifacts (`outputs/timings.json`,
  `outputs/benchmark.log`, `outputs/provenance.json`) are recorded
  unedited and integrity-pinned by the snapshot manifest.

## 2. Proof sizes from published parameters (COMPUTED-FROM-PUBLISHED)

Proof size at four circuit sizes, computed from the published
anchors and formulas in `model/zk_models.py`. Kinds: point =
closed-form published figure; range = published production band;
upper-bound = published upper bound only; model = anchored scaling
model (see the basis). Bulletproofs is a 64-bit range proof, not a
general-circuit proof; its row is the range-proof size.

| scheme | 2^10 | 2^16 | 2^20 | 2^24 | kind |
|---|---|---|---|---|---|
| Groth16 | 128 | 128 | 128 | 128 | point |
| PLONK | 480 | 480 | 480 | 480 | point |
| Bulletproofs | 672 | 672 | 672 | 672 | point-range-proof-64bit |
| STARK | 50,000–200,000 | 50,000–200,000 | 50,000–200,000 | 50,000–200,000 | range |
| Ligero | 8,568 | 68,550 | 274,202 | 1,096,808 | model |
| Aurora | 250,000 | 250,000 | 250,000 | 250,000 | upper-bound |
| LaBRADOR | 47,000 | 53,600 | 58,000 | unmodelled | model |

Bases: Groth16 128 bytes = 3 group elements (2×G1 32 B + 1×G2
64 B, compressed BN254, ePrint 2016/260); 192 bytes in Zcash
Sapling on BLS12-381. PLONK 480 bytes over a 256-bit field (GWC19,
ePrint 2019/953). Bulletproofs 672 bytes = (2·log2(64)+9) elements
× 32 B (ePrint 2017/1066). STARK 50,000–200,000 bytes production
band. Ligero model: square-root scaling from the CCS'17 anchor of
44,000 bytes for a SHA-256 preimage at 2^-40 soundness. Aurora
250,000 bytes upper bound at 128-bit security for several-million
constraints (EUROCRYPT 2019). LaBRADOR 58,000 bytes at 2^20
constraints and 47,000 bytes at 2^10 (CRYPTO 2023); unmodelled
beyond 2^20 — the published anchors end there, so no figure is
asserted at 2^24.

The full table is `outputs/sizes_table.txt`.

## 3. Scaling: proof size growth from 2^10 constraints

Growth factors from 2^10 constraints, each with its own basis —
they are not all the same kind of number, and the table in
`outputs/sizes_table.txt` records the basis per scheme:

- Ligero grows 32× by 2^20 constraints and 128× by 2^24.
  Model-derived: the ratio follows from the pack's own anchored
  square-root Ligero model (8,568 → 274,202 → 1,096,808 bytes;
  the ratio of the truncated model outputs is 32.00× / 128.01×,
  the square-root law gives exactly 32× / 128×).
- STARK and Aurora grow 5.76× by 2^24. Illustrative only: the
  ratio is the pure asymptotic O(log² n) consequence
  ((24/10)² = 5.76), not a measured or model-derived point growth
  — STARK sizes are a 50,000–200,000-byte production band and
  Aurora is a 250,000-byte upper bound, so there is no point
  figure to grow.
- LaBRADOR grows 1.23× from 2^10 to 2^20 constraints (58,000 /
  47,000, model-derived within its published anchors) and is
  unmodelled at 2^24: the published anchors end at 2^20, so no
  growth figure is asserted there.
- Groth16 and PLONK stay constant at 1×: their closed-form proof
  sizes do not depend on constraint count.
- Bulletproofs does not appear in constraint-count scaling at all:
  a 64-bit range proof is 672 bytes at every circuit size — a
  fixed-size range proof does not scale with R1CS constraint
  count.

The practical reading: at 2^10 constraints the quantum-safe
systems are already 67–1,953× larger than Groth16 (8,568–250,000
bytes vs 128 bytes; the low end is Ligero's 8,568-byte model
figure, the high end Aurora's 250,000-byte upper bound); at 2^24
the gap widens for Ligero (1,096,808 bytes, 8,569×) while
LaBRADOR is unmodelled beyond 2^20.

## 4. Toy-model timings (MEASURED, this machine only)

| operation | median | reps |
|---|---|---|
| fiat_shamir_per_call | < 0.02 ms | 1 (1,000 challenges) |
| merkle_verify_1024 | < 0.02 ms | 5 |
| merkle_verify_16384 | < 0.02 ms | 5 |
| ec_scalar_mul | 0.0673 ms | 5 |
| merkle_prove_1024 | 0.817 ms | 5 |
| merkle_build_1024 | 1.539 ms | 5 |
| poly_commit_open_1024 | 8.273 ms | 5 |
| merkle_build_16384 | 25.621 ms | 5 |
| dlp_bruteforce_200000 | 351.119 ms | 3 |

The fastest operation is fiat_shamir_per_call (a single SHA-256
challenge derivation). The slowest operation is dlp_bruteforce_200000
(recovering a 150,000-step discrete log on the toy curve by repeated
addition). The ranking is stable across
runs because the magnitudes are separated by orders of magnitude:
the slowest toy operation is ~192,000× the fastest. None of these
numbers is a production prover time: the Merkle timings are
pure-Python SHA-256 over 1,024–16,384 leaves, and the DLP time is
a brute-force search on a deliberately tiny 31-bit field — the
demonstration is that the search succeeds at all on toy
parameters, not how fast it runs.

## 5. Tamper behaviour (MEASURED)

All tamper tests fail verification, as they must: a flipped leaf
byte, a flipped proof sibling, and a wrong Merkle root all fail;
a tampered polynomial evaluation fails its opening. The full
outcome table is `outputs/results.json` `demos.merkle.*` and
`demos.poly_commit`. In short: all tamper tests fail.

## 6. Migration cost sketch (COMPUTED-FROM-PUBLISHED)

Calldata only, at a flat 16 gas per non-zero calldata byte
(EIP-2028), for a 2^20-constraint circuit. This is a transparent,
worst-case sketch, not a measured gas figure: it assumes every
calldata byte is non-zero, so 16 gas/byte is the maximum per byte
(zero bytes cost 4 gas). Groth16/PLONK verification also needs
pairing operations, which the sketch does not cover.

- Groth16: 128 bytes → 2,048 gas of calldata.
- PLONK: 480 bytes → 7,680 gas of calldata.
- Bulletproofs (64-bit range): 672 bytes → 10,752 gas of calldata.
- LaBRADOR: 58,000 bytes → 928,000 gas of calldata.
- Ligero: 274,202 bytes → 4,387,232 gas of calldata.
- STARK: 50,000–200,000 bytes → 800,000–3,200,000 gas of calldata.
- Aurora: up to 250,000 bytes → up to 4,000,000 gas of calldata.

The on-chain cost of a quantum-safe proof is two to three orders
of magnitude above Groth16 calldata. That is the central
migration tension: the cheapest verifier on-chain is the one
Shor breaks.
