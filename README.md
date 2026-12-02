# Post-Quantum Zero-Knowledge Migration Evidence Pack

Audit of the quantum exposure of zero-knowledge proof systems
relevant to privacy and scaling (Groth16, PLONK, Bulletproofs —
all discrete-log based and Shor-vulnerable), evaluation of
lattice-based and hash-based alternatives (Ligero, Aurora,
STARKs, LaBRADOR) on proof size, prover/verifier time and
trusted-setup requirements, and a migration roadmap with runnable
benchmarks.

## Contents

- `research/research-report.md` — research-first report: every
  technical fact verified against its primary source, with dates.
- `model/` — the runnable pack:
  - `parameters.py` — published parameter tables with sources.
  - `zk_models.py` — proof-size formulas and the
    hardness-assumption registry.
  - `proof_demo.py` — toy models: SHA-256 Merkle commitments,
    polynomial-commitment opening, toy elliptic curve with
    brute-force discrete-log recovery.
  - `run.py` — benchmark runner (writes `outputs/`, runs 152
    fail-closed checks).
  - `selftest.py` — 47 deterministic KAT-style self-tests.
- `outputs/` — unedited logs and results: `results.json`
  (deterministic), `sizes_table.txt` (deterministic),
  `timings.json` (wall clock, snapshot-hashed),
  `benchmark.log`, `kat_selftest.log`, `provenance.json`.
- `reports/` — `benchmarks.md`, `claim-index.md` (31 claims with
  exact output pointers), `migration-roadmap.md`,
  `failure-modes.md`.
- `scripts/` — `run_all.sh`, `clean_reproduce.sh`,
  `verify_digests.sh`, `make_manifests.sh`, `mutation_tests.py`,
  `check_claims.py`, `check_narrative.py`.
- `CITATIONS.md` — every source for every claim.
- `SHA256SUMS`, `outputs/SHA256SUMS`,
  `outputs/SNAPSHOT-SHA256SUMS`, `MANIFESTS.md` — digests.

## Reproduce

```sh
bash scripts/run_all.sh        # self-tests, benchmarks, manifests, mutation tests
bash scripts/clean_reproduce.sh # fresh-copy byte-identical reproduction proof
sh scripts/verify_digests.sh   # verify all three manifests
python3 scripts/check_claims.py
python3 scripts/check_narrative.py
```

Standard library only; no network at run time. Python 3.12.3.

## Headline findings

1. Groth16 (128 B), PLONK (480 B) and Bulletproofs (672 B for a
   64-bit range) all rest on the discrete logarithm / pairing
   assumptions Shor's algorithm breaks in polynomial time.
   Their soundness dies with a cryptographically relevant quantum
   computer; archived proofs become forgeable retroactively.
2. Bulletproofs keep privacy after a discrete-log break
   (Pedersen commitments are perfectly hiding) but lose
   soundness — a forged range proof can mint value.
3. Hash-based systems (STARK, Ligero, Aurora) are
   Shor-resistant by construction but cost 50,000–274,202 bytes
   per proof at 2^20 constraints — up to ~2,142× a Groth16 proof —
   and 800,000–4,387,232 gas of calldata.
4. LaBRADOR (lattice, Module-SIS) is the smallest concrete point
   figure among the quantum-safe systems at 2^20 constraints:
   58,000 bytes. (STARK production proofs are a 50,000–200,000-byte
   band, so a STARK proof can be smaller — the comparison is a
   point estimate against a band.) But its published parameters can
   fail completeness (Wang & Xiang, Nov 2026) and three
   implementations were broken — re-derive parameters, do not
   copy them.
5. Wrapping a STARK in Groth16 for cheap on-chain verification
   re-introduces the quantum-vulnerable layer at the wrap. The
   wrap is a bridge with a dated removal plan, not a migration.
6. Migration order: inventory long-lived stored proofs first,
   hybrid-wrap, new circuits on transparent systems only, lattice
   proofs in Phase 3 after the parameter caveats are resolved,
   retire discrete-log systems by proof lifetime.

## Labels

- MEASURED: produced by this pack's toy-model harness.
- COMPUTED-FROM-PUBLISHED: arithmetic on published anchors.
- SECONDARY: figure from a named paper/standard, not
  re-measured here.
- UNTESTABLE: could not be tested here (2 claims, C29–C30).
