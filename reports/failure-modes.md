# Failure Modes

Ways each system in this pack can fail, what the pack does and
does not test, and what to watch for in a real deployment.

## 1. Discrete-log systems (Groth16, PLONK, Bulletproofs)

### 1.1 Shor's algorithm (the migration's whole point)

A cryptographically relevant quantum computer recovers private
keys from public keys and forges proofs in every system in this
section. Groth16 and PLONK lose soundness outright; Bulletproofs
lose soundness but keep privacy (Pedersen commitments are
perfectly hiding). No parameter increase repairs this: Shor is
polynomial-time at any key size. The pack demonstrates the
assumption structure, not the break: `model/proof_demo.py`
recovers a discrete log by brute force on a toy 31-bit curve in
~351 ms, showing the search succeeds when the field is small —
the production field size is the only thing standing between
that demo and a real break, and Shor removes even that.

### 1.2 Trusted-setup compromise (Groth16, PLONK)

If any ceremony participant keeps their toxic waste (or the
ceremony is run dishonestly), proofs for false statements can be
forged for that circuit (Groth16) or for all circuits under the
SRS bound (PLONK). Groth16 needs a fresh ceremony per circuit,
so the exposure surface grows with every new circuit. PLONK's
updatable SRS reduces this but does not remove it: the SRS is
still trusted. The pack does not run a ceremony and cannot test
ceremony honesty; it records the setup class in the assumption
registry (`outputs/results.json` `assumption_registry`).

### 1.3 Linear verification (Bulletproofs)

Bulletproofs verification is linear in the statement size, so a
large aggregated range proof is cheap to produce but expensive
to verify on-chain. A verifier that accepts Bulletproofs without
a size bound can be denial-of-serviced by a large proof. The
published figures (672 bytes for a 64-bit range proof) are for a
single range; aggregation changes the constants.

## 2. Hash-based systems (STARK, Ligero, Aurora)

### 2.1 Hash-function break

All three rest on collision-resistant hashing. A break of the
hash (classical or Grover-assisted) breaks soundness. Grover
only halves the effective strength, so doubling the hash output
restores the margin — unlike Shor, this failure is repairable by
parameter choice. The pack's Merkle demos use SHA-256; a
deployment should use the hash the system's security proof
assumes, with the output length the proof requires.

### 2.2 Fiat-Shamir misuse

All three are made non-interactive with the Fiat-Shamir
transform: the verifier's challenges are replaced by hashes of
the transcript. If the transcript hashed omits any prover
message, or the challenge is derived from a different domain
than the proof assumes, soundness collapses even with a perfect
hash. The pack's Fiat-Shamir demo (`model/proof_demo.py`) derives
the challenge from the commitment root plus a domain separator;
the self-tests check determinism and transcript-sensitivity.
What the pack does NOT test: a real multi-round Fiat-Shamir
transcript with all messages included.

### 2.3 The STARK-then-Groth16 wrap trap

Wrapping a STARK in a Groth16 proof for cheap on-chain
verification re-introduces the quantum-vulnerable layer at the
wrap. A deployment that wraps and then claims to be
post-quantum is wrong: the outer proof is forgeable by a CRQC.
The wrap is a cost bridge with a dated removal plan, not a
migration endpoint. See `reports/migration-roadmap.md` Phase 1.

### 2.4 Proof-size blowup

STARK proofs are 50,000–200,000 bytes in production and Aurora
up to 250,000 bytes; Ligero's square-root scaling reaches
1,096,808 bytes at 2^24 constraints in the anchored model. A
chain that verifies these on-chain pays 800,000–4,387,232 gas
of calldata at 2^20 constraints (benchmarks section 6). A
migration that ignores this ships proofs the chain cannot afford
to verify.

## 3. Lattice-based systems (LaBRADOR)

### 3.1 Parameter-selection failure (published, 2026)

Wang & Xiang (IACR News, 19 Nov 2026) constructed explicit
counterexamples showing LaBRADOR's concrete parameter-selection
strategy can fail to preserve completeness, even for valid
binary R1CS witnesses, and found inconsistencies in the
recursive relation transformations and probability bounds.
Repairs are proposed in the same work. Consequence: parameters
copied from the CRYPTO 2023 paper are not safe to deploy; they
must be re-derived with the repairs. The pack's LaBRADOR figures
(47,000–58,000 bytes) are the paper's published sizes, not
re-derived parameters.

### 3.2 Implementation breaks (published, 2026)

Three LaBRADOR implementations were broken (zksecurity blog):
the instinct to use NTT-friendly rings breaks soundness. The
implementation, not just the paper, is the security boundary.
No LaBRADOR implementation was run or audited in this pack.

### 3.3 Maturity

LaBRADOR is CRYPTO 2023; the first concrete zero-knowledge
construction with an implementation is IBM's CCS 2026 work.
There is no standardised lattice ZK system and no FIPS for ZK
proofs as of 2 Dec 2026. Treat lattice ZK as the Phase 3 system
in the roadmap, not the Phase 2 system.

## 4. Toy-model limits (what this pack does NOT prove)

- The toy elliptic curve (31-bit field) proves the group law and
  the brute-force DLP mechanics; it proves nothing about
  production curve security. Its whole point is that the DLP is
  breakable when parameters are small.
- The Merkle and polynomial-opening demos prove the commitment
  mechanics (tamper detection, opening verification) for a toy
  polynomial; they are not a STARK, Ligero, or Aurora prover.
- No production prover or verifier was executed; no prover /
  verifier time for any of the seven systems is measured here.
  Published prover/verifier times are SECONDARY figures from the
  papers, cited in `CITATIONS.md`.
- The Ligero and LaBRADOR sizes at circuit sizes other than the
  published anchors are MODEL outputs (anchored scaling), not
  measurements; they are labelled as such everywhere they appear.
