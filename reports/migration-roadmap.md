# Post-Quantum Zero-Knowledge Migration Roadmap

A staged plan for moving zero-knowledge proof usage from
Shor-vulnerable discrete-log systems to hash- and lattice-based
systems. Figures are the published values from
`reports/benchmarks.md` section 2; nothing here is a production
measurement from this pack.

## 1. Where the exposure sits

| system | assumption | Shor-vulnerable | setup | proof (2^20 constraints) |
|---|---|---|---|---|
| Groth16 | pairing / discrete log | yes | per-circuit trusted | 128 B |
| PLONK (KZG) | discrete log | yes | universal trusted | 480 B |
| Bulletproofs | discrete log | yes (soundness) | none | 672 B (64-bit range) |
| STARK | hash only | no | none | 50,000–200,000 B |
| Ligero | hash only | no | none | 274,202 B (model) |
| Aurora | hash only | no | none | < 250,000 B |
| LaBRADOR | Module-SIS | no | none | 58,000 B |

Three distinct exposures, not one: (a) soundness — a CRQC forges
proofs for false statements in every discrete-log system;
(b) setup secrecy — Groth16/PLONK toxic waste becomes recoverable
in the sense that the discrete-log hardness protecting the SRS
evaporates (the ceremony's security argument dies with the
assumption); (c) retroactive forgery — archived proofs become
forgeable, so any long-lived attestation (identity, credentials,
audit trails) verified years later cannot be trusted. Bulletproofs
are the exception on privacy only: Pedersen commitments are
perfectly hiding, so a committed value stays hidden after a
discrete-log break — but the range proof itself becomes forgeable,
so integrity is still lost.

## 2. Recommended sequence

### Phase 0 — Inventory (now, no cryptography changes)

List every place a discrete-log proof is produced, verified, or
stored: shielded pools, rollup validity proofs, range proofs on
confidential amounts, identity/credential attestations, and any
archived proof a future verifier will re-check. For each, record
the system, the circuit, the proof's lifetime (how long its
validity must hold), and whether the proof is stored. Long-lived
stored proofs are the urgent set: they are exposed to retroactive
forgery the day a CRQC exists, and migration after that day cannot
repair them.

### Phase 1 — Stop the bleeding: hybrid wrapping

Do not rip out Groth16/PLONK where on-chain verification cost
dominates. Instead, wrap: prove the statement with a
quantum-safe system (STARK or LaBRADOR) and wrap that proof in a
Groth16 proof for on-chain verification — the RISC Zero pattern.
This buys quantum-safe soundness for the statement while keeping
cheap verification, BUT the wrap itself is Shor-vulnerable: a
CRQC breaks the outer Groth16 layer and can forge the wrapped
proof. The wrap is a bridge, not a destination; it must be
labelled as such in any deployment, with a dated plan to remove
it. The failure mode of treating the wrap as the migration is
documented in `reports/failure-modes.md` section 2.3.

### Phase 2 — Transparent systems for new circuits

All NEW circuits use a transparent, hash-based system: STARK
(Plonky3 / Cairo) where prover speed and ecosystem maturity
matter, Aurora/Ligero where the circuit is small enough that
their concrete sizes win. No new trusted setup is ever created:
every new ceremony is a new long-lived liability. At 2^20
constraints the proof-size cost is 58,000–274,202 bytes vs 128 —
budget calldata and verification gas accordingly (see
`reports/benchmarks.md` section 6: 928,000–4,387,232 gas of
calldata at 2^20 constraints).

### Phase 3 — Lattice proofs where size matters

LaBRADOR is the smallest concrete point figure among the
quantum-safe systems at large circuit sizes (58,000 bytes at 2^20
constraints, vs Aurora's < 250,000 upper bound and Ligero's
274,202 model figure; STARK production proofs are a
50,000–200,000-byte band, so a STARK proof can be smaller — the
comparison is a point estimate against a band), and
IBM's CCS 2026 work adds zero knowledge with proofs under 100 KB
for arbitrarily large statements. Adopt it only after the
parameter caveats are resolved: Wang & Xiang (IACR News, 19 Nov
2026) showed the published parameter-selection strategy can fail
completeness for valid binary R1CS witnesses, and three
implementations were broken by NTT-friendly ring choices
(zksecurity). Do not copy LaBRADOR parameters from the paper;
re-derive them with the repairs, and pin the implementation to an
audited codebase. Until then, LaBRADOR is Phase 3, not Phase 2.

### Phase 4 — Retire the discrete-log systems

Retire Groth16/PLONK/Bulletproofs in order of proof lifetime:
long-lived attestations first, then rollup validity proofs, then
short-lived range proofs (which keep their privacy under Shor and
can be last). Each retirement needs a migration of stored proofs:
re-prove the underlying statements under the new system where the
witness still exists; where it does not, the old proof's validity
window must be closed explicitly with a dated sunset, not left
open.

## 3. What NOT to do

- Do not "upgrade" PLONK by swapping KZG for a lattice
  commitment and calling it done: the rest of the protocol
  (permutation argument, Fiat-Shamir, field choice) must be
  re-analysed under the new assumption.
- Do not treat Bulletproofs' surviving privacy as surviving
  security: soundness is gone, so a forged range proof can mint
  value from nothing.
- Do not deploy LaBRADOR from the CRYPTO 2023 parameters
  verbatim (see Phase 3).
- Do not assume a larger hash output fixes a broken
  Fiat-Shamir transform: the transform's soundness is a separate
  analysis from the hash's collision resistance.

## 4. Open questions

- Production prover/verifier times for STARK, Aurora, Ligero and
  LaBRADOR at PFTL-relevant circuit sizes were not measured in
  this pack (no production prover was run here). They are
  SECONDARY figures from the papers.
- The concrete cost of on-chain STARK verification at current gas
  prices for PFTL's circuits is not computed here; it needs a
  real circuit and a real verifier contract.
- Whether NIST standardises a lattice-based ZK system (there is
  no FIPS for ZK proofs as of 2 Dec 2026) affects the
  long-term choice between hash-based and lattice-based systems.
