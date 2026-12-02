# Research Report: Quantum Exposure of Zero-Knowledge Proof Systems

Research date: 2026-12-02. All facts below were verified against the
primary source named in each row on that date. Figures marked
SECONDARY are taken from a paper/standard, not measured in this
environment. No figure in this report was produced by running a
production prover; local measurements in this pack are limited to the
toy models in `model/proof_demo.py` and are labelled MEASURED.

## 1. The quantum threat, precisely

Shor's algorithm (Shor 1994, SIAM J. Comput. 26(5), 1997,
arXiv:quant-ph/9508027) solves integer factorisation and the discrete
logarithm problem in polynomial time on a sufficiently large
fault-tolerant quantum computer. The elliptic-curve discrete
logarithm problem (ECDLP) falls to the same period-finding machinery
(Proos–Zalka 2003; Roetteler et al., ASIACRYPT 2017,
arXiv:1706.06752). Consequences verified against the sources:

- RSA, Diffie–Hellman, ECDH, ECDSA, EdDSA: broken outright once a
  cryptographically relevant quantum computer (CRQC) exists. Making
  keys longer does not help against a polynomial-time attack.
- Symmetric ciphers and hash functions face only Grover's algorithm
  (quadratic speedup): AES-256 and SHA-256 survive with larger
  parameters. NIST IR 8547 (October 2026) proposes deprecating RSA/ECC
  after 2030 and disallowing them after 2035.
- NIST standardised the first post-quantum replacements in August
  2024: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).

Source: Shor 1997; NIST IR 8547 summary as reported by
cryptographyacademy.com and encryptionconsulting.com (both read
2026-12-02); https://eprint.iacr.org/2018/046 (STARK paper, §1, on
harvest-now-decrypt-later exposure of archived proofs).

## 2. Discrete-log / pairing systems (Shor-vulnerable)

### Groth16 — Jens Groth, EUROCRYPT 2016, ePrint 2016/260

- Proof: exactly 3 group elements; verification is a single pairing
  product equation using 3 pairings (abstract, ePrint 2016/260).
- Size: 128 bytes compressed on BN254 (2×32 B G1 + 64 B G2);
  192 bytes in Zcash Sapling on BLS12-381 (48 + 96 + 48, Zcash
  protocol specification, cited by greyarealabs.co, read 2026-12-02);
  ~200 bytes uncompressed per ZKP MOOC Lecture 2 table
  (verifier ~1.5 ms).
- Setup: trusted, per circuit. The structured reference string is
  circuit-specific; a new circuit needs a new ceremony. Toxic waste
  (τ, α, β, γ, δ) breaks soundness for that circuit if leaked.
- Assumption: pairing / discrete logarithm (generic bilinear group
  model). NOT post-quantum. Deployed in Zcash Sapling shielded
  transactions, Filecoin, Tornado Cash, Semaphore.
- Exposure: soundness AND the setup's secrecy both die under Shor.
  Archived Groth16 proofs lose soundness retroactively; the
  underlying statements were never private-by-construction in the
  same way (the witness is hidden by zero knowledge, but the proof's
  validity guarantee evaporates).

### PLONK — Gabizon, Williamson, Ciobotaru, ePrint 2019/953

- Proof: constant size. 480 bytes over a 256-bit field per the
  original construction (buildwithparasol.io, citing GWC19 Tables 1–2);
  768–928 bytes in common implementations (spark.money glossary).
- Setup: universal and updatable structured reference string (SRS):
  one ceremony serves any circuit up to a size bound; new
  participants can add randomness at any time. Still a trusted setup
  when instantiated with KZG commitments.
- Assumption: KZG polynomial commitments rest on the discrete
  logarithm assumption (plus the pairing for verification). NOT
  post-quantum. PLONK with FRI commitments instead of KZG (Plonky2 /
  Plonky3) is a different, hash-based system — see §3.
- Deployed: Aztec, zkSync Era, Polygon zkEVM, Scroll (PLONK
  variants TurboPLONK / UltraPLONK / FFLONK).

### Bulletproofs — Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell,
IEEE S&P 2018, ePrint 2017/1066

- Proof: 2·log2(n) + 9 group and field elements for a range proof
  (abstract, ePrint 2017/1066). A 64-bit range proof is 672 bytes
  (21 elements × 32 B); Bulletproofs+ 576 B, Bulletproofs++ 416 B
  (spark.money glossary).
- Setup: none. Relies only on the discrete logarithm assumption
  (Pedersen commitments + inner-product argument).
- Prover and verifier time are linear in n (abstract). Verification
  does not stay constant as the statement grows — the price of
  having no setup.
- Exposure nuance (important, from the paper via qdaycountdown.com,
  read 2026-12-02): Pedersen commitments are perfectly hiding, so
  privacy of a committed value SURVIVES a discrete-log break; but
  soundness is lost — an attacker who breaks discrete logs "could
  generate acceptable range proofs for a value outside the correct
  range". So Bulletproofs lose integrity under Shor but keep
  confidentiality. Deployed in Monero since October 2018 (typical
  two-output transaction 13.2 KB → 2.5 KB).

## 3. Hash-based systems (Shor-resistant)

### STARKs — Ben-Sasson, Bentov, Horesh, Riabzev, ePrint 2018/046

- Assumption: collision-resistant hash functions only. Transparent
  (no trusted setup, public randomness only). Post-quantum secure
  by construction.
- Proof size O(log² n); verifier polylogarithmic; prover
  O(n log n). Production proofs 50–200 KB (StarkNet/Cairo,
  Plonky2/3, Risc0 — ungovernable.tech, version anchors checked
  2026-11-14). The 2018 paper states STARK proofs were then
  "roughly 1000× shorter" the other way — i.e. SNARK proofs were
  ~1000× shorter than STARK proofs (ePrint 2018/046, via
  greyarealabs.co).
- Cost: proof size is the trade (100–1000× a Groth16 proof), and
  on-chain verification is ~1M gas for a Cairo proof.

### Ligero — Ames, Hazay, Ishai, Venkitasubramaniam, ACM CCS 2017,
DOI 10.1145/3133956.3134104; extended version ePrint 2022/1608

- Assumption: any collision-resistant hash function; no trusted
  setup, no public-key cryptography. Non-interactive via
  Fiat–Shamir in the random-oracle model.
- Communication O(√n) in the verification-circuit size.
  SHA-256 preimage at 2⁻⁴⁰ soundness: ~44 KB proof, prover 140 ms,
  verifier 62 ms (CCS'17 abstract); the extended version refines
  this to ~35 KB.
- Note: proof size beats STARKs for small-to-medium circuits but
  the √n scaling loses to log²n systems at very large circuits
  (break-even vs circuit size at ~3 million gates, CCS'17).
- Deployment note: the Ligero IOP is the basis of Ligetron, a zkVM
  handling billions of constraints (Cascudo, Hazay,
  Venkitasubramaniam 2026, ePrint 2026/2681).

### Aurora — Ben-Sasson, Chiesa, Riabzev, Spooner, Virza, Ward,
EUROCRYPT 2019, ePrint 2018/828

- Assumption: hash functions in the random-oracle model; transparent
  setup; "plausibly post-quantum secure" (abstract).
- Proof size O(log² n); prover O(n log n) field operations;
  verifier O(n). At 128 bits of security, proofs under 250 KB even
  for several million constraints — more than 10× shorter than prior
  SNARGs with similar features (abstract).
- Implemented in libiop (scipr-lab/libiop). Talk figures (Stanford
  Blockchain Conference 2019): proving time for millions of gates
  "mere minutes", proofs "on the order of 10–20 KB" for the
  evaluated instances — the abstract's 250 KB is the upper bound
  for several-million-constraint instances, not the typical size.

## 4. Lattice-based systems (Shor-resistant, newest)

### LaBRADOR — Beullens, Seiler, CRYPTO 2023, ePrint 2022/1341

- Assumption: Module-SIS (Module Short Integer Solution) over
  polynomial rings. Recursive amortisation; Ajtai commitments.
- Proof size: 47–58 KB for R1CS mod 2⁶⁴+1 with 2¹⁰–2²⁰
  constraints at 128-bit security; 58 KB at 2²⁰ constraints — "an
  order of magnitude more compact than previous quantum-safe proofs"
  (abstract). Asymptotically O(log n) proof size, prover/verifier
  dominated by O(n) modular multiplications.
- Maturity caveats (found in research, must be carried into the
  roadmap):
  - Wang & Xiang (IACR News, 19 Nov 2026, ePrint): the concrete
    parameter-selection strategy "can fail to preserve completeness,
    even for valid binary R1CS witnesses"; inconsistencies in
    recursive relation transformations and probability bounds.
    Repairs proposed; parameters must be re-derived, not copied.
  - zksecurity blog: three LaBRADOR implementations broken;
    NTT-friendly rings break soundness.
  - IBM Research (CCS 2026, 16 Nov 2026): first concrete
    zero-knowledge LaBRADOR construction (with Lyubashevsky et al.
    linear-size ZK); lattice proofs "under 100 KB for arbitrarily
    large statements" and "the smallest, and often fastest provers,
    out of all post-quantum schemes".

### Shockwave / lattice R1CS — Gajland et al., ePrint 2022/1048

- First concretely efficient sublinear lattice ZK for R1CS; proof
  10.79 MB for 2²⁴ constraints (128-bit field), vs Ligero 31.83 MB
  at the same size; 2–3× smaller than Ligero for large instances.
  Included as the "lattice is not yet compact at moderate sizes"
  data point: lattice proofs beat hash-based ones only at large
  statement sizes; below ~2²⁰ constraints Aurora/Ligero are smaller
  in absolute terms.

## 5. What this pack measures locally vs what it cites

MEASURED (this machine, stdlib Python only):
- SHA-256 Merkle-tree commitment/proof/verify timings and sizes at
  2¹⁰–2²⁰ leaves (the hash-based commitment core shared by STARK,
  Ligero, Aurora).
- A miniature polynomial-commitment opening (Merkle over evaluations)
  with Fiat–Shamir challenges, including tamper detection.
- A toy elliptic curve over a small prime field: group law checks
  and a brute-force discrete-log recovery that succeeds in
  milliseconds — demonstrating the assumption structure (same math,
  tiny parameters) and why parameter size is the whole security
  story for DLP systems.

COMPUTED FROM PUBLISHED PARAMETERS (labelled as such): proof sizes
at 2¹⁰/2¹⁶/2²⁰/2²⁴ constraints for all seven systems, from the
formulas and anchor points in §2–§4. These are arithmetic on
published numbers, not new measurements.

SECONDARY (paper/standard figures, not re-measured): every prover /
verifier time quoted for Groth16, PLONK, Bulletproofs, STARK,
Ligero, Aurora, LaBRADOR. No production prover was run in this
environment; no such figure is presented as measured here.

## 6. Community / practitioner notes (niche sources)

- ZKP MOOC Lecture 2 table (dple.github.io, 2024): Groth16
  ~200 B proof, ~1.5 ms verifier, per-circuit trusted setup,
  post-quantum: No.
- The "STARKs vs Groth16" practitioner consensus (h33.ai, spark.money,
  ungovernable.tech, all read 2026-12-02): Groth16 stays the
  cheapest verifier on-chain; STARKs trade 100–1000× proof size
  for transparency and quantum resistance; the production pattern
  is STARK → Groth16 wrapping (RISC Zero) for on-chain cheapness,
  which re-introduces the quantum-vulnerable layer at the wrap.
- qdaycountdown.com (read 2026-11-11, cited 2026-12-02): the only
  surveyed systems whose privacy survives Shor are the
  perfectly-hiding ones (Bulletproofs/Pedersen); Groth16/KZG
  soundness is lost and archived proofs become forgeable.

## 7. Source list (all accessed 2026-12-02)

1. https://eprint.iacr.org/2016/260 — Groth16.
2. https://eprint.iacr.org/2019/953 — PLONK.
3. https://eprint.iacr.org/2017/1066 — Bulletproofs.
4. https://eprint.iacr.org/2018/046 — STARKs.
5. https://doi.org/10.1145/3133956.3134104 — Ligero (CCS'17).
6. https://eprint.iacr.org/2018/828 — Aurora.
7. https://eprint.iacr.org/2022/1341 — LaBRADOR.
8. https://eprint.iacr.org/2022/1048 — lattice R1CS (Shockwave lineage).
9. https://eprint.iacr.org/2026/2681 — Ligero-IOP improvements (2026).
10. https://arxiv.org/abs/quant-ph/9508027 — Shor 1997.
11. https://arxiv.org/abs/1706.06752 — Roetteler et al., ECDLP resource estimates.
12. https://www.iacr.org/cryptodb/data/paper.php?pubkey=29332 — Aurora record.
13. https://www.iacr.org/cryptodb/data/paper.php?pubkey=33229 — LaBRADOR record.
14. https://iacr.org/news/item/30566 — Wang & Xiang LaBRADOR parameter critique, 19 Nov 2026.
15. https://research.ibm.com/publications/a-toolkit-for-succinct-lattice-based-zero-knowledge-proofs — IBM CCS 2026.
16. https://blog.zksecurity.xyz/posts/labrador/ and /labrador-bugs/ — implementation breaks.
17. https://qdaycountdown.com/are-zero-knowledge-proofs-quantum-safe/ — per-system quantum-safety survey.
18. https://dple.github.io/posts/2024/4/trusted-setup-groth16/ — ZKP MOOC comparison table.
19. https://www.spark.money/glossary/plonk , /bulletproofs — implementation sizes.
20. https://www.buildwithparasol.io/blog/what-is-plonk-and-why — PLONK 480 B figure.
21. https://crypto.stanford.edu/~dabo/pubs/abstracts/bulletproofs.html — Bulletproofs abstract.
22. https://acmccs.github.io/papers/p2087-amesA.pdf — Ligero CCS'17 PDF.
23. https://kouloumos.com/bitcointranscripts.github.io/stanford-blockchain-conference/2019/aurora-transparent-succinct-arguments-r1cs/ — Aurora talk transcript.
