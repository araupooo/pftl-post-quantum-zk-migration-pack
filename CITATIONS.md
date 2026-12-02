# Citations

Every measured or specification-derived claim in this pack traces
to one of the sources below. All sources were read on 2026-12-02.
Labels in `reports/claim-index.md` say whether a figure is
MEASURED locally, COMPUTED-FROM-PUBLISHED, SECONDARY (from a
source below, not re-measured), or UNTESTABLE.

## Primary sources (papers and standards)

1. Jens Groth, "On the Size of Pairing-based Non-interactive
   Arguments", EUROCRYPT 2016. IACR ePrint 2016/260.
   https://eprint.iacr.org/2016/260
   — Groth16: 3 group elements, single pairing-product verification
   with 3 pairings, per-circuit trusted setup.
2. Ariel Gabizon, Zachary J. Williamson, Oana Ciobotaru, "PlonK:
   Permutations over Lagrange-bases for Oecumenical Noninteractive
   arguments of Knowledge", 2019. IACR ePrint 2019/953.
   https://eprint.iacr.org/2019/953
   — PLONK: universal updatable SRS, KZG commitments, 480-byte
   proof over a 256-bit field (Tables 1–2).
3. Benedikt Bünz, Jonathan Bootle, Dan Boneh, Andrew Poelstra,
   Pieter Wuille, Gregory Maxwell, "Bulletproofs: Short Proofs for
   Confidential Transactions and More", IEEE S&P 2018. IACR ePrint
   2017/1066. https://eprint.iacr.org/2017/1066
   — Bulletproofs: 2·log2(n)+9 elements, 672 bytes for a 64-bit
   range proof, no trusted setup, linear prover/verifier, discrete
   log assumption; Pedersen commitments perfectly hiding.
4. Eli Ben-Sasson, Iddo Bentov, Yinon Horesh, Michael Riabzev,
   "Scalable, transparent, and post-quantum secure computational
   integrity", 2018. IACR ePrint 2018/046.
   https://eprint.iacr.org/2018/046
   — STARKs: hash-only, transparent, proof O(log² n), prover
   O(n log n), verifier polylogarithmic.
   Production systems named in claim C04: StarkNet/Cairo —
   https://docs.starknet.io/ ; Plonky2 —
   https://github.com/0xPolygonZero/plonky2 (archived; deprecated
   in favour of Plonky3); Plonky3 —
   https://github.com/Plonky3/Plonky3. The 50–200 KB production
   band figure itself is from entry #24 (ungovernable.tech), not
   from these project pages.
5. Scott Ames, Carmit Hazay, Yuval Ishai, Muthuramakrishnan
   Venkitasubramaniam, "Ligero: Lightweight Sublinear Arguments
   Without a Trusted Setup", ACM CCS 2017, pp. 2087–2104.
   DOI 10.1145/3133956.3134104; extended version IACR ePrint
   2022/1608. https://eprint.iacr.org/2022/1608
   — Ligero: hash-only, O(√n) communication, SHA-256 preimage
   ~44 KB (CCS'17) / ~35 KB (extended), prover 140 ms, verifier
   62 ms at 2^-40 soundness.
6. Eli Ben-Sasson, Alessandro Chiesa, Michael Riabzev, Nicholas
   Spooner, Madars Virza, Nicholas P. Ward, "Aurora: Transparent
   Succinct Arguments for R1CS", EUROCRYPT 2019. IACR ePrint
   2018/828. https://eprint.iacr.org/2018/828
   — Aurora: transparent, hash-only, proof O(log² n), prover
   O(n log n), verifier O(n), < 250 KB at 128-bit security for
   several-million constraints.
7. Ward Beullens, Gregor Seiler, "LaBRADOR: Compact Proofs for
   R1CS from Module-SIS", CRYPTO 2023. IACR ePrint 2022/1341.
   https://eprint.iacr.org/2022/1341
   — LaBRADOR: Module-SIS, 47–58 KB for 2^10–2^20 R1CS
   constraints at 128-bit security, O(log n) proof size.
8. Gajland et al., lattice-based R1CS proofs, IACR ePrint
   2022/1048. https://eprint.iacr.org/2022/1048
   — Lattice R1CS: 10.79 MB proof for 2^24 constraints vs Ligero
   31.83 MB at the same size.
9. Peter W. Shor, "Polynomial-Time Algorithms for Prime
   Factorization and Discrete Logarithms on a Quantum Computer",
   SIAM Journal on Computing 26(5), 1997.
   arXiv:quant-ph/9508027
   — Shor's algorithm breaks factoring and discrete logarithms
   (including ECDLP) in polynomial time.
10. Martin Roetteler, Michael Naehrig, Krysta M. Svore, Kristin
    Lauter, "Quantum Resource Estimates for Computing Elliptic
    Curve Discrete Logarithms", ASIACRYPT 2017.
    arXiv:1706.06752
    — Elliptic-curve discrete logarithms fall to Shor's algorithm.

## Standards and guidance

11. NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205
    (SLH-DSA), finalised August 2024 — the standardised
    post-quantum replacements for RSA/ECC key exchange and
    signatures. (Background only; no FIPS exists for ZK proofs.)
12. NIST IR 8547 (October 2026) — proposes deprecating RSA/ECC
    after 2030 and disallowing them after 2035.
13. EIP-2028 — 16 gas per non-zero calldata byte (used only for
    the transparent calldata-cost sketch in
    `reports/benchmarks.md` section 6).
    https://eips.ethereum.org/EIPS/eip-2028

## 2026 follow-ups and caveats

14. Xiang Wang, Ji Xiang, "Revisiting LaBRADOR" (IACR News item,
    19 November 2026). https://iacr.org/news/item/30566
    — LaBRADOR's concrete parameter-selection strategy can fail
    completeness for valid binary R1CS witnesses; repairs proposed.
    Underlying paper: Xiang Wang, Ji Xiang, "LEASH: When
    LaBRADOR's Guarantees Go Astray", IACR ePrint 2026/2898.
    https://eprint.iacr.org/2026/2898
15. IBM Research, "A Toolkit for Succinct Lattice-Based Zero
    Knowledge Proofs", CCS 2026 (16 Nov 2026).
    https://research.ibm.com/publications/a-toolkit-for-succinct-lattice-based-zero-knowledge-proofs
    — First concrete zero-knowledge LaBRADOR construction;
    lattice proofs under 100 KB for arbitrarily large statements.
16. zksecurity blog, "LaBRADOR" and "LaBRADOR bugs".
    https://blog.zksecurity.xyz/posts/labrador/ and
    https://blog.zksecurity.xyz/posts/labrador-bugs/
    — Three LaBRADOR implementations broken; NTT-friendly rings
    break soundness.
17. Ignacio Cascudo, Carmit Hazay, Muthu Venkitasubramaniam,
    "Improving Code Rate and Query Complexity for the Ligero-IOP
    System", 2026. IACR ePrint 2026/2681.
    https://eprint.iacr.asia/2026/2681.pdf
    — Ligero IOP improvements; Ligetron zkVM deployment note.

## Secondary and practitioner sources

18. Zcash Protocol Specification (Hopwood, Bowe, Hornby,
    Wilcox, 2022) — Groth16 Sapling proof is 192 bytes on
    BLS12-381. https://zips.z.cash/protocol/protocol.pdf
19. ZKP MOOC, Lecture 2: Overview of Modern SNARK
    Constructions — Groth16 ~200 bytes uncompressed, verifier
    ~1.5 ms. https://dple.github.io/posts/2024/4/trusted-setup-groth16/
20. Stanford Blockchain Conference 2019, Aurora talk transcript
    (Chiesa). https://www.kouloumos.com/bitcointranscripts.github.io/stanford-blockchain-conference/2019/aurora-transparent-succinct-arguments-r1cs/
21. qdaycountdown.com, "Are Zero-Knowledge Proofs Quantum Safe?"
    (read 2026-11-11) — per-system quantum-safety survey; the
    perfectly-hiding privacy note for Bulletproofs.
22. spark.money glossaries for PLONK and Bulletproofs (read
    2026-12-02) — implementation proof-size ranges (PLONK
    768–928 bytes; Bulletproofs+ 576 bytes, Bulletproofs++ 416
    bytes); Monero adoption October 2018. PLONK glossary page:
    https://www.spark.money/glossary/plonk — "typically 768 to
    928 bytes depending on the implementation" (verified live
    2026-12-02).
23. buildwithparasol.io, "What is PLONK and why" — PLONK 480
    bytes over a 256-bit field vs Groth16 96 bytes (their
    counting; this pack uses the compressed 128-byte figure).
24. ungovernable.tech, STARKs and SNARKs knowledge base (version
    anchors checked 2026-11-14) — production STARK proof sizes
    50–200 KB, on-chain verification ~1M gas.
