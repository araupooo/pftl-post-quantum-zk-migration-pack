# Claim-to-Evidence Index

Every claim in this pack, with its label, the script or scenario
that produces it, the exact output that contains it, and its
source. Labels: **MEASURED** (measured by this pack's toy-model
harness), **COMPUTED-FROM-PUBLISHED** (arithmetic on published
anchors and formulas — not a new measurement),
**SECONDARY** (figure from a named paper or standard, not
re-measured here), **UNTESTABLE** (could not be tested here).
There are 31 claims: C01–C30 plus C02b, inserted after C02 so no
other ID shifts.

> All timing figures in this index are toy-model local timings,
> NOT production performance. They are the medians of the run
> that produced the committed `outputs/timings.json`. A fresh
> re-run produces slightly different wall clocks; the
> deterministic outputs (`outputs/results.json`,
> `outputs/sizes_table.txt`, `outputs/kat_selftest.log`)
> reproduce byte-for-byte.

Output pointers use JSON Pointer form for JSON files
(`/sizes/1048576/LaBRADOR/bytes`) or dotted key paths
(`assumption_registry.*.shor_vulnerable`); `*` matches exactly
one key level and must match at least one key, and a trailing `*`
on a key prefix matches all keys with that prefix. A bare word
is a key that must exist somewhere in the JSON document. In text
files a backticked token is a literal substring (`*` is a `.*`
wildcard). "section X.Y" after a `.md` file token is a heading
in that file. Rows whose Output cell says "No output" are
UNTESTABLE by design. Every pointer is machine-checked by
`scripts/check_claims.py`.

## Proof sizes (computed from published parameters)

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C01 | Groth16 proof is 128 bytes compressed on BN254 (3 group elements: 2×G1 32 B + 1×G2 64 B); 192 bytes in Zcash Sapling on BLS12-381 | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `groth16_proof_bytes`, `groth16_sapling_proof_bytes` | `outputs/results.json` `/sizes/1048576/Groth16/bytes`, `/anchors/groth16_sapling_bytes/bytes`; `outputs/sizes_table.txt` `Groth16` | ePrint 2016/260; Zcash protocol specification |
| C02 | PLONK proof is 480 bytes over a 256-bit field in the original construction | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `plonk_proof_bytes` | `outputs/results.json` `/sizes/1048576/PLONK/bytes`; `outputs/sizes_table.txt` `PLONK` | ePrint 2019/953, Tables 1–2 |
| C02b | PLONK proofs are 768–928 bytes in common implementations | SECONDARY | `model/parameters.py` `SCHEMES` PLONK impl range | `outputs/results.json` `/anchors/plonk_proof_bytes_impl_range/bytes` | spark.money PLONK glossary https://www.spark.money/glossary/plonk (CITATIONS.md #22) |
| C03 | Bulletproofs 64-bit range proof is 672 bytes: (2·log2(64)+9) = 21 elements × 32 B | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `bulletproofs_proof_bytes` | `outputs/results.json` `/sizes/1048576/Bulletproofs/bytes`; `outputs/sizes_table.txt` `Bulletproofs` | ePrint 2017/1066 abstract |
| C04 | STARK production proofs are 50,000–200,000 bytes (band, not a point estimate) | SECONDARY | `model/zk_models.py` `stark_proof_bytes` | `outputs/results.json` `/sizes/1048576/STARK/bytes`; `outputs/sizes_table.txt` `STARK` | ePrint 2018/046 (asymptotics); production band 50–200 KB per CITATIONS.md #24 (ungovernable.tech); StarkNet/Cairo and Plonky2/3 project pages (CITATIONS.md #4) |
| C05 | Ligero SHA-256 preimage proof is 44,000 bytes at 2^-40 soundness (CCS'17); the extended version refines this to 35,000 bytes | SECONDARY | `model/parameters.py` `SCHEMES` Ligero anchor | `outputs/benchmark.log` `tables/ligero-anchor-44k`; `outputs/results.json` `/anchors/ligero_sha256_preimage_bytes_ccs17/bytes`, `/anchors/ligero_sha256_preimage_bytes_extended/bytes` | Ames et al., ACM CCS 2017; ePrint 2022/1608 |
| C06 | Aurora proofs are under 250,000 bytes at 128-bit security even for several-million constraints (upper bound, not a point estimate) | SECONDARY | `model/zk_models.py` `aurora_proof_bytes` | `outputs/results.json` `/sizes/1048576/Aurora/bytes`; `outputs/sizes_table.txt` `Aurora` | Ben-Sasson et al., EUROCRYPT 2019 abstract |
| C07 | LaBRADOR proofs are 47,000 bytes at 2^10 R1CS constraints and 58,000 bytes at 2^20, at 128-bit security | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `labrador_proof_bytes` | `outputs/results.json` `/sizes/1024/LaBRADOR/bytes`, `/sizes/1048576/LaBRADOR/bytes`; `outputs/sizes_table.txt` `LaBRADOR` | Beullens & Seiler, CRYPTO 2023 abstract |
| C08 | From 2^10 to 2^24 constraints, Ligero proofs grow 128× (model-derived, square-root law); STARK and Aurora grow 5.76× (illustrative asymptotic O(log² n) ratios on a band/bound, not point growth); LaBRADOR grows 1.23× from 2^10 to 2^20 (model-derived within its published anchors) and is unmodelled at 2^24; Groth16 and PLONK stay constant at 1×; Bulletproofs is a fixed-size 64-bit range proof and does not scale with constraint count | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `scaling_factor` | `outputs/results.json` `/scaling_from_2_10/Ligero/16777216`, `/scaling_from_2_10/STARK/16777216`, `/scaling_from_2_10/Aurora/16777216`, `/scaling_from_2_10/LaBRADOR/1048576`, `/scaling_from_2_10/Groth16/16777216`, `/scaling_from_2_10/PLONK/16777216`; `outputs/sizes_table.txt` `unmodelled` | Asymptotic claims of ePrint 2016/260, 2019/953, 2017/1066, 2018/046, 2018/828, 2022/1341, CCS 2017 |
| C09 | Groth16, PLONK and Bulletproofs are Shor-vulnerable (discrete-log / pairing assumptions); STARK, Ligero, Aurora (hash) and LaBRADOR (lattice) are not | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `assumption_registry` | `outputs/results.json` `assumption_registry.*.shor_vulnerable` | Shor 1997; ePrint papers as cited in `research/research-report.md` |
| C10 | A wrong assumption label is caught: relabelling Groth16 as hash-based is detected by the registry derivation | MEASURED | `model/selftest.py` `registry/wrong-label-caught` | `outputs/kat_selftest.log` `registry/wrong-label-caught` | This pack |
| C11 | Lattice R1CS proofs are 10.79 MB for 2^24 constraints vs Ligero 31.83 MB at the same size — lattice wins only at large statement sizes | SECONDARY | `model/parameters.py` `SHOCKWAVE_R1CS` | `outputs/results.json` `/shockwave_r1cs/proof_bytes`, `/shockwave_r1cs/ligero_proof_bytes_same_size` | Gajland et al., ePrint 2022/1048 |

## Toy-model demos (measured locally)

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C12 | Merkle inclusion proof verifies for a valid leaf, and a flipped leaf byte, a flipped proof sibling, and a wrong root all fail verification | MEASURED | `model/proof_demo.py` `merkle_demo` | `outputs/results.json` `/demos/merkle/1024/verify_ok`, `/demos/merkle/1024/tamper_leaf_verifies`, `/demos/merkle/1024/tamper_proof_verifies`, `/demos/merkle/1024/wrong_root_verifies` | This pack |
| C13 | Merkle proof length is log2 of the leaf count: 10 hashes for 1,024 leaves, 14 for 16,384 | MEASURED | `model/proof_demo.py` `merkle_demo` | `outputs/results.json` `/demos/merkle/1024/proof_len`, `/demos/merkle/16384/proof_len` | This pack |
| C14 | Polynomial-commitment opening verifies at the Fiat-Shamir challenge point; a tampered evaluation fails its opening | MEASURED | `model/proof_demo.py` `poly_commit_demo` | `outputs/results.json` `/demos/poly_commit/opening_verifies`, `/demos/poly_commit/tampered_evaluation_verifies` | This pack |
| C15 | Fiat-Shamir challenges are deterministic for a fixed transcript and change when the transcript changes | MEASURED | `model/proof_demo.py` `fiat_shamir_challenge` | `outputs/kat_selftest.log` `fiat-shamir/deterministic`, `fiat-shamir/transcript-sensitive` | This pack |
| C16 | Toy elliptic-curve discrete log (secret 150,000, bound 200,000) is recovered by brute force; a secret beyond the bound is not found | MEASURED | `model/proof_demo.py` `dlp_demo` | `outputs/results.json` `/demos/dlp/dlp_recovered`, `/demos/dlp/secret`; `outputs/kat_selftest.log` `toy-curve/dlp-beyond-bound-not-found` | This pack |
| C17 | Toy-curve group law holds: scalar-multiplication commutativity, identity element, point/inverse is infinity | MEASURED | `model/proof_demo.py` `dlp_demo` | `outputs/kat_selftest.log` `toy-curve/group-law-commutativity`, `toy-curve/identity`, `toy-curve/inverse-is-infinity` | This pack |
| C18 | Fastest toy-model operation is fiat_shamir_per_call; slowest is dlp_bruteforce_200000 (orders of magnitude apart, ranking stable across runs) | MEASURED | `model/run.py` `measure_timings` | `outputs/timings.json` `/rankings/fastest/op`, `/rankings/slowest/op` | This pack |
| C19 | DLP brute-force median 351.119 ms (3 reps); Merkle build of 16,384 leaves median 25.621 ms (5 reps); Merkle verify of 1,024 leaves under 0.02 ms (5 reps) | MEASURED | `model/run.py` `measure_timings` | `outputs/timings.json` `/timings/dlp_bruteforce_200000/median_ms`, `/timings/merkle_build_16384/median_ms`, `/timings/merkle_verify_1024/median_ms` | This pack |
| C20 | All 152 fail-closed checks pass in the benchmark run | MEASURED | `model/run.py` `check_parameter_tables` + `cross_check` | `outputs/benchmark.log` `RESULT: all 152 checks PASSED` | This pack |
| C21 | All 47 KAT self-tests pass | MEASURED | `model/selftest.py` | `outputs/kat_selftest.log` `RESULT: all 47 KAT self-tests PASSED` | This pack |
| C22 | All 8 mutation tests are detected (broken parameters fail the checks) | MEASURED | `scripts/mutation_tests.py` | `outputs/run_all_console.txt` `RESULT: all 8 mutations DETECTED` | This pack |

## Migration costs and exposure

| ID | Claim | Label | Script / scenario | Output | Source |
|---|---|---|---|---|---|
| C23 | Calldata cost at 2^20 constraints (16 gas/byte, EIP-2028): Groth16 2,048 gas; PLONK 7,680 gas; LaBRADOR 928,000 gas | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `migration_costs` | `outputs/results.json` `/migration_costs/1048576/Groth16/calldata_gas_at_16_per_byte`, `/migration_costs/1048576/PLONK/calldata_gas_at_16_per_byte`, `/migration_costs/1048576/LaBRADOR/calldata_gas_at_16_per_byte` | EIP-2028 calldata rate; sizes from C01/C07 |
| C24 | STARK calldata band at 2^20 constraints is 800,000–3,200,000 gas | COMPUTED-FROM-PUBLISHED | `model/zk_models.py` `migration_costs` | `outputs/results.json` `/migration_costs/1048576/STARK/calldata_gas_range`; `reports/benchmarks.md` section 6 `800,000–3,200,000` | EIP-2028; STARK band from C04 |
| C25 | Shor's algorithm solves factoring and discrete logarithms (including ECDLP) in polynomial time; hash functions and symmetric ciphers face only Grover's quadratic speedup | SECONDARY | `research/research-report.md` section 1 | `research/research-report.md` section 1 `Shor` | Shor 1997, arXiv:quant-ph/9508027; Roetteler et al. 2017 |
| C26 | Bulletproofs privacy survives a discrete-log break (Pedersen commitments are perfectly hiding) but soundness does not — a forged range proof can mint value | SECONDARY | `research/research-report.md` section 2 | `research/research-report.md` `perfectly hiding` | Bünz et al. 2018, ePrint 2017/1066 |
| C27 | LaBRADOR's published parameter-selection strategy can fail completeness for valid binary R1CS witnesses (Wang & Xiang, 2026); parameters must be re-derived, not copied | SECONDARY | `research/research-report.md` section 4 | `research/research-report.md` `Wang & Xiang` | Wang & Xiang, "LEASH: When LaBRADOR's Guarantees Go Astray", ePrint 2026/2898; IACR News, 19 Nov 2026 |
| C28 | Three LaBRADOR implementations were broken; NTT-friendly ring choices break soundness | SECONDARY | `research/research-report.md` section 4 | `research/research-report.md` `NTT-friendly` | zksecurity blog, LaBRADOR posts |
| C29 | Production prover/verifier times for STARK, Aurora, Ligero and LaBRADOR at PFTL-relevant circuit sizes were not measured in this pack | UNTESTABLE | — | No output — open question (see `reports/migration-roadmap.md` section 4) | — |
| C30 | The concrete on-chain STARK verification cost for PFTL's circuits is not computed here; it needs a real circuit and a real verifier contract | UNTESTABLE | — | No output — open question (see `reports/migration-roadmap.md` section 4) | — |
