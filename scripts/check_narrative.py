#!/usr/bin/env python3
"""Validate the reports against the COMMITTED outputs snapshot.

Recomputes the rankings and the published-figure values from
outputs/timings.json + outputs/results.json and asserts the
committed reports state those same values. Every comparison is
built from the computed data, never from hardcoded medians, so the
check catches prose drifting from numbers. Stated wall-clock
medians are checked to displayed-rounding only (relative diff
<= 0.001 — the reports are patched to the committed run's medians
after every pipeline run); sub-0.02 ms operations are stated as
upper bounds and checked as bounds.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1b, or standalone). It must NOT
be run to validate a fresh run's reports: fresh wall clocks
legitimately differ, so the committed medians are the snapshot of
record.

If a report's wording changes, update the expected strings here in
tandem (the assertions below name the exact sentence each one pins).

Usage: python3 scripts/check_narrative.py   (run from the pack directory)
Writes nothing. Exit 0 iff every narrative assertion holds.

Stated wall-clock medians are checked to displayed-rounding only
(relative diff <= 0.001): the reports are patched to the committed
run's medians after every pipeline run, so a larger tolerance
would let a stale median pass. The slowest/fastest ratio sentence
is pinned to the committed medians within 1%.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK / "model"))
import run as runner  # noqa: E402  (reuse compute_rankings)

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  {status} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def fmt_int(x: int) -> str:
    return f"{x:,}"


def main() -> int:
    timings = json.loads((PACK / "outputs" / "timings.json").read_text())
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    bench = (PACK / "reports" / "benchmarks.md").read_text()
    roadmap = (PACK / "reports" / "migration-roadmap.md").read_text()
    failmodes = (PACK / "reports" / "failure-modes.md").read_text()
    index = (PACK / "reports" / "claim-index.md").read_text()
    html = (PACK / "index.html").read_text()
    log = (PACK / "outputs" / "benchmark.log").read_text()
    katlog = (PACK / "outputs" / "kat_selftest.log").read_text()
    console = (PACK / "outputs" / "run_all_console.txt").read_text()

    rankings = runner.compute_rankings(timings["timings"])
    print("=== check_narrative.py: committed narrative vs committed outputs ===")

    # --- 1. Rankings: fastest/slowest toy-model operation ---
    fast = rankings["fastest"]
    slow = rankings["slowest"]
    medians = [e["median_ms"] for e in rankings["order"]]
    check("rankings: order is sorted by median "
          f"({fast['median_ms']:.4f} … {slow['median_ms']:.1f} ms)",
          medians == sorted(medians))
    check("rankings: fastest is fiat_shamir_per_call",
          fast["op"] == "fiat_shamir_per_call", fast["op"])
    check("rankings: slowest is dlp_bruteforce_200000",
          slow["op"] == "dlp_bruteforce_200000", slow["op"])

    def in_role(doc, role, name):
        return any(role in line.lower() and name in line
                   for line in doc.splitlines())

    for doc, docname in ((bench, "benchmarks.md"),
                         (index, "claim-index.md"),
                         (html, "index.html")):
        check(f"{docname} names fastest operation {fast['op']} in role",
              in_role(doc, "fastest", fast["op"]))
        check(f"{docname} names slowest operation {slow['op']} in role",
              in_role(doc, "slowest", slow["op"]))

    # --- 2. Timing table in benchmarks.md vs committed medians ---
    # Rows look like `| op | 339.879 ms | 3 |` or `| op | < 0.02 ms | 5 |`.
    # Tolerance is displayed-rounding only (relative diff <= 0.001):
    # the narrative is patched to the committed run's medians after
    # every pipeline run, so a stale median must fail here.
    table = {}
    for line in bench.splitlines():
        m = re.match(r"^\| ([a-z_0-9]+) \| ([^|]+) \|", line)
        if m:
            table[m.group(1)] = m.group(2).strip()
    for op, stats in timings["timings"].items():
        check(f"benchmarks.md timing table has a row for {op}", op in table)
        if op not in table:
            continue
        cell = table[op]
        median = stats["median_ms"]
        if cell.startswith("<"):
            bound = float(cell[1:].replace("ms", "").strip())
            check(f"benchmarks.md {op} bound {cell} holds "
                  f"(committed median {median:.4f} ms)",
                  median < bound)
        else:
            stated = float(cell.replace("ms", "").strip())
            rel = abs(stated - median) / median if median else 0.0
            check(f"benchmarks.md {op} median {stated} ms within 0.1% "
                  f"of committed {median:.3f} ms",
                  rel <= 0.001, f"relative diff {rel:.1%}")

    # --- 2b. Slowest/fastest ratio sentence vs committed medians ---
    # The sentence reads e.g. "the slowest toy operation is
    # ~285,000× the fastest". The stated rounded figure must be
    # within 1% of the ratio computed from the committed medians.
    ratio = slow["median_ms"] / fast["median_ms"]
    m_ratio = re.search(r"~([\d,]+)× the fastest", bench)
    check("benchmarks.md states a slowest/fastest ratio sentence",
          m_ratio is not None)
    if m_ratio:
        stated_ratio = float(m_ratio.group(1).replace(",", ""))
        rel = abs(stated_ratio - ratio) / ratio
        check(f"benchmarks.md ratio ~{stated_ratio:,.0f}× within 1% "
              f"of committed {ratio:,.0f}×",
              rel <= 0.01, f"relative diff {rel:.1%}")

    # --- 3. Published figures in benchmarks.md match results.json ---
    n20 = "1048576"
    figures = {
        "Groth16 128 bytes":
            (results["sizes"][n20]["Groth16"]["bytes"] == 128
             and "128 bytes" in bench),
        "PLONK 480 bytes":
            (results["sizes"][n20]["PLONK"]["bytes"] == 480
             and "480 bytes" in bench),
        "Bulletproofs 672 bytes":
            (results["sizes"][n20]["Bulletproofs"]["bytes"] == 672
             and "672 bytes" in bench),
        "LaBRADOR 58,000 bytes":
            (results["sizes"][n20]["LaBRADOR"]["bytes"] == 58_000
             and "58,000" in bench),
        "Ligero 274,202 bytes":
            (results["sizes"][n20]["Ligero"]["bytes"] == 274_202
             and "274,202" in bench),
        "Ligero anchor 44,000 bytes":
            ("44,000" in bench),
        "Aurora bound 250,000 bytes":
            (results["sizes"][n20]["Aurora"]["bytes"] == 250_000
             and "250,000" in bench),
        "STARK band 50,000–200,000 bytes":
            (results["sizes"][n20]["STARK"]["bytes"] == [50_000, 200_000]
             and "50,000–200,000" in bench),
    }
    for name, ok in figures.items():
        check(f"benchmarks.md states {name}", ok)

    # --- 4. Scaling sentence: growth factors from 2^10 to 2^24 ---
    # Each scheme's factor has its own basis (see
    # results.json scaling_basis): Ligero is model-derived,
    # STARK/Aurora are illustrative asymptotic ratios, LaBRADOR is
    # model-derived within its anchors and unmodelled at 2^24,
    # Groth16/PLONK are constant, and Bulletproofs has no
    # constraint-count scaling factor at all.
    scaling = results["scaling_from_2_10"]
    lig20 = scaling["Ligero"]["1048576"]
    lig24 = scaling["Ligero"]["16777216"]
    stark = scaling["STARK"]["16777216"]
    aurora = scaling["Aurora"]["16777216"]
    lab20 = scaling["LaBRADOR"]["1048576"]
    gro = scaling["Groth16"]["16777216"]
    check("benchmarks.md states Ligero growth 32× at 2^20",
          f"{lig20:.0f}×" in bench, f"computed {lig20}")
    check("benchmarks.md states Ligero growth 128× at 2^24",
          f"{lig24:.0f}×" in bench, f"computed {lig24}")
    check("benchmarks.md states STARK growth 5.76× (illustrative)",
          f"{stark:.2f}×" in bench and "illustrative" in bench.lower(),
          f"computed {stark}")
    check("benchmarks.md states Aurora growth 5.76× (illustrative)",
          f"{aurora:.2f}×" in bench and "illustrative" in bench.lower(),
          f"computed {aurora}")
    check("benchmarks.md states LaBRADOR growth 1.23× at 2^20",
          f"{lab20:.2f}×" in bench, f"computed {lab20}")
    check("benchmarks.md states LaBRADOR unmodelled at 2^24",
          scaling["LaBRADOR"]["16777216"] is None
          and "unmodelled" in bench,
          f"recorded {scaling['LaBRADOR']['16777216']}")
    check("Bulletproofs absent from constraint-count scaling",
          "Bulletproofs" not in scaling)
    check("benchmarks.md states Groth16 growth 1×",
          "1×" in bench, f"computed {gro}")

    # --- 5. Tamper behaviour ---
    tamper_ok = True
    for n, d in results["demos"]["merkle"].items():
        tamper_ok = tamper_ok and d["verify_ok"] is True \
            and d["tamper_leaf_verifies"] is False \
            and d["tamper_proof_verifies"] is False \
            and d["wrong_root_verifies"] is False
    poly = results["demos"]["poly_commit"]
    tamper_ok = tamper_ok and poly["opening_verifies"] is True \
        and poly["tampered_evaluation_verifies"] is False
    check("all recorded tamper tests fail verification", tamper_ok)
    check("benchmarks.md states all tamper tests fail",
          "all tamper tests fail" in bench.lower())

    # --- 6. Migration cost: Groth16 calldata gas at 2^20 ---
    gas = results["migration_costs"][n20]["Groth16"]["calldata_gas_at_16_per_byte"]
    check("benchmarks.md states Groth16 calldata 2,048 gas",
          gas == 2048 and "2,048 gas" in bench, f"computed {gas}")
    lig_gas = results["migration_costs"][n20]["Ligero"]["calldata_gas_at_16_per_byte"]
    check("benchmarks.md states Ligero calldata 4,387,232 gas",
          lig_gas == 4_387_232 and "4,387,232 gas" in bench,
          f"computed {lig_gas}")
    stark_range = results["migration_costs"][n20]["STARK"]["calldata_gas_range"]
    check("benchmarks.md states STARK calldata band 800,000–3,200,000 gas",
          stark_range == [800_000, 3_200_000]
          and "800,000–3,200,000" in bench,
          f"computed {stark_range}")

    # --- 7. DLP demo: secret recovered, beyond bound not found ---
    dlp = results["demos"]["dlp"]
    check("DLP secret recovered equals the configured secret",
          dlp["dlp_recovered"] == dlp["secret"] == 150_000)
    check("claim-index.md states the DLP secret 150,000",
          "150,000" in index)

    # --- 8. RESULT lines: checks, KATs, mutations ---
    m = re.search(r"RESULT: all (\d+) checks PASSED", log)
    check("benchmark.log has a passing RESULT line", m is not None)
    if m:
        check(f"claim-index.md states all {m.group(1)} checks PASSED",
              f"all {m.group(1)} checks PASSED" in index)
    m2 = re.search(r"RESULT: all (\d+) KAT self-tests PASSED", katlog)
    check("kat_selftest.log has a passing RESULT line", m2 is not None)
    if m2:
        check(f"claim-index.md states all {m2.group(1)} KAT self-tests PASSED",
              f"all {m2.group(1)} KAT self-tests PASSED" in index)
    m3 = re.search(r"RESULT: all (\d+) mutations DETECTED", console)
    check("run_all_console.txt has a passing mutation RESULT line",
          m3 is not None)
    if m3:
        check(f"claim-index.md states all {m3.group(1)} mutations DETECTED",
              f"all {m3.group(1)} mutations DETECTED" in index)

    # --- 9. UNTESTABLE count and IDs ---
    untestable = re.findall(r"\| (C\d+) \| [^|]*\| UNTESTABLE \|", index)
    check(f"claim index has {len(untestable)} UNTESTABLE rows",
          len(untestable) >= 1)
    check("index.html states the UNTESTABLE count",
          str(len(untestable)) in html)
    for cid in untestable:
        check(f"index.html lists UNTESTABLE {cid}", cid in html)

    # --- 10. Roadmap and failure-modes cross-references ---
    check("migration-roadmap.md names LaBRADOR as Phase 3",
          "Phase 3" in roadmap and "LaBRADOR" in roadmap)
    check("failure-modes.md names the STARK-then-Groth16 wrap trap",
          "wrap trap" in failmodes.lower())

    print("")
    if FAILURES:
        print(f"RESULT: FAIL — {len(FAILURES)} narrative assertion(s) failed")
        return 1
    print("RESULT: committed narrative matches committed outputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
