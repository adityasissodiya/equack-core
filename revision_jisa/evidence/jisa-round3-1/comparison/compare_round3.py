#!/usr/bin/env python3
"""Compare the round-3 re-run with the archived outputs of the same workloads.

Usage (repository root):
    python3 -I revision_jisa/evidence/jisa-round3-1/comparison/compare_round3.py

Reads (never writes) jisa-tests-1/, jisa-traces-1/, jisa-final-1/,
jisa-mutation-1/ and jisa-round2-1/, and the round-3 outputs in
jisa-round3-1/. Writes digests.tsv (one row per compared item) and
summary.md next to this script. Timing columns are not compared; every
decision line, state digest and decision digest is.
"""
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
EV = HERE.parent.parent  # revision_jisa/evidence
R3 = EV / "jisa-round3-1"
rows = []


def add(source, item, archived, round3, kind="decision"):
    result = "same" if archived == round3 else "DIFFERS"
    rows.append((source, item, kind, str(archived), str(round3), result))


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------- Part A
old = {r["case"]: r for r in read_csv(EV / "jisa-final-1/summary/A_cases.csv")}
new = {r["case"]: r for r in read_csv(R3 / "experiments/summary/A_cases.csv")}
for case in sorted(old):
    if case not in new:
        add("jisa-final-1/A", case, "present", "missing")
        continue
    for col in ("mode", "data_events", "control_events", "applied", "skipped", "state_digest", "decisions_digest"):
        add("jisa-final-1/A", f"{case} {col}", old[case][col], new[case][col])
    fx_old = EV / "jisa-final-1/A/fixtures" / f"{case}.sha256"
    fx_new = R3 / "experiments/A/fixtures" / f"{case}.sha256"
    if fx_old.exists():
        a = fx_old.read_text().split()
        b = fx_new.read_text().split() if fx_new.exists() else ["missing"]
        add("jisa-final-1/A", f"{case} fixture sha256 (ops.cbor, authority.toml, expected.tsv, manifest.json)",
            " ".join(a[0::2]), " ".join(b[0::2]), "fixture")

# ---------------------------------------------------------------- Part B
TIMING = {"converge_ms", "replay_ms"}
for name in ("partition_summary.csv", "partition_views.csv", "partition_transfer.csv", "no_partition.csv"):
    a = read_csv(EV / "jisa-final-1/B" / name)
    b = read_csv(R3 / "experiments/B" / name)
    add("jisa-final-1/B", f"{name} rows", len(a), len(b))
    for i, (ra, rb) in enumerate(zip(a, b)):
        for col in ra:
            if col in TIMING:
                continue
            add("jisa-final-1/B", f"{name} row {i + 1} {col}", ra[col], rb.get(col))

# ---------------------------------------------------------------- Part C
for kind in ("disabled", "audited"):
    for trial in range(1, 6):
        pa = EV / "jisa-final-1/C" / f"{kind}-{trial}.json"
        pb = R3 / "experiments/C" / f"{kind}-{trial}.json"
        if not pa.exists():
            continue
        a, b = json.load(open(pa)), json.load(open(pb))
        for col in ("applied", "skipped", "decisions_digest"):
            add("jisa-final-1/C", f"{kind}-{trial} {col}", a.get(col), b.get(col))
        # Runs with auditing disabled write no records, so only their state is compared.
        for col in ("state_digest",) if kind == "disabled" else ("state_digest", "records", "record_kinds", "verdict"):
            add("jisa-final-1/C", f"{kind}-{trial} result.{col}", a["result"].get(col), b["result"].get(col))


def state_line(path):
    m = re.findall(r"state=([0-9a-f]{64})", Path(path).read_text(errors="replace"))
    return m[-1] if m else None


add("jisa-final-1/C", "cli_audit_record.log state digest",
    state_line(EV / "jisa-final-1/C/cli_audit_record.log"), state_line(R3 / "experiments/C/cli_audit_record.log"))

# ---------------------------------------------------------------- Part D
a = read_csv(EV / "jisa-final-1/D/adversarial.csv")
b = read_csv(R3 / "experiments/D/adversarial.csv")
add("jisa-final-1/D", "adversarial.csv rows", len(a), len(b))
for ra, rb in zip(a, b):
    add("jisa-final-1/D", ra["scenario"], ra, rb)

# ---------------------------------------------------------------- tests


def evidence(path):
    return sorted(re.findall(r"EVIDENCE .*", Path(path).read_text(errors="replace")))


def traces(path):
    # A test's first TRACE line follows its "test <name> ... " prefix on the same line.
    return sorted(m.strip() for m in re.findall(r"TRACE \[.*", Path(path).read_text(errors="replace")))


add("jisa-tests-1", "jisa_attacks.log EVIDENCE lines",
    evidence(EV / "jisa-tests-1/jisa_attacks.log"), evidence(R3 / "tests-jisa/jisa_attacks.log"))
add("jisa-tests-1", "fgcs_regressions_traces.log TRACE lines",
    traces(EV / "jisa-tests-1/fgcs_regressions_traces.log"), traces(R3 / "tests-jisa/fgcs_regressions_traces.log"))
for name in ("maintenance_observed.tsv", "maintenance_audit_observed.tsv"):
    add("jisa-round2-1/tests-maintenance", name,
        (EV / "jisa-round2-1/tests-maintenance" / name).read_text(), (R3 / "tests-maintenance" / name).read_text())

# ---------------------------------------------------------------- traces
comp = R3 / "traces/comparison.tsv"
if comp.exists():
    for r in csv.reader(open(comp, encoding="utf-8"), delimiter="\t"):
        if not r or r[0] == "trace":
            continue
        verdict = r[-1]
        if verdict in ("same", "DIFFERS"):
            rows.append(("jisa-traces-1 (run_traces.sh)", " ".join(r[:2]), "trace", r[2] if len(r) > 2 else "",
                         r[3] if len(r) > 3 else "", verdict))

# ---------------------------------------------------------------- mutation
a = [r for r in csv.reader(open(EV / "jisa-mutation-1/summary.tsv"), delimiter="\t")]
b = [r for r in csv.reader(open(R3 / "mutation/summary.tsv"), delimiter="\t")]
add("jisa-mutation-1", "summary.tsv (mutant, exit code, failed tests)", a, b)

with open(HERE / "digests.tsv", "w", encoding="utf-8") as f:
    f.write("source\titem\tkind\tarchived\tround3\tresult\n")
    for r in rows:
        f.write("\t".join(x.replace("\t", " ").replace("\n", "\\n") for x in r) + "\n")

counts = Counter((r[0], r[5]) for r in rows)
with open(HERE / "summary.md", "w", encoding="utf-8") as f:
    f.write("# Round-3 comparison with the archived outputs\n\n")
    f.write("Produced by `compare_round3.py` (this folder). One row per compared item in `digests.tsv`; timing columns are not compared.\n\n")
    f.write("| archived source | same | differs |\n|---|---:|---:|\n")
    for src in sorted({r[0] for r in rows}):
        f.write(f"| {src} | {counts[(src, 'same')]} | {counts[(src, 'DIFFERS')]} |\n")
    diffs = [r for r in rows if r[5] == "DIFFERS"]
    f.write(f"\nItems compared: {len(rows)}; differences: {len(diffs)}.\n")
    for r in diffs:
        f.write(f"\n- DIFFERS: {r[0]}: {r[1]}\n")
print(f"items {len(rows)}, differences {sum(1 for r in rows if r[5] == 'DIFFERS')}")
for r in rows:
    if r[5] == "DIFFERS":
        print("DIFFERS", r[0], r[1], sep="\t")
