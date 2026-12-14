#!/usr/bin/env python3
"""Aggregate one JISA run directory (copy of revision_round2/tools/aggregate_r2.py).

Usage: python3 -I aggregate.py <run-dir>

Reads the raw outputs written by run_experiments.sh and writes a NEW
directory <run-dir>/summary/ with:
  A_cases.csv    one row per replay case (medians over the timed trials)
  A_ratios.csv   policy and all-authorized vs. matched DATA-only and vs.
                 hb-chain, per size/shape
  A_growth.csv   per kind and shape: median time, growth factor against the
                 smallest size, time and peak RSS per event, share of skipped
                 writes (round 3)
  B_partition.csv  partition scenario, one row per delivery order
  C_audit.csv    audit-disabled vs. persistent audited replay
  summary.md     the same numbers with their measurement boundaries
Refuses to aggregate (exit 1) if any case failed validation, if trials of one
case disagree on digests, or if an expected file is missing. Standard
library only; no randomness; output depends only on the input files.
"""
import csv
import json
import statistics
import sys
from pathlib import Path


def die(msg):
    print(f"aggregate: {msg}", file=sys.stderr)
    sys.exit(1)


def med(xs):
    return statistics.median(xs) if xs else None


def fmt(x, nd=1):
    if x is None:
        return ""
    if isinstance(x, int):
        return str(x)
    return f"{x:.{nd}f}"


def read_json(p):
    try:
        return json.loads(p.read_text())
    except Exception as e:  # noqa: BLE001
        die(f"cannot read {p}: {e}")


def write_csv(path, header, rows):
    with path.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        for r in rows:
            w.writerow(r)


def part_a(run, out, md):
    adir = run / "A"
    if not adir.is_dir():
        return
    cases = {}
    for v in sorted(adir.glob("*/validation.json")):
        val = read_json(v)
        name = v.parent.name
        if not val.get("ok"):
            die(f"case {name} failed validation")
        tpath = v.parent / "trials.csv"
        if not tpath.exists():
            die(f"case {name} has no trials.csv")
        with tpath.open() as f:
            trials = list(csv.DictReader(f))
        if len(trials) != val["trials"]:
            die(f"case {name}: {len(trials)} trial rows, expected {val['trials']}")
        digests = {(t["state_digest"], t["decisions_digest"]) for t in trials}
        if len(digests) != 1:
            die(f"case {name}: trials disagree on digests")
        us = [int(t["replay_us"]) for t in trials]
        ms = [u / 1000.0 for u in us]
        m = med(ms)
        cases[name] = {
            "val": val,
            "ms": ms,
            "median_ms": m,
            "peak_rss_kb": max(int(t["peak_rss_replay_kb"]) for t in trials),
            "applied": int(trials[0]["applied"]),
            "skipped": int(trials[0]["skipped"]),
            "state": trials[0]["state_digest"],
            "decisions": trials[0]["decisions_digest"],
        }
    if not cases:
        die("part A: no cases")

    header = [
        "case", "kind", "shape", "data_events", "control_events", "total_events", "mode", "trials",
        "replay_ms_median", "replay_ms_min", "replay_ms_max", "replay_ms_mean", "replay_ms_stdev", "cv_percent",
        "data_events_per_s_at_median", "total_events_per_s_at_median", "applied", "skipped",
        "peak_rss_replay_kb_max", "state_digest", "decisions_digest",
    ]
    rows = []
    for name, c in cases.items():
        v = c["val"]
        ms = c["ms"]
        mean = statistics.mean(ms)
        sd = statistics.stdev(ms) if len(ms) > 1 else 0.0
        m = c["median_ms"]
        rows.append([
            name, v["kind"], v["shape"], v["data_events"], v["control_events"], v["total_events"], v["mode"],
            len(ms), fmt(m, 3), fmt(min(ms), 3), fmt(max(ms), 3), fmt(mean, 3), fmt(sd, 3),
            fmt(100.0 * sd / mean if mean else 0.0, 2),
            fmt(v["data_events"] / (m / 1000.0), 1), fmt(v["total_events"] / (m / 1000.0), 1),
            c["applied"], c["skipped"], c["peak_rss_kb"], c["state"], c["decisions"],
        ])
    write_csv(out / "A_cases.csv", header, rows)

    # Ratios: policy and all-authorized vs. matched DATA-only (same DATA
    # events, no control events, legacy mode) and vs. the historical hb-chain
    # (chain only).
    rrows = []
    sizes = sorted({c["val"]["data_events"] for c in cases.values()})
    for n in sizes:
        for shape in ("chain", "dag8"):
            p = cases.get(f"policy-{shape}-{n}")
            a = cases.get(f"all-authorized-{shape}-{n}")
            d = cases.get(f"data-only-{shape}-{n}")
            h = cases.get(f"hb-chain-chain-{n}") if shape == "chain" else None
            if not p:
                continue
            rrows.append([
                n, shape, fmt(p["median_ms"], 3), fmt(d["median_ms"], 3) if d else "",
                fmt(p["median_ms"] / d["median_ms"], 3) if d else "",
                fmt(h["median_ms"], 3) if h else "", fmt(p["median_ms"] / h["median_ms"], 3) if h else "",
                p["val"]["control_events"],
                fmt(a["median_ms"], 3) if a else "",
                fmt(a["median_ms"] / d["median_ms"], 3) if a and d else "",
            ])
    write_csv(
        out / "A_ratios.csv",
        ["data_events", "shape", "policy_ms_median", "data_only_ms_median", "policy_over_data_only",
         "hb_chain_ms_median", "policy_over_hb_chain", "policy_control_events",
         "all_authorized_ms_median", "all_authorized_over_data_only"],
        rrows,
    )

    # Growth with size, per kind and shape (round 3).
    grows = []
    for kind in ("policy", "all-authorized", "data-only", "hb-chain"):
        for shape in ("chain", "dag8"):
            series = sorted(
                (c for c in cases.values() if c["val"]["kind"] == kind and c["val"]["shape"] == shape),
                key=lambda c: c["val"]["data_events"],
            )
            if not series:
                continue
            base = series[0]
            for c in series:
                v = c["val"]
                total = v["total_events"]
                grows.append([
                    kind, shape, v["data_events"], total, len(c["ms"]),
                    fmt(c["median_ms"], 3), fmt(min(c["ms"]), 3), fmt(max(c["ms"]), 3),
                    fmt(c["median_ms"] / base["median_ms"], 2),
                    fmt(v["data_events"] / base["val"]["data_events"], 2),
                    fmt(1000.0 * c["median_ms"] / total, 2),
                    c["peak_rss_kb"], fmt(1024.0 * c["peak_rss_kb"] / total, 0),
                    c["applied"], c["skipped"],
                    fmt(100.0 * c["skipped"] / (c["applied"] + c["skipped"]), 2) if c["applied"] + c["skipped"] else "",
                ])
    write_csv(
        out / "A_growth.csv",
        ["kind", "shape", "data_events", "total_events", "trials", "replay_ms_median", "replay_ms_min",
         "replay_ms_max", "growth_vs_smallest", "size_factor_vs_smallest", "us_per_event_at_median",
         "peak_rss_replay_kb_max", "peak_rss_bytes_per_event", "applied", "skipped", "skipped_percent"],
        grows,
    )

    md.append("## A. Authorization-enabled replay cost\n")
    any_val = next(iter(cases.values()))["val"]
    md.append(f"Timer boundary: {any_val['timer_boundary']}.\n")
    md.append(f"Throughput denominators: {any_val['throughput_denominators']}.\n")
    md.append(
        "Each case runs in a fresh process: one untimed warm-up, then the timed trials; every trial's "
        "state and decision digests equal the oracle-validated values. Peak RSS is the process VmHWM "
        "during a timed replay (reset before each trial), including the resident fixture and DAG.\n"
    )
    md.append("| case | mode | DATA | control | trials | median ms | min-max ms | CV % | DATA/s | applied | skipped | peak RSS kB |")
    md.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        md.append(
            f"| {r[0]} | {r[6]} | {r[3]} | {r[4]} | {r[7]} | {r[8]} | {r[9]}-{r[10]} | {r[13]} | {r[14]} | "
            f"{r[16]} | {r[17]} | {r[18]} |"
        )
    md.append("")
    md.append(
        "Ratios below compare policy-enabled replay with DATA-only replay under the explicit legacy mode. "
        "They measure the total additional integration work (control events, TrustView, credential "
        "verification, epochs, gate) together with the different CRDT work caused by denied events; "
        "they do not isolate the cost of the gate and say nothing about other systems.\n"
    )
    md.append("| DATA | shape | policy ms | DATA-only ms | policy/DATA-only | hb-chain ms | policy/hb-chain | all-authorized ms | all-authorized/DATA-only |")
    md.append("|---:|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in rrows:
        md.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} | {r[6]} | {r[8]} | {r[9]} |")
    md.append("")
    md.append(
        "Growth with size: the factor divides each median by the median at the smallest size of the same "
        "kind and shape; the size factor is the ratio of DATA events. Peak RSS per event divides the peak "
        "RSS of the replay process (fixture and DAG included) by all events of the fixture.\n"
    )
    md.append("| kind | shape | DATA | median ms | min-max ms | growth | size factor | us/event | peak RSS kB | RSS bytes/event | skipped % |")
    md.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in grows:
        md.append(
            f"| {r[0]} | {r[1]} | {r[2]} | {r[5]} | {r[6]}-{r[7]} | {r[8]} | {r[9]} | {r[10]} | {r[11]} | "
            f"{r[12]} | {r[15]} |"
        )
    md.append("")
    for cc in sorted(adir.glob("bench_replay_crosscheck_*.csv")):
        md.append(f"- `{cc.name}`: hb-chain fixture digest equals `bench_replay` (checked by run_experiments.sh).")
    md.append("")


def part_b(run, out, md):
    bdir = run / "B"
    if not bdir.is_dir():
        return
    val = read_json(bdir / "validation.json")
    if not val.get("ok"):
        die("part B failed validation")
    with (bdir / "partition_summary.csv").open() as f:
        rows = list(csv.DictReader(f))
    with (bdir / "no_partition.csv").open() as f:
        s1 = list(csv.DictReader(f))
    with (bdir / "partition_views.csv").open() as f:
        views = list(csv.DictReader(f))
    header = list(rows[0].keys())
    write_csv(out / "B_partition.csv", header, [[r[k] for k in header] for r in rows])
    s2 = val["scenario_2"]
    md.append("## B. Three-node partition (in-process synchronization experiment)\n")
    md.append(
        "Three `Dag` replicas in one process; a message is one event's canonical CBOR encoding. "
        "No network, no wall-clock partition; transfer counts describe event exchange only.\n"
    )
    md.append(
        f"Enforced mode, configuration digest `{s2['authority_digest']}`; {s2['events_total']} events "
        f"({s2['data_events']} DATA, {s2['control_events']} control). Expected after healing: "
        f"{s2['expected_after_heal']}.\n"
    )
    md.append("| delivery order | partition msgs | partition bytes | heal msgs | heal bytes | applied | skipped | revoked_cred | state digest |")
    md.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in rows:
        md.append(
            f"| {r['delivery_order']} | {r['partition_messages']} | {r['partition_bytes']} | {r['heal_messages']} | "
            f"{r['heal_bytes']} | {r['data_applied']} | {r['data_skipped']} | {r['revoked_cred']} | `{r['state_digest'][:16]}` |"
        )
    md.append("")
    md.append("Local views before healing:\n")
    md.append("| node | events | DATA | applied | skipped | state digest |")
    md.append("|---|---:|---:|---:|---:|---|")
    for v in views:
        if v["stage"] == "partition":
            md.append(
                f"| {v['node']} | {v['events_received']} | {v['data_events']} | {v['data_applied']} | "
                f"{v['data_skipped']} | `{v['state_digest'][:16]}` |"
            )
    md.append("")
    if s1:
        r = s1[0]
        md.append(
            f"Scenario 1 (no partition, DATA-only, legacy-compat): {r['ops']} events, {r['msg_count']} messages, "
            f"{r['bytes_sent']} bytes, replicas agree (digest `{r['state_digest'][:16]}`); in-process times "
            f"{r['converge_ms']} ms exchange, {r['replay_ms']} ms replay of three replicas.\n"
        )


def part_c(run, out, md):
    cdir = run / "C"
    if not cdir.is_dir():
        return
    res = {"disabled": [], "audited": []}
    for p in sorted(cdir.glob("*.json")):
        v = read_json(p)
        if "variant" not in v:
            continue
        if not v.get("ok"):
            die(f"{p.name} failed validation")
        res[v["variant"]].append(v)
    if not res["disabled"] or not res["audited"]:
        die("part C: missing variant")
    for k in res:
        res[k].sort(key=lambda v: v["trial"])
    dis = [v["result"]["replay_us"] / 1000.0 for v in res["disabled"]]
    aud = [v["result"]["replay_us"] / 1000.0 for v in res["audited"]]
    recs = {v["result"]["records"] for v in res["audited"]}
    segb = {v["result"]["segment_bytes"] for v in res["audited"]}
    dirb = {v["result"]["audit_dir_bytes"] for v in res["audited"]}
    if len(recs) != 1 or len(segb) != 1:
        die("part C: audited trials disagree on records or bytes")
    records = recs.pop()
    seg_bytes = segb.pop()
    v0 = res["audited"][0]
    overhead = med(aud) - med(dis)
    rows = []
    for v in res["disabled"] + res["audited"]:
        r = v["result"]
        rows.append([
            v["variant"], v["trial"], v["data_events"], v["control_events"], v["mode"],
            fmt(r["replay_us"] / 1000.0, 3), r.get("records", ""), r.get("segment_bytes", ""),
            r.get("audit_dir_bytes", ""), r.get("writer_open_us", ""), r.get("verdict", ""), r["state_digest"],
        ])
    write_csv(
        out / "C_audit.csv",
        ["variant", "trial", "data_events", "control_events", "mode", "replay_ms", "records", "segment_bytes",
         "audit_dir_bytes", "writer_open_us", "verdict", "state_digest"],
        rows,
    )
    md.append("## C. Audit cost (persistent audited replay vs. audit disabled)\n")
    md.append(f"Timer boundary: {v0['timer_boundary']}.\n")
    md.append(
        "Each trial is a fresh process; audited trials write to a new directory with the real "
        "`AuditWriter` (per record: write, flush, `sync_data`, index rewrite); append errors fail the run; "
        "afterwards the chain, the record count and `semantic_verify` (Verified) are checked.\n"
    )
    md.append(
        f"Fixture: {v0['data_events']} DATA + {v0['control_events']} control events, {v0['mode']} mode, "
        f"{v0['applied']} applied / {v0['skipped']} skipped.\n"
    )
    md.append("| variant | trials | median ms | min-max ms | records | segment bytes | audit dir bytes |")
    md.append("|---|---:|---:|---:|---:|---:|---:|")
    md.append(f"| disabled | {len(dis)} | {fmt(med(dis), 3)} | {fmt(min(dis), 3)}-{fmt(max(dis), 3)} | 0 | 0 | 0 |")
    md.append(
        f"| audited | {len(aud)} | {fmt(med(aud), 3)} | {fmt(min(aud), 3)}-{fmt(max(aud), 3)} | {records} | "
        f"{seg_bytes} | {'/'.join(str(x) for x in sorted(dirb))} |"
    )
    md.append("")
    md.append(
        f"Median overhead {fmt(overhead, 3)} ms per audited run of {records} records "
        f"({fmt(1000.0 * overhead / records, 1)} us and {fmt(seg_bytes / records, 1)} segment bytes per record). "
        "A run records every decision of the full history, so recording after every batch costs the sum of "
        "the history sizes at each recording; this single run does not establish long-term storage bounds.\n"
    )
    for name in ("cli_audit_record.log", "cli_audit_verify.log"):
        p = cdir / name
        if p.exists():
            last = [l for l in p.read_text().splitlines() if l.strip()]
            md.append(f"- CLI `{name}`: `{last[-1] if last else ''}`")
    md.append("")


def main():
    if len(sys.argv) != 2:
        die("usage: aggregate.py <run-dir>")
    run = Path(sys.argv[1])
    out = run / "summary"
    if out.exists():
        die(f"refusing to overwrite {out}")
    out.mkdir(parents=True)
    md = ["# JISA measurement summary (replay rules v4)\n"]
    if (run / "PILOT.txt").exists():
        md.append("**PILOT EVIDENCE: not a final measurement.**\n")
    sid = (run / "source_id.txt").read_text().strip() if (run / "source_id.txt").exists() else "?"
    head = (run / "git_head.txt").read_text().strip() if (run / "git_head.txt").exists() else "?"
    md.append(f"Source identifier (manifest v3): `{sid}`; Git HEAD `{head}` plus the dirty worktree in `git_status.txt`.\n")
    md.append("Environment: see `environment.txt`; binaries: `binaries.sha256`; commands: `commands.log`.\n")
    part_a(run, out, md)
    part_b(run, out, md)
    part_c(run, out, md)
    (out / "summary.md").write_text("\n".join(md) + "\n")
    print(f"aggregate: wrote {out}")


if __name__ == "__main__":
    main()
