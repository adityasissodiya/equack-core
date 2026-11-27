#!/usr/bin/env python3
"""Fill the evidence-derived numbers of Section IV into the manuscript.

Usage:  fill_manuscript.py TEX [--partial]

Every value comes from a raw output in this directory (correctness traces)
or from summary.json, which aggregate.py derives from the raw performance
CSVs. Placeholders have the form @@NAME@@. With --partial, values whose
inputs do not exist yet become "TBD" so that a draft can compile; without
it, a missing input is an error. The script prints each value and its source.
"""
import csv
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEX = sys.argv[1]
PARTIAL = "--partial" in sys.argv[2:]
V = {}       # placeholder -> LaTeX text
SRC = {}     # placeholder -> source file


def path(name):
    return os.path.join(HERE, name)


def have(*names):
    return all(os.path.exists(path(n)) for n in names)


def txt(name):
    with open(path(name), encoding="utf-8") as f:
        return f.read()


def n(x):
    """Integer with LaTeX thousands separators."""
    return f"{int(round(x)):,}".replace(",", "{,}")


def short(h):
    return f"{h[:8]}\\ldots {h[-6:]}"


def outcomes(name):
    t = txt(name)
    return {
        "ops": int(re.search(r"loaded (\d+) ops", t).group(1)),
        "digest": re.search(r"baseline digest: ([0-9a-f]{64})", t).group(1),
        "auth_digest": re.search(r"authority digest: ([0-9a-f]{64})", t).group(1),
        "dec": {k: int(v) for k, v in re.findall(r"decisions (\w+): (\d+)", t)},
        "orders": int(re.search(r"All (\d+) permutations matched", t).group(1)),
    }


def put(key, value, src):
    V[key] = value
    SRC[key] = src


# ------------------------------------------------------------------ correctness
if have("e1_convergence.txt"):
    e1 = outcomes("e1_convergence.txt")
    assert e1["orders"] == 100 and e1["dec"] == {"authorized": 10000}, e1
    put("E1_DIGEST", short(e1["digest"]), "e1_convergence.txt")

if have("e3_outcomes.txt", "e3_outcomes_empty_config.txt", "e3_outcomes_norevoke_config.txt"):
    e3 = outcomes("e3_outcomes.txt")
    e3e = outcomes("e3_outcomes_empty_config.txt")
    e3n = outcomes("e3_outcomes_norevoke_config.txt")
    applied = e3["dec"].get("authorized", 0)
    skipped = sum(v for k, v in e3["dec"].items() if k != "authorized")
    put("E3_OPS", n(e3["ops"]), "e3_outcomes.txt")
    put("E3_CONTROL", "1 issuer key, 1 credential, 1 grant, 1 revoke", "make_policy_logs e3 (source)")
    put("E3_APPLIED", n(applied), "e3_outcomes.txt")
    put("E3_SKIPPED", n(skipped), "e3_outcomes.txt")
    put("E3_DIGEST", short(e3["digest"]), "e3_outcomes.txt")
    put("E3_EMPTY_SKIPPED", n(sum(v for k, v in e3e["dec"].items() if k != "authorized")),
        "e3_outcomes_empty_config.txt")
    put("E3_NOREVOKE_APPLIED", n(e3n["dec"].get("authorized", 0)), "e3_outcomes_norevoke_config.txt")
    assert e3["orders"] == 10 and e3e["dec"].get("authorized", 0) == 0, (e3, e3e)

if have("e4_outcomes.txt"):
    e4 = outcomes("e4_outcomes.txt")
    a4 = e4["dec"].get("authorized", 0)
    s4 = sum(v for k, v in e4["dec"].items() if k != "authorized")
    put("E4_OPS", n(e4["ops"]), "e4_outcomes.txt")
    put("E4_CONTROL", "3 issuer keys, 2 credentials, 2 grants, 1 revoke", "make_policy_logs e4 (source)")
    put("E4_TEXT",
        "User $U$ holds editor credentials from issuers A and B, and the administrator key granted both. "
        f"After {n(a4)} writes, a key of issuer C revokes the editor role of $U$, and $U$ performs {n(s4)} further writes "
        f"({n(e4['ops'])} events). The pinned configuration gives the key of issuer C the revoke right; "
        "registering an issuer key alone does not give this right. "
        f"In all {e4['orders']} delivery orders, replay applied the {n(a4)} earlier writes and skipped the {n(s4)} later writes "
        f"(digest \\textit{{\\small {short(e4['digest'])}}}). "
        "The REVOKE closes the epochs from both issuers, because the target rule matches subject, role, and scope, not the issuer "
        "(Section~\\ref{subsec:authority}).",
        "e4_outcomes.txt")

if have("e5_partition.csv"):
    t = txt("e5_partition.csv")
    body = t[t.index("replica,"):]
    rows = {r["replica"]: r for r in csv.DictReader(io.StringIO(body)) if r.get("state_digest")}
    a, b, m = rows["A"], rows["B"], rows["merged"]
    assert "identical digest" in t
    events = int(m["data_applied"]) + int(m["data_denied"]) + 4  # + issuer key, credential, grant, revoke
    put("E5_OPS", n(events) + " (merged)", "e5_partition.csv + partition_sim source")
    put("E5_CONTROL", "1 issuer key, 1 credential, 1 grant, 1 revoke (at A)", "partition_sim source")
    put("E5_TEXT",
        f"Replicas A and B share a prefix with an issuer key, a credential, a grant, and {n(int(a['data_applied']))} authorized writes by $U$. "
        "During the partition, A records a REVOKE of $U$. B does not receive it, and $U$ performs "
        f"{n(int(b['data_applied']) - int(a['data_applied']))} further writes at B. "
        f"Before the merge, A applies {n(int(a['data_applied']))} writes and B applies {n(int(b['data_applied']))}. "
        f"After the merge ({n(events)} events), replay applies {n(int(m['data_applied']))} writes and skips the "
        f"{n(int(m['data_denied']))} writes made at B during the partition, and both merge orders give the same digest. "
        "The writes at B are concurrent with the REVOKE. They carry later producer timestamps, so they come after the REVOKE "
        "in canonical replay order. With earlier timestamps, they would remain applied (cases B1--B3 in Table~\\ref{tab:regressions}).",
        "e5_partition.csv")

if have("e6_regressions_core.txt", "e6_e7_cli_tests.txt"):
    rc = re.search(r"test result: ok\. (\d+) passed; 0 failed", txt("e6_regressions_core.txt"))
    cli = re.findall(r"test result: ok\. (\d+) passed; 0 failed", txt("e6_e7_cli_tests.txt"))
    done = "test result:" in txt("e6_regressions_core.txt") and "test result:" in txt("e6_e7_cli_tests.txt")
    if done:
        assert rc and cli, "regression or CLI tests did not pass"
        put("E6_TESTS", f"{rc.group(1)} library tests and {sum(map(int, cli))} CLI tests",
            "e6_regressions_core.txt, e6_e7_cli_tests.txt")

# ------------------------------------------------------------------ performance
if have("summary.json"):
    S = json.load(open(path("summary.json")))
    r9 = S["e9_replay"]
    put("E9_ROWS", " \\\\\n".join(
        f"{n(r['ops'])} & ${n(r['mean_ms'])} \\pm {n(r['sd_ms'])}$ & {n(r['ops_per_s'])}" for r in r9["rows"]) + " \\\\",
        "summary.json <- e9_replay.csv")
    rate = 1000.0 / r9["slope_ms_per_op"]
    put("E9_OPS_PER_S", n(round(rate, -3)), "summary.json <- e9_replay.csv")
    max_rsd = max(r["sd_ms"] / r["mean_ms"] for r in r9["rows"]) * 100
    put("E9_TEXT",
        f"Replay time grows linearly with log size (least-squares slope {r9['slope_ms_per_op']*1000:.1f}\\,$\\mu$s per event, "
        f"$R^2 = {r9['r2']:.3f}$), which corresponds to about {n(round(rate, -3))} events per second. "
        f"The largest relative standard deviation is {max_rsd:.1f}\\%. "
        "The hb-chain logs contain no control events, so replay runs in compatibility mode. "
        "E9 therefore measures signature verification, canonical ordering, and CRDT application, but not the gate checks. "
        "Every reconciliation in \\equack{} is a full replay of this kind.",
        "summary.json <- e9_replay.csv")
    sto = S["e10_storage"]["rows"]
    put("E10_ROWS", " \\\\\n".join(
        f"{n(x['ops'])} & {x['log_bytes']/2**20:.1f}\\,MiB & {n(x['ckpt_bytes'])}\\,B & {x['store_bytes']/2**20:.1f}\\,MiB & {n(x['store_b_per_op'])}"
        for x in sto) + " \\\\", "summary.json <- e10_storage.csv")
    log_bpo = sum(x["log_b_per_op"] for x in sto) / len(sto)
    lo, hi = min(x["store_b_per_op"] for x in sto), max(x["store_b_per_op"] for x in sto)
    put("E10_LOG_B_PER_OP", n(log_bpo), "summary.json <- e10_storage.csv")
    put("E10_STORE_B_PER_OP", f"{n(lo)}--{n(hi)}", "summary.json <- e10_storage.csv")
    mem = S["e11_memory"]
    put("E11_ROWS", " \\\\\n".join(
        f"{n(x['ops'])} & {n(x['rss_mb'])} & {n(x['replay_ms'])}" for x in mem["rows"]) + " \\\\",
        "summary.json <- e11_memory_*.csv")
    put("E11_KB_PER_OP", f"{mem['slope_kib_per_op']:.1f}", "summary.json <- e11_memory_*.csv")
    put("E10_E11_TEXT",
        f"The CBOR log needs about {n(log_bpo)} bytes per event at every size (Table~\\ref{{tab:e8-storage}}). "
        f"The RocksDB store needs {n(lo)}--{n(hi)} bytes per event; this size includes the encoded events and the files of RocksDB itself. "
        "The checkpoint state stays small, because hb-chain writes one key. "
        f"Peak RSS grows from {n(mem['rows'][0]['rss_mb'])}\\,MiB at {n(mem['rows'][0]['ops'])} events to {n(mem['rows'][-1]['rss_mb'])}\\,MiB at {n(mem['rows'][-1]['ops'])} events "
        f"(Table~\\ref{{tab:e9-memory}}), about {mem['slope_kib_per_op']:.1f}\\,KiB per event over this range, "
        "because replay keeps the whole causal DAG and its canonical order in memory. Three sizes do not establish the exact growth law.",
        "summary.json")
    sync = S["e8_sync_x86_64"]
    names = {"no_partition": "No partition", "partition_heal": "Partition + heal"}
    put("E8_ROWS", " \\\\\n".join(
        f"{names[r['scenario']]} & {n(int(r['ops']))} & {n(int(r['converge_ms']))} & {int(r['bytes_sent'])/2**20:.1f}\\,MiB & "
        f"{n(int(r['msg_count']))} & {n(int(r['replay_ms']))}" for r in sync) + " \\\\",
        "summary.json <- e8_sync_x86_64.csv")
    np_ = next(r for r in sync if r["scenario"] == "no_partition")
    ph = next(r for r in sync if r["scenario"] == "partition_heal")
    put("E8_TEXT",
        f"Three in-process nodes write {n(int(np_['ops']) // 3)} events each and exchange their logs (Table~\\ref{{tab:e12-sync}}). "
        f"Without a partition, the nodes converge to one digest after {n(int(np_['msg_count']))} messages. "
        "In the second scenario, node C is partitioned from A and B while A records a REVOKE. "
        "A and B agree during the partition and C differs; after the heal, all three nodes reach the same digest. "
        "E8 tests transfer and convergence only. The first scenario has no control events, so replay runs in compatibility mode. "
        "The second scenario has a REVOKE but no GRANT, so replay skips every DATA event; E5 covers enforcement.",
        "summary.json <- e8_sync_x86_64.csv")

# ------------------------------------------------------------------ apply
with open(TEX, encoding="utf-8") as f:
    s = f.read()
s = s.replace("@@E11_KB_PER_OP@@~KB", "@@E11_KB_PER_OP@@~KiB")
missing = []
for key in sorted(set(re.findall(r"@@([A-Z0-9_]+)@@", s))):
    if key in V:
        s = s.replace(f"@@{key}@@", V[key])
        print(f"{key:22s} <- {SRC[key]}")
    elif PARTIAL:
        s = s.replace(f"@@{key}@@", "TBD \\\\" if key.endswith("_ROWS") else "TBD")
        missing.append(key)
    else:
        missing.append(key)
if missing and not PARTIAL:
    sys.exit(f"missing inputs for: {', '.join(missing)}")
with open(TEX, "w", encoding="utf-8") as f:
    f.write(s)
if missing:
    print("TBD (partial):", ", ".join(missing))
