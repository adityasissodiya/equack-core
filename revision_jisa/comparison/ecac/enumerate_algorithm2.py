#!/usr/bin/env python3
"""Mechanical check of the ECAC walkthrough (WALKTHROUGH.md).

This is not an ECAC implementation and not an experiment with ECAC. It
transcribes Algorithm 2 of Jacob and Hartenstein (CODASPY '25, p. 118) with
the readings stated in WALKTHROUGH.md, applies it to the projected trace of
the two-issuer maintenance experiment, and enumerates the inputs that the
trace does not fix:

- the recursive-hash order: every permutation of hash ranks within the
  authorization events and within the other events (events of different
  classes are never compared by hash, because the first criterion of <_L
  separates them);
- the permission levels of the operator and the manufacturer (equal,
  operator higher, manufacturer higher);
- the direction of the level criterion (prose: higher level first;
  pseudo-code: lower level first).

For each history and write it reports in how many orders Algorithm 2
executes the write, and which pairwise hash comparison decides a split.

Usage: python3 -I enumerate_algorithm2.py <trace.json>
"""
import itertools
import json
import sys

AUTH = {"mbr"}  # authorization actions in the projection (no lvl events occur)
LVL_ACT = {"mbr": 50, "write": 0}  # action levels, as in Fig. 3 (mbr -> 50)


class Ev:
    def __init__(self, label, sbj, act, obj, cnt, pre):
        self.label, self.sbj, self.act, self.obj, self.cnt, self.pre = label, sbj, act, obj, cnt, pre


def load(path):
    with open(path, encoding="utf-8") as f:
        t = json.load(f)
    events = {e["label"]: e for e in t["events"]}
    order = [e["label"] for e in t["events"]]
    past = {}
    for label in order:
        acc, stack = set(), list(events[label]["parents"])
        while stack:
            p = stack.pop()
            if p not in acc:
                acc.add(p)
                stack.extend(events[p]["parents"])
        past[label] = acc
    histories = []
    for h in t["histories"]:
        labels = [l for l in order if events[l]["part"] in h["parts"]]
        histories.append((h["name"], labels, h["queries"]))
    return events, order, past, histories


def project(events, order, past):
    """GRANT -> mbr IN, REVOKE -> mbr OUT, write -> event without object.
    TRUST and CRED events have no counterpart. pre = maximal projected events
    in the causal past (CFG, the genesis, if there is none)."""
    proj = {}
    for label in order:
        e = events[label]
        kind = e["kind"]
        if kind == "grant":
            ev = (e["actor"], "mbr", e["detail"]["subject"], "IN")
        elif kind == "revoke":
            ev = (e["actor"], "mbr", e["detail"]["subject"], "OUT")
        elif kind == "write":
            ev = (e["actor"], "write", None, None)
        else:
            continue
        proj[label] = ev
    out = {}
    for label, (sbj, act, obj, cnt) in proj.items():
        anc = {a for a in past[label] if a in proj}
        pre = {a for a in anc if not any(a in past[b] for b in anc)}
        out[label] = Ev(label, sbj, act, obj, cnt, pre or {"CFG"})
    return out


def initial_state(levels):
    # Genesis CFG by the operator: operator and manufacturer IN, levels fixed.
    return {"mbr": {"operator": "IN", "manufacturer": "IN"}, "lvl": levels, "done": set()}


def lvl(state, who):
    return state["lvl"].get(who, 0)


def z(state, e):
    """Authorization function z(X, e) of Algorithm 2 (no lvl events occur)."""
    group_z = state["mbr"].get(e.sbj) == "IN"
    action_z = LVL_ACT[e.act] <= lvl(state, e.sbj)
    object_z = e.obj is None or e.obj == e.sbj or lvl(state, e.obj) < lvl(state, e.sbj)
    return group_z and action_z and object_z


def x(evs, order, levels):
    """Execution function x(T): returns the app state after executing T."""
    st = initial_state(levels)
    st = {"mbr": dict(st["mbr"]), "lvl": st["lvl"], "done": set()}
    for label in order:
        e = evs[label]
        if z(st, e):
            if e.obj is not None:
                st["mbr"][e.obj] = e.cnt  # replaces the previous mbr event for obj
            else:
                st["done"].add(label)
    return st


def topo(evs, labels, levels, ranks, higher_first):
    """Topological order T(E) with <_L: authorization events first, then the
    subject's level, then the recursive hash (lower rank first)."""
    remaining, done, order = set(labels), {"CFG"}, []
    while remaining:
        emin = [l for l in remaining if evs[l].pre <= done]
        st = x(evs, order, levels)

        def key(l):
            e = evs[l]
            lv = lvl(st, e.sbj)
            return (0 if e.act in AUTH else 1, -lv if higher_first else lv, ranks[l])

        nxt = min(emin, key=key)
        order.append(nxt)
        done.add(nxt)
        remaining.remove(nxt)
    return order


def causally_authorized(evs, label, levels, ranks, higher_first, past):
    """Storage check: z on the state of executing the event's predecessors."""
    pred = [l for l in past[label] if l in evs]
    st = x(evs, topo(evs, pred, levels, ranks, higher_first), levels)
    return z(st, evs[label])


def main():
    events, order, past, histories = load(sys.argv[1])
    evs = project(events, order, past)
    print("Mechanical check of the ECAC walkthrough (transcription of Algorithm 2; not ECAC's implementation)")
    print("projection (label: subject act object content; pre):")
    for label in order:
        if label in evs:
            e = evs[label]
            print(f"  {label:<5} {e.sbj:<13} {e.act:<6} {str(e.obj):<10} {str(e.cnt):<4} pre={sorted(e.pre)}")
        else:
            print(f"  {label:<5} {events[label]['kind']} -> no counterpart")
    variants = []
    for lo, lm in ((100, 100), (100, 75), (75, 100)):
        for higher_first in (True, False):
            variants.append(({"operator": lo, "manufacturer": lm, "engineer": 0, "engineer2": 0}, higher_first))

    for name, labels, queries in histories:
        hist = [l for l in labels if l in evs]
        auth = sorted(l for l in hist if evs[l].act in AUTH)
        other = sorted(l for l in hist if evs[l].act not in AUTH)
        print()
        print(f"history {name}: projected events {','.join(hist)}")
        absent = [l for l in labels if l not in evs]
        print(f"  no counterpart: {','.join(absent)}")
        for levels, higher_first in variants:
            counts = {w: 0 for w in queries}
            outcomes = []
            stored_ok = True
            n = 0
            for pa in itertools.permutations(range(len(auth))):
                for po in itertools.permutations(range(len(other))):
                    ranks = {l: r for l, r in zip(auth, pa)}
                    ranks.update({l: r for l, r in zip(other, po)})
                    order_t = topo(evs, hist, levels, ranks, higher_first)
                    st = x(evs, order_t, levels)
                    res = {w: (w in st["done"]) for w in queries}
                    for w in queries:
                        counts[w] += res[w]
                    outcomes.append((ranks, res))
                    n += 1
                    if n == 1:
                        stored_ok = all(causally_authorized(evs, l, levels, ranks, higher_first, past) for l in hist)
            tag = f"levels operator={levels['operator']} manufacturer={levels['manufacturer']}, level criterion {'higher first (prose)' if higher_first else 'lower first (pseudo-code)'}"
            print(f"  [{tag}] hash orders: {n}; every event causally authorized (stored): {stored_ok}")
            for w in queries:
                c = counts[w]
                line = f"    {w}: executed in {c}/{n}"
                if 0 < c < n:
                    # Hash comparisons between events of the same class.
                    pairs = [(a, b) for a, b in itertools.permutations(hist, 2)
                             if (evs[a].act in AUTH) == (evs[b].act in AUTH)]
                    deciders = [f"executed iff {a} precedes {b} in hash order" for a, b in pairs
                                if all(res[w] == (r[a] < r[b]) for r, res in outcomes)]
                    if not deciders:
                        for (a, b), (c2, d2) in itertools.combinations(pairs, 2):
                            if all(res[w] == ((r[a] < r[b]) or (r[c2] < r[d2])) for r, res in outcomes):
                                deciders.append(f"executed iff {a} precedes {b} or {c2} precedes {d2} in hash order")
                    line += "; " + ("; ".join(deciders) if deciders else "split not decided by one or two hash comparisons")
                print(line)
            print(f"ecac\t{name}\t{levels['operator']}/{levels['manufacturer']}\t{'higher' if higher_first else 'lower'}\t" + "\t".join(f"{w}={counts[w]}/{n}" for w in queries))


if __name__ == "__main__":
    main()
