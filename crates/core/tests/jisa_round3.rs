//! Round-3 tests (JISA referee comments 8 and 9). Each test names the
//! statement of the paper it checks.
//!
//!   regrant_after_partial_revoke_restores_every_tag
//!       Section 3.3: a re-grant that has seen a REVOKE naming only some of
//!       the credential's tags covers writes to every tag again.
//!   dependent_write_after_skipped_write_applies
//!       Section 6: a write that has seen a skipped write still applies on
//!       its own authorization; the state holds its value.
//!   growth_* (random histories)
//!       Proposition 1 (verdict changes when a history grows): adding events
//!       never reorders the existing events of the replay order; new DATA
//!       and GRANT events change no verdict; new accepted REVOKEs only turn
//!       APPLY into SKIP; late CRED events only turn SKIP into APPLY.
//!   trust_evidence_changes_verdicts_either_way
//!       Proposition 1, third case.
//!   trustview_* (random trust histories)
//!       Proposition 2 (the TrustView does not depend on the replay order
//!       without the conflicts of Appendix B), with each conflict as a
//!       negative control; with conflicts, the order changes only the
//!       entries that carry them (trustview_order_changes_only_conflicting_entries).
//!   revoked_subject_* (random attacker choices)
//!       Proposition 3 (what a revoked subject can still cause).
//!
//! Expected outcomes come from the rules of Section 3.3, not from replay
//! output. The builders are the shared round-2 helpers (`r2common`).

mod r2common;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use rand::{rngs::StdRng, Rng, SeedableRng};

use ecac_core::authority::AuthorityConfig;
use ecac_core::dag::Dag;
use ecac_core::op::{OpId, Payload};
use ecac_core::replay::{replay_decisions, replay_full_with_config};
use ecac_core::state::FieldValue;
use ecac_core::trustview::TrustView;

use r2common::*;

// ------------------------------------------------------------------ helpers

/// Strict causal past of `id` in `log` (ancestors over parent links).
fn past(log: &Log, id: &OpId) -> HashSet<OpId> {
    let by_id: HashMap<OpId, &ecac_core::op::Op> = log.ops.iter().map(|o| (o.op_id, o)).collect();
    let mut seen = HashSet::new();
    let mut stack: Vec<OpId> = by_id.get(id).map(|o| o.header.parents.clone()).unwrap_or_default();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur) {
            continue;
        }
        if let Some(o) = by_id.get(&cur) {
            stack.extend(o.header.parents.iter().copied());
        }
    }
    seen
}

/// Applied DATA writes whose causal past holds a skipped DATA write to the
/// same key: the check that Section 6 suggests to applications that need
/// consistent settings.
fn flag_dependent_writes(log: &Log, cfg: &AuthorityConfig) -> Vec<String> {
    let (_s, _d, decisions) = replay_decisions(&log.dag(), cfg);
    let applied: HashMap<OpId, bool> = decisions.iter().map(|d| (d.op_id, d.kind.is_applied())).collect();
    let key_of = |id: &OpId| {
        log.ops.iter().find(|o| &o.op_id == id).and_then(|o| match &o.header.payload {
            Payload::Data { key, .. } => Some(key.clone()),
            _ => None,
        })
    };
    let mut flagged = Vec::new();
    for d in &decisions {
        if !d.kind.is_applied() {
            continue;
        }
        let Some(key) = key_of(&d.op_id) else { continue };
        let skipped_same_key = past(log, &d.op_id)
            .iter()
            .any(|a| applied.get(a) == Some(&false) && key_of(a).as_deref() == Some(key.as_str()));
        if skipped_same_key {
            flagged.push(log.labels[&d.op_id].clone());
        }
    }
    flagged
}

// ------------------------------------------------------------------ Section 3.3

/// A REVOKE that names only hv closes the whole [hv, mech] epoch (the scopes
/// intersect). A re-grant of the same credential that has seen the REVOKE
/// opens a new epoch with the credential's full scope, so writes to hv-only,
/// mech-only and hv+mech fields apply again.
#[test]
fn regrant_after_partial_revoke_restores_every_tag() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let u = pk(&ids.u);
    let cred = vc(&ids.i1, "issuer-1", Some("k1"), u, "editor", &["hv", "mech"], "cred-u", None);

    let mut log = Log::default();
    let k = log.add("K", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(10, 0, 1), vec![]));
    let c = log.add("C", cred_op(&cred, "cred-u", &ids.i1, t(20, 0, 1), vec![k]));
    let g1 = log.add("G1", grant_op(u, cred_hash(&cred), &ids.i1, t(30, 0, 1), vec![c]));
    let w0 = log.add("W-before", data_op("mv:c1:param0", "a", &ids.u, t(1_100, 0, 2), vec![g1]));
    // The REVOKE names hv only and has seen W-before.
    let r = log.add("R", revoke_op(u, &["hv"], &ids.i1, t(1_200, 0, 1), vec![w0]));
    log.add("W-after-R-mech", data_op("set+:o:s:e1", "b", &ids.u, t(1_300, 0, 2), vec![r]));
    log.add("W-after-R-hv", data_op("mv:o:x", "c", &ids.u, t(1_310, 0, 2), vec![r]));
    // The re-grant has seen the REVOKE.
    let g2 = log.add("G2", grant_op(u, cred_hash(&cred), &ids.i1, t(1_400, 0, 1), vec![r]));
    log.add("W-hv", data_op("mv:o:x", "d", &ids.u, t(1_500, 0, 2), vec![g2])); // {hv, confidential}
    log.add("W-mech", data_op("set+:o:s:e2", "e", &ids.u, t(1_510, 0, 2), vec![g2])); // {mech}
    log.add("W-both", data_op("mv:c1:param1", "f", &ids.u, t(1_520, 0, 2), vec![g2])); // {hv, mech}
    // Seen the REVOKE, not the re-grant: still closed.
    log.add("W-not-after-G2", data_op("mv:c1:param2", "g", &ids.u, t(1_600, 0, 2), vec![r]));

    let got = decide_labels(&log, &cfg);
    let want: BTreeMap<&str, &str> = [
        ("W-before", "authorized"),
        ("W-after-R-mech", "revoked_cred"),
        ("W-after-R-hv", "revoked_cred"),
        ("W-hv", "authorized"),
        ("W-mech", "authorized"),
        ("W-both", "authorized"),
        ("W-not-after-G2", "revoked_cred"),
    ]
    .into_iter()
    .collect();
    for (label, decision) in &want {
        println!("EVIDENCE\tregrant\t{label}\t{}", got[*label]);
        assert_eq!(got[*label], *decision, "{label}");
    }
}

// ------------------------------------------------------------------ Section 6

/// Running example: the manufacturer issues the credentials, the operator
/// grants and revokes. The operator's REVOKE has seen W1 but not W2, so W2
/// is skipped. A second engineer has seen W2 and writes a value computed
/// from it (W3). W3 applies on its own grant, and the field holds W3's
/// value: W1 is an ancestor of W3, and W2 never reached the CRDT.
#[test]
fn dependent_write_after_skipped_write_applies() {
    let manufacturer = key(30);
    let operator = key(31);
    let engineer = key(32);
    let engineer2 = key(33);
    let cfg = AuthorityConfig::empty()
        .with_trust(pk(&manufacturer), "manufacturer")
        .with_grant(pk(&operator), "manufacturer")
        .with_revoke(pk(&operator));
    let cred1 = vc(&manufacturer, "manufacturer", Some("k1"), pk(&engineer), "editor", &["hv", "mech"], "cred-engineer", None);
    let cred2 = vc(&manufacturer, "manufacturer", Some("k1"), pk(&engineer2), "editor", &["mech"], "cred-engineer-2", None);

    let mut log = Log::default();
    let k = log.add("K", issuer_key_op("manufacturer", "k1", pk(&manufacturer), &manufacturer, t(10, 0, 1), vec![]));
    let c1 = log.add("C1", cred_op(&cred1, "cred-engineer", &manufacturer, t(20, 0, 1), vec![k]));
    let c2 = log.add("C2", cred_op(&cred2, "cred-engineer-2", &manufacturer, t(21, 0, 1), vec![k]));
    let g1 = log.add("G1", grant_op(pk(&engineer), cred_hash(&cred1), &operator, t(30, 0, 3), vec![c1]));
    let g2 = log.add("G2", grant_op(pk(&engineer2), cred_hash(&cred2), &operator, t(31, 0, 3), vec![c2, g1]));
    let w1 = log.add("W1", data_op("mv:c1:param0", "40", &engineer, t(1_100, 0, 4), vec![g2]));
    log.add("R", revoke_op(pk(&engineer), &["hv", "mech"], &operator, t(1_200, 0, 3), vec![w1]));
    let w2 = log.add("W2", data_op("mv:c1:param0", "55", &engineer, t(1_210, 0, 4), vec![w1]));
    log.add("W3", data_op("mv:c1:param0", "55+5", &engineer2, t(1_300, 0, 5), vec![w2]));

    let got = decide_labels(&log, &cfg);
    for (label, decision) in [("W1", "authorized"), ("W2", "revoked_cred"), ("W3", "authorized")] {
        println!("EVIDENCE\tdependent\t{label}\t{}", got[label]);
        assert_eq!(got[label], decision, "{label}");
    }
    let (state, _) = replay_full_with_config(&log.dag(), &cfg);
    let FieldValue::MV(mv) = &state.objects["c1"]["param0"] else {
        panic!("c1.param0 is a multi-value register");
    };
    assert_eq!(mv.values(), vec![b"55+5".to_vec()], "the field holds W3's value only");
    println!("EVIDENCE\tdependent\tc1.param0\t{:?}", String::from_utf8_lossy(&mv.values()[0]));
    // The application-level check flags W3 and nothing else.
    let flagged = flag_dependent_writes(&log, &cfg);
    println!("EVIDENCE\tdependent\tflagged\t{flagged:?}");
    assert_eq!(flagged, vec!["W3".to_string()]);
}

// ------------------------------------------------------------------ Proposition 1

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum Kind {
    Trust,
    Cred,
    Grant,
    Revoke,
    Data,
}

/// Random history under `cfg_i1`: the issuer key K (a root), two credentials
/// per subject U and W (random scope; some with a narrow window), and a body
/// of GRANT, REVOKE and DATA events on three branches (three devices) that
/// start at K. Each body event extends one branch and sometimes also links
/// another branch's latest event. CRED events are leaves, so one can arrive
/// late on its own. Some GRANTs and REVOKEs come from V, which holds no
/// right; some GRANTs name the wrong subject; some writes fall outside a
/// window.
fn random_history(seed: u64, body: usize) -> (Log, Vec<Kind>) {
    let ids = ids();
    let mut rng = StdRng::seed_from_u64(seed);
    let subjects: [&SigningKey; 2] = [&ids.u, &ids.w];
    let scopes: [&[&str]; 3] = [&["hv"], &["mech"], &["hv", "mech"]];
    let keys = ["mv:c1:param0", "mv:o:x", "set+:o:s:e1"];
    let mut log = Log::default();
    let mut kinds = Vec::new();

    let k = log.add("K", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(10, 0, 1), vec![]));
    kinds.push(Kind::Trust);
    let mut creds: Vec<(usize, Vec<u8>)> = Vec::new();
    for (si, s) in subjects.iter().enumerate() {
        for j in 0..2usize {
            let scope = scopes[rng.gen_range(0..3)];
            let exp = if rng.gen_bool(0.8) { EXP } else { 1_500 };
            let jti = format!("cred-{si}-{j}");
            let bytes = vc_full(&ids.i1, "issuer-1", Some("k1"), pk(s), "editor", scope, &jti, None, NBF, exp);
            let parents = if rng.gen_bool(0.5) { vec![k] } else { vec![] };
            log.add(&format!("C{si}{j}"), cred_op(&bytes, &jti, &ids.i1, t(20 + (2 * si + j) as u64, 0, 1), parents));
            kinds.push(Kind::Cred);
            creds.push((si, bytes));
        }
    }
    let mut tips: Vec<OpId> = vec![k; 3];
    for i in 0..body {
        let branch = rng.gen_range(0..3);
        let mut parents: Vec<OpId> = vec![tips[branch]];
        if rng.gen_bool(0.15) {
            let other = tips[rng.gen_range(0..3)];
            if !parents.contains(&other) {
                parents.push(other);
            }
        }
        let at = t(1_000 + rng.gen_range(0..1_000u64), rng.gen_range(0..3), rng.gen_range(1..4));
        let roll = rng.gen_range(0..100);
        let (op, kind) = if roll < 18 {
            let (si, bytes) = &creds[rng.gen_range(0..creds.len())];
            let sub = if rng.gen_bool(0.9) { pk(subjects[*si]) } else { pk(subjects[1 - *si]) };
            let author = if rng.gen_bool(0.85) { &ids.i1 } else { &ids.v };
            (grant_op(sub, cred_hash(bytes), author, at, parents), Kind::Grant)
        } else if roll < 30 {
            let sub = pk(subjects[rng.gen_range(0..2)]);
            let author = if rng.gen_bool(0.85) { &ids.i1 } else { &ids.v };
            (revoke_op(sub, scopes[rng.gen_range(0..3)], author, at, parents), Kind::Revoke)
        } else {
            let author = match rng.gen_range(0..10) {
                0 => &ids.v,
                1..=5 => &ids.u,
                _ => &ids.w,
            };
            (data_op(keys[rng.gen_range(0..3)], &format!("v{i}"), author, at, parents), Kind::Data)
        };
        let id = log.add(&format!("E{i}"), op);
        kinds.push(kind);
        tips[branch] = id;
    }
    (log, kinds)
}

/// Descendants of each event (including the event itself), by index.
fn descendant_closures(log: &Log) -> Vec<BTreeSet<usize>> {
    let index: HashMap<OpId, usize> = log.ops.iter().enumerate().map(|(i, o)| (o.op_id, i)).collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); log.ops.len()];
    for (i, o) in log.ops.iter().enumerate() {
        for p in &o.header.parents {
            if let Some(&pi) = index.get(p) {
                children[pi].push(i);
            }
        }
    }
    (0..log.ops.len())
        .map(|i| {
            let mut seen = BTreeSet::new();
            let mut stack = vec![i];
            while let Some(c) = stack.pop() {
                if seen.insert(c) {
                    stack.extend(children[c].iter().copied());
                }
            }
            seen
        })
        .collect()
}

/// Split a history into a smaller history H and the full history H'.
/// Seeds are one or two events of kind `focus` (if there is one) plus up to
/// one other event, all with descendants of allowed kinds only. The events
/// that are new in H' (activated in H', not in H) are exactly the seeds and
/// their descendants. Some descendants stay in H but wait there for a
/// withheld parent (pending events). Returns H and the new events.
fn split(log: &Log, kinds: &[Kind], allowed: &[Kind], focus: Kind, rng: &mut StdRng) -> Option<(Log, BTreeSet<usize>)> {
    let closures = descendant_closures(log);
    let candidates: Vec<usize> = (1..log.ops.len())
        .filter(|&i| closures[i].iter().all(|&d| allowed.contains(&kinds[d])))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let focused: Vec<usize> = candidates.iter().copied().filter(|&i| kinds[i] == focus).collect();
    let mut seeds: Vec<usize> = Vec::new();
    for _ in 0..rng.gen_range(1..=2) {
        if !focused.is_empty() {
            seeds.push(focused[rng.gen_range(0..focused.len())]);
        }
    }
    if seeds.is_empty() || rng.gen_bool(0.3) {
        seeds.push(candidates[rng.gen_range(0..candidates.len())]);
    }
    let new: BTreeSet<usize> = seeds.iter().flat_map(|&s| closures[s].iter().copied()).collect();
    let withheld: BTreeSet<usize> = new
        .iter()
        .copied()
        .filter(|i| seeds.contains(i) || rng.gen_bool(0.5))
        .collect();
    let mut h = Log::default();
    for (i, op) in log.ops.iter().enumerate() {
        if !withheld.contains(&i) {
            h.add(&log.labels[&op.op_id], op.clone());
        }
    }
    Some((h, new))
}

/// Canonical replay order restricted to the events of `subset`.
fn projected_order(dag: &Dag, subset: &HashSet<OpId>) -> Vec<OpId> {
    dag.topo_sort().into_iter().filter(|id| subset.contains(id)).collect()
}

struct Growth {
    /// (label, verdict in H, verdict in H') for every write replayed in H.
    changes: Vec<(String, &'static str, &'static str)>,
    unchanged: usize,
}

/// Replays H and H'; checks that adding events did not reorder the events
/// of H; returns the verdict changes of the writes replayed in H.
fn growth(h: &Log, full: &Log, cfg: &AuthorityConfig) -> Result<Growth, TestCaseError> {
    let dag_h = h.dag();
    let dag_full = full.dag();
    let activated_h: HashSet<OpId> = dag_h.topo_sort().into_iter().collect();
    prop_assert_eq!(
        dag_h.topo_sort(),
        projected_order(&dag_full, &activated_h),
        "adding events reordered existing events"
    );
    let before = decide_dag(h, &dag_h, cfg);
    let after = decide_dag(full, &dag_full, cfg);
    let mut changes = Vec::new();
    let mut unchanged = 0;
    for (label, v) in &before {
        let w = after.get(label).copied().unwrap_or("MISSING");
        if w == *v {
            unchanged += 1;
        } else {
            changes.push((label.clone(), *v, w));
        }
    }
    Ok(Growth { changes, unchanged })
}

/// Property-test configuration: `cases` cases, no regression files (a
/// failing seed is printed instead of written into the source tree).
fn config(cases: u32) -> ProptestConfig {
    ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(cases) }
}

proptest! {
    // Each case replays two histories of up to 40 events (debug build).
    #![proptest_config(config(32))]

    /// New DATA and GRANT events change no verdict of an existing write.
    #[test]
    fn growth_data_and_grant_change_no_verdict(seed in any::<u64>(), body in 8usize..30) {
        let (full, kinds) = random_history(seed, body);
        let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed);
        let focus = if seed % 2 == 0 { Kind::Grant } else { Kind::Data };
        let Some((h, _new)) = split(&full, &kinds, &[Kind::Data, Kind::Grant], focus, &mut rng) else {
            return Ok(());
        };
        let g = growth(&h, &full, &cfg_i1(&ids()))?;
        prop_assert!(g.changes.is_empty(), "verdicts changed: {:?}", g.changes);
    }

    /// New accepted REVOKEs only turn APPLY into SKIP. Every changed write
    /// is outside the causal past of a new REVOKE by I1 (the only key with
    /// the revoke right) for the write's author.
    #[test]
    fn growth_revoke_only_skips(seed in any::<u64>(), body in 8usize..30) {
        let (full, kinds) = random_history(seed, body);
        let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed);
        let Some((h, new)) = split(&full, &kinds, &[Kind::Data, Kind::Grant, Kind::Revoke], Kind::Revoke, &mut rng) else {
            return Ok(());
        };
        let g = growth(&h, &full, &cfg_i1(&ids()))?;
        let i1 = pk(&ids().i1);
        for (label, before, after) in &g.changes {
            prop_assert_eq!((*before, *after), (APPLY, SKIP), "{} changed the wrong way", label);
            let w = full.id(label);
            let author = full.ops.iter().find(|o| o.op_id == w).unwrap().header.author_pk;
            let explained = new.iter().any(|&i| {
                let r = &full.ops[i];
                matches!(&r.header.payload, Payload::Revoke { subject_pk, .. } if *subject_pk == author)
                    && r.header.author_pk == i1
                    && !past(&full, &r.op_id).contains(&w)
            });
            prop_assert!(explained, "{} skipped without a new REVOKE that had not seen it", label);
        }
    }

    /// A late CRED event only turns SKIP into APPLY, and only for a write
    /// that has in its causal past a GRANT citing the new credential.
    #[test]
    fn growth_late_credential_only_applies(seed in any::<u64>(), body in 8usize..30) {
        let (full, kinds) = random_history(seed, body);
        let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed);
        let Some((h, new)) = split(&full, &kinds, &[Kind::Data, Kind::Grant, Kind::Cred], Kind::Cred, &mut rng) else {
            return Ok(());
        };
        let g = growth(&h, &full, &cfg_i1(&ids()))?;
        let new_creds: HashSet<[u8; 32]> = new
            .iter()
            .filter_map(|&i| match &full.ops[i].header.payload {
                Payload::Credential { cred_bytes, .. } => Some(cred_hash(cred_bytes)),
                _ => None,
            })
            .collect();
        for (label, before, after) in &g.changes {
            prop_assert_eq!((*before, *after), (SKIP, APPLY), "{} changed the wrong way", label);
            let w = full.id(label);
            let explained = past(&full, &w).iter().any(|a| {
                full.ops.iter().any(|o| &o.op_id == a
                    && matches!(&o.header.payload, Payload::Grant { cred_hash: ch, .. } if new_creds.contains(ch)))
            });
            prop_assert!(explained, "{} applied without a GRANT citing a new credential", label);
        }
    }
}

/// The three random properties above are not vacuous: over a fixed set of
/// seeds, each kind of growth changes some verdicts (or, for DATA and
/// GRANT, leaves many unchanged).
#[test]
fn growth_properties_are_exercised() {
    let cfg = cfg_i1(&ids());
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for seed in 0..20u64 {
        let (full, kinds) = random_history(seed, 24);
        for (name, allowed, focus) in [
            ("data+grant", vec![Kind::Data, Kind::Grant], Kind::Grant),
            ("revoke", vec![Kind::Data, Kind::Grant, Kind::Revoke], Kind::Revoke),
            ("cred", vec![Kind::Data, Kind::Grant, Kind::Cred], Kind::Cred),
        ] {
            let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed);
            if let Some((h, _)) = split(&full, &kinds, &allowed, focus, &mut rng) {
                let g = growth(&h, &full, &cfg).expect("order projection");
                let e = counts.entry(name).or_default();
                e.0 += g.changes.len();
                e.1 += g.unchanged;
            }
        }
    }
    for (name, (changed, unchanged)) in &counts {
        println!("EVIDENCE\tgrowth\t{name}\tchanged={changed}\tunchanged={unchanged}");
    }
    assert_eq!(counts["data+grant"].0, 0);
    assert!(counts["data+grant"].1 > 50);
    assert!(counts["revoke"].0 > 0, "no REVOKE changed a verdict");
    assert!(counts["cred"].0 > 0, "no late credential changed a verdict");
}

/// Trust evidence can change a verdict either way (Proposition 1, third
/// case): a late issuer key turns SKIP into APPLY, and a status-list
/// version that marks the credential turns APPLY into SKIP.
#[test]
fn trust_evidence_changes_verdicts_either_way() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let u = pk(&ids.u);
    let cred = vc(&ids.i1, "issuer-1", Some("k1"), u, "editor", &["hv", "mech"], "cred-u", Some(("list-1", 3)));
    let mut h = Log::default();
    let c = h.add("C", cred_op(&cred, "cred-u", &ids.i1, t(20, 0, 1), vec![]));
    let g = h.add("G", grant_op(u, cred_hash(&cred), &ids.i1, t(30, 0, 1), vec![c]));
    h.add("W", data_op("mv:c1:param0", "1", &ids.u, t(1_100, 0, 2), vec![g]));
    let v0 = decide(&h, &cfg)["W"];

    let mut h2 = h.clone();
    h2.add("K", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(10, 0, 1), vec![]));
    let v1 = decide(&h2, &cfg)["W"];

    let mut h3 = h2.clone();
    h3.add("S", status_op("list-1", "issuer-1", 1, vec![0b0000_1000], &ids.i1, t(40, 0, 1), vec![]));
    let v2 = decide(&h3, &cfg)["W"];

    println!("EVIDENCE\ttrust-growth\tno key={v0}\t+key={v1}\t+status mark={v2}");
    assert_eq!((v0, v1, v2), (SKIP, APPLY, SKIP));
}

// ------------------------------------------------------------------ Proposition 2

/// A random linear extension of the activated events of `dag` (Kahn's
/// algorithm with a random choice among the ready events).
fn random_topo(dag: &Dag, rng: &mut StdRng) -> Vec<OpId> {
    let all = dag.topo_sort();
    let set: HashSet<OpId> = all.iter().copied().collect();
    let mut indeg: HashMap<OpId, usize> = HashMap::new();
    let mut children: HashMap<OpId, Vec<OpId>> = HashMap::new();
    for id in &all {
        let op = dag.get(id).unwrap();
        let parents: Vec<OpId> = op.header.parents.iter().copied().filter(|p| set.contains(p)).collect();
        indeg.insert(*id, parents.len());
        for p in parents {
            children.entry(p).or_default().push(*id);
        }
    }
    let mut ready: Vec<OpId> = all.iter().copied().filter(|id| indeg[id] == 0).collect();
    let mut out = Vec::with_capacity(all.len());
    while !ready.is_empty() {
        let id = ready.swap_remove(rng.gen_range(0..ready.len()));
        out.push(id);
        for c in children.get(&id).cloned().unwrap_or_default() {
            let d = indeg.get_mut(&c).unwrap();
            *d -= 1;
            if *d == 0 {
                ready.push(c);
            }
        }
    }
    out
}

/// Canonical text of a TrustView (keys sorted).
fn canon(tv: &TrustView) -> String {
    let mut keys: Vec<String> = Vec::new();
    for (iss, m) in &tv.issuer_keys {
        for (kid, r) in m {
            keys.push(format!(
                "{iss}/{kid} {} {} [{}, {}) active_from={} retired_at={:?}",
                r.algo,
                hex(&r.pubkey),
                r.valid_from_ms,
                r.valid_until_ms,
                r.activated_at_ms,
                r.revoked_at_ms
            ));
        }
    }
    keys.sort();
    let lists: Vec<String> = tv
        .status_lists
        .iter()
        .map(|((i, l), sl)| format!("{i}/{l} v{} {:?} {}", sl.version, sl.chunks, hex(&sl.bitset_sha256)))
        .collect();
    format!("{keys:?} {lists:?} rejected={}", tv.rejected_trust_ops)
}

/// Random trust history without the conflicts of Appendix B: each key
/// identifier has one registration by its trusted signer; every retirement
/// causally follows its registration; all chunks of one status-list version
/// agree on the advertised digest, and a chunk index always carries the same
/// bytes (some chunks are published twice, some versions stay incomplete).
/// Noise: registrations and chunks signed by V (no trust right) and DATA
/// events with random timestamps. All timestamps are random.
fn random_trust_history(seed: u64) -> Log {
    let ids = ids();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut log = Log::default();
    let mut pool: Vec<OpId> = Vec::new();
    let parents = |rng: &mut StdRng, pool: &Vec<OpId>| -> Vec<OpId> {
        let mut ps = Vec::new();
        for _ in 0..rng.gen_range(0..3) {
            if !pool.is_empty() {
                let p = pool[rng.gen_range(0..pool.len())];
                if !ps.contains(&p) {
                    ps.push(p);
                }
            }
        }
        ps
    };
    let mut n = 0usize;
    let mut next = |log: &mut Log, pool: &mut Vec<OpId>, op| {
        n += 1;
        let id = log.add(&format!("T{n}"), op);
        pool.push(id);
        id
    };
    for (issuer, signer) in [("issuer-1", &ids.i1), ("issuer-2", &ids.i2)] {
        for kid in ["k1", "k2"] {
            let from = [0u64, 500, 2_000][rng.gen_range(0..3)];
            let until = if rng.gen_bool(0.7) { u64::MAX } else { 3_000 };
            let key_pub = pk(&key(rng.gen_range(40..60)));
            let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
            let ps = parents(&mut rng, &pool);
            let reg = next(&mut log, &mut pool, issuer_key_op_window(issuer, kid, key_pub, from, until, signer, at, ps));
            if rng.gen_bool(0.4) {
                let mut ps = parents(&mut rng, &pool);
                if !ps.contains(&reg) {
                    ps.push(reg);
                }
                let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
                next(&mut log, &mut pool, ikrevoke_op(issuer, kid, signer, at, ps));
            }
        }
        for version in 1..=2u32 {
            let chunks: Vec<Vec<u8>> = (0..rng.gen_range(1..3)).map(|_| vec![rng.gen::<u8>(), rng.gen::<u8>()]).collect();
            let all: Vec<&[u8]> = chunks.iter().map(|c| c.as_slice()).collect();
            let digest = sha256(&all);
            let complete = rng.gen_bool(0.8);
            for (idx, chunk) in chunks.iter().enumerate() {
                if !complete && idx == chunks.len() - 1 {
                    continue;
                }
                for _copy in 0..rng.gen_range(1..3) {
                    let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
                    let ps = parents(&mut rng, &pool);
                    next(&mut log, &mut pool, status_chunk_op("list-1", issuer, version, idx as u32, chunk.clone(), digest, signer, at, ps));
                }
            }
        }
    }
    // Noise from V: rejected registrations and chunks, and DATA events.
    for i in 0..rng.gen_range(2..8) {
        let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
        let ps = parents(&mut rng, &pool);
        let op = match i % 3 {
            0 => issuer_key_op("issuer-1", "k1", pk(&ids.v), &ids.v, at, ps),
            1 => status_op("list-1", "issuer-1", 9, vec![0xff], &ids.v, at, ps),
            _ => data_op("mv:o:x", "noise", &ids.v, at, ps),
        };
        next(&mut log, &mut pool, op);
    }
    log
}

proptest! {
    #![proptest_config(config(24))]

    /// Without the conflicts of Appendix B, every linear extension of the
    /// history gives the same TrustView as the replay order.
    #[test]
    fn trustview_does_not_depend_on_the_order(seed in any::<u64>()) {
        let log = random_trust_history(seed);
        let dag = log.dag();
        let cfg = cfg_i1_i2(&ids());
        let reference = canon(&TrustView::build_from_dag(&dag, &dag.topo_sort(), &cfg));
        let mut rng = StdRng::seed_from_u64(seed ^ 0x7057);
        for _ in 0..8 {
            let order = random_topo(&dag, &mut rng);
            prop_assert_eq!(canon(&TrustView::build_from_dag(&dag, &order, &cfg)), reference.clone());
        }
    }
}

/// Negative controls: each conflict of Appendix B makes the TrustView
/// depend on the order of two concurrent events.
#[test]
fn trustview_conflicts_depend_on_the_order() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let views = |log: &Log| -> (String, String) {
        let dag = log.dag();
        let a = canon(&TrustView::build_from_dag(&dag, &[log.ops[0].op_id, log.ops[1].op_id], &cfg));
        let b = canon(&TrustView::build_from_dag(&dag, &[log.ops[1].op_id, log.ops[0].op_id], &cfg));
        (a, b)
    };
    // Two registrations of one key identifier with different keys.
    let mut competing = Log::default();
    competing.add("K-a", issuer_key_op("issuer-1", "k1", pk(&key(50)), &ids.i1, t(10, 0, 1), vec![]));
    competing.add("K-b", issuer_key_op("issuer-1", "k1", pk(&key(51)), &ids.i1, t(11, 0, 1), vec![]));
    // A registration concurrent with its retirement.
    let mut retired = Log::default();
    retired.add("K", issuer_key_op("issuer-1", "k1", pk(&key(50)), &ids.i1, t(10, 0, 1), vec![]));
    retired.add("KR", ikrevoke_op("issuer-1", "k1", &ids.i1, t(11, 0, 1), vec![]));
    // Two chunks of one version and index with different bytes.
    let mut chunks = Log::default();
    let digest = sha256(&[&[0x01]]);
    chunks.add("S-a", status_chunk_op("list-1", "issuer-1", 1, 0, vec![0x01], digest, &ids.i1, t(10, 0, 1), vec![]));
    chunks.add("S-b", status_chunk_op("list-1", "issuer-1", 1, 0, vec![0x02], digest, &ids.i1, t(11, 0, 1), vec![]));
    for (name, log) in [("competing registrations", competing), ("retirement", retired), ("conflicting chunks", chunks)] {
        let (a, b) = views(&log);
        println!("EVIDENCE\ttrustview-conflict\t{name}\tdiffers={}", a != b);
        assert_ne!(a, b, "{name}: the order did not matter");
    }
}

/// Canonical text of each TrustView entry: one per issuer key, one per
/// status list (its highest complete version), and the rejected count.
fn canon_entries(tv: &TrustView) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (iss, m) in &tv.issuer_keys {
        for (kid, r) in m {
            out.insert(
                format!("key {iss}/{kid}"),
                format!(
                    "{} {} [{}, {}) active_from={} retired_at={:?}",
                    r.algo,
                    hex(&r.pubkey),
                    r.valid_from_ms,
                    r.valid_until_ms,
                    r.activated_at_ms,
                    r.revoked_at_ms
                ),
            );
        }
    }
    for ((i, l), sl) in &tv.status_lists {
        out.insert(format!("list {i}/{l}"), format!("v{} {:?} {}", sl.version, sl.chunks, hex(&sl.bitset_sha256)));
    }
    out.insert("rejected".to_string(), tv.rejected_trust_ops.to_string());
    out
}

/// Up to two distinct random parents among the events of `log`.
fn random_parents(log: &Log, rng: &mut StdRng) -> Vec<OpId> {
    let mut ps: Vec<OpId> = Vec::new();
    for _ in 0..rng.gen_range(0..3) {
        let p = log.ops[rng.gen_range(0..log.ops.len())].op_id;
        if !ps.contains(&p) {
            ps.push(p);
        }
    }
    ps
}

/// Proposition 2, second part: the order changes only the entries that
/// carry a conflict. Each random trust history gains three conflicts on
/// fresh entries of issuer-1, all with random parents and timestamps: two
/// registrations of k9 with different keys, a registration of k8 with a
/// retirement, and two chunks of list-9 version 1 at index 0 that disagree.
/// In every random linear extension, every other entry equals the replay
/// order's, and the conflicting entries differ in some orders.
#[test]
fn trustview_order_changes_only_conflicting_entries() {
    let ids = ids();
    let cfg = cfg_i1_i2(&ids);
    let conflicting = ["key issuer-1/k8", "key issuer-1/k9", "list issuer-1/list-9"];
    let strip = |m: &BTreeMap<String, String>| -> BTreeMap<String, String> {
        m.iter()
            .filter(|(k, _)| !conflicting.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let (mut orders, mut differing) = (0usize, 0usize);
    for seed in 0..24u64 {
        let mut log = random_trust_history(seed);
        let mut rng = StdRng::seed_from_u64(seed ^ 0xC0F1);
        for (n, fill) in [(1, 61u8), (2, 62)] {
            let ps = random_parents(&log, &mut rng);
            let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
            log.add(&format!("C-k9-{n}"), issuer_key_op("issuer-1", "k9", pk(&key(fill)), &ids.i1, at, ps));
        }
        let ps = random_parents(&log, &mut rng);
        let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
        log.add("C-k8", issuer_key_op("issuer-1", "k8", pk(&key(63)), &ids.i1, at, ps));
        let ps = random_parents(&log, &mut rng);
        let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
        log.add("C-k8-retire", ikrevoke_op("issuer-1", "k8", &ids.i1, at, ps));
        let digest = sha256(&[&[0x01]]);
        for (n, byte) in [(1, 0x01u8), (2, 0x02)] {
            let ps = random_parents(&log, &mut rng);
            let at = t(rng.gen_range(0..4_000), rng.gen_range(0..3), rng.gen_range(1..5));
            log.add(
                &format!("C-list-9-{n}"),
                status_chunk_op("list-9", "issuer-1", 1, 0, vec![byte], digest, &ids.i1, at, ps),
            );
        }
        let dag = log.dag();
        let reference = canon_entries(&TrustView::build_from_dag(&dag, &dag.topo_sort(), &cfg));
        for _ in 0..8 {
            let order = random_topo(&dag, &mut rng);
            let view = canon_entries(&TrustView::build_from_dag(&dag, &order, &cfg));
            orders += 1;
            if conflicting.iter().any(|k| view.get(*k) != reference.get(*k)) {
                differing += 1;
            }
            assert_eq!(strip(&view), strip(&reference), "seed {seed}: an entry without a conflict changed");
        }
    }
    println!("EVIDENCE\ttrustview-bound\torders={orders}\tconflict_entries_differed={differing}\tother_entries_differed=0");
    assert!(differing > 0, "no conflicting entry changed with the order");
}

// ------------------------------------------------------------------ Proposition 3

/// U holds a grant G; I1 signs a REVOKE R that has seen a random part of
/// U's earlier writes. U (the attacker) then adds writes with random
/// timestamps, including backdated ones, and random parents, also inside
/// R's causal past; it adds GRANTs and REVOKEs signed by its own key and V's
/// (no right), and I1 adds a re-grant that has not seen R. No write of U
/// outside R's causal past applies, and every write of U that R has seen and
/// that follows G applies.
fn revoked_subject_case(seed: u64, before: usize, after: usize) -> Result<(usize, usize), TestCaseError> {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let u = pk(&ids.u);
    let mut rng = StdRng::seed_from_u64(seed);
    let cred = vc(&ids.i1, "issuer-1", Some("k1"), u, "editor", &["hv", "mech"], "cred-u", None);
    let keys = ["mv:c1:param0", "mv:o:x", "set+:o:s:e1"];
    let mut log = Log::default();
    let k = log.add("K", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(10, 0, 1), vec![]));
    let c = log.add("C", cred_op(&cred, "cred-u", &ids.i1, t(20, 0, 1), vec![k]));
    let g = log.add("G", grant_op(u, cred_hash(&cred), &ids.i1, t(30, 0, 1), vec![c]));
    let mut pool = vec![g];
    let mut writes: Vec<OpId> = Vec::new();
    for i in 0..before {
        let ps = vec![pool[rng.gen_range(0..pool.len())]];
        let w = log.add(&format!("B{i}"), data_op(keys[rng.gen_range(0..3)], "b", &ids.u, t(1_000 + 10 * i as u64, 0, 2), ps));
        pool.push(w);
        writes.push(w);
    }
    // The revoker has seen a random subset of the earlier events.
    let mut seen: Vec<OpId> = pool.iter().copied().filter(|_| rng.gen_bool(0.5)).collect();
    if seen.is_empty() {
        seen.push(g);
    }
    let scope: &[&str] = [&["hv"][..], &["mech"][..], &["hv", "mech"][..]][rng.gen_range(0..3)];
    let r_hlc = t(5_000, 0, 1);
    let r = log.add("R", revoke_op(u, scope, &ids.i1, r_hlc, seen));
    // I1 re-grants without having seen R: R overrides this grant too.
    let g_concurrent = log.add("G-concurrent", grant_op(u, cred_hash(&cred), &ids.i1, t(5_001, 0, 1), vec![g]));
    let mut all: Vec<OpId> = log.ops.iter().map(|o| o.op_id).collect();
    all.push(g_concurrent);
    for i in 0..after {
        let mut ps = Vec::new();
        for _ in 0..rng.gen_range(1..3) {
            let p = all[rng.gen_range(0..all.len())];
            if !ps.contains(&p) {
                ps.push(p);
            }
        }
        // Any timestamp in the credential window, often before R's.
        let at = t(rng.gen_range(NBF..10_000), rng.gen_range(0..5), rng.gen_range(0..9));
        let op = match rng.gen_range(0..10) {
            0 => grant_op(u, cred_hash(&cred), &ids.u, at, ps),
            1 => revoke_op(u, &["hv", "mech"], &ids.v, at, ps),
            _ => data_op(keys[rng.gen_range(0..3)], "a", &ids.u, at, ps),
        };
        let id = log.add(&format!("A{i}"), op);
        if matches!(log.ops.last().unwrap().header.payload, Payload::Data { .. }) {
            writes.push(id);
        }
        all.push(id);
    }
    let got = decide(&log, &cfg);
    let seen_by_r = past(&log, &r);
    let mut skipped_outside = 0usize;
    let mut applied_inside = 0usize;
    for w in &writes {
        let label = &log.labels[w];
        let inside = seen_by_r.contains(w);
        let after_g = past(&log, w).contains(&g);
        if inside && after_g {
            prop_assert_eq!(got[label], APPLY, "{} was seen by R and follows G", label);
            applied_inside += 1;
        }
        if !inside {
            prop_assert_eq!(got[label], SKIP, "{} is outside R's causal past", label);
            skipped_outside += 1;
        }
    }
    Ok((applied_inside, skipped_outside))
}

proptest! {
    #![proptest_config(config(32))]

    #[test]
    fn revoked_subject_causes_nothing_outside_the_revoke_past(seed in any::<u64>(), before in 1usize..8, after in 1usize..20) {
        revoked_subject_case(seed, before, after)?;
    }
}
