//! Round 2, Phase 2: specification tests for the EXISTING trust-conflict
//! rules of `trustview.rs` and `vc.rs`. Behaviour is preserved; these tests
//! pin it down and check that it does not depend on insertion order.
//!
//! Rules under test (expected values derived from these rules):
//!   K1 For one (issuer, key_id) the first ACCEPTED IssuerKey in canonical
//!      order wins; later conflicting definitions are ignored. Rejected
//!      (unauthorized) registrations do not count.
//!   S1 For one (issuer, list, version) the first accepted chunk fixes the
//!      advertised bitset digest; chunks advertising another digest are
//!      ignored.
//!   S2 A later accepted chunk with the same advertised digest replaces the
//!      same chunk index.
//!   S3 A version is exposed only if its chunks are contiguous from 0 and
//!      their SHA-256 equals the advertised digest; the highest exposed
//!      version is used; an unusable newer version leaves an older complete
//!      version in use; a newer clear version restores validity.
//!   S4 A missing list or an out-of-range bit is "not revoked".
//!   K2 A credential with `kid` uses that key; without `kid` the active key
//!      with the highest (activated_at_ms, key_id) at the credential's `nbf`
//!      is selected.
//!   K3 IssuerKeyRevoke updates only an already processed registration: a
//!      revoke that sorts before the registration has no effect. The revoke
//!      time is the revoke event's HLC, compared with the credential `nbf`.
//!   F1 The view is a final snapshot: later status evidence applies to DATA
//!      events that sort before it.
//!
//! Every history is replayed in several insertion orders (identity, reverse
//! and pseudo-random permutations of the same activated event set).

mod r2common;
use r2common::*;

use ecac_core::authority::AuthorityConfig;
use ecac_core::hlc::Hlc;
use ecac_core::op::OpId;
use ecac_core::trustview::TrustView;

const PERMUTATIONS: usize = 8;

/// Assert that every insertion order gives the same decisions, and return them.
fn decisions_all_orders(log: &Log, cfg: &AuthorityConfig) -> std::collections::BTreeMap<String, &'static str> {
    let base = decide(log, cfg);
    for (i, perm) in permutations(log.ops.len(), PERMUTATIONS, 0x5eed).iter().enumerate() {
        let dag = log.dag_in_order(perm);
        assert_eq!(dag.len(), log.ops.len(), "all events activated");
        assert_eq!(decide_dag(log, &dag, cfg), base, "insertion order {i} changed decisions");
    }
    base
}

/// TrustView of `log` for every insertion order; `check` must hold for each.
fn trust_all_orders(log: &Log, cfg: &AuthorityConfig, check: &dyn Fn(&TrustView)) {
    for perm in permutations(log.ops.len(), PERMUTATIONS, 0x7a57) {
        let dag = log.dag_in_order(&perm);
        let tv = TrustView::build_from_dag(&dag, &dag.topo_sort(), cfg);
        check(&tv);
    }
}

fn key_pub(tv: &TrustView, issuer: &str, kid: &str) -> Option<Vec<u8>> {
    tv.issuer_keys.get(issuer).and_then(|m| m.get(kid)).map(|r| r.pubkey.clone())
}

// ---------------------------------------------------------------- K1

/// Two writers: U holds a credential signed by key A, W one signed by key B,
/// both under (issuer-1, k1). Which key k1 denotes decides which write applies.
fn conflicting_key_log(ids: &Ids, t_a: Hlc, t_b: Hlc, rogue_first: bool) -> Log {
    let (ka, kb) = (key(21), key(22));
    let mut l = Log::default();
    if rogue_first {
        // V (no trust right) registers key B for issuer-1 before anyone else.
        l.add("IKv", issuer_key_op("issuer-1", "k1", pk(&kb), &ids.v, t(800, 0, 4), vec![]));
    }
    let ika = l.add("IKA", issuer_key_op("issuer-1", "k1", pk(&ka), &ids.i1, t_a, vec![]));
    let ikb = l.add("IKB", issuer_key_op("issuer-1", "k1", pk(&kb), &ids.i1, t_b, vec![]));
    let ca = vc(&ka, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-a", None);
    let cb = vc(&kb, "issuer-1", Some("k1"), pk(&ids.w), "editor", &["hv"], "cred-b", None);
    let c_a = l.add("CA", cred_op(&ca, "cred-a", &ids.i1, t(1000, 0, 1), vec![ika, ikb]));
    let c_b = l.add("CB", cred_op(&cb, "cred-b", &ids.i1, t(1000, 1, 1), vec![ika, ikb]));
    let g_a = l.add("GA", grant_op(pk(&ids.u), cred_hash(&ca), &ids.i1, t(1001, 0, 1), vec![c_a]));
    let g_b = l.add("GB", grant_op(pk(&ids.w), cred_hash(&cb), &ids.i1, t(1001, 1, 1), vec![c_b]));
    l.add("WA", data_op("mv:o:x", "WA", &ids.u, t(2000, 0, 2), vec![g_a]));
    l.add("WB", data_op("mv:o:x", "WB", &ids.w, t(2000, 0, 3), vec![g_b]));
    l
}


#[test]
fn k1_first_accepted_issuer_key_registration_wins() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let (ka, kb) = (pk(&key(21)).to_vec(), pk(&key(22)).to_vec());
    for (name, t_a, t_b, rogue, want_key, want_a, want_b) in [
        ("A sorts first", t(900, 0, 1), t(950, 0, 1), false, ka.clone(), APPLY, SKIP),
        ("B sorts first", t(950, 0, 1), t(900, 0, 1), false, kb.clone(), SKIP, APPLY),
        ("rejected rogue B first, then A", t(900, 0, 1), t(950, 0, 1), true, ka.clone(), APPLY, SKIP),
    ] {
        let l = conflicting_key_log(&ids, t_a, t_b, rogue);
        let d = decisions_all_orders(&l, &cfg);
        assert_eq!((d["WA"], d["WB"]), (want_a, want_b), "{name}: {:?}", order_labels(&l));
        trust_all_orders(&l, &cfg, &|tv| {
            assert_eq!(key_pub(tv, "issuer-1", "k1").as_ref(), Some(&want_key), "{name}");
            assert_eq!(tv.rejected_trust_ops, rogue as usize, "{name}");
        });
    }
}

// ---------------------------------------------------------------- S1–S4

/// IK1 -> C1 (issuer-1 credential for U with status (list, index)) -> G0 -> W1.
fn status_base(ids: &Ids, list: &str, index: u64) -> (Log, OpId) {
    let mut l = Log::default();
    let ik = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
    let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", Some((list, index)));
    let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![ik]));
    let g0 = l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    (l, ik)
}

fn list_chunk0(tv: &TrustView) -> Option<(u32, Vec<u8>)> {
    tv.status_lists
        .get(&("issuer-1".to_string(), "list-0".to_string()))
        .map(|sl| (sl.version, sl.chunks.get(&0).cloned().unwrap_or_default()))
}

#[test]
fn s1_first_accepted_chunk_fixes_the_version_digest() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for (name, t_clear, t_rev, want_bytes, want_w1) in [
        ("clear chunk first", t(1100, 0, 1), t(1200, 0, 1), vec![0b0], APPLY),
        ("revoking chunk first", t(1200, 0, 1), t(1100, 0, 1), vec![0b1], SKIP),
    ] {
        let (mut l, ik) = status_base(&ids, "list-0", 0);
        l.add("Sclear", status_op("list-0", "issuer-1", 1, vec![0b0], &ids.i1, t_clear, vec![ik]));
        l.add("Srev", status_op("list-0", "issuer-1", 1, vec![0b1], &ids.i1, t_rev, vec![ik]));
        assert_eq!(decisions_all_orders(&l, &cfg)["W1"], want_w1, "{name}");
        trust_all_orders(&l, &cfg, &|tv| {
            assert_eq!(list_chunk0(tv), Some((1, want_bytes.clone())), "{name}");
        });
    }
}

#[test]
fn s2_later_same_digest_chunk_replaces_the_index() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let advertised = sha256(&[&[0b1]]);
    for (name, t_bad, t_good, want_exposed, want_w1) in [
        // The matching chunk sorts last: it replaces the bad bytes, the
        // version validates and revokes the credential.
        ("bad bytes first", t(1100, 0, 1), t(1200, 0, 1), Some((1, vec![0b1])), SKIP),
        // The non-matching chunk sorts last: it replaces the good bytes,
        // the version fails validation and is not exposed.
        ("good bytes first", t(1200, 0, 1), t(1100, 0, 1), None, APPLY),
    ] {
        let (mut l, ik) = status_base(&ids, "list-0", 0);
        l.add("Sbad", status_chunk_op("list-0", "issuer-1", 1, 0, vec![0b0], advertised, &ids.i1, t_bad, vec![ik]));
        l.add("Sgood", status_chunk_op("list-0", "issuer-1", 1, 0, vec![0b1], advertised, &ids.i1, t_good, vec![ik]));
        assert_eq!(decisions_all_orders(&l, &cfg)["W1"], want_w1, "{name}");
        trust_all_orders(&l, &cfg, &|tv| assert_eq!(list_chunk0(tv), want_exposed, "{name}"));
    }
}

#[test]
fn s3_highest_complete_valid_version_is_used() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let v2_digest = sha256(&[&[0b0], &[0b0]]);
    // v1: complete, revokes index 0.
    // v2: two chunks advertised, only chunk 0 present -> incomplete.
    // v3: one chunk whose bytes do not match its advertised digest.
    let (mut l, ik) = status_base(&ids, "list-0", 0);
    let v1 = l.add("V1", status_op("list-0", "issuer-1", 1, vec![0b1], &ids.i1, t(1100, 0, 1), vec![ik]));
    let v2a = l.add("V2c0", status_chunk_op("list-0", "issuer-1", 2, 0, vec![0b0], v2_digest, &ids.i1, t(1200, 0, 1), vec![v1]));
    l.add("V3bad", status_chunk_op("list-0", "issuer-1", 3, 0, vec![0b0], sha256(&[&[0b1]]), &ids.i1, t(1300, 0, 1), vec![v2a]));
    assert_eq!(decisions_all_orders(&l, &cfg)["W1"], SKIP, "incomplete v2 and invalid v3 leave v1 in use");
    trust_all_orders(&l, &cfg, &|tv| assert_eq!(list_chunk0(tv), Some((1, vec![0b1]))));

    // Completing v2 exposes it; its clear bit restores the credential.
    let mut l2 = l.clone();
    l2.add("V2c1", status_chunk_op("list-0", "issuer-1", 2, 1, vec![0b0], v2_digest, &ids.i1, t(1250, 0, 1), vec![v2a]));
    assert_eq!(decisions_all_orders(&l2, &cfg)["W1"], APPLY, "complete clear v2 restores validity");
    trust_all_orders(&l2, &cfg, &|tv| assert_eq!(list_chunk0(tv), Some((2, vec![0b0]))));
}

#[test]
fn s4_missing_list_or_out_of_range_bit_is_not_revoked() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for (name, list, index, want) in [
        ("no list published under this id", "list-missing", 0u64, APPLY),
        ("bit inside the published byte", "list-0", 3, SKIP),
        ("bit beyond the published bytes", "list-0", 100, APPLY),
    ] {
        let (mut l, ik) = status_base(&ids, list, index);
        l.add("Sall", status_op("list-0", "issuer-1", 1, vec![0xff], &ids.i1, t(1100, 0, 1), vec![ik]));
        assert_eq!(decisions_all_orders(&l, &cfg)["W1"], want, "{name}");
    }
}

// ---------------------------------------------------------------- K2

/// Two keys of issuer-1: k1 = key A (registered at `t1`), k2 = key B
/// (registered at `t2`). One credential per case; W1 is U's write.
fn kid_log(ids: &Ids, t1: Hlc, t2: Hlc, signer: &ed25519_dalek::SigningKey, kid: Option<&str>) -> Log {
    let (ka, kb) = (key(21), key(22));
    let mut l = Log::default();
    let ik1 = l.add("IKk1", issuer_key_op("issuer-1", "k1", pk(&ka), &ids.i1, t1, vec![]));
    let ik2 = l.add("IKk2", issuer_key_op("issuer-1", "k2", pk(&kb), &ids.i1, t2, vec![]));
    let cb = vc(signer, "issuer-1", kid, pk(&ids.u), "editor", &["hv"], "cred-k", None);
    let c = l.add("C", cred_op(&cb, "cred-k", &ids.i1, t(1000, 0, 1), vec![ik1, ik2]));
    let g = l.add("G", grant_op(pk(&ids.u), cred_hash(&cb), &ids.i1, t(1001, 0, 1), vec![c]));
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g]));
    l
}

#[test]
fn k2_key_selection_with_and_without_kid() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let (ka, kb) = (key(21), key(22));
    for (name, t1, t2, signer, kid, want) in [
        ("kid k1, signed by A", t(900, 0, 1), t(950, 0, 1), &ka, Some("k1"), APPLY),
        ("kid k2, signed by A", t(900, 0, 1), t(950, 0, 1), &ka, Some("k2"), SKIP),
        // No kid: the later-activated k2 (key B) is selected at nbf=1000.
        ("no kid, signed by B (latest activation)", t(900, 0, 1), t(950, 0, 1), &kb, None, APPLY),
        ("no kid, signed by A (older key still valid)", t(900, 0, 1), t(950, 0, 1), &ka, None, SKIP),
        // Equal activation time: the higher key_id (k2) is selected.
        ("no kid, tie, signed by B", t(900, 0, 1), t(900, 1, 1), &kb, None, APPLY),
        ("no kid, tie, signed by A", t(900, 0, 1), t(900, 1, 1), &ka, None, SKIP),
        // k2 activates after nbf: only k1 is active at nbf.
        ("no kid, k2 activates after nbf, signed by A", t(900, 0, 1), t(1500, 0, 1), &ka, None, APPLY),
    ] {
        let l = kid_log(&ids, t1, t2, signer, kid);
        assert_eq!(decisions_all_orders(&l, &cfg)["W1"], want, "{name}");
    }
}

// ---------------------------------------------------------------- K3

#[test]
fn k3_issuer_key_revocation_timing() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for (name, rev_at, causal, want, want_revoked_at) in [
        // Concurrent revoke with an earlier HLC sorts before the
        // registration: nothing to update, the key stays active.
        ("concurrent revoke sorts before registration", t(800, 0, 1), false, APPLY, None),
        // Same revoke time, causally after the registration: the key is
        // inactive from 800 on, so at the credential nbf (1000).
        ("causal revoke, time before nbf", t(800, 0, 1), true, SKIP, Some(800)),
        // Revoke after nbf: the key is active at nbf; later DATA still applies.
        ("causal revoke, time after nbf", t(1500, 0, 1), true, APPLY, Some(1500)),
    ] {
        let (mut l, ik) = status_base(&ids, "list-unused", 0);
        let parents = if causal { vec![ik] } else { vec![] };
        l.add("KR", ikrevoke_op("issuer-1", "k1", &ids.i1, rev_at, parents));
        assert_eq!(decisions_all_orders(&l, &cfg)["W1"], want, "{name}: {:?}", order_labels(&l));
        trust_all_orders(&l, &cfg, &|tv| {
            let rec = &tv.issuer_keys["issuer-1"]["k1"];
            assert_eq!(rec.revoked_at_ms, want_revoked_at, "{name}");
        });
    }
}

// ---------------------------------------------------------------- F1

#[test]
fn f1_final_status_snapshot_applies_to_earlier_positions() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let (mut l, _ik) = status_base(&ids, "list-0", 0);
    let w1 = l.id("W1");
    // Revoking status published after W1 (causally and in time).
    let s1 = l.add("S1", status_op("list-0", "issuer-1", 1, vec![0b1], &ids.i1, t(3000, 0, 1), vec![w1]));
    let d = decisions_all_orders(&l, &cfg);
    assert_eq!(d["W1"], SKIP, "final snapshot: later revocation applies to W1");
    // A later clear version restores validity for W1.
    l.add("S2", status_op("list-0", "issuer-1", 2, vec![0b0], &ids.i1, t(4000, 0, 1), vec![s1]));
    assert_eq!(decisions_all_orders(&l, &cfg)["W1"], APPLY, "clearing restores validity");
}
