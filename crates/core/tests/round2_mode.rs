//! Round 2, Phase 1: authorization is enforced by default.
//!
//! Expected decisions follow the gate rule documented in `policy.rs`, not
//! observed output: a DATA event applies only if its author holds an epoch
//! opened by an accepted GRANT (role permits the action, scope intersects
//! the resource tags, position inside the epoch, HLC inside the credential
//! window). An empty configuration accepts no GRANT, so no epoch exists and
//! no DATA event can apply. A control event whose author holds no configured
//! right is ignored, so it must not change any DATA decision.

mod r2common;
use r2common::*;

use ecac_core::authority::AuthorityConfig;
use ecac_core::replay::replay_full_with_config;

/// One validly signed DATA event W by U and no GRANT; the same history plus
/// one validly signed GRANT, or one REVOKE, by V, which holds no right.
pub fn unconfigured_control_logs(ids: &Ids) -> Vec<(&'static str, Log)> {
    let w = data_op("mv:o:x", "W", &ids.u, t(2000, 0, 2), vec![]);
    let mut only = Log::default();
    only.add("W", w);
    let mut with_g = only.clone();
    // V grants U a credential hash that V may not grant.
    with_g.add("Gv", grant_op(pk(&ids.u), [7u8; 32], &ids.v, t(1500, 0, 4), vec![]));
    let mut with_r = only.clone();
    // V revokes U although V has no revoke right.
    with_r.add("Rv", revoke_op(pk(&ids.u), &["hv"], &ids.v, t(1500, 0, 4), vec![]));
    vec![
        ("data-only", only),
        ("+unconfigured GRANT", with_g),
        ("+unconfigured REVOKE", with_r),
    ]
}

#[test]
fn p1_default_configuration_denies_data_without_an_epoch() {
    let ids = ids();
    let cfg = AuthorityConfig::empty();
    let mut seen = Vec::new();
    for (name, log) in unconfigured_control_logs(&ids) {
        let d = decide(&log, &cfg);
        let (s, _) = replay_full_with_config(&log.dag(), &cfg);
        seen.push((name, d["W"], s.objects.len()));
    }
    // Evidence line (visible with --nocapture): decision of W per history.
    println!("TRACE p1 empty configuration: {seen:?}");
    for (name, w, objects) in &seen {
        assert_eq!(*w, SKIP, "{name}: W has no epoch, so the gate must deny it");
        assert_eq!(*objects, 0, "{name}: a denied W must not change the state");
    }
}

// ---------------------------------------------------------------------------
// Tests that use the round-2 API (added after the pre-fix demonstration).
// ---------------------------------------------------------------------------

use ecac_core::authority::AuthorizationMode;
use ecac_core::replay::{self, replay_decisions, REPLAY_RULES_VERSION};
use ecac_core::state::State;

#[test]
fn p1_legacy_opt_in_reproduces_the_previous_automatic_result() {
    let ids = ids();
    let legacy = AuthorityConfig::legacy_compat();
    assert_eq!(legacy.mode(), AuthorizationMode::LegacyCompat);
    let mut seen = Vec::new();
    for (name, log) in unconfigured_control_logs(&ids) {
        let d = decide(&log, &legacy);
        let (s, _) = replay_full_with_config(&log.dag(), &legacy);
        seen.push((name, d["W"], s.objects.len()));
    }
    println!("TRACE p1 legacy-compat: {seen:?}");
    // Previous automatic rule: no raw GRANT/REVOKE -> every validly signed
    // DATA event applies; any raw GRANT/REVOKE -> the gate is evaluated.
    assert_eq!(seen[0], ("data-only", APPLY, 1));
    assert_eq!(seen[1], ("+unconfigured GRANT", SKIP, 0));
    assert_eq!(seen[2], ("+unconfigured REVOKE", SKIP, 0));
}

#[test]
fn p1_unconfigured_control_events_cannot_open_or_close_epochs() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    // IK1 -> C1 (issuer-1 credential for U, verifiable under cfg_i1).
    let mut base = Log::default();
    let ik = base.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
    let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
    let c1 = base.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![ik]));

    // GRANT by V (no grant right): no epoch opens, W stays denied.
    let mut l = base.clone();
    let gv = l.add("Gv", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.v, t(1001, 0, 4), vec![c1]));
    l.add("W", data_op("mv:o:x", "W", &ids.u, t(2000, 0, 2), vec![gv]));
    assert_eq!(decide(&l, &cfg)["W"], SKIP, "unconfigured GRANT opens no epoch");

    // The same GRANT by I1 (grant right): W applies.
    let mut l = base.clone();
    let g = l.add("G", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
    l.add("W", data_op("mv:o:x", "W", &ids.u, t(2000, 0, 2), vec![g]));
    assert_eq!(decide(&l, &cfg)["W"], APPLY, "authorized GRANT opens an epoch");

    // REVOKE by V (no revoke right) after the accepted GRANT: W2 still applies.
    let rv = l.add("Rv", revoke_op(pk(&ids.u), &["hv"], &ids.v, t(2500, 0, 4), vec![l.id("W")]));
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(3000, 0, 2), vec![rv]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W"], d["W2"]), (APPLY, APPLY), "unconfigured REVOKE closes no epoch");
}

/// Histories that contain a raw GRANT or REVOKE: the legacy mode evaluates
/// the gate for them, so both modes must give identical decisions and state.
fn policy_histories(ids: &Ids) -> Vec<(&'static str, Log, AuthorityConfig)> {
    let mut out = Vec::new();
    // Accepted grant, revoke, re-grant (T3/C1 pattern).
    {
        let mut l = Log::default();
        let ik = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
        let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
        let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![ik]));
        let g0 = l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(1500, 0, 2), vec![g0]));
        let r = l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2000, 0, 1), vec![w1]));
        let w2 = l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(2200, 0, 2), vec![r]));
        let g1 = l.add("G1", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(2500, 0, 1), vec![w2]));
        l.add("W3", data_op("mv:o:x", "W3", &ids.u, t(3000, 0, 2), vec![g1]));
        out.push(("grant-revoke-regrant", l, cfg_i1(ids)));
    }
    // Two issuers, overlapping epochs, concurrent DATA || REVOKE.
    {
        let mut l = Log::default();
        let ik1 = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
        let ik2 = l.add("IK2", issuer_key_op("issuer-2", "k1", pk(&ids.i2), &ids.i2, t(901, 0, 3), vec![]));
        let cab = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-a", None);
        let cbb = vc(&ids.i2, "issuer-2", Some("k1"), pk(&ids.u), "editor", &["hv", "mech"], "cred-b", None);
        let ca = l.add("CA", cred_op(&cab, "cred-a", &ids.i1, t(1000, 0, 1), vec![ik1]));
        let cb = l.add("CB", cred_op(&cbb, "cred-b", &ids.i2, t(1000, 0, 3), vec![ik2]));
        let ga = l.add("GA", grant_op(pk(&ids.u), cred_hash(&cab), &ids.i1, t(1001, 0, 1), vec![ca]));
        let gb = l.add("GB", grant_op(pk(&ids.u), cred_hash(&cbb), &ids.i2, t(1001, 0, 3), vec![cb]));
        l.add("D", data_op("mv:o:s", "D", &ids.u, t(2000, 0, 2), vec![ga, gb]));
        l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2100, 0, 1), vec![ga, gb]));
        out.push(("two-issuer overlap, DATA || REVOKE", l, cfg_i1_i2(ids)));
    }
    // Unconfigured GRANT only (all DATA denied in both modes).
    {
        let logs = unconfigured_control_logs(ids);
        out.push(("unconfigured GRANT", logs[1].1.clone(), AuthorityConfig::empty()));
    }
    out
}

#[test]
fn p1_policy_histories_are_unchanged_by_the_mode() {
    let ids = ids();
    for (name, log, cfg) in policy_histories(&ids) {
        let legacy = cfg.clone().with_mode(AuthorizationMode::LegacyCompat);
        let (s_e, d_e, dec_e) = replay_decisions(&log.dag(), &cfg);
        let (s_l, d_l, dec_l) = replay_decisions(&log.dag(), &legacy);
        assert_eq!(dec_e, dec_l, "{name}: decisions");
        assert_eq!(d_e, d_l, "{name}: state digest");
        assert_eq!(s_e.objects.len(), s_l.objects.len(), "{name}");
        assert_ne!(cfg.digest(), legacy.digest(), "{name}: the mode is bound into the digest");
    }
    // The expected outcomes of the first two histories (from the rules).
    let h = policy_histories(&ids);
    let d = decide(&h[0].1, &h[0].2);
    assert_eq!((d["W1"], d["W2"], d["W3"]), (APPLY, SKIP, APPLY), "grant, revoke, re-grant");
    let d = decide(&h[1].1, &h[1].2);
    // D (o.s, tag mech) sorts before R (HLC 2000 < 2100) but is concurrent
    // with it: R had not seen D. Under rules v4 R wins over both issuers'
    // epochs (GA, GB -> R; R's scope {hv} intersects GB's {hv, mech}), so D
    // is removed although it sorts first. Before v4 it applied.
    let order = order_labels(&h[1].1);
    let pos = |x: &str| order.iter().position(|l| l == x).unwrap();
    assert!(pos("D") < pos("R"), "{order:?}");
    assert_eq!(d["D"], SKIP);
}

#[test]
fn p1_mode_parsing_digest_and_rule_version() {
    assert_eq!(REPLAY_RULES_VERSION, "equack-replay-v4");
    let a = [3u8; 32];
    let base = AuthorityConfig::empty().with_trust(a, "issuer-A").with_revoke(a);
    let legacy = base.clone().with_mode(AuthorizationMode::LegacyCompat);
    assert_eq!(base.mode(), AuthorizationMode::Enforced, "default mode");
    assert_ne!(base.digest(), legacy.digest(), "same rights, different modes");

    // TOML: missing mode -> enforced; explicit names round-trip; bad names fail.
    let pk_hex = "03".repeat(32);
    let plain = format!("[[principal]]\npk = \"{pk_hex}\"\ntrust_for = [\"issuer-A\"]\nrevoke = true\n");
    assert_eq!(AuthorityConfig::from_toml_str(&plain).unwrap(), base);
    let with_legacy = format!("mode = \"legacy-compat\"\n{plain}");
    assert_eq!(AuthorityConfig::from_toml_str(&with_legacy).unwrap(), legacy);
    let with_enforced = format!("mode = \"enforced\"\n{plain}");
    assert_eq!(AuthorityConfig::from_toml_str(&with_enforced).unwrap(), base);
    for bad in ["permissive", "Enforced", "legacy", ""] {
        assert!(
            AuthorityConfig::from_toml_str(&format!("mode = \"{bad}\"\n")).is_err(),
            "mode {bad:?} must be rejected"
        );
    }
    for cfg in [&base, &legacy, &AuthorityConfig::empty(), &AuthorityConfig::legacy_compat()] {
        let back = AuthorityConfig::from_toml_str(&cfg.to_toml_string()).unwrap();
        assert_eq!(&back, cfg);
        assert_eq!(back.digest(), cfg.digest());
    }
}

#[test]
fn p1_aliases_and_deprecated_paths_enforce_by_default() {
    let ids = ids();
    for (name, log) in unconfigured_control_logs(&ids) {
        let dag = log.dag();
        let (s_ref, d_ref) = replay_full_with_config(&dag, &AuthorityConfig::empty());
        assert!(s_ref.objects.is_empty(), "{name}");
        assert_eq!(replay::replay_full(&dag).1, d_ref, "{name}: replay_full");
        assert_eq!(replay::replay_full_inband(&dag).1, d_ref, "{name}: replay_full_inband");
        #[allow(deprecated)]
        {
            // Deprecated checkpoint continuation: full replay from the
            // initial state; the checkpointed state is ignored and replaced.
            let (s_leg, _) = replay_full_with_config(&dag, &AuthorityConfig::legacy_compat());
            let mut from_ck = State::restore_from_cbor(&s_leg.snapshot_to_cbor()).unwrap();
            let (_s, d1) = replay::apply_incremental(&mut from_ck, &dag);
            assert_eq!(d1, d_ref, "{name}: apply_incremental");
            assert_eq!(from_ck.digest(), d_ref, "{name}: state replaced");
            let mut from_new = State::new();
            let (_s, d2) = replay::apply_incremental_inband(&mut from_new, &dag);
            assert_eq!(d2, d_ref, "{name}: apply_incremental_inband");
        }
        #[cfg(feature = "audit")]
        {
            use ecac_core::audit::AuditEvent;
            use ecac_core::audit_hook::AuditHook;
            struct Collect(Vec<AuditEvent>);
            impl AuditHook for Collect {
                fn on_event(&mut self, ev: AuditEvent) {
                    self.0.push(ev);
                }
            }
            let mut h = Collect(Vec::new());
            assert_eq!(replay::replay_full_with_audit(&dag, &mut h).1, d_ref, "{name}: audited");
            match h.0.first() {
                Some(AuditEvent::RunStart { authority_digest, rules_version, .. }) => {
                    assert_eq!(*authority_digest, AuthorityConfig::empty().digest());
                    assert_eq!(rules_version, REPLAY_RULES_VERSION);
                }
                other => panic!("{name}: expected RunStart, got {other:?}"),
            }
            #[allow(deprecated)]
            {
                let mut st = State::new();
                let mut h2 = Collect(Vec::new());
                let (_s, d3) = replay::apply_incremental_with_audit(&mut st, &dag, &mut h2);
                assert_eq!(d3, d_ref, "{name}: deprecated audited path");
            }
        }
    }
}

#[test]
fn p1_identical_event_sets_agree_on_the_full_digest_in_each_mode() {
    let ids = ids();
    let mut histories: Vec<Log> = unconfigured_control_logs(&ids).into_iter().map(|(_, l)| l).collect();
    histories.extend(policy_histories(&ids).into_iter().map(|(_, l, _)| l));
    for cfg in [cfg_i1_i2(&ids), cfg_i1_i2(&ids).with_mode(AuthorizationMode::LegacyCompat)] {
        for log in &histories {
            let want = replay_full_with_config(&log.dag(), &cfg).1;
            for perm in permutations(log.ops.len(), 6, 0xabc) {
                assert_eq!(replay_full_with_config(&log.dag_in_order(&perm), &cfg).1, want);
            }
        }
    }
}
