//! Round 2, Phase 1: the authorization mode is part of the audit context.
//!
//! `RunStart.authority_digest` is `AuthorityConfig::digest`, which binds the
//! mode. A run recorded under one mode must be reported as stale under the
//! other mode, also when both modes produce the same decisions and the same
//! final state. A run recorded under the previous rule version is stale.
#![cfg(feature = "audit")]

use ecac_core::audit::AuditEvent;
use ecac_core::audit_hook::AuditHook;
use ecac_core::authority::{AuthorityConfig, AuthorizationMode};
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, OpId, Payload};
use ecac_core::replay::{replay_decisions, replay_full_with_audit_config, REPLAY_RULES_VERSION};
use ecac_store::audit::{AuditReader, AuditWriter};
use ecac_store::audit_runs::{semantic_verify, RunStatus, Verdict};
use ed25519_dalek::SigningKey;
use std::path::Path;
use tempfile::tempdir;

/// Appends every event and fails the test on the first write error.
struct CheckedWriter(AuditWriter);
impl AuditHook for CheckedWriter {
    fn on_event(&mut self, e: AuditEvent) {
        self.0.append(e).expect("audit append");
    }
}

fn writer(dir: &Path) -> CheckedWriter {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    CheckedWriter(AuditWriter::open(dir, sk, [9u8; 32]).unwrap())
}

fn events(dir: &Path) -> Vec<(u64, AuditEvent)> {
    AuditReader::open(dir).unwrap().read_verified_events().unwrap()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn op(author: &SigningKey, parents: Vec<OpId>, ms: u64, payload: Payload) -> Op {
    Op::new(parents, Hlc::new(ms, 0), author.verifying_key().to_bytes(), payload, author)
}

fn dag_of(ops: &[Op]) -> Dag {
    let mut d = Dag::new();
    for o in ops {
        d.insert(o.clone());
    }
    d
}

/// Two DATA events by U and no control event.
fn data_only() -> Vec<Op> {
    let u = key(10);
    let w1 = op(&u, vec![], 2_000, Payload::Data { key: "set+:o:s:a".into(), value: vec![1] });
    let w2 = op(&u, vec![w1.op_id], 2_001, Payload::Data { key: "set+:o:s:b".into(), value: vec![2] });
    vec![w1, w2]
}

/// The DATA events plus a GRANT by V, which holds no right. Legacy mode gates
/// this history (a raw GRANT exists), so both modes deny both DATA events.
fn with_unconfigured_grant() -> Vec<Op> {
    let v = key(11);
    let u = key(10);
    let mut ops = data_only();
    ops.push(op(
        &v,
        vec![],
        1_500,
        Payload::Grant { subject_pk: u.verifying_key().to_bytes(), cred_hash: [3u8; 32] },
    ));
    ops
}

#[test]
fn mode_changes_the_configuration_digest() {
    let pk = [4u8; 32];
    let enforced = AuthorityConfig::empty().with_revoke(pk);
    let legacy = AuthorityConfig::empty().with_revoke(pk).with_mode(AuthorizationMode::LegacyCompat);
    assert_eq!(enforced.mode(), AuthorizationMode::Enforced);
    assert_eq!(enforced.principals(), legacy.principals(), "same rights");
    assert_ne!(enforced.digest(), legacy.digest());
    assert_ne!(AuthorityConfig::empty().digest(), AuthorityConfig::legacy_compat().digest());
}

#[test]
fn run_recorded_under_other_mode_is_stale_even_with_identical_outcomes() {
    let enforced = AuthorityConfig::empty();
    let legacy = AuthorityConfig::legacy_compat();
    let dag = dag_of(&with_unconfigured_grant());

    // Precondition: both modes give the same decisions and the same state.
    let (_s1, d_enf, dec_enf) = replay_decisions(&dag, &enforced);
    let (_s2, d_leg, dec_leg) = replay_decisions(&dag, &legacy);
    assert_eq!(dec_enf, dec_leg, "precondition: identical decisions");
    assert_eq!(d_enf, d_leg, "precondition: identical state digest");
    assert!(dec_enf.iter().all(|d| !d.kind.is_applied()));

    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag, &legacy, &mut w);
    }
    AuditReader::open(&dir).unwrap().verify().unwrap();
    let ev = events(&dir);
    let r = semantic_verify(&ev, &dag, &enforced);
    assert!(matches!(r.verdict, Verdict::Stale { .. }), "{:?}", r.verdict);
    assert_eq!(r.runs[0].1, RunStatus::Stale);
    let r = semantic_verify(&ev, &dag, &legacy);
    assert!(matches!(r.verdict, Verdict::Verified { .. }), "{:?}", r.verdict);
}

#[test]
fn data_only_run_differs_by_mode_and_is_stale_across_modes() {
    let enforced = AuthorityConfig::empty();
    let legacy = AuthorityConfig::legacy_compat();
    let dag = dag_of(&data_only());
    let (_s, _d, dec_leg) = replay_decisions(&dag, &legacy);
    let (_s, _d, dec_enf) = replay_decisions(&dag, &enforced);
    assert!(dec_leg.iter().all(|d| d.kind.is_applied()), "legacy applies DATA-only history");
    assert!(dec_enf.iter().all(|d| !d.kind.is_applied()), "enforced denies DATA without epoch");

    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag, &enforced, &mut w);
    }
    let ev = events(&dir);
    assert!(matches!(semantic_verify(&ev, &dag, &enforced).verdict, Verdict::Verified { .. }));
    assert!(matches!(semantic_verify(&ev, &dag, &legacy).verdict, Verdict::Stale { .. }));
}

/// Collects the events of one replay without writing them.
struct Collect(Vec<AuditEvent>);
impl AuditHook for Collect {
    fn on_event(&mut self, e: AuditEvent) {
        self.0.push(e);
    }
}

fn write_all(dir: &Path, evs: &[AuditEvent]) {
    let mut w = writer(dir);
    for e in evs {
        w.on_event(e.clone());
    }
}

#[test]
fn run_recorded_under_the_previous_rule_version_is_stale() {
    let cfg = AuthorityConfig::empty();
    let dag = dag_of(&data_only());
    assert_eq!(REPLAY_RULES_VERSION, "equack-replay-v4");

    let mut c = Collect(Vec::new());
    replay_full_with_audit_config(&dag, &cfg, &mut c);
    let tmp = tempdir().unwrap();

    // Control: the unmodified run verifies.
    let ok_dir = tmp.path().join("current");
    write_all(&ok_dir, &c.0);
    let r = semantic_verify(&events(&ok_dir), &dag, &cfg);
    assert!(matches!(r.verdict, Verdict::Verified { .. }), "{:?}", r.verdict);

    // The same run with only the rule version replaced by the previous label:
    // same event set, configuration digest, decisions and digests.
    let mut replaced = 0;
    let old: Vec<AuditEvent> = c
        .0
        .iter()
        .cloned()
        .map(|e| match e {
            AuditEvent::RunStart { event_set_digest, authority_digest, op_count, .. } => {
                replaced += 1;
                AuditEvent::RunStart {
                    event_set_digest,
                    authority_digest,
                    rules_version: "equack-replay-v2".to_string(),
                    op_count,
                }
            }
            other => other,
        })
        .collect();
    assert_eq!(replaced, 1);
    let old_dir = tmp.path().join("previous");
    write_all(&old_dir, &old);
    let r = semantic_verify(&events(&old_dir), &dag, &cfg);
    assert!(matches!(r.verdict, Verdict::Stale { .. }), "{:?}", r.verdict);
    assert_eq!(r.runs[0].1, RunStatus::Stale);
}
