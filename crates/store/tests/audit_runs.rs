//! History-bound audit verification (FGCS revision, Phase 1D).
//!
//! Lifecycle: record -> verify OK -> merge -> stale -> re-record -> verify OK;
//! chain verification stays OK; byte tampering fails; a run recorded for a
//! different event set with the SAME state digest is not accepted; an
//! incomplete trailing run is reported; a run that matches the current
//! context but records wrong decisions is a mismatch.
#![cfg(feature = "audit")]

use ecac_core::audit::{AppliedReason, AuditEvent, SkipReason};
use ecac_core::audit_hook::AuditHook;
use ecac_core::authority::AuthorityConfig;
use ecac_core::crypto::{generate_keypair, vk_to_bytes};
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, OpId, Payload};
use ecac_core::replay::{
    event_set_digest, replay_full_with_audit_config, replay_full_with_config, DecisionDigest,
    REPLAY_RULES_VERSION,
};
use ecac_store::audit::{AuditReader, AuditWriter};
use ecac_store::audit_runs::{semantic_verify, RunStatus, Verdict};
use ed25519_dalek::SigningKey;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

struct Writer(AuditWriter);
impl AuditHook for Writer {
    fn on_event(&mut self, e: AuditEvent) {
        self.0.append(e).expect("append");
    }
}

fn writer(dir: &Path) -> Writer {
    // Fixed node key: the chain is resumed by re-opening the same directory.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    Writer(AuditWriter::open(dir, sk, [9u8; 32]).unwrap())
}

fn events(dir: &Path) -> Vec<(u64, AuditEvent)> {
    AuditReader::open(dir).unwrap().read_verified_events().unwrap()
}

/// DATA chain by one author (no GRANT/REVOKE). Round 2: these audit-framing
/// tests replay it under the explicit legacy mode
/// (`AuthorityConfig::legacy_compat()`), which applies the DATA events as the
/// tests were designed; `round2_audit_mode.rs` covers the default enforced
/// mode and the mode binding.
fn chain(n: usize) -> (Vec<Op>, SigningKey) {
    let (sk, vk) = generate_keypair();
    let pk = vk_to_bytes(&vk);
    let mut ops: Vec<Op> = Vec::new();
    let mut parents: Vec<OpId> = vec![];
    for i in 0..n {
        let op = Op::new(
            parents.clone(),
            Hlc::new(1_000 + i as u64, 0),
            pk,
            Payload::Data {
                key: format!("set+:o:s:e{i}"),
                value: vec![i as u8],
            },
            &sk,
        );
        parents = vec![op.op_id];
        ops.push(op);
    }
    (ops, sk)
}

fn dag_of(ops: &[Op]) -> Dag {
    let mut d = Dag::new();
    for op in ops {
        d.insert(op.clone());
    }
    d
}

#[test]
fn record_verify_merge_stale_rerecord_verify() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let cfg = AuthorityConfig::legacy_compat();
    let (mut ops, sk) = chain(3);
    let dag1 = dag_of(&ops);

    // record -> verify OK
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag1, &cfg, &mut w);
    }
    let r = semantic_verify(&events(&dir), &dag1, &cfg);
    assert_eq!(r.verdict, Verdict::Verified { start_seq: 1 });
    assert_eq!(r.verdict.exit_code(), 0);

    // merge a concurrent late op -> the old run is stale (not tampered)
    let late = Op::new(
        vec![],
        Hlc::new(999, 0),
        vk_to_bytes(&sk.verifying_key()),
        Payload::Data {
            key: "set+:o:s:late".into(),
            value: vec![42],
        },
        &sk,
    );
    ops.push(late);
    let dag2 = dag_of(&ops);
    let r = semantic_verify(&events(&dir), &dag2, &cfg);
    assert!(matches!(r.verdict, Verdict::Stale { .. }));
    assert_eq!(r.verdict.exit_code(), 2);
    assert_eq!(r.runs.len(), 1);
    assert_eq!(r.runs[0].1, RunStatus::Stale);

    // re-record -> verify OK; the earlier run stays reported as stale
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag2, &cfg, &mut w);
    }
    let ev = events(&dir);
    let r = semantic_verify(&ev, &dag2, &cfg);
    assert!(matches!(r.verdict, Verdict::Verified { .. }), "{:?}", r.verdict);
    let statuses: Vec<RunStatus> = r.runs.iter().map(|(_, s)| s.clone()).collect();
    assert_eq!(statuses, vec![RunStatus::Stale, RunStatus::Verified]);

    // chain verification still OK
    AuditReader::open(&dir).unwrap().verify().unwrap();

    // a different pinned configuration makes the latest run stale as well
    let other = AuthorityConfig::empty().with_revoke([5u8; 32]);
    let r = semantic_verify(&ev, &dag2, &other);
    assert!(matches!(r.verdict, Verdict::Stale { .. }));
}

#[test]
fn tampered_segment_fails_chain_verification() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let (ops, _) = chain(4);
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag_of(&ops), &AuthorityConfig::legacy_compat(), &mut w);
    }
    AuditReader::open(&dir).unwrap().verify().unwrap();
    let seg = dir.join("segment-00000001.log");
    let mut bytes = fs::read(&seg).unwrap();
    // Flip one byte inside the FIRST record (not a partial tail record).
    let first_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    assert!(4 + first_len < bytes.len());
    bytes[4 + first_len / 2] ^= 0x01;
    fs::write(&seg, &bytes).unwrap();
    let rd = AuditReader::open(&dir).unwrap();
    assert!(rd.verify().is_err());
    assert!(rd.read_verified_events().is_err());
}

#[test]
fn same_state_different_event_set_is_not_accepted() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let cfg = AuthorityConfig::legacy_compat();
    let (base, sk) = chain(2);
    let pk = vk_to_bytes(&sk.verifying_key());

    // Two different ops with invalid signatures: both are skipped, so both
    // histories have the same CRDT state and the same processed count.
    let bad = |v: u8| {
        let mut op = Op::new(
            vec![],
            Hlc::new(5_000, 0),
            pk,
            Payload::Data {
                key: "set+:o:s:bad".into(),
                value: vec![v],
            },
            &sk,
        );
        op.sig[0] ^= 0xff;
        op
    };
    let mut h1 = base.clone();
    h1.push(bad(1));
    let mut h2 = base;
    h2.push(bad(2));
    let (d1, d2) = (dag_of(&h1), dag_of(&h2));
    assert_eq!(
        replay_full_with_config(&d1, &cfg).1,
        replay_full_with_config(&d2, &cfg).1,
        "precondition: same state digest"
    );
    assert_ne!(
        event_set_digest(&d1.topo_sort()),
        event_set_digest(&d2.topo_sort())
    );

    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&d1, &cfg, &mut w);
    }
    let r = semantic_verify(&events(&dir), &d2, &cfg);
    assert!(matches!(r.verdict, Verdict::Stale { .. }), "{:?}", r.verdict);
    let r = semantic_verify(&events(&dir), &d1, &cfg);
    assert!(matches!(r.verdict, Verdict::Verified { .. }));
}

#[test]
fn incomplete_trailing_run_is_reported() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let cfg = AuthorityConfig::legacy_compat();
    let (ops, _) = chain(3);
    let dag = dag_of(&ops);
    let order = dag.topo_sort();
    {
        let mut w = writer(&dir);
        replay_full_with_audit_config(&dag, &cfg, &mut w);
        // A second run that stops after one decision (simulated crash).
        w.on_event(AuditEvent::RunStart {
            event_set_digest: event_set_digest(&order),
            authority_digest: cfg.digest(),
            rules_version: REPLAY_RULES_VERSION.to_string(),
            op_count: order.len() as u64,
        });
        w.on_event(AuditEvent::AppliedOp {
            op_id: order[0],
            topo_idx: 0,
            reason: AppliedReason::Authorized,
        });
    }
    let r = semantic_verify(&events(&dir), &dag, &cfg);
    assert!(matches!(r.verdict, Verdict::Incomplete { .. }), "{:?}", r.verdict);
    assert_eq!(r.verdict.exit_code(), 3);
    let statuses: Vec<RunStatus> = r.runs.iter().map(|(_, s)| s.clone()).collect();
    assert_eq!(statuses, vec![RunStatus::Verified, RunStatus::Incomplete]);
}

#[test]
fn wrong_decisions_for_current_history_are_a_mismatch() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let cfg = AuthorityConfig::legacy_compat();
    let (ops, _) = chain(2);
    let dag = dag_of(&ops);
    let order = dag.topo_sort();
    let (_s, state_digest) = replay_full_with_config(&dag, &cfg);
    {
        // A validly signed run, bound to the current context, that records
        // the second op as denied. Its RunEnd digest is self-consistent.
        let mut w = writer(&dir);
        w.on_event(AuditEvent::RunStart {
            event_set_digest: event_set_digest(&order),
            authority_digest: cfg.digest(),
            rules_version: REPLAY_RULES_VERSION.to_string(),
            op_count: order.len() as u64,
        });
        let mut dd = DecisionDigest::new();
        w.on_event(AuditEvent::AppliedOp {
            op_id: order[0],
            topo_idx: 0,
            reason: AppliedReason::Authorized,
        });
        dd.push(true, &order[0], 0, "authorized");
        w.on_event(AuditEvent::SkippedOp {
            op_id: order[1],
            topo_idx: 1,
            reason: SkipReason::DenyWins,
        });
        dd.push(false, &order[1], 1, "deny_wins");
        let (n, digest) = dd.finish();
        w.on_event(AuditEvent::RunEnd {
            decision_count: n,
            decisions_digest: digest,
            state_digest,
        });
    }
    AuditReader::open(&dir).unwrap().verify().unwrap();
    let r = semantic_verify(&events(&dir), &dag, &cfg);
    assert!(matches!(r.verdict, Verdict::Mismatch { .. }), "{:?}", r.verdict);
    assert_eq!(r.verdict.exit_code(), 1);
}

#[test]
fn records_outside_runs_are_not_certified() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("audit");
    let (ops, _) = chain(1);
    let dag = dag_of(&ops);
    {
        let mut w = writer(&dir);
        // Old-format records: decisions and a Checkpoint without framing.
        w.on_event(AuditEvent::AppliedOp {
            op_id: ops[0].op_id,
            topo_idx: 0,
            reason: AppliedReason::Authorized,
        });
        w.on_event(AuditEvent::Checkpoint {
            checkpoint_id: 1,
            topo_idx: 1,
            state_digest: replay_full_with_config(&dag, &AuthorityConfig::legacy_compat()).1,
        });
    }
    let r = semantic_verify(&events(&dir), &dag, &AuthorityConfig::legacy_compat());
    assert_eq!(r.verdict, Verdict::NoRuns);
    assert_eq!(r.unframed_decisions, 1);
    assert_eq!(r.verdict.exit_code(), 2);
}
