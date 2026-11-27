//! History-bound semantic verification of audit runs.
//!
//! An audited replay writes one framed run (see
//! `ecac_core::replay::replay_full_with_audit_config`):
//!
//! ```text
//! RunStart{event_set_digest, authority_digest, rules_version, op_count}
//! AppliedOp / SkippedOp ...   (one per decision, canonical order)
//! Checkpoint{state_digest}
//! RunEnd{decision_count, decisions_digest, state_digest}
//! ```
//!
//! Chain integrity (hash links and node signatures) is checked by
//! `AuditReader`. This module checks the *meaning* of runs against the
//! current history and pinned configuration:
//!
//! - `Verified`: the run's context equals the current context and its
//!   decisions, counts and digests equal a fresh replay.
//! - `Stale`: the run was recorded for a different event set, authority
//!   configuration or rule version. This is not evidence of tampering; the
//!   history changed (for example after a merge). Historical runs are not
//!   re-verified semantically, because their event sets are not stored.
//! - `Incomplete`: the run has no `RunEnd` (crash or interrupted writer).
//! - `Mismatch`: the context matches but the decisions differ from replay.
//!   For a valid chain this means the signing node recorded wrong decisions.
//!
//! Decision records outside any run (written by earlier software versions)
//! are counted as `unframed_decisions` and never certified.

use ecac_core::audit::AuditEvent;
use ecac_core::audit_hook::AuditHook;
use ecac_core::authority::AuthorityConfig;
use ecac_core::dag::Dag;
use ecac_core::op::OpId;
use ecac_core::replay::{replay_full_with_audit_config, DecisionDigest};

/// Context that a run is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    pub event_set_digest: [u8; 32],
    pub authority_digest: [u8; 32],
    pub rules_version: String,
    pub op_count: u64,
}

/// Completion record of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEndRecord {
    pub seq: u64,
    pub decision_count: u64,
    pub decisions_digest: [u8; 32],
    pub state_digest: [u8; 32],
}

/// One decision as recorded: `(applied, op_id, topo_idx, reason label)`.
pub type DecisionRec = (bool, OpId, u64, &'static str);

/// One framed run parsed from the chain.
#[derive(Debug, Clone)]
pub struct RunRecord {
    pub start_seq: u64,
    pub context: RunContext,
    pub decisions: Vec<DecisionRec>,
    pub end: Option<RunEndRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus {
    Verified,
    Stale,
    Incomplete,
    Mismatch(String),
}

/// Overall result for the current history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The latest run is complete, bound to the current context and verified.
    Verified { start_seq: u64 },
    /// The latest complete run belongs to a different context; record a new run.
    Stale { start_seq: u64 },
    /// The latest run has no `RunEnd`.
    Incomplete { start_seq: u64 },
    /// No complete framed run exists.
    NoRuns,
    /// A run bound to the current context disagrees with replay.
    Mismatch { start_seq: u64, detail: String },
}

impl Verdict {
    /// CLI exit code: 0 verified, 1 mismatch, 2 stale or no runs, 3 incomplete.
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Verified { .. } => 0,
            Verdict::Mismatch { .. } => 1,
            Verdict::Stale { .. } | Verdict::NoRuns => 2,
            Verdict::Incomplete { .. } => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SemanticReport {
    pub current: RunContext,
    pub runs: Vec<(RunRecord, RunStatus)>,
    pub unframed_decisions: usize,
    pub verdict: Verdict,
}

/// Split chain events into framed runs. A `RunStart` that follows an
/// unterminated run closes the earlier run as incomplete.
pub fn parse_runs(events: &[(u64, AuditEvent)]) -> (Vec<RunRecord>, usize) {
    let mut runs: Vec<RunRecord> = Vec::new();
    let mut open: Option<RunRecord> = None;
    let mut unframed = 0usize;
    for (seq, ev) in events {
        match ev {
            AuditEvent::RunStart {
                event_set_digest,
                authority_digest,
                rules_version,
                op_count,
            } => {
                if let Some(r) = open.take() {
                    runs.push(r); // no RunEnd: incomplete
                }
                open = Some(RunRecord {
                    start_seq: *seq,
                    context: RunContext {
                        event_set_digest: *event_set_digest,
                        authority_digest: *authority_digest,
                        rules_version: rules_version.clone(),
                        op_count: *op_count,
                    },
                    decisions: Vec::new(),
                    end: None,
                });
            }
            AuditEvent::RunEnd {
                decision_count,
                decisions_digest,
                state_digest,
            } => {
                if let Some(mut r) = open.take() {
                    r.end = Some(RunEndRecord {
                        seq: *seq,
                        decision_count: *decision_count,
                        decisions_digest: *decisions_digest,
                        state_digest: *state_digest,
                    });
                    runs.push(r);
                }
            }
            other => {
                if let Some(parts) = other.decision_parts() {
                    match open.as_mut() {
                        Some(r) => r.decisions.push(parts),
                        None => unframed += 1,
                    }
                }
            }
        }
    }
    if let Some(r) = open.take() {
        runs.push(r);
    }
    (runs, unframed)
}

struct Collect(Vec<AuditEvent>);
impl AuditHook for Collect {
    fn on_event(&mut self, ev: AuditEvent) {
        self.0.push(ev);
    }
}

/// The run that a fresh replay of `dag` under `authority` produces.
pub fn expected_run(dag: &Dag, authority: &AuthorityConfig) -> RunRecord {
    let mut hook = Collect(Vec::new());
    let _ = replay_full_with_audit_config(dag, authority, &mut hook);
    let numbered: Vec<(u64, AuditEvent)> = hook
        .0
        .into_iter()
        .enumerate()
        .map(|(i, e)| (i as u64 + 1, e))
        .collect();
    let (mut runs, _) = parse_runs(&numbered);
    runs.pop().expect("replay emits exactly one run")
}

/// Classify one recorded run against the expected run for the current history.
pub fn classify(run: &RunRecord, expected: &RunRecord) -> RunStatus {
    let Some(end) = &run.end else {
        return RunStatus::Incomplete;
    };
    if run.context != expected.context {
        return RunStatus::Stale;
    }
    let exp_end = expected.end.as_ref().expect("expected run is complete");
    // Internal consistency of the recorded run.
    let mut dd = DecisionDigest::new();
    for (applied, op, topo, label) in &run.decisions {
        dd.push(*applied, op, *topo, label);
    }
    let (n, digest) = dd.finish();
    if n != end.decision_count || digest != end.decisions_digest {
        return RunStatus::Mismatch(format!(
            "recorded RunEnd does not match its own records (count {} vs {})",
            end.decision_count, n
        ));
    }
    // Agreement with replay.
    if run.decisions != expected.decisions {
        let i = run
            .decisions
            .iter()
            .zip(expected.decisions.iter())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| run.decisions.len().min(expected.decisions.len()));
        return RunStatus::Mismatch(format!(
            "decision {} differs: recorded {:?} vs replay {:?}",
            i,
            run.decisions.get(i),
            expected.decisions.get(i)
        ));
    }
    if end.decisions_digest != exp_end.decisions_digest || end.state_digest != exp_end.state_digest
    {
        return RunStatus::Mismatch("digest differs from replay".to_string());
    }
    RunStatus::Verified
}

/// Verify all framed runs in `events` against the current `dag` and `authority`.
pub fn semantic_verify(
    events: &[(u64, AuditEvent)],
    dag: &Dag,
    authority: &AuthorityConfig,
) -> SemanticReport {
    let expected = expected_run(dag, authority);
    let (runs, unframed_decisions) = parse_runs(events);
    let classified: Vec<(RunRecord, RunStatus)> = runs
        .into_iter()
        .map(|r| {
            let st = classify(&r, &expected);
            (r, st)
        })
        .collect();

    let verdict = if let Some((r, RunStatus::Mismatch(d))) = classified
        .iter()
        .find(|(_, st)| matches!(st, RunStatus::Mismatch(_)))
    {
        Verdict::Mismatch {
            start_seq: r.start_seq,
            detail: d.clone(),
        }
    } else {
        match classified.last() {
            None => Verdict::NoRuns,
            Some((r, RunStatus::Incomplete)) => Verdict::Incomplete {
                start_seq: r.start_seq,
            },
            Some((r, RunStatus::Verified)) => Verdict::Verified {
                start_seq: r.start_seq,
            },
            Some((r, RunStatus::Stale)) => Verdict::Stale {
                start_seq: r.start_seq,
            },
            Some((_, RunStatus::Mismatch(_))) => unreachable!("handled above"),
        }
    };

    SemanticReport {
        current: expected.context.clone(),
        runs: classified,
        unframed_decisions,
        verdict,
    }
}
