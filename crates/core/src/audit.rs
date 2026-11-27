use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::crypto::PublicKeyBytes;
use crate::op::OpId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedReason {
    #[serde(rename = "authorized")]
    Authorized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    DenyWins,
    InvalidSig,
    BadParent,
    RevokedCred,
    ExpiredCred,
    OutOfScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEvent {
    IngestedOp {
        op_id: OpId,
        author_pk: PublicKeyBytes,
        parents: Vec<OpId>,
        verified_sig: bool,
    },
    AppliedOp {
        op_id: OpId,
        topo_idx: u64,
        reason: AppliedReason,
    },
    SkippedOp {
        op_id: OpId,
        topo_idx: u64,
        reason: SkipReason,
    },
    ViewEvent {
        viewer_node: [u8; 32],
        obj: String,
        field: String,
        projection_hash: [u8; 32],
    },
    Checkpoint {
        checkpoint_id: u64,
        topo_idx: u64,
        state_digest: [u8; 32],
    },
    SyncEvent {
        peer_id: [u8; 32],
        fetched: u32,
        duplicates: u32,
    },
    /// Start of one audited replay run. Binds the decisions that follow to
    /// one event set, one pinned authority configuration and one rule version.
    RunStart {
        /// `replay::event_set_digest` of the replayed history.
        event_set_digest: [u8; 32],
        /// `AuthorityConfig::digest` of the pinned configuration.
        authority_digest: [u8; 32],
        /// `replay::REPLAY_RULES_VERSION`.
        rules_version: String,
        /// Number of activated ops in the replayed history.
        op_count: u64,
    },
    /// End of a completed run. A run without `RunEnd` is incomplete.
    RunEnd {
        decision_count: u64,
        /// `replay::DecisionDigest` over the run's AppliedOp/SkippedOp records.
        decisions_digest: [u8; 32],
        /// Digest of the materialized state at the end of the run.
        state_digest: [u8; 32],
    },
}

impl SkipReason {
    /// Stable label (identical to `replay::DecisionKind::label`).
    pub fn label(&self) -> &'static str {
        match self {
            SkipReason::DenyWins => "deny_wins",
            SkipReason::InvalidSig => "invalid_sig",
            SkipReason::BadParent => "bad_parent",
            SkipReason::RevokedCred => "revoked_cred",
            SkipReason::ExpiredCred => "expired_cred",
            SkipReason::OutOfScope => "out_of_scope",
        }
    }
}

impl AuditEvent {
    /// For decision records, return `(applied, op_id, topo_idx, label)`.
    pub fn decision_parts(&self) -> Option<(bool, OpId, u64, &'static str)> {
        match self {
            AuditEvent::AppliedOp {
                op_id,
                topo_idx,
                reason: AppliedReason::Authorized,
            } => Some((true, *op_id, *topo_idx, "authorized")),
            AuditEvent::SkippedOp {
                op_id,
                topo_idx,
                reason,
            } => Some((false, *op_id, *topo_idx, reason.label())),
            _ => None,
        }
    }
}

pub trait AuditSink: Send + Sync {
    fn emit(&self, event: &AuditEvent) -> Result<(), String>;
}

static SINK: OnceCell<Arc<dyn AuditSink>> = OnceCell::new();

pub fn set_audit_sink(s: Arc<dyn AuditSink>) -> Result<(), ()> {
    SINK.set(s).map_err(|_| ())
}

pub fn emit(event: &AuditEvent) {
    if let Some(s) = SINK.get() {
        let _ = s.emit(event);
    }
}
