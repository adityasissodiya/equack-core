//! Deterministic replay with CRDTs and the policy gate.
//!
//! - Order: parents-first topological order; ties broken by `(HLC, op_id)`
//!   (see `Dag::topo_sort`).
//! - Policy: the TrustView and the authorization epochs are built from the
//!   same DAG with the pinned `AuthorityConfig`; DATA events are gated
//!   before they reach the CRDTs. Authorization is causal (rules v4): a
//!   grant covers only writes in its causal future, and a revocation wins
//!   over every write outside its causal past (see `policy.rs`). The order
//!   decides the CRDT application sequence and the trust-evidence conflict
//!   rules, not which writes are authorized.
//! - Authorization mode (`AuthorityConfig::mode`, see `authority.rs`):
//!   `Enforced` (the default) gates every DATA event, also in histories
//!   without GRANT/REVOKE events. `LegacyCompat` (explicit opt-in) keeps the
//!   automatic rule of rules v1/v2: a history without raw `Grant`/`Revoke`
//!   payloads applies every validly signed DATA event (M2 behaviour). The
//!   legacy mode is outside the credential-enforcement guarantee.
//! - Every replay starts from the initial empty `State` and processes the
//!   complete activated history. Resuming from a checkpointed `State` is not
//!   supported: a checkpoint does not capture the TrustView, the credential
//!   index or the epochs, and a merge can insert events before the
//!   checkpoint boundary. The former `apply_incremental*` functions now
//!   perform a full replay and replace the caller's state.

use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::time::Instant;

use crate::authority::{AuthorityConfig, AuthorizationMode};
use crate::crypto::{decrypt_value, derive_enc_aad, EncV1, PublicKeyBytes};
use crate::dag::Dag;
use crate::metrics::METRICS;
use crate::op::{OpId, Payload};
use crate::policy::{self, Action, DenyDetail};
use crate::state::{FieldValue, State};
use crate::trustview::TrustView;

#[cfg(feature = "audit")]
use crate::audit::{AppliedReason, AuditEvent, SkipReason};
#[cfg(feature = "audit")]
use crate::audit_hook::AuditHook;

/// Version label of the replay rules. Audit runs record it so that a run
/// produced under different rules is reported as stale, not as tampered.
/// v2: authority-checked control events, issuer-scoped status lists,
/// no checkpoint resumption.
/// v3: the credential gate is enforced by default; the automatic
/// compatibility rule is an explicit legacy mode bound into the
/// configuration digest (`ECAC_AUTHORITY_V2`).
/// v4: revocation wins. Coverage of a write by a grant is causal: the write
/// must causally follow the GRANT and causally precede every accepted
/// matching REVOKE that does not causally follow the GRANT. Canonical
/// positions and HLC tie-breaks no longer decide authorization.
pub const REPLAY_RULES_VERSION: &str = "equack-replay-v4";

/// Domain tag for `event_set_digest`.
pub const EVENT_SET_DOMAIN: &[u8] = b"ECAC_EVENT_SET_V1";
/// Domain tag for `DecisionDigest`.
pub const DECISIONS_DOMAIN: &[u8] = b"ECAC_DECISIONS_V1";

/// Outcome recorded for one op during replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    /// DATA event applied to the CRDT state.
    Applied,
    /// Any event whose signature or op id does not verify.
    SkippedInvalidSig,
    /// Any event with a parent that does not sort before it.
    SkippedBadParent,
    /// DATA event rejected by the gate.
    SkippedDenied(DenyDetail),
}

impl DecisionKind {
    pub fn is_applied(&self) -> bool {
        matches!(self, DecisionKind::Applied)
    }
    /// Stable label (identical to the audit-record reason codes).
    pub fn label(&self) -> &'static str {
        match self {
            DecisionKind::Applied => "authorized",
            DecisionKind::SkippedInvalidSig => "invalid_sig",
            DecisionKind::SkippedBadParent => "bad_parent",
            DecisionKind::SkippedDenied(DenyDetail::GenericDeny) => "deny_wins",
            DecisionKind::SkippedDenied(DenyDetail::RevokedCred) => "revoked_cred",
            DecisionKind::SkippedDenied(DenyDetail::ExpiredCred) => "expired_cred",
            DecisionKind::SkippedDenied(DenyDetail::OutOfScope) => "out_of_scope",
        }
    }
}

/// One replay decision at canonical position `topo_idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpDecision {
    pub op_id: OpId,
    pub topo_idx: u64,
    pub kind: DecisionKind,
}

/// Digest over a decision sequence, in record order.
pub struct DecisionDigest {
    h: blake3::Hasher,
    n: u64,
}

impl Default for DecisionDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionDigest {
    pub fn new() -> Self {
        let mut h = blake3::Hasher::new();
        h.update(DECISIONS_DOMAIN);
        Self { h, n: 0 }
    }
    pub fn push(&mut self, applied: bool, op_id: &OpId, topo_idx: u64, label: &str) {
        self.h.update(&[applied as u8]);
        self.h.update(op_id);
        self.h.update(&topo_idx.to_be_bytes());
        self.h.update(&(label.len() as u64).to_be_bytes());
        self.h.update(label.as_bytes());
        self.n += 1;
    }
    pub fn push_decision(&mut self, d: &OpDecision) {
        self.push(d.kind.is_applied(), &d.op_id, d.topo_idx, d.kind.label());
    }
    /// Returns `(decision_count, digest)`.
    pub fn finish(&self) -> (u64, [u8; 32]) {
        let mut h = self.h.clone();
        h.update(&self.n.to_be_bytes());
        (self.n, h.finalize().into())
    }
}

/// Digest of an event set (independent of delivery order): BLAKE3 over the
/// sorted op ids of the activated history.
pub fn event_set_digest(order: &[OpId]) -> [u8; 32] {
    let mut ids: Vec<OpId> = order.to_vec();
    ids.sort();
    let mut h = blake3::Hasher::new();
    h.update(EVENT_SET_DOMAIN);
    h.update(&(ids.len() as u64).to_be_bytes());
    for id in &ids {
        h.update(id);
    }
    h.finalize().into()
}

/// Full replay of the DAG's activated history under a pinned configuration.
pub fn replay_full_with_config(dag: &Dag, authority: &AuthorityConfig) -> (State, [u8; 32]) {
    let t0 = Instant::now();
    let order = dag.topo_sort();
    let state = replay_order(dag, &order, authority, &mut |_d: &OpDecision| {});
    let digest = state.digest();
    METRICS.observe_ms("replay_full_ms", t0.elapsed().as_millis() as u64);
    (state, digest)
}

/// Full replay that also returns every decision in canonical order.
pub fn replay_decisions(
    dag: &Dag,
    authority: &AuthorityConfig,
) -> (State, [u8; 32], Vec<OpDecision>) {
    let order = dag.topo_sort();
    let mut out = Vec::new();
    let state = replay_order(dag, &order, authority, &mut |d: &OpDecision| out.push(*d));
    let digest = state.digest();
    (state, digest, out)
}

/// Full replay with an EMPTY pinned configuration in the default `Enforced`
/// mode. No TRUST, GRANT, KeyGrant or REVOKE event is authorized, so no
/// epoch exists and no DATA event applies, with or without GRANT/REVOKE
/// events in the log. Use `replay_full_with_config` with the pinned
/// configuration; DATA-only legacy replay needs the explicit
/// `AuthorityConfig::legacy_compat()`.
pub fn replay_full(dag: &Dag) -> (State, [u8; 32]) {
    replay_full_with_config(dag, &AuthorityConfig::empty())
}

/// Former checkpoint continuation. Checkpoint resumption is unsupported, so
/// this performs `replay_full(dag)` (empty configuration, `Enforced` mode)
/// from the initial state, replaces `*state` with the result, and ignores the
/// previous contents of `state` (including its `processed_count` watermark).
#[deprecated(
    note = "checkpoint resumption is unsupported; this performs a full replay with an empty \
            authority configuration (enforced mode) and replaces `state`. Use \
            replay_full_with_config."
)]
pub fn apply_incremental(state: &mut State, dag: &Dag) -> (State, [u8; 32]) {
    let (full, digest) = replay_full(dag);
    *state = full.clone();
    (full, digest)
}

/// Legacy alias of `replay_full`.
pub fn replay_full_inband(dag: &Dag) -> (State, [u8; 32]) {
    replay_full(dag)
}

/// Legacy alias of the deprecated `apply_incremental` (full replay).
#[deprecated(note = "checkpoint resumption is unsupported; performs a full replay")]
#[allow(deprecated)]
pub fn apply_incremental_inband(state: &mut State, dag: &Dag) -> (State, [u8; 32]) {
    apply_incremental(state, dag)
}

/// True if the history contains a raw `Grant` or `Revoke` payload (before
/// any signature or authority check). Only the legacy mode uses this.
fn has_raw_grant_or_revoke(dag: &Dag, order: &[OpId]) -> bool {
    order.iter().any(|id| {
        dag.get(id)
            .map(|op| {
                matches!(
                    op.header.payload,
                    Payload::Grant { .. } | Payload::Revoke { .. }
                )
            })
            .unwrap_or(false)
    })
}

/// The single replay loop. Always starts from `State::new()`.
fn replay_order(
    dag: &Dag,
    order: &[OpId],
    authority: &AuthorityConfig,
    on_decision: &mut dyn FnMut(&OpDecision),
) -> State {
    let pos_index = position_index(order);
    let mut ancestors = AncestorIndex::new(dag, order, &pos_index);
    replay_order_with_hb(dag, order, &pos_index, authority, on_decision, &mut |a, b| {
        ancestors.is_ancestor(&pos_index, a, b)
    })
}

/// Replay with the unbounded reference search as the CRDT's ancestor check
/// (tests only; see `AncestorIndex`).
#[cfg(test)]
fn replay_order_reference(
    dag: &Dag,
    order: &[OpId],
    authority: &AuthorityConfig,
    on_decision: &mut dyn FnMut(&OpDecision),
) -> State {
    let pos_index = position_index(order);
    replay_order_with_hb(dag, order, &pos_index, authority, on_decision, &mut |a, b| {
        dag_is_ancestor(dag, a, b)
    })
}

/// Position of each event in the replay order.
fn position_index(order: &[OpId]) -> HashMap<OpId, usize> {
    order.iter().cloned().enumerate().map(|(i, id)| (id, i)).collect()
}

/// The replay loop. `hb(a, b)` must hold exactly when `a` is a strict causal
/// ancestor of `b`; it decides which earlier CRDT values a write replaces.
fn replay_order_with_hb(
    dag: &Dag,
    order: &[OpId],
    pos_index: &HashMap<OpId, usize>,
    authority: &AuthorityConfig,
    on_decision: &mut dyn FnMut(&OpDecision),
    hb: &mut dyn FnMut(&OpId, &OpId) -> bool,
) -> State {
    // Enforced mode always evaluates the credential gate. The explicit
    // legacy mode keeps the automatic rule: no raw GRANT/REVOKE payload in
    // the history => every validly signed DATA event applies.
    let has_policy = match authority.mode() {
        AuthorizationMode::Enforced => true,
        AuthorizationMode::LegacyCompat => has_raw_grant_or_revoke(dag, order),
    };

    // TrustView and epochs over the same order and the same pinned config.
    let epoch_index = if has_policy {
        let trust_view = TrustView::build_from_dag(dag, order, authority);
        policy::build_auth_epochs_with_trustview(dag, order, &trust_view, authority)
    } else {
        Default::default()
    };

    let mut state = State::new();
    let mut data_total: u64 = 0;
    let mut data_applied: u64 = 0;
    let mut data_skipped_policy: u64 = 0;

    // Parent sanity uses `pos_index`: each op id's topo index.
    for (pos, id) in order.iter().enumerate() {
        let Some(op) = dag.get(id) else {
            continue;
        };
        let mut emit = |kind: DecisionKind| {
            on_decision(&OpDecision {
                op_id: *id,
                topo_idx: pos as u64,
                kind,
            })
        };

        // Invalid signature (any op type) => skipped.
        if !op.verify() {
            emit(DecisionKind::SkippedInvalidSig);
            continue;
        }

        // Every declared parent must appear earlier in topo order.
        let parents_ok = op
            .header
            .parents
            .iter()
            .all(|p| pos_index.get(p).map_or(false, |ppos| *ppos < pos));
        if !parents_ok {
            emit(DecisionKind::SkippedBadParent);
            continue;
        }

        // Policy and trust events are consumed by the TrustView / epoch
        // builders; they never change the CRDT state.
        let Payload::Data { key, value } = &op.header.payload else {
            continue;
        };
        data_total += 1;

        // Unknown key prefixes are ignored (forward-compatible).
        let Some((action, obj, field, elem_opt, resource_tags)) =
            policy::derive_action_and_tags(key)
        else {
            continue;
        };

        if has_policy {
            if let Err(detail) = policy::is_permitted_at_pos_with_reason(
                &epoch_index,
                &op.header.author_pk,
                action,
                &resource_tags,
                pos,
                op.hlc(),
            ) {
                data_skipped_policy += 1;
                emit(DecisionKind::SkippedDenied(detail));
                continue;
            }
        }

        match action {
            Action::SetField => {
                let mv = state.mv_field_mut(&obj, &field);
                mv.apply_put(*id, value.clone(), |a, b| hb(a, b));
                // Units aren't time; logged via observe_ms() per the M7 API.
                METRICS.observe_ms("mvreg_concurrent_winners", mv.values().len() as u64);
                data_applied += 1;
                emit(DecisionKind::Applied);
            }
            Action::SetAdd => {
                if let Some(elem) = elem_opt {
                    let set = state.set_field_mut(&obj, &field);
                    set.add(elem, *id, value.clone());
                    data_applied += 1;
                    emit(DecisionKind::Applied);
                }
            }
            Action::SetRem => {
                if let Some(elem) = elem_opt {
                    let set = state.set_field_mut(&obj, &field);
                    set.remove_with_hb(&elem, id, |add_tag, rem| hb(add_tag, rem));
                    data_applied += 1;
                    emit(DecisionKind::Applied);
                }
            }
        }
    }

    // Processed count = entire order length (part of the state digest).
    state.set_processed_count(order.len());

    if data_total > 0 {
        METRICS.inc("ops_total", data_total);
        METRICS.inc("ops_applied", data_applied);
        METRICS.inc("ops_skipped_policy", data_skipped_policy);
    }
    state
}

// ---- Audit-enabled versions -------------------------------------------------

#[cfg(feature = "audit")]
fn decision_to_audit_event(d: &OpDecision) -> AuditEvent {
    match d.kind {
        DecisionKind::Applied => AuditEvent::AppliedOp {
            op_id: d.op_id,
            topo_idx: d.topo_idx,
            reason: AppliedReason::Authorized,
        },
        DecisionKind::SkippedInvalidSig => AuditEvent::SkippedOp {
            op_id: d.op_id,
            topo_idx: d.topo_idx,
            reason: SkipReason::InvalidSig,
        },
        DecisionKind::SkippedBadParent => AuditEvent::SkippedOp {
            op_id: d.op_id,
            topo_idx: d.topo_idx,
            reason: SkipReason::BadParent,
        },
        DecisionKind::SkippedDenied(detail) => AuditEvent::SkippedOp {
            op_id: d.op_id,
            topo_idx: d.topo_idx,
            reason: match detail {
                DenyDetail::GenericDeny => SkipReason::DenyWins,
                DenyDetail::RevokedCred => SkipReason::RevokedCred,
                DenyDetail::ExpiredCred => SkipReason::ExpiredCred,
                DenyDetail::OutOfScope => SkipReason::OutOfScope,
            },
        },
    }
}

/// Full replay that writes one framed audit run:
/// `RunStart` (event-set digest, authority digest, rules version, op count),
/// one `AppliedOp`/`SkippedOp` per decision, a `Checkpoint` with the final
/// state digest, and `RunEnd` (decision count, decision digest, state digest).
/// A run without `RunEnd` is incomplete.
#[cfg(feature = "audit")]
pub fn replay_full_with_audit_config(
    dag: &Dag,
    authority: &AuthorityConfig,
    audit: &mut dyn AuditHook,
) -> (State, [u8; 32]) {
    let t0 = Instant::now();
    let order = dag.topo_sort();
    audit.on_event(AuditEvent::RunStart {
        event_set_digest: event_set_digest(&order),
        authority_digest: authority.digest(),
        rules_version: REPLAY_RULES_VERSION.to_string(),
        op_count: order.len() as u64,
    });
    let mut dd = DecisionDigest::new();
    let state = replay_order(dag, &order, authority, &mut |d: &OpDecision| {
        dd.push_decision(d);
        audit.on_event(decision_to_audit_event(d));
    });
    let digest = state.digest();
    audit.on_event(AuditEvent::Checkpoint {
        checkpoint_id: state.processed_count() as u64,
        topo_idx: state.processed_count() as u64,
        state_digest: digest,
    });
    let (decision_count, decisions_digest) = dd.finish();
    audit.on_event(AuditEvent::RunEnd {
        decision_count,
        decisions_digest,
        state_digest: digest,
    });
    METRICS.observe_ms("replay_full_ms", t0.elapsed().as_millis() as u64);
    (state, digest)
}

/// Audited full replay with an EMPTY pinned configuration in the default
/// `Enforced` mode (see `replay_full`).
#[cfg(feature = "audit")]
pub fn replay_full_with_audit(dag: &Dag, audit: &mut dyn AuditHook) -> (State, [u8; 32]) {
    replay_full_with_audit_config(dag, &AuthorityConfig::empty(), audit)
}

/// Former audited checkpoint continuation: performs a full audited replay
/// with an empty configuration (`Enforced` mode) and replaces `*state` (see
/// `apply_incremental`).
#[cfg(feature = "audit")]
#[deprecated(note = "checkpoint resumption is unsupported; performs a full audited replay")]
pub fn apply_incremental_with_audit(
    state: &mut State,
    dag: &Dag,
    audit: &mut dyn AuditHook,
) -> (State, [u8; 32]) {
    let (full, digest) = replay_full_with_audit(dag, audit);
    *state = full.clone();
    (full, digest)
}

fn to_hex<T: AsRef<[u8]>>(v: T) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let b = v.as_ref();
    let mut out = String::with_capacity(b.len() * 2);
    for &x in b {
        out.push(HEX[(x >> 4) as usize] as char);
        out.push(HEX[(x & 0x0f) as usize] as char);
    }
    out
}

fn bytes_to_display(v: &[u8]) -> String {
    match std::str::from_utf8(v) {
        Ok(s) => s.to_string(),
        Err(_) => to_hex(v),
    }
}

/// Project the logical value of `<obj>.<field>` for a given subject, applying
/// M9 read-control (role/scope epochs + KeyGrant + AEAD decrypt).
///
/// Inputs:
///   - `dag`: the SAME DAG used for replay.
///   - `state`: the materialized CRDT state from a full replay.
///   - `authority`: the same pinned configuration used for replay.
///   - `subject_pk`: viewer identity.
///   - `key_lookup`: closure providing `(tag, version) -> key_bytes` from the keyring.
///
/// Behaviour:
///   - If the field is MV:
///       * Plaintext winner ⇒ always visible.
///       * EncV1 winner ⇒ visible iff `policy::can_read_tag_version` allows it AND
///         `key_lookup` returns a key and AEAD decryption with header-based AAD succeeds.
///   - If the field is a Set: we currently render a deterministic JSON-ish view and do
///     not apply redaction (M9 does not encrypt sets).
///
/// Returns `Some(string)` if the subject sees a value, or `None` if fully redacted.
pub fn project_field_for_subject<F>(
    dag: &Dag,
    state: &State,
    subject_pk: &PublicKeyBytes,
    key_lookup: F,
    obj: &str,
    field: &str,
    authority: &AuthorityConfig,
) -> Option<String>
where
    F: Fn(&str, u32) -> Option<[u8; 32]>,
{
    // Resolve field first; if it doesn't exist, signal "no value".
    let fields = state.objects.get(obj)?;
    let fv = fields.get(field)?;

    // Experimental read path (outside the security claims). The epochs only
    // gate ENCRYPTED winners: without Grant/Revoke/KeyGrant events no epoch
    // can exist, so skipping the build below changes no result. Plaintext
    // winners in `state` were already gated by the write replay (and its
    // authorization mode) that produced `state`.
    let order = dag.topo_sort();
    let has_policy_like = order.iter().any(|id| {
        let Some(op) = dag.get(id) else {
            return false;
        };
        matches!(
            op.header.payload,
            Payload::Grant { .. } | Payload::Revoke { .. } | Payload::KeyGrant { .. }
        )
    });

    let epoch_index = if has_policy_like {
        // Use in-band TrustView, same as write replay (M10).
        let trust_view = TrustView::build_from_dag(dag, &order, authority);
        policy::build_auth_epochs_with_trustview(dag, &order, &trust_view, authority)
    } else {
        policy::EpochIndex::default()
    };

    // Map each OpId to its topo index so we can feed pos_idx into policy.
    let pos_index: HashMap<OpId, usize> = order
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect();

    match fv {
        FieldValue::MV(mv) => {
            // Candidate plaintext the viewer is allowed to see.
            let mut candidate: Option<String> = None;
            // If we ever see an encrypted winner that the viewer is *not*
            // allowed to read, we treat the whole field as redacted. This
            // prevents falling back to older/plaintext winners once the
            // field has a confidential write the subject cannot decrypt.
            let mut saw_encrypted_denied = bool::default();

            // Iterate winners in deterministic OpId order.
            for (op_id, val) in mv.winners_with_tags() {
                if val.is_empty() {
                    continue;
                }

                // Try encrypted path first.
                if let Ok(enc) = serde_cbor::from_slice::<EncV1>(val) {
                    let Some(pos) = pos_index.get(op_id).copied() else {
                        saw_encrypted_denied = true;
                        continue;
                    };
                    let Some(op) = dag.get(op_id) else {
                        continue;
                    };

                    // Policy gate: role/scope epoch + KeyGrant(epoch) + HLC guards.
                    if !policy::can_read_tag_version(
                        &epoch_index,
                        subject_pk,
                        &enc.tag,
                        enc.key_version,
                        pos,
                        op.hlc(),
                    ) {
                        // Viewer lacks a valid read epoch for this (tag,version).
                        saw_encrypted_denied = true;
                        continue;
                    }

                    // Keyring gate.
                    let Some(key) = key_lookup(&enc.tag, enc.key_version) else {
                        // Key not present locally – treat as denied for this subject.
                        saw_encrypted_denied = true;
                        continue;
                    };

                    let aad = derive_enc_aad(
                        &op.header.author_pk,
                        op.header.hlc.physical_ms,
                        op.header.hlc.logical as u64,
                        &op.header.parents,
                        obj,
                        field,
                    );

                    if let Some(pt) = decrypt_value(&key, &enc, &aad) {
                        candidate = Some(bytes_to_display(&pt));
                        break;
                    } else {
                        // AEAD failure ⇒ treat as denied.
                        saw_encrypted_denied = true;
                        continue;
                    }
                } else {
                    // Plaintext winner.
                    //
                    // If we have ALREADY seen an encrypted winner we couldn't
                    // authorize, we do *not* fall back to a plaintext value:
                    // the field is considered confidential from that point on.
                    if saw_encrypted_denied {
                        continue;
                    }
                    candidate = Some(bytes_to_display(val));
                    break;
                }
            }

            // If we ever saw an encrypted winner we could not authorize, the
            // whole field is treated as redacted for this subject, even if an
            // older/plaintext winner exists.
            if saw_encrypted_denied {
                None
            } else {
                candidate
            }
        }
        FieldValue::Set(set) => {
            // M9 does not encrypt sets. Keep old "deterministic JSON-ish" view.
            let mut elems = Vec::new();
            for (ek, v) in set.iter_present() {
                elems.push(format!(r#"{{"key":"{}","value":"{}"}}"#, ek, to_hex(&v)));
            }
            Some(format!("[{}]", elems.join(",")))
        }
    }
}

/// Strict causal-ancestor check of the CRDT step.
///
/// `a` is a strict ancestor of `b` when a chain of parent links leads from
/// `b` to `a`. Every caller of `replay_order` passes `Dag::topo_sort`, which
/// places each parent before its children, so positions fall strictly along
/// parent links. Every event on a path from `b` to `a` therefore lies between
/// their positions: the search from `b` skips events placed before `a`, and
/// it answers false at once when `a` is not placed before `b`. The relation
/// is the one the unbounded search `dag_is_ancestor` gives (tests only);
/// `tests::ancestor_index_matches_reference` checks this on random DAGs.
///
/// Cost: one check visits at most the events of `b`'s causal past that are
/// placed after `a`, with their parent links. In the worst case this is
/// linear in the history: a value that stays concurrent while many events
/// follow it, such as the last write of a branch that has stopped writing,
/// or a flood of concurrent writes to one field.
struct AncestorIndex {
    /// Parent positions of the event at position `i`:
    /// `parents[starts[i]..starts[i + 1]]`.
    starts: Vec<usize>,
    parents: Vec<usize>,
    /// `seen[i] == round`: position `i` was visited by the current check.
    seen: Vec<u32>,
    round: u32,
    stack: Vec<usize>,
}

impl AncestorIndex {
    fn new(dag: &Dag, order: &[OpId], pos_index: &HashMap<OpId, usize>) -> Self {
        let mut starts = Vec::with_capacity(order.len() + 1);
        let mut parents = Vec::with_capacity(order.len());
        starts.push(0);
        for (pos, id) in order.iter().enumerate() {
            if let Some(op) = dag.get(id) {
                for p in &op.header.parents {
                    if let Some(&pp) = pos_index.get(p) {
                        debug_assert!(pp < pos, "the replay order places parents first");
                        parents.push(pp);
                    }
                }
            }
            starts.push(parents.len());
        }
        Self {
            starts,
            parents,
            seen: vec![0; order.len()],
            round: 0,
            stack: Vec::new(),
        }
    }

    /// True when `a` is a strict causal ancestor of `b`.
    fn is_ancestor(&mut self, pos_index: &HashMap<OpId, usize>, a: &OpId, b: &OpId) -> bool {
        let (Some(&pa), Some(&pb)) = (pos_index.get(a), pos_index.get(b)) else {
            return false;
        };
        if pa >= pb {
            return false;
        }
        if self.round == u32::MAX {
            self.seen.iter_mut().for_each(|s| *s = 0);
            self.round = 0;
        }
        self.round += 1;
        self.stack.clear();
        self.stack.push(pb);
        while let Some(cur) = self.stack.pop() {
            for i in self.starts[cur]..self.starts[cur + 1] {
                let pp = self.parents[i];
                if pp == pa {
                    return true;
                }
                if pp > pa && self.seen[pp] != self.round {
                    self.seen[pp] = self.round;
                    self.stack.push(pp);
                }
            }
        }
        false
    }
}

/// Reference ancestor check (tests only): the unbounded depth-first search
/// over parent links that replay used up to source 27d886aa.
#[cfg(test)]
fn dag_is_ancestor(dag: &Dag, a: &OpId, b: &OpId) -> bool {
    if a == b {
        return false;
    }
    let mut stack = vec![*b];
    let mut seen = HashSet::new();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur) {
            continue;
        }
        if let Some(op) = dag.get(&cur) {
            for p in &op.header.parents {
                if p == a {
                    return true;
                }
                stack.push(*p);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    //! Differential tests of the bounded ancestor check against the
    //! reference search. The random histories follow the generator of
    //! `tests/replay_prop.rs` (`make_random_ops`: random earlier parents,
    //! keys `mv:o:x`, `set+:o:s:e`, `set-:o:s:e`), widened to make concurrency
    //! likely: several authors, up to three parents, events with a bad
    //! signature, and events whose parent never arrives.
    use super::*;
    use crate::crypto::{generate_keypair, vk_to_bytes};
    use crate::hlc::Hlc;
    use crate::op::Op;
    use ed25519_dalek::SigningKey;
    use proptest::prelude::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    fn random_history(seed: u64, n: usize, max_parents: usize) -> Vec<Op> {
        let keys: Vec<(SigningKey, [u8; 32])> = (0..3)
            .map(|_| {
                let (sk, vk) = generate_keypair();
                (sk, vk_to_bytes(&vk))
            })
            .collect();
        let mut rng = StdRng::seed_from_u64(seed);
        let mut ops: Vec<Op> = Vec::with_capacity(n);
        for i in 0..n {
            let (key, value) = match rng.gen_range(0..3u8) {
                0 => ("mv:o:x".to_string(), vec![rng.gen::<u8>()]),
                1 => ("set+:o:s:e".to_string(), vec![rng.gen::<u8>()]),
                _ => ("set-:o:s:e".to_string(), vec![]),
            };
            let mut parents = Vec::new();
            if i > 0 {
                for _ in 0..rng.gen_range(0..=max_parents) {
                    let p = ops[rng.gen_range(0..i)].op_id;
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
            }
            // About one event in twenty waits for a parent that never
            // arrives; it and its descendants stay pending.
            if rng.gen_range(0..20u8) == 0 {
                parents.push([0xEE; 32]);
            }
            let (sk, pk) = &keys[rng.gen_range(0..keys.len())];
            // HLCs are random, so the tie-break order differs from the
            // generation order.
            let hlc = Hlc {
                physical_ms: 100 + rng.gen_range(0..n as u64),
                logical: rng.gen_range(0..3),
                node_id: 1,
            };
            let mut op = Op::new(parents, hlc, *pk, Payload::Data { key, value }, sk);
            // About one event in fifteen carries a bad signature. Replay
            // skips it, but it still links its children to its parents.
            if rng.gen_range(0..15u8) == 0 {
                op.sig[0] ^= 1;
            }
            ops.push(op);
        }
        ops
    }

    fn dag_of(ops: &[Op]) -> Dag {
        let mut dag = Dag::new();
        for op in ops {
            dag.insert(op.clone());
        }
        dag
    }

    /// No regression files: a failing seed is printed, never written into
    /// the source tree.
    fn config(cases: u32) -> ProptestConfig {
        ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(cases) }
    }

    proptest! {
        #![proptest_config(config(192))]

        /// The bounded check and the reference search agree on every ordered
        /// pair of activated events, including each event with itself.
        #[test]
        fn ancestor_index_matches_reference(seed in any::<u64>(), n in 1usize..72, max_parents in 1usize..4) {
            let ops = random_history(seed, n, max_parents);
            let dag = dag_of(&ops);
            let order = dag.topo_sort();
            let pos_index = position_index(&order);
            let mut index = AncestorIndex::new(&dag, &order, &pos_index);
            for a in &order {
                for b in &order {
                    prop_assert_eq!(
                        index.is_ancestor(&pos_index, a, b),
                        dag_is_ancestor(&dag, a, b)
                    );
                }
            }
        }
    }

    proptest! {
        // Each case verifies every signature twice in a debug build.
        #![proptest_config(config(24))]

        /// Full replay gives the same decisions and state digest with either
        /// check. The legacy mode lets every valid write reach the CRDTs; in
        /// the enforced mode a history without grants never calls the check.
        #[test]
        fn replay_matches_reference(seed in any::<u64>(), n in 1usize..120, max_parents in 1usize..4) {
            let ops = random_history(seed, n, max_parents);
            let dag = dag_of(&ops);
            let order = dag.topo_sort();
            let authority = AuthorityConfig::legacy_compat();
            let mut bounded = Vec::new();
            let s1 = replay_order(&dag, &order, &authority, &mut |d: &OpDecision| bounded.push(*d));
            let mut reference = Vec::new();
            let s2 = replay_order_reference(&dag, &order, &authority, &mut |d: &OpDecision| reference.push(*d));
            prop_assert_eq!(&bounded, &reference);
            prop_assert_eq!(s1.digest(), s2.digest());
        }
    }

    /// A value that stays concurrent: one branch writes once, then a long
    /// second branch keeps writing the same field. The early value must stay
    /// a winner, and the bounded check must still find a far ancestor.
    #[test]
    fn long_lived_concurrent_value() {
        let (sk, vk) = generate_keypair();
        let pk = vk_to_bytes(&vk);
        let data = |v: u8| Payload::Data { key: "mv:o:x".into(), value: vec![v] };
        let root = Op::new(vec![], Hlc::new(1, 1), pk, data(0), &sk);
        let early = Op::new(vec![root.op_id], Hlc::new(2, 1), pk, data(1), &sk);
        let mut ops = vec![root.clone(), early.clone()];
        let mut tail = root.op_id;
        for i in 0..200u64 {
            let op = Op::new(vec![tail], Hlc::new(3 + i, 2), pk, data(2), &sk);
            tail = op.op_id;
            ops.push(op);
        }
        let dag = dag_of(&ops);
        let order = dag.topo_sort();
        let pos_index = position_index(&order);
        let mut index = AncestorIndex::new(&dag, &order, &pos_index);
        assert!(index.is_ancestor(&pos_index, &root.op_id, &tail));
        assert!(!index.is_ancestor(&pos_index, &early.op_id, &tail));
        assert!(!index.is_ancestor(&pos_index, &tail, &root.op_id));
        let auth = AuthorityConfig::legacy_compat();
        let s1 = replay_order(&dag, &order, &auth, &mut |_d: &OpDecision| {});
        let s2 = replay_order_reference(&dag, &order, &auth, &mut |_d: &OpDecision| {});
        assert_eq!(s1.digest(), s2.digest());
        let FieldValue::MV(mv) = &s1.objects["o"]["x"] else {
            panic!("o.x is a multi-value register");
        };
        assert_eq!(mv.winner_tags().len(), 2, "the early value stays concurrent");
    }
}
