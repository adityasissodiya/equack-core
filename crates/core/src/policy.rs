//! Policy model and authorization epochs.
//!
//! - Policy events live in the SAME signed DAG as data ops.
//! - Authorization is causal (replay rules v4, "revocation wins"). It
//!   depends on the causal relation of the DAG (parent links) and on the
//!   pinned configuration, never on the canonical position of an event or
//!   on its HLC, except for the credential validity window. Write `a -> b`
//!   if `a` is a strict causal ancestor of `b`.
//! - Gate (default deny): a data op `w` applies iff the author holds an
//!   epoch, opened by an accepted GRANT `g`, such that
//!     1. the epoch's role permits the action,
//!     2. the epoch's tag scope INTERSECTS the resource tags,
//!     3. `g -> w` (a grant counts only for writes made after it was seen),
//!     4. `w -> r` for every REVOKE `r` that wins over the epoch (a
//!        revocation removes every write it had not seen), and
//!     5. the credential window `[nbf, exp)` contains the HLC of `w`.
//! - Role -> permission table is static ("editor"). There is no attribute
//!   engine and no permit/forbid policy language.
//!
//! Control-event authority (see `authority.rs`):
//!   - `Grant` / `KeyGrant` open an epoch only if the signature verifies, the
//!     cited credential verifies, `subject_pk` equals the credential subject,
//!     and the author may grant credentials of the credential's issuer.
//!   - `Revoke` is applied only if the signature verifies and the author holds
//!     the revoke right. An applied `Revoke` `r` wins over every epoch with
//!     the same `(subject, role)` and an intersecting scope whose GRANT `g`
//!     does not causally follow it (`not r -> g`), regardless of which
//!     issuer's credential opened the epoch and of where `r` and `g` sort.
//!     Only a GRANT issued after the REVOKE was seen (`r -> g`) reopens
//!     access; a concurrent GRANT does not.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::metrics::METRICS;
use std::time::Instant;

use crate::authority::AuthorityConfig;
use crate::crypto::PublicKeyBytes;
use crate::dag::Dag;
use crate::hlc::Hlc;
use crate::op::{OpId, Payload};
use crate::status::StatusCache;
use crate::trust::TrustStore;
use crate::trustview::TrustView;
use crate::vc::{verify_vc, verify_vc_with_trustview};

pub type TagSet = BTreeSet<String>;

/// Actions derived from data ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    SetField,
    SetAdd,
    SetRem,
}

// New: explain *why* an op is denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyDetail {
    RevokedCred,
    ExpiredCred,
    OutOfScope,
    GenericDeny, // fallback (e.g. old deny-wins, no VC context)
}

/// Permission entry bound to a role.
#[derive(Debug, Clone)]
pub struct Permission {
    pub action: Action,
    pub required_tags: TagSet,
}

fn empty_tags() -> TagSet {
    TagSet::new()
}

/// Role → permissions table (simple “editor”).
static EDITOR_PERMS: once_cell::sync::Lazy<Vec<Permission>> = once_cell::sync::Lazy::new(|| {
    vec![
        Permission {
            action: Action::SetField,
            required_tags: empty_tags(),
        },
        Permission {
            action: Action::SetAdd,
            required_tags: empty_tags(),
        },
        Permission {
            action: Action::SetRem,
            required_tags: empty_tags(),
        },
    ]
});

fn role_perms(role: &str) -> &'static [Permission] {
    match role {
        "editor" => &EDITOR_PERMS,
        _ => &[],
    }
}

/// Role → readable tags (M9 read-control).
///
/// For now we keep this simple:
/// - "editor" can read all tags we currently use ("hv", "mech")
/// - plus a reserved "confidential" tag that will mark encrypted fields.
static EDITOR_READ_TAGS: once_cell::sync::Lazy<TagSet> = once_cell::sync::Lazy::new(|| {
    let mut t = TagSet::new();
    t.insert("hv".to_string());
    t.insert("mech".to_string());
    t.insert("confidential".to_string());
    t
});

fn role_read_tags(role: &str) -> &'static TagSet {
    match role {
        "editor" => &EDITOR_READ_TAGS,
        _ => {
            // Static empty set for roles with no read privileges.
            static EMPTY: once_cell::sync::Lazy<TagSet> = once_cell::sync::Lazy::new(TagSet::new);
            &EMPTY
        }
    }
}

/// Static resource tags for (obj,field). Keep deterministic.
pub fn tags_for(obj: &str, field: &str) -> TagSet {
    let mut t = TagSet::new();
    match (obj, field) {
        ("o", "x") => {
            t.insert("hv".to_string());
            // M9: treat this field as confidential for experiments.
            t.insert("confidential".to_string());
        }
        ("o", "s") => {
            t.insert("mech".to_string());
        }
        _ => {
            // Fleet-style controller keys used by bench_iot_fleet:
            //   obj = "c<N>" (controller id), field = "param<N>".
            // These resources fall under the maintenance scope ("hv","mech")
            // so engineers granted those scopes can write parameters; revoking
            // those scopes closes the gate.
            let obj_is_controller = obj.starts_with('c')
                && obj.len() > 1
                && obj[1..].chars().all(|c| c.is_ascii_digit());
            let field_is_param = field.starts_with("param")
                && field[5..].chars().all(|c| c.is_ascii_digit());
            if obj_is_controller && field_is_param {
                t.insert("hv".to_string());
                t.insert("mech".to_string());
            }
        }
    }
    t
}

/// Parse Data key into (action, obj, field, elem_opt, resource_tags).
pub fn derive_action_and_tags(
    key: &str,
) -> Option<(Action, String, String, Option<String>, TagSet)> {
    if let Some(rest) = key.strip_prefix("mv:") {
        let mut it = rest.split(':');
        let obj = it.next()?.to_string();
        let field = it.next()?.to_string();
        let tags = tags_for(&obj, &field);
        return Some((Action::SetField, obj, field, None, tags));
    }
    if let Some(rest) = key.strip_prefix("set+:") {
        let mut it = rest.split(':');
        let obj = it.next()?.to_string();
        let field = it.next()?.to_string();
        let elem = it.next()?.to_string();
        let tags = tags_for(&obj, &field);
        return Some((Action::SetAdd, obj, field, Some(elem), tags));
    }
    if let Some(rest) = key.strip_prefix("set-:") {
        let mut it = rest.split(':');
        let obj = it.next()?.to_string();
        let field = it.next()?.to_string();
        let elem = it.next()?.to_string();
        let tags = tags_for(&obj, &field);
        return Some((Action::SetRem, obj, field, Some(elem), tags));
    }
    None
}

/// One write-authorization epoch for (subject, role, scope): opened by an
/// accepted GRANT and limited by the accepted REVOKEs that win over it.
///
/// Positions refer to the order the index was built from; they identify
/// events. Coverage is causal (see the module docs and `EpochIndex::covers`).
#[derive(Debug, Clone)]
pub struct Epoch {
    pub scope: TagSet,
    /// Position of the GRANT that opened the epoch.
    pub grant_pos: usize,
    /// Positions of the accepted REVOKEs that win over this epoch: same
    /// subject and role, intersecting scope, not in the GRANT's causal past.
    pub revoked_by: Vec<usize>,
    pub not_before: Option<Hlc>,
    pub not_after: Option<Hlc>,
}

/// Causal reachability between every event and the accepted GRANTs and
/// REVOKEs, as bit sets per position (one bit per accepted control event).
#[derive(Default)]
struct Reach {
    n: usize,
    grant_slot: HashMap<usize, usize>,
    revoke_slot: HashMap<usize, usize>,
    grant_words: usize,
    revoke_words: usize,
    /// `grants_before[pos * grant_words ..]`: bit j set iff accepted GRANT j
    /// is a strict causal ancestor of the event at `pos`.
    grants_before: Vec<u64>,
    /// `revokes_after[pos * revoke_words ..]`: bit k set iff accepted REVOKE
    /// k is a strict causal descendant of the event at `pos`.
    revokes_after: Vec<u64>,
}

fn bit_is_set(words: &[u64], slot: usize) -> bool {
    words
        .get(slot / 64)
        .map_or(false, |w| (w >> (slot % 64)) & 1 == 1)
}

impl Reach {
    /// `grant -> event`: the GRANT at `grant_pos` is a strict causal ancestor
    /// of the event at `pos`.
    fn grant_precedes(&self, grant_pos: usize, pos: usize) -> bool {
        let Some(&slot) = self.grant_slot.get(&grant_pos) else {
            return false;
        };
        if pos >= self.n {
            return false;
        }
        let row = &self.grants_before[pos * self.grant_words..(pos + 1) * self.grant_words];
        bit_is_set(row, slot)
    }

    /// `event -> revoke`: the event at `pos` is a strict causal ancestor of
    /// the REVOKE at `revoke_pos` (the revoker had seen it).
    fn precedes_revoke(&self, pos: usize, revoke_pos: usize) -> bool {
        let Some(&slot) = self.revoke_slot.get(&revoke_pos) else {
            return false;
        };
        if pos >= self.n {
            return false;
        }
        let row = &self.revokes_after[pos * self.revoke_words..(pos + 1) * self.revoke_words];
        bit_is_set(row, slot)
    }
}

/// Authorization index over one replay order of a DAG.
#[derive(Default)]
pub struct EpochIndex {
    // Write authorization epochs keyed by (subject_pk, role).
    pub(crate) entries: BTreeMap<(PublicKeyBytes, String), Vec<Epoch>>,
    // Read/key epochs keyed by subject only; tag+version inside each entry.
    pub(crate) key_epochs: BTreeMap<PublicKeyBytes, Vec<KeyGrantEpoch>>,
    /// Control events ignored while building this index.
    pub ignored: IgnoredControl,
    reach: Reach,
}

/// One read/key epoch entry for (subject, tag, key_version).
#[derive(Debug, Clone)]
pub struct KeyGrantEpoch {
    pub tag: String,
    pub key_version: u32,
    pub not_before: Option<Hlc>,
    pub not_after: Option<Hlc>,
}

impl EpochIndex {
    fn push_epoch(&mut self, subject: PublicKeyBytes, role: String, e: Epoch) {
        self.entries.entry((subject, role)).or_default().push(e);
    }

    /// True iff the GRANT of `ep` is a strict causal ancestor of the event at
    /// `pos` (rule 3 of the module docs).
    pub fn after_grant(&self, ep: &Epoch, pos: usize) -> bool {
        self.reach.grant_precedes(ep.grant_pos, pos)
    }

    /// True iff some REVOKE that wins over `ep` had not seen the event at
    /// `pos` (rule 4 of the module docs fails).
    pub fn revoked_for(&self, ep: &Epoch, pos: usize) -> bool {
        ep.revoked_by
            .iter()
            .any(|&r| !self.reach.precedes_revoke(pos, r))
    }

    /// Causal coverage of the event at `pos` by `ep` (rules 3 and 4): the
    /// event follows the epoch's GRANT and precedes every REVOKE that wins
    /// over the epoch. Scope, role and validity window are checked by the
    /// callers.
    pub fn covers(&self, ep: &Epoch, pos: usize) -> bool {
        self.after_grant(ep, pos) && !self.revoked_for(ep, pos)
    }

    // If you ever need to inspect entries, use a collected view to avoid lifetime gymnastics.
    #[allow(dead_code)]
    fn entries_for_subject(&self, subject: &PublicKeyBytes) -> Vec<(&String, &Vec<Epoch>)> {
        self.entries
            .iter()
            .filter(|((s, _), _)| s == subject)
            .map(|((_s, r), v)| (r, v))
            .collect()
    }

    fn push_key_epoch(
        &mut self,
        subject: PublicKeyBytes,
        _tag: String,
        _key_version: u32,
        e: KeyGrantEpoch,
    ) {
        let entry = self.key_epochs.entry(subject).or_default();
        // We still push even if multiple epochs exist for the same (tag,version);
        // the HLC guards will pick the live one at query time.
        entry.push(e);
    }

    /// Read-only view of the write-authorization epochs as
    /// `(subject, role, epoch)`, in index order. For diagnostics and
    /// benchmark validation; it does not change how epochs are built or used.
    pub fn write_epochs(&self) -> impl Iterator<Item = (&PublicKeyBytes, &str, &Epoch)> + '_ {
        self.entries
            .iter()
            .flat_map(|((subject, role), eps)| eps.iter().map(move |e| (subject, role.as_str(), e)))
    }

    /// Check whether `subject` has an active KeyGrant epoch for (tag, key_version)
    /// at the given HLC. This is purely time-based in M9; we do not key on topo.
    pub fn subject_has_key_for(
        &self,
        subject: &PublicKeyBytes,
        tag: &str,
        key_version: u32,
        at_hlc: Hlc,
    ) -> bool {
        let Some(v) = self.key_epochs.get(subject) else {
            return false;
        };
        for ep in v {
            if ep.tag != tag || ep.key_version != key_version {
                continue;
            }
            if let Some(nbf) = ep.not_before {
                if at_hlc < nbf {
                    continue;
                }
            }
            if let Some(naf) = ep.not_after {
                if at_hlc >= naf {
                    continue;
                }
            }
            return true;
        }
        false
    }
}

/// Minimal verified VC bundle extracted from a Credential.
#[derive(Debug, Clone)]
struct VerifiedClaims {
    issuer: String,
    subject_pk: PublicKeyBytes,
    role: String,
    scope: TagSet,
    nbf_ms: u64,
    exp_ms: u64,
}

/// Check permission at a given *position* and HLC (default-deny gate).
pub fn is_permitted_at_pos(
    idx: &EpochIndex,
    author: &PublicKeyBytes,
    action: Action,
    resource_tags: &TagSet,
    pos_idx: usize,
    at_hlc: Hlc,
) -> bool {
    for ((subj, role), epochs) in idx.entries.iter() {
        if subj != author {
            continue;
        }
        // Role permits action?
        let mut ok = false;
        for p in role_perms(role) {
            if p.action == action && p.required_tags.is_subset(resource_tags) {
                ok = true;
                break;
            }
        }
        if !ok {
            continue;
        }

        // Epoch covers the event causally, intersects scope and passes the
        // HLC guards of the credential window.
        for ep in epochs {
            if !idx.covers(ep, pos_idx) {
                continue;
            }
            if ep.scope.is_disjoint(resource_tags) {
                continue;
            }
            if let Some(nbf) = ep.not_before {
                if at_hlc < nbf {
                    continue;
                }
            }
            if let Some(naf) = ep.not_after {
                if at_hlc >= naf {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

// Reason-aware wrapper around is_permitted_at_pos.
// Currently just distinguishes "allowed" vs a generic deny; the VC/epoch
// builder can later refine this to RevokedCred / ExpiredCred / OutOfScope.
pub fn is_permitted_at_pos_with_reason(
    idx: &EpochIndex,
    author: &PublicKeyBytes,
    action: Action,
    resource_tags: &TagSet,
    pos_idx: usize,
    at_hlc: Hlc,
) -> Result<(), DenyDetail> {
    // Fast path: allowed under current policy.
    if is_permitted_at_pos(idx, author, action, resource_tags, pos_idx, at_hlc) {
        return Ok(());
    }

    // We only get here if the decision was "deny". Now we try to explain *why*.

    // Reason flags (we'll derive the "strongest" explanation we can).
    let mut revoked_for_resource = false;
    let mut expired_for_resource = false;
    let mut out_of_scope = false;

    for ((subj, role), epochs) in idx.entries.iter() {
        if subj != author {
            continue;
        }

        // Check if this role even allows the action in principle
        // (ignoring resource tags for the moment).
        let mut role_allows_action = false;
        for p in role_perms(role) {
            if p.action == action {
                role_allows_action = true;
                break;
            }
        }
        if !role_allows_action {
            continue;
        }

        for ep in epochs {
            // An epoch whose GRANT the event does not causally follow never
            // covered it; it explains nothing.
            if !idx.after_grant(ep, pos_idx) {
                continue;
            }

            // --- Causal coverage: a winning REVOKE had not seen the event ---
            let revoked = idx.revoked_for(ep, pos_idx);

            // --- Time window (HLC) ---
            let in_time = ep.not_before.map(|nb| at_hlc >= nb).unwrap_or(true)
                && ep.not_after.map(|na| at_hlc < na).unwrap_or(true);

            let after_expiry = ep.not_after.map(|na| at_hlc >= na).unwrap_or(false);

            // --- Scope intersection ---
            let scope_intersects = !ep.scope.is_disjoint(resource_tags);

            // Revoked: an epoch whose scope covered this resource lost the
            // event to a REVOKE that had not seen it.
            if scope_intersects && revoked {
                revoked_for_resource = true;
            }

            // Expired: the epoch still covers the event causally, but the
            // event's HLC is beyond the credential's not_after guard.
            if scope_intersects && !revoked && after_expiry {
                expired_for_resource = true;
            }

            // Out-of-scope: an epoch covers the event causally and in time,
            // but its scope does not intersect the resource tags.
            if !revoked && in_time && !scope_intersects {
                out_of_scope = true;
            }
        }
    }

    // Priority order: revocation > expiry > out-of-scope > generic.
    if revoked_for_resource {
        return Err(DenyDetail::RevokedCred);
    }
    if expired_for_resource {
        return Err(DenyDetail::ExpiredCred);
    }
    if out_of_scope {
        return Err(DenyDetail::OutOfScope);
    }

    // Either:
    //  - no epochs at all for this subject/action, or
    //  - epochs exist but they never meaningfully interacted with this resource.
    // In both cases we fall back to a generic deny.
    Err(DenyDetail::GenericDeny)
}

/// Check whether a subject is allowed to **read** data protected by a given tag
/// and key version at a specific topo position + HLC.
///
/// M9 model sketch:
///   - Role → read-tags mapping is static (`role_read_tags`).
///   - Epochs are still VC-based (`Grant` / `Revoke`) over tag scopes.
///   - Key version is threaded through the API because KeyGrant/KeyRotate
///     semantics will refine this later; for now we ignore `key_version`
///     and rely purely on role + tag-scope epochs.
///
/// This function is intentionally separate from `is_permitted_at_pos`, which
/// governs **write** authorization.
pub fn can_read_tag_version(
    idx: &EpochIndex,
    subject: &PublicKeyBytes,
    tag: &str,
    key_version: u32,
    pos_idx: usize,
    at_hlc: Hlc,
) -> bool {
    // First: role+scope must authorize reading this tag at pos+time.
    // Treat the protected resource as having exactly this tag.
    let mut resource_tags = TagSet::new();
    resource_tags.insert(tag.to_string());

    let mut role_ok = false;

    for ((subj, role), epochs) in idx.entries.iter() {
        if subj != subject {
            continue;
        }

        // Role must allow reading this tag at all.
        if !role_read_tags(role).contains(tag) {
            continue;
        }

        for ep in epochs {
            // Same causal coverage as the write gate, evaluated at the
            // position of the (encrypted) write.
            if !idx.covers(ep, pos_idx) {
                continue;
            }
            if ep.scope.is_disjoint(&resource_tags) {
                continue;
            }
            if let Some(nbf) = ep.not_before {
                if at_hlc < nbf {
                    continue;
                }
            }
            if let Some(naf) = ep.not_after {
                if at_hlc >= naf {
                    continue;
                }
            }
            role_ok = true;
            break;
        }
        if role_ok {
            break;
        }
    }

    if !role_ok {
        return false;
    }

    // Second: subject must have a matching KeyGrant epoch for (tag, key_version).
    if !idx.subject_has_key_for(subject, tag, key_version, at_hlc) {
        return false;
    }

    true
}

/// Counters for control events that replay ignored.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IgnoredControl {
    /// Control events whose signature does not verify.
    pub bad_signature: u64,
    /// Grant/KeyGrant whose author may not grant the credential's issuer.
    pub unauthorized_grant: u64,
    /// Revoke whose author lacks the revoke right.
    pub unauthorized_revoke: u64,
}

/// Shared epoch construction over a verified-credential index.
///
/// Pass 2 of every epoch builder. Applies the pinned control-event authority
/// contract and the causal revocation rule (see module docs):
///   1. collect the accepted GRANTs, REVOKEs and KeyGrants; acceptance
///      depends on signatures, credentials and the configuration, not on
///      positions;
///   2. compute causal reachability between every event and the accepted
///      GRANTs and REVOKEs (one forward and one backward pass over `topo`);
///   3. attach to each epoch the REVOKEs that win over it.
fn build_epochs_from_vc_index(
    dag: &Dag,
    topo: &[OpId],
    vc_index: &BTreeMap<[u8; 32], VerifiedClaims>,
    authority: &AuthorityConfig,
) -> EpochIndex {
    struct AcceptedGrant {
        pos: usize,
        subject: PublicKeyBytes,
        role: String,
        scope: TagSet,
        nbf_ms: u64,
        exp_ms: u64,
    }
    struct AcceptedRevoke {
        pos: usize,
        subject: PublicKeyBytes,
        role: String,
        scope: TagSet,
    }

    let t0 = Instant::now();
    let mut keygrants_seen: u64 = 0;
    let mut ignored = IgnoredControl::default();
    let mut grants: Vec<AcceptedGrant> = Vec::new();
    let mut revokes: Vec<AcceptedRevoke> = Vec::new();

    let mut idx = EpochIndex::default();

    // 1. Accepted control events.
    for (pos, id) in topo.iter().enumerate() {
        let Some(op) = dag.get(id) else {
            continue;
        };
        let is_control = matches!(
            op.header.payload,
            Payload::Grant { .. } | Payload::Revoke { .. } | Payload::KeyGrant { .. }
        );
        if !is_control {
            continue;
        }
        // Author identity must be authenticated before any right is checked.
        if !op.verify() {
            ignored.bad_signature += 1;
            continue;
        }
        let author = &op.header.author_pk;
        match &op.header.payload {
            Payload::Grant {
                subject_pk,
                cred_hash,
            } => {
                let Some(vc) = vc_index.get(cred_hash) else {
                    continue;
                };
                if &vc.subject_pk != subject_pk {
                    continue;
                }
                if !authority.may_grant(author, &vc.issuer) {
                    ignored.unauthorized_grant += 1;
                    continue;
                }
                grants.push(AcceptedGrant {
                    pos,
                    subject: *subject_pk,
                    role: vc.role.clone(),
                    scope: vc.scope.clone(),
                    nbf_ms: vc.nbf_ms,
                    exp_ms: vc.exp_ms,
                });
            }
            Payload::Revoke {
                subject_pk,
                role,
                scope_tags,
                ..
            } => {
                if !authority.may_revoke(author) {
                    ignored.unauthorized_revoke += 1;
                    continue;
                }
                revokes.push(AcceptedRevoke {
                    pos,
                    subject: *subject_pk,
                    role: role.clone(),
                    scope: scope_tags.iter().cloned().collect(),
                });
            }
            Payload::KeyGrant {
                subject_pk,
                tag,
                key_version,
                cred_hash,
            } => {
                let Some(vc) = vc_index.get(cred_hash) else {
                    continue;
                };
                if &vc.subject_pk != subject_pk {
                    continue;
                }
                if !authority.may_grant(author, &vc.issuer) {
                    ignored.unauthorized_grant += 1;
                    continue;
                }
                idx.push_key_epoch(
                    *subject_pk,
                    tag.clone(),
                    *key_version,
                    KeyGrantEpoch {
                        tag: tag.clone(),
                        key_version: *key_version,
                        not_before: Some(Hlc::new(vc.nbf_ms, 0)),
                        not_after: Some(Hlc::new(vc.exp_ms, 0)),
                    },
                );
                keygrants_seen += 1;
            }
            _ => {}
        }
    }

    // 2. Causal reachability.
    let grant_positions: Vec<usize> = grants.iter().map(|g| g.pos).collect();
    let revoke_positions: Vec<usize> = revokes.iter().map(|r| r.pos).collect();
    let (reach, revokes_before_grant) = build_reach(dag, topo, &grant_positions, &revoke_positions);

    // 3. Epochs and the REVOKEs that win over them: same subject and role,
    //    intersecting scope, and not a causal ancestor of the GRANT.
    for g in &grants {
        let before_g = revokes_before_grant.get(&g.pos);
        let revoked_by: Vec<usize> = revokes
            .iter()
            .filter(|r| r.subject == g.subject && r.role == g.role && !r.scope.is_disjoint(&g.scope))
            .filter(|r| {
                let slot = reach.revoke_slot[&r.pos];
                !before_g.map_or(false, |row| bit_is_set(row, slot))
            })
            .map(|r| r.pos)
            .collect();
        idx.push_epoch(
            g.subject,
            g.role.clone(),
            Epoch {
                scope: g.scope.clone(),
                grant_pos: g.pos,
                revoked_by,
                not_before: Some(Hlc::new(g.nbf_ms, 0)),
                not_after: Some(Hlc::new(g.exp_ms, 0)),
            },
        );
    }
    idx.reach = reach;

    METRICS.observe_ms("epoch_build_ms", t0.elapsed().as_millis() as u64);
    if !grants.is_empty() {
        METRICS.inc("epochs_total", grants.len() as u64);
    }
    if !revokes.is_empty() {
        METRICS.inc("revocations_seen", revokes.len() as u64);
    }
    if keygrants_seen > 0 {
        METRICS.inc("keygrants_seen", keygrants_seen);
    }
    let unauthorized = ignored.unauthorized_grant + ignored.unauthorized_revoke;
    if unauthorized > 0 {
        METRICS.inc("control_events_unauthorized", unauthorized);
    }
    if ignored.bad_signature > 0 {
        METRICS.inc("control_events_bad_signature", ignored.bad_signature);
    }
    idx.ignored = ignored;
    idx
}

/// Causal reachability over `topo` between every event and the accepted
/// GRANTs (`grant_pos`) and REVOKEs (`revoke_pos`).
///
/// Returns the reachability index and, for each accepted GRANT position, the
/// set of accepted REVOKEs that are strict causal ancestors of that GRANT.
/// Only parent links to events placed earlier in `topo` are followed (replay
/// skips an event with any other parent as `bad_parent`). Cost: one forward
/// and one backward pass, O(edges * (grants + revokes) / 64) word operations.
fn build_reach(
    dag: &Dag,
    topo: &[OpId],
    grant_pos: &[usize],
    revoke_pos: &[usize],
) -> (Reach, HashMap<usize, Vec<u64>>) {
    let n = topo.len();
    let gw = (grant_pos.len() + 63) / 64;
    let rw = (revoke_pos.len() + 63) / 64;
    let mut reach = Reach {
        n,
        grant_words: gw,
        revoke_words: rw,
        ..Default::default()
    };
    for (slot, &p) in grant_pos.iter().enumerate() {
        reach.grant_slot.insert(p, slot);
    }
    for (slot, &p) in revoke_pos.iter().enumerate() {
        reach.revoke_slot.insert(p, slot);
    }
    let mut revokes_before_grant: HashMap<usize, Vec<u64>> = HashMap::new();
    if n == 0 || (gw == 0 && rw == 0) {
        return (reach, revokes_before_grant);
    }

    let pos_index: HashMap<OpId, usize> = topo.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let parent_pos: Vec<Vec<usize>> = topo
        .iter()
        .enumerate()
        .map(|(pos, id)| {
            dag.get(id)
                .map(|op| {
                    op.header
                        .parents
                        .iter()
                        .filter_map(|p| pos_index.get(p).copied())
                        .filter(|&pp| pp < pos)
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();

    // Forward pass: accepted GRANTs and REVOKEs in each event's causal past.
    let mut grants_before = vec![0u64; n * gw];
    let mut revokes_before = vec![0u64; n * rw];
    for pos in 0..n {
        for &pp in &parent_pos[pos] {
            for w in 0..gw {
                let x = grants_before[pp * gw + w];
                grants_before[pos * gw + w] |= x;
            }
            if let Some(&s) = reach.grant_slot.get(&pp) {
                grants_before[pos * gw + s / 64] |= 1u64 << (s % 64);
            }
            for w in 0..rw {
                let x = revokes_before[pp * rw + w];
                revokes_before[pos * rw + w] |= x;
            }
            if let Some(&s) = reach.revoke_slot.get(&pp) {
                revokes_before[pos * rw + s / 64] |= 1u64 << (s % 64);
            }
        }
        if reach.grant_slot.contains_key(&pos) {
            revokes_before_grant.insert(pos, revokes_before[pos * rw..(pos + 1) * rw].to_vec());
        }
    }

    // Backward pass: accepted REVOKEs in each event's causal future. Every
    // child of an event sorts after it, so its contribution is complete when
    // the event is reached.
    let mut revokes_after = vec![0u64; n * rw];
    if rw > 0 {
        let mut contrib = vec![0u64; rw];
        for pos in (0..n).rev() {
            contrib.copy_from_slice(&revokes_after[pos * rw..(pos + 1) * rw]);
            if let Some(&s) = reach.revoke_slot.get(&pos) {
                contrib[s / 64] |= 1u64 << (s % 64);
            }
            for &pp in &parent_pos[pos] {
                for w in 0..rw {
                    revokes_after[pp * rw + w] |= contrib[w];
                }
            }
        }
    }

    reach.grants_before = grants_before;
    reach.revokes_after = revokes_after;
    (reach, revokes_before_grant)
}

/// Legacy M4 path: issuer keys from the local `trust/issuers.toml` store and
/// status bits from local `trust/status/<list_id>.bin` files (operator-managed,
/// not replicated). GRANT/REVOKE authority uses the same pinned contract as
/// the in-band path.
pub fn build_auth_epochs_with(
    dag: &Dag,
    topo: &[OpId],
    trust: &TrustStore,
    status: &mut StatusCache,
    authority: &AuthorityConfig,
) -> EpochIndex {
    let mut vc_index: BTreeMap<[u8; 32], VerifiedClaims> = BTreeMap::new();
    for id in topo {
        if let Some(op) = dag.get(id) {
            if let Payload::Credential { cred_bytes, .. } = &op.header.payload {
                if let Ok(vc) = verify_vc(cred_bytes, trust, status) {
                    vc_index.insert(
                        vc.cred_hash,
                        VerifiedClaims {
                            issuer: vc.issuer,
                            subject_pk: vc.subject_pk,
                            role: vc.role,
                            scope: vc.scope_tags,
                            nbf_ms: vc.nbf_ms,
                            exp_ms: vc.exp_ms,
                        },
                    );
                }
            }
        }
    }
    build_epochs_from_vc_index(dag, topo, &vc_index, authority)
}

/// Build authorization epochs using the in-band TrustView (replay path).
///
/// - Issuer public keys and status lists come from `TrustView`, which was
///   built with the same `authority` configuration.
/// - Credential signature and status are checked by `verify_vc_with_trustview`.
///   A credential needs no author right: the issuer's signature on the JWT is
///   its evidence. Granting it needs the grant right (see module docs).
pub fn build_auth_epochs_with_trustview(
    dag: &Dag,
    topo: &[OpId],
    trust_view: &TrustView,
    authority: &AuthorityConfig,
) -> EpochIndex {
    let mut vc_index: BTreeMap<[u8; 32], VerifiedClaims> = BTreeMap::new();
    for id in topo {
        if let Some(op) = dag.get(id) {
            if let Payload::Credential { cred_bytes, .. } = &op.header.payload {
                if let Ok(vc) = verify_vc_with_trustview(cred_bytes, trust_view) {
                    vc_index.insert(
                        vc.cred_hash,
                        VerifiedClaims {
                            issuer: vc.issuer,
                            subject_pk: vc.subject_pk,
                            role: vc.role,
                            scope: vc.scope_tags,
                            nbf_ms: vc.nbf_ms,
                            exp_ms: vc.exp_ms,
                        },
                    );
                }
            }
        }
    }
    build_epochs_from_vc_index(dag, topo, &vc_index, authority)
}

// ---------------------------------------------------------------------------
// Tests for deny-detail classification

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(fill: u8) -> PublicKeyBytes {
        [fill; 32]
    }

    fn tagset(tags: &[&str]) -> TagSet {
        let mut t = TagSet::new();
        for s in tags {
            t.insert((*s).to_string());
        }
        t
    }

    /// Reachability of a linear chain of `n` events: position i is a causal
    /// ancestor of position j iff i < j. Accepted GRANTs sit at `grants`,
    /// accepted REVOKEs at `revokes`. On a chain, causal coverage equals the
    /// positional interval [grant, revoke).
    fn chain_reach(n: usize, grants: &[usize], revokes: &[usize]) -> Reach {
        let gw = (grants.len() + 63) / 64;
        let rw = (revokes.len() + 63) / 64;
        let mut r = Reach {
            n,
            grant_words: gw,
            revoke_words: rw,
            ..Default::default()
        };
        for (s, &p) in grants.iter().enumerate() {
            r.grant_slot.insert(p, s);
        }
        for (s, &p) in revokes.iter().enumerate() {
            r.revoke_slot.insert(p, s);
        }
        r.grants_before = vec![0; n * gw];
        r.revokes_after = vec![0; n * rw];
        for pos in 0..n {
            for (s, &g) in grants.iter().enumerate() {
                if g < pos {
                    r.grants_before[pos * gw + s / 64] |= 1u64 << (s % 64);
                }
            }
            for (s, &v) in revokes.iter().enumerate() {
                if pos < v {
                    r.revokes_after[pos * rw + s / 64] |= 1u64 << (s % 64);
                }
            }
        }
        r
    }

    #[test]
    fn write_epochs_lists_every_epoch_read_only() {
        let (a, b) = (pk(1), pk(2));
        let mut idx = EpochIndex::default();
        let ep = |grant: usize, revoked_by: Vec<usize>| Epoch {
            scope: tagset(&["hv"]),
            grant_pos: grant,
            revoked_by,
            not_before: None,
            not_after: None,
        };
        idx.entries
            .insert((a, "editor".to_string()), vec![ep(0, vec![5]), ep(7, vec![])]);
        idx.entries.insert((b, "editor".to_string()), vec![ep(2, vec![])]);

        let seen: Vec<(PublicKeyBytes, String, usize, Vec<usize>)> = idx
            .write_epochs()
            .map(|(s, r, e)| (*s, r.to_string(), e.grant_pos, e.revoked_by.clone()))
            .collect();
        assert_eq!(
            seen,
            vec![
                (a, "editor".to_string(), 0, vec![5]),
                (a, "editor".to_string(), 7, vec![]),
                (b, "editor".to_string(), 2, vec![]),
            ]
        );
        assert!(EpochIndex::default().write_epochs().next().is_none());
    }

    #[test]
    fn deny_reason_revoked() {
        let author = pk(1);
        let mut idx = EpochIndex::default();

        // Chain: GRANT at 0, REVOKE at 5; the write at 6 follows the REVOKE.
        idx.reach = chain_reach(8, &[0], &[5]);
        idx.entries.insert(
            (author, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["hv"]),
                grant_pos: 0,
                revoked_by: vec![5],
                not_before: None,
                not_after: None,
            }],
        );

        let res = is_permitted_at_pos_with_reason(
            &idx,
            &author,
            Action::SetField,
            &tagset(&["hv"]),
            /*pos_idx=*/ 6,
            Hlc::new(0, 0),
        );

        assert_eq!(res, Err(DenyDetail::RevokedCred));
    }

    #[test]
    fn deny_reason_expired() {
        let author = pk(2);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Epoch still covers the topo position but has expired in time.
        idx.entries.insert(
            (author, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["hv"]),
                grant_pos: 0,
                revoked_by: vec![],
                not_before: None,
                not_after: Some(Hlc::new(10, 0)),
            }],
        );

        let res = is_permitted_at_pos_with_reason(
            &idx,
            &author,
            Action::SetField,
            &tagset(&["hv"]),
            /*pos_idx=*/ 1,
            Hlc::new(20, 0),
        );

        assert_eq!(res, Err(DenyDetail::ExpiredCred));
    }

    #[test]
    fn deny_reason_out_of_scope() {
        let author = pk(3);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Epoch is live but scoped to "mech" while resource is "hv".
        idx.entries.insert(
            (author, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["mech"]),
                grant_pos: 0,
                revoked_by: vec![],
                not_before: None,
                not_after: None,
            }],
        );

        let res = is_permitted_at_pos_with_reason(
            &idx,
            &author,
            Action::SetField,
            &tagset(&["hv"]),
            /*pos_idx=*/ 1,
            Hlc::new(0, 0),
        );

        assert_eq!(res, Err(DenyDetail::OutOfScope));
    }

    #[test]
    fn deny_reason_generic_when_no_epochs() {
        let author = pk(4);
        let idx = EpochIndex::default();

        let res = is_permitted_at_pos_with_reason(
            &idx,
            &author,
            Action::SetField,
            &tagset(&["hv"]),
            /*pos_idx=*/ 0,
            Hlc::new(0, 0),
        );

        assert_eq!(res, Err(DenyDetail::GenericDeny));
    }
    
    #[test]
    fn can_read_tag_version_allows_with_epoch_and_key() {
        let subject = pk(10);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Write/read epoch for subject as "editor" scoped to "confidential".
        idx.entries.insert(
            (subject, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["confidential"]),
                grant_pos: 0,
                revoked_by: vec![],
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        // Matching KeyGrant epoch for (tag="confidential", key_version=1).
        idx.key_epochs.insert(
            subject,
            vec![KeyGrantEpoch {
                tag: "confidential".to_string(),
                key_version: 1,
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        let at = Hlc::new(20, 0);
        assert!(
            can_read_tag_version(
                &idx,
                &subject,
                "confidential",
                1,
                /*pos_idx=*/ 1,
                at,
            ),
            "subject with live epoch + matching keygrant must be allowed to read"
        );
    }

    #[test]
    fn can_read_tag_version_denies_without_keygrant() {
        let subject = pk(11);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Epoch grants role/scope, but there is NO KeyGrant entry.
        idx.entries.insert(
            (subject, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["confidential"]),
                grant_pos: 0,
                revoked_by: vec![],
               not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        let at = Hlc::new(20, 0);
        assert!(
            !can_read_tag_version(
                &idx,
                &subject,
                "confidential",
                1,
                /*pos_idx=*/ 1,
                at,
            ),
            "role/scope alone is not enough; missing KeyGrant must deny"
        );
    }

    #[test]
    fn can_read_tag_version_denies_when_role_cannot_read_tag() {
        let subject = pk(12);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Epoch exists but under a role that has no read-tags configured.
        idx.entries.insert(
            (subject, "viewer".to_string()),
            vec![Epoch {
                scope: tagset(&["confidential"]),
                grant_pos: 0,
                revoked_by: vec![],
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        // Even with a KeyGrant, the role itself cannot read "confidential".
        idx.key_epochs.insert(
            subject,
            vec![KeyGrantEpoch {
                tag: "confidential".to_string(),
                key_version: 1,
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        let at = Hlc::new(20, 0);
        assert!(
            !can_read_tag_version(
                &idx,
                &subject,
                "confidential",
                1,
                /*pos_idx=*/ 1,
                at,
            ),
            "KeyGrant must not override role_read_tags; unknown role is denied"
        );
    }

    #[test]
    fn can_read_tag_version_denies_when_scope_disjoint() {
        let subject = pk(13);
        let mut idx = EpochIndex::default();
        idx.reach = chain_reach(8, &[0], &[]);

        // Epoch is live but scoped to "mech" while the protected tag is "confidential".
        idx.entries.insert(
            (subject, "editor".to_string()),
            vec![Epoch {
                scope: tagset(&["mech"]),
                grant_pos: 0,
                revoked_by: vec![],
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        // KeyGrant exists but scope does not intersect the protected tag.
        idx.key_epochs.insert(
            subject,
            vec![KeyGrantEpoch {
                tag: "confidential".to_string(),
                key_version: 1,
                not_before: Some(Hlc::new(10, 0)),
                not_after: Some(Hlc::new(100, 0)),
            }],
        );

        let at = Hlc::new(20, 0);
        assert!(
            !can_read_tag_version(
                &idx,
                &subject,
                "confidential",
                1,
                /*pos_idx=*/ 1,
                at,
            ),
            "scope disjoint from protected tag must deny, even with KeyGrant"
        );
    }
}
