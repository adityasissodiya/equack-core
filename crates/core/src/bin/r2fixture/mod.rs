//! Round-2 policy fixture family (revision plan, Phase 3).
//!
//! One deterministic, parameterized workload with an independent oracle.
//! Every DATA event carries an expected decision derived from the
//! construction rules documented here, not from replay output. Included by
//! `gen_policy_fixture` (writes fixture files), `bench_policy_replay`
//! (loads, validates and times them) and `bench_sync` (partition helpers)
//! via `#[path = "r2fixture/mod.rs"]`.
//!
//! Parties (Ed25519 keys derived from the seed with BLAKE3, see `key_pair`):
//!   vendor      issuer "vendor": publishes its key and status list and
//!               grants its own credentials (trust_for = grant_for = vendor)
//!   contractor  issuer "contractor": publishes its key and status list
//!               (trust_for = contractor); no grant or revoke right
//!   operator    grants vendor and contractor credentials; holds the only
//!               revoke right
//!   S1..S8      credential subjects (writers)
//!
//! Subjects (role editor, credential window [CRED_NBF_MS, CRED_EXP_MS)):
//!
//!   S issuer     scope    granted by  writes             expected decision
//!   1 vendor     hv,mech  vendor      c1.param*, o.x     authorized
//!   2 vendor     hv,mech  vendor      c2.param*, o.s     phase 1 authorized; phase 2 revoked_cred
//!   3 vendor     mech     vendor      c3.param*, o.s     authorized
//!   4 contractor mech     operator    c4.param*, o.s     authorized
//!   5 contractor mech     operator    c5.param*, o.s     deny_wins (both phases)
//!   6 contractor hv       operator    c6.param*, o.x     authorized
//!   7 vendor     mech     vendor      o.x only           out_of_scope
//!   8 vendor     hv,mech  contractor  c8.param*, o.x     deny_wins
//!
//! Why (rules of `semantics.md` §2–3):
//!   - S2: the operator's REVOKE(S2, editor, [hv]) causally follows every
//!     phase-1 write of S2 and precedes every phase-2 write of S2 (causal
//!     edges, both shapes), so the decisions are the same under replay rules
//!     v3 (order) and v4 (revocation wins). It revokes the whole [hv, mech]
//!     epoch, so S2's mech-only o.s writes are denied too (collateral
//!     denial). No re-grant follows.
//!   - S5: contractor status list version 2 marks S5's credential index.
//!     The highest complete version is used for the final snapshot, so the
//!     credential is rejected and its GRANT opens no epoch, also for
//!     phase-1 writes that sort before the status change.
//!   - S7: its epoch scope [mech] does not intersect o.x's tags
//!     {hv, confidential}.
//!   - S8: its credential is valid, but the GRANT is authored by the
//!     contractor key, which has no grant right; no epoch.
//!   - S8 also emits REVOKE(S1, editor, [hv, mech]) without the revoke
//!     right; it is ignored, so S1 remains authorized.
//!
//! Resource tags (`policy::tags_for`): c<k>.param<n> -> {hv, mech};
//! o.x -> {hv, confidential}; o.s -> {mech}.
//!
//! Shapes (same events and authorization pattern; causal edges and HLCs
//! explicit, see `build`):
//!   chain  one sequential chain: setup, phase-1 DATA (round robin S1..S8),
//!          mid controls, phase-2 DATA.
//!   dag8   setup chain, then eight writer branches (one per subject) from
//!          the last setup event; each mid control sits on the branch of
//!          the subject it concerns (S2, S8, S5), between that subject's
//!          phase-1 and phase-2 writes. The revoked subject's writes are
//!          therefore ordered causally relative to the REVOKE, so no
//!          expected decision depends on tie-breaking between concurrent
//!          events. (The concurrent-revocation rule is covered by the
//!          small regressions and by the bench_sync partition scenario.)
//!
//! Kinds:
//!   policy     setup + mid controls (23 control events), enforced mode
//!   all-authorized
//!              the same DATA events and setup, enforced mode, with no
//!              writer left unauthorized (20 control events): S7's scope is
//!              [hv, mech] and the vendor grants S8's credential; no mid
//!              controls (no REVOKE, no status mark). Every subject holds an
//!              accepted GRANT whose credential scope shares a tag with every
//!              field it writes, so every DATA event is authorized
//!   data-only  the same DATA events without control events, explicit
//!              legacy-compat mode (matched DATA-only ablation)
//!   hb-chain   the historical DATA-only baseline of bench_replay (one
//!              author, "mv:o:x"), explicit legacy-compat mode
#![allow(dead_code)]

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use ecac_core::authority::{AuthorityConfig, AuthorizationMode};
use ecac_core::crypto::vk_to_bytes;
use ecac_core::hlc::Hlc;
use ecac_core::op::{CredentialFormat, Op, OpId, Payload};

pub mod files;
use files::{hex, EXPECTED_HEADER, FORMAT};

pub const SUBJECTS: usize = 8;
pub const CRED_NBF_MS: u64 = 2_000;
pub const CRED_EXP_MS: u64 = 1_000_000_000_000;
pub const STATUS_BYTES: usize = 16;
pub const SETUP_MS: u64 = 1_000;
pub const DATA_MS: u64 = 10_000;
pub const VENDOR: &str = "vendor";
pub const CONTRACTOR: &str = "contractor";
pub const VENDOR_LIST: &str = "vendor-status";
pub const CONTRACTOR_LIST: &str = "contractor-status";
pub const KEY_ID: &str = "k1";

// ------------------------------------------------------------------ basics

/// Same derivation as the existing benches: BLAKE3(seed_le || 0^8 || label).
pub fn key_pair(seed: u64, label: &[u8]) -> SigningKey {
    let mut input = [0u8; 16];
    input[..8].copy_from_slice(&seed.to_le_bytes());
    let h = blake3::hash(&[&input, label].concat());
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&h.as_bytes()[..32]);
    SigningKey::from_bytes(&bytes)
}

pub fn pk(sk: &SigningKey) -> [u8; 32] {
    vk_to_bytes(&sk.verifying_key())
}

pub fn hlc(ms: u64, logical: u32, node: u32) -> Hlc {
    Hlc {
        physical_ms: ms,
        logical,
        node_id: node,
    }
}

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex(&h.finalize())
}

// ------------------------------------------------------------------ events

pub fn issuer_key_op(issuer: &str, sk: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(sk),
        Payload::IssuerKey {
            issuer_id: issuer.into(),
            key_id: KEY_ID.into(),
            algo: "EdDSA".into(),
            pubkey: pk(sk).to_vec(),
            prev_key_id: None,
            valid_from_ms: 0,
            valid_until_ms: u64::MAX,
        },
        sk,
    )
}

/// Single-chunk status-list version; the advertised digest matches the chunk.
pub fn status_op(
    issuer: &str,
    list: &str,
    version: u32,
    revoked_indexes: &[u64],
    sk: &SigningKey,
    at: Hlc,
    parents: Vec<OpId>,
) -> Op {
    let mut bits = vec![0u8; STATUS_BYTES];
    for &i in revoked_indexes {
        bits[(i / 8) as usize] |= 1u8 << (i % 8);
    }
    let mut h = Sha256::new();
    h.update(&bits);
    let digest: [u8; 32] = h.finalize().into();
    Op::new(
        parents,
        at,
        pk(sk),
        Payload::StatusListChunk {
            issuer_id: issuer.into(),
            list_id: list.into(),
            version,
            chunk_index: 0,
            bitset_sha256: digest,
            chunk_bytes: bits,
        },
        sk,
    )
}

/// Compact JWT-VC (kid k1) signed by the issuer key.
#[allow(clippy::too_many_arguments)]
pub fn jwt(
    issuer_sk: &SigningKey,
    issuer: &str,
    subject: [u8; 32],
    scope: &[&str],
    jti: &str,
    status: (&str, u64),
    nbf: u64,
    exp: u64,
) -> Vec<u8> {
    let header = format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{KEY_ID}"}}"#);
    let h = URL_SAFE_NO_PAD.encode(header);
    let claims = serde_json::json!({
        "iss": issuer, "jti": jti, "role": "editor", "sub_pk": hex(&subject),
        "nbf": nbf, "exp": exp, "scope": scope,
        "status": {"id": status.0, "index": status.1}
    });
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("json"));
    let si = format!("{h}.{p}");
    let sig = issuer_sk.sign(si.as_bytes());
    format!("{si}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())).into_bytes()
}

pub fn credential_op(bytes: &[u8], jti: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Credential {
            cred_id: jti.into(),
            cred_bytes: bytes.to_vec(),
            format: CredentialFormat::Jwt,
        },
        author,
    )
}

pub fn grant_op(subject: [u8; 32], cred_bytes: &[u8], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Grant {
            subject_pk: subject,
            cred_hash: blake3::hash(cred_bytes).into(),
        },
        author,
    )
}

pub fn revoke_op(subject: [u8; 32], scope: &[&str], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Revoke {
            subject_pk: subject,
            role: "editor".into(),
            scope_tags: scope.iter().map(|s| s.to_string()).collect(),
            at,
        },
        author,
    )
}

pub fn data_op(key: &str, value: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Data {
            key: key.into(),
            value: value.as_bytes().to_vec(),
        },
        author,
    )
}

pub fn payload_type(op: &Op) -> &'static str {
    match &op.header.payload {
        Payload::Data { .. } => "Data",
        Payload::Credential { .. } => "Credential",
        Payload::Grant { .. } => "Grant",
        Payload::Revoke { .. } => "Revoke",
        Payload::KeyGrant { .. } => "KeyGrant",
        Payload::KeyRotate { .. } => "KeyRotate",
        Payload::IssuerKey { .. } => "IssuerKey",
        Payload::IssuerKeyRevoke { .. } => "IssuerKeyRevoke",
        Payload::StatusListChunk { .. } => "StatusListChunk",
        Payload::StatusPointer { .. } => "StatusPointer",
        Payload::_Reserved => "_Reserved",
    }
}

// ------------------------------------------------------------------ family

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Policy,
    AllAuthorized,
    DataOnly,
    HbChain,
}
impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "policy" => Some(Kind::Policy),
            "all-authorized" => Some(Kind::AllAuthorized),
            "data-only" => Some(Kind::DataOnly),
            "hb-chain" => Some(Kind::HbChain),
            _ => None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Kind::Policy => "policy",
            Kind::AllAuthorized => "all-authorized",
            Kind::DataOnly => "data-only",
            Kind::HbChain => "hb-chain",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Chain,
    Dag8,
}
impl Shape {
    pub fn parse(s: &str) -> Option<Shape> {
        match s {
            "chain" => Some(Shape::Chain),
            "dag8" => Some(Shape::Dag8),
            _ => None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Shape::Chain => "chain",
            Shape::Dag8 => "dag8",
        }
    }
}

/// Expected decision class of one DATA event (a `DecisionKind::label`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Expect {
    Authorized,
    RevokedCred,
    OutOfScope,
    DenyWins,
}
impl Expect {
    pub fn label(&self) -> &'static str {
        match self {
            Expect::Authorized => "authorized",
            Expect::RevokedCred => "revoked_cred",
            Expect::OutOfScope => "out_of_scope",
            Expect::DenyWins => "deny_wins",
        }
    }
}

pub struct Parties {
    pub vendor: SigningKey,
    pub contractor: SigningKey,
    pub operator: SigningKey,
    /// subjects[k-1] is S<k>.
    pub subjects: Vec<SigningKey>,
}

pub fn parties(seed: u64) -> Parties {
    Parties {
        vendor: key_pair(seed, b"r2/vendor"),
        contractor: key_pair(seed, b"r2/contractor"),
        operator: key_pair(seed, b"r2/operator"),
        subjects: (1..=SUBJECTS)
            .map(|k| key_pair(seed, format!("r2/subject/{k}").as_bytes()))
            .collect(),
    }
}

/// Pinned configuration of the policy fixture (see module docs).
pub fn policy_authority(p: &Parties) -> AuthorityConfig {
    AuthorityConfig::empty()
        .with_trust(pk(&p.vendor), VENDOR)
        .with_grant(pk(&p.vendor), VENDOR)
        .with_trust(pk(&p.contractor), CONTRACTOR)
        .with_grant(pk(&p.operator), VENDOR)
        .with_grant(pk(&p.operator), CONTRACTOR)
        .with_revoke(pk(&p.operator))
}

struct SubjectSpec {
    issuer: &'static str,
    scope: &'static [&'static str],
    /// 0 = vendor, 1 = contractor, 2 = operator
    granter: u8,
    status_index: u64,
}

fn spec(k: usize) -> SubjectSpec {
    match k {
        1 => SubjectSpec { issuer: VENDOR, scope: &["hv", "mech"], granter: 0, status_index: 1 },
        2 => SubjectSpec { issuer: VENDOR, scope: &["hv", "mech"], granter: 0, status_index: 2 },
        3 => SubjectSpec { issuer: VENDOR, scope: &["mech"], granter: 0, status_index: 3 },
        4 => SubjectSpec { issuer: CONTRACTOR, scope: &["mech"], granter: 2, status_index: 1 },
        5 => SubjectSpec { issuer: CONTRACTOR, scope: &["mech"], granter: 2, status_index: 2 },
        6 => SubjectSpec { issuer: CONTRACTOR, scope: &["hv"], granter: 2, status_index: 3 },
        7 => SubjectSpec { issuer: VENDOR, scope: &["mech"], granter: 0, status_index: 4 },
        8 => SubjectSpec { issuer: VENDOR, scope: &["hv", "mech"], granter: 1, status_index: 5 },
        _ => unreachable!("subject {k}"),
    }
}

/// Subject `k`'s credential and granter in `kind`. The all-authorized kind
/// differs from the policy kind in two subjects only: S7's scope [hv, mech]
/// shares hv with o.x, and the vendor, which may grant its own credentials,
/// grants S8's.
fn spec_for(kind: Kind, k: usize) -> SubjectSpec {
    let s = spec(k);
    match (kind, k) {
        (Kind::AllAuthorized, 7) => SubjectSpec { scope: &["hv", "mech"], ..s },
        (Kind::AllAuthorized, 8) => SubjectSpec { granter: 0, ..s },
        _ => s,
    }
}

/// Key written by subject `k` in its `j`-th write (0-based over both phases).
pub fn data_key(kind: Kind, k: usize, j: usize) -> String {
    if kind == Kind::HbChain {
        return "mv:o:x".into();
    }
    if k == 7 {
        return "mv:o:x".into();
    }
    if j % 4 == 3 {
        match k {
            1 | 6 | 8 => "mv:o:x".into(),
            _ => format!("set+:o:s:s{k}-{j}"),
        }
    } else {
        format!("mv:c{k}:param{}", j % 4)
    }
}

/// Expected decision of subject `k`'s write in `phase` (1 or 2) for the
/// policy kind under enforced mode. The all-authorized kind (enforced mode)
/// and the data-only and hb-chain kinds (explicit legacy mode) expect
/// `Authorized` for every event.
pub fn expect(kind: Kind, k: usize, phase: u8) -> Expect {
    if kind != Kind::Policy {
        return Expect::Authorized;
    }
    match (k, phase) {
        (1, _) | (3, _) | (4, _) | (6, _) => Expect::Authorized,
        (2, 1) => Expect::Authorized,
        (2, _) => Expect::RevokedCred,
        (5, _) => Expect::DenyWins,
        (7, _) => Expect::OutOfScope,
        (8, _) => Expect::DenyWins,
        _ => unreachable!(),
    }
}

/// One DATA event's oracle entry.
#[derive(Clone, Debug)]
pub struct Expected {
    pub op_id: OpId,
    pub expect: Expect,
    pub subject: usize,
    pub phase: u8,
}

pub struct Fixture {
    pub kind: Kind,
    pub shape: Shape,
    pub seed: u64,
    pub data_events: usize,
    pub ops: Vec<Op>,
    pub expected: Vec<Expected>,
    pub authority: AuthorityConfig,
    /// Status-list versions the final TrustView must expose.
    pub expected_status_versions: BTreeMap<String, u32>,
    /// Control events that replay must ignore (policy kind).
    pub expected_unauthorized_grants: u64,
    pub expected_unauthorized_revokes: u64,
    /// Subject public keys, S1..S8 (policy, all-authorized and data-only kinds).
    pub subject_pks: Vec<[u8; 32]>,
    /// Expected write epochs per subject for role editor (policy and
    /// all-authorized kinds):
    /// "open", "closed" (by the REVOKE) or "none".
    pub expected_epochs: BTreeMap<String, &'static str>,
}

/// Expected write epoch of subject `k` in the policy kind (see module docs);
/// every epoch of the all-authorized kind is "open".
pub fn expected_epoch(k: usize) -> &'static str {
    match k {
        2 => "closed",
        5 | 8 => "none",
        _ => "open",
    }
}

/// Build one fixture. `data_events` must be a positive multiple of 16 for
/// the policy, all-authorized and data-only kinds (8 subjects x 2 phases).
pub fn build(kind: Kind, shape: Shape, seed: u64, data_events: usize) -> Result<Fixture, String> {
    if kind == Kind::HbChain {
        if shape != Shape::Chain {
            return Err("hb-chain has only the chain shape".into());
        }
        return Ok(build_hb_chain(seed, data_events));
    }
    if data_events == 0 || data_events % (2 * SUBJECTS) != 0 {
        return Err(format!("data_events must be a positive multiple of {}", 2 * SUBJECTS));
    }
    let m = data_events / (2 * SUBJECTS); // writes per subject per phase
    let p = parties(seed);
    let policy = kind == Kind::Policy;
    // Setup chain and enforced mode: the policy and all-authorized kinds.
    let enforced = matches!(kind, Kind::Policy | Kind::AllAuthorized);
    let mut ops: Vec<Op> = Vec::new();
    let mut expected: Vec<Expected> = Vec::new();

    // ---- setup chain (policy and all-authorized kinds): event n has HLC
    // (SETUP_MS + n, 0, 0) and the previous setup event as its only parent.
    let mut setup_tail: Option<OpId> = None;
    if enforced {
        let mut chain: Vec<Op> = Vec::new();
        let next_hlc = |chain: &Vec<Op>| hlc(SETUP_MS + chain.len() as u64, 0, 0);
        let parents = |chain: &Vec<Op>| chain.last().map(|o| vec![o.op_id]).unwrap_or_default();

        let op = issuer_key_op(VENDOR, &p.vendor, next_hlc(&chain), parents(&chain));
        chain.push(op);
        let op = issuer_key_op(CONTRACTOR, &p.contractor, next_hlc(&chain), parents(&chain));
        chain.push(op);
        let op = status_op(VENDOR, VENDOR_LIST, 1, &[], &p.vendor, next_hlc(&chain), parents(&chain));
        chain.push(op);
        let op = status_op(CONTRACTOR, CONTRACTOR_LIST, 1, &[], &p.contractor, next_hlc(&chain), parents(&chain));
        chain.push(op);
        let mut creds: Vec<Vec<u8>> = Vec::new();
        for k in 1..=SUBJECTS {
            let s = spec_for(kind, k);
            let (issuer_sk, list) = if s.issuer == VENDOR {
                (&p.vendor, VENDOR_LIST)
            } else {
                (&p.contractor, CONTRACTOR_LIST)
            };
            let jti = format!("r2-cred-s{k}");
            let bytes = jwt(
                issuer_sk,
                s.issuer,
                pk(&p.subjects[k - 1]),
                s.scope,
                &jti,
                (list, s.status_index),
                CRED_NBF_MS,
                CRED_EXP_MS,
            );
            let op = credential_op(&bytes, &jti, issuer_sk, next_hlc(&chain), parents(&chain));
            chain.push(op);
            creds.push(bytes);
        }
        for k in 1..=SUBJECTS {
            let granter = match spec_for(kind, k).granter {
                0 => &p.vendor,
                1 => &p.contractor,
                _ => &p.operator,
            };
            let op = grant_op(pk(&p.subjects[k - 1]), &creds[k - 1], granter, next_hlc(&chain), parents(&chain));
            chain.push(op);
        }
        setup_tail = chain.last().map(|o| o.op_id);
        ops.extend(chain);
    }

    // ---- mid controls (policy kind): the control event placed between
    // subject k's phase-1 and phase-2 writes, or None.
    let mid_for = |k: usize, at: Hlc, parent: Vec<OpId>| -> Option<Op> {
        if !policy {
            return None;
        }
        match k {
            2 => Some(revoke_op(pk(&p.subjects[1]), &["hv"], &p.operator, at, parent)),
            8 => Some(revoke_op(pk(&p.subjects[0]), &["hv", "mech"], &p.subjects[7], at, parent)),
            5 => Some(status_op(CONTRACTOR, CONTRACTOR_LIST, 2, &[spec(5).status_index], &p.contractor, at, parent)),
            _ => None,
        }
    };

    match shape {
        Shape::Chain => {
            // DATA g (0-based, round robin S1..S8): HLC (DATA_MS + g [+3 in phase 2], 0, k).
            let mut tail: Option<OpId> = setup_tail;
            let mut j_of = vec![0usize; SUBJECTS + 1];
            let half = data_events / 2;
            for g in 0..data_events {
                if g == half {
                    // Mid controls in the order S2's REVOKE, S8's REVOKE, status v2.
                    for (n, k) in [2usize, 8, 5].iter().enumerate() {
                        if let Some(op) = mid_for(*k, hlc(DATA_MS + half as u64 + n as u64, 0, 0), tail.iter().copied().collect()) {
                            tail = Some(op.op_id);
                            ops.push(op);
                        }
                    }
                }
                let k = g % SUBJECTS + 1;
                let j = j_of[k];
                j_of[k] += 1;
                let phase = if g < half { 1 } else { 2 };
                let ms = DATA_MS + g as u64 + if phase == 2 { 3 } else { 0 };
                let op = data_op(
                    &data_key(kind, k, j),
                    &format!("s{k}-{j}"),
                    &p.subjects[k - 1],
                    hlc(ms, 0, k as u32),
                    tail.iter().copied().collect(),
                );
                tail = Some(op.op_id);
                expected.push(Expected { op_id: op.op_id, expect: expect(kind, k, phase), subject: k, phase });
                ops.push(op);
            }
        }
        Shape::Dag8 => {
            // Branch k: S_k's writes j = 0..2m-1, HLC (DATA_MS + 8j + (k-1), 0, k).
            // Mid control of branch k between j = m-1 and j = m: HLC of
            // write m-1 with logical 1, node 0.
            for k in 1..=SUBJECTS {
                let mut tail: Option<OpId> = setup_tail;
                for j in 0..2 * m {
                    let phase = if j < m { 1 } else { 2 };
                    let ms = DATA_MS + 8 * j as u64 + (k as u64 - 1);
                    let op = data_op(
                        &data_key(kind, k, j),
                        &format!("s{k}-{j}"),
                        &p.subjects[k - 1],
                        hlc(ms, 0, k as u32),
                        tail.iter().copied().collect(),
                    );
                    tail = Some(op.op_id);
                    expected.push(Expected { op_id: op.op_id, expect: expect(kind, k, phase), subject: k, phase });
                    ops.push(op);
                    if j == m - 1 {
                        if let Some(c) = mid_for(k, hlc(ms, 1, 0), tail.iter().copied().collect()) {
                            tail = Some(c.op_id);
                            ops.push(c);
                        }
                    }
                }
            }
        }
    }

    let subject_pks: Vec<[u8; 32]> = p.subjects.iter().map(pk).collect();
    let mut expected_epochs = BTreeMap::new();
    if enforced {
        for k in 1..=SUBJECTS {
            expected_epochs.insert(format!("S{k}"), if policy { expected_epoch(k) } else { "open" });
        }
    }
    let mut expected_status_versions = BTreeMap::new();
    let authority = if enforced {
        expected_status_versions.insert(format!("{VENDOR}/{VENDOR_LIST}"), 1);
        expected_status_versions.insert(format!("{CONTRACTOR}/{CONTRACTOR_LIST}"), if policy { 2 } else { 1 });
        policy_authority(&p)
    } else {
        AuthorityConfig::legacy_compat()
    };
    Ok(Fixture {
        kind,
        shape,
        seed,
        data_events,
        ops,
        expected,
        authority,
        expected_status_versions,
        expected_unauthorized_grants: if policy { 1 } else { 0 },
        expected_unauthorized_revokes: if policy { 1 } else { 0 },
        subject_pks,
        expected_epochs,
    })
}

/// The historical DATA-only baseline of `bench_replay` (identical events:
/// key_pair(seed, "hb"), HLC (1000 + i, 0, i + 1), key "mv:o:x", value "v<i>").
fn build_hb_chain(seed: u64, n: usize) -> Fixture {
    let sk = key_pair(seed, b"hb");
    let author = pk(&sk);
    let mut ops = Vec::with_capacity(n);
    let mut expected = Vec::with_capacity(n);
    let mut parents: Vec<OpId> = vec![];
    let mut node = 1u32;
    for i in 0..n {
        let op = Op::new(
            parents.clone(),
            hlc(1_000 + i as u64, 0, node),
            author,
            Payload::Data {
                key: "mv:o:x".to_string(),
                value: format!("v{i}").into_bytes(),
            },
            &sk,
        );
        parents = vec![op.op_id];
        node = node.saturating_add(1);
        expected.push(Expected { op_id: op.op_id, expect: Expect::Authorized, subject: 0, phase: 1 });
        ops.push(op);
    }
    Fixture {
        kind: Kind::HbChain,
        shape: Shape::Chain,
        seed,
        data_events: n,
        ops,
        expected,
        authority: AuthorityConfig::legacy_compat(),
        expected_status_versions: BTreeMap::new(),
        expected_unauthorized_grants: 0,
        expected_unauthorized_revokes: 0,
        subject_pks: vec![author],
        expected_epochs: BTreeMap::new(),
    }
}

pub fn expected_mode(kind: Kind) -> AuthorizationMode {
    match kind {
        Kind::Policy | Kind::AllAuthorized => AuthorizationMode::Enforced,
        _ => AuthorizationMode::LegacyCompat,
    }
}

// ------------------------------------------------------------------ files

/// expected.tsv: header comments, then one line per DATA event in
/// generation order: op_id_hex, expected label, subject, phase.
pub fn expected_tsv(f: &Fixture) -> String {
    let mut s = String::new();
    s.push_str(&format!("# {FORMAT}\n"));
    s.push_str(&format!(
        "# kind={} shape={} seed={} data_events={}\n",
        f.kind.label(),
        f.shape.label(),
        f.seed,
        f.data_events
    ));
    s.push_str(EXPECTED_HEADER);
    s.push('\n');
    for e in &f.expected {
        s.push_str(&format!("{}\t{}\t{}\t{}\n", hex(&e.op_id), e.expect.label(), e.subject, e.phase));
    }
    s
}

/// Counts of emitted events by payload type.
pub fn events_by_type(ops: &[Op]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for op in ops {
        *m.entry(payload_type(op)).or_insert(0) += 1;
    }
    m
}

/// Expected counts by decision label.
pub fn expected_counts(f: &Fixture) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for e in &f.expected {
        *m.entry(e.expect.label()).or_insert(0) += 1;
    }
    m
}
