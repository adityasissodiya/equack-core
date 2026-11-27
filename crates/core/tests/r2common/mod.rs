//! Shared builders for the round-2 regression tests (Phase 1 and Phase 2).
//!
//! Identities, credential and event builders follow the conventions of
//! `fgcs_regressions.rs`. Expected decisions in the tests that use these
//! helpers are derived from the documented replay rules, not from observed
//! production output.
#![allow(dead_code)]

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use ecac_core::authority::AuthorityConfig;
use ecac_core::crypto::vk_to_bytes;
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{CredentialFormat, Op, OpId, Payload};
use ecac_core::replay::{replay_decisions, DecisionKind};

pub const NBF: u64 = 1_000;
pub const EXP: u64 = 1_000_000;
pub const APPLY: &str = "APPLY";
pub const SKIP: &str = "SKIP";

// ---------------------------------------------------------------- identities

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
pub fn pk(sk: &SigningKey) -> [u8; 32] {
    vk_to_bytes(&sk.verifying_key())
}
pub fn t(ms: u64, logical: u32, node: u32) -> Hlc {
    Hlc {
        physical_ms: ms,
        logical,
        node_id: node,
    }
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// I1 controls issuer-1, I2 controls issuer-2, U and W are credential
/// subjects (writers), V is an unrelated key with no configured right.
pub struct Ids {
    pub i1: SigningKey,
    pub i2: SigningKey,
    pub u: SigningKey,
    pub w: SigningKey,
    pub v: SigningKey,
}
pub fn ids() -> Ids {
    Ids {
        i1: key(1),
        i2: key(2),
        u: key(10),
        w: key(12),
        v: key(11),
    }
}

/// I1: publishes issuer-1 trust evidence, grants issuer-1 credentials, revokes.
pub fn cfg_i1(ids: &Ids) -> AuthorityConfig {
    AuthorityConfig::empty()
        .with_trust(pk(&ids.i1), "issuer-1")
        .with_grant(pk(&ids.i1), "issuer-1")
        .with_revoke(pk(&ids.i1))
}
/// cfg_i1 plus I2 controlling issuer-2 (trust + grant, no revoke right).
pub fn cfg_i1_i2(ids: &Ids) -> AuthorityConfig {
    cfg_i1(ids)
        .with_trust(pk(&ids.i2), "issuer-2")
        .with_grant(pk(&ids.i2), "issuer-2")
}

// ---------------------------------------------------------------- log builder

#[derive(Default, Clone)]
pub struct Log {
    pub ops: Vec<Op>,
    pub labels: BTreeMap<OpId, String>,
}
impl Log {
    pub fn add(&mut self, label: &str, op: Op) -> OpId {
        let id = op.op_id;
        self.labels.insert(id, label.to_string());
        self.ops.push(op);
        id
    }
    pub fn id(&self, label: &str) -> OpId {
        *self
            .labels
            .iter()
            .find(|(_, l)| l.as_str() == label)
            .unwrap_or_else(|| panic!("no label {label}"))
            .0
    }
    pub fn merged(&self, other: &Log) -> Log {
        let mut m = self.clone();
        for op in &other.ops {
            m.add(&other.labels[&op.op_id], op.clone());
        }
        m
    }
    pub fn dag(&self) -> Dag {
        let mut d = Dag::new();
        for op in &self.ops {
            d.insert(op.clone());
        }
        d
    }
    /// DAG with the ops inserted in the given permutation of `self.ops`.
    pub fn dag_in_order(&self, idx: &[usize]) -> Dag {
        let mut d = Dag::new();
        for &i in idx {
            d.insert(self.ops[i].clone());
        }
        d
    }
}

// ---------------------------------------------------------------- events

#[allow(clippy::too_many_arguments)]
pub fn issuer_key_op_window(
    issuer_id: &str,
    key_id: &str,
    issuer_pub: [u8; 32],
    valid_from_ms: u64,
    valid_until_ms: u64,
    author: &SigningKey,
    at: Hlc,
    parents: Vec<OpId>,
) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::IssuerKey {
            issuer_id: issuer_id.into(),
            key_id: key_id.into(),
            algo: "EdDSA".into(),
            pubkey: issuer_pub.to_vec(),
            valid_from_ms,
            valid_until_ms,
            prev_key_id: None,
        },
        author,
    )
}
pub fn issuer_key_op(issuer_id: &str, key_id: &str, issuer_pub: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    issuer_key_op_window(issuer_id, key_id, issuer_pub, 0, u64::MAX, author, at, parents)
}

/// Compact JWT-VC signed by `signer`.
#[allow(clippy::too_many_arguments)]
pub fn vc_full(
    signer: &SigningKey,
    iss: &str,
    kid: Option<&str>,
    sub: [u8; 32],
    role: &str,
    scope: &[&str],
    jti: &str,
    status: Option<(&str, u64)>,
    nbf: u64,
    exp: u64,
) -> Vec<u8> {
    let header = match kid {
        Some(k) => format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{k}"}}"#),
        None => r#"{"alg":"EdDSA","typ":"JWT"}"#.to_string(),
    };
    let h = URL_SAFE_NO_PAD.encode(header);
    let mut claims = serde_json::json!({
        "sub_pk": hex(&sub), "role": role, "scope": scope,
        "nbf": nbf, "exp": exp, "iss": iss, "jti": jti
    });
    if let Some((list, idx)) = status {
        claims["status"] = serde_json::json!({"id": list, "index": idx});
    }
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let si = format!("{h}.{p}");
    let sig = signer.sign(si.as_bytes());
    format!("{si}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())).into_bytes()
}
#[allow(clippy::too_many_arguments)]
pub fn vc(signer: &SigningKey, iss: &str, kid: Option<&str>, sub: [u8; 32], role: &str, scope: &[&str], jti: &str, status: Option<(&str, u64)>) -> Vec<u8> {
    vc_full(signer, iss, kid, sub, role, scope, jti, status, NBF, EXP)
}
pub fn cred_hash(b: &[u8]) -> [u8; 32] {
    blake3::hash(b).into()
}
pub fn cred_op(bytes: &[u8], jti: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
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
pub fn grant_op(sub: [u8; 32], ch: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::Grant { subject_pk: sub, cred_hash: ch }, author)
}
pub fn revoke_op(sub: [u8; 32], scope: &[&str], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Revoke {
            subject_pk: sub,
            role: "editor".into(),
            scope_tags: scope.iter().map(|s| s.to_string()).collect(),
            at,
        },
        author,
    )
}
pub fn data_op(k: &str, v: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Data {
            key: k.into(),
            value: v.as_bytes().to_vec(),
        },
        author,
    )
}
/// One status-list chunk. `advertised` is the bitset digest the chunk
/// claims for the whole version (SHA-256 over all chunks of that version).
#[allow(clippy::too_many_arguments)]
pub fn status_chunk_op(
    list: &str,
    issuer_id: &str,
    version: u32,
    chunk_index: u32,
    chunk: Vec<u8>,
    advertised: [u8; 32],
    author: &SigningKey,
    at: Hlc,
    parents: Vec<OpId>,
) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::StatusListChunk {
            list_id: list.into(),
            issuer_id: issuer_id.into(),
            version,
            chunk_index,
            bitset_sha256: advertised,
            chunk_bytes: chunk,
        },
        author,
    )
}
/// Single-chunk status-list version whose advertised digest matches the chunk.
#[allow(clippy::too_many_arguments)]
pub fn status_op(list: &str, issuer_id: &str, version: u32, chunk: Vec<u8>, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    let digest = sha256(&[&chunk]);
    status_chunk_op(list, issuer_id, version, 0, chunk, digest, author, at, parents)
}
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
pub fn ikrevoke_op(issuer_id: &str, key_id: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::IssuerKeyRevoke {
            issuer_id: issuer_id.into(),
            key_id: key_id.into(),
            reason: "compromise".into(),
        },
        author,
    )
}

// ---------------------------------------------------------------- decisions

/// Replay `log` under `cfg`; map each decision's label to APPLY, SKIP or
/// INVALID_SIG.
pub fn decide(log: &Log, cfg: &AuthorityConfig) -> BTreeMap<String, &'static str> {
    decide_dag(log, &log.dag(), cfg)
}

/// Same as `decide`, for a DAG built from `log`'s ops in any insertion order.
pub fn decide_dag(log: &Log, dag: &Dag, cfg: &AuthorityConfig) -> BTreeMap<String, &'static str> {
    let (_s, _d, decisions) = replay_decisions(dag, cfg);
    decisions
        .iter()
        .map(|d| {
            let v = match d.kind {
                DecisionKind::Applied => APPLY,
                DecisionKind::SkippedInvalidSig => "INVALID_SIG",
                _ => SKIP,
            };
            (log.labels[&d.op_id].clone(), v)
        })
        .collect()
}

/// Replay `log` under `cfg`; map each decision to its stable label
/// (`authorized`, `deny_wins`, `revoked_cred`, ...).
pub fn decide_labels(log: &Log, cfg: &AuthorityConfig) -> BTreeMap<String, &'static str> {
    let (_s, _d, decisions) = replay_decisions(&log.dag(), cfg);
    decisions
        .iter()
        .map(|d| (log.labels[&d.op_id].clone(), d.kind.label()))
        .collect()
}

/// Canonical replay order as labels.
pub fn order_labels(log: &Log) -> Vec<String> {
    log.dag()
        .topo_sort()
        .iter()
        .filter_map(|id| log.labels.get(id).cloned())
        .collect()
}

/// Deterministic permutations of `0..n` (identity, reverse, and `extra`
/// pseudo-random shuffles from a fixed xorshift seed).
pub fn permutations(n: usize, extra: usize, seed: u64) -> Vec<Vec<usize>> {
    let mut out = vec![(0..n).collect::<Vec<_>>(), (0..n).rev().collect::<Vec<_>>()];
    let mut s = seed | 1;
    for _ in 0..extra {
        let mut v: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let j = (s % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
        out.push(v);
    }
    out
}
