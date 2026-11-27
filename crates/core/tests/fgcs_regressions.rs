//! Regression tests for the FGCS revision (traces from the audit harness).
//!
//! Every expected decision below follows the PRESERVED policy, not the
//! observed output:
//!
//! - Order: Algorithm 1 (parents first; ties by `(HLC, op_id)`). Since
//!   replay rules v4 the order no longer decides authorization.
//! - Epochs (rules v4, "revocation wins"): a GRANT covers only writes that
//!   causally follow it; an authorized REVOKE wins over every matching epoch
//!   whose GRANT does not causally follow it and removes every write outside
//!   its causal past. Until v3, epochs opened and closed at replay positions
//!   (T1 and T2 below record both outcomes).
//! - Authority: a control event counts only if its signature verifies and
//!   its author holds the right in the pinned `AuthorityConfig`.
//! - Revoke target rule (unchanged): an authorized REVOKE acts on every
//!   epoch with the same `(subject, role)` and an intersecting tag scope,
//!   whichever issuer's credential opened it, and on the WHOLE epoch.
//! - TrustView timing (unchanged): built once from the complete event set
//!   (final snapshot); issuer keys are selected by the credential's `nbf`
//!   (producer-supplied HLC time); status lists are keyed by
//!   `(issuer_id, list_id)`.
//! - Reconciliation: full replay from the initial state.
//!
//! Identities: I1 controls issuer-1, I2 controls issuer-2, U is the
//! credential subject, V is an unrelated key with no rights.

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
use ecac_core::replay::{self, replay_decisions, DecisionKind};
use ecac_core::state::State;
use ecac_core::trustview::TrustView;

const NBF: u64 = 1_000;
const EXP: u64 = 1_000_000;
const APPLY: &str = "APPLY";
const SKIP: &str = "SKIP";

// ---------------------------------------------------------------- identities

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(sk: &SigningKey) -> [u8; 32] {
    vk_to_bytes(&sk.verifying_key())
}
fn t(ms: u64, logical: u32, node: u32) -> Hlc {
    Hlc {
        physical_ms: ms,
        logical,
        node_id: node,
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Ids {
    i1: SigningKey,
    i2: SigningKey,
    u: SigningKey,
    v: SigningKey,
}
fn ids() -> Ids {
    Ids {
        i1: key(1),
        i2: key(2),
        u: key(10),
        v: key(11),
    }
}

/// I1: publishes issuer-1 trust evidence, grants issuer-1 credentials, revokes.
fn cfg_i1(ids: &Ids) -> AuthorityConfig {
    AuthorityConfig::empty()
        .with_trust(pk(&ids.i1), "issuer-1")
        .with_grant(pk(&ids.i1), "issuer-1")
        .with_revoke(pk(&ids.i1))
}
/// cfg_i1 plus I2 controlling issuer-2 (trust + grant, NO revoke right).
fn cfg_i1_i2(ids: &Ids) -> AuthorityConfig {
    cfg_i1(ids)
        .with_trust(pk(&ids.i2), "issuer-2")
        .with_grant(pk(&ids.i2), "issuer-2")
}

// ---------------------------------------------------------------- log builder

#[derive(Default, Clone)]
struct Log {
    ops: Vec<Op>,
    labels: BTreeMap<OpId, String>,
}
impl Log {
    fn add(&mut self, label: &str, op: Op) -> OpId {
        let id = op.op_id;
        self.labels.insert(id, label.to_string());
        self.ops.push(op);
        id
    }
    fn id(&self, label: &str) -> OpId {
        *self
            .labels
            .iter()
            .find(|(_, l)| l.as_str() == label)
            .unwrap_or_else(|| panic!("no label {label}"))
            .0
    }
    fn merged(&self, other: &Log) -> Log {
        let mut m = self.clone();
        for op in &other.ops {
            m.add(&other.labels[&op.op_id], op.clone());
        }
        m
    }
    fn dag(&self) -> Dag {
        let mut d = Dag::new();
        for op in &self.ops {
            d.insert(op.clone());
        }
        d
    }
}

fn issuer_key_op(issuer_id: &str, key_id: &str, issuer_pub: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::IssuerKey {
            issuer_id: issuer_id.into(),
            key_id: key_id.into(),
            algo: "EdDSA".into(),
            pubkey: issuer_pub.to_vec(),
            valid_from_ms: 0,
            valid_until_ms: u64::MAX,
            prev_key_id: None,
        },
        author,
    )
}
#[allow(clippy::too_many_arguments)]
fn vc(signer: &SigningKey, iss: &str, kid: Option<&str>, sub: [u8; 32], role: &str, scope: &[&str], jti: &str, status: Option<(&str, u64)>) -> Vec<u8> {
    let header = match kid {
        Some(k) => format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{k}"}}"#),
        None => r#"{"alg":"EdDSA","typ":"JWT"}"#.to_string(),
    };
    let h = URL_SAFE_NO_PAD.encode(header);
    let mut claims = serde_json::json!({
        "sub_pk": hex(&sub), "role": role, "scope": scope,
        "nbf": NBF, "exp": EXP, "iss": iss, "jti": jti
    });
    if let Some((list, idx)) = status {
        claims["status"] = serde_json::json!({"id": list, "index": idx});
    }
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let si = format!("{h}.{p}");
    let sig = signer.sign(si.as_bytes());
    format!("{si}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())).into_bytes()
}
fn cred_hash(b: &[u8]) -> [u8; 32] {
    blake3::hash(b).into()
}
fn cred_op(bytes: &[u8], jti: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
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
fn grant_op(sub: [u8; 32], ch: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::Grant { subject_pk: sub, cred_hash: ch }, author)
}
fn revoke_payload(sub: [u8; 32], scope: &[&str], at: Hlc) -> Payload {
    Payload::Revoke {
        subject_pk: sub,
        role: "editor".into(),
        scope_tags: scope.iter().map(|s| s.to_string()).collect(),
        at,
    }
}
fn revoke_op(sub: [u8; 32], scope: &[&str], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), revoke_payload(sub, scope, at), author)
}
fn data_op(k: &str, v: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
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
#[allow(clippy::too_many_arguments)]
fn status_op(list: &str, issuer_id: &str, version: u32, chunk: Vec<u8>, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    let digest: [u8; 32] = Sha256::digest(&chunk).into();
    Op::new(
        parents,
        at,
        pk(author),
        Payload::StatusListChunk {
            list_id: list.into(),
            issuer_id: issuer_id.into(),
            version,
            chunk_index: 0,
            bitset_sha256: digest,
            chunk_bytes: chunk,
        },
        author,
    )
}
fn ikrevoke_op(issuer_id: &str, key_id: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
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

/// IK1 (issuer-1 key by I1) -> C1 (issuer-1 credential for U, role editor,
/// scope [hv]) -> optional G0 (grant by I1).
fn base(ids: &Ids, with_grant: bool, status: Option<(&str, u64)>) -> (Log, [u8; 32]) {
    let mut l = Log::default();
    let ik = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
    let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", status);
    let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![ik]));
    if with_grant {
        l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
    }
    (l, cred_hash(&c1b))
}

// ---------------------------------------------------------------- decisions

/// Replay `log` under `cfg`; map each DATA label to "APPLY" or "SKIP", and
/// any op with an invalid signature to "INVALID_SIG".
fn decide(log: &Log, cfg: &AuthorityConfig) -> BTreeMap<String, &'static str> {
    let dag = log.dag();
    let (_s, _d, decisions) = replay_decisions(&dag, cfg);
    let out: BTreeMap<String, &'static str> = decisions
        .iter()
        .map(|d| {
            let v = match d.kind {
                DecisionKind::Applied => APPLY,
                DecisionKind::SkippedInvalidSig => "INVALID_SIG",
                _ => SKIP,
            };
            (log.labels[&d.op_id].clone(), v)
        })
        .collect();
    // Evidence trace (visible with --nocapture): canonical order and decisions.
    let order: Vec<&str> = dag
        .topo_sort()
        .iter()
        .filter_map(|id| log.labels.get(id).map(|l| l.as_str()))
        .collect();
    let shown: Vec<String> = out.iter().map(|(k, v)| format!("{k}={v}")).collect();
    println!(
        "TRACE [{}] order: {} | {}",
        std::thread::current().name().unwrap_or("?"),
        order.join(" "),
        shown.join(" ")
    );
    out
}

/// Algorithm 1 tie-break key for two concurrent ops.
fn sorts_first(a: &Op, b: &Op) -> bool {
    (a.header.hlc, a.op_id) < (b.header.hlc, b.op_id)
}

fn position(log: &Log, label: &str) -> usize {
    let id = log.id(label);
    log.dag().topo_sort().iter().position(|x| *x == id).unwrap()
}

// ======================================================================
// T1: concurrent GRANT || REVOKE (revocation wins, rules v4)
// ======================================================================

#[test]
fn t1_concurrent_grant_revoke_revocation_wins() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let mut seen_g_first = [false, false];
    for (name, tg, tr) in [
        ("A1", t(2000, 0, 1), t(2100, 0, 1)),
        ("A2", t(2100, 0, 1), t(2000, 0, 1)),
        ("A3", t(2000, 0, 1), t(2000, 0, 1)),
    ] {
        let (mut l, ch) = base(&ids, false, None);
        let c1 = l.id("C1");
        let gop = grant_op(pk(&ids.u), ch, &ids.i1, tg, vec![c1]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![c1]);
        let g_first = sorts_first(&gop, &rop);
        seen_g_first[g_first as usize] = true;
        let g = l.add("G", gop);
        let r = l.add("R", rop);
        l.add("D", data_op("mv:o:x", "D", &ids.u, t(3000, 0, 2), vec![g, r]));
        assert_eq!(position(&l, "G") < position(&l, "R"), g_first, "{name}: Algorithm 1 order");
        let d = decide(&l, &cfg);
        // R wins over G in both orders: G did not see R (concurrent), and D
        // follows R, so R had not seen D. Before rules v4 the order decided
        // (G first: SKIP; R first: APPLY).
        assert_eq!(d["D"], SKIP, "{name}");
    }
    assert!(seen_g_first[0] && seen_g_first[1], "both orders exercised");

    // With a prior epoch (G0) and an accepted write W0, then G1 || R.
    for (name, tg, tr) in [("A4", t(2000, 0, 1), t(2100, 0, 1)), ("A5", t(2100, 0, 1), t(2000, 0, 1))] {
        let (mut l, ch) = base(&ids, true, None);
        let g0 = l.id("G0");
        let w0 = l.add("W0", data_op("mv:o:x", "W0", &ids.u, t(1500, 0, 2), vec![g0]));
        let gop = grant_op(pk(&ids.u), ch, &ids.i1, tg, vec![w0]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![w0]);
        let g_first = sorts_first(&gop, &rop);
        let g1 = l.add("G1", gop);
        let r = l.add("R", rop);
        l.add("D", data_op("mv:o:x", "D", &ids.u, t(3000, 0, 2), vec![g1, r]));
        let d = decide(&l, &cfg);
        // W0 is in R's causal past (R cites it), so R does not remove it.
        assert_eq!(d["W0"], APPLY, "{name}");
        // R wins over G0's epoch (G0 -> R) and over G1's (concurrent) in both
        // orders; D follows R. Before rules v4: G1 first SKIP, R first APPLY.
        let _ = g_first;
        assert_eq!(d["D"], SKIP, "{name}");
    }

    // A GRANT that causally follows R (its issuer had seen the revocation)
    // reopens access, whatever the timestamps.
    for (name, tg) in [("A6", t(1990, 0, 1)), ("A7", t(9000, 0, 1))] {
        let (mut l, ch) = base(&ids, false, None);
        let c1 = l.id("C1");
        let g = l.add("G", grant_op(pk(&ids.u), ch, &ids.i1, t(2000, 0, 1), vec![c1]));
        let r = l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2100, 0, 1), vec![g]));
        let g2 = l.add("G2", grant_op(pk(&ids.u), ch, &ids.i1, tg, vec![r]));
        l.add("D", data_op("mv:o:x", "D", &ids.u, t(3000, 0, 2), vec![g2]));
        let d = decide(&l, &cfg);
        assert_eq!(d["D"], APPLY, "{name}: re-grant after the REVOKE was seen");
    }
}

// ======================================================================
// T2: DATA || REVOKE after a common grant (revocation wins, rules v4)
// ======================================================================

#[test]
fn t2_concurrent_data_revoke_revocation_wins() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let mut seen_d_first = [false, false];
    for (name, td, tr) in [
        ("B1", t(2000, 0, 2), t(2100, 0, 1)),
        ("B2", t(2100, 0, 2), t(2000, 0, 1)),
        ("B3", t(2000, 0, 1), t(2000, 0, 1)),
    ] {
        let (mut l, _) = base(&ids, true, None);
        let g0 = l.id("G0");
        let dop = data_op("mv:o:x", "D", &ids.u, td, vec![g0]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![g0]);
        seen_d_first[sorts_first(&dop, &rop) as usize] = true;
        l.add("D", dop);
        l.add("R", rop);
        let d = decide(&l, &cfg);
        // R had not seen D, so R removes D in every order. Before rules v4,
        // D was applied iff it sorted before R.
        assert_eq!(d["D"], SKIP, "{name}");
    }
    assert!(seen_d_first[0] && seen_d_first[1], "both orders exercised");

    // B4: the revoker had seen D (R cites D). D stays, even with a later
    // timestamp than R.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    let dd = l.add("D", data_op("mv:o:x", "D", &ids.u, t(5000, 0, 2), vec![g0]));
    l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2100, 0, 1), vec![dd]));
    let d = decide(&l, &cfg);
    assert_eq!(d["D"], APPLY, "B4: a write the revoker had seen stays");
}

// ======================================================================
// T3: re-grant after REVOKE needs a grant right for the credential's issuer
// ======================================================================

#[test]
fn t3_regrant_requires_grant_right() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for (name, regrant_by, want_w2) in [
        ("C1 issuer I1 re-grants", Some(&ids.i1), APPLY),
        ("C2 subject U self-re-grants", Some(&ids.u), SKIP),
        ("C3 unrelated V re-grants", Some(&ids.v), SKIP),
        ("C4 no re-grant", None, SKIP),
    ] {
        let (mut l, ch) = base(&ids, true, None);
        let g0 = l.id("G0");
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(1500, 0, 2), vec![g0]));
        let r = l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2000, 0, 1), vec![w1]));
        let w2_parent = match regrant_by {
            Some(a) => l.add("G1", grant_op(pk(&ids.u), ch, a, t(2500, 0, 1), vec![r])),
            None => r,
        };
        l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(3000, 0, 2), vec![w2_parent]));
        let d = decide(&l, &cfg);
        assert_eq!(d["W1"], APPLY, "{name}");
        assert_eq!(d["W2"], want_w2, "{name}");
    }

    // A credential holder cannot grant a different subject either.
    let (mut l, ch) = base(&ids, false, None);
    let c1 = l.id("C1");
    let gv = l.add("Gv", grant_op(pk(&ids.v), ch, &ids.u, t(1001, 0, 2), vec![c1]));
    l.add("Wv", data_op("mv:o:x", "Wv", &ids.v, t(2000, 0, 4), vec![gv]));
    assert_eq!(decide(&l, &cfg)["Wv"], SKIP, "C5 credential holder grants to V");
}

// ======================================================================
// T4: REVOKE author authentication vs. the preserved target rule
// ======================================================================

/// Ga (issuer-1 credential, scope [hv]) and Gb (issuer-2 credential, scope
/// [hv, mech]) for U; W1; then REVOKE(U, editor, [hv]) by `revoker`; then W2
/// on o.x (tags hv, confidential) and W3 on o.s (tag mech).
fn two_issuer_log(ids: &Ids, revoke: Op) -> Log {
    let mut l = Log::default();
    let ik1 = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
    let ik2 = l.add("IK2", issuer_key_op("issuer-2", "k1", pk(&ids.i2), &ids.i2, t(901, 0, 3), vec![]));
    let cab = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-a", None);
    let cbb = vc(&ids.i2, "issuer-2", Some("k1"), pk(&ids.u), "editor", &["hv", "mech"], "cred-b", None);
    let ca = l.add("Ca", cred_op(&cab, "cred-a", &ids.i1, t(1000, 0, 1), vec![ik1]));
    let cb = l.add("Cb", cred_op(&cbb, "cred-b", &ids.i2, t(1000, 0, 3), vec![ik2]));
    let ga = l.add("Ga", grant_op(pk(&ids.u), cred_hash(&cab), &ids.i1, t(1001, 0, 1), vec![ca]));
    let gb = l.add("Gb", grant_op(pk(&ids.u), cred_hash(&cbb), &ids.i2, t(1001, 0, 3), vec![cb]));
    let _w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(1500, 0, 2), vec![ga, gb]));
    // `revoke` is built by the caller with W1 as its parent (two_issuer_w1).
    let r = l.add("R", revoke);
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(3000, 0, 2), vec![r]));
    l.add("W3", data_op("set+:o:s:e1", "W3", &ids.u, t(3001, 0, 2), vec![r]));
    l
}

/// W1's op id in `two_issuer_log` (independent of the revoke).
fn two_issuer_w1(ids: &Ids) -> OpId {
    let probe = two_issuer_log(ids, revoke_op(pk(&ids.u), &["hv"], &ids.v, t(2000, 0, 1), vec![[0u8; 32]]));
    probe.id("W1")
}

#[test]
fn t4_revoke_requires_authenticated_authorized_author() {
    let ids = ids();
    let cfg = cfg_i1_i2(&ids);
    let w1 = two_issuer_w1(&ids);
    let rv = |author: &SigningKey| revoke_op(pk(&ids.u), &["hv"], author, t(2000, 0, 1), vec![w1]);

    // D1: authorized revoker I1. Preserved target rule: the revoke closes
    // EVERY open (U, editor) epoch whose scope intersects [hv] -- including
    // I2's credential epoch -- and closes the whole epoch, so W3 on the mech
    // field is also denied (documented over-denial).
    let d = decide(&two_issuer_log(&ids, rv(&ids.i1)), &cfg);
    assert_eq!((d["W1"], d["W2"], d["W3"]), (APPLY, SKIP, SKIP), "D1");

    // D2: unrelated key V holds no revoke right -> revoke ignored.
    let d = decide(&two_issuer_log(&ids, rv(&ids.v)), &cfg);
    assert_eq!((d["W1"], d["W2"], d["W3"]), (APPLY, APPLY, APPLY), "D2");

    // D3: I2 is a registered issuer with trust and grant rights but no
    // revoke right -> revoke ignored (registration implies no admin right).
    let d = decide(&two_issuer_log(&ids, rv(&ids.i2)), &cfg);
    assert_eq!((d["W1"], d["W2"], d["W3"]), (APPLY, APPLY, APPLY), "D3");

    // D4: forged author field: author_pk = I1 but signed by V. The author
    // field is not trusted without the signature -> ignored.
    let forged = Op::new(vec![w1], t(2000, 0, 1), pk(&ids.i1), revoke_payload(pk(&ids.u), &["hv"], t(2000, 0, 1)), &ids.v);
    assert!(!forged.verify());
    let d = decide(&two_issuer_log(&ids, forged), &cfg);
    assert_eq!(d["R"], "INVALID_SIG");
    assert_eq!((d["W1"], d["W2"], d["W3"]), (APPLY, APPLY, APPLY), "D4");

    // D5: the subject U cannot revoke (or otherwise act on) its own epochs.
    let d = decide(&two_issuer_log(&ids, rv(&ids.u)), &cfg);
    assert_eq!((d["W2"], d["W3"]), (APPLY, APPLY), "D5");
}

// ======================================================================
// T5: status lists are issuer-scoped and need an authorized publisher
// ======================================================================

fn status_case(ids: &Ids, extra: &dyn Fn(&mut Log, OpId) -> OpId) -> BTreeMap<String, &'static str> {
    let (mut l, _) = base(ids, true, Some(("list-0", 0)));
    let ik2 = l.add("IK2", issuer_key_op("issuer-2", "k1", pk(&ids.i2), &ids.i2, t(901, 0, 3), vec![]));
    let _ = ik2;
    let g0 = l.id("G0");
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let p = extra(&mut l, w1);
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![p]));
    decide(&l, &cfg_i1_i2(ids))
}

const BIT0_REVOKED: u8 = 0b0000_0001;
const BIT0_CLEAR: u8 = 0;

#[test]
fn t5_status_lists_issuer_scoped_and_authenticated() {
    let ids = ids();

    // S3 control: no status evidence.
    let d = status_case(&ids, &|_l, w1| w1);
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "S3 control");

    // S1: I1 marks cred-1 revoked after W1. Final-snapshot TrustView: the
    // status applies at every position, so W1 is also denied (retroactive).
    let d = status_case(&ids, &|l, w1| {
        l.add("L1", status_op("list-0", "issuer-1", 1, vec![BIT0_REVOKED], &ids.i1, t(3000, 0, 1), vec![w1]))
    });
    assert_eq!((d["W1"], d["W2"]), (SKIP, SKIP), "S1 snapshot status");

    // S2: issuer-2's own list-0 (published by I2, authorized for issuer-2)
    // does not affect issuer-1's credential.
    let d = status_case(&ids, &|l, w1| {
        l.add("L2", status_op("list-0", "issuer-2", 1, vec![BIT0_REVOKED], &ids.i2, t(3000, 0, 3), vec![w1]))
    });
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "S2 issuer scoping");

    // S4: same list_id across issuers with DIFFERENT versions: issuer-1 v1
    // (clear) and issuer-2 v5 (revoked). They must not interfere.
    let d = status_case(&ids, &|l, w1| {
        let a = l.add("L1v1", status_op("list-0", "issuer-1", 1, vec![BIT0_CLEAR], &ids.i1, t(3000, 0, 1), vec![w1]));
        l.add("L2v5", status_op("list-0", "issuer-2", 5, vec![BIT0_REVOKED], &ids.i2, t(3001, 0, 3), vec![a]))
    });
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "S4 no cross-issuer interference");

    // S5: impersonation: I2 and V publish a revoked list for issuer-1.
    let d = status_case(&ids, &|l, w1| {
        let a = l.add("L-imp-I2", status_op("list-0", "issuer-1", 7, vec![BIT0_REVOKED], &ids.i2, t(3000, 0, 3), vec![w1]));
        l.add("L-imp-V", status_op("list-0", "issuer-1", 8, vec![BIT0_REVOKED], &ids.v, t(3001, 0, 4), vec![a]))
    });
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "S5 impersonation ignored");

    // S6 positive control: same-issuer update v1 (clear) -> v2 (revoked).
    let d = status_case(&ids, &|l, w1| {
        let a = l.add("L1v1", status_op("list-0", "issuer-1", 1, vec![BIT0_CLEAR], &ids.i1, t(3000, 0, 1), vec![w1]));
        l.add("L1v2", status_op("list-0", "issuer-1", 2, vec![BIT0_REVOKED], &ids.i1, t(3001, 0, 1), vec![a]))
    });
    assert_eq!((d["W1"], d["W2"]), (SKIP, SKIP), "S6 latest same-issuer version wins");

    // S7 positive control: v1 (revoked) -> v2 (clear) by the same issuer.
    let d = status_case(&ids, &|l, w1| {
        let a = l.add("L1v1", status_op("list-0", "issuer-1", 1, vec![BIT0_REVOKED], &ids.i1, t(3000, 0, 1), vec![w1]));
        l.add("L1v2", status_op("list-0", "issuer-1", 2, vec![BIT0_CLEAR], &ids.i1, t(3001, 0, 1), vec![a]))
    });
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "S7 reinstatement by a later version");
}

// ======================================================================
// T6: trust registration needs the pinned trust right
// ======================================================================

#[test]
fn t6_unauthorized_trust_registration_rejected() {
    let ids = ids();
    let cfg = cfg_i1(&ids);

    // H1: V registers its own key under issuer-1, self-issues and self-grants.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let ikv = l.add("IKv", issuer_key_op("issuer-1", "k-evil", pk(&ids.v), &ids.v, t(900, 0, 4), vec![]));
    let cvb = vc(&ids.v, "issuer-1", Some("k-evil"), pk(&ids.v), "editor", &["hv"], "cred-v", None);
    let cv = l.add("Cv", cred_op(&cvb, "cred-v", &ids.v, t(1000, 0, 4), vec![ikv]));
    let gv = l.add("Gv", grant_op(pk(&ids.v), cred_hash(&cvb), &ids.v, t(1001, 0, 4), vec![cv]));
    l.add("Wv", data_op("mv:o:x", "Wv", &ids.v, t(2000, 0, 4), vec![gv]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W1"], d["Wv"]), (APPLY, SKIP), "H1");
    let order = l.dag().topo_sort();
    let tv = TrustView::build_from_dag(&l.dag(), &order, &cfg);
    assert_eq!(tv.rejected_trust_ops, 1, "IKv rejected");
    assert!(!tv.issuer_keys["issuer-1"].contains_key("k-evil"));

    // H2: V self-certifies an `issuer_admin` credential first. That path no
    // longer exists: only the pinned configuration grants trust rights.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let adm_v = vc(&ids.v, "whoever", None, pk(&ids.v), "issuer_admin", &["trust"], "adm-v", None);
    let cav = l.add("CadmV", cred_op(&adm_v, "adm-v", &ids.v, t(850, 0, 4), vec![]));
    let gav = l.add("GadmV", grant_op(pk(&ids.v), cred_hash(&adm_v), &ids.v, t(851, 0, 4), vec![cav]));
    let ikv = l.add("IKv", issuer_key_op("issuer-1", "k-evil", pk(&ids.v), &ids.v, t(900, 0, 4), vec![gav]));
    let cvb = vc(&ids.v, "issuer-1", Some("k-evil"), pk(&ids.v), "editor", &["hv"], "cred-v", None);
    let cv = l.add("Cv", cred_op(&cvb, "cred-v", &ids.v, t(1000, 0, 4), vec![ikv]));
    let gv = l.add("Gv", grant_op(pk(&ids.v), cred_hash(&cvb), &ids.v, t(1001, 0, 4), vec![cv]));
    l.add("Wv", data_op("mv:o:x", "Wv", &ids.v, t(2000, 0, 4), vec![gv]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W1"], d["Wv"]), (APPLY, SKIP), "H2 self-certified admin");

    // H3: key replacement: V publishes issuer-1/k1 EARLIER than I1 (first
    // wins if accepted). Rejected, so the legitimate VC still verifies.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    l.add("IKrepl", issuer_key_op("issuer-1", "k1", pk(&ids.v), &ids.v, t(100, 0, 4), vec![]));
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let d = decide(&l, &cfg);
    assert_eq!(d["W1"], APPLY, "H3 replacement rejected");

    // H4: V revokes issuer-1's key. Rejected.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let kr = l.add("KRv", ikrevoke_op("issuer-1", "k1", &ids.v, t(500, 0, 4), vec![w1]));
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![kr]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "H4 key revocation by V rejected");

    // H5: with an EMPTY configuration no trust event is accepted, so the
    // legitimate grant opens no epoch (default deny).
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    assert_eq!(decide(&l, &AuthorityConfig::empty())["W1"], SKIP, "H5 empty config");
}

// ======================================================================
// F: characterization of TrustView timing (documented, unchanged)
// ======================================================================

#[test]
fn f_trust_timing_characterization() {
    let ids = ids();
    let cfg = cfg_i1(&ids);

    // F1: authorized key revocation at HLC 3000 (> VC nbf 1000), placed
    // between W1 and W2. Keys are selected at the VC's nbf, so the VC stays
    // valid: both writes apply. Key revocation is not position-based.
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let kr = l.add("KR", ikrevoke_op("issuer-1", "k1", &ids.i1, t(3000, 0, 1), vec![w1]));
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![kr]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W1"], d["W2"]), (APPLY, APPLY), "F1");

    // F2: the same revocation with a backdated HLC 500 (< nbf). The key
    // holder's timestamp decides: the VC becomes invalid at every position,
    // including the earlier W1 (honest-producer assumption on timestamps).
    let (mut l, _) = base(&ids, true, None);
    let g0 = l.id("G0");
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    let kr = l.add("KR", ikrevoke_op("issuer-1", "k1", &ids.i1, t(500, 0, 1), vec![w1]));
    l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![kr]));
    let d = decide(&l, &cfg);
    assert_eq!((d["W1"], d["W2"]), (SKIP, SKIP), "F2");

    // F3: issuer key published after W1 in replay order (HLC 900). The
    // final snapshot contains the key, so W1 applies.
    let mut l = Log::default();
    let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
    let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![]));
    let g0 = l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
    l.add("IK1late", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![w1]));
    let d = decide(&l, &cfg);
    assert!(position(&l, "IK1late") > position(&l, "W1"));
    assert_eq!(d["W1"], APPLY, "F3");
}

// ======================================================================
// T7: reconciliation is full replay through every public path
// ======================================================================

struct Case {
    name: &'static str,
    prefix: Log,
    late: Log,
    /// label -> expected decision after reconciliation (merged history)
    want: Vec<(&'static str, &'static str)>,
    /// label -> decision in the prefix replay (to show the change)
    prefix_want: Vec<(&'static str, &'static str)>,
}

fn reconciliation_cases(ids: &Ids) -> Vec<Case> {
    let mut out = Vec::new();
    // K1: normal continuation (W2 causally after W1).
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        let w1 = p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut late = Log::default();
        late.add("W2", data_op("set+:o:x:B", "B", &ids.u, t(3000, 0, 2), vec![w1]));
        out.push(Case { name: "K1", prefix: p, late, want: vec![("W1", APPLY), ("W2", APPLY)], prefix_want: vec![("W1", APPLY)] });
    }
    // K2: late concurrent REVOKE sorts between G0 and the accepted W1.
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut late = Log::default();
        late.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(1500, 0, 1), vec![g0]));
        out.push(Case { name: "K2", prefix: p, late, want: vec![("W1", SKIP)], prefix_want: vec![("W1", APPLY)] });
    }
    // K3: late DATA W0 sorts before the checkpoint boundary.
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        let w1 = p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        p.add("W2", data_op("set+:o:x:B", "B", &ids.u, t(3000, 0, 2), vec![w1]));
        let mut late = Log::default();
        late.add("W0", data_op("set+:o:x:Z", "Z", &ids.u, t(1500, 0, 2), vec![g0]));
        out.push(Case { name: "K3", prefix: p, late, want: vec![("W0", APPLY), ("W1", APPLY), ("W2", APPLY)], prefix_want: vec![("W1", APPLY), ("W2", APPLY)] });
    }
    // K4: late STATUS evidence (issuer-1 revokes cred-1) changes the
    // decision of the unchanged prefix write W1 (final-snapshot rule).
    {
        let (mut p, _) = base(ids, true, Some(("list-0", 0)));
        let g0 = p.id("G0");
        p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let ik = p.id("IK1");
        let mut late = Log::default();
        late.add("L1", status_op("list-0", "issuer-1", 1, vec![BIT0_REVOKED], &ids.i1, t(1200, 0, 1), vec![ik]));
        out.push(Case { name: "K4", prefix: p, late, want: vec![("W1", SKIP)], prefix_want: vec![("W1", APPLY)] });
    }
    // K5: late TRUST evidence (the issuer key) turns a denied prefix write
    // into an applied one.
    {
        let mut p = Log::default();
        let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
        let c1 = p.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![]));
        let g0 = p.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
        p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut late = Log::default();
        late.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
        out.push(Case { name: "K5", prefix: p, late, want: vec![("W1", APPLY)], prefix_want: vec![("W1", SKIP)] });
    }
    out
}

#[test]
fn t7_reconciliation_is_full_replay_through_every_public_path() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for case in reconciliation_cases(&ids) {
        let merged = case.prefix.merged(&case.late);
        let dag_m = merged.dag();

        // Supported path: full replay of the merged history.
        let pd = decide(&case.prefix, &cfg);
        for (label, want) in &case.prefix_want {
            assert_eq!(pd[*label], *want, "{} prefix {label}", case.name);
        }
        let md = decide(&merged, &cfg);
        for (label, want) in &case.want {
            assert_eq!(md[*label], *want, "{} merged {label}", case.name);
        }
        let (s_full, d_full) = replay::replay_full_with_config(&dag_m, &cfg);
        assert_eq!(s_full.digest(), d_full);

        // Merge order does not matter (late first, then prefix).
        let reversed = case.late.merged(&case.prefix);
        assert_eq!(replay::replay_full_with_config(&reversed.dag(), &cfg).1, d_full, "{} merge order", case.name);

        // Checkpointed state: replaying the merged history never reuses it.
        let (s_prefix, _) = replay::replay_full_with_config(&case.prefix.dag(), &cfg);
        let snap = s_prefix.snapshot_to_cbor();
        let restored = State::restore_from_cbor(&snap).unwrap();
        assert!(restored.processed_count() > 0);

        // Deprecated continuation API: performs replay_full (EMPTY config)
        // from the initial state and ignores the checkpointed state.
        #[allow(deprecated)]
        {
            let (_s_e, d_empty) = replay::replay_full(&dag_m);
            let mut from_ck = State::restore_from_cbor(&snap).unwrap();
            let (_s1, d1) = replay::apply_incremental(&mut from_ck, &dag_m);
            let mut from_new = State::new();
            let (_s2, d2) = replay::apply_incremental(&mut from_new, &dag_m);
            assert_eq!(d1, d_empty, "{} deprecated path == replay_full", case.name);
            assert_eq!(d1, d2, "{} deprecated path ignores the checkpoint", case.name);
            assert_eq!(from_ck.digest(), d_empty, "{} state replaced", case.name);
            let (_s3, d3) = replay::apply_incremental_inband(&mut from_ck, &dag_m);
            assert_eq!(d3, d_empty);
        }
    }
}

#[cfg(feature = "audit")]
#[test]
fn t7_audit_paths_record_full_replay_decisions() {
    use ecac_core::audit::AuditEvent;
    use ecac_core::audit_hook::AuditHook;
    struct Collect(Vec<AuditEvent>);
    impl AuditHook for Collect {
        fn on_event(&mut self, ev: AuditEvent) {
            self.0.push(ev);
        }
    }
    let ids = ids();
    let cfg = cfg_i1(&ids);
    for case in reconciliation_cases(&ids) {
        let merged = case.prefix.merged(&case.late);
        let dag_m = merged.dag();
        let (_s, _d, decisions) = replay_decisions(&dag_m, &cfg);
        let mut h = Collect(Vec::new());
        let (_s2, d2) = replay::replay_full_with_audit_config(&dag_m, &cfg, &mut h);
        assert_eq!(d2, replay::replay_full_with_config(&dag_m, &cfg).1);
        // Exactly one framed run whose decision records equal replay.
        assert!(matches!(h.0.first(), Some(AuditEvent::RunStart { .. })));
        assert!(matches!(h.0.last(), Some(AuditEvent::RunEnd { .. })));
        let recorded: Vec<(bool, OpId, u64)> = h
            .0
            .iter()
            .filter_map(|e| e.decision_parts())
            .map(|(a, id, pos, _)| (a, id, pos))
            .collect();
        let expected: Vec<(bool, OpId, u64)> = decisions
            .iter()
            .map(|d| (d.kind.is_applied(), d.op_id, d.topo_idx))
            .collect();
        assert_eq!(recorded, expected, "{}", case.name);

        // Deprecated audited continuation: full replay, empty configuration.
        #[allow(deprecated)]
        {
            let (s_prefix, _) = replay::replay_full_with_config(&case.prefix.dag(), &cfg);
            let mut st = s_prefix.clone();
            let mut h2 = Collect(Vec::new());
            let (_s3, d3) = replay::apply_incremental_with_audit(&mut st, &dag_m, &mut h2);
            assert_eq!(d3, replay::replay_full(&dag_m).1, "{}", case.name);
        }
    }
}

// ======================================================================
// Control events: forged signatures and digests of the pinned config
// ======================================================================

#[test]
fn forged_grant_signature_is_ignored() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let (mut l, ch) = base(&ids, false, None);
    let c1 = l.id("C1");
    // Claims I1 as author, signed by V.
    let g = Op::new(vec![c1], t(1001, 0, 1), pk(&ids.i1), Payload::Grant { subject_pk: pk(&ids.u), cred_hash: ch }, &ids.v);
    assert!(!g.verify());
    let g = l.add("Gforged", g);
    l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g]));
    let d = decide(&l, &cfg);
    assert_eq!(d["Gforged"], "INVALID_SIG");
    assert_eq!(d["W1"], SKIP);
}

#[test]
fn event_set_digest_is_order_independent_and_set_sensitive() {
    let ids = ids();
    let (l, _) = base(&ids, true, None);
    let order = l.dag().topo_sort();
    let mut rev = order.clone();
    rev.reverse();
    assert_eq!(replay::event_set_digest(&order), replay::event_set_digest(&rev));
    let mut fewer = order.clone();
    fewer.pop();
    assert_ne!(replay::event_set_digest(&order), replay::event_set_digest(&fewer));
}

// ======================================================================
// Durable fixtures (run explicitly: --ignored write_fgcs_fixtures)
// ======================================================================

/// Writes the reconciliation fixtures (prefix/late CBOR and the pinned
/// authority file) to `<repo>/revision/fixtures/`. Inputs are deterministic
/// (fixed seeds, Ed25519 deterministic signatures), so reruns are identical.
#[test]
#[ignore]
fn write_fgcs_fixtures() {
    let ids = ids();
    let cfg = cfg_i1(&ids);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../revision/fixtures");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("authority_i1.toml"), cfg.to_toml_string()).unwrap();
    for case in reconciliation_cases(&ids) {
        let dir = root.join(case.name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("prefix.cbor"), serde_cbor::to_vec(&case.prefix.ops).unwrap()).unwrap();
        std::fs::write(dir.join("late.cbor"), serde_cbor::to_vec(&case.late.ops).unwrap()).unwrap();
        let merged = case.prefix.merged(&case.late);
        let md = decide(&merged, &cfg);
        let mut s = String::new();
        for (label, v) in &md {
            s.push_str(&format!("{label}\t{v}\n"));
        }
        std::fs::write(dir.join("expected_decisions.tsv"), s).unwrap();
    }
}
