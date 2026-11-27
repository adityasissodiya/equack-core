//! Disposable audit reproduction harness for equack-core (NOT part of the repo).
//!
//! Drives the production replay entry points of `ecac-core` at commit 999571a:
//!   - replay::replay_full_with_audit   (same fold as replay_full; emits per-op decisions)
//!   - replay::apply_incremental_with_audit (checkpoint continuation)
//! and probes epoch state with policy::is_permitted_at_pos over the production
//! TrustView + build_auth_epochs_with_trustview path.
//!
//! Every trace prints: canonical position, label, type, HLC (phys.logical.node),
//! parents, author, whether the probe subject's write epoch covers that position,
//! and the APPLY/SKIP decision for each DATA event. Candidate policy expectations
//! are printed separately from observed results; they are NOT derived from the
//! implementation.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use ecac_core::audit::{AuditEvent, SkipReason};
use ecac_core::audit_hook::AuditHook;
use ecac_core::crypto::vk_to_bytes;
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{CredentialFormat, Op, OpId, Payload};
use ecac_core::policy::{self, Action};
use ecac_core::replay;
use ecac_core::state::State;
use ecac_core::trustview::TrustView;

const NBF: u64 = 1_000;
const EXP: u64 = 1_000_000;

// ---------------------------------------------------------------- keys / helpers

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(sk: &SigningKey) -> [u8; 32] {
    vk_to_bytes(&sk.verifying_key())
}
fn t(ms: u64, logical: u32, node: u32) -> Hlc {
    Hlc { physical_ms: ms, logical, node_id: node }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

struct Ids {
    i1: SigningKey,
    i2: SigningKey,
    u: SigningKey,
    v: SigningKey,
}
impl Ids {
    fn new() -> Self {
        Ids { i1: key(1), i2: key(2), u: key(10), v: key(11) }
    }
    fn who(&self, p: &[u8; 32]) -> &'static str {
        if *p == pk(&self.i1) {
            "I1"
        } else if *p == pk(&self.i2) {
            "I2"
        } else if *p == pk(&self.u) {
            "U"
        } else if *p == pk(&self.v) {
            "V"
        } else {
            "?"
        }
    }
}

#[derive(Default, Clone)]
struct Log {
    ops: Vec<Op>,
    labels: HashMap<OpId, String>,
    by_label: HashMap<String, OpId>,
}
impl Log {
    fn add(&mut self, label: &str, op: Op) -> OpId {
        let id = op.op_id;
        self.labels.insert(id, label.to_string());
        self.by_label.insert(label.to_string(), id);
        self.ops.push(op);
        id
    }
    fn id(&self, label: &str) -> OpId {
        *self.by_label.get(label).unwrap_or_else(|| panic!("no label {label}"))
    }
    fn label(&self, id: &OpId) -> String {
        self.labels.get(id).cloned().unwrap_or_else(|| hex(&id[..4]))
    }
    fn merged(&self, other: &Log) -> Log {
        let mut m = self.clone();
        for op in &other.ops {
            let l = other.label(&op.op_id);
            m.add(&l, op.clone());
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
    vc_nbf(signer, iss, kid, sub, role, scope, jti, status, NBF)
}
#[allow(clippy::too_many_arguments)]
fn vc_nbf(signer: &SigningKey, iss: &str, kid: Option<&str>, sub: [u8; 32], role: &str, scope: &[&str], jti: &str, status: Option<(&str, u64)>, nbf: u64) -> Vec<u8> {
    let header = match kid {
        Some(k) => format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{k}"}}"#),
        None => r#"{"alg":"EdDSA","typ":"JWT"}"#.to_string(),
    };
    let h = URL_SAFE_NO_PAD.encode(header);
    let mut claims = serde_json::json!({
        "sub_pk": hex(&sub), "role": role, "scope": scope,
        "nbf": nbf, "exp": EXP, "iss": iss, "jti": jti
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
    Op::new(parents, at, pk(author), Payload::Credential { cred_id: jti.into(), cred_bytes: bytes.to_vec(), format: CredentialFormat::Jwt }, author)
}
fn grant_op(sub: [u8; 32], ch: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::Grant { subject_pk: sub, cred_hash: ch }, author)
}
fn revoke_op(sub: [u8; 32], scope: &[&str], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(author),
        Payload::Revoke { subject_pk: sub, role: "editor".into(), scope_tags: scope.iter().map(|s| s.to_string()).collect(), at },
        author,
    )
}
fn data_op(k: &str, v: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::Data { key: k.into(), value: v.as_bytes().to_vec() }, author)
}
fn status_op(list: &str, issuer_id: &str, version: u32, chunk: Vec<u8>, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    let digest: [u8; 32] = Sha256::digest(&chunk).into();
    Op::new(
        parents,
        at,
        pk(author),
        Payload::StatusListChunk { list_id: list.into(), issuer_id: issuer_id.into(), version, chunk_index: 0, bitset_sha256: digest, chunk_bytes: chunk },
        author,
    )
}
fn ikrevoke_op(issuer_id: &str, key_id: &str, author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::IssuerKeyRevoke { issuer_id: issuer_id.into(), key_id: key_id.into(), reason: "compromise".into() }, author)
}

// ---------------------------------------------------------------- replay + decisions

struct Collect(Vec<AuditEvent>);
impl AuditHook for Collect {
    fn on_event(&mut self, ev: AuditEvent) {
        self.0.push(ev);
    }
}

fn reason(r: &SkipReason) -> &'static str {
    match r {
        SkipReason::DenyWins => "deny_wins",
        SkipReason::InvalidSig => "invalid_sig",
        SkipReason::BadParent => "bad_parent",
        SkipReason::RevokedCred => "revoked_cred",
        SkipReason::ExpiredCred => "expired_cred",
        SkipReason::OutOfScope => "out_of_scope",
    }
}

/// op_id -> list of (topo_idx, decision) in emission order
fn decisions(ev: &[AuditEvent]) -> HashMap<OpId, Vec<(u64, String)>> {
    let mut m: HashMap<OpId, Vec<(u64, String)>> = HashMap::new();
    for e in ev {
        match e {
            AuditEvent::AppliedOp { op_id, topo_idx, .. } => m.entry(*op_id).or_default().push((*topo_idx, "APPLY".into())),
            AuditEvent::SkippedOp { op_id, topo_idx, reason: r } => m.entry(*op_id).or_default().push((*topo_idx, format!("SKIP({})", reason(r)))),
            _ => {}
        }
    }
    m
}

fn kind(p: &Payload) -> &'static str {
    match p {
        Payload::Data { .. } => "DATA",
        Payload::Credential { .. } => "CRED",
        Payload::Grant { .. } => "GRANT",
        Payload::Revoke { .. } => "REVOKE",
        Payload::KeyGrant { .. } => "KEYGRANT",
        Payload::KeyRotate { .. } => "KEYROTATE",
        Payload::IssuerKey { .. } => "TRUST:IssuerKey",
        Payload::IssuerKeyRevoke { .. } => "TRUST:IssuerKeyRevoke",
        Payload::StatusListChunk { .. } => "TRUST:StatusList",
        Payload::StatusPointer { .. } => "TRUST:StatusPointer",
        Payload::_Reserved => "?",
    }
}

/// Observed DATA decisions keyed by label.
fn run_trace(ids: &Ids, title: &str, log: &Log, probes: &[(&str, [u8; 32])], expect: &[(&str, &str, &str)]) -> BTreeMap<String, String> {
    let dag = log.dag();
    let order = dag.topo_sort();
    let mut hook = Collect(Vec::new());
    let (state, digest) = replay::replay_full_with_audit(&dag, &mut hook);
    let dec = decisions(&hook.0);

    // Probe write-epoch coverage at each position using the same production builders.
    let tv = TrustView::build_from_dag(&dag, &order);
    let idx = policy::build_auth_epochs_with_trustview(&dag, &order, &tv);
    let tags = policy::tags_for("o", "x");
    let probe_hlc = t(500_000, 0, 0);

    println!("\n### {title}");
    let probe_hdr: Vec<String> = probes.iter().map(|(n, _)| format!("{n}-epoch@pos")).collect();
    println!("| pos | label | type | HLC | parents | author | {} | DATA decision |", probe_hdr.join(" | "));
    println!("|---|---|---|---|---|---|{}---|", "---|".repeat(probes.len()));
    let mut observed = BTreeMap::new();
    for (pos, id) in order.iter().enumerate() {
        let op = dag.get(id).unwrap();
        let h = op.header.hlc;
        let parents: Vec<String> = op.header.parents.iter().map(|p| log.label(p)).collect();
        let ep: Vec<String> = probes
            .iter()
            .map(|(_, s)| if policy::is_permitted_at_pos(&idx, s, Action::SetField, &tags, pos, probe_hlc) { "open".into() } else { "-".into() })
            .collect();
        let d = if matches!(op.header.payload, Payload::Data { .. }) {
            let s = dec.get(id).map(|v| v.iter().map(|(_, x)| x.clone()).collect::<Vec<_>>().join(",")).unwrap_or("(none)".into());
            observed.insert(log.label(id), s.clone());
            s
        } else {
            String::new()
        };
        println!(
            "| {pos} | {} | {} | {}.{}.{} | {} | {} | {} | {} |",
            log.label(id),
            kind(&op.header.payload),
            h.physical_ms,
            h.logical,
            h.node_id,
            if parents.is_empty() { "-".into() } else { parents.join(",") },
            ids.who(&op.header.author_pk),
            ep.join(" | "),
            d
        );
    }
    println!("final state digest: {}  objects: {}", &hex(&digest)[..16], state.to_deterministic_json_string());
    if !expect.is_empty() {
        println!("| DATA | candidate policy | candidate expectation | observed | agrees? |");
        println!("|---|---|---|---|---|");
        for (lbl, pol, exp) in expect {
            let obs = observed.get(*lbl).cloned().unwrap_or("(absent)".into());
            let agrees = if obs.starts_with(exp) { "yes" } else { "NO" };
            println!("| {lbl} | {pol} | {exp} | {obs} | {agrees} |");
        }
    }
    observed
}

// ---------------------------------------------------------------- common prefix

/// IK1 -> C1 -> (optional G0). Returns (log, hash(C1)).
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

// ---------------------------------------------------------------- traces

fn trace_a(ids: &Ids) {
    // Concurrent GRANT || REVOKE (same subject/role/scope), DATA causally after both.
    for (name, tg, tr) in [
        ("A1 hlc(G)<hlc(R)", t(2000, 0, 1), t(2100, 0, 1)),
        ("A2 hlc(R)<hlc(G)", t(2100, 0, 1), t(2000, 0, 1)),
        ("A3 equal HLC, op_id tie-break", t(2000, 0, 1), t(2000, 0, 1)),
    ] {
        let (mut l, ch) = base(ids, false, None);
        let c1 = l.id("C1");
        let gop = grant_op(pk(&ids.u), ch, &ids.i1, tg, vec![c1]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![c1]);
        let g_first = (gop.header.hlc, gop.op_id) < (rop.header.hlc, rop.op_id); // Algorithm 1 key
        let g = l.add("G", gop);
        let r = l.add("R", rop);
        l.add("D", data_op("mv:o:x", "D", &ids.u, t(3000, 0, 2), vec![g, r]));
        run_trace(
            ids,
            &format!("Trace {name}: GRANT || REVOKE (no prior epoch), DATA after both"),
            &l,
            &[("U", pk(&ids.u))],
            &[("D", "P1 concurrent revocation precedence", "SKIP"), ("D", "P2 replay-position epochs (Sec. III-D text)", if g_first { "SKIP" } else { "APPLY" })],
        );
    }
    // With a prior epoch G0 and accepted write W0; concurrent re-grant G1 || R.
    for (name, tg, tr) in [("A4 prior epoch, hlc(G1)<hlc(R)", t(2000, 0, 1), t(2100, 0, 1)), ("A5 prior epoch, hlc(R)<hlc(G1)", t(2100, 0, 1), t(2000, 0, 1))] {
        let (mut l, ch) = base(ids, true, None);
        let g0 = l.id("G0");
        let w0 = l.add("W0", data_op("mv:o:x", "W0", &ids.u, t(1500, 0, 2), vec![g0]));
        let gop = grant_op(pk(&ids.u), ch, &ids.i1, tg, vec![w0]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![w0]);
        let g_first = (gop.header.hlc, gop.op_id) < (rop.header.hlc, rop.op_id);
        let g1 = l.add("G1", gop);
        let r = l.add("R", rop);
        l.add("D", data_op("mv:o:x", "D", &ids.u, t(3000, 0, 2), vec![g1, r]));
        run_trace(
            ids,
            &format!("Trace {name}: prior grant G0, W0, then G1 || R, DATA after both"),
            &l,
            &[("U", pk(&ids.u))],
            &[
                ("W0", "all candidates", "APPLY"),
                ("D", "P1 concurrent revocation precedence", "SKIP"),
                ("D", "P2 replay-position epochs", if g_first { "SKIP" } else { "APPLY" }),
            ],
        );
    }
}

fn trace_b(ids: &Ids) {
    // DATA || REVOKE after a common valid grant.
    for (name, td, tr) in [
        ("B1 hlc(D)<hlc(R)", t(2000, 0, 2), t(2100, 0, 1)),
        ("B2 hlc(R)<hlc(D)", t(2100, 0, 2), t(2000, 0, 1)),
        ("B3 equal HLC, op_id tie-break", t(2000, 0, 1), t(2000, 0, 1)),
    ] {
        let (mut l, _) = base(ids, true, None);
        let g0 = l.id("G0");
        let dop = data_op("mv:o:x", "D", &ids.u, td, vec![g0]);
        let rop = revoke_op(pk(&ids.u), &["hv"], &ids.i1, tr, vec![g0]);
        let d_first = (dop.header.hlc, dop.op_id) < (rop.header.hlc, rop.op_id);
        l.add("D", dop);
        l.add("R", rop);
        run_trace(
            ids,
            &format!("Trace {name}: DATA || REVOKE after common grant G0"),
            &l,
            &[("U", pk(&ids.u))],
            &[("D", "P1 concurrent revocation precedence", "SKIP"), ("D", "P2 replay-position epochs", if d_first { "APPLY" } else { "SKIP" })],
        );
    }
}

fn trace_c(ids: &Ids) {
    // Causal REVOKE -> GRANT -> DATA, varying who authors the re-grant.
    for (name, regrant_by) in [("C1 issuer re-grant (I1)", Some(&ids.i1)), ("C2 subject self-re-grant (U)", Some(&ids.u)), ("C3 unrelated key re-grant (V)", Some(&ids.v)), ("C4 control: no re-grant", None)] {
        let (mut l, ch) = base(ids, true, None);
        let g0 = l.id("G0");
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(1500, 0, 2), vec![g0]));
        let r = l.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(2000, 0, 1), vec![w1]));
        let w2_parent = if let Some(a) = regrant_by { l.add("G1", grant_op(pk(&ids.u), ch, a, t(2500, 0, 1), vec![r])) } else { r };
        l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(3000, 0, 2), vec![w2_parent]));
        let exp_w2 = match name.as_bytes()[1] {
            b'1' => ("legitimate causal re-grant", "APPLY"),
            b'4' => ("revocation without re-grant", "SKIP"),
            _ => ("only authorized issuers may re-grant", "SKIP"),
        };
        run_trace(ids, &format!("Trace {name}: G0, W1, REVOKE -> GRANT(C1 again) -> W2 (causal chain)"), &l, &[("U", pk(&ids.u))], &[("W1", "all candidates", "APPLY"), ("W2", exp_w2.0, exp_w2.1)]);
    }
}

fn trace_d(ids: &Ids) {
    // Overlapping credentials from two issuers; one revoke.
    for (name, revoker) in [("D1 revoke by I1 (scope hv)", &ids.i1), ("D2 revoke by V (no authority)", &ids.v)] {
        let mut l = Log::default();
        let ik1 = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
        let ik2 = l.add("IK2", issuer_key_op("issuer-2", "k1", pk(&ids.i2), &ids.i2, t(901, 0, 3), vec![]));
        let cab = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-a", None);
        let cbb = vc(&ids.i2, "issuer-2", Some("k1"), pk(&ids.u), "editor", &["hv", "mech"], "cred-b", None);
        let ca = l.add("Ca(I1:hv)", cred_op(&cab, "cred-a", &ids.i1, t(1000, 0, 1), vec![ik1]));
        let cb = l.add("Cb(I2:hv,mech)", cred_op(&cbb, "cred-b", &ids.i2, t(1000, 0, 3), vec![ik2]));
        let ga = l.add("Ga", grant_op(pk(&ids.u), cred_hash(&cab), &ids.i1, t(1001, 0, 1), vec![ca]));
        let gb = l.add("Gb", grant_op(pk(&ids.u), cred_hash(&cbb), &ids.i2, t(1001, 0, 3), vec![cb]));
        let w1 = l.add("W1(o.x:hv)", data_op("mv:o:x", "W1", &ids.u, t(1500, 0, 2), vec![ga, gb]));
        let r = l.add("R", revoke_op(pk(&ids.u), &["hv"], revoker, t(2000, 0, 1), vec![w1]));
        l.add("W2(o.x:hv)", data_op("mv:o:x", "W2", &ids.u, t(3000, 0, 2), vec![r]));
        l.add("W3(o.s:mech)", data_op("set+:o:s:e1", "W3", &ids.u, t(3001, 0, 2), vec![r]));
        let (p, e2, e3) = if name.starts_with("D1") {
            ("issuer-scoped revocation (I1 closes only I1-backed epochs)", "APPLY", "APPLY")
        } else {
            ("only an authorized issuer/admin may revoke", "APPLY", "APPLY")
        };
        let obs = run_trace(ids, &format!("Trace {name}: Ga(I1,[hv]) + Gb(I2,[hv,mech]), W1, R(U,editor,[hv]), W2, W3"), &l, &[("U", pk(&ids.u))], &[("W1(o.x:hv)", "all candidates", "APPLY"), ("W2(o.x:hv)", p, e2), ("W3(o.s:mech)", p, e3)]);
        let _ = obs;
    }
}

fn trace_e(ids: &Ids) {
    // Late status-list TRUST evidence.
    let bit0_revoked = vec![0b0000_0001u8];
    for (name, mode) in [("E1 status revoked by I1 after W1", 1), ("E2 'list-0' published by I2 for issuer-2", 2), ("E3 control: no status update", 3)] {
        let (mut l, _) = base(ids, true, Some(("list-0", 0)));
        if mode == 2 {
            l.add("IK2", issuer_key_op("issuer-2", "k1", pk(&ids.i2), &ids.i2, t(901, 0, 3), vec![]));
        }
        let g0 = l.id("G0");
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
        let p = match mode {
            1 => l.add("S(list-0,v1,iss=issuer-1)", status_op("list-0", "issuer-1", 1, bit0_revoked.clone(), &ids.i1, t(3000, 0, 1), vec![w1])),
            2 => l.add("S(list-0,v1,iss=issuer-2)", status_op("list-0", "issuer-2", 1, bit0_revoked.clone(), &ids.i2, t(3000, 0, 3), vec![w1])),
            _ => w1,
        };
        l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![p]));
        let exp: Vec<(&str, &str, &str)> = match mode {
            1 => vec![("W1", "formal Auth with SL^{pos(e)} (prefix status)", "APPLY"), ("W2", "formal Auth with SL^{pos(e)} (prefix status)", "SKIP")],
            2 => vec![("W1", "status list bound to the VC issuer", "APPLY"), ("W2", "status list bound to the VC issuer", "APPLY")],
            _ => vec![("W1", "control", "APPLY"), ("W2", "control", "APPLY")],
        };
        run_trace(ids, &format!("Trace {name}"), &l, &[("U", pk(&ids.u))], &exp);
    }
}

fn trace_f(ids: &Ids) {
    // F1: issuer key revoked (HLC 3000) after VC nbf (1000), positioned between W1 and W2.
    {
        let (mut l, _) = base(ids, true, None);
        let g0 = l.id("G0");
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
        let kr = l.add("KR(issuer-1/k1)@3000", ikrevoke_op("issuer-1", "k1", &ids.i1, t(3000, 0, 1), vec![w1]));
        l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![kr]));
        run_trace(ids, "Trace F1: IssuerKeyRevoke positioned between W1 and W2 (HLC 3000 > nbf)", &l, &[("U", pk(&ids.u))], &[("W1", "position-based key revocation", "APPLY"), ("W2", "position-based key revocation", "SKIP")]);
    }
    // F2: same, but the IssuerKeyRevoke carries a backdated HLC (500 < nbf).
    {
        let (mut l, _) = base(ids, true, None);
        let g0 = l.id("G0");
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
        let kr = l.add("KR(issuer-1/k1)@500", ikrevoke_op("issuer-1", "k1", &ids.i1, t(500, 0, 1), vec![w1]));
        l.add("W2", data_op("mv:o:x", "W2", &ids.u, t(4000, 0, 2), vec![kr]));
        run_trace(ids, "Trace F2: IssuerKeyRevoke positioned after W1 but with backdated HLC 500", &l, &[("U", pk(&ids.u))], &[("W1", "position-based key revocation", "APPLY"), ("W2", "position-based key revocation", "SKIP")]);
    }
    // F3: issuer key published late in replay order (after W1), with HLC 900.
    {
        let mut l = Log::default();
        let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
        let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![]));
        let g0 = l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
        let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
        l.add("IK1(late)", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![w1]));
        run_trace(ids, "Trace F3: IssuerKey arrives after W1 in replay order (HLC 900)", &l, &[("U", pk(&ids.u))], &[("W1", "prefix TrustView (key unknown at pos(W1))", "SKIP")]);
    }
}

fn trace_h(ids: &Ids) {
    // H1: V (no authority) registers its own key under issuer id "issuer-1" and self-issues a VC.
    {
        let (mut l, _) = base(ids, true, None);
        let ikv = l.add("IKv(issuer-1/k-evil by V)", issuer_key_op("issuer-1", "k-evil", pk(&ids.v), &ids.v, t(900, 0, 4), vec![]));
        let cvb = vc(&ids.v, "issuer-1", Some("k-evil"), pk(&ids.v), "editor", &["hv"], "cred-v", None);
        let cv = l.add("Cv(self-signed)", cred_op(&cvb, "cred-v", &ids.v, t(1000, 0, 4), vec![ikv]));
        let gv = l.add("Gv(by V)", grant_op(pk(&ids.v), cred_hash(&cvb), &ids.v, t(1001, 0, 4), vec![cv]));
        l.add("Wv", data_op("mv:o:x", "Wv", &ids.v, t(2000, 0, 4), vec![gv]));
        run_trace(ids, "Trace H1: non-issuer V publishes IssuerKey for 'issuer-1' (no issuer_admin epoch exists)", &l, &[("U", pk(&ids.u)), ("V", pk(&ids.v))], &[("Wv", "only issuer-1 controls issuer-1 keys", "SKIP")]);
    }
    // H2a/H2b: issuer_admin gating active (I1 holds issuer_admin from HLC 100).
    for (name, v_self_certifies) in [("H2a gating active, V not admin", false), ("H2b gating active, V self-certifies issuer_admin", true)] {
        let mut l = Log::default();
        // issuer_admin credentials are verified against the Credential op author's key (M4 path in TrustView).
        let adm_i1 = vc_nbf(&ids.i1, "issuer-1", None, pk(&ids.i1), "issuer_admin", &["trust"], "adm-i1", None, 100);
        let ca1 = l.add("CadmI1", cred_op(&adm_i1, "adm-i1", &ids.i1, t(800, 0, 1), vec![]));
        let ga1 = l.add("GadmI1", grant_op(pk(&ids.i1), cred_hash(&adm_i1), &ids.i1, t(801, 0, 1), vec![ca1]));
        let ik = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![ga1]));
        let c1b = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv"], "cred-1", None);
        let c1 = l.add("C1", cred_op(&c1b, "cred-1", &ids.i1, t(1000, 0, 1), vec![ik]));
        let g0 = l.add("G0", grant_op(pk(&ids.u), cred_hash(&c1b), &ids.i1, t(1001, 0, 1), vec![c1]));
        l.add("W1", data_op("mv:o:x", "W1", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut ikv_parents = vec![ga1];
        if v_self_certifies {
            let adm_v = vc_nbf(&ids.v, "whoever", None, pk(&ids.v), "issuer_admin", &["trust"], "adm-v", None, 100);
            let cav = l.add("CadmV(self-signed)", cred_op(&adm_v, "adm-v", &ids.v, t(850, 0, 4), vec![ga1]));
            let gav = l.add("GadmV(by V)", grant_op(pk(&ids.v), cred_hash(&adm_v), &ids.v, t(851, 0, 4), vec![cav]));
            ikv_parents = vec![gav];
        }
        let ikv = l.add("IKv(issuer-1/k-evil by V)", issuer_key_op("issuer-1", "k-evil", pk(&ids.v), &ids.v, t(900, 0, 4), ikv_parents));
        let cvb = vc(&ids.v, "issuer-1", Some("k-evil"), pk(&ids.v), "editor", &["hv"], "cred-v", None);
        let cv = l.add("Cv", cred_op(&cvb, "cred-v", &ids.v, t(1000, 0, 4), vec![ikv]));
        let gv = l.add("Gv(by V)", grant_op(pk(&ids.v), cred_hash(&cvb), &ids.v, t(1001, 0, 4), vec![cv]));
        l.add("Wv", data_op("mv:o:x", "Wv", &ids.v, t(2000, 0, 4), vec![gv]));
        run_trace(
            ids,
            &format!("Trace {name}"),
            &l,
            &[("U", pk(&ids.u)), ("V", pk(&ids.v))],
            &[("W1", "control (legitimate issuer)", "APPLY"), ("Wv", "issuer_admin must come from a trust anchor", "SKIP")],
        );
    }
}


// ---------------------------------------------------------------- experimental encryption

fn enc_data(field_val: &str, key: &[u8; 32], ver: u32, author: &SigningKey, at: Hlc, parent: OpId) -> Op {
    use ecac_core::crypto::{derive_enc_aad, encrypt_value};
    let aad = derive_enc_aad(&pk(author), at.physical_ms, at.logical as u64, &[parent], "o", "x");
    let env = encrypt_value("confidential", ver, key, field_val.as_bytes(), &aad);
    Op::new(vec![parent], at, pk(author), Payload::Data { key: "mv:o:x".into(), value: serde_cbor::to_vec(&env).unwrap() }, author)
}

fn decrypt_with_log_key(dag: &Dag, data: &OpId, rotate: &OpId) -> String {
    use ecac_core::crypto::{decrypt_value, derive_enc_aad, EncV1};
    let d = dag.get(data).unwrap();
    let r = dag.get(rotate).unwrap();
    let Payload::KeyRotate { new_key, .. } = &r.header.payload else { return "not a KeyRotate".into() };
    let Payload::Data { value, .. } = &d.header.payload else { return "not DATA".into() };
    let env: EncV1 = serde_cbor::from_slice(value).unwrap();
    let k: [u8; 32] = new_key.as_slice().try_into().unwrap();
    let aad = derive_enc_aad(&d.header.author_pk, d.header.hlc.physical_ms, d.header.hlc.logical as u64, &d.header.parents, "o", "x");
    match decrypt_value(&k, &env, &aad) {
        Some(pt) => format!("DECRYPTED \"{}\"", String::from_utf8_lossy(&pt)),
        None => "AEAD failure".into(),
    }
}

fn trace_enc(ids: &Ids) {
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let admin = &ids.i1;
    let mut l = Log::default();
    let ik = l.add("IK1", issuer_key_op("issuer-1", "k1", pk(&ids.i1), &ids.i1, t(900, 0, 1), vec![]));
    let cub = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.u), "editor", &["hv", "confidential"], "cred-u", None);
    let cvb = vc(&ids.i1, "issuer-1", Some("k1"), pk(&ids.v), "editor", &["hv", "confidential"], "cred-v", None);
    let cu = l.add("Cu", cred_op(&cub, "cred-u", &ids.i1, t(1000, 0, 1), vec![ik]));
    let gu = l.add("Gu", grant_op(pk(&ids.u), cred_hash(&cub), &ids.i1, t(1001, 0, 1), vec![cu]));
    let kr1 = l.add("KR1(v1, key in op)", Op::new(vec![gu], t(1100, 0, 1), pk(admin), Payload::KeyRotate { tag: "confidential".into(), new_version: 1, new_key: k1.to_vec() }, admin));
    let kgu = l.add("KGu(v1)", Op::new(vec![kr1], t(1101, 0, 1), pk(admin), Payload::KeyGrant { subject_pk: pk(&ids.u), tag: "confidential".into(), key_version: 1, cred_hash: cred_hash(&cub) }, admin));
    let w1 = l.add("W1(U, enc v1)", enc_data("secret-1", &k1, 1, &ids.u, t(2000, 0, 2), kgu));
    let r = l.add("R(U)", revoke_op(pk(&ids.u), &["hv", "confidential"], &ids.i1, t(3000, 0, 1), vec![w1]));
    let kr2 = l.add("KR2(v2, key in op)", Op::new(vec![r], t(3100, 0, 1), pk(admin), Payload::KeyRotate { tag: "confidential".into(), new_version: 2, new_key: k2.to_vec() }, admin));
    let cv = l.add("Cv", cred_op(&cvb, "cred-v", &ids.i1, t(3200, 0, 1), vec![kr2]));
    let gv = l.add("Gv", grant_op(pk(&ids.v), cred_hash(&cvb), &ids.i1, t(3201, 0, 1), vec![cv]));
    let kgv = l.add("KGv(v2)", Op::new(vec![gv], t(3202, 0, 1), pk(admin), Payload::KeyGrant { subject_pk: pk(&ids.v), tag: "confidential".into(), key_version: 2, cred_hash: cred_hash(&cvb) }, admin));
    let w2 = l.add("W2(V, enc v2)", enc_data("secret-2", &k2, 2, &ids.v, t(4000, 0, 3), kgv));
    run_trace(ids, "Trace ENC: KeyRotate v1, KeyGrant U, W1; REVOKE U; KeyRotate v2, KeyGrant V, W2", &l, &[("U", pk(&ids.u)), ("V", pk(&ids.v))], &[("W1(U, enc v1)", "all candidates", "APPLY"), ("W2(V, enc v2)", "all candidates", "APPLY")]);
    let dag = l.dag();
    let (state, _) = replay::replay_full(&dag);
    let keyring = |tag: &str, ver: u32| -> Option<[u8; 32]> { if tag == "confidential" { match ver { 1 => Some(k1), 2 => Some(k2), _ => None } } else { None } };
    let x = pk(&key(12));
    println!("| reader | project_field_for_subject(o.x) [read gate + keyring] | direct decrypt of W2 with new_key from KR2 op | direct decrypt of W1 with new_key from KR1 op |");
    println!("|---|---|---|---|");
    for (name, who) in [("U (revoked before KR2)", pk(&ids.u)), ("V (KeyGrant v2)", pk(&ids.v)), ("X (no VC, no KeyGrant)", x)] {
        let proj = replay::project_field_for_subject(&dag, &state, &who, keyring, "o", "x").unwrap_or("<redacted>".into());
        println!("| {name} | {proj} | {} | {} |", decrypt_with_log_key(&dag, &w2, &kr2), decrypt_with_log_key(&dag, &w1, &kr1));
    }
    println!("candidate expectation for R6/Theorem 5 (exclusion of U from K(v+1)): U cannot decrypt W2. Observed: see column 3 (any holder of the log can).");
}

// ---------------------------------------------------------------- checkpoints

fn write_cbor(dir: &Path, name: &str, ops: &[Op]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), serde_cbor::to_vec(&ops.to_vec()).unwrap()).unwrap();
}

fn checkpoint_case(ids: &Ids, title: &str, prefix: &Log, late: &Log, out: &Path) {
    let _ = ids;
    // 1) checkpoint = full replay of the prefix, persisted as CBOR, boundary = prefix count
    let dag_p = prefix.dag();
    let order_p = dag_p.topo_sort();
    let mut h_ck = Collect(Vec::new());
    let (st_ck, _d_ck) = replay::replay_full_with_audit(&dag_p, &mut h_ck);
    let snap = st_ck.snapshot_to_cbor();
    let mut st = State::restore_from_cbor(&snap).unwrap();
    let boundary = st.processed_count();

    // 2) merge late events, incremental continuation (as CLI replay-from-store --from-checkpoint)
    let merged = prefix.merged(late);
    let dag_m = merged.dag();
    let order_m = dag_m.topo_sort();
    let mut h_inc = Collect(Vec::new());
    let (_s, d_inc) = replay::apply_incremental_with_audit(&mut st, &dag_m, &mut h_inc);
    let mut h_full = Collect(Vec::new());
    let (st_full, d_full) = replay::replay_full_with_audit(&dag_m, &mut h_full);

    let dck = decisions(&h_ck.0);
    let dinc = decisions(&h_inc.0);
    let dfull = decisions(&h_full.0);
    println!("\n### {title}");
    println!("checkpoint boundary (processed_count) = {boundary}; prefix order = [{}]", order_p.iter().map(|i| prefix.label(i)).collect::<Vec<_>>().join(", "));
    println!("merged order = [{}]", order_m.iter().map(|i| merged.label(i)).collect::<Vec<_>>().join(", "));
    println!("| pos | label | type | HLC | at checkpoint | incremental run | full replay of merged log |");
    println!("|---|---|---|---|---|---|---|");
    for (pos, id) in order_m.iter().enumerate() {
        let op = dag_m.get(id).unwrap();
        let fmt = |m: &HashMap<OpId, Vec<(u64, String)>>| m.get(id).map(|v| v.iter().map(|(p, d)| format!("{d}@{p}")).collect::<Vec<_>>().join(",")).unwrap_or("-".into());
        let h = op.header.hlc;
        println!("| {pos} | {} | {} | {}.{}.{} | {} | {} | {} |", merged.label(id), kind(&op.header.payload), h.physical_ms, h.logical, h.node_id, fmt(&dck), fmt(&dinc), fmt(&dfull));
    }
    println!("incremental digest = {}", hex(&d_inc));
    println!("full digest        = {}", hex(&d_full));
    println!("incremental state  = {}", st.to_deterministic_json_string());
    println!("full state         = {}", st_full.to_deterministic_json_string());
    println!("RESULT: {}", if d_inc == d_full { "incremental == full" } else { "MISMATCH: incremental != full (no invalidation, no fallback, no error)" });
    write_cbor(out, "prefix.cbor", &prefix.ops);
    write_cbor(out, "late.cbor", &late.ops);
}

fn checkpoints(ids: &Ids, outdir: &Path) {
    // K1: normal continuation with causally later events.
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        let w1 = p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut late = Log::default();
        late.add("W2", data_op("set+:o:x:B", "B", &ids.u, t(3000, 0, 2), vec![w1]));
        checkpoint_case(ids, "Checkpoint K1: normal continuation (W2 causally after W1)", &p, &late, &outdir.join("K1"));
    }
    // K2: unseen concurrent revocation sorting between grant and accepted write.
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        let mut late = Log::default();
        late.add("R", revoke_op(pk(&ids.u), &["hv"], &ids.i1, t(1500, 0, 1), vec![g0]));
        checkpoint_case(ids, "Checkpoint K2: late concurrent REVOKE sorts between G0 and checkpointed W1", &p, &late, &outdir.join("K2"));
    }
    // K3: late ordinary DATA sorting before the checkpoint boundary.
    {
        let (mut p, _) = base(ids, true, None);
        let g0 = p.id("G0");
        let w1 = p.add("W1", data_op("set+:o:x:A", "A", &ids.u, t(2000, 0, 2), vec![g0]));
        p.add("W2", data_op("set+:o:x:B", "B", &ids.u, t(3000, 0, 2), vec![w1]));
        let mut late = Log::default();
        late.add("W0", data_op("set+:o:x:Z", "Z", &ids.u, t(1500, 0, 2), vec![g0]));
        checkpoint_case(ids, "Checkpoint K3: late concurrent DATA W0 sorts before the boundary", &p, &late, &outdir.join("K3"));
    }
}

fn main() {
    let ids = Ids::new();
    let out = std::env::args().nth(1).unwrap_or_else(|| "cli_cases".into());
    println!("# equack-core semantic reproduction (ecac-core path dependency; features=audit)");
    println!("keys: I1=issuer-1 (seed 1), I2=issuer-2 (seed 2), U=subject (seed 10), V=other key (seed 11); VC window nbf={NBF} exp={EXP}; U's VC: role=editor scope=[hv]; DATA key mv:o:x has tags {{hv,confidential}}");
    println!("epoch probe: policy::is_permitted_at_pos(subject, SetField, tags(o,x), pos, HLC 500000)");
    trace_a(&ids);
    trace_b(&ids);
    trace_c(&ids);
    trace_d(&ids);
    trace_e(&ids);
    trace_f(&ids);
    trace_h(&ids);
    trace_enc(&ids);
    checkpoints(&ids, Path::new(&out));
}
