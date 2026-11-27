//! Attack traces for the threat analysis (replay rules v4, "revocation wins").
//!
//! Adversary capabilities assumed here: every key holder chooses the HLC
//! timestamp, the causal parents and the payload of the events it signs; the
//! network chooses the delivery order. Keys are not forged.
//!
//! Every expected decision follows the rule, not observed output:
//!
//! - A write counts under a GRANT only if it causally follows the GRANT.
//! - An accepted REVOKE wins over every matching epoch whose GRANT does not
//!   causally follow it, and removes every write it had not seen (every write
//!   outside its causal past).
//! - A GRANT issued after the REVOKE was seen reopens access.
//!
//! `reference_v4` is a naive implementation of this rule (breadth-first
//! ancestor search) that cross-checks the library on random histories.
//! `reference_v3` implements the superseded replay-position rule (epochs
//! open and close at canonical positions); it is used only to show which
//! attacks that rule allowed.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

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

const NBF: u64 = 1_000;
const EXP: u64 = 1_000_000_000_000;
const APPLY: &str = "APPLY";
const SKIP: &str = "SKIP";

// ------------------------------------------------------------- identities

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(sk: &SigningKey) -> [u8; 32] {
    vk_to_bytes(&sk.verifying_key())
}
fn t(ms: u64, node: u32) -> Hlc {
    Hlc {
        physical_ms: ms,
        logical: 0,
        node_id: node,
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// I1: operator of issuer-1 (trust, grant and revoke rights).
/// I2: a second administrator with the grant right for issuer-1 only.
/// I3: a key without rights. U1..U3: credential subjects.
struct Ids {
    i1: SigningKey,
    i2: SigningKey,
    i3: SigningKey,
    u: [SigningKey; 3],
}
fn ids() -> Ids {
    Ids {
        i1: key(1),
        i2: key(2),
        i3: key(3),
        u: [key(10), key(11), key(12)],
    }
}
fn cfg(ids: &Ids) -> AuthorityConfig {
    AuthorityConfig::empty()
        .with_trust(pk(&ids.i1), "issuer-1")
        .with_grant(pk(&ids.i1), "issuer-1")
        .with_revoke(pk(&ids.i1))
        .with_grant(pk(&ids.i2), "issuer-1")
}

/// Credential scope of subject k (fixed for the whole file).
fn subject_scope(k: usize) -> &'static [&'static str] {
    match k {
        0 => &["hv"],
        1 => &["mech"],
        _ => &["hv", "mech"],
    }
}
/// Resource tags of the two data keys used here (`policy::tags_for`).
fn key_tags(k: &str) -> BTreeSet<&'static str> {
    match k {
        "mv:o:x" => ["hv", "confidential"].into_iter().collect(),
        "mv:o:s" => ["mech"].into_iter().collect(),
        other => panic!("unexpected key {other}"),
    }
}
fn intersects(a: &[&str], b: &BTreeSet<&str>) -> bool {
    a.iter().any(|x| b.contains(x))
}

// ------------------------------------------------------------- events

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
    fn dag(&self) -> Dag {
        let mut d = Dag::new();
        for op in &self.ops {
            d.insert(op.clone());
        }
        d
    }
}

fn issuer_key_op(ids: &Ids, at: Hlc) -> Op {
    Op::new(
        vec![],
        at,
        pk(&ids.i1),
        Payload::IssuerKey {
            issuer_id: "issuer-1".into(),
            key_id: "k1".into(),
            algo: "EdDSA".into(),
            pubkey: pk(&ids.i1).to_vec(),
            valid_from_ms: 0,
            valid_until_ms: u64::MAX,
            prev_key_id: None,
        },
        &ids.i1,
    )
}
fn vc(ids: &Ids, sub: [u8; 32], scope: &[&str], jti: &str, window: (u64, u64), status: Option<(&str, u64)>) -> Vec<u8> {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"k1"}"#);
    let mut claims = serde_json::json!({
        "sub_pk": hex(&sub), "role": "editor", "scope": scope,
        "nbf": window.0, "exp": window.1, "iss": "issuer-1", "jti": jti
    });
    if let Some((list, idx)) = status {
        claims["status"] = serde_json::json!({"id": list, "index": idx});
    }
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let si = format!("{h}.{p}");
    let sig = ids.i1.sign(si.as_bytes());
    format!("{si}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())).into_bytes()
}
fn cred_hash(b: &[u8]) -> [u8; 32] {
    blake3::hash(b).into()
}
fn cred_op(ids: &Ids, bytes: &[u8], jti: &str, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(
        parents,
        at,
        pk(&ids.i1),
        Payload::Credential {
            cred_id: jti.into(),
            cred_bytes: bytes.to_vec(),
            format: CredentialFormat::Jwt,
        },
        &ids.i1,
    )
}
fn grant_op(sub: [u8; 32], ch: [u8; 32], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
    Op::new(parents, at, pk(author), Payload::Grant { subject_pk: sub, cred_hash: ch }, author)
}
fn revoke_op(sub: [u8; 32], scope: &[&str], author: &SigningKey, at: Hlc, parents: Vec<OpId>) -> Op {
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
fn status_op(ids: &Ids, list: &str, chunk: Vec<u8>, at: Hlc, parents: Vec<OpId>) -> Op {
    let digest: [u8; 32] = Sha256::digest(&chunk).into();
    Op::new(
        parents,
        at,
        pk(&ids.i1),
        Payload::StatusListChunk {
            list_id: list.into(),
            issuer_id: "issuer-1".into(),
            version: 1,
            chunk_index: 0,
            bitset_sha256: digest,
            chunk_bytes: chunk,
        },
        &ids.i1,
    )
}

/// IK (issuer-1 key) -> C (credential of U1, scope [hv], `window`) and,
/// if `grant`, G (accepted GRANT by I1).
fn setup(ids: &Ids, window: (u64, u64), status: Option<(&str, u64)>, grant: bool) -> (Log, [u8; 32]) {
    let mut l = Log::default();
    let ik = l.add("IK", issuer_key_op(ids, t(900, 1)));
    let cb = vc(ids, pk(&ids.u[0]), subject_scope(0), "cred-u1", window, status);
    let c = l.add("C", cred_op(ids, &cb, "cred-u1", t(950, 1), vec![ik]));
    if grant {
        l.add("G", grant_op(pk(&ids.u[0]), cred_hash(&cb), &ids.i1, t(1001, 1), vec![c]));
    }
    (l, cred_hash(&cb))
}

// ------------------------------------------------------------- decisions

/// Library decisions: DATA label -> APPLY / SKIP.
fn decide(log: &Log, cfg: &AuthorityConfig) -> BTreeMap<String, &'static str> {
    let (_s, _d, decisions) = replay_decisions(&log.dag(), cfg);
    decisions
        .iter()
        .map(|d| {
            let v = if matches!(d.kind, DecisionKind::Applied) { APPLY } else { SKIP };
            (log.labels[&d.op_id].clone(), v)
        })
        .collect()
}

/// Strict causal ancestors of every op (breadth-first over parent links).
fn ancestors(log: &Log) -> BTreeMap<OpId, HashSet<OpId>> {
    let by_id: BTreeMap<OpId, &Op> = log.ops.iter().map(|o| (o.op_id, o)).collect();
    let mut out = BTreeMap::new();
    for op in &log.ops {
        let mut seen = HashSet::new();
        let mut q: VecDeque<OpId> = op.header.parents.iter().copied().collect();
        while let Some(x) = q.pop_front() {
            if !seen.insert(x) {
                continue;
            }
            if let Some(p) = by_id.get(&x) {
                q.extend(p.header.parents.iter().copied());
            }
        }
        out.insert(op.op_id, seen);
    }
    out
}

/// Facts the two reference rules need about one op.
enum Fact {
    Grant { subject: usize },
    Revoke { subject: usize, scope: Vec<String> },
    Data { subject: usize, key: String, hlc_ms: u64 },
    Other,
}

/// Classify ops under the fixed configuration `cfg(ids)`: GRANTs by I1 or I2
/// and REVOKEs by I1 are accepted; everything by I3 is ignored. Every
/// credential in this file is valid unless a status list says otherwise,
/// which `revoked_subjects` lists.
fn facts(ids: &Ids, log: &Log) -> BTreeMap<OpId, Fact> {
    let subj = |p: &[u8; 32]| ids.u.iter().position(|k| pk(k) == *p);
    let (i1, i2) = (pk(&ids.i1), pk(&ids.i2));
    log.ops
        .iter()
        .map(|op| {
            let a = op.header.author_pk;
            let f = match &op.header.payload {
                Payload::Grant { subject_pk, .. } if a == i1 || a == i2 => match subj(subject_pk) {
                    Some(s) => Fact::Grant { subject: s },
                    None => Fact::Other,
                },
                Payload::Revoke { subject_pk, scope_tags, .. } if a == i1 => match subj(subject_pk) {
                    Some(s) => Fact::Revoke {
                        subject: s,
                        scope: scope_tags.clone(),
                    },
                    None => Fact::Other,
                },
                Payload::Data { key, .. } => match subj(&a) {
                    Some(s) => Fact::Data {
                        subject: s,
                        key: key.clone(),
                        hlc_ms: op.hlc().physical_ms,
                    },
                    None => Fact::Other,
                },
                _ => Fact::Other,
            };
            (op.op_id, f)
        })
        .collect()
}

fn scope_meets(revoke_scope: &[String], subject: usize) -> bool {
    revoke_scope.iter().any(|t| subject_scope(subject).contains(&t.as_str()))
}

/// Rules v4, implemented naively. `window` is the credential window of every
/// subject; `revoked_subjects` are subjects whose credential a status list
/// revokes (no epoch at all).
fn reference_v4(ids: &Ids, log: &Log, window: (u64, u64), revoked_subjects: &[usize]) -> BTreeMap<String, &'static str> {
    let f = facts(ids, log);
    let anc = ancestors(log);
    let mut out = BTreeMap::new();
    for op in &log.ops {
        let Fact::Data { subject, key, hlc_ms } = &f[&op.op_id] else {
            continue;
        };
        let w = op.op_id;
        let in_window = *hlc_ms >= window.0 && *hlc_ms < window.1;
        let in_scope = intersects(subject_scope(*subject), &key_tags(key));
        let covered = !revoked_subjects.contains(subject)
            && in_window
            && in_scope
            && log.ops.iter().any(|g| {
                matches!(f[&g.op_id], Fact::Grant { subject: s } if s == *subject)
                    && anc[&w].contains(&g.op_id)
                    && log.ops.iter().all(|r| match &f[&r.op_id] {
                        Fact::Revoke { subject: s, scope }
                            if s == subject && scope_meets(scope, *subject) && !anc[&g.op_id].contains(&r.op_id) =>
                        {
                            anc[&r.op_id].contains(&w)
                        }
                        _ => true,
                    })
            });
        out.insert(log.labels[&w].clone(), if covered { APPLY } else { SKIP });
    }
    out
}

/// The superseded rule (v3), for comparison: epochs open at the GRANT's
/// canonical position and close at the position of the first later
/// matching REVOKE.
fn reference_v3(ids: &Ids, log: &Log, window: (u64, u64), revoked_subjects: &[usize]) -> BTreeMap<String, &'static str> {
    let f = facts(ids, log);
    let order = log.dag().topo_sort();
    let mut open: BTreeMap<usize, Vec<(usize, Option<usize>)>> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for (pos, id) in order.iter().enumerate() {
        match &f[id] {
            Fact::Grant { subject } => open.entry(*subject).or_default().push((pos, None)),
            Fact::Revoke { subject, scope } => {
                if scope_meets(scope, *subject) {
                    for e in open.entry(*subject).or_default().iter_mut() {
                        if e.1.is_none() {
                            e.1 = Some(pos);
                        }
                    }
                }
            }
            Fact::Data { subject, key, hlc_ms } => {
                let ok = !revoked_subjects.contains(subject)
                    && *hlc_ms >= window.0
                    && *hlc_ms < window.1
                    && intersects(subject_scope(*subject), &key_tags(key))
                    && open
                        .get(subject)
                        .map_or(false, |eps| eps.iter().any(|(s, e)| *s < pos && e.map_or(true, |e| pos < e)));
                out.insert(log.labels[id].clone(), if ok { APPLY } else { SKIP });
            }
            Fact::Other => {}
        }
    }
    out
}

fn count(d: &BTreeMap<String, &'static str>, prefix: &str, v: &str) -> usize {
    d.iter().filter(|(k, x)| k.starts_with(prefix) && **x == v).count()
}

// ============================================================ attack traces

/// Backdating past a revocation. U1 writes W0..W2; the operator revokes U1
/// with a REVOKE that cites W2 (it had seen U1's writes; W2 even carries a
/// LATER timestamp than the REVOKE). U1, who has seen the REVOKE, then
/// writes X0..X19 from its old frontier (parent W2, not the REVOKE) with
/// timestamps before the REVOKE, five of them even before W0. Y0..Y4 cite
/// the REVOKE.
#[test]
fn backdated_writes_after_revocation_are_removed() {
    let ids = ids();
    let cfg = cfg(&ids);
    let (mut l, _) = setup(&ids, (NBF, EXP), None, true);
    let g = l.id_of("G");
    let w0 = l.add("W0", data_op("mv:o:x", "W0", &ids.u[0], t(2000, 10), vec![g]));
    let w1 = l.add("W1", data_op("mv:o:x", "W1", &ids.u[0], t(2100, 10), vec![w0]));
    let w2 = l.add("W2", data_op("mv:o:x", "W2", &ids.u[0], t(9000, 10), vec![w1]));
    let r = l.add("R", revoke_op(pk(&ids.u[0]), &["hv"], &ids.i1, t(5000, 1), vec![w2]));
    for i in 0..20u64 {
        // 15 writes in (W2, R) by timestamp, 5 before W0.
        let ms = if i < 15 { 4000 + 10 * i } else { 1100 + i };
        l.add(&format!("X{i}"), data_op("mv:o:x", &format!("X{i}"), &ids.u[0], t(ms, 10), vec![w2]));
    }
    for i in 0..5u64 {
        l.add(&format!("Y{i}"), data_op("mv:o:x", &format!("Y{i}"), &ids.u[0], t(6000 + i, 10), vec![r]));
    }

    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, (NBF, EXP), &[]), "library vs reference");
    assert_eq!(count(&got, "W", APPLY), 3, "writes the revoker had seen stay");
    assert_eq!(count(&got, "X", SKIP), 20, "backdated writes are removed");
    assert_eq!(count(&got, "Y", SKIP), 5, "writes after the REVOKE are removed");

    // The superseded rule applied every backdated write that sorts before R.
    let old = reference_v3(&ids, &l, (NBF, EXP), &[]);
    assert_eq!(count(&old, "X", APPLY), 20, "v3 accepted the backdated writes");
    println!("EVIDENCE backdating: v4 removes 20/20 backdated writes; v3 applied {}/20", count(&old, "X", APPLY));
}

/// A second administrator re-grants U1 concurrently with the operator's
/// REVOKE and stamps the GRANT far in the future so that it sorts after the
/// REVOKE. The concurrent GRANT does not reopen access. A GRANT that cites
/// the REVOKE does.
#[test]
fn concurrent_future_dated_regrant_does_not_reopen() {
    let ids = ids();
    let cfg = cfg(&ids);
    let (mut l, ch) = setup(&ids, (NBF, EXP), None, true);
    let g = l.id_of("G");
    let w = l.add("W", data_op("mv:o:x", "W", &ids.u[0], t(2000, 10), vec![g]));
    let r = l.add("R", revoke_op(pk(&ids.u[0]), &["hv"], &ids.i1, t(3000, 1), vec![w]));
    let g2 = l.add("G2", grant_op(pk(&ids.u[0]), ch, &ids.i2, t(900_000_000, 2), vec![w]));
    l.add("A", data_op("mv:o:x", "A", &ids.u[0], t(900_000_100, 10), vec![g2]));
    l.add("B", data_op("mv:o:x", "B", &ids.u[0], t(900_000_200, 10), vec![g2, r]));
    let g3 = l.add("G3", grant_op(pk(&ids.u[0]), ch, &ids.i2, t(3500, 2), vec![r]));
    l.add("C", data_op("mv:o:x", "C", &ids.u[0], t(3600, 10), vec![g3]));

    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, (NBF, EXP), &[]), "library vs reference");
    assert_eq!((got["W"], got["A"], got["B"], got["C"]), (APPLY, SKIP, SKIP, APPLY));
    let old = reference_v3(&ids, &l, (NBF, EXP), &[]);
    assert_eq!((old["A"], old["B"]), (APPLY, APPLY), "v3: the future-dated GRANT reopened access");
}

/// U1 writes P before its GRANT has reached it (P cites only the credential)
/// but stamps P after the GRANT. P is denied; Q, which follows the GRANT, is
/// applied.
#[test]
fn writes_made_before_the_grant_was_seen_are_denied() {
    let ids = ids();
    let cfg = cfg(&ids);
    let (mut l, _) = setup(&ids, (NBF, EXP), None, true);
    let (c, g) = (l.id_of("C"), l.id_of("G"));
    l.add("P", data_op("mv:o:x", "P", &ids.u[0], t(5000, 10), vec![c]));
    l.add("Q", data_op("mv:o:x", "Q", &ids.u[0], t(5001, 10), vec![g]));
    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, (NBF, EXP), &[]), "library vs reference");
    assert_eq!((got["P"], got["Q"]), (SKIP, APPLY));
}

/// Residual risk: the credential window [NBF, 3000) is checked against the
/// write's own timestamp, which its author chooses. After expiry, U1 writes
/// E with a timestamp inside the window; replay cannot tell, and E applies.
/// A REVOKE issued at expiry removes such writes (F), because the revoker had
/// not seen them.
#[test]
fn expiry_is_only_as_strong_as_author_clocks() {
    let ids = ids();
    let cfg = cfg(&ids);
    let window = (NBF, 3_000);
    let (mut l, _) = setup(&ids, window, None, true);
    let g = l.id_of("G");
    let w = l.add("W", data_op("mv:o:x", "W", &ids.u[0], t(2000, 10), vec![g]));
    l.add("E", data_op("mv:o:x", "E", &ids.u[0], t(2500, 10), vec![w]));
    l.add("LATE", data_op("mv:o:x", "LATE", &ids.u[0], t(3500, 10), vec![w]));
    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, window, &[]), "library vs reference");
    assert_eq!((got["W"], got["E"], got["LATE"]), (APPLY, APPLY, SKIP));

    // Mitigation: revoke at expiry.
    l.add("R", revoke_op(pk(&ids.u[0]), &["hv"], &ids.i1, t(3000, 1), vec![w]));
    l.add("F", data_op("mv:o:x", "F", &ids.u[0], t(2600, 10), vec![w]));
    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, window, &[]), "library vs reference");
    assert_eq!((got["W"], got["E"], got["F"]), (APPLY, SKIP, SKIP));
}

/// A status list that marks U1's credential revoked removes every write that
/// relies on it, before and after the status event, including honest ones.
#[test]
fn status_revocation_removes_every_write_of_the_credential() {
    let ids = ids();
    let cfg = cfg(&ids);
    let (mut l, _) = setup(&ids, (NBF, EXP), Some(("list-1", 0)), true);
    let g = l.id_of("G");
    let w = l.add("W", data_op("mv:o:x", "W", &ids.u[0], t(2000, 10), vec![g]));
    let s = l.add("S", status_op(&ids, "list-1", vec![0b0000_0001], t(3000, 1), vec![w]));
    l.add("X", data_op("mv:o:x", "X", &ids.u[0], t(2500, 10), vec![w]));
    l.add("Y", data_op("mv:o:x", "Y", &ids.u[0], t(4000, 10), vec![s]));
    let got = decide(&l, &cfg);
    assert_eq!(got, reference_v4(&ids, &l, (NBF, EXP), &[0]), "library vs reference");
    assert_eq!((got["W"], got["X"], got["Y"]), (SKIP, SKIP, SKIP));
}

// ======================================================= random histories

/// xorshift64*, seeded; deterministic across platforms.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone, Copy)]
enum Who {
    I1,
    I2,
    I3,
}
#[derive(Clone)]
enum Step {
    Grant(Who, usize),
    Revoke(Who, usize, &'static [&'static str]),
    Data(usize, &'static str),
}
/// A history without timestamps: setup (IK, three credentials), then steps
/// whose parents are indices into the full event list.
struct Shape {
    steps: Vec<(Step, Vec<usize>)>,
}

const SETUP: usize = 4; // IK, C1, C2, C3

fn random_shape(rng: &mut Rng, n: usize) -> Shape {
    let mut steps = Vec::new();
    for i in 0..n {
        let total = SETUP + i;
        let step = match rng.below(10) {
            0..=1 => Step::Grant(if rng.below(4) == 0 { Who::I2 } else { Who::I1 }, rng.below(3) as usize),
            2 => Step::Grant(Who::I3, rng.below(3) as usize),
            3 => {
                let scope: &'static [&'static str] = match rng.below(3) {
                    0 => &["hv"],
                    1 => &["mech"],
                    _ => &["hv", "mech"],
                };
                Step::Revoke(if rng.below(5) == 0 { Who::I3 } else { Who::I1 }, rng.below(3) as usize, scope)
            }
            _ => Step::Data(rng.below(3) as usize, if rng.below(2) == 0 { "mv:o:x" } else { "mv:o:s" }),
        };
        // One or two parents, biased towards recent events but reaching back.
        let mut parents = BTreeSet::new();
        for _ in 0..(1 + rng.below(2)) {
            let back = if rng.below(3) == 0 { rng.below(total as u64) } else { rng.below(4u64.min(total as u64)) };
            parents.insert(total - 1 - back as usize);
        }
        steps.push((step, parents.into_iter().collect()));
    }
    Shape { steps }
}

fn signer(ids: &Ids, w: Who) -> &SigningKey {
    match w {
        Who::I1 => &ids.i1,
        Who::I2 => &ids.i2,
        Who::I3 => &ids.i3,
    }
}

/// Build the history with timestamp `ts(i)` for step i (setup fixed).
fn build(ids: &Ids, shape: &Shape, ts: &dyn Fn(usize) -> u64) -> Log {
    let mut l = Log::default();
    let mut idx: Vec<OpId> = Vec::new();
    idx.push(l.add("IK", issuer_key_op(ids, t(900, 1))));
    let mut hashes = Vec::new();
    for k in 0..3 {
        let cb = vc(ids, pk(&ids.u[k]), subject_scope(k), &format!("cred-u{}", k + 1), (NBF, EXP), None);
        hashes.push(cred_hash(&cb));
        idx.push(l.add(&format!("C{}", k + 1), cred_op(ids, &cb, &format!("cred-u{}", k + 1), t(950, 1), vec![idx[0]])));
    }
    for (i, (step, parents)) in shape.steps.iter().enumerate() {
        let ps: Vec<OpId> = parents.iter().map(|&p| idx[p]).collect();
        let at = |node| t(ts(i), node);
        let op = match step {
            Step::Grant(w, s) => grant_op(pk(&ids.u[*s]), hashes[*s], signer(ids, *w), at(2), ps),
            Step::Revoke(w, s, scope) => revoke_op(pk(&ids.u[*s]), scope, signer(ids, *w), at(1), ps),
            Step::Data(s, k) => data_op(k, &format!("E{i}"), &ids.u[*s], at(10 + *s as u32), ps),
        };
        idx.push(l.add(&format!("E{i}"), op));
    }
    l
}

/// The library equals the naive reference on random histories, and its
/// decisions do not change when every non-setup timestamp is reassigned:
/// in creation order, at random, and in reverse creation order. The
/// superseded rule (v3) is shown to depend on the assignment.
#[test]
fn random_histories_match_reference_and_ignore_timestamps() {
    random_histories(40);
}

/// Evidence run (full suite, `--include-ignored`): 500 histories.
#[test]
#[ignore]
fn random_histories_match_reference_and_ignore_timestamps_full() {
    random_histories(500);
}

fn random_histories(n_histories: usize) {
    let ids = ids();
    let cfg = cfg(&ids);
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    let (mut histories, mut data_decisions, mut applied) = (0usize, 0usize, 0usize);
    let (mut v3_dependent, mut v3_flips) = (0usize, 0usize);
    for _ in 0..n_histories {
        let shape = random_shape(&mut rng, 30);
        let seed = rng.next();
        let creation = |i: usize| 2_000 + 10 * i as u64;
        let random = move |i: usize| {
            let mut r = Rng(seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            1_100 + r.below(900_000_000)
        };
        let reverse = |i: usize| 900_000_000 - 10 * i as u64;
        let mut by_assignment = Vec::new();
        let mut v3_by_assignment = Vec::new();
        let assignments: [&dyn Fn(usize) -> u64; 3] = [&creation, &random, &reverse];
        for ts in assignments {
            let l = build(&ids, &shape, ts);
            let got = decide(&l, &cfg);
            assert_eq!(got, reference_v4(&ids, &l, (NBF, EXP), &[]), "library vs reference");
            v3_by_assignment.push(reference_v3(&ids, &l, (NBF, EXP), &[]));
            by_assignment.push(got);
        }
        assert_eq!(by_assignment[0], by_assignment[1], "creation vs random timestamps");
        assert_eq!(by_assignment[0], by_assignment[2], "creation vs reversed timestamps");
        histories += 1;
        data_decisions += by_assignment[0].len();
        applied += by_assignment[0].values().filter(|v| **v == APPLY).count();
        let flips = v3_by_assignment[1..]
            .iter()
            .map(|d| d.iter().filter(|(k, v)| v3_by_assignment[0][*k] != **v).count())
            .max()
            .unwrap_or(0);
        if flips > 0 {
            v3_dependent += 1;
            v3_flips += flips;
        }
    }
    println!(
        "EVIDENCE random: {histories} histories, {data_decisions} DATA decisions ({applied} applied); \
         v4 identical under 3 timestamp assignments in every history; \
         v3 changed decisions in {v3_dependent} histories ({v3_flips} decisions)"
    );
    assert!(applied > 0 && applied < data_decisions, "generator exercises both outcomes");
    assert!(v3_dependent > 0, "generator exercises timestamp-dependent v3 outcomes");
}

impl Log {
    fn id_of(&self, label: &str) -> OpId {
        *self
            .labels
            .iter()
            .find(|(_, l)| l.as_str() == label)
            .unwrap_or_else(|| panic!("no label {label}"))
            .0
    }
}
