//! E12 bench: three-node synchronization, IN-PROCESS.
//!
//! This is an in-process synchronization experiment. The three replicas are
//! `Dag` values in one process; a "message" is one event's canonical CBOR
//! encoding handed from one replica to another. There is no network, no
//! wall-clock partition and no failure injection. Message and byte counts
//! describe the event transfer. The timings of scenario 1 are in-process
//! times; they are not network latency and not an industrial validation.
//!
//! Scenario 1 `no_partition` (round-1 workload, unchanged events): three
//! writers create 1,000 DATA events each; every replica receives the other
//! replicas' events; all replicas must reach the same state digest. The
//! workload has no control events and is replayed under the explicit
//! `legacy-compat` mode, i.e. outside the credential-enforcement guarantee.
//!
//! Scenario 2 `partition_revoke` (revision round 2; replaces the round-1
//! scenario, which contained a REVOKE but no GRANT, so that every DATA event
//! was denied). Enforced mode, one pinned configuration at every replica:
//!
//!   issuer I   publishes its IssuerKey and status list (trust_for I)
//!   operator O grants credentials of I and holds the revoke right
//!   subjects U and W hold editor credentials of I with scope [mech]
//!
//! Shared prefix (every replica has it before the partition), one causal
//! chain: IssuerKey, status list v1 (no bit set), CRED_U, GRANT_U (by O),
//! CRED_W, GRANT_W (by O), then 200 DATA events alternating U and W
//! (`set+:o:s:<elem>`, tags {mech}), HLC (2000 + i, 0, node).
//!
//! Partition {A, B} | {C}, starting at the prefix head H:
//!   A: O issues REVOKE(U, editor, [mech]); parent H; HLC (20000, 0, 1).
//!   B: W writes 400 DATA events; chain from H; HLC (19500 + 5i, 0, 2).
//!   C: U writes 300 DATA events offline; chain from H;
//!      i < 50:  HLC (19000 + 10i, 0, 3)          sorts BEFORE the REVOKE
//!      i >= 50: HLC (20500 + 2(i - 50), 0, 3)   sorts AFTER the REVOKE
//!   During the partition A and B exchange their events; C is isolated.
//!
//! Canonical placement: the three partition branches share the parent H
//! and each branch is a chain with increasing HLC, so the canonical order
//! (Kahn order, ties by (HLC, OpId)) merges the branches by HLC. U's first
//! 50 offline writes (HLC <= 19490) sort before the REVOKE (HLC 20000); its
//! last 250 (HLC >= 20500) sort after it. Replay rules v4 decide causally
//! ("revocation wins"): every offline write of U is concurrent with the
//! REVOKE, which had not seen it, so the timestamps do not matter.
//! Expected decisions after healing:
//!   prefix DATA (200)              authorized (in the REVOKE's causal past)
//!   W's offline DATA (400)         authorized (another subject)
//!   U's early offline DATA (50)    revoked_cred (sorts before the REVOKE
//!                                  but was not seen by it; under rules v3
//!                                  these 50 writes were authorized)
//!   U's late offline DATA (250)    revoked_cred
//! Local views before healing: A and B hold the same events (600 DATA,
//! all authorized, same digest); C holds the prefix and U's 300 offline
//! writes and applies all 500 DATA events because it has not received the
//! REVOKE.
//!
//! Healing: every replica receives the events it lacks (A and B pull U's
//! offline writes from C; C pulls the REVOKE and W's writes from A), in
//! three delivery orders: `forward` (creation order), `reverse` (children
//! before parents; exercises pending staging) and `shuffled` (seeded
//! Fisher-Yates). For every order and replica the harness checks that all
//! events are activated, every DATA decision equals the expectation above,
//! and that state and decision digests agree across replicas and orders.
//!
//! Output (a new directory; result CSVs are written only if every check
//! passes, `validation.json` always):
//!   no_partition.csv        scenario 1, round-1 columns plus mode and digest
//!   partition_summary.csv   scenario 2, one row per delivery order
//!   partition_views.csv     per replica, before and after healing
//!   partition_transfer.csv  messages and bytes per phase and link
//!   validation.json         parameters, checks, expected counts
//!
//! Usage:
//!   bench_sync --out-dir <new-dir> [--seed <u64>]

#[path = "r2fixture/mod.rs"]
mod r2fixture;

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use ecac_core::authority::AuthorityConfig;
use ecac_core::crypto::vk_to_bytes;
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, OpId, Payload};
use ecac_core::replay::{self, DecisionDigest, REPLAY_RULES_VERSION};
use ecac_core::serialize::canonical_cbor;
use ed25519_dalek::SigningKey;

use r2fixture::files::hex;
use r2fixture::{
    credential_op, data_op, grant_op, hlc, issuer_key_op, jwt, key_pair, pk, revoke_op, status_op,
    CRED_EXP_MS,
};

fn usage() -> ! {
    eprintln!("usage: bench_sync --out-dir <new-dir> [--seed <u64>]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut out_dir: Option<PathBuf> = None;
    let mut seed: u64 = 99;
    let mut i = 1;
    while i < args.len() {
        let v = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--out-dir" => out_dir = v.map(PathBuf::from),
            "--seed" => seed = v.and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--out" => {
                eprintln!(
                    "bench_sync: --out <csv> was replaced by --out-dir <new-dir> in revision round 2 \
                     (the partition scenario changed; see the module documentation)"
                );
                std::process::exit(2);
            }
            _ => usage(),
        }
        i += 2;
    }
    let Some(out_dir) = out_dir else { usage() };
    if out_dir.exists() {
        eprintln!("refusing to overwrite existing path: {}", out_dir.display());
        std::process::exit(2);
    }
    fs::create_dir_all(&out_dir).expect("create output dir");

    let mut checks = Checks::default();

    // ---------------------------------------------------------- scenario 1
    let s1 = scenario_no_partition();
    checks.add("no_partition: replicas agree", s1.agree, s1.digest_hex.clone());
    eprintln!(
        "scenario 1 (in-process): converge={}ms bytes={} msgs={} replay={}ms digest={}",
        s1.converge_ms, s1.bytes_sent, s1.msg_count, s1.replay_ms, s1.digest_hex
    );

    // ---------------------------------------------------------- scenario 2
    let p = build_partition(seed);
    let s2 = run_partition(&p, seed, &mut checks);

    // ---------------------------------------------------------- outputs
    let validation = serde_json::json!({
        "experiment": "in-process synchronization (three Dag replicas in one process; no network)",
        "rules_version": REPLAY_RULES_VERSION,
        "scenario_1": {
            "name": "no_partition", "mode": "legacy-compat", "seed": 42,
            "events": 3000, "data_events": 3000, "control_events": 0,
        },
        "scenario_2": {
            "name": "partition_revoke", "mode": p.authority.mode().label(), "seed": seed,
            "authority_digest": hex(&p.authority.digest()),
            "events_total": p.universe.len(),
            "data_events": p.expected.len(),
            "control_events": p.universe.len() - p.expected.len(),
            "prefix_events": p.prefix_len,
            "placement": {
                "revoke": "node A, parent = prefix head, HLC (20000, 0, 1)",
                "w_offline": "node B, 400 events, HLC (19500 + 5i, 0, 2)",
                "u_offline_early": "node C, 50 events, HLC (19000 + 10i, 0, 3)",
                "u_offline_late": "node C, 250 events, HLC (20500 + 2(i - 50), 0, 3)",
            },
            "expected_after_heal": expected_counts(&p),
            "delivery_orders": ["forward", "reverse", "shuffled"],
        },
        "ok": checks.ok(),
        "checks": checks.json(),
    });
    fs::write(
        out_dir.join("validation.json"),
        serde_json::to_string_pretty(&validation).unwrap() + "\n",
    )
    .expect("write validation.json");
    if !checks.ok() {
        eprintln!("bench_sync: validation FAILED; see {}", out_dir.join("validation.json").display());
        std::process::exit(1);
    }

    fs::write(
        out_dir.join("no_partition.csv"),
        format!(
            "scenario,nodes,ops,partition_s,converge_ms,bytes_sent,msg_count,replay_ms,digest_prefix,mode,state_digest\n\
             no_partition,3,3000,0,{},{},{},{},{},legacy-compat,{}\n",
            s1.converge_ms,
            s1.bytes_sent,
            s1.msg_count,
            s1.replay_ms,
            &s1.digest_hex[..16],
            s1.digest_hex
        ),
    )
    .expect("write no_partition.csv");
    fs::write(out_dir.join("partition_summary.csv"), s2.summary).expect("write summary");
    fs::write(out_dir.join("partition_views.csv"), s2.views).expect("write views");
    fs::write(out_dir.join("partition_transfer.csv"), s2.transfer).expect("write transfer");
    eprintln!("bench_sync: ok, wrote {}", out_dir.display());
}

// ------------------------------------------------------------------ checks

#[derive(Default)]
struct Checks {
    list: Vec<(String, bool, String)>,
}
impl Checks {
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        if !ok {
            eprintln!("CHECK FAILED: {name}: {detail}");
        }
        self.list.push((name.to_string(), ok, detail));
    }
    fn ok(&self) -> bool {
        self.list.iter().all(|c| c.1)
    }
    fn json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.list
                .iter()
                .map(|(n, ok, d)| serde_json::json!({"check": n, "ok": ok, "detail": d}))
                .collect(),
        )
    }
}

// ------------------------------------------------------------------ scenario 1

struct S1 {
    converge_ms: u64,
    bytes_sent: u64,
    msg_count: u64,
    replay_ms: u64,
    digest_hex: String,
    agree: bool,
}

/// Scenario 1: 3 nodes, 3000 ops (1000 per node), no partition. Events are
/// unchanged from round 1 (seed 42).
fn scenario_no_partition() -> S1 {
    let n_per_node = 1000usize;

    let sks: Vec<SigningKey> = (0..3).map(|i| key_pair(42, format!("writer/{i}").as_bytes())).collect();
    let pks: Vec<[u8; 32]> = sks.iter().map(|sk| vk_to_bytes(&sk.verifying_key())).collect();

    // Each node generates its own ops (independent chains).
    let mut all_ops: Vec<Vec<Op>> = Vec::new();
    for node_idx in 0..3 {
        let mut ops = Vec::with_capacity(n_per_node);
        let mut parents: Vec<OpId> = vec![];
        for i in 0..n_per_node {
            let payload = Payload::Data {
                key: format!("set+:o:x:n{}v{}", node_idx, i),
                value: vec![],
            };
            // Hlc::new(physical_ms, node_id): round-1 event encoding.
            let hlc = Hlc::new(1_000 + (i as u64) * 3 + node_idx as u64, (i as u32) + 1);
            let op = Op::new(parents.clone(), hlc, pks[node_idx], payload, &sks[node_idx]);
            parents = vec![op.op_id];
            ops.push(op);
        }
        all_ops.push(ops);
    }

    let mut dags: Vec<Dag> = vec![Dag::new(), Dag::new(), Dag::new()];
    for (node_idx, ops) in all_ops.iter().enumerate() {
        for op in ops {
            dags[node_idx].insert(op.clone());
        }
    }

    // Each node sends its ops to the other two (in-process).
    let t0 = Instant::now();
    let mut bytes_sent: u64 = 0;
    let mut msg_count: u64 = 0;
    for src in 0..3 {
        for dst in 0..3 {
            if src == dst {
                continue;
            }
            let dst_known: HashSet<OpId> = dags[dst].topo_sort().into_iter().collect();
            for op in &all_ops[src] {
                if !dst_known.contains(&op.op_id) {
                    let cbor = canonical_cbor(op);
                    bytes_sent += cbor.len() as u64;
                    msg_count += 1;
                    dags[dst].insert(op.clone());
                }
            }
        }
    }
    let converge_ms = t0.elapsed().as_millis() as u64;

    // No control events: explicit legacy mode, outside the
    // credential-enforcement guarantee.
    let legacy = AuthorityConfig::legacy_compat();
    let t1 = Instant::now();
    let digests: Vec<[u8; 32]> = dags
        .iter()
        .map(|d| replay::replay_full_with_config(d, &legacy).1)
        .collect();
    let replay_ms = t1.elapsed().as_millis() as u64;

    S1 {
        converge_ms,
        bytes_sent,
        msg_count,
        replay_ms,
        digest_hex: hex(&digests[0]),
        agree: digests[0] == digests[1] && digests[1] == digests[2],
    }
}

// ------------------------------------------------------------------ scenario 2

const ISSUER: &str = "issuer-I";
const LIST: &str = "sync-status";
const PREFIX_WRITES: u64 = 200;
const REVOKE_MS: u64 = 20_000;
const W_OFFLINE: u64 = 400;
const U_EARLY: u64 = 50;
const U_LATE: u64 = 250;
const NODE_A: u32 = 1;
const NODE_B: u32 = 2;
const NODE_C: u32 = 3;

struct PartitionFixture {
    authority: AuthorityConfig,
    prefix_len: usize,
    /// Every event in creation order: prefix, REVOKE, W offline, U offline.
    universe: Vec<Op>,
    /// Events each replica holds when the partition ends (before healing).
    at_partition: [Vec<OpId>; 3],
    /// Replica that created each event (0 = A, 1 = B, 2 = C).
    origin: BTreeMap<OpId, usize>,
    /// Expected decision label of every DATA event after healing.
    expected: BTreeMap<OpId, &'static str>,
}

fn build_partition(seed: u64) -> PartitionFixture {
    let issuer = key_pair(seed, b"sync/issuer");
    let operator = key_pair(seed, b"sync/operator");
    let u = key_pair(seed, b"sync/subject-u");
    let w = key_pair(seed, b"sync/subject-w");
    let authority = AuthorityConfig::empty()
        .with_trust(pk(&issuer), ISSUER)
        .with_grant(pk(&operator), ISSUER)
        .with_revoke(pk(&operator));

    let mut expected: BTreeMap<OpId, &'static str> = BTreeMap::new();
    let mut origin: BTreeMap<OpId, usize> = BTreeMap::new();
    let parent_of = |v: &Vec<Op>| v.last().map(|o| vec![o.op_id]).unwrap_or_default();

    // Shared prefix (created before the partition; origin A for controls).
    let mut prefix: Vec<Op> = Vec::new();
    let op = issuer_key_op(ISSUER, &issuer, hlc(1_000, 0, NODE_A), vec![]);
    prefix.push(op);
    let op = status_op(ISSUER, LIST, 1, &[], &issuer, hlc(1_001, 0, NODE_A), parent_of(&prefix));
    prefix.push(op);
    let cred_u = jwt(&issuer, ISSUER, pk(&u), &["mech"], "sync-cred-u", (LIST, 1), 1_500, CRED_EXP_MS);
    let op = credential_op(&cred_u, "sync-cred-u", &issuer, hlc(1_002, 0, NODE_A), parent_of(&prefix));
    prefix.push(op);
    let op = grant_op(pk(&u), &cred_u, &operator, hlc(1_003, 0, NODE_A), parent_of(&prefix));
    prefix.push(op);
    let cred_w = jwt(&issuer, ISSUER, pk(&w), &["mech"], "sync-cred-w", (LIST, 2), 1_500, CRED_EXP_MS);
    let op = credential_op(&cred_w, "sync-cred-w", &issuer, hlc(1_004, 0, NODE_A), parent_of(&prefix));
    prefix.push(op);
    let op = grant_op(pk(&w), &cred_w, &operator, hlc(1_005, 0, NODE_A), parent_of(&prefix));
    prefix.push(op);
    for op in &prefix {
        origin.insert(op.op_id, 0);
    }
    for i in 0..PREFIX_WRITES {
        let (sk, tag, node, org) = if i % 2 == 0 { (&u, "u", NODE_C, 2) } else { (&w, "w", NODE_B, 1) };
        let op = data_op(
            &format!("set+:o:s:{tag}-pre-{i}"),
            "",
            sk,
            hlc(2_000 + i, 0, node),
            parent_of(&prefix),
        );
        expected.insert(op.op_id, "authorized");
        origin.insert(op.op_id, org);
        prefix.push(op);
    }
    let head = prefix.last().expect("prefix").op_id;
    let prefix_ids: Vec<OpId> = prefix.iter().map(|o| o.op_id).collect();

    // A: the operator's REVOKE of U.
    let revoke = revoke_op(pk(&u), &["mech"], &operator, hlc(REVOKE_MS, 0, NODE_A), vec![head]);
    origin.insert(revoke.op_id, 0);

    // B: W's offline writes.
    let mut w_off: Vec<Op> = Vec::new();
    let mut tail = head;
    for i in 0..W_OFFLINE {
        let op = data_op(&format!("set+:o:s:w-off-{i}"), "", &w, hlc(19_500 + 5 * i, 0, NODE_B), vec![tail]);
        tail = op.op_id;
        expected.insert(op.op_id, "authorized");
        origin.insert(op.op_id, 1);
        w_off.push(op);
    }

    // C: U's offline writes, explicitly placed around the REVOKE.
    let mut u_off: Vec<Op> = Vec::new();
    let mut tail = head;
    for i in 0..(U_EARLY + U_LATE) {
        // Both groups are concurrent with the REVOKE; the timestamps only
        // place them before or after it in the canonical order (rules v4).
        let (ms, label) = if i < U_EARLY {
            (19_000 + 10 * i, "revoked_cred")
        } else {
            (20_500 + 2 * (i - U_EARLY), "revoked_cred")
        };
        let op = data_op(&format!("set+:o:s:u-off-{i}"), "", &u, hlc(ms, 0, NODE_C), vec![tail]);
        tail = op.op_id;
        expected.insert(op.op_id, label);
        origin.insert(op.op_id, 2);
        u_off.push(op);
    }

    // Replica contents at the end of the partition.
    let mut ab: Vec<OpId> = prefix_ids.clone();
    ab.push(revoke.op_id);
    ab.extend(w_off.iter().map(|o| o.op_id));
    let mut c: Vec<OpId> = prefix_ids.clone();
    c.extend(u_off.iter().map(|o| o.op_id));

    let prefix_len = prefix.len();
    let mut universe = prefix;
    universe.push(revoke);
    universe.extend(w_off);
    universe.extend(u_off);

    PartitionFixture {
        authority,
        prefix_len,
        universe,
        at_partition: [ab.clone(), ab, c],
        origin,
        expected,
    }
}

fn expected_counts(p: &PartitionFixture) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for l in p.expected.values() {
        *m.entry(*l).or_insert(0) += 1;
    }
    m
}

/// splitmix64; deterministic and independent of external crates.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn shuffle<T>(v: &mut [T], seed: u64) {
    let mut st = seed;
    for i in (1..v.len()).rev() {
        let j = (splitmix64(&mut st) % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
}

struct View {
    events: usize,
    activated: usize,
    data: usize,
    applied: usize,
    skipped: usize,
    labels: BTreeMap<&'static str, usize>,
    state_digest: [u8; 32],
    decisions_digest: [u8; 32],
    mismatches: usize,
}

/// Replay one replica and compare its decisions with `want` (op -> label).
fn view_of(dag: &Dag, received: usize, cfg: &AuthorityConfig, want: &BTreeMap<OpId, &'static str>) -> View {
    let (_s, state_digest, decisions) = replay::replay_decisions(dag, cfg);
    let mut dd = DecisionDigest::new();
    let mut labels: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut mismatches = 0usize;
    for d in &decisions {
        dd.push_decision(d);
        let l = d.kind.label();
        *labels.entry(l).or_insert(0) += 1;
        if want.get(&d.op_id) != Some(&l) {
            mismatches += 1;
        }
    }
    if decisions.len() != want.len() {
        mismatches += want.len().abs_diff(decisions.len());
    }
    let (_n, decisions_digest) = dd.finish();
    let applied = labels.get("authorized").copied().unwrap_or(0);
    View {
        events: received,
        activated: dag.len(),
        data: decisions.len(),
        applied,
        skipped: decisions.len() - applied,
        labels,
        state_digest,
        decisions_digest,
        mismatches,
    }
}

struct S2 {
    summary: String,
    views: String,
    transfer: String,
}

fn run_partition(p: &PartitionFixture, seed: u64, checks: &mut Checks) -> S2 {
    let cfg = &p.authority;
    let names = ["A", "B", "C"];
    let by_id: BTreeMap<OpId, &Op> = p.universe.iter().map(|o| (o.op_id, o)).collect();
    let size_of = |id: &OpId| canonical_cbor(by_id[id]).len() as u64;

    checks.add(
        "partition: enforced mode",
        cfg.mode() == ecac_core::authority::AuthorizationMode::Enforced,
        cfg.mode().label(),
    );
    let counts = expected_counts(p);
    checks.add(
        "partition: expected counts are 600 authorized / 300 revoked_cred",
        counts.get("authorized") == Some(&600) && counts.get("revoked_cred") == Some(&300) && counts.len() == 2,
        format!("{counts:?}"),
    );

    // Partition-phase transfer: A and B exchange what the other lacks.
    let mut transfer = String::from("delivery_order,phase,sender,receiver,messages,bytes\n");
    let mut partition_msgs = 0u64;
    let mut partition_bytes = 0u64;
    for (recv, send) in [(0usize, 1usize), (1, 0)] {
        let created_by_sender: Vec<&OpId> = p.at_partition[recv]
            .iter()
            .filter(|id| p.origin[*id] == send && !p.at_partition[2].contains(*id))
            .collect();
        let msgs = created_by_sender.len() as u64;
        let bytes: u64 = created_by_sender.iter().map(|id| size_of(id)).sum();
        partition_msgs += msgs;
        partition_bytes += bytes;
        transfer.push_str(&format!("all,partition,{},{},{msgs},{bytes}\n", names[send], names[recv]));
    }

    // Local views before healing (independent of the delivery order).
    let mut views = String::from(
        "delivery_order,stage,node,events_received,events_activated,data_events,data_applied,data_skipped,state_digest,decisions_digest\n",
    );
    let mut part_dags: Vec<Dag> = Vec::new();
    let mut part_views: Vec<View> = Vec::new();
    for n in 0..3 {
        let mut dag = Dag::new();
        for id in &p.at_partition[n] {
            dag.insert(by_id[id].clone());
        }
        // Before healing no replica has both the REVOKE and U's late
        // writes, so every DATA event it holds is expected to apply.
        let want: BTreeMap<OpId, &'static str> = p.at_partition[n]
            .iter()
            .filter(|id| p.expected.contains_key(*id))
            .map(|id| (*id, "authorized"))
            .collect();
        let v = view_of(&dag, p.at_partition[n].len(), cfg, &want);
        views.push_str(&format!(
            "all,partition,{},{},{},{},{},{},{},{}\n",
            names[n],
            v.events,
            v.activated,
            v.data,
            v.applied,
            v.skipped,
            hex(&v.state_digest),
            hex(&v.decisions_digest)
        ));
        checks.add(
            &format!("partition view {}: all events activated, all DATA authorized", names[n]),
            v.activated == v.events && v.mismatches == 0 && v.skipped == 0,
            format!("received {} activated {} data {} applied {} mismatches {}", v.events, v.activated, v.data, v.applied, v.mismatches),
        );
        part_dags.push(dag);
        part_views.push(v);
    }
    checks.add(
        "partition views: A and B agree, C differs",
        part_views[0].state_digest == part_views[1].state_digest && part_views[0].state_digest != part_views[2].state_digest,
        format!(
            "A {} B {} C {}",
            hex(&part_views[0].state_digest),
            hex(&part_views[1].state_digest),
            hex(&part_views[2].state_digest)
        ),
    );
    checks.add(
        "partition views: A/B hold 600 DATA, C holds 500 DATA",
        part_views[0].data == 600 && part_views[1].data == 600 && part_views[2].data == 500,
        format!("A {} B {} C {}", part_views[0].data, part_views[1].data, part_views[2].data),
    );

    // Healing in three delivery orders.
    let mut summary = String::from(
        "delivery_order,nodes,events_total,data_events,control_events,partition_messages,partition_bytes,\
heal_messages,heal_bytes,data_applied,data_skipped,revoked_cred,state_digest,decisions_digest\n",
    );
    let mut all_digests: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for (oi, order) in ["forward", "reverse", "shuffled"].iter().enumerate() {
        // Fresh copies of the partition-end replicas.
        let mut dags: Vec<Dag> = Vec::new();
        let mut received: Vec<HashSet<OpId>> = Vec::new();
        for n in 0..3 {
            let mut dag = Dag::new();
            for id in &p.at_partition[n] {
                dag.insert(by_id[id].clone());
            }
            dags.push(dag);
            received.push(p.at_partition[n].iter().copied().collect());
        }
        // Pull plan: A <- C, B <- C, C <- A.
        let mut heal_msgs = 0u64;
        let mut heal_bytes = 0u64;
        for (recv, send) in [(0usize, 2usize), (1, 2), (2, 0)] {
            let mut missing: Vec<OpId> = p
                .universe
                .iter()
                .map(|o| o.op_id)
                .filter(|id| received[send].contains(id) && !received[recv].contains(id))
                .collect();
            match *order {
                "forward" => {}
                "reverse" => missing.reverse(),
                _ => shuffle(&mut missing, seed ^ ((oi as u64) << 32) ^ (recv as u64 + 1)),
            }
            let mut bytes = 0u64;
            for id in &missing {
                bytes += size_of(id);
                dags[recv].insert(by_id[id].clone());
                received[recv].insert(*id);
            }
            heal_msgs += missing.len() as u64;
            heal_bytes += bytes;
            transfer.push_str(&format!("{order},heal,{},{},{},{bytes}\n", names[send], names[recv], missing.len()));
        }

        let mut node_digests: Vec<([u8; 32], [u8; 32])> = Vec::new();
        for n in 0..3 {
            let v = view_of(&dags[n], received[n].len(), cfg, &p.expected);
            views.push_str(&format!(
                "{order},healed,{},{},{},{},{},{},{},{}\n",
                names[n],
                v.events,
                v.activated,
                v.data,
                v.applied,
                v.skipped,
                hex(&v.state_digest),
                hex(&v.decisions_digest)
            ));
            checks.add(
                &format!("healed ({order}) {}: all events activated, decisions equal the expectation", names[n]),
                v.activated == p.universe.len() && v.events == p.universe.len() && v.mismatches == 0,
                format!(
                    "received {} activated {} data {} applied {} skipped {} labels {:?} mismatches {}",
                    v.events, v.activated, v.data, v.applied, v.skipped, v.labels, v.mismatches
                ),
            );
            node_digests.push((v.state_digest, v.decisions_digest));
            if n == 0 {
                summary.push_str(&format!(
                    "{order},3,{},{},{},{partition_msgs},{partition_bytes},{heal_msgs},{heal_bytes},{},{},{},{},{}\n",
                    p.universe.len(),
                    p.expected.len(),
                    p.universe.len() - p.expected.len(),
                    v.applied,
                    v.skipped,
                    v.labels.get("revoked_cred").copied().unwrap_or(0),
                    hex(&v.state_digest),
                    hex(&v.decisions_digest)
                ));
            }
        }
        checks.add(
            &format!("healed ({order}): replicas agree"),
            node_digests.iter().all(|d| *d == node_digests[0]),
            hex(&node_digests[0].0),
        );
        all_digests.push(node_digests[0]);
    }
    checks.add(
        "healed: delivery orders agree",
        all_digests.iter().all(|d| *d == all_digests[0]),
        format!("{} orders", all_digests.len()),
    );
    checks.add(
        "healed state differs from every partition view",
        part_views.iter().all(|v| v.state_digest != all_digests[0].0),
        "",
    );

    S2 {
        summary,
        views,
        transfer,
    }
}
