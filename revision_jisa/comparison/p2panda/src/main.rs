//! Runs the logical trace of the two-issuer maintenance experiment through
//! p2panda-auth 0.5.2 with its default resolver (`StrongRemove`).
//!
//! Projection (see ../README.md):
//! - CFG: a Create operation by the operator with the operator and the
//!   manufacturer as Manage members. It stands for EQuack's pinned
//!   configuration; every projected operation depends on it.
//! - GRANT -> Add(subject, Write) by the same author; REVOKE -> Remove(subject).
//!   The cited credential is kept only as an application annotation.
//! - Dependencies of a group operation: the maximal group operations in its
//!   causal past in the trace (CFG if there is none). This keeps reachability
//!   among group operations unchanged.
//! - TRUST (issuer key, status list) and CRED events have no counterpart.
//! - Writes are application data, outside p2panda-auth. Each write is checked
//!   at its dependencies: the maximal accepted group operations in its causal
//!   past. Reachability between writes and group operations comes from the
//!   trace (the application's own causal graph).
//!
//! Application rules (supplied here, not part of p2panda-auth):
//! - A1: a write counts only if its author holds Write access in the group
//!   state at the write's dependencies (`state_at`).
//! - A2: the "guaranteed eventual consistency" pattern of the p2panda notes:
//!   a write is removed if an accepted Remove of its author is concurrent with
//!   it; a later re-add does not restore it.
//!
//! Usage: equack-p2panda-comparison <trace.json>

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::convert::Infallible;

use p2panda_auth::group::resolver::StrongRemove;
use p2panda_auth::group::{GroupAction, GroupControlMessage, GroupCrdt, GroupCrdtError, GroupCrdtState, GroupMember};
use p2panda_auth::traits::{IdentityHandle, Operation, OperationId, Orderer};
use p2panda_auth::{Access, AccessLevel};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Id(u8);
impl IdentityHandle for Id {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct OpNo(u32);
impl OperationId for OpNo {}

#[derive(Clone, Debug)]
struct AuthOp {
    id: OpNo,
    author: Id,
    deps: Vec<OpNo>,
    payload: GroupControlMessage<Id, ()>,
}

impl Operation<Id, OpNo, GroupControlMessage<Id, ()>> for AuthOp {
    fn id(&self) -> OpNo {
        self.id
    }
    fn author(&self) -> Id {
        self.author
    }
    fn dependencies(&self) -> Vec<OpNo> {
        self.deps.clone()
    }
    fn payload(&self) -> GroupControlMessage<Id, ()> {
        self.payload.clone()
    }
}

/// Operations are built from the trace and processed in a dependency order,
/// so the orderer is never asked for anything.
#[derive(Clone, Debug)]
struct TraceOrder;
impl Orderer<Id, OpNo, GroupControlMessage<Id, ()>> for TraceOrder {
    type State = ();
    type Operation = AuthOp;
    type Error = Infallible;
    fn next_message(_y: (), _p: &GroupControlMessage<Id, ()>) -> Result<((), AuthOp), Infallible> {
        unreachable!("operations come from the trace")
    }
    fn queue(_y: (), _m: &AuthOp) -> Result<(), Infallible> {
        unreachable!("operations come from the trace")
    }
    fn next_ready_message(_y: ()) -> Result<((), Option<AuthOp>), Infallible> {
        unreachable!("operations come from the trace")
    }
}

type Resolver = StrongRemove<Id, OpNo, (), AuthOp>;
type Crdt = GroupCrdt<Id, OpNo, (), Resolver, TraceOrder>;
type State = GroupCrdtState<Id, OpNo, (), TraceOrder>;

const GROUP: Id = Id(0);
const CFG: &str = "CFG";

struct Trace {
    actors: Vec<String>,
    /// label -> event JSON
    events: BTreeMap<String, Value>,
    order: Vec<String>,
    /// label -> labels of all causal predecessors
    past: BTreeMap<String, BTreeSet<String>>,
    histories: Vec<(String, Vec<String>, Vec<String>)>,
}

impl Trace {
    fn load(path: &str) -> Trace {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read trace")).expect("parse trace");
        let actors = v["actors"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap().to_string()).collect();
        let mut events = BTreeMap::new();
        let mut order = Vec::new();
        for e in v["events"].as_array().unwrap() {
            let l = e["label"].as_str().unwrap().to_string();
            order.push(l.clone());
            events.insert(l, e.clone());
        }
        let mut past: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for l in &order {
            let mut acc = BTreeSet::new();
            let mut stack: Vec<String> = parents(&events[l]);
            while let Some(p) = stack.pop() {
                if acc.insert(p.clone()) {
                    stack.extend(parents(&events[&p]));
                }
            }
            past.insert(l.clone(), acc);
        }
        let histories = v["histories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                let parts: Vec<String> = h["parts"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
                let labels = order.iter().filter(|l| parts.iter().any(|p| events[*l]["part"] == p.as_str())).cloned().collect();
                let queries = h["queries"].as_array().unwrap().iter().map(|q| q.as_str().unwrap().to_string()).collect();
                (h["name"].as_str().unwrap().to_string(), labels, queries)
            })
            .collect();
        Trace { actors, events, order, past, histories }
    }
    fn kind(&self, l: &str) -> &str {
        self.events[l]["kind"].as_str().unwrap()
    }
    fn actor_id(&self, name: &str) -> Id {
        Id(1 + self.actors.iter().position(|a| a == name).unwrap_or_else(|| panic!("unknown actor {name}")) as u8)
    }
    fn is_auth(&self, l: &str) -> bool {
        matches!(self.kind(l), "grant" | "revoke")
    }
    fn concurrent(&self, a: &str, b: &str) -> bool {
        !self.past[a].contains(b) && !self.past[b].contains(a)
    }
    /// Maximal members of `cands` (under reachability) in the causal past of `l`.
    fn frontier(&self, l: &str, cands: &BTreeSet<String>) -> Vec<String> {
        let anc: BTreeSet<&String> = self.past[l].iter().filter(|a| cands.contains(*a)).collect();
        anc.iter().filter(|a| !anc.iter().any(|b| self.past[*b].contains(**a))).map(|a| (*a).clone()).collect()
    }
}

fn parents(e: &Value) -> Vec<String> {
    e["parents"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect()
}

fn access_name(a: &Access<()>) -> &'static str {
    match a.level {
        AccessLevel::Pull => "Pull",
        AccessLevel::Read => "Read",
        AccessLevel::Write => "Write",
        AccessLevel::Manage => "Manage",
    }
}

struct Projection {
    ops: BTreeMap<String, AuthOp>,
    labels: BTreeMap<OpNo, String>,
}

fn project(t: &Trace) -> Projection {
    let operator = t.actor_id("operator");
    let manufacturer = t.actor_id("manufacturer");
    let mut ops = BTreeMap::new();
    let mut labels = BTreeMap::new();
    let cfg = AuthOp {
        id: OpNo(0),
        author: operator,
        deps: vec![],
        payload: GroupControlMessage {
            group_id: GROUP,
            action: GroupAction::Create {
                initial_members: vec![
                    (GroupMember::Individual(operator), Access::manage()),
                    (GroupMember::Individual(manufacturer), Access::manage()),
                ],
            },
        },
    };
    ops.insert(CFG.to_string(), cfg);
    labels.insert(OpNo(0), CFG.to_string());
    let auth: BTreeSet<String> = t.order.iter().filter(|l| t.is_auth(l)).cloned().collect();
    let numbers: BTreeMap<&String, u32> = t.order.iter().filter(|l| t.is_auth(l)).zip(1..).collect();
    for l in t.order.iter().filter(|l| t.is_auth(l)) {
        let e = &t.events[l];
        let subject = GroupMember::Individual(t.actor_id(e["detail"]["subject"].as_str().unwrap()));
        let action = match t.kind(l) {
            "grant" => GroupAction::Add { member: subject, access: Access::write() },
            _ => GroupAction::Remove { member: subject },
        };
        let mut deps: Vec<OpNo> = t.frontier(l, &auth).iter().map(|d| OpNo(numbers[d])).collect();
        if deps.is_empty() {
            deps.push(OpNo(0));
        }
        let id = OpNo(numbers[l]);
        ops.insert(
            l.clone(),
            AuthOp { id, author: t.actor_id(e["actor"].as_str().unwrap()), deps, payload: GroupControlMessage { group_id: GROUP, action } },
        );
        labels.insert(id, l.clone());
    }
    Projection { ops, labels }
}

/// Every order of `labels` in which each operation follows its dependencies.
fn linear_extensions(p: &Projection, labels: &[String]) -> Vec<Vec<String>> {
    fn go(p: &Projection, rest: &BTreeSet<String>, done: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        if rest.is_empty() {
            out.push(done.clone());
            return;
        }
        for l in rest {
            let ready = p.ops[l].deps.iter().all(|d| done.contains(&p.labels[d]));
            if ready {
                let mut r = rest.clone();
                r.remove(l);
                done.push(l.clone());
                go(p, &r, done, out);
                done.pop();
            }
        }
    }
    let mut out = Vec::new();
    go(p, &labels.iter().cloned().collect(), &mut Vec::new(), &mut out);
    out
}

struct Outcome {
    state: State,
    /// label -> error text for operations rejected by `process`
    rejected: BTreeMap<String, String>,
}

/// Processes the operations in the given order. A rejected operation leaves
/// no trace: the state is rebuilt from the accepted operations.
fn run(p: &Projection, order: &[String]) -> Outcome {
    let mut accepted: Vec<String> = Vec::new();
    let mut rejected = BTreeMap::new();
    let mut y: State = Crdt::init(());
    for l in order {
        match Crdt::process(y, &p.ops[l]) {
            Ok(next) => {
                y = next;
                accepted.push(l.clone());
            }
            Err(e) => {
                let msg = match &e {
                    GroupCrdtError::StateChangeError(_, m) => format!("StateChangeError({m:?})"),
                    other => format!("{other:?}"),
                };
                rejected.insert(l.clone(), msg);
                y = Crdt::init(());
                for a in &accepted {
                    y = Crdt::process(y, &p.ops[a]).expect("accepted operations stay valid");
                }
            }
        }
    }
    Outcome { state: y, rejected }
}

fn members_at(t: &Trace, y: &State, deps: &HashSet<OpNo>) -> BTreeMap<String, &'static str> {
    let states = y.inner.state_at(deps).expect("states for accepted operations");
    let mut out = BTreeMap::new();
    if let Some(g) = states.get(&GROUP) {
        for (m, a) in g.access_levels() {
            if let GroupMember::Individual(Id(n)) = m {
                out.insert(t.actors[n as usize - 1].clone(), access_name(&a));
            }
        }
    }
    out
}

fn fmt_members(m: &BTreeMap<String, &'static str>) -> String {
    let v: Vec<String> = m.iter().map(|(k, a)| format!("{k}:{a}")).collect();
    format!("{{{}}}", v.join(", "))
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: equack-p2panda-comparison <trace.json>");
    let t = Trace::load(&path);
    let p = project(&t);

    println!("p2panda-auth 0.5.2 (pinned), resolver: StrongRemove (the crate's default strong-removal resolver)");
    println!("trace: {path}");
    println!();
    println!("label mapping (EQuack event -> p2panda-auth group operation)");
    println!("  {CFG:<6} operator      Create {{operator: Manage, manufacturer: Manage}}  deps []  (stands for the pinned configuration)");
    for l in &t.order {
        let e = &t.events[l];
        let actor = e["actor"].as_str().unwrap();
        if let Some(op) = p.ops.get(l) {
            let deps: Vec<&String> = op.deps.iter().map(|d| &p.labels[d]).collect();
            let what = match &op.payload.action {
                GroupAction::Add { member: GroupMember::Individual(Id(n)), access } => {
                    format!("Add {} {}", t.actors[*n as usize - 1], access_name(access))
                }
                GroupAction::Remove { member: GroupMember::Individual(Id(n)) } => format!("Remove {}", t.actors[*n as usize - 1]),
                other => format!("{other:?}"),
            };
            let cites = e["detail"]["credential"].as_str().map(|c| format!("  cites {c} (annotation only)")).unwrap_or_default();
            println!("  {l:<6} {actor:<13} {what:<44} deps {deps:?}{cites}");
        } else if t.kind(l) == "write" {
            let auth: BTreeSet<String> = p.ops.keys().filter(|k| k.as_str() != CFG).cloned().collect();
            println!(
                "  {l:<6} {actor:<13} application write {:<26} checked at the accepted ones of {:?}",
                e["detail"]["key"].as_str().unwrap(),
                t.frontier(l, &auth)
            );
        } else {
            println!("  {l:<6} {actor:<13} {} -> no counterpart in p2panda-auth", t.kind(l));
        }
    }
    println!();

    for (name, labels, queries) in &t.histories {
        let auth: Vec<String> = std::iter::once(CFG.to_string()).chain(labels.iter().filter(|l| t.is_auth(l)).cloned()).collect();
        let orders = linear_extensions(&p, &auth);
        let outcomes: Vec<Outcome> = orders.iter().map(|o| run(&p, o)).collect();
        let first = &outcomes[0];
        let heads: HashSet<OpNo> = first.state.inner.heads();
        let at_heads = members_at(&t, &first.state, &heads);
        for o in &outcomes[1..] {
            assert_eq!(o.rejected, first.rejected, "{name}: rejection depends on processing order");
            assert_eq!(members_at(&t, &o.state, &o.state.inner.heads()), at_heads, "{name}: membership depends on processing order");
            assert_eq!(o.state.inner.ignore, first.state.inner.ignore, "{name}: resolver filter depends on processing order");
        }
        let ignored: BTreeSet<&String> = first.state.inner.ignore.iter().map(|o| &p.labels[o]).collect();
        let accepted: BTreeSet<String> =
            auth.iter().filter(|l| !first.rejected.contains_key(*l) && !ignored.contains(l)).cloned().collect();

        println!("history {name}");
        println!("  group operations: {} (processed in all {} dependency orders; identical results)", auth.join(","), orders.len());
        let rejected: BTreeMap<&String, String> = first
            .rejected
            .iter()
            .map(|(l, m)| {
                let mut m = m.clone();
                for (i, a) in t.actors.iter().enumerate() {
                    m = m.replace(&format!("Id({})", i + 1), a);
                }
                (l, m)
            })
            .collect();
        println!("  rejected by validation: {rejected:?}");
        println!("  ignored by the resolver: {ignored:?}");
        println!("  native membership at heads {:?}: {}", {
            let mut h: Vec<&String> = heads.iter().map(|o| &p.labels[o]).collect();
            h.sort();
            h
        }, fmt_members(&at_heads));
        let others: Vec<&String> = labels.iter().filter(|l| !t.is_auth(l) && t.kind(l) != "write").collect();
        println!("  events with no counterpart: {}", others.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","));
        for w in queries {
            let author = t.events[w]["actor"].as_str().unwrap();
            let frontier = t.frontier(w, &accepted.iter().filter(|l| l.as_str() != CFG).cloned().collect());
            let deps: HashSet<OpNo> = if frontier.is_empty() {
                HashSet::from([OpNo(0)])
            } else {
                frontier.iter().map(|l| p.ops[l].id).collect()
            };
            let at_deps = members_at(&t, &first.state, &deps);
            let a1 = matches!(at_deps.get(author), Some(&"Write") | Some(&"Manage"));
            let removals: Vec<&String> = accepted
                .iter()
                .filter(|r| matches!(&p.ops[*r].payload.action, GroupAction::Remove { member: GroupMember::Individual(m) } if *m == t.actor_id(author)))
                .filter(|r| t.concurrent(r, w))
                .collect();
            let a2 = removals.is_empty();
            let fin = if a1 && a2 { "APPLY" } else { "SKIP" };
            println!(
                "  write {w} by {author}: deps {frontier:?} -> native access {}; A1 {}; A2 {}; result {fin}",
                at_deps.get(author).copied().unwrap_or("none"),
                if a1 { "accept" } else { "reject" },
                if a2 { "keep".to_string() } else { format!("remove (concurrent Remove {removals:?})") }
            );
            println!("p2panda\t{name}\t{w}\tnative_access={}\tA1={}\tA1+A2={fin}", at_deps.get(author).copied().unwrap_or("none"), if a1 { "APPLY" } else { "SKIP" });
        }
        if labels.iter().any(|l| t.kind(l) == "status_list" && t.events[l]["detail"]["version"].as_u64() == Some(2)) {
            println!("  issuer status: SL-M2 has no p2panda-auth input; native membership and A1/A2 results are unchanged by it; no application rule supplied (unspecified)");
            println!("p2panda\t{name}\tissuer-status\tno_input\tunspecified");
        }
        println!();
    }
    println!("audit: p2panda-auth keeps the operation graph and resolved states; it has no record of application decisions to verify (unspecified)");
    println!("p2panda\t*\taudit\tno_facility\tunspecified");
}
