//! Round-2 replay-cost harness (revision plan, Phase 3 / Phase 4A).
//!
//! Loads one fixture directory written by `gen_policy_fixture`, checks it
//! against its oracle, and times full replay under the fixture's pinned
//! configuration. Run one process per case so that peak RSS belongs to the
//! case.
//!
//! Timer boundary: one call of `replay_full_with_config(&dag, &cfg)` on an
//! in-memory DAG that is already built. Inside the timer: canonical order,
//! TrustView construction, credential verification, epoch construction,
//! gate evaluation, CRDT application and the state digest. Outside the
//! timer: file reading, CBOR decoding, DAG construction, configuration
//! parsing, dropping the returned state, and every validation step.
//!
//! Sequence:
//!   1. Load the fixture; check file digests, event count, mode,
//!      configuration digest and rule version against the manifest.
//!   2. Build the DAG; every event must be activated.
//!   3. Validation replay (`replay_decisions`, untimed): every DATA decision
//!      must equal expected.tsv, with no missing or extra decisions; counts
//!      must equal the manifest. Policy fixtures must use enforced mode, must
//!      show both APPLY and SKIP, must expose the expected status-list
//!      versions, must reject no TRUST event, and must ignore exactly the
//!      expected unauthorized GRANT/REVOKE events (valid epochs exist for the
//!      authorized subjects by construction of the oracle). All-authorized
//!      fixtures pass the same checks, except that every DATA event must
//!      apply, every write epoch must be open, and no control event may be
//!      ignored.
//!   4. `--warmup` untimed replays (default 1).
//!   5. `--trials` timed replays. After each, outside the timer, the state
//!      digest must equal the validated one, and a fresh `replay_decisions`
//!      call must give the validated decision digest.
//!
//! Peak RSS: before each timed replay the harness writes "5" to
//! /proc/self/clear_refs (resets VmHWM; Linux >= 4.0) and reads VmHWM after
//! it, so `peak_rss_replay_kb` is the process peak during that replay,
//! including the resident fixture and DAG. If the reset fails, the column
//! holds the process-lifetime VmHWM and validation.json says so.
//!
//! Output (a new directory): validation.json always; trials.csv only if
//! every check passes. Exit status 1 on any failed check.
//!
//! Usage:
//!   bench_policy_replay --fixture <dir> --case <name> --trials <n> \
//!       [--warmup <n>] --out-dir <new-dir>

#[path = "r2fixture/mod.rs"]
mod r2fixture;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use ecac_core::dag::Dag;
use ecac_core::policy;
use ecac_core::replay::{replay_decisions, replay_full_with_config, DecisionDigest, REPLAY_RULES_VERSION};
use ecac_core::trustview::TrustView;

use r2fixture::files::{self, hex};

const TIMER_BOUNDARY: &str = "one replay_full_with_config(&dag, &cfg) call on a built in-memory DAG; \
includes canonical order, TrustView, credential verification, epochs, gate, CRDT apply and state digest; \
excludes file I/O, CBOR decoding, DAG construction, configuration parsing, state drop and validation";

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

fn proc_status_kb(field: &str) -> Option<u64> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

fn reset_peak_rss() -> bool {
    fs::write("/proc/self/clear_refs", "5").is_ok()
}

fn usage() -> ! {
    eprintln!(
        "usage: bench_policy_replay --fixture <dir> --case <name> --trials <n> [--warmup <n>] --out-dir <new-dir>"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mut fixture, mut case, mut trials, mut warmup, mut out) = (None, None, None, 1usize, None);
    let mut i = 1;
    while i < args.len() {
        let v = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--fixture" => fixture = v.map(PathBuf::from),
            "--case" => case = v,
            "--trials" => trials = v.and_then(|s| s.parse::<usize>().ok()),
            "--warmup" => warmup = v.and_then(|s| s.parse::<usize>().ok()).unwrap_or_else(|| usage()),
            "--out-dir" => out = v.map(PathBuf::from),
            _ => usage(),
        }
        i += 2;
    }
    let (Some(fixture), Some(case), Some(trials), Some(out)) = (fixture, case, trials, out) else {
        usage()
    };
    if trials == 0 {
        usage();
    }
    if out.exists() {
        eprintln!("refusing to overwrite existing path: {}", out.display());
        std::process::exit(2);
    }
    fs::create_dir_all(&out).expect("create out dir");

    // ------------------------------------------------ 1. load (untimed)
    let loaded = match files::load(&fixture) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot load fixture {}: {e}", fixture.display());
            std::process::exit(1);
        }
    };
    let mut checks = Checks::default();
    for (n, ok, d) in &loaded.checks {
        checks.add(n, *ok, d.clone());
    }
    let kind = loaded.str_field("kind");
    let shape = loaded.str_field("shape");
    let seed = loaded.u64_field("seed");
    let data_events = loaded.u64_field("data_events") as usize;
    let control_events = loaded.u64_field("control_events") as usize;
    let total_events = loaded.u64_field("total_events") as usize;
    let cfg = loaded.authority.clone();
    let mode = cfg.mode().label().to_string();
    let authority_digest = hex(&cfg.digest());
    if kind == "policy" {
        checks.add("policy fixture uses enforced mode", mode == "enforced", mode.clone());
    }
    if kind == "all-authorized" {
        checks.add("all-authorized fixture uses enforced mode", mode == "enforced", mode.clone());
    }

    // ------------------------------------------------ 2. DAG (untimed)
    let mut dag = Dag::new();
    for op in loaded.ops.iter().cloned() {
        dag.insert(op);
    }
    checks.add(
        "all events activated",
        dag.len() == total_events && dag.len() == loaded.ops.len(),
        format!("{} activated of {}", dag.len(), loaded.ops.len()),
    );
    let rss_after_setup_kb = proc_status_kb("VmRSS:").unwrap_or(0);

    // ------------------------------------------------ 3. validation (untimed)
    let (_s, val_state_digest, decisions) = replay_decisions(&dag, &cfg);
    let mut dd = DecisionDigest::new();
    let mut got_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut mismatches = 0usize;
    let mut matched = 0usize;
    let mut first_mismatch = String::new();
    for d in &decisions {
        dd.push_decision(d);
        let label = d.kind.label();
        *got_counts.entry(label.to_string()).or_insert(0) += 1;
        match loaded.expected.get(&hex(&d.op_id)) {
            Some(want) if want == label => matched += 1,
            other => {
                mismatches += 1;
                if first_mismatch.is_empty() {
                    first_mismatch = format!(
                        "op {} at position {}: got {label}, expected {}",
                        hex(&d.op_id),
                        d.topo_idx,
                        other.map(|s| s.as_str()).unwrap_or("<no DATA event>")
                    );
                }
            }
        }
    }
    let (val_n, val_decisions_digest) = dd.finish();
    checks.add(
        "every DATA decision equals the oracle",
        mismatches == 0 && matched == loaded.expected.len() && decisions.len() == loaded.expected.len(),
        format!(
            "{} decisions, {} expected, {} matched, {} mismatches{}",
            decisions.len(),
            loaded.expected.len(),
            matched,
            mismatches,
            if first_mismatch.is_empty() { String::new() } else { format!("; first: {first_mismatch}") }
        ),
    );
    let want_counts: BTreeMap<String, u64> = loaded.manifest["expected_counts"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0))).collect())
        .unwrap_or_default();
    checks.add(
        "decision counts equal the manifest",
        want_counts == got_counts,
        format!("got {got_counts:?}, expected {want_counts:?}"),
    );
    let applied = got_counts.get("authorized").copied().unwrap_or(0);
    let skipped = decisions.len() as u64 - applied;

    let mut trust_summary = serde_json::json!(null);
    if kind == "policy" || kind == "all-authorized" {
        if kind == "policy" {
            checks.add("APPLY and SKIP both occur", applied > 0 && skipped > 0, format!("applied {applied}, skipped {skipped}"));
        } else {
            checks.add("every DATA event applies", applied > 0 && skipped == 0, format!("applied {applied}, skipped {skipped}"));
        }
        let order = dag.topo_sort();
        let tv = TrustView::build_from_dag(&dag, &order, &cfg);
        let mut exposed = serde_json::Map::new();
        for ((iss, list), sl) in &tv.status_lists {
            exposed.insert(format!("{iss}/{list}"), serde_json::json!(sl.version));
        }
        if let Some(m) = loaded.manifest["expected_status_versions"].as_object() {
            for (key, v) in m {
                let got = exposed.get(key).and_then(|x| x.as_u64());
                checks.add(
                    &format!("status-list version exposed: {key}"),
                    got.is_some() && got == v.as_u64(),
                    format!("got {got:?}, expected {v}"),
                );
            }
        }
        let want_rejected = loaded.u64_field("expected_rejected_trust_ops") as usize;
        checks.add(
            "rejected TRUST events",
            tv.rejected_trust_ops == want_rejected,
            format!("got {}, expected {want_rejected}", tv.rejected_trust_ops),
        );
        let idx = policy::build_auth_epochs_with_trustview(&dag, &order, &tv, &cfg);
        let wg = loaded.u64_field("expected_unauthorized_grants");
        let wr = loaded.u64_field("expected_unauthorized_revokes");
        checks.add(
            "ignored unauthorized GRANT/REVOKE",
            idx.ignored.unauthorized_grant == wg && idx.ignored.unauthorized_revoke == wr && idx.ignored.bad_signature == 0,
            format!(
                "grant {} (expected {wg}), revoke {} (expected {wr}), bad signature {}",
                idx.ignored.unauthorized_grant, idx.ignored.unauthorized_revoke, idx.ignored.bad_signature
            ),
        );
        // Valid epochs: each subject's write epochs for role editor.
        let mut epochs_seen = serde_json::Map::new();
        if let Some(m) = loaded.manifest["expected_write_epochs"].as_object() {
            for (subject, want) in m {
                let pk_hex = loaded.manifest["subjects"][subject].as_str().unwrap_or("");
                let eps: Vec<_> = idx
                    .write_epochs()
                    .filter(|(s, role, _)| hex(&s[..]) == pk_hex && *role == "editor")
                    .collect();
                let got = match eps.as_slice() {
                    [] => "none",
                    // "closed": at least one accepted REVOKE wins over the epoch.
                    [(_, _, e)] if e.revoked_by.is_empty() => "open",
                    [(_, _, _)] => "closed",
                    _ => "multiple",
                };
                checks.add(
                    &format!("write epoch {subject}"),
                    !pk_hex.is_empty() && want.as_str() == Some(got),
                    format!("got {got}, expected {want}"),
                );
                epochs_seen.insert(subject.clone(), serde_json::json!(got));
            }
        }
        checks.add(
            "valid epochs exist",
            epochs_seen.values().any(|v| v == "open"),
            format!("{} subjects checked", epochs_seen.len()),
        );
        trust_summary = serde_json::json!({
            "write_epochs": epochs_seen,
            "status_versions_exposed": exposed,
            "issuer_keys": tv.issuer_keys.values().map(|m| m.len()).sum::<usize>(),
            "rejected_trust_ops": tv.rejected_trust_ops,
            "ignored_unauthorized_grant": idx.ignored.unauthorized_grant,
            "ignored_unauthorized_revoke": idx.ignored.unauthorized_revoke,
        });
    } else {
        checks.add("legacy baseline applies every DATA event", skipped == 0, format!("skipped {skipped}"));
    }

    let write_validation = |checks: &Checks, result: serde_json::Value| {
        let v = serde_json::json!({
            "case": case,
            "fixture": fixture.display().to_string(),
            "manifest_blake3": loaded.manifest_blake3,
            "kind": kind, "shape": shape, "seed": seed,
            "data_events": data_events, "control_events": control_events, "total_events": total_events,
            "events_by_type": loaded.manifest["events_by_type"],
            "mode": mode, "authority_digest": authority_digest, "rules_version": REPLAY_RULES_VERSION,
            "timer_boundary": TIMER_BOUNDARY,
            "throughput_denominators": "data_events_per_s = data_events / replay time; total_events_per_s = all events (DATA + control) / replay time",
            "warmup": warmup, "trials": trials,
            "trust": trust_summary,
            "ok": checks.ok(),
            "checks": checks.json(),
            "result": result,
        });
        fs::write(out.join("validation.json"), serde_json::to_string_pretty(&v).unwrap() + "\n")
            .expect("write validation.json");
    };

    if !checks.ok() {
        write_validation(&checks, serde_json::json!(null));
        eprintln!("[{case}] validation FAILED before timing; see {}", out.join("validation.json").display());
        std::process::exit(1);
    }

    // ------------------------------------------------ 4. warm-up (untimed)
    for _ in 0..warmup {
        let (_s, d) = replay_full_with_config(&dag, &cfg);
        if d != val_state_digest {
            checks.add("warm-up state digest", false, hex(&d));
        }
    }

    // ------------------------------------------------ 5. timed trials
    let mut rows: Vec<String> = Vec::new();
    let mut reset_ok_all = true;
    for trial in 1..=trials {
        let rss_before = proc_status_kb("VmRSS:").unwrap_or(0);
        let reset_ok = reset_peak_rss();
        reset_ok_all &= reset_ok;
        let t0 = Instant::now();
        let result = replay_full_with_config(&dag, &cfg);
        let elapsed = t0.elapsed();
        let peak = proc_status_kb("VmHWM:").unwrap_or(0);
        let (state, digest) = result;
        drop(state);

        // Per-trial decision check (untimed).
        let (_s2, d2, dec2) = replay_decisions(&dag, &cfg);
        let mut dd2 = DecisionDigest::new();
        for d in &dec2 {
            dd2.push_decision(d);
        }
        let (n2, ddig2) = dd2.finish();
        checks.add(
            &format!("trial {trial}: state digest and decisions"),
            digest == val_state_digest && d2 == val_state_digest && n2 == val_n && ddig2 == val_decisions_digest,
            format!("state {} decisions {}", hex(&digest), hex(&ddig2)),
        );
        let us = elapsed.as_micros() as u64;
        let secs = elapsed.as_secs_f64();
        rows.push(format!(
            "{case},{kind},{shape},{seed},{data_events},{control_events},{total_events},{mode},{authority_digest},\
{REPLAY_RULES_VERSION},{trial},{us},{:.1},{:.1},{applied},{skipped},{},{},{rss_before},{peak}",
            data_events as f64 / secs,
            total_events as f64 / secs,
            hex(&digest),
            hex(&val_decisions_digest),
        ));
        eprintln!("[{case}] trial {trial}: {us} us, peak_rss {peak} kB");
    }
    if !reset_ok_all {
        checks.add(
            "note: peak RSS reset unsupported",
            true,
            "peak_rss_replay_kb is the process-lifetime VmHWM",
        );
    }

    let result = serde_json::json!({
        "applied": applied, "skipped": skipped, "decisions": val_n,
        "counts": got_counts,
        "state_digest": hex(&val_state_digest),
        "decisions_digest": hex(&val_decisions_digest),
        "rss_after_setup_kb": rss_after_setup_kb,
        "peak_rss_reset_supported": reset_ok_all,
    });
    write_validation(&checks, result);
    if !checks.ok() {
        eprintln!("[{case}] validation FAILED during trials; see {}", out.join("validation.json").display());
        std::process::exit(1);
    }
    let mut csv = String::from(
        "case,kind,shape,seed,data_events,control_events,total_events,mode,authority_digest,rules_version,\
trial,replay_us,data_events_per_s,total_events_per_s,applied,skipped,state_digest,decisions_digest,\
rss_before_kb,peak_rss_replay_kb\n",
    );
    for r in rows {
        csv.push_str(&r);
        csv.push('\n');
    }
    fs::write(out.join("trials.csv"), csv).expect("write trials.csv");
    eprintln!("[{case}] ok: {}", out.display());
}
