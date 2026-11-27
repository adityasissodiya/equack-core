//! Round-2 audit-cost check (revision plan, Phase 4C).
//!
//! One measurement per process, on a fixture written by
//! `gen_policy_fixture` (the policy kind; enforced mode).
//!
//! Variants:
//!   disabled  times `replay_full_with_config(&dag, &cfg)`.
//!   audited   times `replay_full_with_audit_config(&dag, &cfg, &mut hook)`,
//!             where `hook` forwards every record to the real
//!             `ecac_store::audit::AuditWriter` in a NEW directory. Each
//!             append writes the length-prefixed record, flushes, calls
//!             `sync_data`, and rewrites `index.json` (temporary file plus
//!             rename); that behaviour is measured as is. Append errors are
//!             counted and fail the run: this is not a best-effort sink.
//!
//! Timer boundary (both variants): the replay call on an in-memory DAG that
//! is already built. Outside the timer: fixture loading, DAG construction,
//! oracle validation, opening the writer (reported separately as
//! `writer_open_us`), dropping the writer and all verification.
//!
//! Verification of the audited variant (after the timer): the reader checks
//! the hash chain and node signatures (`read_verified_events`); the number
//! of records on disk must equal the number appended; `semantic_verify` of
//! the run against the current history and configuration must return
//! Verified; the run's AppliedOp/SkippedOp counts must equal the oracle.
//! Both variants also check the decisions against the oracle before timing
//! and the state digest after it.
//!
//! The writer's node key is a fixed synthetic key derived with BLAKE3 from a
//! public label (benchmark fixture only); the writer does not store it.
//!
//! Usage:
//!   bench_audit_cost --fixture <dir> --variant <disabled|audited> --trial <n> \
//!       --out <new-result.json> [--audit-dir <new-dir>]   (audited only)

#[path = "../../../core/src/bin/r2fixture/files.rs"]
mod r2files;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ecac_core::audit::AuditEvent;
use ecac_core::audit_hook::AuditHook;
use ecac_core::dag::Dag;
use ecac_core::replay::{
    replay_decisions, replay_full_with_audit_config, replay_full_with_config, DecisionDigest,
    REPLAY_RULES_VERSION,
};
use ecac_store::audit::{AuditReader, AuditWriter};
use ecac_store::audit_runs::{semantic_verify, Verdict};
use ed25519_dalek::SigningKey;

use r2files::hex;

const TIMER_BOUNDARY: &str = "one replay call on a built in-memory DAG: replay_full_with_config (disabled) or \
replay_full_with_audit_config with the checked AuditWriter hook (audited); writer opening, loading, DAG \
construction and all verification are outside the timer";

/// Forwards every record to the real writer; counts records and errors.
struct CheckedWriter {
    w: AuditWriter,
    appended: u64,
    errors: u64,
    first_error: Option<String>,
}
impl AuditHook for CheckedWriter {
    fn on_event(&mut self, e: AuditEvent) {
        match self.w.append(e) {
            Ok(_) => self.appended += 1,
            Err(err) => {
                self.errors += 1;
                if self.first_error.is_none() {
                    self.first_error = Some(format!("{err:#}"));
                }
            }
        }
    }
}

fn dir_bytes(dir: &Path) -> (u64, u64, usize) {
    // (segment bytes, all files, number of files)
    let mut seg = 0u64;
    let mut all = 0u64;
    let mut n = 0usize;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                if md.is_file() {
                    n += 1;
                    all += md.len();
                    if e.file_name().to_string_lossy().starts_with("segment-") {
                        seg += md.len();
                    }
                }
            }
        }
    }
    (seg, all, n)
}

fn add(checks: &mut Vec<(String, bool, String)>, n: &str, ok: bool, d: String) {
    if !ok {
        eprintln!("CHECK FAILED: {n}: {d}");
    }
    checks.push((n.to_string(), ok, d));
}

fn usage() -> ! {
    eprintln!(
        "usage: bench_audit_cost --fixture <dir> --variant <disabled|audited> --trial <n> \
         --out <new-result.json> [--audit-dir <new-dir>]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mut fixture, mut variant, mut trial, mut out, mut audit_dir) = (None, None, None, None, None);
    let mut i = 1;
    while i < args.len() {
        let v = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--fixture" => fixture = v.map(PathBuf::from),
            "--variant" => variant = v,
            "--trial" => trial = v.and_then(|s| s.parse::<u64>().ok()),
            "--out" => out = v.map(PathBuf::from),
            "--audit-dir" => audit_dir = v.map(PathBuf::from),
            _ => usage(),
        }
        i += 2;
    }
    let (Some(fixture), Some(variant), Some(trial), Some(out)) = (fixture, variant, trial, out) else {
        usage()
    };
    let audited = match variant.as_str() {
        "disabled" => false,
        "audited" => true,
        _ => usage(),
    };
    if out.exists() {
        eprintln!("refusing to overwrite existing path: {}", out.display());
        std::process::exit(2);
    }
    if audited {
        match &audit_dir {
            Some(d) if !d.exists() => {}
            Some(d) => {
                eprintln!("audit directory must be new: {}", d.display());
                std::process::exit(2);
            }
            None => usage(),
        }
    }

    let mut checks: Vec<(String, bool, String)> = Vec::new();

    let loaded = match r2files::load(&fixture) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot load fixture {}: {e}", fixture.display());
            std::process::exit(1);
        }
    };
    for (n, ok, d) in &loaded.checks {
        add(&mut checks, n, *ok, d.clone());
    }
    let cfg = loaded.authority.clone();
    add(
        &mut checks,
        "enforced mode",
        cfg.mode().label() == "enforced",
        cfg.mode().label().to_string(),
    );
    let mut dag = Dag::new();
    for op in loaded.ops.iter().cloned() {
        dag.insert(op);
    }
    add(
        &mut checks,
        "all events activated",
        dag.len() == loaded.ops.len(),
        format!("{} of {}", dag.len(), loaded.ops.len()),
    );

    // Oracle check (untimed).
    let (_s, val_state, decisions) = replay_decisions(&dag, &cfg);
    let mut dd = DecisionDigest::new();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut mismatches = 0usize;
    for d in &decisions {
        dd.push_decision(d);
        *counts.entry(d.kind.label().to_string()).or_insert(0) += 1;
        if loaded.expected.get(&hex(&d.op_id)).map(|s| s.as_str()) != Some(d.kind.label()) {
            mismatches += 1;
        }
    }
    let (n_decisions, decisions_digest) = dd.finish();
    add(
        &mut checks,
        "decisions equal the oracle",
        mismatches == 0 && decisions.len() == loaded.expected.len(),
        format!("{} decisions, {} expected, {mismatches} mismatches", decisions.len(), loaded.expected.len()),
    );
    let applied = counts.get("authorized").copied().unwrap_or(0);
    let skipped = n_decisions - applied;
    add(
        &mut checks,
        "APPLY and SKIP both occur",
        applied > 0 && skipped > 0,
        format!("applied {applied}, skipped {skipped}"),
    );
    let precheck_ok = checks.iter().all(|c| c.1);

    let mut result = serde_json::json!({});
    if precheck_ok {
        if !audited {
            let t0 = Instant::now();
            let (state, digest) = replay_full_with_config(&dag, &cfg);
            let elapsed = t0.elapsed();
            drop(state);
            add(&mut checks, "state digest", digest == val_state, hex(&digest));
            result = serde_json::json!({
                "replay_us": elapsed.as_micros() as u64,
                "state_digest": hex(&digest),
            });
        } else {
            let dir = audit_dir.clone().expect("audit dir");
            let sk = SigningKey::from_bytes(blake3::hash(b"equack-r2/audit-cost/synthetic-node-key").as_bytes());
            let node_id: [u8; 32] = *blake3::hash(&sk.verifying_key().to_bytes()).as_bytes();
            let t_open = Instant::now();
            let w = match AuditWriter::open(&dir, sk, node_id) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("cannot open audit writer: {e:#}");
                    std::process::exit(1);
                }
            };
            let writer_open_us = t_open.elapsed().as_micros() as u64;
            let mut hook = CheckedWriter {
                w,
                appended: 0,
                errors: 0,
                first_error: None,
            };
            let t0 = Instant::now();
            let (state, digest) = replay_full_with_audit_config(&dag, &cfg, &mut hook);
            let elapsed = t0.elapsed();
            drop(state);
            let (appended, errors, first_error) = (hook.appended, hook.errors, hook.first_error.clone());
            drop(hook);
            add(&mut checks, "state digest", digest == val_state, hex(&digest));
            add(
                &mut checks,
                "no append errors",
                errors == 0,
                format!("{errors} errors; first: {}", first_error.unwrap_or_default()),
            );

            // Verification (untimed).
            let (seg_bytes, all_bytes, files) = dir_bytes(&dir);
            let events = match AuditReader::open(&dir).map(|r| r.read_verified_events()) {
                Ok(Ok(ev)) => ev,
                Ok(Err(e)) => {
                    add(&mut checks, "audit chain verifies", false, format!("{e:?}"));
                    Vec::new()
                }
                Err(e) => {
                    add(&mut checks, "audit chain verifies", false, format!("{e:#}"));
                    Vec::new()
                }
            };
            add(
                &mut checks,
                "records on disk equal records appended",
                events.len() as u64 == appended && appended > 0,
                format!("{} on disk, {appended} appended", events.len()),
            );
            let mut rec_applied = 0u64;
            let mut rec_skipped = 0u64;
            let mut rec_kinds: BTreeMap<&'static str, u64> = BTreeMap::new();
            for (_seq, e) in &events {
                let k = match e {
                    AuditEvent::AppliedOp { .. } => {
                        rec_applied += 1;
                        "AppliedOp"
                    }
                    AuditEvent::SkippedOp { .. } => {
                        rec_skipped += 1;
                        "SkippedOp"
                    }
                    AuditEvent::RunStart { .. } => "RunStart",
                    AuditEvent::RunEnd { .. } => "RunEnd",
                    AuditEvent::Checkpoint { .. } => "Checkpoint",
                    _ => "other",
                };
                *rec_kinds.entry(k).or_insert(0) += 1;
            }
            add(
                &mut checks,
                "audit decisions equal the oracle counts",
                rec_applied == applied && rec_skipped == skipped,
                format!("records applied {rec_applied} skipped {rec_skipped}; oracle {applied}/{skipped}"),
            );
            let report = semantic_verify(&events, &dag, &cfg);
            let verdict = match &report.verdict {
                Verdict::Verified { start_seq } => format!("verified (run at seq {start_seq})"),
                other => format!("{other:?}"),
            };
            add(
                &mut checks,
                "semantic_verify: latest run verified",
                matches!(report.verdict, Verdict::Verified { .. }) && report.runs.len() == 1,
                format!("{verdict}; {} run(s)", report.runs.len()),
            );
            result = serde_json::json!({
                "replay_us": elapsed.as_micros() as u64,
                "writer_open_us": writer_open_us,
                "state_digest": hex(&digest),
                "records": appended,
                "record_kinds": rec_kinds,
                "segment_bytes": seg_bytes,
                "audit_dir_bytes": all_bytes,
                "audit_dir_files": files,
                "fsync_calls": appended,
                "verdict": verdict,
                "audit_dir": dir.display().to_string(),
            });
        }
    }

    let ok = checks.iter().all(|c| c.1);
    let v = serde_json::json!({
        "variant": variant,
        "trial": trial,
        "fixture": fixture.display().to_string(),
        "manifest_blake3": loaded.manifest_blake3,
        "kind": loaded.str_field("kind"),
        "shape": loaded.str_field("shape"),
        "seed": loaded.u64_field("seed"),
        "data_events": loaded.u64_field("data_events"),
        "control_events": loaded.u64_field("control_events"),
        "total_events": loaded.u64_field("total_events"),
        "mode": cfg.mode().label(),
        "authority_digest": hex(&cfg.digest()),
        "rules_version": REPLAY_RULES_VERSION,
        "timer_boundary": TIMER_BOUNDARY,
        "applied": applied,
        "skipped": skipped,
        "decisions_digest": hex(&decisions_digest),
        "ok": ok,
        "checks": checks.iter().map(|(n, o, d)| serde_json::json!({"check": n, "ok": o, "detail": d})).collect::<Vec<_>>(),
        "result": result,
    });
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&out, serde_json::to_string_pretty(&v).unwrap() + "\n").expect("write result");
    if !ok {
        eprintln!("bench_audit_cost: FAILED; see {}", out.display());
        std::process::exit(1);
    }
    eprintln!(
        "bench_audit_cost: {variant} trial {trial}: {} us",
        v["result"]["replay_us"].as_u64().unwrap_or(0)
    );
}
