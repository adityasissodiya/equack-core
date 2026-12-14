//! Round-2 fixture generator (revision plan, Phase 3).
//!
//! Writes one fixture directory of the family described in
//! `r2fixture/mod.rs`:
//!   ops.cbor        Vec<Op> (serde_cbor), in generation order
//!   authority.toml  pinned configuration; the mode is written explicitly
//!   expected.tsv    expected decision of every DATA event (the oracle)
//!   manifest.json   parameters, emitted event counts by type, expected
//!                   counts, expected TrustView facts, BLAKE3 and SHA-256
//!                   digests of the three files above
//!
//! The expected decisions come from the construction rules of the fixture,
//! not from replay output. This program never runs replay.
//!
//! Usage:
//!   gen_policy_fixture --kind <policy|all-authorized|data-only|hb-chain> --shape <chain|dag8> \
//!       --data <N> --seed <S> --out <new-dir>
//! The output directory must not exist.

#[path = "r2fixture/mod.rs"]
mod r2fixture;

use std::fs;
use std::path::PathBuf;

use r2fixture::files::{blake3_hex, hex, AUTHORITY_FILE, EXPECTED_FILE, FORMAT, MANIFEST_FILE, OPS_FILE};
use r2fixture::*;

fn usage() -> ! {
    eprintln!(
        "usage: gen_policy_fixture --kind <policy|all-authorized|data-only|hb-chain> --shape <chain|dag8> \
         --data <N> --seed <S> --out <new-dir>"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mut kind, mut shape, mut data, mut seed, mut out) = (None, None, None, None, None);
    let mut i = 1;
    while i < args.len() {
        let v = args.get(i + 1).cloned();
        match args[i].as_str() {
            "--kind" => kind = v.as_deref().and_then(Kind::parse),
            "--shape" => shape = v.as_deref().and_then(Shape::parse),
            "--data" => data = v.as_deref().and_then(|s| s.parse::<usize>().ok()),
            "--seed" => seed = v.as_deref().and_then(|s| s.parse::<u64>().ok()),
            "--out" => out = v.map(PathBuf::from),
            _ => usage(),
        }
        i += 2;
    }
    let (Some(kind), Some(shape), Some(data), Some(seed), Some(out)) = (kind, shape, data, seed, out) else {
        usage()
    };
    if out.exists() {
        eprintln!("refusing to overwrite existing path: {}", out.display());
        std::process::exit(2);
    }

    let f = match build(kind, shape, seed, data) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot build fixture: {e}");
            std::process::exit(2);
        }
    };

    fs::create_dir_all(&out).expect("create output dir");
    let ops_bytes = serde_cbor::to_vec(&f.ops).expect("encode ops");
    let authority = f.authority.to_toml_string();
    let expected = expected_tsv(&f);
    fs::write(out.join(OPS_FILE), &ops_bytes).expect("write ops");
    fs::write(out.join(AUTHORITY_FILE), &authority).expect("write authority");
    fs::write(out.join(EXPECTED_FILE), &expected).expect("write expected");

    let by_type = events_by_type(&f.ops);
    let data_n = by_type.get("Data").copied().unwrap_or(0);
    assert_eq!(data_n, f.data_events, "emitted DATA count");
    assert_eq!(f.expected.len(), f.data_events, "oracle covers every DATA event");
    let control_n = f.ops.len() - data_n;

    let mut by_subject_phase = serde_json::Map::new();
    for e in &f.expected {
        let key = format!("S{}/phase{}", e.subject, e.phase);
        let entry = by_subject_phase
            .entry(key)
            .or_insert_with(|| serde_json::json!({}));
        let c = entry[e.expect.label()].as_u64().unwrap_or(0);
        entry[e.expect.label()] = serde_json::json!(c + 1);
    }

    let manifest = serde_json::json!({
        "format": FORMAT,
        "generator": "crates/core/src/bin/gen_policy_fixture.rs (module r2fixture)",
        "kind": f.kind.label(),
        "shape": f.shape.label(),
        "seed": f.seed,
        "data_events": f.data_events,
        "control_events": control_n,
        "total_events": f.ops.len(),
        "events_by_type": by_type,
        "expected_mode": expected_mode(f.kind).label(),
        "authority_digest": hex(&f.authority.digest()),
        "rules_version": ecac_core::replay::REPLAY_RULES_VERSION,
        "expected_counts": expected_counts(&f),
        "expected_by_subject_phase": by_subject_phase,
        "expected_status_versions": f.expected_status_versions,
        "expected_rejected_trust_ops": 0,
        "expected_unauthorized_grants": f.expected_unauthorized_grants,
        "expected_unauthorized_revokes": f.expected_unauthorized_revokes,
        "subjects": f.subject_pks.iter().enumerate()
            .map(|(i, k)| (if f.kind == Kind::HbChain { "author".to_string() } else { format!("S{}", i + 1) }, hex(k)))
            .collect::<std::collections::BTreeMap<String, String>>(),
        "expected_write_epochs": f.expected_epochs,
        "files_blake3": {
            OPS_FILE: blake3_hex(&ops_bytes),
            AUTHORITY_FILE: blake3_hex(authority.as_bytes()),
            EXPECTED_FILE: blake3_hex(expected.as_bytes()),
        },
        "files_sha256": {
            OPS_FILE: sha256_hex(&ops_bytes),
            AUTHORITY_FILE: sha256_hex(authority.as_bytes()),
            EXPECTED_FILE: sha256_hex(expected.as_bytes()),
        },
    });
    let manifest_s = serde_json::to_string_pretty(&manifest).expect("json") + "\n";
    fs::write(out.join(MANIFEST_FILE), &manifest_s).expect("write manifest");

    println!(
        "fixture {} kind={} shape={} seed={} data={} control={} total={} mode={} authority={} expected={:?}",
        out.display(),
        f.kind.label(),
        f.shape.label(),
        f.seed,
        f.data_events,
        control_n,
        f.ops.len(),
        expected_mode(f.kind).label(),
        hex(&f.authority.digest()),
        expected_counts(&f)
    );
}
