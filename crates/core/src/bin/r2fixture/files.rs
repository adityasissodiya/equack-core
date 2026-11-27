//! Round-2 fixture files: names, digests, oracle parsing and loading.
//!
//! Shared by `gen_policy_fixture`, `bench_policy_replay` (ecac-core) and
//! `bench_audit_cost` (ecac-store, which includes this file by path). It
//! depends only on blake3, serde_json, serde_cbor and ecac-core, so the
//! store crate can use it without new dependencies or lockfile changes.
//!
//! File integrity inside the harnesses uses the BLAKE3 digests recorded in
//! `manifest.json` (`files_blake3`); the manifest also records SHA-256
//! digests (`files_sha256`) for checking with standard tools.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ecac_core::authority::AuthorityConfig;
use ecac_core::op::Op;

pub const FORMAT: &str = "equack-r2-fixture-v1";
pub const OPS_FILE: &str = "ops.cbor";
pub const AUTHORITY_FILE: &str = "authority.toml";
pub const EXPECTED_FILE: &str = "expected.tsv";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const EXPECTED_HEADER: &str = "op_id\texpected\tsubject\tphase";

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn blake3_hex(b: &[u8]) -> String {
    hex(blake3::hash(b).as_bytes())
}

/// Parse expected.tsv into (op_id_hex -> expected label).
pub fn parse_expected_tsv(s: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut header_seen = false;
    for (n, line) in s.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if !header_seen {
            if line != EXPECTED_HEADER {
                return Err(format!("line {}: bad header", n + 1));
            }
            header_seen = true;
            continue;
        }
        let mut it = line.split('\t');
        let (Some(id), Some(label)) = (it.next(), it.next()) else {
            return Err(format!("line {}: bad row", n + 1));
        };
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: bad op id", n + 1));
        }
        if out.insert(id.to_string(), label.to_string()).is_some() {
            return Err(format!("line {}: duplicate op id", n + 1));
        }
    }
    if !header_seen {
        return Err("missing header".into());
    }
    Ok(out)
}

/// A loaded fixture plus the results of its integrity checks.
pub struct Loaded {
    pub manifest: serde_json::Value,
    pub manifest_blake3: String,
    pub ops: Vec<Op>,
    pub authority: AuthorityConfig,
    /// op id (hex) -> expected decision label, for every DATA event.
    pub expected: BTreeMap<String, String>,
    /// (check, ok, detail): file digests, event count, mode, configuration
    /// digest and rule version against the manifest.
    pub checks: Vec<(String, bool, String)>,
}

impl Loaded {
    pub fn str_field(&self, k: &str) -> String {
        self.manifest[k].as_str().unwrap_or("").to_string()
    }
    pub fn u64_field(&self, k: &str) -> u64 {
        self.manifest[k].as_u64().unwrap_or(0)
    }
}

/// Read and check one fixture directory. Errors only when a file cannot be
/// read or decoded; every semantic disagreement is reported in `checks`.
pub fn load(dir: &Path) -> Result<Loaded, String> {
    let read = |name: &str| fs::read(dir.join(name)).map_err(|e| format!("read {name}: {e}"));
    let manifest_bytes = read(MANIFEST_FILE)?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse manifest: {e}"))?;
    let ops_bytes = read(OPS_FILE)?;
    let authority_bytes = read(AUTHORITY_FILE)?;
    let expected_bytes = read(EXPECTED_FILE)?;

    let mut checks: Vec<(String, bool, String)> = Vec::new();
    checks.push((
        "manifest format".into(),
        manifest["format"].as_str() == Some(FORMAT),
        manifest["format"].to_string(),
    ));
    for (name, bytes) in [
        (OPS_FILE, &ops_bytes),
        (AUTHORITY_FILE, &authority_bytes),
        (EXPECTED_FILE, &expected_bytes),
    ] {
        let got = blake3_hex(bytes);
        let want = manifest["files_blake3"][name].as_str().unwrap_or("");
        checks.push((format!("blake3 {name}"), got == want, format!("file {got}, manifest {want}")));
    }

    let ops: Vec<Op> = serde_cbor::from_slice(&ops_bytes).map_err(|e| format!("decode ops: {e}"))?;
    let authority_text =
        String::from_utf8(authority_bytes).map_err(|e| format!("authority.toml is not UTF-8: {e}"))?;
    let authority =
        AuthorityConfig::from_toml_str(&authority_text).map_err(|e| format!("parse authority: {e}"))?;
    let expected_text =
        String::from_utf8(expected_bytes).map_err(|e| format!("expected.tsv is not UTF-8: {e}"))?;
    let expected = parse_expected_tsv(&expected_text)?;

    let total = manifest["total_events"].as_u64().unwrap_or(u64::MAX);
    checks.push((
        "event count".into(),
        ops.len() as u64 == total,
        format!("{} events, manifest {total}", ops.len()),
    ));
    let data = manifest["data_events"].as_u64().unwrap_or(u64::MAX);
    checks.push((
        "oracle size".into(),
        expected.len() as u64 == data,
        format!("{} expected decisions, manifest data_events {data}", expected.len()),
    ));
    let mode = authority.mode().label();
    let want_mode = manifest["expected_mode"].as_str().unwrap_or("");
    checks.push(("authorization mode".into(), mode == want_mode, format!("config {mode}, manifest {want_mode}")));
    let digest = hex(&authority.digest());
    checks.push((
        "configuration digest".into(),
        manifest["authority_digest"].as_str() == Some(digest.as_str()),
        digest,
    ));
    let rules = ecac_core::replay::REPLAY_RULES_VERSION;
    checks.push((
        "rules version".into(),
        manifest["rules_version"].as_str() == Some(rules),
        format!("binary {rules}, manifest {}", manifest["rules_version"]),
    ));

    Ok(Loaded {
        manifest_blake3: blake3_hex(&manifest_bytes),
        manifest,
        ops,
        authority,
        expected,
        checks,
    })
}
