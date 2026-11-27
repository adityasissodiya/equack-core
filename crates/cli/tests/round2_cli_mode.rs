//! Round 2, Phase 1: CLI replay paths use the authorization mode of the
//! pinned configuration. Without any configuration they enforce
//! authorization; the legacy mode needs an explicit configuration file.
//!
//! Expected digests come from the library replay of the same history under
//! the same configuration; the expected *decisions* (DATA denied without an
//! epoch, DATA applied in the explicit legacy mode for a history without
//! GRANT/REVOKE) follow the documented gate rule.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ecac_core::authority::AuthorityConfig;
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, OpId, Payload};
use ecac_core::replay::replay_full_with_config;
use ed25519_dalek::SigningKey;

fn workdir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("round2_cli_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run ecac-cli in `dir`. `authority` = None removes ECAC_AUTHORITY, so the
/// CLI falls back to `./trust/authority.toml` (absent here) and then to the
/// empty default configuration.
fn cli(dir: &Path, authority: Option<&Path>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ecac-cli"));
    c.args(args)
        .current_dir(dir)
        .env("ECAC_AUDIT_DIR", dir.join("audit"))
        .env_remove("ECAC_NODE_SK_HEX")
        .env_remove("ECAC_DB");
    match authority {
        Some(p) => c.env("ECAC_AUTHORITY", p),
        None => c.env_remove("ECAC_AUTHORITY"),
    };
    c.output().expect("run ecac-cli")
}

fn ok(dir: &Path, authority: Option<&Path>, args: &[&str]) -> (String, String) {
    let o = cli(dir, authority, args);
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "ecac-cli {args:?} failed: {err}");
    (String::from_utf8(o.stdout).unwrap(), err)
}

fn digest_line(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("digest=").map(|s| s.to_string()))
        .expect("digest line")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Three validly signed DATA events by one key; no control event.
fn data_only_ops() -> Vec<Op> {
    let sk = SigningKey::from_bytes(&[10u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let mut ops = Vec::new();
    let mut parents: Vec<OpId> = vec![];
    for (i, k) in ["mv:o:x", "set+:o:s:a", "mv:o:x"].iter().enumerate() {
        let op = Op::new(
            parents.clone(),
            Hlc::new(2_000 + i as u64, 0),
            pk,
            Payload::Data { key: k.to_string(), value: vec![i as u8] },
            &sk,
        );
        parents = vec![op.op_id];
        ops.push(op);
    }
    ops
}

/// Expected CLI output (state JSON line, digest) under each mode, from the
/// library replay of the same history.
struct Expected {
    enf_json: String,
    enf_digest: String,
    leg_json: String,
    leg_digest: String,
}

fn library_expectations(ops: &[Op]) -> Expected {
    let mut dag = Dag::new();
    for o in ops {
        dag.insert(o.clone());
    }
    let (s_enf, d_enf) = replay_full_with_config(&dag, &AuthorityConfig::empty());
    let (s_leg, d_leg) = replay_full_with_config(&dag, &AuthorityConfig::legacy_compat());
    assert!(s_enf.objects.is_empty(), "enforced: DATA without epoch is denied");
    assert!(!s_leg.objects.is_empty(), "legacy: DATA-only history applies");
    Expected {
        enf_json: s_enf.to_deterministic_json_string(),
        enf_digest: hex(&d_enf),
        leg_json: s_leg.to_deterministic_json_string(),
        leg_digest: hex(&d_leg),
    }
}

fn state_line(stdout: &str) -> String {
    stdout.lines().next().expect("state JSON line").to_string()
}

fn write_configs(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let legacy = dir.join("legacy.toml");
    std::fs::write(&legacy, AuthorityConfig::legacy_compat().to_toml_string()).unwrap();
    let enforced = dir.join("enforced.toml");
    std::fs::write(&enforced, AuthorityConfig::empty().to_toml_string()).unwrap();
    let bad = dir.join("bad_mode.toml");
    std::fs::write(&bad, "mode = \"permissive\"\n").unwrap();
    (legacy, enforced, bad)
}

#[test]
fn file_replay_enforces_by_default_and_legacy_is_explicit() {
    let dir = workdir("file");
    assert!(!dir.join("trust/authority.toml").exists());
    let ops = data_only_ops();
    let want = library_expectations(&ops);
    let log = dir.join("log.cbor");
    std::fs::write(&log, serde_cbor::to_vec(&ops).unwrap()).unwrap();
    let log_s = log.to_str().unwrap();
    let (legacy, enforced, bad) = write_configs(&dir);

    // No configuration at all: enforced (empty state).
    let (out, err) = ok(&dir, None, &["replay", log_s]);
    assert_eq!(digest_line(&out), want.enf_digest);
    assert_eq!(state_line(&out), want.enf_json, "no DATA may apply");
    assert!(err.contains("mode=enforced"), "{err}");
    assert!(err.contains("source=<empty>"), "{err}");

    // Explicit enforced file: same result.
    let (out, err) = ok(&dir, Some(&enforced), &["replay", log_s]);
    assert_eq!(digest_line(&out), want.enf_digest);
    assert!(err.contains("mode=enforced"), "{err}");

    // Explicit legacy file: the previous automatic DATA-only result.
    let (out, err) = ok(&dir, Some(&legacy), &["replay", log_s]);
    assert_eq!(digest_line(&out), want.leg_digest);
    assert_eq!(state_line(&out), want.leg_json);
    assert!(err.contains("mode=legacy-compat"), "{err}");
    assert!(err.contains("without credential authorization"), "{err}");

    // Invalid mode name: rejected, no replay output.
    let o = cli(&dir, Some(&bad), &["replay", log_s]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("permissive"));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("digest="));
}

#[test]
fn store_replay_and_checkpoint_option_use_the_intended_mode() {
    let dir = workdir("store");
    let ops = data_only_ops();
    let want = library_expectations(&ops);
    let log = dir.join("log.cbor");
    std::fs::write(&log, serde_cbor::to_vec(&ops).unwrap()).unwrap();
    let (legacy, _enforced, _bad) = write_configs(&dir);

    ok(&dir, None, &["op-append", "--db", "db", log.to_str().unwrap()]);
    // Checkpoint written under the explicit legacy mode (non-empty state).
    ok(&dir, Some(&legacy), &["checkpoint-create", "--db", "db"]);

    let (full, err) = ok(&dir, None, &["replay-from-store", "--db", "db"]);
    assert!(err.contains("mode=enforced"), "{err}");
    let (from_ck, _) = ok(&dir, None, &["replay-from-store", "--db", "db", "--from-checkpoint"]);
    assert_eq!(digest_line(&full), want.enf_digest);
    assert_eq!(state_line(&full), want.enf_json);
    assert_eq!(full, from_ck, "--from-checkpoint must equal full replay (legacy checkpoint ignored)");

    let (full_l, err) = ok(&dir, Some(&legacy), &["replay-from-store", "--db", "db"]);
    assert!(err.contains("mode=legacy-compat"), "{err}");
    let (ck_l, _) = ok(&dir, Some(&legacy), &["replay-from-store", "--db", "db", "--from-checkpoint"]);
    assert_eq!(digest_line(&full_l), want.leg_digest);
    assert_eq!(full_l, ck_l);
}

#[cfg(feature = "audit")]
#[test]
fn audited_replay_binds_the_mode_into_the_run_context() {
    let dir = workdir("audit");
    let ops = data_only_ops();
    let log = dir.join("log.cbor");
    std::fs::write(&log, serde_cbor::to_vec(&ops).unwrap()).unwrap();
    let (legacy, _enforced, _bad) = write_configs(&dir);
    ok(&dir, None, &["op-append", "--db", "db", log.to_str().unwrap()]);

    // Record under the explicit legacy mode.
    let (out, _) = ok(&dir, Some(&legacy), &["audit-record", "--db", "db"]);
    assert!(out.contains("mode=legacy-compat"), "{out}");
    assert!(out.contains("rules=equack-replay-v4"), "{out}");
    let o = cli(&dir, Some(&legacy), &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(String::from_utf8_lossy(&o.stdout).contains("mode=legacy-compat"));

    // The default (enforced) context differs: the run is stale, not verified.
    let o = cli(&dir, None, &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(String::from_utf8_lossy(&o.stdout).contains("mode=enforced"));

    // Re-record under the default mode; now it verifies.
    let (out, _) = ok(&dir, None, &["audit-record", "--db", "db"]);
    assert!(out.contains("mode=enforced"), "{out}");
    let o = cli(&dir, None, &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stdout));
}
