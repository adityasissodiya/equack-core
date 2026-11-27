//! CLI regression for the FGCS revision: reconciliation is full replay
//! (also with `--from-checkpoint`), and audit runs are bound to the history.
//! Fixtures: tests/fixtures/fgcs (see README there).
#![cfg(feature = "audit")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ecac_core::authority::AuthorityConfig;
use ecac_core::dag::Dag;
use ecac_core::op::Op;
use ecac_core::replay::{replay_decisions, replay_full_with_config};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fgcs")
}

fn workdir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fgcs_cli_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ecac-cli"))
        .args(args)
        .current_dir(dir)
        .env("ECAC_AUTHORITY", fixtures().join("authority_i1.toml"))
        .env("ECAC_AUDIT_DIR", dir.join("audit"))
        .env_remove("ECAC_NODE_SK_HEX")
        .env_remove("ECAC_DB")
        .output()
        .expect("run ecac-cli")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = cli(dir, args);
    assert!(
        o.status.success(),
        "ecac-cli {:?} failed: {}",
        args,
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn load(p: &Path) -> Vec<Op> {
    serde_cbor::from_slice(&std::fs::read(p).unwrap()).unwrap()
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

fn case(name: &str) {
    let fx = fixtures().join(name);
    let dir = workdir(name);
    let cfg = AuthorityConfig::load_from_file(fixtures().join("authority_i1.toml")).unwrap();
    let prefix = load(&fx.join("prefix.cbor"));
    let late = load(&fx.join("late.cbor"));

    // Expected result: full replay of the merged history (library).
    let mut dag = Dag::new();
    for op in prefix.iter().chain(late.iter()) {
        dag.insert(op.clone());
    }
    let (_s, want, decisions) = replay_decisions(&dag, &cfg);
    // W1 is the first DATA op of the prefix; after the merge it is denied.
    let w1 = prefix
        .iter()
        .find(|o| matches!(o.header.payload, ecac_core::op::Payload::Data { .. }))
        .unwrap()
        .op_id;
    assert!(
        !decisions.iter().find(|d| d.op_id == w1).unwrap().kind.is_applied(),
        "{name}: W1 must be denied after reconciliation"
    );
    let mut prefix_dag = Dag::new();
    for op in &prefix {
        prefix_dag.insert(op.clone());
    }
    let prefix_digest = replay_full_with_config(&prefix_dag, &cfg).1;

    let p = fx.join("prefix.cbor");
    let l = fx.join("late.cbor");
    ok(&dir, &["op-append", "--db", "db", p.to_str().unwrap()]);
    ok(&dir, &["checkpoint-create", "--db", "db"]);
    let before = ok(&dir, &["replay-from-store", "--db", "db"]);
    assert_eq!(digest_line(&before), hex(&prefix_digest));

    // record -> verify OK
    ok(&dir, &["audit-record", "--db", "db"]);
    assert_eq!(cli(&dir, &["audit-verify-full", "--db", "db"]).status.code(), Some(0));

    // merge late events
    ok(&dir, &["op-append", "--db", "db", l.to_str().unwrap()]);
    let full = ok(&dir, &["replay-from-store", "--db", "db"]);
    let from_ck = ok(&dir, &["replay-from-store", "--db", "db", "--from-checkpoint"]);
    assert_eq!(digest_line(&full), hex(&want), "{name}: store replay");
    assert_eq!(full, from_ck, "{name}: --from-checkpoint must equal full replay");

    // the old run is stale (exit 2), not verified and not tampered
    let o = cli(&dir, &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));

    // re-record -> verify OK
    ok(&dir, &["audit-record", "--db", "db"]);
    let o = cli(&dir, &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("STALE") && out.contains("VERIFIED"), "{out}");

    // tampering fails (chain error, exit 1)
    let seg = dir.join("audit/segment-00000001.log");
    let mut bytes = std::fs::read(&seg).unwrap();
    let first_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    bytes[4 + first_len / 2] ^= 0x01;
    std::fs::write(&seg, &bytes).unwrap();
    let o = cli(&dir, &["audit-verify-full", "--db", "db"]);
    assert_eq!(o.status.code(), Some(1), "{}", String::from_utf8_lossy(&o.stderr));

    // `replay <file>` over the merged log gives the same digest
    let merged: Vec<Op> = prefix.into_iter().chain(late).collect();
    let mp = dir.join("merged.cbor");
    std::fs::write(&mp, serde_cbor::to_vec(&merged).unwrap()).unwrap();
    let r = ok(&dir, &["replay", mp.to_str().unwrap()]);
    assert_eq!(digest_line(&r), hex(&want), "{name}: replay file");
}

#[test]
fn k2_late_concurrent_revoke_through_cli() {
    case("K2");
}

#[test]
fn k4_late_status_evidence_through_cli() {
    case("K4");
}
