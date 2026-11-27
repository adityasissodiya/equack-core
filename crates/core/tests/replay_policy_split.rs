use ecac_core::crypto::{generate_keypair, vk_to_bytes};
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, Payload};
use ecac_core::authority::AuthorityConfig;
use ecac_core::replay::{replay_decisions, replay_full, replay_full_with_config, DecisionKind};
use ecac_core::state::State;

mod util;

#[test]
fn policy_decisions_and_split_delivery_parity() {
    // Admin + user
    let (admin_sk, admin_vk) = generate_keypair();
    let admin_pk = vk_to_bytes(&admin_vk);
    let (user_sk, user_vk) = generate_keypair();
    let user_pk = vk_to_bytes(&user_vk);

    // Policy+data, one causal chain (each event cites the previous one):
    // grant → write(A) → revoke → write(B) → grant → write(C)
    // Expected final: only A and C (B denied by revoke). Rules v4 decide
    // causally, so the chain's parent links (not the HLCs) carry the order.
    let (cred1, g1) = util::make_credential_and_grant(
        &admin_sk,
        "issuer-1",
        user_pk,
        "editor",
        &["hv"],
        10,
        10_000,
        &admin_sk,
        admin_pk,
    );
    let w1 = Op::new(
        vec![g1.op_id],
        Hlc::new(11, 1),
        user_pk,
        Payload::Data {
            key: "mv:o:x".into(),
            value: b"A".to_vec(),
        },
        &user_sk,
    );
    let r1 = Op::new(
        vec![w1.op_id],
        Hlc::new(12, 1),
        admin_pk,
        Payload::Revoke {
            subject_pk: user_pk,
            role: "editor".into(),
            scope_tags: vec!["hv".into()],
            at: Hlc::new(12, 1),
        },
        &admin_sk,
    );
    let w2 = Op::new(
        vec![r1.op_id],
        Hlc::new(13, 1),
        user_pk,
        Payload::Data {
            key: "mv:o:x".into(),
            value: b"B".to_vec(),
        },
        &user_sk,
    );
    let (cred2, g2) = util::make_credential_and_grant(
        &admin_sk,
        "issuer-1",
        user_pk,
        "editor",
        &["hv"],
        14,
        10_000,
        &admin_sk,
        admin_pk,
    );
    // The fresh GRANT follows the revoke and B causally (re-signed with B as
    // an extra parent), so the revoke does not win over its epoch.
    let g2 = Op::new(
        vec![cred2.op_id, w2.op_id],
        g2.hlc(),
        admin_pk,
        g2.header.payload.clone(),
        &admin_sk,
    );
    let w3 = Op::new(
        vec![g2.op_id],
        Hlc::new(15, 1),
        user_pk,
        Payload::Data {
            key: "mv:o:x".into(),
            value: b"C".to_vec(),
        },
        &user_sk,
    );

    // Trust anchor for issuer-1 (the admin key is the credential issuer here).
    // The former version of this test had no IssuerKey, so every credential
    // failed verification and A, B and C were all denied; it only checked parity.
    let ik = Op::new(
        vec![],
        Hlc::new(5, 0),
        admin_pk,
        Payload::IssuerKey {
            issuer_id: "issuer-1".into(),
            key_id: "k1".into(),
            algo: "EdDSA".into(),
            pubkey: admin_pk.to_vec(),
            valid_from_ms: 0,
            valid_until_ms: u64::MAX,
            prev_key_id: None,
        },
        &admin_sk,
    );
    let (w1_id, w2_id, w3_id) = (w1.op_id, w2.op_id, w3.op_id);
    let ops = vec![ik, cred1, g1, w1, r1, w2, cred2, g2, w3];

    // Pinned authority: the admin key publishes issuer-1's key, grants issuer-1
    // credentials and revokes.
    let cfg = AuthorityConfig::empty()
        .with_trust(admin_pk, "issuer-1")
        .with_grant(admin_pk, "issuer-1")
        .with_revoke(admin_pk);

    // Explicit expected decisions: A applied, B denied (after the revoke),
    // C applied (fresh grant).
    let mut dag_all = Dag::new();
    for op in ops.iter().cloned() {
        dag_all.insert(op);
    }
    let (state_full, digest_full, decisions) = replay_decisions(&dag_all, &cfg);
    let kind_of = |id| decisions.iter().find(|d| d.op_id == id).map(|d| d.kind);
    assert_eq!(kind_of(w1_id), Some(DecisionKind::Applied), "A");
    assert!(
        matches!(kind_of(w2_id), Some(DecisionKind::SkippedDenied(_))),
        "B must be denied after the revoke"
    );
    assert_eq!(kind_of(w3_id), Some(DecisionKind::Applied), "C");
    let json_full = state_full.to_deterministic_json_string();

    // Supported reconciliation: whatever prefix a replica held before, the
    // final state is a full replay of the complete history.
    for split in 0..=ops.len() {
        let mut dag_prefix = Dag::new();
        for op in ops[..split].iter().cloned() {
            dag_prefix.insert(op);
        }
        let _prefix_state = replay_full_with_config(&dag_prefix, &cfg);
        for op in ops[split..].iter().cloned() {
            dag_prefix.insert(op);
        }
        let (s_final, d_final) = replay_full_with_config(&dag_prefix, &cfg);
        assert_eq!(s_final.to_deterministic_json_string(), json_full, "split={split}");
        assert_eq!(d_final, digest_full, "split={split}");
    }

    // The deprecated continuation API ignores the checkpointed state and
    // performs a full replay with an EMPTY configuration.
    #[allow(deprecated)]
    {
        let mut s_ck = state_full.clone();
        let (_s, d_dep) = ecac_core::replay::apply_incremental(&mut s_ck, &dag_all);
        assert_eq!(d_dep, replay_full(&dag_all).1);
        assert_eq!(s_ck.digest(), d_dep);
        let _unused: Option<State> = None;
    }
}
