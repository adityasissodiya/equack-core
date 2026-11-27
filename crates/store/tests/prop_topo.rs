#![cfg(feature = "prop-topo")]

use ecac_core::crypto::{generate_keypair, vk_to_bytes};
use ecac_core::dag::Dag;
use ecac_core::hlc::Hlc;
use ecac_core::op::{Op, OpId, Payload};
use ecac_core::authority::AuthorityConfig;
use ecac_core::replay::replay_full_with_config;
use ecac_store::Store;
use proptest::prelude::*;
use tempfile::TempDir;

/// Small signed DATA-only DAG: op i takes up to two earlier ops as parents.
fn random_dag_ops(n: usize) -> Vec<Op> {
    let (sk, vk) = generate_keypair();
    let pk = vk_to_bytes(&vk);
    let mut out: Vec<Op> = Vec::with_capacity(n);
    for i in 0..n {
        let mut parents: Vec<OpId> = Vec::new();
        if i >= 1 {
            parents.push(out[i - 1].op_id);
        }
        if i >= 3 {
            parents.push(out[i / 2].op_id);
        }
        parents.dedup();
        out.push(Op::new(
            parents,
            Hlc::new(1_000 + i as u64, 0),
            pk,
            Payload::Data {
                key: format!("mv:o:f{}", i % 3),
                value: format!("v{i}").into_bytes(),
            },
            &sk,
        ));
    }
    out
}

proptest! {
    // keep this very small so it’s fast in CI
    #[test]
    fn topo_never_violates_parents(n in 1usize..8) {
        // generate a tiny DAG via in-memory ops (you likely already have helpers to mint valid signed Ops)
        let ops: Vec<Op> = random_dag_ops(n);

        // build DB
        let td = TempDir::new().unwrap();
        let dbp = td.path().join("ecac.db");
        let store = Store::open(&dbp, Default::default()).unwrap();

        // append out of order to stress topo
        for op in ops.iter().rev() {
            let bytes = ecac_core::serialize::canonical_cbor(op);
            store.put_op_cbor(&bytes).unwrap();
        }

        // topo order from store must be a valid topological order
        let ids = store.topo_ids().unwrap();
        prop_assert_eq!(ids.len(), ops.len());
        let pos: std::collections::HashMap<[u8;32], usize> =
            ids.iter().cloned().enumerate().map(|(i, id)| (id, i)).collect();
        for (i, id) in ids.iter().enumerate() {
            let b = store.get_op_bytes(id).unwrap().unwrap();
            let op: Op = serde_cbor::from_slice(&b).unwrap();
            for p in &op.header.parents {
                let pp = pos.get(p).copied();
                prop_assert!(pp.map_or(false, |pp| pp < i), "child emitted before its parent");
            }
        }

        // parity: replay_from_store == replay in memory. The DAG is
        // DATA-only, so the CRDT parity check uses the explicit legacy mode
        // (round 2: the default enforced mode would deny every DATA event).
        let legacy = AuthorityConfig::legacy_compat();
        let (st_file, dig_file) = {
            let mut dag = Dag::new();
            for op in &ops { dag.insert(op.clone()); }
            replay_full_with_config(&dag, &legacy)
        };
        let cbor = store.load_ops_cbor(&ids).unwrap();
        let mut dag2 = Dag::new();
        for b in cbor { dag2.insert(serde_cbor::from_slice::<Op>(&b).unwrap()); }
        let (st_store, dig_store) = replay_full_with_config(&dag2, &legacy);
        prop_assert!(!st_store.objects.is_empty(), "legacy replay applies the DATA events");
        assert_eq!(dig_file, dig_store, "digest mismatch");
        assert_eq!(st_file.to_deterministic_json_string(), st_store.to_deterministic_json_string());
    }
}
