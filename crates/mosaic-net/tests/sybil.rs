//! Sybil resistance (0.4.0): authorities observe nodes (first seen, uptime from liveness probes, ASN) and sign that
//! into the consensus; clients combine reports conservatively, group nodes by ASN, prefer mature nodes and weight
//! the rest by age and uptime. Authorities limit new identities per hour and nodes per ASN, drop nodes that stop
//! answering, and keep the history across restarts. The consensus period is process-wide, so these tests live in
//! their own binary.
#![allow(clippy::unwrap_used)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use mosaic_core::crypto as C;
use mosaic_core::directory::{
    build_consensus, nodeinfo_json, sign_document, unix_now, Consensus, Descriptor, NodeInfo,
};
use mosaic_core::sphinx::HopKey;
use mosaic_net::client::{choose_pool, independent_capacity_in, plan_paths_in};
use mosaic_net::directory_net::{fetch_consensus, register, AdmissionPolicy, Authority, AuthoritySpec, NodeKeys};
use mosaic_net::sybil::AsnDb;
use serde_json::json;
use tokio::net::TcpListener;

const DAY: u64 = 86_400;

fn desc(role: &str, host: &str, port: u16) -> Descriptor {
    let keys = NodeKeys::generate();
    let mut d = Descriptor {
        node_id: keys.node_id(),
        role: role.into(),
        host: host.into(),
        port,
        identity_pk: keys.identity_pk.to_vec(),
        sphinx_pk: HopKey::generate().public.clone(),
        link_pk: keys.link_pk.to_vec(),
        mlkem_pk: keys.mlkem_pk.clone(),
        published: unix_now(),
        exit_policy: json!({}),
        sig: vec![],
        layer: -1,
        sphinx_epochs: Default::default(),
        family: String::new(),
    };
    d.sign(&keys.identity_sk);
    d
}

fn info(age_days: u64, uptime: f64, asn: u32) -> NodeInfo {
    NodeInfo { first_seen: unix_now() - age_days * DAY, uptime_ppm: (uptime * 1e6) as u32, asn }
}

fn consensus(nodes: &[(Descriptor, NodeInfo)]) -> Consensus {
    let mut c = Consensus {
        epoch: 1,
        nodes: nodes.iter().map(|(d, _)| (d.node_id, d.clone())).collect(),
        services: HashMap::new(),
        valid_after: 0,
        groups: HashMap::new(),
        info: nodes.iter().map(|(d, i)| (d.node_id, *i)).collect(),
    };
    c.assign_layers();
    c
}

/// A minority of authorities can't make a node look older, more reliable, or in a different network.
#[test]
fn node_info_is_combined_conservatively() {
    let node = desc("mix", "10.1.0.1", 1);
    let others: Vec<Descriptor> = ["gateway", "mix", "mix", "exit"].iter().map(|r| desc(r, "10.2.0.1", 1)).collect();
    let mut all = others.clone();
    all.push(node.clone());
    let js: Vec<serde_json::Value> = all.iter().map(Descriptor::to_json).collect();
    let keys: Vec<[u8; 32]> = (0..3).map(|_| *C::ed_keygen().0).collect();
    let pks: Vec<Vec<u8>> = keys.iter().map(|k| C::ed_public(k).to_vec()).collect();
    let doc = |k: &[u8; 32], i: NodeInfo| {
        let m: HashMap<[u8; 16], NodeInfo> = [(node.node_id, i)].into();
        sign_document(
            k,
            &json!({"epoch": 1, "valid_after": 7, "descriptors": js, "services": [], "nodeinfo": nodeinfo_json(&m)}),
        )
    };
    let honest = info(1, 0.5, 100);
    let rogue = NodeInfo { first_seen: 0, uptime_ppm: 1_000_000, asn: 200 };
    let c = build_consensus(&[doc(&keys[0], honest), doc(&keys[1], honest), doc(&keys[2], rogue)], &pks, 2).unwrap();
    let got = c.info[&node.node_id];
    assert!(got.first_seen >= honest.first_seen, "not made older: {got:?}");
    assert!(got.uptime_ppm <= honest.uptime_ppm, "not made more reliable");
    assert_eq!(got.asn, 100, "the ASN that a threshold of authorities agree on");
    // Fewer reports than the threshold: no information at all (treated as a brand-new node).
    let c = build_consensus(
        &[
            doc(&keys[2], rogue),
            sign_document(&keys[0], &json!({"epoch": 1, "valid_after": 7, "descriptors": js, "services": []})),
            sign_document(&keys[1], &json!({"epoch": 1, "valid_after": 7, "descriptors": js, "services": []})),
        ],
        &pks,
        2,
    )
    .unwrap();
    assert!(!c.info.contains_key(&node.node_id));
}

/// Addresses rented from one provider in many /16s are still one independence group.
#[test]
fn one_asn_is_one_group() {
    let a = desc("mix", "8.8.4.4", 1);
    let b = desc("mix", "1.1.1.1", 1);
    let c = desc("mix", "9.9.9.9", 1);
    let cons = consensus(&[
        (a.clone(), info(30, 1.0, 64500)),
        (b.clone(), info(30, 1.0, 64500)),
        (c.clone(), info(30, 1.0, 64501)),
    ]);
    assert_eq!(cons.group(&a.node_id), cons.group(&b.node_id));
    assert_ne!(cons.group(&a.node_id), cons.group(&c.node_id));
}

fn layered(mature_per_layer: usize, young_per_layer: usize) -> (Consensus, HashSet<[u8; 16]>) {
    let mut nodes =
        vec![(desc("gateway", "10.0.0.1", 1), info(30, 1.0, 0)), (desc("exit", "10.0.0.2", 1), info(30, 1.0, 0))];
    let mut mature = HashSet::new();
    for i in 0..3 * (mature_per_layer + young_per_layer) {
        let d = desc("mix", &format!("10.{}.0.1", 10 + i), 1);
        let old = i % (mature_per_layer + young_per_layer) < mature_per_layer;
        if old {
            mature.insert(d.node_id);
        }
        nodes.push((d, if old { info(30, 0.99, 0) } else { info(0, 1.0, 0) }));
    }
    // Layer assignment is by hash; rebalance so every layer gets the intended mix.
    let mut c = consensus(&nodes);
    let (mut m, mut y) = (0usize, 0usize);
    let mut ids: Vec<[u8; 16]> = c.nodes.values().filter(|d| d.role == "mix").map(|d| d.node_id).collect();
    ids.sort();
    for id in ids {
        let layer = if mature.contains(&id) {
            m += 1;
            (m - 1) % 3
        } else {
            y += 1;
            (y - 1) % 3
        };
        c.nodes.get_mut(&id).unwrap().layer = layer as i32;
    }
    (c, mature)
}

/// Clients use only mature nodes whenever those can carry the message, and fall back to everyone otherwise.
#[test]
fn mature_nodes_are_preferred() {
    let (c, mature) = layered(2, 4);
    let none = HashSet::new();
    assert_eq!(independent_capacity_in(&c, None, &none, true), 2);
    assert_eq!(choose_pool(&c, None, &none, 2), (true, 2));
    for _ in 0..30 {
        let plan = plan_paths_in(&c, 2, None, &none, true).unwrap();
        assert!(plan.mixes.iter().flatten().all(|d| mature.contains(&d.node_id)), "only mature nodes");
    }
    let (use_mature, cap) = choose_pool(&c, None, &none, 3);
    assert!(!use_mature && cap >= 3, "more paths than mature nodes allow: use everyone");
}

/// Without a mature pool big enough, choice is still weighted by age: fresh identities are picked rarely.
#[test]
fn fresh_nodes_get_little_traffic() {
    let (c, mature) = layered(1, 5);
    let none = HashSet::new();
    let mut picked_mature = 0;
    let rounds = 300;
    for _ in 0..rounds {
        let plan = plan_paths_in(&c, 1, None, &none, false).unwrap();
        picked_mature += plan.mixes[0].iter().filter(|d| mature.contains(&d.node_id)).count();
    }
    // weight 1.0 vs 5 × 0.02: the mature node should take ~90 % of each layer
    assert!(picked_mature * 100 >= rounds * 3 * 70, "mature share {picked_mature}/{}", rounds * 3);
}

async fn serve(a: Arc<Authority>) -> Vec<AuthoritySpec> {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let spec = vec![AuthoritySpec { host: "127.0.0.1".into(), port, pk: a.pk.to_vec() }];
    tokio::spawn(a.serve(l));
    spec
}

fn policy() -> AdmissionPolicy {
    AdmissionPolicy {
        allow_private_hosts: true,
        verify_reachability: false,
        max_new_per_hour: 0,
        probe_interval: Duration::ZERO,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_identities_are_rate_limited() {
    let spec = serve(Authority::new(*C::ed_keygen().0, AdmissionPolicy { max_new_per_hour: 2, ..policy() })).await;
    let first = desc("mix", "10.0.0.1", 1);
    assert_eq!(register(&spec, &first).await, 1);
    assert_eq!(register(&spec, &desc("mix", "10.0.0.2", 1)).await, 1);
    assert_eq!(register(&spec, &desc("mix", "10.0.0.3", 1)).await, 0, "third new identity this hour");
    assert_eq!(register(&spec, &first).await, 1, "known identities re-register freely");
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_per_asn_are_limited() {
    let db = AsnDb::parse("45.0.0.0\t45.255.255.255\t64500\tZZ\tONE\n");
    let a =
        Authority::new(*C::ed_keygen().0, AdmissionPolicy { asn_db: Some(Arc::new(db)), max_per_asn: 1, ..policy() });
    let spec = serve(a).await;
    assert_eq!(register(&spec, &desc("mix", "45.1.0.1", 1)).await, 1);
    assert_eq!(register(&spec, &desc("mix", "45.200.0.1", 1)).await, 0, "same ASN, different /16");
    assert_eq!(register(&spec, &desc("mix", "46.1.0.1", 1)).await, 1, "another network");
}

/// Nodes that stop answering drop out of the next period's list; history survives a restart; the signed document
/// carries the node information that clients use.
#[tokio::test(flavor = "multi_thread")]
async fn liveness_history_and_signed_node_info() {
    mosaic_net::set_consensus_period(1);
    let state = std::env::temp_dir().join(format!("mosaic-sybil-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&state);
    let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy { state_path: Some(state.clone()), ..policy() });
    let spec = serve(a.clone()).await;
    // Nobody listens at these addresses, so every probe fails.
    let dead = desc("mix", "127.0.0.1", 1);
    let roles = ["gateway", "mix", "mix", "mix", "exit"];
    for (i, r) in roles.iter().enumerate() {
        assert_eq!(register(&spec, &desc(r, "127.0.0.1", 2 + i as u16)).await, 1);
    }
    assert_eq!(register(&spec, &dead).await, 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let c = fetch_consensus(&spec, 1).await.unwrap();
    assert_eq!(c.nodes.len(), 6);
    assert_eq!(c.info.len(), 6, "every listed node carries signed node info");
    assert!(c.info.values().all(|i| unix_now().abs_diff(i.first_seen) < 60 && i.uptime_ppm == 1_000_000));

    for _ in 0..3 {
        a.probe_all().await;
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let c = fetch_consensus(&spec, 1).await.unwrap();
    assert!(c.nodes.is_empty(), "nodes that failed three probes in a row are left out: {}", c.nodes.len());

    // A restarted authority remembers when it first saw each node.
    let b = Authority::new(*C::ed_keygen().0, AdmissionPolicy { state_path: Some(state.clone()), ..policy() });
    assert_eq!(b.record_counts().1, 6);
    let _ = std::fs::remove_file(&state);
}
