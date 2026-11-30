//! Directory security: consensus voting, authority admission, signed descriptors and path independence.
//! Ported from the Python reference suite (test_components, test_audit2, test_security_regressions).
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, HashMap, HashSet};

use mosaic_core::crypto as C;
use mosaic_core::directory::{build_consensus, sign_document, unix_now, Consensus, Descriptor};
use mosaic_core::sphinx::HopKey;
use mosaic_net::client::{disjoint_paths, independent_capacity, independent_finals};
use mosaic_net::directory_net::{fetch_consensus, register, Authority, AuthoritySpec, NodeKeys};
use serde_json::{json, Value};
use tokio::net::TcpListener;

fn desc(keys: &NodeKeys, role: &str, host: &str, port: u16, family: &str) -> Descriptor {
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
        sphinx_epochs: [(1, HopKey::generate().public.clone())].into_iter().collect::<BTreeMap<_, _>>(),
        family: family.into(),
    };
    d.sign(&keys.identity_sk);
    d
}

fn new(role: &str, host: &str, port: u16) -> Descriptor {
    desc(&NodeKeys::generate(), role, host, port, "")
}

fn honest() -> Vec<Descriptor> {
    ["gateway", "mix", "mix", "mix", "exit"].iter().enumerate().map(|(i, r)| new(r, "h", i as u16)).collect()
}

/// A document signed by a fresh authority key, with arbitrary descriptor JSON.
fn doc(descriptors: Vec<Value>) -> (Vec<u8>, Value) {
    let (sk, pk) = C::ed_keygen();
    let body = json!({"epoch": 1, "valid_after": 0, "descriptors": descriptors, "services": []});
    (pk.to_vec(), sign_document(&sk, &body))
}

fn js(v: &[Descriptor]) -> Vec<Value> {
    v.iter().map(Descriptor::to_json).collect()
}

#[test]
fn threshold_blocks_rogue_authority_and_forged_documents() {
    let h = honest();
    let rogue = new("exit", "evil", 9);
    let (p1, d1) = doc(js(&h));
    let (p2, d2) = doc(js(&h));
    let mut with_rogue = h.clone();
    with_rogue.push(rogue.clone());
    let (p3, d3) = doc(js(&with_rogue));
    let c = build_consensus(&[d1, d2.clone(), d3.clone()], &[p1, p2.clone(), p3.clone()], 2).unwrap();
    assert!(!c.nodes.contains_key(&rogue.node_id), "a single authority must not add a node");
    assert_eq!(c.nodes.len(), 5);
    assert!(c.usable());
    // A document altered after signing doesn't count; with it, only one valid document remains (< threshold).
    let mut forged = d2;
    forged["doc"]["descriptors"].as_array_mut().unwrap().push(rogue.to_json());
    assert!(build_consensus(&[forged, d3], &[p2, p3], 2).is_err());
}

#[test]
fn malformed_records_do_not_break_consensus() {
    let good = js(&honest());
    let mut bad = good.clone();
    bad.extend([json!({"node_id": 7}), json!({"garbage": true}), json!("not-a-dict")]);
    let (p1, d1) = doc(bad);
    let (p2, d2) = doc(good.clone());
    let (p3, d3) = doc(good);
    let broken = json!({"authority": "zz", "doc": null, "sig": "??"});
    let c = build_consensus(&[broken, d1, d2, d3], &[p1, p2, p3], 2).unwrap();
    assert_eq!(c.nodes.len(), 5);
    assert!(c.usable());
}

#[test]
fn single_authority_cannot_double_vote() {
    let h = honest();
    let rogue = new("exit", "evil", 9);
    let mut stuffed = js(&h);
    stuffed.extend([rogue.to_json(), rogue.to_json(), rogue.to_json()]);
    let (p1, d1) = doc(stuffed);
    let (p2, d2) = doc(js(&h));
    let (p3, d3) = doc(js(&h));
    let c = build_consensus(&[d1, d2, d3], &[p1, p2, p3], 2).unwrap();
    assert!(!c.nodes.contains_key(&rogue.node_id));
}

#[test]
fn descriptor_fields_are_signed() {
    let mut d = desc(&NodeKeys::generate(), "mix", "10.0.0.1", 1, "opA");
    assert!(d.verify());
    d.family = "opB".into();
    assert!(!d.verify(), "family is covered by the signature");
    let mut d = desc(&NodeKeys::generate(), "mix", "10.0.0.1", 1, "");
    d.sphinx_epochs.insert(1, HopKey::generate().public.clone()); // swap in an attacker's key of the right size
    assert!(!d.verify(), "epoch keys are covered by the signature");
}

#[test]
fn family_and_subnet_grouping_limits_fanout() {
    let mut nodes = HashMap::new();
    let mut add = |d: Descriptor| {
        nodes.insert(d.node_id, d);
    };
    add(new("gateway", "10.0.0.1", 1));
    add(new("exit", "10.0.0.2", 1));
    // Operator A runs six mixes; three others are independent.
    for _ in 0..6 {
        add(desc(&NodeKeys::generate(), "mix", "10.0.0.1", 1, "opA"));
    }
    for i in 0..3 {
        add(new("mix", &format!("10.0.1.{i}"), 1));
    }
    let mut c = Consensus { epoch: 1, nodes, services: HashMap::new(), valid_after: 0 };
    c.assign_layers();
    let cap = independent_capacity(&c, None);
    for _ in 0..50 {
        let paths = disjoint_paths(&c, cap);
        for layer in 0..3 {
            let groups: Vec<String> = paths.iter().map(|p| p[layer].independence_group()).collect();
            let uniq: HashSet<&String> = groups.iter().collect();
            assert_eq!(uniq.len(), groups.len(), "one operator or network must not see two fragments in a layer");
        }
    }
    // Public addresses in the same /16 form one group.
    let a = new("mix", "8.8.4.4", 1);
    let b = new("mix", "8.8.8.8", 1);
    assert_eq!(a.independence_group(), b.independence_group());
    assert_ne!(new("mix", "1.1.1.1", 1).independence_group(), a.independence_group());
}

#[test]
fn endpoint_exits_are_independent() {
    let mut exits: Vec<Descriptor> =
        (0..3).map(|i| desc(&NodeKeys::generate(), "exit", "10.0.0.1", i, "opX")).collect();
    exits.push(new("exit", "10.0.0.2", 9));
    let refs: Vec<&Descriptor> = exits.iter().collect();
    for _ in 0..20 {
        let picks = independent_finals(&refs, 2);
        assert_ne!(picks[0].independence_group(), picks[1].independence_group());
    }
}

async fn serve(a: std::sync::Arc<Authority>) -> AuthoritySpec {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let spec = AuthoritySpec { host: "127.0.0.1".into(), port, pk: a.pk.to_vec() };
    tokio::spawn(a.serve(l));
    spec
}

#[tokio::test(flavor = "multi_thread")]
async fn authority_subnet_limit_and_allowlist() {
    let sk = *C::ed_keygen().0;
    let spec = vec![serve(Authority::new(sk, 2, None)).await];
    let mut accepted = 0;
    for i in 0..5 {
        accepted += register(&spec, &new("mix", &format!("45.33.32.{}", i + 1), 7000)).await;
    }
    assert_eq!(accepted, 2, "at most 2 nodes per public /24");
    assert_eq!(register(&spec, &new("mix", "45.79.1.1", 7000)).await, 1, "another /24 is fine");
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", 7000)).await, 1, "test-network addresses are not limited");

    let allowed = NodeKeys::generate();
    let allow: HashSet<Vec<u8>> = [allowed.identity_pk.to_vec()].into();
    let spec = vec![serve(Authority::new(*C::ed_keygen().0, 2, Some(allow))).await];
    assert_eq!(register(&spec, &desc(&allowed, "mix", "127.0.0.1", 1, "")).await, 1);
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", 1)).await, 0, "not on the allowlist");
}

#[tokio::test(flavor = "multi_thread")]
async fn consensus_larger_than_64kb() {
    let a = Authority::new(*C::ed_keygen().0, 2, None);
    let roles =
        std::iter::repeat_n("gateway", 5).chain(std::iter::repeat_n("mix", 45)).chain(std::iter::repeat_n("exit", 10));
    for (i, r) in roles.enumerate() {
        a.add_descriptor(new(r, "10.0.0.1", 7000 + i as u16), 0);
    }
    let spec = vec![serve(a).await];
    let c = fetch_consensus(&spec, 1).await.unwrap();
    assert_eq!(c.nodes.len(), 60);
    assert!(c.usable());
}

/// Every random choice that matters comes from the OS CSPRNG: no general-purpose PRNG crate is used anywhere.
#[test]
fn no_non_cryptographic_rng_in_sources() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut offenders = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let t = std::fs::read_to_string(&p).unwrap();
                for bad in ["thread_rng", "SmallRng", "StdRng", "fastrand", "rand::random", "SeedableRng"] {
                    if t.contains(bad) && !p.ends_with("directory.rs") {
                        offenders.push(format!("{}: {bad}", p.display()));
                    }
                }
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:?}");
}
