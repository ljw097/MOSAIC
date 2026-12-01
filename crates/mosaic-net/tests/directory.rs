//! Directory security: consensus voting, authority admission, signed descriptors and path independence.
//! Ported from the Python reference suite (test_components, test_audit2, test_security_regressions), plus the
//! regressions of the fifth review (host names, family splitting, group reuse, reachability).
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, HashMap, HashSet};

use mosaic_core::crypto as C;
use mosaic_core::directory::{build_consensus, sign_document, unix_now, Consensus, Descriptor};
use mosaic_core::sphinx::HopKey;
use mosaic_net::client::{independent_capacity, plan_paths, PathPlan};
use mosaic_net::directory_net::{fetch_consensus, register, AdmissionPolicy, Authority, AuthoritySpec, NodeKeys};
use mosaic_net::node::{Node, NodeConfig};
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
    ["gateway", "mix", "mix", "mix", "exit"].iter().enumerate().map(|(i, r)| new(r, "10.9.0.1", i as u16 + 1)).collect()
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
    let rogue = new("exit", "10.66.6.6", 9);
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
    let rogue = new("exit", "10.66.6.6", 9);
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

fn consensus(nodes: Vec<Descriptor>) -> Consensus {
    let mut c = Consensus {
        epoch: 1,
        nodes: nodes.into_iter().map(|d| (d.node_id, d)).collect(),
        services: HashMap::new(),
        valid_after: 0,
        groups: HashMap::new(),
        info: HashMap::new(),
    };
    c.assign_layers();
    c
}

/// Every hop of every path (and every endpoint exit) is in a different group, and no excluded group is used.
fn assert_disjoint(c: &Consensus, plan: &PathPlan, exclude: &HashSet<String>) {
    let mut seen = HashSet::new();
    for d in plan.mixes.iter().flatten().chain(plan.finals.iter()) {
        let g = c.group(&d.node_id);
        assert!(!exclude.contains(&g), "excluded group {g} used");
        assert!(seen.insert(g.clone()), "group {g} carries two fragments of one message");
    }
}

#[test]
fn family_and_subnet_grouping_limits_fanout() {
    let mut nodes = vec![new("gateway", "10.0.0.1", 1), new("exit", "10.0.0.2", 1)];
    // Operator A runs six mixes; three others are independent.
    for _ in 0..6 {
        nodes.push(desc(&NodeKeys::generate(), "mix", "10.0.0.1", 1, "opA"));
    }
    for i in 0..3 {
        nodes.push(new("mix", &format!("10.0.1.{i}"), 1));
    }
    let mut c = consensus(nodes);
    // Layers are assigned by hash of random ids; fix them so each layer has two of A's mixes and one independent.
    let (mut a, mut b) = (0, 0);
    let mut ids: Vec<[u8; 16]> = c.nodes.values().filter(|d| d.role == "mix").map(|d| d.node_id).collect();
    ids.sort();
    for id in ids {
        let d = c.nodes.get_mut(&id).unwrap();
        let n = if d.family == "opA" { &mut a } else { &mut b };
        d.layer = (*n % 3) as i32;
        *n += 1;
    }
    let none = HashSet::new();
    let cap = independent_capacity(&c, None, &none);
    assert_eq!(cap, 1, "four groups (A + three) can't carry two paths of three distinct groups each");
    for _ in 0..50 {
        assert_disjoint(&c, &plan_paths(&c, cap, None, &none).unwrap(), &none);
    }
    assert!(plan_paths(&c, cap + 1, None, &none).is_none(), "no fallback that reuses a group");
}

/// Groups are connected components of "same family OR same public /16": a self-declared family can merge nodes
/// but never split one network into several groups.
#[test]
fn family_cannot_split_a_network() {
    let a = desc(&NodeKeys::generate(), "mix", "8.8.4.4", 1, "alpha");
    let b = desc(&NodeKeys::generate(), "mix", "8.8.8.8", 1, "beta"); // same /16, different family
    let x = desc(&NodeKeys::generate(), "mix", "1.1.1.1", 1, "alpha"); // other /16, same family as a
    let y = new("mix", "9.9.9.9", 1);
    let c = consensus(vec![a.clone(), b.clone(), x.clone(), y.clone()]);
    assert_eq!(c.group(&a.node_id), c.group(&b.node_id), "a family label must not split a /16");
    assert_eq!(c.group(&a.node_id), c.group(&x.node_id), "a family spans networks");
    assert_ne!(c.group(&a.node_id), c.group(&y.node_id));
    // Private test-network addresses: each node is its own group unless it shares a family.
    let p = new("mix", "10.0.0.1", 1);
    let q = new("mix", "10.0.0.1", 2);
    let c = consensus(vec![p.clone(), q.clone()]);
    assert_ne!(c.group(&p.node_id), c.group(&q.node_id));
}

/// When there are fewer independent groups than requested, path selection fails instead of reusing one; with
/// shared families spanning layers the matching still finds an assignment whenever one exists.
#[test]
fn paths_never_reuse_a_group() {
    // Operators span all three layers (layers are assigned by hash, so give each operator many mixes).
    let mut nodes = vec![new("gateway", "10.0.0.1", 1)];
    let mut exits = vec![];
    for op in 0..5 {
        for i in 0..6 {
            nodes.push(desc(&NodeKeys::generate(), "mix", &format!("10.{op}.0.{i}"), 1, &format!("op{op}")));
        }
        let e = desc(&NodeKeys::generate(), "exit", &format!("10.{op}.1.1"), 1, &format!("op{op}"));
        exits.push(e.clone());
        nodes.push(e);
    }
    let c = consensus(nodes);
    let none = HashSet::new();
    let cap = independent_capacity(&c, None, &none);
    assert_eq!(cap, 1, "5 operators can carry only one path through three distinct groups (two would need 6)");
    for n in 1..=cap {
        assert_disjoint(&c, &plan_paths(&c, n, None, &none).unwrap(), &none);
    }
    assert!(plan_paths(&c, cap + 1, None, &none).is_none());
    // Excluding a group (the destination's) leaves it out of every path.
    let ex: HashSet<String> = [c.group(&exits[0].node_id)].into();
    let cap_ex = independent_capacity(&c, None, &ex);
    if cap_ex > 0 {
        assert_disjoint(&c, &plan_paths(&c, cap_ex, None, &ex).unwrap(), &ex);
    }
}

#[test]
fn endpoint_exits_are_independent() {
    let mut nodes: Vec<Descriptor> = vec![new("gateway", "10.0.9.1", 1)];
    for i in 0..9 {
        nodes.push(new("mix", &format!("10.0.8.{i}"), 1));
    }
    for i in 0..3 {
        nodes.push(desc(&NodeKeys::generate(), "exit", "10.0.0.1", i + 1, "opX"));
    }
    nodes.push(new("exit", "10.0.0.2", 9));
    let c = consensus(nodes);
    let exits = c.by_role("exit");
    let none = HashSet::new();
    assert_eq!(independent_capacity(&c, Some(&exits), &none), 2, "two exit groups");
    for _ in 0..20 {
        let plan = plan_paths(&c, 2, Some(&exits), &none).unwrap();
        assert_disjoint(&c, &plan, &none);
        assert_ne!(c.group(&plan.finals[0].node_id), c.group(&plan.finals[1].node_id));
    }
    assert!(plan_paths(&c, 3, Some(&exits), &none).is_none());
}

/// A descriptor with a host name (which could map many names to one machine and dodge the /24 limit and the /16
/// grouping) is invalid: authorities refuse it and consensus building drops it.
#[test]
fn host_names_are_rejected() {
    let named = new("mix", "mix1.example.org", 1);
    assert!(!named.verify(), "descriptor hosts must be IP literals");
    let h = honest();
    let mut with_named = js(&h);
    with_named.push(named.to_json());
    let (p1, d1) = doc(with_named.clone());
    let (p2, d2) = doc(with_named);
    let c = build_consensus(&[d1, d2], &[p1, p2], 2).unwrap();
    assert!(!c.nodes.contains_key(&named.node_id));
    assert_eq!(c.nodes.len(), 5);
}

async fn serve(a: std::sync::Arc<Authority>) -> AuthoritySpec {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let spec = AuthoritySpec { host: "127.0.0.1".into(), port, pk: a.pk.to_vec() };
    tokio::spawn(a.serve(l));
    spec
}

fn policy(max_per_subnet: usize, allowlist: Option<HashSet<Vec<u8>>>, private: bool) -> AdmissionPolicy {
    AdmissionPolicy {
        max_per_subnet,
        allowlist,
        allow_private_hosts: private,
        verify_reachability: false,
        max_new_per_hour: 0,
        probe_interval: std::time::Duration::ZERO,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn authority_subnet_limit_and_allowlist() {
    let sk = *C::ed_keygen().0;
    let spec = vec![serve(Authority::new(sk, policy(2, None, true))).await];
    let mut accepted = 0;
    for i in 0..5 {
        accepted += register(&spec, &new("mix", &format!("45.33.32.{}", i + 1), 7000)).await;
    }
    assert_eq!(accepted, 2, "at most 2 nodes per public /24");
    assert_eq!(register(&spec, &new("mix", "45.79.1.1", 7000)).await, 1, "another /24 is fine");
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", 7000)).await, 1, "test-network addresses are not limited");
    assert_eq!(register(&spec, &new("mix", "0.0.0.0", 7000)).await, 0, "unspecified address");

    let spec = vec![serve(Authority::new(*C::ed_keygen().0, policy(2, None, false))).await];
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", 7000)).await, 0, "private addresses need allow_private_hosts");
    assert_eq!(register(&spec, &new("mix", "45.33.32.1", 7000)).await, 1);

    let allowed = NodeKeys::generate();
    let allow: HashSet<Vec<u8>> = [allowed.identity_pk.to_vec()].into();
    let spec = vec![serve(Authority::new(*C::ed_keygen().0, policy(2, Some(allow), true))).await];
    assert_eq!(register(&spec, &desc(&allowed, "mix", "127.0.0.1", 1, "")).await, 1);
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", 1)).await, 0, "not on the allowlist");
}

fn node_config(port: u16, authorities: Vec<AuthoritySpec>) -> NodeConfig {
    NodeConfig {
        role: "mix".into(),
        listen_host: "127.0.0.1".into(),
        port,
        public_host: "127.0.0.1".into(),
        authorities,
        threshold: 1,
        loop_rate: 0.0,
        downstream_rate: 0.0,
        family: String::new(),
        allow_private: false,
        upstream_proxy: None,
        name: "mix".into(),
        limits: Default::default(),
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The authority checks that a registering node answers at its address with the descriptor's link key, so a
/// descriptor can't claim addresses (and thus independence groups) its operator doesn't control.
#[tokio::test(flavor = "multi_thread")]
async fn authority_verifies_reachability() {
    let a = Authority::new(
        *C::ed_keygen().0,
        AdmissionPolicy { allow_private_hosts: true, verify_reachability: true, ..Default::default() },
    );
    let spec = vec![serve(a.clone()).await];
    // Nobody listens at the claimed address.
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", free_port())).await, 0, "unreachable address");
    // A real node registers itself (it listens before registering).
    let port = free_port();
    let n = Node::new(node_config(port, spec.clone()), NodeKeys::generate()).unwrap();
    n.start().await.unwrap();
    assert_eq!(a.counts().0, 1, "a reachable node is admitted");
    // Someone else claims the same address with their own keys: the node there doesn't hold their link key.
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", port)).await, 0, "address held by a different key");
    assert_eq!(a.counts().0, 1);
}

#[test]
fn node_requires_ip_public_host() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _g = rt.enter();
    let mut cfg = node_config(1, vec![]);
    cfg.public_host = "mix1.example.org".into();
    assert!(Node::new(cfg, NodeKeys::generate()).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn consensus_larger_than_64kb() {
    let a = Authority::new(*C::ed_keygen().0, policy(2, None, true));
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

/// Sends one raw request line and returns the whole answer.
async fn raw(spec: &AuthoritySpec, req: &Value) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect((spec.host.as_str(), spec.port)).await.unwrap();
    s.write_all(format!("{req}\n").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    out
}

/// Participants ask every 60 s but the document changes about every 5 minutes: an unchanged document costs a short
/// answer, a changed one travels gzip-compressed, and a client that knows neither field still gets the plain line.
#[tokio::test(flavor = "multi_thread")]
async fn consensus_fetch_is_conditional_and_compressed() {
    let a = Authority::new(*C::ed_keygen().0, policy(2, None, true));
    for i in 0..60 {
        a.add_descriptor(new(if i < 5 { "gateway" } else { "mix" }, "10.0.0.1", 7000 + i), 0);
    }
    let spec = serve(a).await;

    let plain = raw(&spec, &json!({"op": "consensus"})).await;
    assert_eq!(plain.last(), Some(&b'\n'));
    let body = &plain[..plain.len() - 1];
    let _: Value = serde_json::from_slice(body).unwrap();

    let gz = raw(&spec, &json!({"op": "consensus", "enc": "gzip"})).await;
    let nl = gz.iter().position(|b| *b == b'\n').unwrap();
    let head: Value = serde_json::from_slice(&gz[..nl]).unwrap();
    assert_eq!(head["gzip"].as_u64().unwrap() as usize, gz.len() - nl - 1);
    let mut unzipped = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&gz[nl + 1..]), &mut unzipped).unwrap();
    assert_eq!(unzipped, body);
    assert!(gz.len() * 10 < plain.len() * 6, "gzip {} vs plain {}", gz.len(), plain.len());

    let have = mosaic_net::directory_net::doc_digest(body);
    let same = raw(&spec, &json!({"op": "consensus", "enc": "gzip", "have": have})).await;
    assert_eq!(same, b"{\"same\":true}\n");
    let stale = raw(&spec, &json!({"op": "consensus", "enc": "gzip", "have": "00"})).await;
    assert_eq!(stale, gz, "a different digest gets the document");

    // the client remembers each authority's last document and reuses it on "same"
    let first = fetch_consensus(std::slice::from_ref(&spec), 1).await.unwrap();
    let second = fetch_consensus(std::slice::from_ref(&spec), 1).await.unwrap();
    assert_eq!(first.nodes.len(), 60);
    assert_eq!(second.nodes.len(), 60);
}

/// With threshold 1 one authority's signed document is enough: a participant asks one authority (the one that last
/// answered), and moves to the next only when it fails, so the authorities share the load instead of each serving
/// everyone.
#[tokio::test(flavor = "multi_thread")]
async fn threshold_one_asks_one_authority_and_falls_back() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let a = Authority::new(*C::ed_keygen().0, policy(2, None, true));
    for i in 0..5 {
        a.add_descriptor(new(if i == 0 { "gateway" } else { "mix" }, "10.0.0.1", 7000 + i), 0);
    }
    let good = serve(a).await;
    // A broken authority: accepts, then answers garbage.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broken =
        AuthoritySpec { host: "127.0.0.1".into(), port: l.local_addr().unwrap().port(), pk: C::ed_keygen().1.to_vec() };
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut s, _)) = l.accept().await {
            h.fetch_add(1, Ordering::Relaxed);
            let _ = s.write_all(b"{\"nope\":1}\n").await;
        }
    });
    let auths = [broken.clone(), good.clone()];
    for _ in 0..10 {
        let c = fetch_consensus(&auths, 1).await.unwrap();
        assert_eq!(c.nodes.len(), 5);
    }
    assert!(hits.load(Ordering::Relaxed) <= 1, "after one success the working authority is asked first");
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

fn doc_at(sk: &[u8; 32], valid_after: u64, descriptors: Vec<Value>) -> Value {
    sign_document(sk, &json!({"epoch": 1, "valid_after": valid_after, "descriptors": descriptors, "services": []}))
}

/// Review round 7: votes are counted per consensus period. Documents from different periods (e.g. a replayed old
/// one next to a current one) can't be combined to reach the threshold, and the newest period that reaches it wins.
#[test]
fn votes_are_counted_per_period() {
    let h = honest();
    let keys: Vec<[u8; 32]> = (0..3).map(|_| *C::ed_keygen().0).collect();
    let pks: Vec<Vec<u8>> = keys.iter().map(|k| C::ed_public(k).to_vec()).collect();
    let old = doc_at(&keys[0], 1000, js(&h));
    let new = doc_at(&keys[1], 2000, js(&h));
    assert!(build_consensus(&[old.clone(), new.clone()], &pks[..2], 2).is_err(), "two periods, one vote each");
    let new2 = doc_at(&keys[2], 2000, js(&h));
    let c = build_consensus(&[old, new, new2], &pks, 2).unwrap();
    assert_eq!(c.valid_after, 2000);
    assert_eq!(c.nodes.len(), 5);
}

/// A signed but stale consensus (replayed by someone on the path to the authorities) is refused by every fetch.
#[tokio::test(flavor = "multi_thread")]
async fn stale_consensus_is_refused() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let sk = *C::ed_keygen().0;
    let stale = doc_at(&sk, mosaic_net::period_start().saturating_sub(7200), js(&honest()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { continue };
            let reply = stale.to_string();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut line = String::new();
                let _ = BufReader::new(r).read_line(&mut line).await;
                let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
            });
        }
    });
    let spec = vec![AuthoritySpec { host: "127.0.0.1".into(), port, pk: C::ed_public(&sk).to_vec() }];
    let err = fetch_consensus(&spec, 1).await.expect_err("a two-hour-old consensus is refused");
    assert!(err.to_string().contains("not current"), "{err}");
    assert!(mosaic_net::consensus_fresh(mosaic_net::period_start()));
    assert!(!mosaic_net::consensus_fresh(mosaic_net::period_start() + 3600), "far-future documents too");
}

/// Round 15: a descriptor whose address accepts TCP but never answers the handshake is probed once; resubmitting it
/// right away is refused without dialling again. Another identity at the same address is still checked.
#[tokio::test(flavor = "multi_thread")]
async fn failed_probes_are_not_repeated_at_once() {
    let a = Authority::new(
        *C::ed_keygen().0,
        AdmissionPolicy { allow_private_hosts: true, verify_reachability: true, ..Default::default() },
    );
    let spec = vec![serve(a.clone()).await];
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let dialled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = dialled.clone();
    tokio::spawn(async move {
        let mut keep = vec![];
        while let Ok((s, _)) = l.accept().await {
            n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            keep.push(s);
        }
    });
    let keys = NodeKeys::generate();
    assert_eq!(register(&spec, &desc(&keys, "mix", "127.0.0.1", port, "")).await, 0);
    assert_eq!(dialled.load(std::sync::atomic::Ordering::Relaxed), 1);
    let t = std::time::Instant::now();
    assert_eq!(register(&spec, &desc(&keys, "mix", "127.0.0.1", port, "")).await, 0);
    assert!(t.elapsed() < std::time::Duration::from_secs(2), "answered from the failure cache");
    assert_eq!(dialled.load(std::sync::atomic::Ordering::Relaxed), 1, "not dialled again");
    // The failure is recorded per identity: a bogus descriptor can't block the real owner of an address.
    assert_eq!(register(&spec, &new("mix", "127.0.0.1", port)).await, 0);
    assert_eq!(dialled.load(std::sync::atomic::Ordering::Relaxed), 2);
}

/// Round 15: once this hour's new identities are used up, new identities are refused before any probe.
#[tokio::test(flavor = "multi_thread")]
async fn no_probe_without_room_for_a_new_identity() {
    let a = Authority::new(
        *C::ed_keygen().0,
        AdmissionPolicy {
            allow_private_hosts: true,
            verify_reachability: true,
            max_new_per_hour: 1,
            probe_interval: std::time::Duration::ZERO,
            ..Default::default()
        },
    );
    let spec = vec![serve(a.clone()).await];
    let port = free_port();
    let n = Node::new(node_config(port, spec.clone()), NodeKeys::generate()).unwrap();
    n.start().await.unwrap();
    assert_eq!(a.counts().0, 1, "the hour's one new identity");
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hole = l.local_addr().unwrap().port();
    let dialled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = dialled.clone();
    tokio::spawn(async move {
        let mut keep = vec![];
        while let Ok((s, _)) = l.accept().await {
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            keep.push(s);
        }
    });
    for _ in 0..5 {
        assert_eq!(register(&spec, &new("mix", "127.0.0.1", hole)).await, 0);
    }
    assert_eq!(dialled.load(std::sync::atomic::Ordering::Relaxed), 0, "no outbound probe for refused identities");
}

/// Round 15: one source can hold only a few connections to an authority, so silent connections from one address
/// can't take every slot. Needs a non-loopback local address (loopback is exempt: same machine).
#[tokio::test(flavor = "multi_thread")]
async fn authority_connections_are_capped_per_source() {
    use mosaic_net::directory_net::AUTH_MAX_CONNS_PER_IP;
    let Some(local) = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|_| s))
        .and_then(|s| s.local_addr())
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
    else {
        eprintln!("no non-loopback address; skipped");
        return;
    };
    let a = Authority::new(*C::ed_keygen().0, policy(2, None, true));
    let l = TcpListener::bind((local, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(a.clone().serve(l));
    let mut held = vec![];
    for _ in 0..(AUTH_MAX_CONNS_PER_IP + 4) {
        if let Ok(s) = tokio::net::TcpStream::connect((local, port)).await {
            held.push(s);
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(a.conn_count() <= AUTH_MAX_CONNS_PER_IP, "{} connections held", a.conn_count());
    drop(held);
}
