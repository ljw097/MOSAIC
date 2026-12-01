//! Resource limits on a public node (fifth review): mailboxes exist only after REGISTER, have a global byte budget
//! and are collected when idle; accepted links are capped globally and per IP, idle links are closed, and client
//! and untrusted links are rate limited.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use mosaic_core::crypto as C;
use mosaic_core::sphinx::{self as S, Hop, Routing};
use mosaic_core::wire as W;
use mosaic_net::current_epoch;
use mosaic_net::directory_net::NodeKeys;
use mosaic_net::link;
use mosaic_net::node::{Node, NodeConfig, NodeLimits};
use tokio::time::{sleep, timeout};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Started {
    node: Arc<Node>,
    port: u16,
    link_pk: [u8; 32],
    kem_pk: Vec<u8>,
}

async fn start(role: &str, downstream_rate: f64, limits: NodeLimits) -> Started {
    let port = free_port();
    let keys = NodeKeys::generate();
    let (link_pk, kem_pk) = (keys.link_pk, keys.mlkem_pk.clone());
    let node = Node::new(
        NodeConfig {
            role: role.into(),
            listen_host: "127.0.0.1".into(),
            port,
            public_host: "127.0.0.1".into(),
            authorities: vec![],
            threshold: 1,
            loop_rate: 0.0,
            downstream_rate,
            family: String::new(),
            allow_private: false,
            upstream_proxy: None,
            name: role.into(),
            limits,
        },
        keys,
    )
    .unwrap();
    node.start().await.unwrap();
    Started { node, port, link_pk, kem_pk }
}

impl Started {
    async fn link(&self) -> Result<(Arc<link::LinkTx>, link::LinkRx), mosaic_net::NetError> {
        link::connect("127.0.0.1", self.port, &self.link_pk, &self.kem_pk).await
    }

    /// A one-hop Sphinx packet that the gateway delivers to mailbox `id`.
    fn mailbox_packet(&self, id: &[u8; 16]) -> Vec<u8> {
        let e = current_epoch();
        let key = self.node.test_epoch_keys().into_iter().find(|(x, _)| *x == e).unwrap().1;
        let hops = [Hop { node_id: self.node.node_id(), bundle: key.public.clone() }];
        S::create_packet(&hops, &[Routing::new(S::DELIVER_MAILBOX, 0, id, &C::rand_bytes::<8>())], b"reply").unwrap().0
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliveries_do_not_create_mailboxes() {
    let gw = start("gateway", 50.0, NodeLimits::default()).await;
    // A delivery to a mailbox nobody registered is dropped; nothing is allocated for it.
    let stranger: [u8; 16] = C::rand_bytes();
    for _ in 0..10 {
        gw.node.on_packet(gw.mailbox_packet(&stranger));
    }
    assert!(!gw.node.test_has_mailbox(&stranger));
    assert_eq!(gw.node.stats.no_mailbox.load(Ordering::Relaxed), 10);
    assert_eq!(gw.node.mailbox_usage(), (0, 0));

    // After REGISTER (proof of the secret), deliveries reach the owner.
    let secret: [u8; 32] = C::rand_bytes();
    let id = W::mailbox_id(&secret);
    let (tx, mut rx) = gw.link().await.unwrap();
    tx.send(W::F_REGISTER, &secret).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while !gw.node.test_mailbox_linked(&id) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    gw.node.on_packet(gw.mailbox_packet(&id));
    let got = timeout(Duration::from_secs(5), async {
        loop {
            let (t, b) = rx.recv().await.unwrap();
            if t == W::F_DELIVER {
                return b;
            }
        }
    })
    .await
    .unwrap();
    assert!(got.len() >= S::SURB_ID_LEN + S::PAYLOAD_LEN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_budget_and_idle_collection() {
    let body = S::SURB_ID_LEN + S::PAYLOAD_LEN;
    let gw = start(
        "gateway",
        0.1, // the slowest downstream: messages pile up
        NodeLimits { mailbox_bytes: 3 * body, mailbox_ttl: Duration::from_secs(1), ..NodeLimits::default() },
    )
    .await;
    let secret: [u8; 32] = C::rand_bytes();
    let id = W::mailbox_id(&secret);
    let (tx, rx) = gw.link().await.unwrap();
    tx.send(W::F_REGISTER, &secret).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while !gw.node.test_mailbox_linked(&id) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..8 {
        gw.node.on_packet(gw.mailbox_packet(&id));
    }
    let (n, bytes) = gw.node.mailbox_usage();
    assert_eq!(n, 1);
    assert!(bytes <= 3 * body, "the global budget holds: {bytes} bytes queued");
    assert!(gw.node.stats.overload_dropped.load(Ordering::Relaxed) >= 5);

    // The owner goes away; after the TTL the mailbox and its messages are collected.
    drop((tx, rx));
    sleep(Duration::from_millis(300)).await;
    assert!(!gw.node.test_mailbox_linked(&id));
    sleep(Duration::from_millis(1200)).await;
    gw.node.test_gc_mailboxes();
    assert!(!gw.node.test_has_mailbox(&id), "an idle mailbox is collected");
    assert_eq!(gw.node.mailbox_usage(), (0, 0), "and its bytes are returned to the budget");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_caps_and_idle_timeout() {
    let gw = start(
        "mix",
        0.0,
        NodeLimits { max_conns_per_ip: 2, idle_timeout: Duration::from_secs(1), ..NodeLimits::default() },
    )
    .await;
    let (_a, mut ra) = gw.link().await.unwrap();
    let (_b, mut rb) = gw.link().await.unwrap();
    assert!(gw.link().await.is_err(), "a third link from the same IP is refused");
    assert_eq!(gw.node.stats.conns_refused.load(Ordering::Relaxed), 1);
    assert_eq!(gw.node.open_conns(), 2);
    // Links that send nothing are closed after the idle timeout, which frees their slots.
    for rx in [&mut ra, &mut rb] {
        assert!(timeout(Duration::from_secs(5), rx.recv()).await.unwrap().is_err(), "idle link closed");
    }
    sleep(Duration::from_millis(100)).await;
    assert_eq!(gw.node.open_conns(), 0);
    assert!(gw.link().await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_and_untrusted_links_are_rate_limited() {
    // Gateway: a client link may not forward faster than its rate (burst of twice the rate).
    let gw = start("gateway", 50.0, NodeLimits { client_frames_per_sec: 5.0, ..NodeLimits::default() }).await;
    let (tx, _rx) = gw.link().await.unwrap();
    tx.send(W::F_REGISTER, &C::rand_bytes::<32>()).await.unwrap();
    let mut fwd = C::rand_bytes::<16>().to_vec();
    fwd.extend(vec![0u8; S::PACKET_LEN]);
    for _ in 0..40 {
        tx.send(W::F_FORWARD, &fwd).await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while gw.node.stats.rate_limited.load(Ordering::Relaxed) < 25 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("forward frames beyond the client rate are dropped");

    // Mix: a link from an address that is not a node in the consensus is limited too (this one has no consensus).
    let mix = start("mix", 0.0, NodeLimits { untrusted_packets_per_sec: 5.0, ..NodeLimits::default() }).await;
    let (tx, _rx) = mix.link().await.unwrap();
    for _ in 0..40 {
        tx.send(W::F_PACKET, &vec![0u8; S::PACKET_LEN]).await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while mix.node.stats.rate_limited.load(Ordering::Relaxed) < 25 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("packets beyond the untrusted rate are dropped before any Sphinx work");
    assert!(mix.node.stats.input.load(Ordering::Relaxed) <= 15);
}

/// MOSAIC-02: one mailbox per link. A second REGISTER on the same link is ignored, so a link can't pin extra
/// mailboxes that outlive it; after the owner leaves, the mailbox is collected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_mailbox_per_link_and_all_collected() {
    let gw =
        start("gateway", 50.0, NodeLimits { mailbox_ttl: Duration::from_millis(500), ..NodeLimits::default() }).await;
    let (a, b): ([u8; 32], [u8; 32]) = (C::rand_bytes(), C::rand_bytes());
    let (ida, idb) = (W::mailbox_id(&a), W::mailbox_id(&b));
    let (tx, rx) = gw.link().await.unwrap();
    tx.send(W::F_REGISTER, &a).await.unwrap();
    tx.send(W::F_REGISTER, &b).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while !gw.node.test_mailbox_linked(&ida) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(200)).await;
    assert!(!gw.node.test_has_mailbox(&idb), "a second REGISTER on one link is ignored");
    assert_eq!(gw.node.mailbox_usage().0, 1);
    drop((tx, rx));
    sleep(Duration::from_millis(900)).await;
    gw.node.test_gc_mailboxes();
    assert_eq!(gw.node.mailbox_usage(), (0, 0), "nothing outlives the link");
}

fn consensus_of(descs: Vec<mosaic_core::directory::Descriptor>) -> mosaic_core::directory::Consensus {
    let mut c = mosaic_core::directory::Consensus {
        epoch: 1,
        nodes: descs.into_iter().map(|d| (d.node_id, d)).collect(),
        services: Default::default(),
        valid_after: 1,
        groups: Default::default(),
        info: Default::default(),
    };
    c.assign_layers();
    c
}

/// MOSAIC-01: a node is trusted because it proves its identity on the link (F_AUTH, bound to this handshake), not
/// because of its source IP. Untrusted links from one source share one budget, however many links they open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_links_authenticate_and_untrusted_share_a_budget() {
    let mix = start(
        "mix",
        0.0,
        NodeLimits { untrusted_packets_per_sec: 1000.0, untrusted_packets_per_ip: 5.0, ..NodeLimits::default() },
    )
    .await;
    // A peer node in the consensus, with its identity key.
    let peer_keys = NodeKeys::generate();
    let (peer_id, peer_sk) = (peer_keys.node_id(), *peer_keys.identity_sk);
    let peer = Node::new(
        NodeConfig {
            role: "mix".into(),
            listen_host: "127.0.0.1".into(),
            port: 9,
            public_host: "127.0.0.1".into(),
            authorities: vec![],
            threshold: 1,
            loop_rate: 0.0,
            downstream_rate: 0.0,
            family: String::new(),
            allow_private: false,
            upstream_proxy: None,
            name: "peer".into(),
            limits: Default::default(),
        },
        peer_keys,
    )
    .unwrap();
    *mix.node.consensus.write().unwrap() = Some(Arc::new(consensus_of(vec![peer.descriptor(), mix.node.descriptor()])));
    let junk = vec![0u8; S::PACKET_LEN];
    let limited = |n: &Started| n.node.stats.rate_limited.load(Ordering::Relaxed);

    // Authenticated link: no limit.
    let (tx, _rx) = mix.link().await.unwrap();
    let mut auth = peer_id.to_vec();
    auth.extend_from_slice(&C::ed_sign(&peer_sk, &W::auth_message(&tx.binding)));
    tx.send(W::F_AUTH, &auth).await.unwrap();
    for _ in 0..40 {
        tx.send(W::F_PACKET, &junk).await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while mix.node.stats.input.load(Ordering::Relaxed) < 40 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("an authenticated node link is not rate limited");
    assert_eq!(limited(&mix), 0);

    // A replayed AUTH from another link (different binding) proves nothing; neither does a forged signature.
    let (tx2, _r2) = mix.link().await.unwrap();
    tx2.send(W::F_AUTH, &auth).await.unwrap();
    let (tx3, _r3) = mix.link().await.unwrap();
    let mut forged = peer_id.to_vec();
    forged.extend_from_slice(&C::ed_sign(&C::ed_keygen().0, &W::auth_message(&tx3.binding)));
    tx3.send(W::F_AUTH, &forged).await.unwrap();
    // Three untrusted links from one IP share the per-source budget (5/s, bursts of 10).
    let (tx4, _r4) = mix.link().await.unwrap();
    let before = mix.node.stats.input.load(Ordering::Relaxed);
    for _ in 0..20 {
        for t in [&tx2, &tx3, &tx4] {
            t.send(W::F_PACKET, &junk).await.unwrap();
        }
    }
    timeout(Duration::from_secs(5), async {
        while limited(&mix) < 45 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("untrusted links from one source share one budget");
    assert!(mix.node.stats.input.load(Ordering::Relaxed) - before <= 15);
}

#[test]
fn ipv6_sources_are_grouped_by_64() {
    use mosaic_net::node::source_key;
    let a: std::net::IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let b: std::net::IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
    let c: std::net::IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(source_key(a), source_key(b));
    assert_ne!(source_key(a), source_key(c));
    let m: std::net::IpAddr = "::ffff:192.0.2.7".parse().unwrap();
    assert_eq!(source_key(m), "192.0.2.7".parse::<std::net::IpAddr>().unwrap());
}

/// MOSAIC-05: a key file other users can read is refused, not just warned about.
#[cfg(unix)]
#[test]
fn key_files_open_to_others_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let p = std::env::temp_dir().join(format!("mosaic-key-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    NodeKeys::load_or_create(&p).unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(NodeKeys::load_or_create(&p).is_ok());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = NodeKeys::load_or_create(&p).err().expect("0644 key refused");
    assert!(err.to_string().contains("chmod 600"), "{err}");
    std::fs::remove_file(&p).unwrap();
}

fn peer_node(name: &str) -> (Arc<Node>, [u8; 32]) {
    let keys = NodeKeys::generate();
    let sk = *keys.identity_sk;
    let n = Node::new(
        NodeConfig {
            role: "mix".into(),
            listen_host: "127.0.0.1".into(),
            port: 9,
            public_host: "127.0.0.1".into(),
            authorities: vec![],
            threshold: 1,
            loop_rate: 0.0,
            downstream_rate: 0.0,
            family: String::new(),
            allow_private: false,
            upstream_proxy: None,
            name: name.into(),
            limits: Default::default(),
        },
        keys,
    )
    .unwrap();
    (n, sk)
}

/// Review round 10: an authenticated (possibly malicious) node can fill only its own share of the victim's replay
/// cache; packets from other nodes keep being processed. Authenticated links are rate limited too (high).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_node_cannot_exhaust_the_replay_cache() {
    let mix = start(
        "mix",
        0.0,
        NodeLimits { replay_limit: 40, replay_share: 0.25, node_packets_per_sec: 1000.0, ..NodeLimits::default() },
    )
    .await;
    let (evil, evil_sk) = peer_node("evil");
    let (good, good_sk) = peer_node("good");
    *mix.node.consensus.write().unwrap() =
        Some(Arc::new(consensus_of(vec![evil.descriptor(), good.descriptor(), mix.node.descriptor()])));
    let link = |id: [u8; 16], sk: [u8; 32]| {
        let m = &mix;
        async move {
            let (tx, rx) = m.link().await.unwrap();
            let mut auth = id.to_vec();
            auth.extend_from_slice(&C::ed_sign(&sk, &W::auth_message(&tx.binding)));
            tx.send(W::F_AUTH, &auth).await.unwrap();
            (tx, rx)
        }
    };
    let e = current_epoch();
    let key = mix.node.test_epoch_keys().into_iter().find(|(x, _)| *x == e).unwrap().1;
    let hops = [Hop { node_id: mix.node.node_id(), bundle: key.public.clone() }];
    let pkt = || S::create_packet(&hops, &[Routing::new(S::FINAL_DROP, 0, b"", b"")], b"x").unwrap().0;

    let (etx, _erx) = link(evil.node_id(), evil_sk).await;
    for _ in 0..30 {
        etx.send(W::F_PACKET, &pkt()).await.unwrap(); // 30 valid, distinct packets; its share is 10
    }
    let (gtx, _grx) = link(good.node_id(), good_sk).await;
    for _ in 0..5 {
        gtx.send(W::F_PACKET, &pkt()).await.unwrap();
    }
    let s = &mix.node.stats;
    timeout(Duration::from_secs(10), async {
        while s.loops_absorbed.load(Ordering::Relaxed) + s.replay_quota_refused.load(Ordering::Relaxed) < 35 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(s.replay_quota_refused.load(Ordering::Relaxed), 20, "the flooding node is held to its share");
    assert_eq!(s.loops_absorbed.load(Ordering::Relaxed), 15, "10 of its packets and all 5 honest ones were processed");
    assert_eq!(s.replay_cache_full.load(Ordering::Relaxed), 0, "the cache never filled");
}

/// Review round 11: link trust is re-checked every consensus period. A node removed from the consensus (revoked,
/// key leaked) loses its exemption on links it opened earlier; its packets are then treated as untrusted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_nodes_lose_trust_on_existing_links() {
    let mix = start(
        "mix",
        0.0,
        NodeLimits { untrusted_packets_per_sec: 5.0, untrusted_packets_per_ip: 5.0, ..NodeLimits::default() },
    )
    .await;
    let (peer, sk) = peer_node("peer");
    let mut c = consensus_of(vec![peer.descriptor(), mix.node.descriptor()]);
    *mix.node.consensus.write().unwrap() = Some(Arc::new(c.clone()));
    let (tx, _rx) = mix.link().await.unwrap();
    let mut auth = peer.node_id().to_vec();
    auth.extend_from_slice(&C::ed_sign(&sk, &W::auth_message(&tx.binding)));
    tx.send(W::F_AUTH, &auth).await.unwrap();
    let junk = vec![0u8; S::PACKET_LEN];
    let s = &mix.node.stats;
    for _ in 0..30 {
        tx.send(W::F_PACKET, &junk).await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while s.input.load(Ordering::Relaxed) < 30 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("period N: authenticated, not limited");
    assert_eq!(s.rate_limited.load(Ordering::Relaxed), 0);

    // Period N+1: the node is no longer listed. Same TCP link, same AUTH.
    c.nodes.remove(&peer.node_id());
    c.valid_after += 1;
    *mix.node.consensus.write().unwrap() = Some(Arc::new(c));
    for _ in 0..30 {
        tx.send(W::F_PACKET, &junk).await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        while s.rate_limited.load(Ordering::Relaxed) < 15 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("period N+1: the removed node's link is untrusted and limited");
}

/// A volunteer gateway caps how many clients it serves (--max-clients). A client over the cap gets F_BUSY and the
/// link is closed; when a client leaves, its slot frees up. Links that never REGISTER (other nodes, authority
/// probes) don't count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_max_clients() {
    let gw = start("gateway", 0.0, NodeLimits { max_clients: 1, ..NodeLimits::default() }).await;
    let (_probe, _probe_rx) = gw.link().await.unwrap(); // a node-like link: no REGISTER
    let (a, _ra) = gw.link().await.unwrap();
    a.send(W::F_REGISTER, &C::rand_bytes::<32>()).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    assert_eq!(gw.node.client_count(), 1);

    let (b, mut rb) = gw.link().await.unwrap();
    b.send(W::F_REGISTER, &C::rand_bytes::<32>()).await.unwrap();
    let (t, _) = timeout(Duration::from_secs(5), rb.recv()).await.unwrap().unwrap();
    assert_eq!(t, W::F_BUSY, "the second client is told the gateway is full");
    assert!(timeout(Duration::from_secs(5), rb.recv()).await.unwrap().is_err(), "and its link is closed");
    assert_eq!(gw.node.stats.clients_refused.load(Ordering::Relaxed), 1);
    assert_eq!(gw.node.client_count(), 1);

    // The first client leaves; a new one fits.
    drop((a, _ra));
    sleep(Duration::from_millis(300)).await;
    assert_eq!(gw.node.client_count(), 0);
    let (c, mut rc) = gw.link().await.unwrap();
    c.send(W::F_REGISTER, &C::rand_bytes::<32>()).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    assert_eq!(gw.node.client_count(), 1);
    // A registered client may get other frames (downstream traffic, cover); none of them may be F_BUSY.
    let _ = timeout(Duration::from_millis(300), async {
        while let Ok((t, _)) = rc.recv().await {
            assert_ne!(t, W::F_BUSY, "no F_BUSY for a client that fits");
        }
    })
    .await;
}
