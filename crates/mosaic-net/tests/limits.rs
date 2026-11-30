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
