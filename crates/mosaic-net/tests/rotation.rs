//! Sphinx key rotation with a 4-second epoch: streams survive epoch boundaries, recorded packets become
//! undecryptable once their epoch key is erased (forward secrecy), and replays are refused while a key is alive.
//! Ported from the Python reference suite (test_rotation). The epoch length is process-wide, so these tests live in
//! their own test binary.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_core::crypto as C;
use mosaic_core::sphinx::{self as S, Hop, Routing};
use mosaic_net::client::{profile, Client};
use mosaic_net::directory_net::NodeKeys;
use mosaic_net::node::{Node, NodeConfig};
use mosaic_net::testnet::{self, TestnetConfig};
use mosaic_net::{current_epoch, set_consensus_period, set_epoch_len};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_rotation_and_forward_secrecy() {
    set_epoch_len(4);
    set_consensus_period(1);
    let port = echo().await;
    let tn = testnet::start(TestnetConfig {
        base_port: 31500,
        gateways: 2,
        mixes_per_layer: 2,
        exits: 2,
        allow_private: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let c = Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await.unwrap();
    let mix = tn.nodes.iter().find(|n| n.cfg.role == "mix").unwrap().clone();
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let cap = captured.clone();
    *mix.hooks.on_packet.lock().unwrap() = Some(Box::new(move |p| {
        let mut c = cap.lock().unwrap();
        if c.len() < 5 {
            c.push(p.to_vec()); // an attacker recording the link
        }
        true
    }));

    let mut st = c.open_stream("127.0.0.1", port, "t").await.unwrap();
    let start = current_epoch();
    let mut rounds = 0;
    // Keep using one stream across three epochs (SURBs cross epoch boundaries).
    while current_epoch() < start + 3 {
        let msg = C::rand_vec(3000);
        st.write(&msg).await.unwrap();
        let mut got = vec![];
        timeout(Duration::from_secs(30), async {
            while got.len() < msg.len() {
                got.extend(st.read().await.unwrap());
            }
        })
        .await
        .unwrap_or_else(|_| {
            let now = mosaic_core::directory::unix_now();
            eprintln!("STALL at epoch {} (+{}s of 4), round {rounds}", current_epoch(), now % 4);
            for n in &tn.nodes {
                let s = &n.stats;
                eprintln!("  {:8} in={} undecryptable={} replays={} dropped={} send_failed={} keys={:?} consensus_valid_after={:?}",
                    n.cfg.name, s.input.load(Ordering::Relaxed), s.undecryptable.load(Ordering::Relaxed),
                    s.replays.load(Ordering::Relaxed), s.dropped.load(Ordering::Relaxed), s.send_failed.load(Ordering::Relaxed),
                    n.test_epoch_keys().iter().map(|k| k.0).collect::<Vec<_>>(), n.consensus().map(|c| c.valid_after));
            }
            eprintln!("  client {}", c.stats_json());
            let cons = c.consensus();
            for n in &tn.nodes {
                let held: Vec<(u64, bool)> = match cons.nodes.get(&n.node_id()) {
                    Some(d) => d.sphinx_epochs.iter().map(|(x, pk)| (*x, n.test_epoch_keys().iter().any(|(y, k)| y == x && &k.public == pk))).collect(),
                    None => vec![],
                };
                eprintln!("  client view of {:8}: epochs(listed, node holds same key) = {:?}", n.cfg.name, held);
            }
            panic!("round trip across an epoch boundary timed out")
        });
        assert_eq!(got, msg);
        rounds += 1;
        sleep(Duration::from_millis(300)).await;
    }
    assert!(rounds >= 5);
    st.close();

    let captured = captured.lock().unwrap().clone();
    assert!(!captured.is_empty());
    // Right after a boundary the node's maintenance tick may not have erased the old key yet.
    let mut keys = mix.test_epoch_keys();
    for _ in 0..30 {
        let e = current_epoch();
        if keys.iter().all(|(x, _)| *x + 1 >= e) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
        keys = mix.test_epoch_keys();
    }
    let e = current_epoch();
    assert!(
        keys.iter().all(|(x, _)| *x + 1 >= e),
        "only epochs e-1.. are kept: {:?}",
        keys.iter().map(|k| k.0).collect::<Vec<_>>()
    );
    // Forward secrecy: the keys of the recording's epoch are gone, so not even the node can open those packets.
    for pkt in &captured {
        for (_, k) in &keys {
            assert!(S::process_packet(k, pkt).is_err());
        }
    }
    *mix.hooks.on_packet.lock().unwrap() = None;
    let before = mix.stats.undecryptable.load(Ordering::Relaxed);
    mix.on_packet(captured[0].clone());
    assert_eq!(mix.stats.undecryptable.load(Ordering::Relaxed), before + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_blocked_within_epoch_and_epoch_keys_signed() {
    set_epoch_len(4);
    // Start well away from an epoch boundary: the checks below compare "current epoch" at several moments.
    while std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() % 4000 > 1500 {
        sleep(Duration::from_millis(50)).await;
    }
    let n = Node::new(
        NodeConfig {
            role: "mix".into(),
            listen_host: "127.0.0.1".into(),
            port: 0,
            public_host: "127.0.0.1".into(),
            authorities: vec![],
            threshold: 1,
            loop_rate: 0.0,
            downstream_rate: 0.0,
            family: String::new(),
            allow_private: false,
            upstream_proxy: None,
            name: "mix".into(),
            limits: Default::default(),
        },
        NodeKeys::generate(),
    )
    .unwrap();
    n.test_rotate();
    let e = current_epoch();
    let key = n.test_epoch_keys().into_iter().find(|(x, _)| *x == e).unwrap().1;
    let hops = [Hop { node_id: n.node_id(), bundle: key.public.clone() }];
    let (pkt, _) = S::create_packet(&hops, &[Routing::new(S::FINAL_DROP, 0, b"", b"")], b"x").unwrap();
    n.on_packet(pkt.clone());
    assert_eq!(n.stats.replays.load(Ordering::Relaxed), 0);
    n.on_packet(pkt);
    assert_eq!(n.stats.replays.load(Ordering::Relaxed), 1, "the same packet is refused while its key lives");

    let mut d = n.descriptor();
    assert!(d.verify());
    assert!(d.sphinx_epochs.contains_key(&e) && d.sphinx_epochs.contains_key(&(e + 1)), "current and next epoch keys");
    d.sphinx_epochs.insert(e + 1, S::HopKey::generate().public.clone()); // swap the next-epoch key
    assert!(!d.verify());
}
