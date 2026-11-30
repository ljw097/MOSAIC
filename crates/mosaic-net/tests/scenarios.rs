//! Whole-network scenarios on real sockets, with attacks and failures injected through the `test-hooks` feature.
//! Ported from the Python reference suite (test_e2e, test_diamond, test_service, test_endpoint,
//! test_security_regressions). Each test runs its own network on its own ports.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_core::crypto as C;
use mosaic_core::e2e as E;
use mosaic_core::sphinx as S;
use mosaic_core::split::{self as P, Reassembler};
use mosaic_core::wire as W;
use mosaic_net::client::{profile, Client, StreamHandle};
use mosaic_net::directory_net::NodeKeys;
use mosaic_net::endpoint::{EndpointHost, EndpointKeys};
use mosaic_net::link;
use mosaic_net::node::{Node, NodeConfig};
use mosaic_net::service::{ServiceHost, ServiceKeys};
use mosaic_net::testnet::{self, Testnet, TestnetConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

const SECRET: &[u8] = b"TOP-SECRET-PAYLOAD-0123456789";

/// Echo server that XORs every byte with `x` (so a reply can't be confused with the request).
async fn echo(x: u8) -> (String, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let out: Vec<u8> = buf[..n].iter().map(|b| b ^ x).collect();
                            if s.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    ("127.0.0.1".into(), port)
}

async fn net(base_port: u16, gateways: usize, mixes_per_layer: usize, exits: usize) -> Testnet {
    mosaic_net::set_consensus_period(1);
    testnet::start(TestnetConfig {
        base_port,
        gateways,
        mixes_per_layer,
        exits,
        allow_private: true,
        ..Default::default()
    })
    .await
    .unwrap()
}

async fn client(tn: &Testnet) -> Arc<Client> {
    Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await.unwrap()
}

async fn roundtrip(st: &mut StreamHandle, data: &[u8], expect: &[u8]) {
    st.write(data).await.unwrap();
    let mut got = vec![];
    timeout(Duration::from_secs(120), async {
        while got.len() < expect.len() {
            let chunk = st.read().await.unwrap();
            assert!(!chunk.is_empty(), "stream closed early after {} bytes", got.len());
            got.extend_from_slice(&chunk);
        }
    })
    .await
    .expect("round trip timed out");
    assert_eq!(got, expect);
}

fn xor(d: &[u8], x: u8) -> Vec<u8> {
    d.iter().map(|b| b ^ x).collect()
}

fn ceil_div(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn nodes<'a>(tn: &'a Testnet, role: &str) -> Vec<&'a Arc<Node>> {
    tn.nodes.iter().filter(|n| n.cfg.role == role).collect()
}

/// 100 KB each way over the mixnet, with cover traffic and loops flowing; exits never learn mailbox ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_with_cover_traffic_end_to_end() {
    let tn = net(31000, 2, 2, 2).await;
    let (h, p) = echo(0x55).await;
    let c = client(&tn).await;
    let mut st = c.open_stream(&h, p, "t").await.unwrap();
    let data: Vec<u8> = (0..=255u8).cycle().take(102_400).collect();
    roundtrip(&mut st, &data, &xor(&data, 0x55)).await;
    st.close();

    // Loops are Poisson (about one per second per lane): wait for the first instead of a fixed time.
    let s = &c.stats;
    for _ in 0..150 {
        if s.loops_back.load(Ordering::Relaxed) > 0 && s.recv_dummy.load(Ordering::Relaxed) > 0 {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(s.sent_cover.load(Ordering::Relaxed) > 0, "cover traffic flows");
    assert!(s.recv_dummy.load(Ordering::Relaxed) > 0, "gateways send dummies");
    assert!(s.loops_back.load(Ordering::Relaxed) > 0, "loops come back");
    for x in nodes(&tn, "exit") {
        for lane in &c.lanes {
            assert!(!x.exit.as_ref().unwrap().has_session(&lane.mailbox), "exit saw a mailbox id");
        }
    }
}

/// An attacker controls a mix and drops every packet. Messages still arrive, and per message that mix (like any
/// node of a layer) sees at most ceil(n/4) fragments.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captured_mix_cannot_block_or_see_whole_messages() {
    let tn = net(31100, 3, 4, 3).await;
    let (h, p) = echo(0x5A).await;
    let evil = nodes(&tn, "mix")[0].clone();
    let swallowed = Arc::new(AtomicUsize::new(0));
    let sw = swallowed.clone();
    *evil.hooks.on_packet.lock().unwrap() = Some(Box::new(move |_| {
        sw.fetch_add(1, Ordering::Relaxed);
        false // black hole
    }));
    let c = client(&tn).await;
    let mut st = c.open_stream(&h, p, "t").await.unwrap();
    let data = C::rand_vec(60_000);
    roundtrip(&mut st, &data, &xor(&data, 0x5A)).await;
    st.close();

    assert!(
        swallowed.load(Ordering::Relaxed) > 0,
        "fragments must cross the captured mix for this test to mean anything"
    );
    let log = c.hooks.path_log.lock().unwrap().clone();
    assert!(!log.is_empty());
    let evil_id = evil.node_id();
    for msg in &log {
        let n = msg.len();
        for layer in 1..=3 {
            let ids: Vec<[u8; 16]> = msg.iter().map(|p| p[layer]).collect();
            let worst = ids.iter().map(|x| ids.iter().filter(|y| *y == x).count()).max().unwrap();
            assert!(worst <= ceil_div(n, 4), "layer {layer}: one node saw {worst} of {n} fragments");
        }
        let seen = msg.iter().map(|p| p.iter().filter(|x| **x == evil_id).count()).sum::<usize>();
        assert!(seen <= ceil_div(n, 4));
        // No group is reused: on loopback every node is its own group, so a mix appears at most once per message
        // across all fragments and layers.
        let mixes: Vec<[u8; 16]> = msg.iter().flat_map(|p| p[1..=3].to_vec()).collect();
        let uniq: std::collections::HashSet<_> = mixes.iter().collect();
        assert_eq!(uniq.len(), mixes.len(), "a mix carried two fragments of one message");
    }
    assert!(
        log.iter().any(|m| m.iter().map(|p| p[0]).collect::<std::collections::HashSet<_>>().len() > 1),
        "fragments are spread over several gateways"
    );
    assert!(c.stats.messages_reassembled.load(Ordering::Relaxed) > 0);
}

/// A .mosaic service is reached without any exit. Even an attacker who controls the gateways and collects every
/// fragment delivered to the service's mailboxes only gets end-to-end ciphertext.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mosaic_service_without_exit() {
    let tn = net(31200, 3, 4, 2).await;
    let delivered: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    for g in nodes(&tn, "gateway") {
        let d = delivered.clone();
        *g.hooks.on_mailbox.lock().unwrap() = Some(Box::new(move |b| d.lock().unwrap().push(b.to_vec())));
    }
    let target = echo(0).await;
    let svc = ServiceHost::start(
        ServiceKeys::generate(),
        tn.authorities.clone(),
        tn.threshold,
        profile("interactive"),
        target,
    )
    .await
    .unwrap();
    let c = client(&tn).await;
    let mut st = c.open_stream(&svc.address(), 80, "t").await.unwrap();
    let data = SECRET.repeat(1400);
    roundtrip(&mut st, &data, &data).await;
    st.close();
    assert!(c.open_stream("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.mosaic", 80, "t").await.is_err(), "unknown service");

    for x in nodes(&tn, "exit") {
        let ex = x.exit.as_ref().unwrap();
        assert_eq!(ex.fragments_seen.load(Ordering::Relaxed), 0, "no exit was involved");
        assert_eq!(ex.session_count(), 0);
    }
    let delivered = delivered.lock().unwrap().clone();
    assert!(!delivered.is_empty());
    assert!(delivered.iter().all(|b| !contains(b, SECRET)), "the secret never appears at a gateway");
    let mut r = Reassembler::default();
    let mut recovered = vec![];
    for b in &delivered {
        let Ok(inner) = S::check_integrity(&b[S::SURB_ID_LEN..]) else { continue }; // replies and loops
        if let Some(m) = P::parse(inner).and_then(|f| r.add(f)) {
            recovered.push(m);
        }
    }
    assert!(!recovered.is_empty(), "the gateways can reassemble forward messages…");
    assert!(
        recovered.iter().all(|m| [E::T_INIT, E::T_UP, E::T_UP2].contains(&m[0]) && !contains(m, SECRET)),
        "…but they are only end-to-end ciphertext"
    );
}

/// A multi-entry endpoint reassembles fragments arriving through different exits; one exit is a black hole and
/// every other exit hands its fragments to the attacker, who still sees only end-to-end ciphertext.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_reassembles_from_distinct_exits() {
    let tn = net(31300, 3, 4, 4).await;
    let target = echo(0).await;
    let ep = EndpointHost::start(
        EndpointKeys::generate(),
        "shop.example",
        "127.0.0.1",
        "127.0.0.1",
        &[0, 0, 0],
        Some(target),
        HashMap::new(),
    )
    .await
    .unwrap();
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let exits = nodes(&tn, "exit");
    for (i, x) in exits.iter().enumerate() {
        let s = seen.clone();
        *x.exit.as_ref().unwrap().hooks.on_endpoint_fragment.lock().unwrap() = Some(Box::new(move |f| {
            if i == 0 {
                return false; // the first exit is a black hole
            }
            s.lock().unwrap().push(f.to_vec());
            true
        }));
    }
    let c = client(&tn).await;
    c.add_endpoint(ep.descriptor());
    let mut st = c.open_stream("shop.example", 443, "t").await.unwrap();
    let data = SECRET.repeat(1200);
    roundtrip(&mut st, &data, &data).await;
    st.close();

    for x in &exits {
        let ex = x.exit.as_ref().unwrap();
        assert_eq!(ex.fragments_seen.load(Ordering::Relaxed), 0, "no exit reassembled a message");
        assert_eq!(ex.session_count(), 0, "no exit connected on the client's behalf");
    }
    let stats = ep.entry_stats.lock().unwrap().clone();
    assert!(stats.values().all(|v| *v > 0), "fragments arrived on every entry port: {stats:?}");
    for msg in c.hooks.path_log.lock().unwrap().iter() {
        let finals: Vec<[u8; 16]> = msg.iter().map(|p| *p.last().unwrap()).collect();
        let worst = finals.iter().map(|x| finals.iter().filter(|y| *y == x).count()).max().unwrap();
        assert!(worst <= ceil_div(finals.len(), 4), "one exit carried {worst} of {} fragments", finals.len());
    }
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|f| !contains(f, SECRET)));
    let mut r = Reassembler::default();
    let msgs: Vec<Vec<u8>> = seen.iter().filter_map(|f| P::parse(f).and_then(|f| r.add(f))).collect();
    assert!(!msgs.is_empty(), "colluding exits can combine fragments…");
    assert!(
        msgs.iter().all(|m| [E::T_INIT, E::T_UP, E::T_UP2].contains(&m[0]) && !contains(m, SECRET)),
        "…but only into end-to-end ciphertext"
    );
}

/// The mailbox id is public (it is in the service descriptor). Registering it without the secret must not let an
/// attacker receive the owner's deliveries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailbox_cannot_be_hijacked_with_public_id() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let keys = NodeKeys::generate();
    let (link_pk, kem_pk) = (keys.link_pk, keys.mlkem_pk.clone());
    let gw = Node::new(
        NodeConfig {
            role: "gateway".into(),
            listen_host: "127.0.0.1".into(),
            port,
            public_host: "127.0.0.1".into(),
            authorities: vec![],
            threshold: 1,
            loop_rate: 0.0,
            downstream_rate: 200.0,
            family: String::new(),
            allow_private: false,
            upstream_proxy: None,
            name: "gw".into(),
            limits: Default::default(),
        },
        keys,
    )
    .unwrap();
    gw.start().await.unwrap();
    let secret = [b'S'; 32];
    let victim = W::mailbox_id(&secret);
    let (owner_tx, mut owner_rx) = link::connect("127.0.0.1", port, &link_pk, &kem_pk).await.unwrap();
    owner_tx.send(W::F_REGISTER, &secret).await.unwrap();
    let (att_tx, mut att_rx) = link::connect("127.0.0.1", port, &link_pk, &kem_pk).await.unwrap();
    let mut forged = victim.to_vec();
    forged.resize(32, 0); // the old scheme: register with the public id itself
    att_tx.send(W::F_REGISTER, &forged).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    assert!(gw.test_mailbox_linked(&victim));

    let mut body = vec![1u8; 8];
    body.extend_from_slice(b"secret-payload");
    body.resize(8 + S::PAYLOAD_LEN, 0);
    gw.test_put_mailbox(victim, body);

    let got = timeout(Duration::from_secs(5), async {
        loop {
            let (t, b) = owner_rx.recv().await.unwrap();
            if t == W::F_DELIVER {
                return b;
            }
        }
    })
    .await
    .unwrap();
    assert!(contains(&got, b"secret-payload"));
    for _ in 0..20 {
        let (t, _) = timeout(Duration::from_secs(5), att_rx.recv()).await.unwrap().unwrap();
        assert_eq!(t, W::F_DUMMY, "the attacker's link only gets dummies");
    }
}

/// Review round 7: data the application hasn't read yet is bounded. When a stream's buffer is full the client
/// stops handing out SURBs, so a server that keeps sending can't grow the client's memory; reading resumes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_data_applies_backpressure() {
    let tn = net(32100, 2, 2, 2).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    const TOTAL: usize = 1 << 20;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = s.write_all(&vec![7u8; TOTAL]).await; // a server that just keeps sending
    });
    let c = client(&tn).await;
    c.set_recv_limits(64 * 1024, 1 << 20);
    let mut st = c.open_stream("127.0.0.1", port, "t").await.unwrap();
    sleep(Duration::from_secs(4)).await; // don't read
    let held = c.recv_buffered.load(Ordering::Relaxed);
    // at most the limit plus what the SURBs already handed out can carry (window 8 × one cell)
    assert!(held <= 64 * 1024 + 8 * 20 * 1024, "unread data kept growing: {held} bytes");
    let mut got = 0;
    timeout(Duration::from_secs(120), async {
        while got < TOTAL {
            let d = st.read().await.unwrap();
            assert!(!d.is_empty(), "closed early after {got} bytes");
            got += d.len();
        }
    })
    .await
    .expect("reading resumes the stream");
    assert_eq!(got, TOTAL);
}

/// Review round 11: replies a service hands to its gateway lanes can't pile up without bound; past the backlog the
/// producer waits (which stops it reading from its backend).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_reply_queue_is_bounded() {
    let tn = net(32200, 2, 2, 2).await;
    let c = client(&tn).await;
    let pkt = vec![0u8; S::PACKET_LEN];
    let c2 = c.clone();
    let producer = tokio::spawn(async move {
        for _ in 0..3 * mosaic_net::client::FORWARD_BACKLOG {
            c2.enqueue_forward([0u8; 16], pkt.clone()).await;
        }
    });
    sleep(Duration::from_secs(2)).await;
    assert!(c.backlog() <= mosaic_net::client::FORWARD_BACKLOG, "backlog {}", c.backlog());
    assert!(!producer.is_finished(), "the producer is held back instead of queueing everything");
    producer.abort();
}
