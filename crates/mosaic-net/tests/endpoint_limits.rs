//! Multi-entry endpoint resource limits (round 14): connections to the entry ports are capped per source and in
//! total, so a peer can't hold the endpoint's tasks and sockets by opening links and staying silent.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mosaic_net::endpoint::{EndpointHost, EndpointKeys, MAX_CONNS_PER_IP};
use tokio::net::TcpStream;
use tokio::time::sleep;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entry_connections_are_capped_per_source() {
    let h = EndpointHost::start(
        EndpointKeys::generate(),
        "shop.example",
        "127.0.0.1",
        "127.0.0.1",
        &[0, 0],
        Some(("127.0.0.1".into(), 9)),
        HashMap::new(),
    )
    .await
    .unwrap();
    let mut held = vec![];
    for i in 0..(MAX_CONNS_PER_IP + 20) {
        let port = h.ports[i % h.ports.len()];
        held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    sleep(Duration::from_millis(300)).await;
    assert_eq!(h.conn_count(), MAX_CONNS_PER_IP, "one source holds at most its share, across all entry ports");
    assert!(h.conns_refused.load(Ordering::Relaxed) >= 20);
    drop(held);
    // Connections that never finish the link handshake are closed after its timeout and give their slots back.
    for _ in 0..30 {
        if h.conn_count() == 0 {
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(h.conn_count(), 0, "slots are released when connections end");
}
