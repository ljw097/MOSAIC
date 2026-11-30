//! Exit policy with an upstream HTTP CONNECT proxy: private and loopback destinations must be refused before
//! anything reaches the proxy, and the proxy is only ever asked for the IP address the exit itself checked (so it
//! can't resolve a name to an internal address). The destination string can't inject proxy headers.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_net::client::{profile, Client};
use mosaic_net::exit::valid_host;
use mosaic_net::testnet::{self, TestnetConfig};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

/// A fake upstream proxy: records each CONNECT request line, answers 200, then echoes.
async fn fake_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = l.accept().await else { continue };
            let s = s.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut r = BufReader::new(r);
                let mut line = String::new();
                r.read_line(&mut line).await.unwrap();
                s.lock().unwrap().push(line.trim().to_string());
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                w.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 || w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_proxy_cannot_reach_private_destinations() {
    mosaic_net::set_consensus_period(1);
    let (pport, seen) = fake_proxy().await;
    let tn = testnet::start(TestnetConfig {
        base_port: 31900,
        gateways: 2,
        mixes_per_layer: 2,
        exits: 2,
        allow_private: false,
        upstream_proxy: Some(("127.0.0.1".into(), pport)),
        ..Default::default()
    })
    .await
    .unwrap();
    let c = Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await.unwrap();

    for host in ["127.0.0.1", "localhost", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "[::1]"] {
        let r = timeout(Duration::from_secs(60), c.open_stream(host, 80, "t")).await.unwrap();
        assert!(r.is_err(), "{host} must be refused by the exit");
    }
    assert!(seen.lock().unwrap().is_empty(), "nothing private reached the proxy: {:?}", seen.lock().unwrap());

    // A public destination goes through the proxy, as the IP the exit checked.
    let mut st = timeout(Duration::from_secs(60), c.open_stream("1.1.1.1", 443, "t")).await.unwrap().unwrap();
    st.write(b"ping").await.unwrap();
    let got = timeout(Duration::from_secs(60), st.read()).await.unwrap().unwrap();
    assert_eq!(got, b"ping");
    assert_eq!(seen.lock().unwrap().as_slice(), ["CONNECT 1.1.1.1:443 HTTP/1.1"]);
}

#[test]
fn destination_strings_cannot_inject_proxy_headers() {
    assert!(valid_host("example.org") && valid_host("1.1.1.1") && valid_host("2606:4700::1111"));
    for bad in ["", "a b", "evil.org:80 HTTP/1.1\r\nX-Injected: 1", "x\ny", "a/b", "é.example"] {
        assert!(!valid_host(bad), "{bad:?}");
    }
}
