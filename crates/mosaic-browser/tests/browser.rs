//! The browser server over a real network: HTTPS-only blocking, sanitizing, CSP, resource rewriting, cookies, and
//! .mosaic pages without the plaintext warning. Ported from the Python reference suite (test_e2e, test_service).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use mosaic_browser::server::BrowserServer;
use mosaic_net::client::{profile, Client};
use mosaic_net::service::{ServiceHost, ServiceKeys};
use mosaic_net::socks;
use mosaic_net::testnet::{self, TestnetConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A tiny web server returning `body` with a session cookie.
async fn site(body: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = 0;
                while !buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf[got..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n,
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

/// Plain HTTP/1.0 GET against the local browser server → (head, body).
async fn get(port: u16, path: &str) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = vec![];
    tokio::time::timeout(Duration::from_secs(120), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let (h, b) = text.split_once("\r\n\r\n").unwrap();
    (h.to_string(), b.to_string())
}

fn enc(s: &str) -> String {
    mosaic_browser::sanitizer::enc(s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_over_the_mixnet() {
    mosaic_net::set_consensus_period(1);
    let tn = testnet::start(TestnetConfig {
        base_port: 31700,
        gateways: 2,
        mixes_per_layer: 2,
        exits: 2,
        allow_private: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let wport = site("<html><head><script>steal()</script></head><body><h1>hidden service ok</h1><img src='/pic.png' onerror='x()'><a href='/next'>n</a></body></html>").await;
    let sport = site("<html><body><h1>native ok</h1></body></html>").await;
    let svc = ServiceHost::start(
        ServiceKeys::generate(),
        tn.authorities.clone(),
        tn.threshold,
        profile("interactive"),
        ("127.0.0.1".into(), sport),
    )
    .await
    .unwrap();
    let c: Arc<Client> = Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await.unwrap();
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = sl.local_addr().unwrap().port();
    tokio::spawn(socks::serve(c.clone(), sl));
    let bl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = bl.local_addr().unwrap().port();
    let b = BrowserServer::new(("127.0.0.1".into(), socks_port), "127.0.0.1", bport, Some(c.clone()), "en");
    tokio::spawn(b.clone().serve(bl));
    let p = b.prefix();

    // A wrong token gets nothing.
    let (h, _) = get(bport, "/wrongtoken/").await;
    assert!(h.starts_with("HTTP/1.1 404"));

    // HTTPS-only: plain HTTP stops at the warning page and the site is not fetched.
    let url = format!("http://127.0.0.1:{wport}/");
    let (_, body) = get(bport, &format!("{p}/view?u={}", enc(&url))).await;
    assert!(body.contains("HTTPS-only mode") && !body.contains("hidden service ok"));

    // After explicit consent the page arrives, sanitized.
    let (h, body) = get(bport, &format!("{p}/view?u={}&ok=1", enc(&url))).await;
    assert!(body.contains("hidden service ok"), "{body}");
    assert!(!body.contains("steal()") && !body.contains("<script") && !body.contains("onerror"));
    assert!(h.contains("script-src 'none'"), "CSP header present: {h}");
    assert!(body.contains(&format!("{p}/res?u=")), "resources are rewritten through the proxy");
    assert!(body.contains(&format!("{p}/view?u=")), "links are rewritten through the proxy");
    assert!(body.contains("id=\"mosaic-warn\""), "plain HTTP pages carry the warning band");
    assert_eq!(
        b.fetcher.jar.header("127.0.0.1", "127.0.0.1", false, "/"),
        "sid=42",
        "cookie stored for this site only"
    );
    assert_eq!(b.fetcher.jar.header("other.example", "127.0.0.1", false, "/"), "", "first-party isolation");

    // A .mosaic service: no exit, no HTTPS-only prompt, no warning band.
    let (_, body) = get(bport, &format!("{p}/view?u={}", enc(&svc.address()))).await;
    assert!(body.contains("native ok"), "{body}");
    assert!(!body.contains("id=\"mosaic-warn\""));

    // The status API reflects the network.
    let (_, status) = get(bport, &format!("{p}/api/status")).await;
    let v: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert!(v["nodes"].as_u64().unwrap() >= 8);
    assert!(v["stats"]["streams_opened"].as_u64().unwrap() >= 2);
}
