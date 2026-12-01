//! 앱 하나에 클라이언트 세션 하나. 시작은 바로 돌아오고, 연결은 백그라운드에서 진행된다 (`status`로 본다).

use std::any::Any;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mosaic_browser::server::BrowserServer;
use mosaic_core::directory::{Consensus, NUM_LAYERS};
use mosaic_net::client::{profile, Client};
use mosaic_net::directory_net::{fetch_consensus, AuthoritySpec};
use mosaic_net::service::{ServiceHost, ServiceKeys};
use mosaic_net::{socks, testnet, NetError};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

use crate::network;

/// 앱에서 고를 수 있는 보안 수준 (브라우저 UI와 같은 이름: Fast / Balanced / Maximum)
pub const PROFILES: [&str; 3] = ["interactive", "balanced", "paranoid"];

/// 접속할 망. `testnet`: 바이너리에 내장한 공개 테스트넷. `demo`: 이 기기 안에서만 도는 작은 데모망
/// (데스크톱 `mosaic demo`와 같은 구성, 127.0.0.1만 쓰므로 바깥으로 나가는 트래픽이 없다).
pub const MODES: [&str; 2] = ["testnet", "demo"];

/// 데모망 크기. `mosaic demo`의 기본값과 같다 (분할 전송에 필요한 독립 경로 수를 채운다).
const DEMO_BASE_PORT: u16 = 17000;
const DEMO_GATEWAYS: usize = 3;
const DEMO_MIXES: usize = 5;
const DEMO_EXITS: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Connecting,
    Connected,
    Failed,
}

struct Shared {
    phase: Phase,
    error: Option<String>,
    browser: Option<String>,
    socks: Option<String>,
    client: Option<Arc<Client>>,
    /// 실패 종류: `no_nodes` (권한 서버는 답했지만 경로를 만들 노드가 모자람), `unreachable`, `other`
    error_code: Option<&'static str>,
    /// `no_nodes`일 때 찾은 노드 수
    found: Option<Value>,
    /// 데모망의 .mosaic 데모 사이트 주소
    demo_site: Option<String>,
    /// 데모망 노드와 서비스: 세션이 끝날 때까지 살려 둔다
    keep: Vec<Box<dyn Any + Send>>,
}

/// 연결 실패. 앱이 종류별로 알아듣기 쉬운 문구를 보여 준다.
#[derive(Debug)]
struct Fail {
    code: &'static str,
    msg: String,
    found: Option<Value>,
}

impl From<NetError> for Fail {
    fn from(e: NetError) -> Self {
        Fail { code: "other", msg: e.to_string(), found: None }
    }
}

struct Up {
    client: Arc<Client>,
    socks: String,
    browser: String,
    demo_site: Option<String>,
    keep: Vec<Box<dyn Any + Send>>,
}

struct Session {
    rt: Runtime,
    shared: Arc<Mutex<Shared>>,
    started: Instant,
    profile: &'static str,
    mode: &'static str,
}

static CURRENT: Mutex<Option<Session>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 알 수 없는 이름은 기본값(interactive)으로
pub fn profile_name(name: &str) -> &'static str {
    PROFILES.iter().copied().find(|p| *p == name).unwrap_or("interactive")
}

/// 알 수 없는 이름은 공개 테스트넷으로
pub fn mode_name(name: &str) -> &'static str {
    MODES.iter().copied().find(|m| *m == name).unwrap_or("testnet")
}

/// 이전 세션이 있으면 내리고 새로 연결을 시작한다. 런타임을 만들지 못한 경우에만 Err.
pub fn start(profile: &str, lang: &str, mode: &str) -> Result<(), String> {
    stop();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("mosaic")
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let (profile, mode) = (profile_name(profile), mode_name(mode));
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::Connecting,
        error: None,
        browser: None,
        socks: None,
        client: None,
        error_code: None,
        found: None,
        demo_site: None,
        keep: vec![],
    }));
    let (sh, lang) = (shared.clone(), lang.to_string());
    rt.spawn(async move {
        let r = if mode == "demo" { connect_demo(profile, &lang).await } else { connect_testnet(profile, &lang).await };
        let mut s = lock(&sh);
        match r {
            Ok(up) => {
                s.phase = Phase::Connected;
                s.client = Some(up.client);
                s.socks = Some(up.socks);
                s.browser = Some(up.browser);
                s.demo_site = up.demo_site;
                s.keep = up.keep;
            }
            Err(f) => {
                s.phase = Phase::Failed;
                s.error = Some(f.msg);
                s.error_code = Some(f.code);
                s.found = f.found;
            }
        }
    });
    *lock(&CURRENT) = Some(Session { rt, shared, started: Instant::now(), profile, mode });
    Ok(())
}

/// 연결을 끊는다. 런타임을 내리면 커버 트래픽 작업과 소켓이 모두 닫힌다.
pub fn stop() {
    let old = lock(&CURRENT).take();
    if let Some(s) = old {
        s.rt.shutdown_background();
    }
}

/// 노드 수 요약: 경로 하나에 게이트웨이, 믹스 계층마다 하나, 출구가 필요하다.
fn census(c: &Consensus) -> Value {
    json!({
        "gateways": c.by_role("gateway").len(),
        "layers": (0..NUM_LAYERS).map(|i| c.layer(i).len()).collect::<Vec<_>>(),
        "exits": c.by_role("exit").len(),
    })
}

async fn connect_testnet(prof: &'static str, lang: &str) -> Result<Up, Fail> {
    mosaic_net::set_consensus_period(300); // 데모망이 줄여 놓았을 수 있다 (기본값)
    let n = &network::TESTNET;
    if !n.published() {
        return Err(NetError::Other(network::unpublished_hint()).into());
    }
    if n.expired() {
        tracing::warn!("the built-in {} authority list has expired; update the app", n.name);
    }
    let auths = n.specs().iter().map(|s| AuthoritySpec::parse(s)).collect::<Result<Vec<_>, _>>()?;
    // 먼저 노드 목록을 한 번 받아 본다. 노드가 모자라면 60초를 기다리지 않고 바로, 무엇이 모자란지 알린다.
    // 권한 서버 하나당 연결 10초 + 응답 30초까지 기다리고 다음 서버로 넘어가므로 넉넉히 잡는다.
    let wait = Duration::from_secs(45 * auths.len().max(1) as u64);
    match tokio::time::timeout(wait, fetch_consensus(&auths, n.threshold)).await {
        Err(_) => {
            return Err(Fail {
                code: "unreachable",
                msg: format!("no answer from the testnet authorities in {} s", wait.as_secs()),
                found: None,
            })
        }
        Ok(Err(e)) => return Err(Fail { code: "unreachable", msg: e.to_string(), found: None }),
        Ok(Ok(c)) if !c.usable() => {
            return Err(Fail {
                code: "no_nodes",
                msg: "the testnet does not have enough nodes yet (needs a gateway, 3 mix layers and an exit)".into(),
                found: Some(census(&c)),
            })
        }
        Ok(Ok(_)) => {}
    }
    let c = Client::start(auths, n.threshold, profile(prof)).await?;
    let (socks, browser) = local_stack(&c, lang, true).await?;
    Ok(Up { client: c, socks, browser, demo_site: None, keep: vec![] })
}

/// 기기 안 데모망: 권한 서버, 노드, .mosaic 데모 서비스를 모두 이 프로세스의 127.0.0.1에 띄운다.
async fn connect_demo(prof: &'static str, lang: &str) -> Result<Up, Fail> {
    mosaic_net::set_consensus_period(2); // 로컬 망은 몇 초 안에 수렴하도록 (`mosaic demo`와 같다)
    let tn = testnet::start(testnet::TestnetConfig {
        base_port: DEMO_BASE_PORT,
        gateways: DEMO_GATEWAYS,
        mixes_per_layer: DEMO_MIXES,
        exits: DEMO_EXITS,
        ..Default::default()
    })
    .await?;
    let target = demo_web().await?;
    let svc = ServiceHost::start(
        ServiceKeys::generate(),
        tn.authorities.clone(),
        tn.threshold,
        profile("interactive"),
        target,
    )
    .await?;
    let c = Client::start(tn.authorities.clone(), tn.threshold, profile(prof)).await?;
    let (socks, browser) = local_stack(&c, lang, false).await?;
    let site = format!("http://{}/", svc.address());
    Ok(Up { client: c, socks, browser, demo_site: Some(site), keep: vec![Box::new(tn), Box::new(svc)] })
}

/// 로컬 SOCKS5 + 브라우저 서버. 브라우저 서버는 로컬 SOCKS를 거쳐 믹스넷에 나간다 (데스크톱 `client_stack`과 같다).
async fn local_stack(c: &Arc<Client>, lang: &str, testnet: bool) -> Result<(String, String), NetError> {
    let sl = TcpListener::bind(("127.0.0.1", 0)).await?;
    let sp = sl.local_addr()?.port();
    tokio::spawn(socks::serve(c.clone(), sl));
    let bl = TcpListener::bind(("127.0.0.1", 0)).await?;
    let bp = bl.local_addr()?.port();
    let b = BrowserServer::new(("127.0.0.1".into(), sp), "127.0.0.1", bp, Some(c.clone()), lang);
    b.set_testnet(testnet);
    let url = b.url();
    tokio::spawn(b.serve(bl));
    Ok((format!("127.0.0.1:{sp}"), url))
}

/// 데모 서비스 뒤의 작은 웹 서버 (127.0.0.1). 믹스넷을 거쳐 이 페이지가 열리면 전체 경로가 동작한 것이다.
async fn demo_web() -> Result<(String, u16), NetError> {
    let l = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = l.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = 0;
                while got < buf.len() {
                    match s.read(&mut buf[got..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n,
                    }
                    if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = "<!doctype html><html><meta charset=utf-8><title>MOSAIC demo</title>\
                    <body style='font:16px/1.6 system-ui;max-width:640px;margin:32px auto;padding:0 16px'>\
                    <h1>◇ It works / 동작합니다</h1>\
                    <p>This page came from a <b>.mosaic</b> service through the mixnet running on this phone: \
                    Sphinx packets, cover traffic and end-to-end encryption, with no exit node.</p>\
                    <p>이 페이지는 이 폰 안에서 도는 믹스넷을 거쳐 <b>.mosaic</b> 서비스에서 왔습니다. \
                    앱의 전체 경로(클라이언트, 믹스, 서비스)가 동작한다는 뜻입니다.</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\
                    Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Ok(("127.0.0.1".into(), port))
}

/// 앱 화면에 보여 줄 상태. 연결 전후 모두 같은 모양의 JSON 객체다.
pub fn status() -> Value {
    let cur = lock(&CURRENT);
    let Some(sess) = cur.as_ref() else {
        return json!({"state": "stopped", "network": network::TESTNET.name, "notice": network::TESTNET_NOTICE});
    };
    let s = lock(&sess.shared);
    let state = match s.phase {
        Phase::Connecting => "connecting",
        Phase::Connected => "connected",
        Phase::Failed => "failed",
    };
    let mut v = json!({
        "state": state,
        "network": network::TESTNET.name,
        "notice": network::TESTNET_NOTICE,
        "mode": sess.mode,
        "profile": sess.profile,
        "uptime_s": sess.started.elapsed().as_secs(),
        "error": s.error,
        "error_code": s.error_code,
        "found": s.found,
        "demo_site": s.demo_site,
        "browser": s.browser,
        "socks": s.socks,
        "version": env!("CARGO_PKG_VERSION"),
    });
    if let Some(c) = &s.client {
        v["nodes"] = json!(c.consensus().nodes.len());
        v["gateways"] = json!(c.lanes.len());
        v["gateways_full"] = json!(c.full_gateways());
        v["stats"] = c.stats_json();
    }
    v
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// 세션은 프로세스에 하나라서 테스트끼리 겹치지 않게 한다
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn profile_names() {
        assert_eq!(profile_name("balanced"), "balanced");
        assert_eq!(profile_name("paranoid"), "paranoid");
        assert_eq!(profile_name("nonsense"), "interactive");
        assert_eq!(mode_name("demo"), "demo");
        assert_eq!(mode_name("x"), "testnet");
    }

    /// 꺼진 상태도 같은 키로 읽힌다. 시작 후 끄면 다시 stopped.
    #[test]
    fn status_lifecycle() {
        let _g = lock(&SERIAL);
        stop();
        assert_eq!(status()["state"], "stopped");
        assert_eq!(status()["network"], "testnet");
        start("balanced", "ko", "testnet").unwrap();
        let st = status();
        assert!(["connecting", "failed", "connected"].contains(&st["state"].as_str().unwrap()));
        assert_eq!(st["profile"], "balanced");
        assert_eq!(st["mode"], "testnet");
        stop();
        assert_eq!(status()["state"], "stopped");
    }

    fn http_get(url: &str) -> String {
        let rest = url.strip_prefix("http://").unwrap();
        let (hostport, path) = rest.split_at(rest.find('/').unwrap());
        let mut s = std::net::TcpStream::connect(hostport).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(90))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = vec![];
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// 기기 안 데모망 전체 경로: 노드를 띄우고, 연결하고, 브라우저 서버로 .mosaic 데모 페이지를 연다.
    /// 포트 17000번대를 쓰고 수십 초 걸려서 기본으로는 건너뛴다: `cargo test -p mosaic-mobile -- --ignored`
    #[test]
    #[ignore]
    fn demo_end_to_end() {
        let _g = lock(&SERIAL);
        start("interactive", "en", "demo").unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let st = loop {
            let st = status();
            if st["state"] != "connecting" || Instant::now() > deadline {
                break st;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        assert_eq!(st["state"], "connected", "{st}");
        let site = st["demo_site"].as_str().unwrap();
        assert!(site.contains(".mosaic"), "{site}");
        let page = http_get(&format!("{}view?u={}", st["browser"].as_str().unwrap(), site));
        stop();
        assert!(page.contains("It works"), "{page}");
    }
}
