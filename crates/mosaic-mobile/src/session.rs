//! 앱 하나에 클라이언트 세션 하나. 시작은 바로 돌아오고, 연결은 백그라운드에서 진행된다 (`status`로 본다).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use mosaic_browser::server::BrowserServer;
use mosaic_net::client::{profile, Client};
use mosaic_net::directory_net::AuthoritySpec;
use mosaic_net::{socks, NetError};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

use crate::network;

/// 앱에서 고를 수 있는 보안 수준 (브라우저 UI와 같은 이름: Fast / Balanced / Maximum)
pub const PROFILES: [&str; 3] = ["interactive", "balanced", "paranoid"];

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
}

struct Session {
    rt: Runtime,
    shared: Arc<Mutex<Shared>>,
    started: Instant,
    profile: &'static str,
}

static CURRENT: Mutex<Option<Session>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 알 수 없는 이름은 기본값(interactive)으로
pub fn profile_name(name: &str) -> &'static str {
    PROFILES.iter().copied().find(|p| *p == name).unwrap_or("interactive")
}

/// 이전 세션이 있으면 내리고 새로 연결을 시작한다. 런타임을 만들지 못한 경우에만 Err.
pub fn start(profile: &str, lang: &str) -> Result<(), String> {
    stop();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("mosaic")
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let profile = profile_name(profile);
    let shared = Arc::new(Mutex::new(Shared {
        phase: Phase::Connecting,
        error: None,
        browser: None,
        socks: None,
        client: None,
    }));
    let (sh, lang) = (shared.clone(), lang.to_string());
    rt.spawn(async move {
        match connect(profile, &lang).await {
            Ok((c, socks, browser)) => {
                let mut s = lock(&sh);
                s.phase = Phase::Connected;
                s.client = Some(c);
                s.socks = Some(socks);
                s.browser = Some(browser);
            }
            Err(e) => {
                let mut s = lock(&sh);
                s.phase = Phase::Failed;
                s.error = Some(e.to_string());
            }
        }
    });
    *lock(&CURRENT) = Some(Session { rt, shared, started: Instant::now(), profile });
    Ok(())
}

/// 연결을 끊는다. 런타임을 내리면 커버 트래픽 작업과 소켓이 모두 닫힌다.
pub fn stop() {
    let old = lock(&CURRENT).take();
    if let Some(s) = old {
        s.rt.shutdown_background();
    }
}

async fn connect(prof: &'static str, lang: &str) -> Result<(Arc<Client>, String, String), NetError> {
    let n = &network::TESTNET;
    if !n.published() {
        return Err(NetError::Other(network::unpublished_hint()));
    }
    if n.expired() {
        tracing::warn!("the built-in {} authority list has expired; update the app", n.name);
    }
    let auths = n.specs().iter().map(|s| AuthoritySpec::parse(s)).collect::<Result<Vec<_>, _>>()?;
    let c = Client::start(auths, n.threshold, profile(prof)).await?;
    // 브라우저 서버는 로컬 SOCKS를 거쳐 믹스넷에 나간다 (데스크톱 `client_stack`과 같은 구성).
    let sl = TcpListener::bind(("127.0.0.1", 0)).await?;
    let sp = sl.local_addr()?.port();
    tokio::spawn(socks::serve(c.clone(), sl));
    let bl = TcpListener::bind(("127.0.0.1", 0)).await?;
    let bp = bl.local_addr()?.port();
    let b = BrowserServer::new(("127.0.0.1".into(), sp), "127.0.0.1", bp, Some(c.clone()), lang);
    b.set_testnet(true);
    let url = b.url();
    tokio::spawn(b.serve(bl));
    Ok((c, format!("127.0.0.1:{sp}"), url))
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
        "profile": sess.profile,
        "uptime_s": sess.started.elapsed().as_secs(),
        "error": s.error,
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

    #[test]
    fn profile_names() {
        assert_eq!(profile_name("balanced"), "balanced");
        assert_eq!(profile_name("paranoid"), "paranoid");
        assert_eq!(profile_name("nonsense"), "interactive");
    }

    /// 꺼진 상태도 같은 키로 읽힌다. 시작 후 끄면 다시 stopped.
    #[test]
    fn status_lifecycle() {
        stop();
        assert_eq!(status()["state"], "stopped");
        assert_eq!(status()["network"], "testnet");
        start("balanced", "ko").unwrap();
        let st = status();
        assert!(["connecting", "failed", "connected"].contains(&st["state"].as_str().unwrap()));
        assert_eq!(st["profile"], "balanced");
        stop();
        assert_eq!(status()["state"], "stopped");
    }
}
