//! 운영 기능: 종료 신호, 로그, Prometheus 지표, 실행 상태 파일, 브라우저 열기, 키 파일 권한 검사, 시작 안내.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use mosaic_net::directory_net::Authority;
use mosaic_net::node::Node;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ctrl+C 또는 SIGTERM(systemd·docker stop)까지 기다린다.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// 로그: 기본 info, `-v` debug, `-q` warn, RUST_LOG가 있으면 그것. `--log-format json`이면 한 줄에 JSON 하나.
pub fn init_logging(verbose: bool, quiet: bool, json: bool) {
    use tracing_subscriber::EnvFilter;
    let default = if verbose {
        "debug"
    } else if quiet {
        "warn"
    } else {
        "info"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    let b = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if json {
        b.json().flatten_event(true).init();
    } else {
        b.init();
    }
}

// ---------------------------------------------------------------- 지표 (Prometheus 텍스트 형식)
pub enum MetricsSource {
    Node(Arc<Node>),
    Authority(Arc<Authority>),
}

fn render(src: &MetricsSource) -> String {
    let mut out = format!("# HELP mosaic_build_info MOSAIC build.\n# TYPE mosaic_build_info gauge\nmosaic_build_info{{version=\"{VERSION}\"}} 1\n");
    let mut put = |name: &str, kind: &str, help: &str, v: u64| {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n"));
    };
    match src {
        MetricsSource::Node(n) => {
            let s = &n.stats;
            let g = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
            put("mosaic_node_packets_in_total", "counter", "Sphinx packets received.", g(&s.input));
            put("mosaic_node_packets_relayed_total", "counter", "Packets forwarded to the next hop.", g(&s.relayed));
            put(
                "mosaic_node_packets_delivered_total",
                "counter",
                "Packets delivered (exit, endpoint, mailbox).",
                g(&s.delivered),
            );
            put(
                "mosaic_node_loops_absorbed_total",
                "counter",
                "Node loop cover packets that came back.",
                g(&s.loops_absorbed),
            );
            put(
                "mosaic_node_packets_dropped_total",
                "counter",
                "Packets dropped by policy (unknown flag, mailbox limit).",
                g(&s.dropped),
            );
            put(
                "mosaic_node_send_failed_total",
                "counter",
                "Packets that could not be sent to the next hop.",
                g(&s.send_failed),
            );
            put("mosaic_node_replays_total", "counter", "Replayed packets rejected.", g(&s.replays));
            put(
                "mosaic_node_undecryptable_total",
                "counter",
                "Packets that failed header authentication.",
                g(&s.undecryptable),
            );
            put(
                "mosaic_node_replay_cache_full_total",
                "counter",
                "Packets refused because the replay cache was full.",
                g(&s.replay_cache_full),
            );
            for (name, help, v) in [
                ("mosaic_node_conns_refused_total", "Connections refused by the connection limits.", &s.conns_refused),
                ("mosaic_node_rate_limited_total", "Frames dropped by per-link rate limits.", &s.rate_limited),
                (
                    "mosaic_node_overload_dropped_total",
                    "Packets dropped because the in-flight or mailbox budget was exhausted.",
                    &s.overload_dropped,
                ),
                ("mosaic_node_no_mailbox_total", "Deliveries to a mailbox nobody registered.", &s.no_mailbox),
                (
                    "mosaic_node_replay_quota_refused_total",
                    "Packets refused because their source used up its share of the replay cache.",
                    &s.replay_quota_refused,
                ),
            ] {
                put(name, "counter", help, g(v));
            }
            let (mailboxes, mailbox_bytes) = n.mailbox_usage();
            put("mosaic_node_open_links", "gauge", "Accepted links currently open.", n.open_conns() as u64);
            put("mosaic_node_mailboxes", "gauge", "Gateway mailboxes.", mailboxes as u64);
            put("mosaic_node_mailbox_bytes", "gauge", "Bytes queued in gateway mailboxes.", mailbox_bytes as u64);
            put(
                "mosaic_node_replay_cache_entries",
                "gauge",
                "Tags in this epoch's replay cache (new packets are refused when it reaches its limit).",
                n.replay_cache_len() as u64,
            );
            let (nodes, valid) = n.consensus().map(|c| (c.nodes.len() as u64, c.valid_after)).unwrap_or((0, 0));
            put("mosaic_node_consensus_nodes", "gauge", "Nodes in the current consensus.", nodes);
            put(
                "mosaic_node_consensus_valid_after_seconds",
                "gauge",
                "Start of the consensus period in use (unix time).",
                valid,
            );
        }
        MetricsSource::Authority(a) => {
            let (nodes, services) = a.counts();
            put("mosaic_authority_registered_nodes", "gauge", "Nodes with a registered descriptor.", nodes as u64);
            put(
                "mosaic_authority_published_services",
                "gauge",
                ".mosaic services with a published descriptor.",
                services as u64,
            );
            let (mature, known) = a.record_counts();
            put("mosaic_authority_known_nodes", "gauge", "Node identities in the authority's history.", known as u64);
            put(
                "mosaic_authority_mature_nodes",
                "gauge",
                "Nodes known long enough with enough uptime to be preferred by clients.",
                mature as u64,
            );
        }
    }
    out
}

/// `/metrics`를 제공한다. 지표에는 개인 정보가 없지만, 외부에 열지 말고 루프백이나 내부망에 묶을 것.
pub async fn serve_metrics(addr: &str, src: MetricsSource) -> std::io::Result<()> {
    let l = TcpListener::bind(addr).await?;
    tracing::info!("metrics on http://{}/metrics", l.local_addr()?);
    let src = Arc::new(src);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            let src = src.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status, body) = if req.starts_with("GET /metrics") {
                    ("200 OK", render(&src))
                } else if req.starts_with("GET /healthz") {
                    ("200 OK", "ok\n".to_string())
                } else {
                    ("404 Not Found", "not found\n".to_string())
                };
                let resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(())
}

// ---------------------------------------------------------------- 실행 상태 파일 (mosaic status / mosaic open)
pub fn state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("MOSAIC_STATE_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d).join("mosaic");
    }
    // 공유 디렉터리(/tmp)는 쓰지 않는다: 같은 기계의 다른 사용자가 /tmp/mosaic-<이름>을 먼저 만들어 두면 상태
    // 파일(브라우저 접근 토큰)을 바꿔치기하거나 심볼릭 링크로 사용자의 다른 파일을 덮어쓰게 할 수 있다 (LOCAL-01).
    // Windows와 macOS의 임시 디렉터리는 사용자별이다.
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(h) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(h).join(".cache").join("mosaic");
    }
    std::env::temp_dir().join(format!("mosaic-{}", whoami()))
}

fn whoami() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "user".into())
}

pub fn state_file() -> PathBuf {
    state_dir().join("client.json")
}

/// 클라이언트가 떠 있는 동안 브라우저 주소(토큰 포함)와 SOCKS 주소를 적어 둔다. 소유자만 읽을 수 있다.
pub fn write_state(v: &Value) {
    let dir = state_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 내 것이 아닌 디렉터리(권한을 바꿀 수 없다)나 심볼릭 링크에는 쓰지 않는다
        let is_dir = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir());
        if !is_dir || std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).is_err() {
            tracing::warn!("not writing the state file: {} is not a private directory of this user", dir.display());
            return;
        }
        if std::fs::symlink_metadata(state_file()).is_ok_and(|m| m.file_type().is_symlink()) {
            let _ = std::fs::remove_file(state_file());
        }
    }
    let _ = mosaic_net::directory_net::write_private(&state_file(), v.to_string().as_bytes());
}

pub fn clear_state() {
    let _ = std::fs::remove_file(state_file());
}

pub fn read_state() -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(state_file()).ok()?).ok()
}

/// 시스템 기본 브라우저로 연다.
pub fn open_url(url: &str) -> bool {
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).status();
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("cmd").args(["/C", "start", "", url]).status();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let r = std::process::Command::new("xdg-open")
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    r.map(|s| s.success()).unwrap_or(false)
}

/// 시작 안내. 사람이 읽기 좋게, 그리고 스크립트가 찾기 쉬운 고정 낱말(`SOCKS5`, `browser:`)을 담는다.
pub fn banner(title: &str, rows: &[(&str, String)], footer: &str) {
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    println!();
    println!("  MOSAIC {VERSION} · {title}");
    println!("  {}", "─".repeat(60));
    for (k, v) in rows {
        println!("  {k:<w$}  {v}");
    }
    if !footer.is_empty() {
        println!("  {}", "─".repeat(60));
        println!("  {footer}");
    }
    println!();
}

/// 떠 있는 클라이언트의 상태 API를 읽는다.
pub async fn fetch_status(browser_url: &str) -> Result<Value, String> {
    let u = url_parts(browser_url).ok_or("bad browser url in state file")?;
    let r = crate::check::get(&u.0, u.1, &format!("{}:{}", u.0, u.1), &format!("{}api/status", u.2)).await?;
    if r.status != 200 {
        return Err(format!("status API returned {}", r.status));
    }
    serde_json::from_slice(&r.body).map_err(|e| e.to_string())
}

fn url_parts(u: &str) -> Option<(String, u16, String)> {
    let rest = u.strip_prefix("http://")?;
    let (hp, path) = rest.split_once('/')?;
    let (h, p) = hp.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?, format!("/{path}")))
}

pub fn print_status(s: &Value, state: &Value) {
    let st = &s["stats"];
    let n = |k: &str| st[k].as_u64().unwrap_or(0);
    let list = |v: &Value| {
        v.as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()
    };
    banner(
        "running",
        &[
            ("Browser", state["browser"].as_str().unwrap_or("-").to_string()),
            ("SOCKS5", format!("socks5h://{}", state["socks"].as_str().unwrap_or("-"))),
            (
                "Security",
                format!(
                    "{} ({}) · reply {}",
                    match s["profile"].as_str().unwrap_or("") {
                        "balanced" => "Balanced",
                        "paranoid" => "Maximum",
                        _ => "Fast",
                    },
                    s["profile"].as_str().unwrap_or("-"),
                    s["split_reply"].as_str().unwrap_or("-")
                ),
            ),
            ("Network", format!("{} nodes · gateways {}", s["nodes"].as_u64().unwrap_or(0), list(&s["gateways"]))),
            ("Streams", format!("{} open · {} opened", s["open_streams"].as_u64().unwrap_or(0), n("streams_opened"))),
            (
                "Traffic",
                format!(
                    "sent {} real / {} cover / {} loop · received {} real / {} dummy",
                    n("sent_real"),
                    n("sent_cover"),
                    n("sent_loop"),
                    n("recv_real"),
                    n("recv_dummy")
                ),
            ),
            (
                "Loops",
                format!(
                    "{} of {} came back · round trip {:.0} ms",
                    n("loops_back"),
                    n("sent_loop"),
                    st["loop_rtt_ms"].as_f64().unwrap_or(0.0)
                ),
            ),
            ("Endpoints", {
                let l = list(&s["endpoints"]);
                if l.is_empty() {
                    "-".into()
                } else {
                    l
                }
            }),
            ("Services", format!("{} known", s["services"].as_array().map_or(0, Vec::len))),
        ],
        "",
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parts() {
        assert_eq!(url_parts("http://127.0.0.1:8118/abc/").unwrap(), ("127.0.0.1".into(), 8118, "/abc/".into()));
        assert!(url_parts("ftp://x").is_none());
    }

    #[test]
    fn authority_metrics_render() {
        let a = Authority::new(*mosaic_core::crypto::ed_keygen().0, Default::default());
        let t = render(&MetricsSource::Authority(a));
        assert!(t.contains("mosaic_authority_registered_nodes 0"));
        assert!(t.contains(&format!("mosaic_build_info{{version=\"{VERSION}\"}} 1")));
    }

    #[test]
    fn state_roundtrip() {
        let d = std::env::temp_dir().join(format!("mosaic-state-{}", std::process::id()));
        std::env::set_var("MOSAIC_STATE_DIR", &d);
        write_state(&json!({"browser": "http://127.0.0.1:1/x/", "socks": "127.0.0.1:2"}));
        assert_eq!(read_state().unwrap()["socks"], "127.0.0.1:2");
        clear_state();
        assert!(read_state().is_none());
    }
}

// ---------------------------------------------------------------- Chromium 호환 모드
/// 실제 Chromium을 MOSAIC SOCKS에 묶어 실행할 때의 플래그. 로컬 DNS, WebRTC, QUIC 누출을 막고 기본으로 JS를 끈다.
/// 정화 모드(스크립트 없음)보다 지문 방어가 약하므로 호환이 필요할 때만 쓴다.
pub fn chromium_flags(socks_port: u16, profile_dir: &Path, allow_js: bool) -> Vec<String> {
    let mut f = vec![
        format!("--proxy-server=socks5://127.0.0.1:{socks_port}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(), // 로컬 DNS 누출 차단
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(), // WebRTC IP 누출 차단
        "--disable-quic".into(),
        "--incognito".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-background-networking".into(),
        "--disable-sync".into(),
        "--disable-component-update".into(),
        "--disable-domain-reliability".into(),
        "--disable-breakpad".into(),
        "--metrics-recording-only".into(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,\
AutofillServerCommunication,CertificateTransparencyComponentUpdater,DnsOverHttps"
            .into(),
        "--lang=en-US".into(),
        "--window-size=1400,900".into(),
        format!("--user-data-dir={}", profile_dir.display()),
    ];
    if !allow_js {
        f.push("--blink-settings=scriptEnabled=false".into());
    }
    f
}

pub fn find_chromium() -> Option<PathBuf> {
    let names = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"];
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for n in names {
            for cand in [dir.join(n), dir.join(format!("{n}.exe"))] {
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    [
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

/// Chromium 프로세스와 임시 프로필. 놓으면(drop) Chromium을 닫고 프로필을 지운다.
pub struct Chromium {
    child: std::process::Child,
    profile: PathBuf,
}

impl Drop for Chromium {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

pub fn launch_chromium(exe: Option<PathBuf>, socks: &str, url: &str, allow_js: bool) -> Result<Chromium, String> {
    let exe = exe.or_else(find_chromium).ok_or("Chromium or Chrome not found; pass --chromium-path")?;
    let port: u16 = socks.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).ok_or("bad SOCKS address")?;
    let profile =
        std::env::temp_dir().join(format!("mosaic-chromium-{}", hex::encode(mosaic_core::crypto::rand_bytes::<8>())));
    std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o700));
    }
    let child = std::process::Command::new(&exe)
        .args(chromium_flags(port, &profile, allow_js))
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    Ok(Chromium { child, profile })
}

#[cfg(test)]
mod chromium_tests {
    use super::*;

    #[test]
    fn flags_force_proxy_and_block_leaks() {
        let f = chromium_flags(9050, Path::new("/tmp/p"), false);
        assert!(f.contains(&"--proxy-server=socks5://127.0.0.1:9050".to_string()));
        assert!(f.iter().any(|x| x.starts_with("--host-resolver-rules=MAP * ~NOTFOUND")));
        assert!(f.iter().any(|x| x == "--disable-quic"));
        assert!(f.iter().any(|x| x == "--blink-settings=scriptEnabled=false"));
        assert!(!chromium_flags(9050, Path::new("/tmp/p"), true).iter().any(|x| x.contains("scriptEnabled")));
    }
}
