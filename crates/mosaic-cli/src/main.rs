//! `mosaic`: MOSAIC 익명 네트워크의 단일 실행 파일 — 클라이언트와 브라우저, 노드, 권한 서버, `.mosaic` 서비스,
//! 다중 입구 엔드포인트, 로컬 데모 망, 운영 도구(init, status, check).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

mod check;
mod config;
mod init;
mod network;
mod ops;

use clap::{Parser, Subcommand};
use mosaic_browser::i18n::LANG_CODES;
use mosaic_browser::server::BrowserServer;
use mosaic_core::crypto as C;
use mosaic_net::client::{profile, Client};
use mosaic_net::directory_net::{read_private, write_private, AdmissionPolicy, Authority, AuthoritySpec, NodeKeys};
use mosaic_net::endpoint::{EndpointHost, EndpointKeys};
use mosaic_net::node::{Node, NodeConfig, NodeLimits};
use mosaic_net::service::{ServiceHost, ServiceKeys};
use mosaic_net::{socks, testnet, NetError};
use ops::{banner, shutdown_signal, MetricsSource};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PROFILES: [&str; 3] = ["interactive", "balanced", "paranoid"];

#[derive(Parser)]
#[command(
    name = "mosaic",
    version,
    args_override_self = true,
    about = "MOSAIC: an anonymity network with a post-quantum mixnet and a script-free browser",
    after_help = "Getting started:\n  mosaic demo                 Local network + browser, opens automatically\n  mosaic init client          Create a client config for a real network\n  mosaic client --config client.toml\n  mosaic status               Show the running client\n\nDocs: https://github.com/ljw097/MOSAIC/tree/main/docs"
)]
struct Cli {
    /// More logging (debug)
    #[arg(short, long, global = true)]
    verbose: bool,
    /// Less logging (warnings only)
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Log format
    #[arg(long, global = true, default_value = "text", value_parser = ["text", "json"])]
    log_format: String,
    /// TOML config file; keys are flag names (see docs/en/configuration.md). Command-line flags win.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a local demo network, a demo .mosaic service and endpoint, and the browser
    #[command(alias = "testnet")]
    Demo {
        /// First port of the demo network's nodes
        #[arg(long, default_value_t = 17000)]
        base_port: u16,
        /// Number of gateways
        #[arg(long, default_value_t = 3)]
        gateways: usize,
        /// Mixes per layer
        #[arg(long, default_value_t = 5)]
        mixes: usize,
        /// Number of exits
        #[arg(long, default_value_t = 5)]
        exits: usize,
        /// Let exits reach private/loopback addresses (testing)
        #[arg(long)]
        allow_private: bool,
        /// Exits send outbound connections through this HTTP CONNECT proxy, host:port
        #[arg(long)]
        upstream_proxy: Option<String>,
        #[command(flatten)]
        ui: UiArgs,
    },
    /// Connect to a MOSAIC network: browser + SOCKS5 proxy
    Client {
        /// Directory authority, host:port:pubkey (repeat). Without it, the --network's built-in list is used
        #[arg(long)]
        authority: Vec<String>,
        /// Network to join when no --authority is given: testnet (the public testnet built into this binary) or none
        #[arg(long, default_value = "testnet", value_parser = network::NETWORKS)]
        network: String,
        /// How many authorities must agree on a node (default: a majority of the --authority list)
        #[arg(long)]
        threshold: Option<usize>,
        /// Security level: interactive (Fast), balanced, paranoid (Maximum)
        #[arg(long, default_value = "interactive", value_parser = PROFILES)]
        profile: String,
        /// Trusted endpoint descriptor JSON (repeat)
        #[arg(long)]
        endpoint_file: Vec<PathBuf>,
        #[command(flatten)]
        ui: UiArgs,
    },
    /// Show the running client (browser address, network, traffic)
    Status,
    /// Open the running client's browser in your default browser
    Open,
    /// Create keys and a commented config file for a role
    Init {
        #[arg(value_parser = ["authority", "node", "client", "serve", "endpoint"])]
        kind: String,
        /// Directory for the key and config
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Node role (node only)
        #[arg(long, value_parser = ["gateway", "mix", "exit"])]
        role: Option<String>,
        #[arg(long)]
        public_host: Option<String>,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        authority: Vec<String>,
        #[arg(long)]
        threshold: Option<usize>,
        /// Network the config joins when it lists no authority: testnet or none
        #[arg(long, default_value = "testnet", value_parser = network::NETWORKS)]
        network: String,
        /// Backend for `serve`, host:port
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        backend: Vec<String>,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Run a directory authority
    Authority {
        /// Authority signing key file (created if missing, mode 0600)
        #[arg(long)]
        key: PathBuf,
        /// Address to listen on, host:port
        #[arg(long, default_value = "0.0.0.0:7000")]
        listen: String,
        /// Host name or IP that nodes and clients use to reach this authority (printed in the spec)
        #[arg(long)]
        public_host: Option<String>,
        /// Maximum nodes per public /24 (IPv6 /48); 0 = unlimited
        #[arg(long, default_value_t = 2)]
        max_per_subnet: usize,
        /// File of allowed node identity public keys (hex, one per line); other nodes are refused
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// Accept nodes on private and loopback addresses (test networks only)
        #[arg(long)]
        allow_private_hosts: bool,
        /// Don't check that a registering node answers at its address with its link key
        #[arg(long)]
        no_verify_reachability: bool,
        /// IP-to-ASN table (iptoasn.com ip2asn-combined.tsv format). Clients then treat one network operator (ASN) as
        /// one independence group, and --max-per-asn applies
        #[arg(long)]
        asn_db: Option<PathBuf>,
        /// Maximum nodes per ASN (needs --asn-db); 0 = unlimited
        #[arg(long, default_value_t = 0)]
        max_per_asn: usize,
        /// New node identities admitted per hour; 0 = unlimited
        #[arg(long, default_value_t = 30)]
        max_new_per_hour: usize,
        /// Seconds between reachability probes of every registered node; 0 = off
        #[arg(long, default_value_t = 600)]
        probe_interval: u64,
        /// Node history file (first seen, uptime, ASN), so ages survive restarts [default: <key>.state.json]
        #[arg(long)]
        state: Option<PathBuf>,
        /// Serve Prometheus metrics on this address (e.g. 127.0.0.1:9100)
        #[arg(long)]
        metrics: Option<String>,
    },
    /// Run a gateway, mix or exit node
    Node {
        /// Node role
        #[arg(long, value_parser = ["gateway", "mix", "exit"])]
        role: String,
        /// Node key file (created if missing, mode 0600)
        #[arg(long)]
        key: PathBuf,
        /// Address to listen on, host:port
        #[arg(long, default_value = "0.0.0.0:7100")]
        listen: String,
        /// IP address (or a host name, resolved once at start) that other nodes and clients connect to.
        /// Descriptors carry the IP address.
        #[arg(long)]
        public_host: Option<String>,
        /// Directory authority, host:port:pubkey (repeat). Without it, the --network's built-in list is used
        #[arg(long)]
        authority: Vec<String>,
        /// Network to join when no --authority is given: testnet (the public testnet built into this binary) or none
        #[arg(long, default_value = "testnet", value_parser = network::NETWORKS)]
        network: String,
        /// How many authorities must agree on a node (default: a majority of the --authority list)
        #[arg(long)]
        threshold: Option<usize>,
        /// Maximum accepted links at once
        #[arg(long, default_value_t = 4096)]
        max_conns: usize,
        /// Maximum accepted links at once from one IP address
        #[arg(long, default_value_t = 32)]
        max_conns_per_ip: usize,
        /// Close a link after this many seconds without a frame
        #[arg(long, default_value_t = 120)]
        idle_timeout: u64,
        /// Gateway: frames per second one client link may send (bursts of twice this)
        #[arg(long, default_value_t = 200.0)]
        client_rate: f64,
        /// Gateway: the same, shared by all client links from one IPv4 address or IPv6 /64
        #[arg(long, default_value_t = 1600.0)]
        client_rate_per_ip: f64,
        /// Frames per second from all links that haven't proven a node identity, together
        #[arg(long, default_value_t = 20_000.0)]
        unauthenticated_rate: f64,
        /// PACKET frames per second one authenticated node may send (all its links together)
        #[arg(long, default_value_t = 5000.0)]
        node_rate: f64,
        /// Share of an epoch's replay cache one source (a node, or an unauthenticated address) may fill, 0..1
        #[arg(long, default_value_t = 0.25)]
        replay_share: f64,
        /// Gateway: memory for queued mailbox messages, in MiB
        #[arg(long, default_value_t = 256)]
        mailbox_budget_mb: usize,
        /// Gateway: most clients (and .mosaic services) connected at once, 0 = no limit. Each always-on client
        /// costs this gateway about 55 GB a day; clients over the limit are told the gateway is full
        #[arg(long, default_value_t = 0)]
        max_clients: usize,
        /// Operator family; use the same value on every node you run
        #[arg(long, default_value = "")]
        family: String,
        /// Node loop cover packets per second
        #[arg(long, default_value_t = 1.0)]
        loop_rate: f64,
        /// Gateway: packets per second sent to each client (real or dummy)
        #[arg(long, default_value_t = 30.0)]
        downstream_rate: f64,
        /// Exit: allow private and loopback destinations (test networks only)
        #[arg(long)]
        allow_private: bool,
        /// Exit: send outbound connections through this HTTP CONNECT proxy, host:port
        #[arg(long)]
        upstream_proxy: Option<String>,
        /// Serve Prometheus metrics on this address (e.g. 127.0.0.1:9101)
        #[arg(long)]
        metrics: Option<String>,
    },
    /// Publish a local web server as a .mosaic service (no exit, end-to-end encrypted)
    Serve {
        /// Service key file; it IS the .mosaic address (created if missing, mode 0600)
        #[arg(long)]
        key: PathBuf,
        /// Backend, host:port (loopback)
        #[arg(long)]
        target: String,
        /// Directory authority, host:port:pubkey (repeat). Without it, the --network's built-in list is used
        #[arg(long)]
        authority: Vec<String>,
        /// Network to join when no --authority is given: testnet (the public testnet built into this binary) or none
        #[arg(long, default_value = "testnet", value_parser = network::NETWORKS)]
        network: String,
        /// How many authorities must agree on a node (default: a majority of the --authority list)
        #[arg(long)]
        threshold: Option<usize>,
        /// Security level of the service's own client
        #[arg(long, default_value = "interactive", value_parser = PROFILES)]
        profile: String,
    },
    /// Run a public server as a multi-entry endpoint
    Endpoint {
        /// Endpoint key file (created if missing, mode 0600)
        #[arg(long)]
        key: PathBuf,
        /// Your public domain
        #[arg(long)]
        domain: String,
        /// Address the entry ports listen on
        #[arg(long, default_value = "0.0.0.0")]
        listen: String,
        /// Host name or IP that exits connect to
        #[arg(long)]
        public_host: String,
        /// Entry ports, comma-separated (3 or more recommended)
        #[arg(long, default_value = "7001,7002,7003")]
        ports: String,
        /// virtual-port=host:port (repeat)
        #[arg(long, required = true)]
        backend: Vec<String>,
        /// Write the signed .well-known/mosaic.json document here
        #[arg(long)]
        well_known_out: Option<PathBuf>,
    },
    /// Check a site against the MOSAIC Hosting Standard (MHS-1)
    Check {
        /// Backend to inspect directly, host:port
        #[arg(long)]
        target: String,
        /// The site's .mosaic address or endpoint domain
        #[arg(long)]
        site: String,
        /// Paths to inspect (repeat). Default: /
        #[arg(long)]
        path: Vec<String>,
        /// Endpoint well-known document to verify
        #[arg(long)]
        well_known: Option<PathBuf>,
    },
    /// Generate node keys
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(clap::Args)]
struct UiArgs {
    /// Local SOCKS5 port (127.0.0.1)
    #[arg(long, default_value_t = 9050)]
    socks: u16,
    /// Local browser port (127.0.0.1)
    #[arg(long, default_value_t = 8118)]
    browser_port: u16,
    /// Do not start the browser server (SOCKS5 only)
    #[arg(long = "no-browser", action = clap::ArgAction::SetFalse)]
    browser: bool,
    /// Open the browser in your default browser (default for `demo`)
    #[arg(long)]
    open: bool,
    /// Do not open the browser automatically
    #[arg(long)]
    no_open: bool,
    /// Browser UI language
    #[arg(long, default_value = "en", value_parser = LANG_CODES.to_vec())]
    lang: String,
    /// Compatibility mode: launch Chromium/Chrome locked to MOSAIC (DNS, WebRTC and QUIC leaks blocked)
    #[arg(long)]
    chromium: bool,
    /// Path to the Chromium/Chrome executable
    #[arg(long)]
    chromium_path: Option<PathBuf>,
    /// Allow JavaScript in compatibility mode (weaker: exposes a Chromium fingerprint)
    #[arg(long)]
    allow_js: bool,
}

/// 브라우저를 연다: 호환 모드면 MOSAIC 전용 Chromium, 아니면 (요청 시) 시스템 기본 브라우저.
fn open_ui(ui: &UiArgs, r: &Running, default_open: bool) -> (bool, Option<ops::Chromium>) {
    let Some(url) = r.browser.as_deref() else { return (false, None) };
    if ui.chromium {
        return match ops::launch_chromium(ui.chromium_path.clone(), &r.socks, url, ui.allow_js) {
            Ok(c) => (true, Some(c)),
            Err(e) => {
                eprintln!("mosaic: compatibility mode: {e}");
                (false, None)
            }
        };
    }
    let want = if default_open { !ui.no_open } else { ui.open && !ui.no_open };
    (want && ops::open_url(url), None)
}

struct Running {
    socks: String,
    browser: Option<String>,
}

/// SOCKS5 + (선택) 브라우저 서버를 띄운다. 브라우저 서버는 로컬 SOCKS를 거쳐 믹스넷에 나간다.
async fn client_stack(c: Arc<Client>, ui: &UiArgs, testnet: bool) -> Result<Running, NetError> {
    let l = TcpListener::bind(("127.0.0.1", ui.socks)).await?;
    let sp = l.local_addr()?.port();
    tokio::spawn(socks::serve(c.clone(), l));
    let mut browser = None;
    if ui.browser {
        let bl = TcpListener::bind(("127.0.0.1", ui.browser_port)).await?;
        let port = bl.local_addr()?.port();
        let b = BrowserServer::new(("127.0.0.1".into(), sp), "127.0.0.1", port, Some(c), &ui.lang);
        b.set_testnet(testnet);
        browser = Some(b.url());
        tokio::spawn(b.serve(bl));
    }
    let r = Running { socks: format!("127.0.0.1:{sp}"), browser };
    ops::write_state(
        &json!({"browser": r.browser, "socks": r.socks, "pid": std::process::id(), "version": ops::VERSION}),
    );
    Ok(r)
}

/// 게이트웨이가 "정원 초과"로 거절했으면 알린다. 자원봉사 게이트웨이는 `--max-clients`로 받는 클라이언트 수를 제한한다.
async fn warn_if_full(c: &Client) {
    tokio::time::sleep(Duration::from_secs(2)).await;
    let full = c.full_gateways();
    if full > 0 {
        println!(
            "[mosaic] {full} of {} gateway(s) are full and refused this client. It keeps retrying; \
             until then it may not work. See docs/en/testnet.md.",
            c.lanes.len()
        );
    }
}

fn client_banner(title: &str, c: &Client, r: &Running, opened: bool, extra: Vec<(&str, String)>) {
    let pr = c.profile.read().map(|p| p.name).unwrap_or("interactive");
    let mut rows = vec![];
    if let Some(b) = &r.browser {
        rows.push((
            "browser:",
            format!("{b}{}", if opened { "   (opened)" } else { "   ← open this in your browser" }),
        ));
    }
    rows.push(("SOCKS5", format!("socks5h://{}   (for other apps)", r.socks)));
    rows.push((
        "Security",
        format!("{} ({pr}) · {} gateway(s) · {} nodes", level_name(pr), c.lanes.len(), c.consensus().nodes.len()),
    ));
    rows.extend(extra);
    banner(title, &rows, "Status: mosaic status    Stop: Ctrl+C");
}

/// 사용자에게 보이는 보안 수준 이름 (브라우저 UI와 같은 이름)
fn level_name(profile: &str) -> &'static str {
    match profile {
        "balanced" => "Balanced",
        "paranoid" => "Maximum",
        _ => "Fast",
    }
}

/// 합의 임계값. 지정하지 않으면 권한 서버 목록의 과반수다. 여러 권한 서버를 두는 목적(한 서버가 악의적이어도
/// 노드 목록을 바꾸지 못함)과 어긋나는 값이면 경고한다 (외부 감사 MOSAIC-03).
fn threshold_for(given: Option<usize>, authorities: usize) -> Result<usize, NetError> {
    let majority = authorities / 2 + 1;
    let t = given.unwrap_or(majority);
    if t == 0 || t > authorities {
        return Err(NetError::Other(format!(
            "--threshold must be between 1 and the number of authorities ({authorities})"
        )));
    }
    if t < majority {
        tracing::warn!(
            "--threshold {t} with {authorities} authorities: fewer than a majority ({majority}) can decide the node list"
        );
    }
    Ok(t)
}

/// 기술자에 실을 IP 주소. 이름이면 시작할 때 한 번 해석한다 (기술자는 IP 리터럴만 받는다).
async fn public_ip(host: &str, port: u16) -> Result<String, NetError> {
    let ip = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => tokio::net::lookup_host((host, port))
            .await?
            .next()
            .map(|a| a.ip())
            .ok_or_else(|| NetError::Other(format!("could not resolve public host {host:?}")))?,
    };
    if ip.is_unspecified() {
        return Err(NetError::Other(
            "set --public-host to the IP address other nodes and clients reach this node at".into(),
        ));
    }
    if ip.to_string() != host {
        tracing::info!("public host {host} resolved to {ip}; descriptors carry the IP address");
    }
    Ok(ip.to_string())
}

fn hostport(s: &str) -> Result<(String, u16), NetError> {
    let (h, p) = s.rsplit_once(':').ok_or(NetError::Proto("expected host:port"))?;
    let p = p.parse().map_err(|_| NetError::Proto("bad port"))?;
    Ok((h.trim_matches(['[', ']']).to_string(), p))
}

/// 권한 서버 목록과 임계값, 그리고 공개 테스트넷의 내장 목록을 썼는지. `--authority`가 있으면 그것만 쓰고
/// (내장 목록과 섞지 않는다), 없으면 `--network`의 내장 목록을 쓴다.
fn network_auths(
    net: &str,
    given: &[String],
    threshold: Option<usize>,
) -> Result<(Vec<AuthoritySpec>, usize, bool), NetError> {
    if !given.is_empty() || net == "none" {
        return Ok((auths(given)?, threshold_for(threshold, given.len())?, false));
    }
    let n = &network::TESTNET;
    if !n.published() {
        return Err(NetError::Other(network::unpublished_hint()));
    }
    if n.expired() {
        tracing::warn!(
            "the {} authority list built into this binary has expired; upgrade to a newer MOSAIC release",
            n.name
        );
    }
    let specs = n.specs();
    Ok((auths(&specs)?, threshold_for(Some(threshold.unwrap_or(n.threshold)), specs.len())?, true))
}

fn auths(v: &[String]) -> Result<Vec<AuthoritySpec>, NetError> {
    if v.is_empty() {
        return Err(NetError::Other(
            "no --authority given (set it in your config file, see `mosaic init client`)".into(),
        ));
    }
    v.iter().map(|s| AuthoritySpec::parse(s)).collect()
}

/// 데모 웹 서버. 작은 HTML 페이지를 돌려준다.
async fn demo_web(title: &'static str, lead: &'static str) -> Result<(String, u16), NetError> {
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
                let body = format!("<!doctype html><html lang=en><meta charset=utf-8><title>MOSAIC demo</title>\
                    <body style='font:16px/1.6 system-ui;max-width:640px;margin:40px auto;padding:0 16px'><h1>{title}</h1><p>{lead}</p>\
                    <p>This page is served by a demo site running inside <code>mosaic demo</code>.</p></body></html>");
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

async fn run(cli: Cli) -> Result<(), NetError> {
    match cli.cmd {
        Cmd::Demo { base_port, gateways, mixes, exits, allow_private, upstream_proxy, ui } => {
            if std::env::var("MOSAIC_CONSENSUS_PERIOD").is_err() {
                mosaic_net::set_consensus_period(2); // 로컬 망은 몇 초 안에 수렴하도록 짧은 합의 주기
            }
            println!("Starting a local MOSAIC network ({} nodes)…", gateways + 3 * mixes + exits);
            let tn = testnet::start(testnet::TestnetConfig {
                base_port,
                gateways,
                mixes_per_layer: mixes,
                exits,
                allow_private,
                upstream_proxy: upstream_proxy.as_deref().map(hostport).transpose()?,
                ..Default::default()
            })
            .await?;
            let svc_target = demo_web("◇ Communication without an exit",
                                      "This page came from a <b>.mosaic</b> service: no exit node, end-to-end encrypted, and neither side learns the other's IP address.").await?;
            let svc = ServiceHost::start(
                ServiceKeys::generate(),
                tn.authorities.clone(),
                tn.threshold,
                profile("interactive"),
                svc_target,
            )
            .await?;
            let ep_target = demo_web("◇ Multi-entry endpoint",
                                     "Your request reached this server as fragments through several different exits. The server put them back together itself.").await?;
            let ep = EndpointHost::start(
                EndpointKeys::generate(),
                "demo-shop.example",
                "127.0.0.1",
                "127.0.0.1",
                &[0, 0, 0],
                Some(ep_target),
                HashMap::new(),
            )
            .await?;
            let c = Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await?;
            c.add_endpoint(ep.descriptor());
            let r = client_stack(c.clone(), &ui, false).await?;
            let (opened, _chromium) = open_ui(&ui, &r, true);
            let auth_list = tn
                .authorities
                .iter()
                .map(|a| format!("{}:{}:{}", a.host, a.port, hex::encode(&a.pk)))
                .collect::<Vec<_>>();
            let mut rows = vec![
                ("Try", format!("http://{}/   (.mosaic service)", svc.address())),
                ("", format!("http://{}/   (multi-entry endpoint)", ep.domain)),
            ];
            for (i, a) in auth_list.iter().enumerate() {
                rows.push((if i == 0 { "Authorities" } else { "" }, a.clone()));
            }
            client_banner("demo network ready", &c, &r, opened, rows);
            let _keep = (tn, svc, ep);
            shutdown_signal().await;
            ops::clear_state();
        }
        Cmd::Client { authority, network, threshold, profile: pr, endpoint_file, ui } => {
            let (authorities, threshold, testnet) = network_auths(&network, &authority, threshold)?;
            if testnet {
                println!("Connecting to the MOSAIC {} ({})…", network::TESTNET.name, network::TESTNET_NOTICE);
            } else {
                println!("Connecting to the MOSAIC network…");
            }
            let c = Client::start(authorities, threshold, profile(&pr)).await?;
            for f in endpoint_file {
                let v: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(f)?).map_err(|_| NetError::Proto("endpoint file"))?;
                c.add_endpoint(mosaic_core::directory::EndpointDescriptor::from_json(&v)?);
            }
            let r = client_stack(c.clone(), &ui, testnet).await?;
            let (opened, _chromium) = open_ui(&ui, &r, false);
            let mut rows = vec![];
            if testnet {
                rows.push(("Network", format!("{} · {}", network::TESTNET.name, network::TESTNET_NOTICE)));
            }
            client_banner("connected", &c, &r, opened, rows);
            warn_if_full(&c).await;
            shutdown_signal().await;
            ops::clear_state();
        }
        Cmd::Status => {
            let Some(st) = ops::read_state() else {
                println!("No MOSAIC client is running for this user. Start one with `mosaic demo` or `mosaic client`.");
                std::process::exit(1);
            };
            let Some(url) = st["browser"].as_str() else {
                println!(
                    "A MOSAIC client is running (SOCKS5 {}), without the browser server.",
                    st["socks"].as_str().unwrap_or("-")
                );
                return Ok(());
            };
            match ops::fetch_status(url).await {
                Ok(s) => ops::print_status(&s, &st),
                Err(e) => {
                    println!(
                        "The client recorded in {} is not responding ({e}). It may have stopped.",
                        ops::state_file().display()
                    );
                    std::process::exit(1);
                }
            }
        }
        Cmd::Open => match ops::read_state().and_then(|s| s["browser"].as_str().map(str::to_string)) {
            Some(u) => {
                if !ops::open_url(&u) {
                    println!("Open this address in your browser: {u}");
                }
            }
            None => {
                println!("No MOSAIC browser is running. Start one with `mosaic demo` or `mosaic client`.");
                std::process::exit(1);
            }
        },
        Cmd::Init {
            kind,
            dir,
            role,
            public_host,
            listen,
            authority,
            threshold,
            network,
            target,
            domain,
            backend,
            force,
        } => {
            init::run(init::InitArgs {
                kind,
                dir,
                role,
                public_host,
                listen,
                authority,
                threshold,
                network,
                target,
                domain,
                backend,
                force,
            })?;
        }
        Cmd::Authority {
            key,
            listen,
            public_host,
            max_per_subnet,
            allowlist,
            allow_private_hosts,
            no_verify_reachability,
            asn_db,
            max_per_asn,
            max_new_per_hour,
            probe_interval,
            state,
            metrics,
        } => {
            let sk: [u8; 32] = if key.exists() {
                hex::decode(read_private(&key)?.trim())
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NetError::Proto("authority key file"))?
            } else {
                let sk = *C::ed_keygen().0;
                write_private(&key, hex::encode(sk).as_bytes())?;
                sk
            };
            let allow = match allowlist {
                Some(p) => Some(
                    std::fs::read_to_string(p)?
                        .lines()
                        .filter_map(|l| {
                            l.split('#')
                                .next()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .and_then(|s| hex::decode(s).ok())
                        })
                        .collect::<HashSet<_>>(),
                ),
                None => None,
            };
            let (h, p) = hostport(&listen)?;
            let a = Authority::new(
                sk,
                AdmissionPolicy {
                    max_per_subnet,
                    allowlist: allow,
                    allow_private_hosts,
                    verify_reachability: !no_verify_reachability,
                    asn_db: match &asn_db {
                        Some(p) => {
                            let db = mosaic_net::sybil::AsnDb::load(p)?;
                            tracing::info!("ASN table {}: {} ranges", p.display(), db.len());
                            Some(Arc::new(db))
                        }
                        None => None,
                    },
                    max_per_asn,
                    max_new_per_hour,
                    probe_interval: Duration::from_secs(probe_interval),
                    state_path: Some(state.unwrap_or_else(|| key.with_extension("state.json"))),
                },
            );
            let l = TcpListener::bind((h.as_str(), p)).await?;
            let p = l.local_addr()?.port();
            println!("[mosaic] authority spec: {}:{}:{}", public_host.unwrap_or(h), p, hex::encode(a.pk));
            if let Some(m) = metrics {
                ops::serve_metrics(&m, MetricsSource::Authority(a.clone())).await?;
            }
            tokio::spawn(a.serve(l));
            shutdown_signal().await;
            tracing::info!("authority stopped");
        }
        Cmd::Node {
            role,
            key,
            listen,
            public_host,
            authority,
            network,
            threshold,
            max_conns,
            max_conns_per_ip,
            idle_timeout,
            client_rate,
            client_rate_per_ip,
            unauthenticated_rate,
            node_rate,
            replay_share,
            mailbox_budget_mb,
            max_clients,
            family,
            loop_rate,
            downstream_rate,
            allow_private,
            upstream_proxy,
            metrics,
        } => {
            let keys = NodeKeys::load_or_create(&key)?;
            let (authorities, threshold, _testnet) = network_auths(&network, &authority, threshold)?;
            let (h, p) = hostport(&listen)?;
            let public_ip = public_ip(public_host.as_deref().unwrap_or(&h), p).await?;
            let nc = NodeConfig {
                role: role.clone(),
                listen_host: h.clone(),
                port: p,
                public_host: public_ip,
                authorities,
                threshold,
                loop_rate,
                downstream_rate,
                family,
                allow_private,
                upstream_proxy: upstream_proxy.as_deref().map(hostport).transpose()?,
                name: role.clone(),
                limits: NodeLimits {
                    max_conns,
                    max_conns_per_ip,
                    idle_timeout: Duration::from_secs(idle_timeout.max(10)),
                    client_frames_per_sec: client_rate,
                    client_frames_per_ip: client_rate_per_ip,
                    unauthenticated_frames_per_sec: unauthenticated_rate,
                    node_packets_per_sec: node_rate,
                    replay_share: replay_share.clamp(0.01, 1.0),
                    mailbox_bytes: mailbox_budget_mb << 20,
                    max_clients,
                    ..NodeLimits::default()
                },
            };
            let n = Node::new(nc, keys)?;
            n.start().await?;
            println!("[mosaic] {role} node {} on {h}:{p}", hex::encode(n.node_id()));
            if let Some(m) = metrics {
                ops::serve_metrics(&m, MetricsSource::Node(n.clone())).await?;
            }
            shutdown_signal().await;
            tracing::info!("node stopped");
        }
        Cmd::Serve { key, target, authority, network, threshold, profile: pr } => {
            let keys = ServiceKeys::load_or_create(&key)?;
            let (authorities, threshold, _testnet) = network_auths(&network, &authority, threshold)?;
            let host = ServiceHost::start(keys, authorities, threshold, profile(&pr), hostport(&target)?).await?;
            println!("[mosaic] service address: http://{}/  ->  {target}", host.address());
            shutdown_signal().await;
        }
        Cmd::Endpoint { key, domain, listen, public_host, ports, backend, well_known_out } => {
            let keys = EndpointKeys::load_or_create(&key)?;
            let mut port_map = HashMap::new();
            for b in &backend {
                let (v, t) = b.split_once('=').ok_or(NetError::Proto("--backend vport=host:port"))?;
                port_map.insert(v.parse().map_err(|_| NetError::Proto("bad virtual port"))?, hostport(t)?);
            }
            let ports: Vec<u16> = ports
                .split(',')
                .map(|p| p.trim().parse().map_err(|_| NetError::Proto("bad port")))
                .collect::<Result<_, _>>()?;
            let ep = EndpointHost::start(keys, &domain, &listen, &public_host, &ports, None, port_map.clone()).await?;
            let doc = ep.well_known();
            if let Some(p) = well_known_out {
                std::fs::write(p, &doc)?;
            }
            println!("[mosaic] endpoint {domain}: entry ports {:?}, backends {port_map:?}", ep.ports);
            println!(
                "[mosaic] Publish this at https://{domain}/.well-known/mosaic.json and send the response header \
                      'Mosaic-Endpoint: /.well-known/mosaic.json'."
            );
            shutdown_signal().await;
        }
        Cmd::Check { target, site, path, well_known } => {
            let (h, p) = hostport(&target)?;
            let site = site.to_lowercase();
            let mut rep = check::Report::default();
            check::check_target(&mut rep, &h);
            let paths = if path.is_empty() { vec!["/".to_string()] } else { path };
            let selfs = vec![site.clone(), h.clone(), "localhost".into()];
            for pth in &paths {
                match check::get(&h, p, &site, pth).await {
                    Ok(r) => check::check_page(&mut rep, pth, &r, &selfs),
                    Err(e) => rep.findings.push(check::Finding {
                        level: check::Level::Fail,
                        rule: "MHS-4.2",
                        msg: format!("{pth}: backend unreachable: {e}"),
                    }),
                }
            }
            if let Some(f) = well_known {
                check::check_well_known(&mut rep, &site, &std::fs::read(f)?);
            }
            rep.print();
            if rep.worst() == check::Level::Fail {
                std::process::exit(1);
            }
        }
        Cmd::Keygen { out } => {
            let k = NodeKeys::load_or_create(&out)?;
            println!("{}", json!({"node_id": hex::encode(k.node_id()), "file": out}));
        }
    }
    Ok(())
}

fn main() {
    let args = match config::expand(std::env::args_os().collect()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("mosaic: {e}");
            std::process::exit(2);
        }
    };
    let cli = Cli::parse_from(args);
    if let Some(v) = std::env::var("MOSAIC_EPOCH_LEN").ok().and_then(|v| v.parse().ok()) {
        mosaic_net::set_epoch_len(v);
    }
    ops::init_logging(cli.verbose, cli.quiet, cli.log_format == "json");
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("mosaic: runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run(cli)) {
        eprintln!("mosaic: error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod threshold_tests {
    use super::threshold_for;

    #[test]
    fn default_threshold_is_a_majority() {
        assert_eq!(threshold_for(None, 1).unwrap(), 1);
        assert_eq!(threshold_for(None, 2).unwrap(), 2);
        assert_eq!(threshold_for(None, 3).unwrap(), 2);
        assert_eq!(threshold_for(None, 5).unwrap(), 3);
        assert_eq!(threshold_for(Some(1), 3).unwrap(), 1, "explicit values are kept (with a warning)");
        assert!(threshold_for(Some(4), 3).is_err() && threshold_for(Some(0), 3).is_err());
    }
}
