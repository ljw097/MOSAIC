//! `mosaic-rs`: Rust 구현 MOSAIC 노드/권한 서버/클라이언트/서비스/엔드포인트. 플래그는 Python `mosaic` CLI와 호환된다.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

mod check;

use clap::{Parser, Subcommand};
use mosaic_browser::server::BrowserServer;
use mosaic_core::crypto as C;
use mosaic_net::client::{profile, Client};
use mosaic_net::directory_net::{write_private, Authority, AuthoritySpec, NodeKeys};
use mosaic_net::endpoint::{EndpointHost, EndpointKeys};
use mosaic_net::node::{Node, NodeConfig};
use mosaic_net::service::{ServiceHost, ServiceKeys};
use mosaic_net::{socks, testnet, NetError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "mosaic-rs", version, about = "MOSAIC anonymity network (Rust implementation)")]
struct Cli {
    #[arg(short, long)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate node keys
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Run a directory authority
    Authority {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "0.0.0.0:7000")]
        listen: String,
        #[arg(long)]
        public_host: Option<String>,
        #[arg(long, default_value_t = 2)]
        max_per_subnet: usize,
        #[arg(long)]
        allowlist: Option<PathBuf>,
    },
    /// Run a gateway / mix / exit node
    Node {
        #[arg(long, value_parser = ["gateway", "mix", "exit"])]
        role: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "0.0.0.0:7100")]
        listen: String,
        #[arg(long)]
        public_host: Option<String>,
        #[arg(long, required = true)]
        authority: Vec<String>,
        #[arg(long, default_value_t = 1)]
        threshold: usize,
        #[arg(long, default_value = "")]
        family: String,
        #[arg(long, default_value_t = 1.0)]
        loop_rate: f64,
        #[arg(long, default_value_t = 30.0)]
        downstream_rate: f64,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        upstream_proxy: Option<String>,
    },
    /// Run a client with a local SOCKS5 proxy
    Client {
        #[arg(long, required = true)]
        authority: Vec<String>,
        #[arg(long, default_value_t = 1)]
        threshold: usize,
        #[arg(long, default_value = "interactive", value_parser = ["interactive", "balanced", "paranoid"])]
        profile: String,
        #[arg(long, default_value_t = 9050)]
        socks: u16,
        #[arg(long)]
        endpoint_file: Vec<PathBuf>,
        #[arg(long, default_value_t = 8118)]
        browser_port: u16,
        #[arg(long = "no-browser", action = clap::ArgAction::SetFalse)]
        browser: bool,
        #[arg(long, default_value = "en", value_parser = ["en", "ko"])]
        lang: String,
    },
    /// Publish a local server as a .mosaic native service (no exit, end-to-end)
    Serve {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long, required = true)]
        authority: Vec<String>,
        #[arg(long, default_value_t = 1)]
        threshold: usize,
        #[arg(long, default_value = "interactive", value_parser = ["interactive", "balanced", "paranoid"])]
        profile: String,
    },
    /// Run a public server as a multi-entry endpoint
    Endpoint {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value = "0.0.0.0")]
        listen: String,
        #[arg(long)]
        public_host: String,
        #[arg(long, default_value = "7001,7002,7003")]
        ports: String,
        #[arg(long, required = true)]
        backend: Vec<String>,
        #[arg(long)]
        well_known_out: Option<PathBuf>,
    },
    /// Check a site against the MOSAIC Hosting Standard (MHS-1, docs/HOSTING_STANDARD.md)
    Check {
        /// Backend to inspect directly, host:port (e.g. 127.0.0.1:8080)
        #[arg(long)]
        target: String,
        /// The site's public name: its .mosaic address or endpoint domain (used as Host and as "self")
        #[arg(long)]
        site: String,
        /// Paths to inspect (repeat). Default: /
        #[arg(long)]
        path: Vec<String>,
        /// Endpoint well-known document to verify (the file served at /.well-known/mosaic.json)
        #[arg(long)]
        well_known: Option<PathBuf>,
    },
    /// Local testnet + demo service + demo endpoint + client SOCKS5
    Testnet {
        #[arg(long, default_value_t = 17000)]
        base_port: u16,
        #[arg(long, default_value_t = 3)]
        gateways: usize,
        #[arg(long, default_value_t = 5)]
        mixes: usize,
        #[arg(long, default_value_t = 5)]
        exits: usize,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        upstream_proxy: Option<String>,
        #[arg(long, default_value_t = 9050)]
        socks: u16,
        #[arg(long, default_value_t = 8118)]
        browser_port: u16,
        #[arg(long = "no-browser", action = clap::ArgAction::SetFalse)]
        browser: bool,
        #[arg(long, default_value = "en", value_parser = ["en", "ko"])]
        lang: String,
    },
}

/// SOCKS5 + (선택) 브라우저 서버를 띄운다. 브라우저 서버는 로컬 SOCKS를 거쳐 믹스넷에 나간다.
async fn client_stack(c: Arc<Client>, socks_port: u16, browser: bool, browser_port: u16, lang: &str) -> Result<(), NetError> {
    let l = TcpListener::bind(("127.0.0.1", socks_port)).await?;
    let sp = l.local_addr()?.port();
    println!("[mosaic] SOCKS5 (socks5h) on 127.0.0.1:{sp}");
    tokio::spawn(socks::serve(c.clone(), l));
    if browser {
        let bl = TcpListener::bind(("127.0.0.1", browser_port)).await?;
        let port = bl.local_addr()?.port();
        let b = BrowserServer::new(("127.0.0.1".into(), sp), "127.0.0.1", port, Some(c), lang);
        println!("[mosaic] browser: {}", b.url());
        tokio::spawn(b.serve(bl));
    }
    Ok(())
}

fn hostport(s: &str) -> Result<(String, u16), NetError> {
    let (h, p) = s.rsplit_once(':').ok_or(NetError::Proto("expected host:port"))?;
    let p = p.parse().map_err(|_| NetError::Proto("bad port"))?;
    Ok((h.trim_matches(['[', ']']).to_string(), p))
}

fn auths(v: &[String]) -> Result<Vec<AuthoritySpec>, NetError> {
    v.iter().map(|s| AuthoritySpec::parse(s)).collect()
}

async fn forever() {
    let _ = tokio::signal::ctrl_c().await;
}

/// 데모 웹 서버 (테스트망 전용). 바이트 그대로의 작은 HTML 페이지를 돌려준다.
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
                    <body style='font:16px system-ui;max-width:640px;margin:40px auto'><h1>{title}</h1><p>{lead}</p>\
                    <p>Served by the Rust implementation (mosaic-rs).</p></body></html>");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\
                    Content-Length: {}\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Ok(("127.0.0.1".into(), port))
}

async fn run(cli: Cli) -> Result<(), NetError> {
    match cli.cmd {
        Cmd::Keygen { out } => {
            let k = NodeKeys::load_or_create(&out)?;
            println!("{}", serde_json::json!({"node_id": hex::encode(k.node_id()), "file": out}));
        }
        Cmd::Authority { key, listen, public_host, max_per_subnet, allowlist } => {
            let sk: [u8; 32] = if key.exists() {
                hex::decode(std::fs::read_to_string(&key)?.trim()).ok().and_then(|b| b.try_into().ok())
                    .ok_or(NetError::Proto("authority key file"))?
            } else {
                let sk = *C::ed_keygen().0;
                write_private(&key, hex::encode(sk).as_bytes())?;
                sk
            };
            let allow = match allowlist {
                Some(p) => Some(std::fs::read_to_string(p)?.lines()
                    .filter_map(|l| l.split('#').next().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| hex::decode(s).ok()))
                    .collect::<HashSet<_>>()),
                None => None,
            };
            let (h, p) = hostport(&listen)?;
            let a = Authority::new(sk, max_per_subnet, allow);
            let l = TcpListener::bind((h.as_str(), p)).await?;
            let p = l.local_addr()?.port();
            println!("[mosaic] authority spec: {}:{}:{}", public_host.unwrap_or(h), p, hex::encode(a.pk));
            tokio::spawn(a.serve(l));
            forever().await;
        }
        Cmd::Node { role, key, listen, public_host, authority, threshold, family, loop_rate, downstream_rate,
                    allow_private, upstream_proxy } => {
            let keys = NodeKeys::load_or_create(&key)?;
            let (h, p) = hostport(&listen)?;
            let nc = NodeConfig {
                role: role.clone(), listen_host: h.clone(), port: p, public_host: public_host.unwrap_or_else(|| h.clone()),
                authorities: auths(&authority)?, threshold, loop_rate, downstream_rate, family, allow_private,
                upstream_proxy: upstream_proxy.as_deref().map(hostport).transpose()?, name: role.clone(),
            };
            let n = Node::new(nc, keys)?;
            n.start().await?;
            println!("[mosaic] {role} node {} on {h}:{p}", hex::encode(n.node_id()));
            forever().await;
        }
        Cmd::Client { authority, threshold, profile: pr, socks: sp, endpoint_file, browser_port, browser, lang } => {
            let c = Client::start(auths(&authority)?, threshold, profile(&pr)).await?;
            for f in endpoint_file {
                let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f)?).map_err(|_| NetError::Proto("endpoint file"))?;
                c.add_endpoint(mosaic_core::directory::EndpointDescriptor::from_json(&v)?);
            }
            client_stack(c, sp, browser, browser_port, &lang).await?;
            forever().await;
        }
        Cmd::Serve { key, target, authority, threshold, profile: pr } => {
            let keys = ServiceKeys::load_or_create(&key)?;
            let host = ServiceHost::start(keys, auths(&authority)?, threshold, profile(&pr), hostport(&target)?).await?;
            println!("[mosaic] service address: http://{}/  ->  {target}", host.address());
            forever().await;
        }
        Cmd::Endpoint { key, domain, listen, public_host, ports, backend, well_known_out } => {
            let keys = EndpointKeys::load_or_create(&key)?;
            let mut port_map = HashMap::new();
            for b in &backend {
                let (v, t) = b.split_once('=').ok_or(NetError::Proto("--backend vport=host:port"))?;
                port_map.insert(v.parse().map_err(|_| NetError::Proto("bad virtual port"))?, hostport(t)?);
            }
            let ports: Vec<u16> = ports.split(',').map(|p| p.trim().parse().map_err(|_| NetError::Proto("bad port")))
                .collect::<Result<_, _>>()?;
            let ep = EndpointHost::start(keys, &domain, &listen, &public_host, &ports, None, port_map.clone()).await?;
            let doc = ep.well_known();
            if let Some(p) = well_known_out {
                std::fs::write(p, &doc)?;
            }
            println!("[mosaic] endpoint {domain}: entry ports {:?}, backends {port_map:?}", ep.ports);
            println!("[mosaic] Publish this at https://{domain}/.well-known/mosaic.json and send the response header \
                      'Mosaic-Endpoint: /.well-known/mosaic.json'.");
            forever().await;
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
                    Err(e) => rep.findings.push(check::Finding { level: check::Level::Fail, rule: "MHS-4.2", msg: format!("{pth}: backend unreachable: {e}") }),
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
        Cmd::Testnet { base_port, gateways, mixes, exits, allow_private, upstream_proxy, socks: sp, browser_port, browser, lang } => {
            if std::env::var("MOSAIC_CONSENSUS_PERIOD").is_err() {
                mosaic_net::set_consensus_period(2); // 로컬 테스트망은 몇 초 안에 수렴하도록 짧은 합의 주기
            }
            let tn = testnet::start(testnet::TestnetConfig {
                base_port, gateways, mixes_per_layer: mixes, exits, allow_private,
                upstream_proxy: upstream_proxy.as_deref().map(hostport).transpose()?, ..Default::default()
            }).await?;
            println!("[mosaic] testnet ready. Authorities:");
            for a in &tn.authorities {
                println!("    --authority {}:{}:{}", a.host, a.port, hex::encode(&a.pk));
            }
            let svc_target = demo_web("◇ Communication without an exit", "This page came from a .mosaic native service.").await?;
            let svc = ServiceHost::start(ServiceKeys::generate(), tn.authorities.clone(), tn.threshold, profile("interactive"), svc_target).await?;
            println!("[mosaic] demo .mosaic service: http://{}/", svc.address());
            let ep_target = demo_web("◇ Multi-entry endpoint", "Your request reached this server through several exits.").await?;
            let ep = EndpointHost::start(EndpointKeys::generate(), "demo-shop.example", "127.0.0.1", "127.0.0.1", &[0, 0, 0],
                                         Some(ep_target), HashMap::new()).await?;
            let c = Client::start(tn.authorities.clone(), tn.threshold, profile("interactive")).await?;
            c.add_endpoint(ep.descriptor());
            println!("[mosaic] demo multi-entry endpoint: http://{}/  (entry ports {:?})", ep.domain, ep.ports);
            client_stack(c, sp, browser, browser_port, &lang).await?;
            let _keep = (tn, svc, ep);
            forever().await;
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Some(v) = std::env::var("MOSAIC_EPOCH_LEN").ok().and_then(|v| v.parse().ok()) {
        mosaic_net::set_epoch_len(v);
    }
    tracing_subscriber::fmt().with_max_level(if cli.verbose { tracing::Level::DEBUG } else { tracing::Level::INFO })
        .with_writer(std::io::stderr).init();
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run(cli)) {
        eprintln!("[mosaic] error: {e}");
        std::process::exit(1);
    }
}
