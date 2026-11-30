//! 로컬 테스트망: 권한 서버, 게이트웨이, 3계층 믹스, 출구를 한 프로세스에 띄운다.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mosaic_core::crypto as C;
use tokio::net::TcpListener;
use tokio::time::sleep;

use crate::directory_net::{AdmissionPolicy, Authority, AuthoritySpec, NodeKeys};
use crate::node::{Node, NodeConfig, NodeLimits};
use crate::NetError;

pub struct Testnet {
    pub authorities: Vec<AuthoritySpec>,
    pub nodes: Vec<Arc<Node>>,
    pub threshold: usize,
}

pub struct TestnetConfig {
    pub base_port: u16,
    pub n_authorities: usize,
    pub threshold: usize,
    pub gateways: usize,
    pub mixes_per_layer: usize,
    pub exits: usize,
    pub allow_private: bool,
    pub upstream_proxy: Option<(String, u16)>,
    pub loop_rate: f64,
    pub downstream_rate: f64,
}

impl Default for TestnetConfig {
    fn default() -> Self {
        Self {
            base_port: 17000,
            n_authorities: 3,
            threshold: 2,
            gateways: 3,
            mixes_per_layer: 5,
            exits: 5,
            allow_private: false,
            upstream_proxy: None,
            loop_rate: 1.0,
            downstream_rate: 50.0,
        }
    }
}

pub async fn start(cfg: TestnetConfig) -> Result<Testnet, NetError> {
    let host = "127.0.0.1";
    let mut port = cfg.base_port;
    let mut auths = vec![];
    for _ in 0..cfg.n_authorities {
        // 시험망은 루프백 주소이므로 사설 주소를 받는다. 도달성 확인은 실제 망처럼 한다.
        let a = Authority::new(
            *C::ed_keygen().0,
            AdmissionPolicy {
                allow_private_hosts: true,
                max_new_per_hour: 0,
                probe_interval: Duration::ZERO,
                ..AdmissionPolicy::default()
            },
        );
        let l = TcpListener::bind((host, port)).await?;
        auths.push(AuthoritySpec { host: host.into(), port, pk: a.pk.to_vec() });
        tokio::spawn(a.serve(l));
        port += 1;
    }
    let roles: Vec<&str> = std::iter::repeat_n("gateway", cfg.gateways)
        .chain(std::iter::repeat_n("mix", 3 * cfg.mixes_per_layer))
        .chain(std::iter::repeat_n("exit", cfg.exits))
        .collect();
    let mut nodes = vec![];
    for (i, role) in roles.iter().enumerate() {
        let nc = NodeConfig {
            role: (*role).into(),
            listen_host: host.into(),
            port,
            public_host: host.into(),
            authorities: auths.clone(),
            threshold: cfg.threshold,
            loop_rate: cfg.loop_rate,
            downstream_rate: cfg.downstream_rate,
            family: String::new(),
            allow_private: cfg.allow_private,
            upstream_proxy: cfg.upstream_proxy.clone(),
            name: format!("{role}{i}"),
            // 모든 노드와 클라이언트가 같은 루프백 IP를 쓴다
            limits: NodeLimits { max_conns_per_ip: 4096, ..NodeLimits::default() },
        };
        let n = Node::new(nc, NodeKeys::generate())?;
        n.start().await?;
        nodes.push(n);
        port += 1;
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for n in &nodes {
            n.refresh().await;
        }
        if nodes.iter().all(|n| n.consensus().is_some_and(|c| c.usable() && c.nodes.len() == nodes.len())) {
            break;
        }
        if Instant::now() > deadline {
            return Err(NetError::Other("testnet did not converge".into()));
        }
        sleep(Duration::from_millis(300)).await;
    }
    Ok(Testnet { authorities: auths, nodes, threshold: cfg.threshold })
}
