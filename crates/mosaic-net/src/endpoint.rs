//! 다중 입구 엔드포인트: 공개 서버가 서로 다른 출구에서 조각을 직접 받아 스스로 합친다. `mosaic/endpoint.py`와 같은 프로토콜.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_core::cells::Cell;
use mosaic_core::crypto as C;
use mosaic_core::directory::{unix_now, EndpointDescriptor};
use mosaic_core::wire as W;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use crate::directory_net::write_private;
use crate::e2e_rx::E2eReceiver;
use crate::exit::{ExitService, Mode};
use crate::link::{self, LinkTx};
use crate::node::ConnTracker;
use crate::NetError;

/// 입구 포트들이 함께 받는 연결 수 (핸드셰이크 중인 것 포함)
pub const MAX_CONNS: usize = 1024;
/// 출발지 묶음(IPv4 주소, IPv6 /64)마다 받는 연결 수. 정상 출구는 입구 포트마다 링크 하나를 연다.
pub const MAX_CONNS_PER_IP: usize = 32;
/// 이 시간 동안 프레임이 없는 링크는 닫는다. 출구는 다음 조각을 보낼 때 다시 연결한다.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// 끝났거나 오래 쉰 E2E 세션을 정리하는 주기
pub const GC_INTERVAL: Duration = Duration::from_secs(60);

/// 파일 형식은 Python `EndpointKeys`와 같다.
pub struct EndpointKeys {
    pub identity_sk: Zeroizing<[u8; 32]>,
    pub identity_pk: [u8; 32],
    pub x25519_sk: Zeroizing<[u8; 32]>,
    pub x25519_pk: [u8; 32],
    pub mlkem_seed: Zeroizing<Vec<u8>>,
    pub mlkem_pk: Vec<u8>,
    pub link_sk: Zeroizing<[u8; 32]>,
    pub link_pk: [u8; 32],
    pub link_mlkem_seed: Zeroizing<Vec<u8>>,
    pub link_mlkem_pk: Vec<u8>,
}

impl EndpointKeys {
    pub fn generate() -> Self {
        let (isk, ipk) = C::ed_keygen();
        let (xsk, xpk) = C::x25519_keygen();
        let (s1, d1) = C::mlkem_keygen();
        let (lsk, lpk) = C::x25519_keygen();
        let (s2, d2) = C::mlkem_keygen();
        Self {
            identity_sk: isk,
            identity_pk: ipk,
            x25519_sk: xsk,
            x25519_pk: xpk,
            mlkem_seed: Zeroizing::new(s1.to_vec()),
            mlkem_pk: C::mlkem_public(&d1),
            link_sk: lsk,
            link_pk: lpk,
            link_mlkem_seed: Zeroizing::new(s2.to_vec()),
            link_mlkem_pk: C::mlkem_public(&d2),
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        W::bundle_fingerprint(&self.link_pk, &self.link_mlkem_pk)
    }

    pub fn load_or_create(path: &Path) -> Result<Self, NetError> {
        if path.exists() {
            let v: Value = serde_json::from_str(&crate::directory_net::read_private(path)?)
                .map_err(|_| NetError::Proto("key file"))?;
            let g = |k: &str| {
                v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).ok_or(NetError::Proto("key field"))
            };
            let a =
                |b: Vec<u8>| -> Result<[u8; 32], NetError> { b.try_into().map_err(|_| NetError::Proto("key length")) };
            return Ok(Self {
                identity_sk: Zeroizing::new(a(g("identity_sk")?)?),
                identity_pk: a(g("identity_pk")?)?,
                x25519_sk: Zeroizing::new(a(g("x25519_sk")?)?),
                x25519_pk: a(g("x25519_pk")?)?,
                mlkem_seed: Zeroizing::new(g("mlkem_seed")?),
                mlkem_pk: g("mlkem_pk")?,
                link_sk: Zeroizing::new(a(g("link_sk")?)?),
                link_pk: a(g("link_pk")?)?,
                link_mlkem_seed: Zeroizing::new(g("link_mlkem_seed")?),
                link_mlkem_pk: g("link_mlkem_pk")?,
            });
        }
        let k = Self::generate();
        let v = json!({
            "identity_sk": hex::encode(*k.identity_sk), "identity_pk": hex::encode(k.identity_pk),
            "x25519_sk": hex::encode(*k.x25519_sk), "x25519_pk": hex::encode(k.x25519_pk),
            "mlkem_seed": hex::encode(&*k.mlkem_seed), "mlkem_pk": hex::encode(&k.mlkem_pk),
            "link_sk": hex::encode(*k.link_sk), "link_pk": hex::encode(k.link_pk),
            "link_mlkem_seed": hex::encode(&*k.link_mlkem_seed), "link_mlkem_pk": hex::encode(&k.link_mlkem_pk),
        });
        write_private(path, v.to_string().as_bytes())?;
        Ok(k)
    }
}

pub struct EndpointHost {
    pub keys: EndpointKeys,
    pub domain: String,
    pub public_host: String,
    pub ports: Vec<u16>,
    pub rx: Arc<Mutex<E2eReceiver>>,
    pub exit: Arc<ExitService>,
    links: Mutex<Vec<Arc<LinkTx>>>,
    rr: AtomicUsize,
    pub entry_stats: Mutex<HashMap<u16, u64>>,
    conns: Arc<ConnTracker>,
    pub conns_refused: AtomicUsize,
}

impl EndpointHost {
    pub async fn start(
        keys: EndpointKeys,
        domain: &str,
        listen_host: &str,
        public_host: &str,
        ports: &[u16],
        default: Option<(String, u16)>,
        port_map: HashMap<u16, (String, u16)>,
    ) -> Result<Arc<Self>, NetError> {
        let rx = Arc::new(Mutex::new(E2eReceiver::new(*keys.x25519_sk, C::mlkem_from_seed(&keys.mlkem_seed)?)));
        let (sink_tx, mut sink_rx) = mpsc::channel::<([u8; 16], Vec<u8>)>(4096);
        let exit = ExitService::new(Mode::Backend { default, port_map }, sink_tx, Some(rx.clone()));
        let mut listeners = vec![];
        let mut bound = vec![];
        for p in ports {
            let l = TcpListener::bind((listen_host, *p)).await?;
            bound.push(l.local_addr()?.port());
            listeners.push(l);
        }
        let link_kem = C::mlkem_from_seed(&keys.link_mlkem_seed)?;
        let host = Arc::new(Self {
            keys,
            domain: domain.to_lowercase(),
            public_host: public_host.to_string(),
            ports: bound.clone(),
            rx,
            exit,
            links: Mutex::new(vec![]),
            rr: AtomicUsize::new(0),
            entry_stats: Mutex::new(bound.iter().map(|p| (*p, 0)).collect()),
            conns: Arc::default(),
            conns_refused: AtomicUsize::new(0),
        });
        let link_kem = Arc::new(link_kem);
        for (l, port) in listeners.into_iter().zip(bound) {
            let (h, kem) = (host.clone(), link_kem.clone());
            tokio::spawn(async move {
                loop {
                    let (stream, addr) = match l.accept().await {
                        Ok(x) => x,
                        Err(_) => {
                            sleep(Duration::from_millis(50)).await; // 파일 기술자 고갈 등: 바쁜 반복을 피한다
                            continue;
                        }
                    };
                    // 연결 상한: 핸드셰이크만 마치고 조용히 붙들고 있는 연결로 자원을 묶지 못하게
                    let Some(guard) = h.conns.acquire(addr.ip(), MAX_CONNS, MAX_CONNS_PER_IP) else {
                        h.conns_refused.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let (h, kem) = (h.clone(), kem.clone());
                    tokio::spawn(async move {
                        let _guard = guard;
                        let Ok((tx, mut rxl)) =
                            link::accept_pinned(stream, &h.keys.link_sk, &kem, &h.keys.link_mlkem_pk).await
                        else {
                            return;
                        };
                        if let Ok(mut ls) = h.links.lock() {
                            ls.push(tx.clone());
                        }
                        while let Ok(Ok((t, body))) = timeout(IDLE_TIMEOUT, rxl.recv()).await {
                            if t != W::F_ENDPOINT_FRAG {
                                continue;
                            }
                            if let Ok(mut s) = h.entry_stats.lock() {
                                *s.entry(port).or_default() += 1;
                            }
                            let msgs = match h.rx.lock() {
                                Ok(mut r) => r.on_fragment_body(&body),
                                Err(_) => continue,
                            };
                            for (conn, pt) in msgs {
                                if let Ok(cell) = Cell::unpack(&pt) {
                                    if cell.session == conn {
                                        h.exit.on_cell(cell);
                                    }
                                }
                            }
                        }
                        tx.mark_closed();
                        if let Ok(mut ls) = h.links.lock() {
                            ls.retain(|l| !Arc::ptr_eq(l, &tx));
                        }
                    });
                }
            });
        }
        // 끝났거나 오래 쉰 E2E 세션을 정리한다 (그렇지 않으면 MAX_SESSIONS에 닿은 뒤 새 연결을 모두 거부한다)
        let weak = Arc::downgrade(&host);
        tokio::spawn(async move {
            loop {
                sleep(GC_INTERVAL).await;
                let Some(h) = weak.upgrade() else { break };
                h.gc();
            }
        });
        // 응답 조각마다 다른 출구 링크로 (라운드로빈)
        let h = host.clone();
        tokio::spawn(async move {
            while let Some((first, pkt)) = sink_rx.recv().await {
                let link = {
                    let Ok(ls) = h.links.lock() else { continue };
                    let live: Vec<Arc<LinkTx>> = ls.iter().filter(|l| !l.is_closed()).cloned().collect();
                    if live.is_empty() {
                        None
                    } else {
                        Some(live[h.rr.fetch_add(1, Ordering::Relaxed) % live.len()].clone())
                    }
                };
                if let Some(l) = link {
                    let mut body = first.to_vec();
                    body.extend_from_slice(&pkt);
                    let _ = l.send(W::F_FORWARD, &body).await;
                }
            }
        });
        Ok(host)
    }

    /// 끝났거나 오래 쉰 E2E 세션 정리. 출구 쪽 세션이 살아 있으면 남긴다.
    pub fn gc(&self) {
        let ex = self.exit.clone();
        if let Ok(mut r) = self.rx.lock() {
            r.gc(&|c| ex.has_session(c));
        }
    }

    pub fn conn_count(&self) -> usize {
        self.conns.total()
    }

    pub fn descriptor(&self) -> EndpointDescriptor {
        let mut d = EndpointDescriptor {
            domain: self.domain.clone(),
            host: self.public_host.clone(),
            ports: self.ports.clone(),
            identity_pk: self.keys.identity_pk.to_vec(),
            x25519_pk: self.keys.x25519_pk.to_vec(),
            mlkem_pk: self.keys.mlkem_pk.clone(),
            link_fp: self.keys.fingerprint().to_vec(),
            published: unix_now(),
            sig: vec![],
        };
        d.sign(&self.keys.identity_sk);
        d
    }

    pub fn well_known(&self) -> String {
        serde_json::to_string_pretty(&self.descriptor().to_json()).unwrap_or_default()
    }
}
