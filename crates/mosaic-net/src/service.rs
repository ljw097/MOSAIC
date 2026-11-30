//! .mosaic 네이티브 서비스 호스트 (출구 없음, E2E 하이브리드 래칫). `mosaic/service.py`와 같은 프로토콜.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_core::cells::Cell;
use mosaic_core::crypto as C;
use mosaic_core::directory::{unix_now, ServiceDescriptor};
use mosaic_core::e2e::service_address;
use mosaic_core::sphinx as S;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::client::{Client, Profile};
use crate::directory_net::{publish_service, write_private, AuthoritySpec};
use crate::e2e_rx::E2eReceiver;
use crate::exit::{ExitService, Mode};
use crate::NetError;

/// 서비스 장기 키. 파일 형식은 Python `ServiceKeys`와 같다.
pub struct ServiceKeys {
    pub identity_sk: Zeroizing<[u8; 32]>,
    pub identity_pk: [u8; 32],
    pub x25519_sk: Zeroizing<[u8; 32]>,
    pub x25519_pk: [u8; 32],
    pub mlkem_seed: Zeroizing<Vec<u8>>,
    pub mlkem_pk: Vec<u8>,
}

impl ServiceKeys {
    pub fn generate() -> Self {
        let (isk, ipk) = C::ed_keygen();
        let (xsk, xpk) = C::x25519_keygen();
        let (seed, dk) = C::mlkem_keygen();
        Self {
            identity_sk: isk,
            identity_pk: ipk,
            x25519_sk: xsk,
            x25519_pk: xpk,
            mlkem_seed: Zeroizing::new(seed.to_vec()),
            mlkem_pk: C::mlkem_public(&dk),
        }
    }

    pub fn address(&self) -> String {
        service_address(&self.identity_pk)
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
            });
        }
        let k = Self::generate();
        let v = json!({"identity_sk": hex::encode(*k.identity_sk), "identity_pk": hex::encode(k.identity_pk),
            "x25519_sk": hex::encode(*k.x25519_sk), "x25519_pk": hex::encode(k.x25519_pk),
            "mlkem_seed": hex::encode(&*k.mlkem_seed), "mlkem_pk": hex::encode(&k.mlkem_pk)});
        write_private(path, v.to_string().as_bytes())?;
        Ok(k)
    }
}

pub struct ServiceHost {
    pub keys: ServiceKeys,
    pub client: Arc<Client>,
    pub rx: Arc<Mutex<E2eReceiver>>,
    pub exit: Arc<ExitService>,
    authorities: Vec<AuthoritySpec>,
}

impl ServiceHost {
    pub async fn start(
        keys: ServiceKeys,
        authorities: Vec<AuthoritySpec>,
        threshold: usize,
        prof: Profile,
        target: (String, u16),
    ) -> Result<Arc<Self>, NetError> {
        let client = Client::start(authorities.clone(), threshold, prof).await?;
        let rx = Arc::new(Mutex::new(E2eReceiver::new(*keys.x25519_sk, C::mlkem_from_seed(&keys.mlkem_seed)?)));
        let (sink_tx, mut sink_rx) = mpsc::channel::<([u8; 16], Vec<u8>)>(4096);
        let exit = ExitService::new(
            Mode::Backend { default: Some(target), port_map: Default::default() },
            sink_tx,
            Some(rx.clone()),
        );
        let host = Arc::new(Self { keys, client: client.clone(), rx, exit, authorities });
        // 응답 SURB 패킷 → 자기 게이트웨이 링크 (믹스가 서비스 IP를 알 수 없다)
        let c = client.clone();
        tokio::spawn(async move {
            while let Some((first, pkt)) = sink_rx.recv().await {
                c.enqueue_forward(first, pkt).await;
            }
        });
        // 정방향 조각 수신
        let (ftx, mut frx) = mpsc::channel::<Vec<u8>>(4096);
        if let Ok(mut g) = client.forward_tx.lock() {
            *g = Some(ftx);
        }
        let h = host.clone();
        tokio::spawn(async move {
            while let Some(payload) = frx.recv().await {
                let Ok(body) = S::check_integrity(&payload) else { continue };
                let msgs = match h.rx.lock() {
                    Ok(mut r) => r.on_fragment_body(body),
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
        });
        if publish_service(&host.authorities, &host.descriptor()).await == 0 {
            return Err(NetError::Other("no authority accepted the service descriptor".into()));
        }
        let h = host.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(300)).await;
                publish_service(&h.authorities, &h.descriptor()).await;
                let ex = h.exit.clone();
                if let Ok(mut r) = h.rx.lock() {
                    r.gc(&|c| ex.has_session(c));
                }
            }
        });
        Ok(host)
    }

    pub fn address(&self) -> String {
        self.keys.address()
    }

    pub fn descriptor(&self) -> ServiceDescriptor {
        let mut d = ServiceDescriptor {
            address: self.address(),
            identity_pk: self.keys.identity_pk.to_vec(),
            x25519_pk: self.keys.x25519_pk.to_vec(),
            mlkem_pk: self.keys.mlkem_pk.clone(),
            intros: self.client.lanes.iter().map(|l| (l.gateway.node_id, l.mailbox)).collect(),
            published: unix_now(),
            sig: vec![],
        };
        d.sign(&self.keys.identity_sk);
        d
    }
}
