//! 노드 키, 권한 서버(JSON-lines over TCP), 디렉터리 클라이언트. Python 권한 서버·노드와 같은 프로토콜.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mosaic_core::crypto as C;
use mosaic_core::directory::{
    self as D, build_consensus, is_global, sign_document, unix_now, Consensus, Descriptor, ServiceDescriptor,
};
use mosaic_core::json::canonical;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::{epoch_len, NetError};

pub const MAX_DOC: usize = 64 * 1024 * 1024;

/// 노드 장기 키. 파일 형식은 Python `NodeKeys`와 같다 (hex JSON).
pub struct NodeKeys {
    pub identity_sk: Zeroizing<[u8; 32]>,
    pub identity_pk: [u8; 32],
    pub sphinx_sk: Zeroizing<[u8; 32]>,
    pub sphinx_pk: [u8; 32],
    pub link_sk: Zeroizing<[u8; 32]>,
    pub link_pk: [u8; 32],
    pub mlkem_seed: Zeroizing<Vec<u8>>,
    pub mlkem_pk: Vec<u8>,
}

impl NodeKeys {
    pub fn generate() -> Self {
        let (isk, ipk) = C::ed_keygen();
        let (ssk, spk) = C::x25519_keygen();
        let (lsk, lpk) = C::x25519_keygen();
        let (seed, dk) = C::mlkem_keygen();
        Self {
            identity_sk: isk,
            identity_pk: ipk,
            sphinx_sk: ssk,
            sphinx_pk: spk,
            link_sk: lsk,
            link_pk: lpk,
            mlkem_seed: Zeroizing::new(seed.to_vec()),
            mlkem_pk: C::mlkem_public(&dk),
        }
    }

    pub fn node_id(&self) -> [u8; 16] {
        D::node_id_of(&self.identity_pk)
    }

    pub fn link_kem(&self) -> Result<C::DecapKey, NetError> {
        Ok(C::mlkem_from_seed(&self.mlkem_seed)?)
    }

    pub fn load_or_create(path: &Path) -> Result<Self, NetError> {
        if path.exists() {
            let v: Value =
                serde_json::from_str(&std::fs::read_to_string(path)?).map_err(|_| NetError::Proto("key file"))?;
            let g = |k: &str| {
                v.get(k)
                    .and_then(Value::as_str)
                    .and_then(|s| hex::decode(s).ok())
                    .ok_or(NetError::Proto("key file field"))
            };
            let a32 =
                |b: Vec<u8>| -> Result<[u8; 32], NetError> { b.try_into().map_err(|_| NetError::Proto("key length")) };
            return Ok(Self {
                identity_sk: Zeroizing::new(a32(g("identity_sk")?)?),
                identity_pk: a32(g("identity_pk")?)?,
                sphinx_sk: Zeroizing::new(a32(g("sphinx_sk")?)?),
                sphinx_pk: a32(g("sphinx_pk")?)?,
                link_sk: Zeroizing::new(a32(g("link_sk")?)?),
                link_pk: a32(g("link_pk")?)?,
                mlkem_seed: Zeroizing::new(g("mlkem_seed")?),
                mlkem_pk: g("mlkem_pk")?,
            });
        }
        let k = Self::generate();
        let v = json!({
            "identity_sk": hex::encode(*k.identity_sk), "identity_pk": hex::encode(k.identity_pk),
            "sphinx_sk": hex::encode(*k.sphinx_sk), "sphinx_pk": hex::encode(k.sphinx_pk),
            "link_sk": hex::encode(*k.link_sk), "link_pk": hex::encode(k.link_pk),
            "mlkem_seed": hex::encode(&*k.mlkem_seed), "mlkem_pk": hex::encode(&k.mlkem_pk),
        });
        write_private(path, v.to_string().as_bytes())?;
        Ok(k)
    }
}

/// 0600 권한으로 비밀키 파일을 쓴다.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), NetError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct AuthoritySpec {
    pub host: String,
    pub port: u16,
    pub pk: Vec<u8>,
}

impl AuthoritySpec {
    /// "host:port:pubkeyhex"
    pub fn parse(s: &str) -> Result<Self, NetError> {
        let mut it = s.rsplitn(3, ':');
        let pk = it.next().and_then(|x| hex::decode(x).ok()).ok_or(NetError::Proto("authority pk"))?;
        let port = it.next().and_then(|x| x.parse().ok()).ok_or(NetError::Proto("authority port"))?;
        let host = it.next().ok_or(NetError::Proto("authority host"))?.to_string();
        Ok(Self { host, port, pk })
    }
}

pub async fn request(host: &str, port: u16, req: &Value) -> Result<Value, NetError> {
    let stream =
        timeout(Duration::from_secs(10), TcpStream::connect((host, port))).await.map_err(|_| NetError::Timeout)??;
    let (r, mut w) = stream.into_split();
    let mut line = canonical(req);
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    let fut = async {
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
                buf.extend_from_slice(&chunk[..pos]);
                break;
            }
            let n = chunk.len();
            buf.extend_from_slice(chunk);
            reader.consume(n);
            if buf.len() > MAX_DOC {
                return Err(NetError::Proto("document too large"));
            }
        }
        Ok::<(), NetError>(())
    };
    timeout(Duration::from_secs(30), fut).await.map_err(|_| NetError::Timeout)??;
    serde_json::from_slice(&buf).map_err(|_| NetError::Proto("bad json"))
}

pub async fn register(auths: &[AuthoritySpec], desc: &Descriptor) -> usize {
    let mut ok = 0;
    for a in auths {
        if let Ok(r) = request(&a.host, a.port, &json!({"op": "register", "descriptor": desc.to_json()})).await {
            ok += usize::from(r.get("ok").and_then(Value::as_bool).unwrap_or(false));
        }
    }
    ok
}

pub async fn publish_service(auths: &[AuthoritySpec], desc: &ServiceDescriptor) -> usize {
    let mut ok = 0;
    for a in auths {
        if let Ok(r) = request(&a.host, a.port, &json!({"op": "publish_service", "descriptor": desc.to_json()})).await {
            ok += usize::from(r.get("ok").and_then(Value::as_bool).unwrap_or(false));
        }
    }
    ok
}

pub async fn fetch_consensus(auths: &[AuthoritySpec], threshold: usize) -> Result<Consensus, NetError> {
    let mut docs = Vec::new();
    for a in auths {
        match request(&a.host, a.port, &json!({"op": "consensus"})).await {
            Ok(d) => docs.push(d),
            Err(e) => tracing::warn!("consensus fetch from {}:{} failed: {e}", a.host, a.port),
        }
    }
    let pks: Vec<Vec<u8>> = auths.iter().map(|a| a.pk.clone()).collect();
    Ok(build_consensus(&docs, &pks, threshold)?)
}

// ---------------------------------------------------------------- 권한 서버
fn subnet(host: &str) -> Option<String> {
    let ip: IpAddr = host.parse().ok()?;
    if !is_global(&ip) {
        return None;
    }
    Some(match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    })
}

#[derive(Default)]
struct AuthState {
    /// 노드별 최신 기술자 (등록 상한 판정용)
    descs: HashMap<[u8; 16], Descriptor>,
    /// 노드별 등록 이력 (등록 시각, 기술자). 주기 문서는 "주기 시작 전 마지막 등록"으로 만든다.
    history: HashMap<[u8; 16], Vec<(u64, Descriptor)>>,
    /// 주기별 노드 목록 캐시 (주기 시작, JSON 목록)
    snap: Option<(u64, Vec<Value>)>,
    services: HashMap<String, ServiceDescriptor>,
}

impl AuthState {
    fn add(&mut self, d: Descriptor, at: u64) {
        let h = self.history.entry(d.node_id).or_default();
        h.push((at, d.clone()));
        h.sort_by_key(|x| x.0);
        if h.len() > 4 {
            h.drain(..h.len() - 4); // 주기 경계 앞뒤를 덮을 만큼만 남긴다
        }
        self.descs.insert(d.node_id, d);
        self.snap = None;
    }

    /// 주기 start의 노드 목록: 노드마다 start 전에 등록된 마지막 기술자. 언제 계산해도 같은 결과다.
    fn snapshot(&mut self, start: u64) -> Vec<Value> {
        if let Some((s, v)) = &self.snap {
            if *s == start {
                return v.clone();
            }
        }
        let mut ids: Vec<&[u8; 16]> = self.history.keys().collect();
        ids.sort();
        let out: Vec<Value> = ids
            .into_iter()
            .filter_map(|id| self.history[id].iter().rev().find(|(t, _)| *t < start).map(|(_, d)| d))
            .filter(|d| start.saturating_sub(d.published) < D::DESCRIPTOR_TTL)
            .map(Descriptor::to_json)
            .collect();
        self.snap = Some((start, out.clone()));
        out
    }
}

pub struct Authority {
    sk: Zeroizing<[u8; 32]>,
    pub pk: [u8; 32],
    max_per_subnet: usize,
    allowlist: Option<HashSet<Vec<u8>>>,
    state: Mutex<AuthState>,
}

impl Authority {
    pub fn new(sk: [u8; 32], max_per_subnet: usize, allowlist: Option<HashSet<Vec<u8>>>) -> Arc<Self> {
        let pk = C::ed_public(&sk);
        Arc::new(Self {
            sk: Zeroizing::new(sk),
            pk,
            max_per_subnet,
            allowlist,
            state: Mutex::new(AuthState::default()),
        })
    }

    fn admit(&self, st: &AuthState, d: &Descriptor) -> bool {
        if let Some(a) = &self.allowlist {
            if !a.contains(&d.identity_pk) {
                return false;
            }
        }
        let Some(net) = subnet(&d.host) else { return true };
        if self.max_per_subnet == 0 {
            return true;
        }
        st.descs.values().filter(|x| x.node_id != d.node_id && subnet(&x.host).as_deref() == Some(net.as_str())).count()
            < self.max_per_subnet
    }

    fn handle(&self, req: &Value) -> Value {
        let now = unix_now();
        let fresh = |p: u64| now.abs_diff(p) < 600;
        match req.get("op").and_then(Value::as_str) {
            Some("register") => {
                let Ok(d) = Descriptor::from_json(&req["descriptor"]) else { return json!({"ok": false}) };
                let Ok(mut st) = self.state.lock() else { return json!({"ok": false}) };
                let ok = d.verify() && fresh(d.published) && self.admit(&st, &d);
                if ok && st.descs.get(&d.node_id).is_none_or(|o| o.published <= d.published) {
                    st.add(d, now);
                }
                json!({"ok": ok})
            }
            Some("publish_service") => {
                let Ok(d) = ServiceDescriptor::from_json(&req["descriptor"]) else { return json!({"ok": false}) };
                let Ok(mut st) = self.state.lock() else { return json!({"ok": false}) };
                let ok = d.verify() && fresh(d.published) && st.services.len() < 100_000;
                if ok && st.services.get(&d.address).is_none_or(|o| o.published <= d.published) {
                    st.services.insert(d.address.clone(), d);
                }
                json!({"ok": ok})
            }
            Some("consensus") => self.signed_document(),
            _ => json!({"ok": false}),
        }
    }

    /// (등록된 노드 수, 게시된 서비스 수). 운영 지표용.
    pub fn counts(&self) -> (usize, usize) {
        self.state.lock().map(|st| (st.descs.len(), st.services.len())).unwrap_or((0, 0))
    }

    /// 검증을 마친 기술자를 등록 시각 at으로 넣는다 (테스트와 상호운용 벡터용).
    pub fn add_descriptor(&self, d: Descriptor, at: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.add(d, at);
        }
    }

    pub fn signed_document(&self) -> Value {
        let now = unix_now();
        let start = crate::period_start();
        let Ok(mut st) = self.state.lock() else { return json!({}) };
        let descs = st.snapshot(start);
        let mut svcs: Vec<&ServiceDescriptor> =
            st.services.values().filter(|d| now.saturating_sub(d.published) < 3600).collect();
        svcs.sort_by(|a, b| a.address.cmp(&b.address));
        let doc = json!({
            "epoch": now / epoch_len(),
            "valid_after": start,
            "descriptors": descs,
            "services": svcs.iter().map(|d| d.to_json()).collect::<Vec<_>>(),
        });
        sign_document(&self.sk, &doc)
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let me = self.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r).take(1 << 16); // 요청 한 줄 64KB 상한
                let mut line = String::new();
                if timeout(Duration::from_secs(10), reader.read_line(&mut line)).await.is_err() {
                    return;
                }
                let resp = match serde_json::from_str::<Value>(&line) {
                    Ok(req) => me.handle(&req),
                    Err(_) => json!({"ok": false}),
                };
                let mut out = canonical(&resp);
                out.push(b'\n');
                let _ = w.write_all(&out).await;
            });
        }
    }
}

use tokio::io::AsyncReadExt as _;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn desc(port: u16, keys: &NodeKeys) -> Descriptor {
        let mut d = Descriptor {
            node_id: keys.node_id(),
            role: "mix".into(),
            host: "127.0.0.1".into(),
            port,
            identity_pk: keys.identity_pk.to_vec(),
            sphinx_pk: keys.sphinx_pk.to_vec(),
            link_pk: keys.link_pk.to_vec(),
            mlkem_pk: keys.mlkem_pk.clone(),
            published: unix_now(),
            exit_policy: json!({}),
            sig: vec![],
            layer: -1,
            sphinx_epochs: Default::default(),
            family: String::new(),
        };
        d.sign(&keys.identity_sk);
        d
    }

    /// 같은 주기 안에서는 언제 받아도 같은 노드 목록. 주기 중간의 합류·재등록은 다음 주기부터 보인다.
    #[test]
    fn period_snapshot_is_fixed() {
        let a = Authority::new(*C::ed_keygen().0, 0, None);
        let start = crate::period_start();
        let k1 = NodeKeys::generate();
        a.add_descriptor(desc(1, &k1), start.saturating_sub(10));
        let d1 = a.signed_document();
        assert_eq!(d1["doc"]["valid_after"].as_u64(), Some(start));
        let k2 = NodeKeys::generate();
        a.add_descriptor(desc(2, &k2), start + 1); // 주기 중간 합류
        a.add_descriptor(desc(3, &k1), start + 1); // 주기 중간 재등록 (다른 내용)
        let d2 = a.signed_document();
        if crate::period_start() == start {
            assert_eq!(d1["doc"]["descriptors"], d2["doc"]["descriptors"]);
            assert_eq!(d2["doc"]["descriptors"].as_array().unwrap().len(), 1);
            assert_eq!(d2["doc"]["descriptors"][0]["port"].as_u64(), Some(1));
        }
    }
}
