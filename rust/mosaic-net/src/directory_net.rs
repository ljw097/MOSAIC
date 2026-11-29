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
            let v: Value = serde_json::from_str(&std::fs::read_to_string(path)?).map_err(|_| NetError::Proto("key file"))?;
            let g = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).ok_or(NetError::Proto("key file field"));
            let a32 = |b: Vec<u8>| -> Result<[u8; 32], NetError> { b.try_into().map_err(|_| NetError::Proto("key length")) };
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
    let stream = timeout(Duration::from_secs(10), TcpStream::connect((host, port))).await.map_err(|_| NetError::Timeout)??;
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
    descs: HashMap<[u8; 16], Descriptor>,
    services: HashMap<String, ServiceDescriptor>,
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
        Arc::new(Self { sk: Zeroizing::new(sk), pk, max_per_subnet, allowlist, state: Mutex::new(AuthState::default()) })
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
                    st.descs.insert(d.node_id, d);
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

    pub fn signed_document(&self) -> Value {
        let now = unix_now();
        let Ok(st) = self.state.lock() else { return json!({}) };
        let mut descs: Vec<&Descriptor> = st.descs.values().filter(|d| now.saturating_sub(d.published) < D::DESCRIPTOR_TTL).collect();
        descs.sort_by_key(|d| d.node_id);
        let mut svcs: Vec<&ServiceDescriptor> = st.services.values().filter(|d| now.saturating_sub(d.published) < 3600).collect();
        svcs.sort_by(|a, b| a.address.cmp(&b.address));
        let doc = json!({
            "epoch": now / epoch_len(),
            "descriptors": descs.iter().map(|d| d.to_json()).collect::<Vec<_>>(),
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
