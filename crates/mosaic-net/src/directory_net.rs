//! 노드 키, 권한 서버(JSON-lines over TCP), 디렉터리 클라이언트.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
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

use crate::node::{ConnTracker, RateTable};
use crate::sybil::{AsnDb, JoinLimiter, NodeRecord, StateFile};
use crate::{epoch_len, NetError};

pub const MAX_DOC: usize = 64 * 1024 * 1024;

/// 노드 장기 키. 파일 형식은 hex JSON.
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
            let v: Value = serde_json::from_str(&crate::directory_net::read_private(path)?)
                .map_err(|_| NetError::Proto("key file"))?;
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

/// 비밀키 파일을 읽는다. 소유자 외에게 읽기·쓰기 권한이 있으면 거부한다 (Unix). 다른 계정이 노드·서비스 키를 읽을
/// 수 있는 상태로 계속 쓰지 않는다.
pub fn read_private(path: &Path) -> Result<String, NetError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(NetError::Other(format!(
                "key file {} is accessible by other users (mode {:o}); fix it with: chmod 600 {}",
                path.display(),
                mode & 0o777,
                path.display()
            )));
        }
    }
    Ok(std::fs::read_to_string(path)?)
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

/// 권한 서버마다 마지막으로 받은 합의 문서 (요약, 문서). `have`로 보내 바뀌지 않았으면 다시 받지 않는다.
type SeenDocs = HashMap<String, (String, Arc<Value>)>;
static DOC_SEEN: Mutex<Option<SeenDocs>> = Mutex::new(None);

fn seen_key(a: &AuthoritySpec) -> String {
    format!("{}:{}:{}", a.host, a.port, hex::encode(&a.pk))
}

/// 권한 서버 하나에서 합의 문서를 받는다. 지난번과 같으면 짧은 답만 오고, 다르면 gzip으로 온다.
/// 예전 권한 서버는 두 필드를 모르므로 문서를 그대로 보낸다. 서명 검사는 언제나 호출자가 한다.
async fn fetch_document(a: &AuthoritySpec) -> Result<Arc<Value>, NetError> {
    let key = seen_key(a);
    let seen = DOC_SEEN.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(&key).cloned()));
    let mut req = json!({"op": "consensus", "enc": "gzip"});
    if let (Some((d, _)), Value::Object(m)) = (&seen, &mut req) {
        m.insert("have".into(), Value::String(d.clone()));
    }
    let stream = timeout(Duration::from_secs(10), TcpStream::connect((a.host.as_str(), a.port)))
        .await
        .map_err(|_| NetError::Timeout)??;
    let (r, mut w) = stream.into_split();
    let mut line = canonical(&req);
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut reader = BufReader::new(r);
    let fut = async {
        let mut first = Vec::new();
        read_line_capped(&mut reader, &mut first).await?;
        // 머리 줄은 짧다. 문서 자체(예전 권한 서버)는 '{"descriptors"' 등으로 시작하므로 헷갈리지 않는다.
        if first.len() < 64 {
            if let Ok(h) = serde_json::from_slice::<Value>(&first) {
                if h.get("same").and_then(Value::as_bool) == Some(true) {
                    return seen.map(|(_, v)| v).ok_or(NetError::Proto("unexpected same"));
                }
                if let Some(n) = h.get("gzip").and_then(Value::as_u64) {
                    let n = usize::try_from(n).unwrap_or(usize::MAX);
                    if n > MAX_DOC {
                        return Err(NetError::Proto("document too large"));
                    }
                    let mut gz = vec![0u8; n];
                    reader.read_exact(&mut gz).await?;
                    let mut doc = Vec::new();
                    // 압축 폭탄: 풀린 크기도 MAX_DOC까지만
                    std::io::Read::read_to_end(
                        &mut std::io::Read::take(flate2::read::GzDecoder::new(&gz[..]), MAX_DOC as u64 + 1),
                        &mut doc,
                    )
                    .map_err(|_| NetError::Proto("bad gzip"))?;
                    if doc.len() > MAX_DOC {
                        return Err(NetError::Proto("document too large"));
                    }
                    return parse_and_remember(&key, &doc);
                }
            }
        }
        parse_and_remember(&key, &first)
    };
    timeout(Duration::from_secs(30), fut).await.map_err(|_| NetError::Timeout)?
}

fn parse_and_remember(key: &str, doc: &[u8]) -> Result<Arc<Value>, NetError> {
    let v: Arc<Value> = Arc::new(serde_json::from_slice(doc).map_err(|_| NetError::Proto("bad json"))?);
    if let Ok(mut g) = DOC_SEEN.lock() {
        g.get_or_insert_with(HashMap::new).insert(key.to_string(), (doc_digest(doc), v.clone()));
    }
    Ok(v)
}

/// 줄바꿈 전까지 읽는다 (줄바꿈은 빼고). MAX_DOC을 넘으면 오류.
async fn read_line_capped<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(), NetError> {
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(());
        }
        if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            return Ok(());
        }
        let n = chunk.len();
        buf.extend_from_slice(chunk);
        reader.consume(n);
        if buf.len() > MAX_DOC {
            return Err(NetError::Proto("document too large"));
        }
    }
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
    let pks: Vec<Vec<u8>> = auths.iter().map(|a| a.pk.clone()).collect();
    if threshold == 1 && auths.len() > 1 {
        return fetch_from_one(auths, &pks).await;
    }
    let mut docs = Vec::new();
    for a in auths {
        match fetch_document(a).await {
            Ok(d) => docs.push(Value::clone(&d)),
            Err(e) => tracing::warn!("consensus fetch from {}:{} failed: {e}", a.host, a.port),
        }
    }
    fresh(build_consensus(&docs, &pks, threshold)?)
}

fn fresh(c: Consensus) -> Result<Consensus, NetError> {
    if !crate::consensus_fresh(c.valid_after) {
        return Err(NetError::Other(format!(
            "consensus for period {} is not current (now in period {}); refusing a stale or replayed document",
            c.valid_after,
            crate::period_start()
        )));
    }
    Ok(c)
}

/// 임계값 1: 권한 서버 하나의 서명된 문서로 충분하므로 하나에만 묻는다. 지난번에 받은 서버를 먼저, 처음에는 무작위로
/// 고른다 (참여자가 서버들에 고루 나뉘고, 같은 서버에 계속 물어야 `same` 답을 받는다). 그 서버가 안 되거나 문서가
/// 무효·오래됐으면 다음 서버로 넘어간다. 권한 서버의 나가는 트래픽이 서버 수만큼 나뉜다.
async fn fetch_from_one(auths: &[AuthoritySpec], pks: &[Vec<u8>]) -> Result<Consensus, NetError> {
    let mut order: Vec<&AuthoritySpec> = auths.iter().collect();
    C::shuffle(&mut order);
    let seen: HashSet<String> =
        DOC_SEEN.lock().ok().and_then(|g| g.as_ref().map(|m| m.keys().cloned().collect())).unwrap_or_default();
    order.sort_by_key(|a| !seen.contains(&seen_key(a)));
    let mut last = NetError::Other("no authority answered".into());
    for a in order {
        let got = match fetch_document(a).await {
            Ok(d) => build_consensus(&[Value::clone(&d)], pks, 1).map_err(NetError::from).and_then(fresh),
            Err(e) => Err(e),
        };
        match got {
            Ok(c) => return Ok(c),
            Err(e) => {
                tracing::warn!("consensus fetch from {}:{} failed: {e}; trying the next authority", a.host, a.port);
                if let Ok(mut g) = DOC_SEEN.lock() {
                    if let Some(m) = g.as_mut() {
                        m.remove(&seen_key(a));
                    }
                }
                last = e;
            }
        }
    }
    Err(last)
}

// ---------------------------------------------------------------- 권한 서버
fn subnet(ip: &IpAddr) -> Option<String> {
    if !is_global(ip) {
        return None;
    }
    Some(match *ip {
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
    /// 주기별 노드 목록 캐시 (주기 시작, JSON 목록, 노드 정보). 주기 안에서는 바뀌지 않는다.
    snap: Option<(u64, Vec<Value>, Value)>,
    /// 주소 → (서비스 기술자, 게시한 출발지 묶음)
    services: HashMap<String, (ServiceDescriptor, IpAddr)>,
    /// 노드 신원별 관찰 기록 (Sybil 저항)
    records: HashMap<[u8; 16], NodeRecord>,
    joins: JoinLimiter,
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

    /// 주기 start의 노드 목록과 노드 정보: 노드마다 start 전에 등록된 마지막 기술자. 도달성 확인에 연달아 실패한
    /// 노드는 뺀다. 주기의 첫 요청 때 한 번 계산해 그 주기 동안 그대로 쓴다 (주기 안에서 목록이 바뀌지 않게).
    fn snapshot(&mut self, start: u64) -> (Vec<Value>, Value) {
        if let Some((s, v, i)) = &self.snap {
            if *s == start {
                return (v.clone(), i.clone());
            }
        }
        let mut ids: Vec<&[u8; 16]> = self.history.keys().collect();
        ids.sort();
        let chosen: Vec<&Descriptor> = ids
            .into_iter()
            .filter(|id| self.records.get(*id).is_none_or(NodeRecord::alive))
            .filter_map(|id| self.history[id].iter().rev().find(|(t, _)| *t < start).map(|(_, d)| d))
            .filter(|d| start.saturating_sub(d.published) < D::DESCRIPTOR_TTL)
            .collect();
        let info: HashMap<[u8; 16], D::NodeInfo> =
            chosen.iter().filter_map(|d| self.records.get(&d.node_id).map(|r| (d.node_id, r.info()))).collect();
        let out: Vec<Value> = chosen.into_iter().map(Descriptor::to_json).collect();
        let info = D::nodeinfo_json(&info);
        self.snap = Some((start, out.clone(), info.clone()));
        (out, info)
    }
}

/// 권한 서버의 등록 정책.
#[derive(Clone, Debug)]
pub struct AdmissionPolicy {
    /// 공인 /24 (IPv6 /48)마다 받는 노드 수. 0 = 무제한.
    pub max_per_subnet: usize,
    /// 있으면 이 신원 공개키만 받는다.
    pub allowlist: Option<HashSet<Vec<u8>>>,
    /// 사설·루프백 주소의 노드를 받는가 (시험망 전용). 받으면 /24 제한은 적용되지 않는다.
    pub allow_private_hosts: bool,
    /// 처음 보는 (노드, 주소, 포트)마다 그 주소로 링크 핸드셰이크를 해서, 기술자의 링크 키를 가진 노드가 정말 그
    /// 주소에서 응답하는지 확인한다. 주소가 바뀌면 다시 확인한다.
    pub verify_reachability: bool,
    /// 주소 → ASN 데이터. 있으면 노드 정보에 ASN을 싣고 (클라이언트가 같은 ASN을 한 그룹으로 본다) max_per_asn을 적용한다.
    pub asn_db: Option<Arc<AsnDb>>,
    /// ASN마다 받는 노드 수. 0 = 무제한.
    pub max_per_asn: usize,
    /// 한 시간에 받는 새 노드 신원 수. 0 = 무제한. 대량 등록을 늦춰, 나이 가중치와 함께 Sybil 비용을 올린다.
    pub max_new_per_hour: usize,
    /// 등록된 노드에 도달성 확인을 하는 간격. 0 = 하지 않는다 (가동률은 1로 둔다).
    pub probe_interval: Duration,
    /// 노드 기록을 저장할 파일 (다시 시작해도 나이·가동률 유지)
    pub state_path: Option<PathBuf>,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_per_subnet: 2,
            allowlist: None,
            allow_private_hosts: false,
            verify_reachability: true,
            asn_db: None,
            max_per_asn: 0,
            max_new_per_hour: 30,
            probe_interval: Duration::from_secs(600),
            state_path: None,
        }
    }
}

/// 도달성 확인 결과를 다시 쓰는 시간
const REACH_TTL: u64 = 1800;
/// (만든 시각, (합의 주기 시작, epoch), 직렬화한 서명 문서)
type DocCache = (std::time::Instant, (u64, u64), Arc<ServedDoc>);

/// 권한 서버가 내보내는 서명 문서의 세 가지 형태. 문서는 합의 주기(5분)·epoch·서비스 게시 때만 바뀌는데 참여자는
/// 60초마다 묻는다. 그래서 같은 문서를 가진 요청자에게는 `{"same":true}`만, 압축을 받는 요청자에게는 gzip을 보낸다.
/// 권한 서버의 나가는 트래픽은 대부분 이 문서다.
struct ServedDoc {
    /// 정규화한 JSON 한 줄 (줄바꿈 포함). 예전 클라이언트용
    plain: Vec<u8>,
    /// 줄바꿈을 뺀 plain의 gzip
    gz: Vec<u8>,
    /// 줄바꿈을 뺀 plain의 요약 (hex)
    digest: String,
}

/// 합의 문서 요약. 요청자는 마지막으로 받은 문서의 요약을 `have`로 보낸다.
pub fn doc_digest(doc: &[u8]) -> String {
    hex::encode(C::h32(&[b"mosaic-consensus-doc", doc]))
}
/// (node_id, host, port)
type ReachKey = ([u8; 16], String, u16);

/// 권한 서버가 동시에 처리하는 연결 수
pub const AUTH_MAX_CONNS: usize = 512;
/// 출발지 묶음(IPv4 주소, IPv6 /64)마다 동시에 처리하는 연결 수. 루프백은 제외한다 (같은 기계).
pub const AUTH_MAX_CONNS_PER_IP: usize = 16;
/// 출발지 묶음마다 초당 새 연결 수 (순간 두 배까지)
pub const AUTH_CONN_RATE: f64 = 10.0;
/// 출발지 묶음마다 초당 등록 요청 수 (순간 두 배까지). 노드는 5분마다 한 번 등록한다.
pub const AUTH_REGISTER_RATE: f64 = 1.0;
/// 요청 한 줄을 받는 기한
pub const AUTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// 출발지 묶음마다 초당 서비스 게시 요청 수 (순간 두 배까지). 서비스는 5분마다 한 번 게시한다.
pub const AUTH_PUBLISH_RATE: f64 = 1.0;
/// 권한 서버가 한 번에 싣는 서비스 수. 기술자 하나는 최대 약 3.9 KB(intro 16개)이므로 서비스 목록은 16 MB 안팎에서
/// 멈춘다: 클라이언트가 받는 문서 상한(MAX_DOC)에 닿아 모든 참여자가 합의를 받지 못하는 일이 없게 (자체 검토 SR-01).
pub const AUTH_MAX_SERVICES: usize = 4096;
/// 출발지 묶음(IPv4 주소, IPv6 /64) 하나가 동시에 올려 둘 수 있는 서비스 수. 루프백은 제외한다.
pub const AUTH_MAX_SERVICES_PER_SOURCE: usize = 16;
/// 서비스 기술자가 문서에 실리는 시간. 서비스는 5분마다 다시 게시한다.
pub const SERVICE_TTL: u64 = 3600;
/// 서명한 문서를 다시 쓰는 시간: 요청마다 문서 전체를 정규화하고 서명하지 않게
const DOC_CACHE_TTL: Duration = Duration::from_secs(5);
/// 동시에 하는 도달성 확인: 새 신원용과 이미 아는 신원용을 따로 둔다 (새 신원이 아는 노드의 재등록을 막지 못하게)
pub const PROBES_NEW: usize = 16;
pub const PROBES_KNOWN: usize = 16;
/// 실패한 도달성 확인을 기억하는 시간: 같은 주소를 곧바로 다시 확인하지 않는다
pub const PROBE_FAIL_TTL: u64 = 60;

pub struct Authority {
    sk: Zeroizing<[u8; 32]>,
    pub pk: [u8; 32],
    policy: AdmissionPolicy,
    state: Mutex<AuthState>,
    /// (node_id, host, port) → 확인한 시각
    reached: Mutex<HashMap<ReachKey, u64>>,
    /// (node_id, host, port) → 도달성 확인에 실패한 시각. 주소만으로 기록하지 않는다: 남의 주소로 가짜 기술자를 내서
    /// 그 노드의 등록을 막지 못하게.
    unreached: Mutex<HashMap<ReachKey, u64>>,
    probes_new: tokio::sync::Semaphore,
    probes_known: tokio::sync::Semaphore,
    /// 지금 확인 중인 공인 대역(/24, /48): 대역마다 한 번에 하나만
    probing_nets: Mutex<HashSet<String>>,
    conns: Arc<ConnTracker>,
    conn_rate: RateTable,
    register_rate: RateTable,
    publish_rate: RateTable,
    doc_cache: Mutex<Option<DocCache>>,
}

/// 확인 중인 대역 표시. drop되면 지운다.
struct NetProbe<'a>(&'a Mutex<HashSet<String>>, Option<String>);

impl Drop for NetProbe<'_> {
    fn drop(&mut self) {
        if let (Some(n), Ok(mut m)) = (&self.1, self.0.lock()) {
            m.remove(n);
        }
    }
}

impl Authority {
    pub fn new(sk: [u8; 32], policy: AdmissionPolicy) -> Arc<Self> {
        let pk = C::ed_public(&sk);
        let mut st = AuthState::default();
        if let Some(p) = &policy.state_path {
            st.records = StateFile { path: p.clone() }.load();
            tracing::info!("authority: {} node records loaded from {}", st.records.len(), p.display());
        }
        Arc::new(Self {
            sk: Zeroizing::new(sk),
            pk,
            policy,
            state: Mutex::new(st),
            reached: Mutex::new(HashMap::new()),
            unreached: Mutex::new(HashMap::new()),
            probes_new: tokio::sync::Semaphore::new(PROBES_NEW),
            probes_known: tokio::sync::Semaphore::new(PROBES_KNOWN),
            probing_nets: Mutex::new(HashSet::new()),
            conns: Arc::default(),
            conn_rate: RateTable::new(AUTH_CONN_RATE),
            register_rate: RateTable::new(AUTH_REGISTER_RATE),
            publish_rate: RateTable::new(AUTH_PUBLISH_RATE),
            doc_cache: Mutex::new(None),
        })
    }

    /// 주소·허가 목록·/24 상한 검사. 기술자 주소는 IP 리터럴이어야 한다 (`Descriptor::verify`).
    fn admit(&self, st: &AuthState, d: &Descriptor) -> bool {
        if let Some(a) = &self.policy.allowlist {
            if !a.contains(&d.identity_pk) {
                return false;
            }
        }
        let Some(ip) = d.host_ip() else { return false };
        if ip.is_unspecified() || d.port == 0 {
            return false;
        }
        if let Some(asn) = self.asn_of(&ip).filter(|a| *a != 0 && self.policy.max_per_asn != 0) {
            let same = st
                .descs
                .values()
                .filter(|x| x.node_id != d.node_id && x.host_ip().and_then(|i| self.asn_of(&i)) == Some(asn));
            if same.count() >= self.policy.max_per_asn {
                return false;
            }
        }
        let Some(net) = subnet(&ip) else { return self.policy.allow_private_hosts };
        if self.policy.max_per_subnet == 0 {
            return true;
        }
        st.descs
            .values()
            .filter(|x| x.node_id != d.node_id && x.host_ip().and_then(|i| subnet(&i)).as_deref() == Some(net.as_str()))
            .count()
            < self.policy.max_per_subnet
    }

    fn asn_of(&self, ip: &IpAddr) -> Option<u32> {
        self.policy.asn_db.as_ref().map(|db| db.lookup(*ip))
    }

    /// 노드 기록 저장 (상태 파일이 있으면)
    fn save_state(&self) {
        let (Some(p), Ok(st)) = (&self.policy.state_path, self.state.lock()) else { return };
        let records = st.records.clone();
        drop(st);
        if let Err(e) = (StateFile { path: p.clone() }).save(&records) {
            tracing::warn!("authority: could not save state to {}: {e}", p.display());
        }
    }

    /// 등록된 노드마다 도달성 확인을 한 번 한다 (가동률·연속 실패 갱신). 결과는 다음 주기 문서부터 반영된다.
    pub async fn probe_all(&self) {
        let targets: Vec<Descriptor> =
            self.state.lock().map(|st| st.descs.values().cloned().collect()).unwrap_or_default();
        let sem = Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = vec![];
        for d in targets {
            let sem = sem.clone();
            tasks.push(tokio::spawn(async move {
                let _p = sem.acquire().await;
                let x: Option<[u8; 32]> = d.link_pk.as_slice().try_into().ok();
                let ok = match x {
                    Some(x) => matches!(
                        timeout(Duration::from_secs(5), crate::link::connect(&d.host, d.port, &x, &d.mlkem_pk)).await,
                        Ok(Ok(_))
                    ),
                    None => false,
                };
                (d.node_id, ok)
            }));
        }
        let mut results = vec![];
        for t in tasks {
            if let Ok(r) = t.await {
                results.push(r);
            }
        }
        if let Ok(mut st) = self.state.lock() {
            let now = unix_now();
            for (id, ok) in results {
                st.records.entry(id).or_insert_with(|| NodeRecord::new(now, 0)).probe(ok);
            }
            // 오래 등록하지 않은 신원은 잊는다 (기술자 TTL의 30배 ≈ 30일)
            let keep: HashSet<[u8; 16]> = st.descs.keys().copied().collect();
            st.records.retain(|id, r| keep.contains(id) || now.saturating_sub(r.first_seen) < 30 * D::DESCRIPTOR_TTL);
        }
        self.save_state();
    }

    /// (성숙한 노드 수, 기록된 노드 수) — 지표용
    pub fn record_counts(&self) -> (usize, usize) {
        let now = unix_now();
        self.state
            .lock()
            .map(|st| (st.records.values().filter(|r| r.info().mature(now)).count(), st.records.len()))
            .unwrap_or((0, 0))
    }

    /// 기술자의 주소에서 그 링크 키를 가진 노드가 응답하는가. `known`: 이미 기록이 있는 신원 (그 신원 키로 서명했다).
    async fn reachable(&self, d: &Descriptor, known: bool) -> bool {
        if !self.policy.verify_reachability {
            return true;
        }
        let key = (d.node_id, d.host.clone(), d.port);
        let now = unix_now();
        if self.reached.lock().is_ok_and(|r| r.get(&key).is_some_and(|t| now.saturating_sub(*t) < REACH_TTL)) {
            return true;
        }
        // 방금 실패한 주소는 다시 확인하지 않는다: 응답하지 않는 주소로 확인 자원을 되풀이해 묶지 못하게
        if self.unreached.lock().is_ok_and(|u| u.get(&key).is_some_and(|t| now.saturating_sub(*t) < PROBE_FAIL_TTL)) {
            return false;
        }
        let sem = if known { &self.probes_known } else { &self.probes_new };
        let Ok(_permit) = sem.try_acquire() else { return false };
        // 공인 대역마다 한 번에 하나: 한 대역의 주소들로 확인 자리를 모두 차지하지 못하게
        let net = d.host_ip().and_then(|ip| subnet(&ip));
        if let Some(n) = &net {
            let Ok(mut m) = self.probing_nets.lock() else { return false };
            if !m.insert(n.clone()) {
                return false;
            }
        }
        let _net = NetProbe(&self.probing_nets, net);
        let Ok(x) = <[u8; 32]>::try_from(d.link_pk.as_slice()) else { return false };
        let ok = matches!(
            timeout(Duration::from_secs(5), crate::link::connect(&d.host, d.port, &x, &d.mlkem_pk)).await,
            Ok(Ok(_))
        );
        if ok {
            if let Ok(mut u) = self.unreached.lock() {
                u.remove(&key);
            }
            if let Ok(mut r) = self.reached.lock() {
                r.retain(|_, t| now.saturating_sub(*t) < REACH_TTL);
                if r.len() < 1_000_000 {
                    r.insert(key, now);
                }
            }
        } else {
            if let Ok(mut u) = self.unreached.lock() {
                u.retain(|_, t| now.saturating_sub(*t) < PROBE_FAIL_TTL);
                if u.len() < 100_000 {
                    u.insert(key, now);
                }
            }
            tracing::info!("authority: {}:{} did not answer with the descriptor's link key", d.host, d.port);
        }
        ok
    }

    /// 등록 요청. 싼 검사부터 하고, 비싼 도달성 확인(밖으로 나가는 연결)은 마지막에 한다:
    /// 출발지별 속도 제한 → 서명·정책 → 새 신원이면 이번 시간의 여유 → 도달성 확인 → 새 신원 기록.
    async fn register_descriptor(&self, req: &Value, src: IpAddr) -> Value {
        let now = unix_now();
        if !src.is_loopback() && !self.register_rate.take(src) {
            return json!({"ok": false});
        }
        let Ok(d) = Descriptor::from_json(&req["descriptor"]) else { return json!({"ok": false}) };
        if !(d.verify() && now.abs_diff(d.published) < 600) {
            return json!({"ok": false});
        }
        let known = {
            let Ok(mut st) = self.state.lock() else { return json!({"ok": false}) };
            if !self.admit(&st, &d) {
                return json!({"ok": false});
            }
            let known = st.records.contains_key(&d.node_id);
            // 새 신원을 더 받을 수 없는 시간이면 확인하지 않는다 (기록은 확인에 성공한 뒤에만)
            if !known && !st.joins.has_room(now, self.policy.max_new_per_hour) {
                tracing::info!("authority: new-identity rate limit reached; registration deferred");
                return json!({"ok": false});
            }
            known
        };
        if !self.reachable(&d, known).await {
            return json!({"ok": false});
        }
        let new_identity = {
            let Ok(mut st) = self.state.lock() else { return json!({"ok": false}) };
            if !self.admit(&st, &d) {
                return json!({"ok": false}); // 확인하는 동안 같은 대역이 찼다
            }
            let new_identity = !st.records.contains_key(&d.node_id);
            if new_identity && !st.joins.admit(now, self.policy.max_new_per_hour) {
                tracing::info!("authority: new-identity rate limit reached; registration deferred");
                return json!({"ok": false});
            }
            let asn = d.host_ip().and_then(|i| self.asn_of(&i)).unwrap_or(0);
            let r = st.records.entry(d.node_id).or_insert_with(|| NodeRecord::new(now, asn));
            r.asn = asn; // 주소가 바뀌었을 수 있다
            r.fails = 0; // 방금 도달성을 확인했다
            if st.descs.get(&d.node_id).is_none_or(|o| o.published <= d.published) {
                st.add(d, now);
            }
            new_identity
        };
        if new_identity {
            self.save_state();
        }
        json!({"ok": true})
    }

    /// 서비스 게시. 싼 검사부터: 출발지별 속도 → 서명·신선도 → intro가 등록된 게이트웨이인가 → 만료 정리 → 출발지별
    /// 몫과 전체 상한. 이미 있는 주소의 갱신은 전체 상한에 걸리지 않는다 (자체 검토 SR-01, SR-02).
    fn publish_service(&self, req: &Value, src: IpAddr) -> Value {
        let now = unix_now();
        let local = src.is_loopback();
        if !local && !self.publish_rate.take(src) {
            return json!({"ok": false});
        }
        let Ok(d) = ServiceDescriptor::from_json(&req["descriptor"]) else { return json!({"ok": false}) };
        if !(d.verify() && now.abs_diff(d.published) < 600) {
            return json!({"ok": false});
        }
        let Ok(mut st) = self.state.lock() else { return json!({"ok": false}) };
        // intro는 이 권한 서버에 등록된 게이트웨이여야 한다: 아무 id나 16개씩 넣어 기술자를 부풀리지 못하게
        let gateway = |id: &[u8; 16]| st.descs.get(id).is_some_and(|g| g.role == "gateway");
        if !d.intros.iter().all(|(g, _)| gateway(g)) {
            return json!({"ok": false});
        }
        st.services.retain(|_, (s, _)| now.saturating_sub(s.published) < SERVICE_TTL);
        let key = crate::node::source_key(src);
        let existing = st.services.get(&d.address);
        if existing.is_some_and(|(o, _)| o.published > d.published) {
            return json!({"ok": false});
        }
        let moved = existing.is_none_or(|(_, k)| *k != key);
        if existing.is_none() && st.services.len() >= AUTH_MAX_SERVICES {
            tracing::info!("authority: service limit ({AUTH_MAX_SERVICES}) reached; publication refused");
            return json!({"ok": false});
        }
        if moved && !local && st.services.values().filter(|(_, k)| *k == key).count() >= AUTH_MAX_SERVICES_PER_SOURCE {
            return json!({"ok": false});
        }
        st.services.insert(d.address.clone(), (d, key));
        drop(st);
        // 새 서비스는 다음 합의 요청부터 바로 보여야 한다
        if let Ok(mut c) = self.doc_cache.lock() {
            *c = None;
        }
        json!({"ok": true})
    }

    fn handle(&self, req: &Value, src: IpAddr) -> Value {
        match req.get("op").and_then(Value::as_str) {
            Some("publish_service") => self.publish_service(req, src),
            Some("consensus") => self.signed_document(),
            _ => json!({"ok": false}),
        }
    }

    /// 직렬화한 서명 문서. 짧은 시간 동안, 같은 합의 주기와 epoch 안에서, 서비스 게시가 없었으면 다시 쓴다.
    fn cached_document(&self) -> Arc<ServedDoc> {
        let start = (crate::period_start(), unix_now() / epoch_len());
        if let Ok(c) = self.doc_cache.lock() {
            if let Some((at, s, doc)) = c.as_ref() {
                if *s == start && at.elapsed() < DOC_CACHE_TTL {
                    return doc.clone();
                }
            }
        }
        let body = canonical(&self.signed_document());
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let gz = std::io::Write::write_all(&mut enc, &body).and_then(|()| enc.finish()).unwrap_or_default();
        let digest = doc_digest(&body);
        let mut plain = body;
        plain.push(b'\n');
        let doc = Arc::new(ServedDoc { plain, gz, digest });
        if let Ok(mut c) = self.doc_cache.lock() {
            *c = Some((std::time::Instant::now(), start, doc.clone()));
        }
        doc
    }

    /// 지금 처리 중인 연결 수 (지표·테스트용)
    pub fn conn_count(&self) -> usize {
        self.conns.total()
    }

    /// (등록된 노드 수, 게시된 서비스 수). 운영 지표용.
    pub fn counts(&self) -> (usize, usize) {
        let now = unix_now();
        self.state
            .lock()
            .map(|st| {
                let live = st.services.values().filter(|(s, _)| now.saturating_sub(s.published) < SERVICE_TTL);
                (st.descs.len(), live.count())
            })
            .unwrap_or((0, 0))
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
        let (descs, nodeinfo) = st.snapshot(start);
        let mut svcs: Vec<&ServiceDescriptor> =
            st.services.values().map(|(d, _)| d).filter(|d| now.saturating_sub(d.published) < SERVICE_TTL).collect();
        svcs.sort_by(|a, b| a.address.cmp(&b.address));
        let doc = json!({
            "epoch": now / epoch_len(),
            "valid_after": start,
            "descriptors": descs,
            "services": svcs.iter().map(|d| d.to_json()).collect::<Vec<_>>(),
            "nodeinfo": nodeinfo,
        });
        sign_document(&self.sk, &doc)
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        if !self.policy.probe_interval.is_zero() {
            let me = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(me.policy.probe_interval).await;
                    me.probe_all().await;
                }
            });
        }
        let weak = Arc::downgrade(&self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let Some(me) = weak.upgrade() else { break };
                me.conn_rate.gc();
                me.register_rate.gc();
                me.publish_rate.gc();
            }
        });
        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await; // 파일 기술자 고갈 등
                    continue;
                }
            };
            // 연결 상한: 전체, 그리고 출발지 묶음(IPv4 주소, IPv6 /64)마다. 한 출발지가 요청을 보내지 않는 연결로
            // 모든 자리를 차지하지 못하게. 루프백(같은 기계)은 출발지별 제한에서 뺀다.
            let ip = addr.ip();
            let local = ip.is_loopback();
            if !local && !self.conn_rate.take(ip) {
                continue;
            }
            let per_ip = if local { AUTH_MAX_CONNS } else { AUTH_MAX_CONNS_PER_IP };
            let Some(guard) = self.conns.acquire(ip, AUTH_MAX_CONNS, per_ip) else { continue }; // 넘치면 끊는다
            let me = self.clone();
            tokio::spawn(async move {
                let _guard = guard;
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r).take(1 << 16); // 요청 한 줄 64KB 상한
                let mut line = String::new();
                if timeout(AUTH_REQUEST_TIMEOUT, reader.read_line(&mut line)).await.is_err() {
                    return;
                }
                let resp = match serde_json::from_str::<Value>(&line) {
                    Ok(req) if req.get("op").and_then(Value::as_str) == Some("register") => {
                        me.register_descriptor(&req, ip).await
                    }
                    Ok(req) if req.get("op").and_then(Value::as_str) == Some("consensus") => {
                        let doc = me.cached_document();
                        let have = req.get("have").and_then(Value::as_str);
                        let gzip = req.get("enc").and_then(Value::as_str) == Some("gzip") && !doc.gz.is_empty();
                        let _ = if have == Some(doc.digest.as_str()) {
                            w.write_all(b"{\"same\":true}\n").await
                        } else if gzip {
                            let head = format!("{{\"gzip\":{}}}\n", doc.gz.len());
                            match w.write_all(head.as_bytes()).await {
                                Ok(()) => w.write_all(&doc.gz).await,
                                e => e,
                            }
                        } else {
                            w.write_all(&doc.plain).await
                        };
                        return;
                    }
                    Ok(req) => me.handle(&req, ip),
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

    fn gateway(a: &Authority) -> [u8; 16] {
        let k = NodeKeys::generate();
        let mut d = desc(1, &k);
        d.role = "gateway".into();
        d.sign(&k.identity_sk);
        a.add_descriptor(d, unix_now());
        k.node_id()
    }

    fn signed(sk: &[u8; 32], gw: [u8; 16], intros: usize, published: u64) -> ServiceDescriptor {
        let pk = C::ed_public(sk);
        let mut d = ServiceDescriptor {
            address: mosaic_core::e2e::service_address(&pk),
            identity_pk: pk.to_vec(),
            x25519_pk: vec![7; 32],
            mlkem_pk: vec![7; C::MLKEM_PK_LEN],
            intros: (0..intros).map(|i| (gw, [i as u8; 16])).collect(),
            published,
            sig: vec![],
        };
        d.sign(sk);
        d
    }

    fn service(gw: [u8; 16], intros: usize, published: u64) -> ServiceDescriptor {
        signed(&C::ed_keygen().0, gw, intros, published)
    }

    fn publish(a: &Authority, d: &ServiceDescriptor, src: &str) -> bool {
        let r = a.publish_service(&json!({"op": "publish_service", "descriptor": d.to_json()}), src.parse().unwrap());
        r["ok"].as_bool() == Some(true)
    }

    /// 자체 검토 SR-01: 서비스 기술자를 대량으로 게시해 합의 문서를 MAX_DOC 너머로 키우면 모든 클라이언트와 노드가
    /// 합의를 받지 못했다. intro는 등록된 게이트웨이여야 하고, 전체 수에 상한이 있으며, 문서는 상한 아래에 머문다.
    #[test]
    fn service_publication_is_bounded() {
        let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy::default());
        let gw = gateway(&a);
        let now = unix_now();
        assert!(!publish(&a, &service([9; 16], 1, now), "127.0.0.1"), "intro that is not a registered gateway");
        let sk = C::ed_keygen().0;
        assert!(publish(&a, &signed(&sk, gw, 16, now), "127.0.0.1"));
        while a.counts().1 < AUTH_MAX_SERVICES {
            assert!(publish(&a, &service(gw, 16, now), "127.0.0.1"));
        }
        assert!(!publish(&a, &service(gw, 1, now), "127.0.0.1"), "new address beyond the limit");
        assert!(publish(&a, &signed(&sk, gw, 16, now + 1), "127.0.0.1"), "an existing service can still update");
        let size = canonical(&a.signed_document()).len();
        assert!(size < MAX_DOC / 2, "consensus document is {size} bytes");
    }

    /// 출발지 하나(IPv4 주소, IPv6 /64)는 정해진 수까지만 올려 두고, 게시 요청에는 초당 속도 제한이 있다.
    #[test]
    fn service_publication_per_source() {
        let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy::default());
        let gw = gateway(&a);
        let now = unix_now();
        let src: IpAddr = "2001:db8:1:2::5".parse().unwrap();
        {
            let mut st = a.state.lock().unwrap();
            for _ in 0..AUTH_MAX_SERVICES_PER_SOURCE {
                let d = service(gw, 1, now);
                st.services.insert(d.address.clone(), (d, crate::node::source_key(src)));
            }
        }
        // 같은 /64의 다른 주소도 같은 출발지다
        assert!(!publish(&a, &service(gw, 1, now), "2001:db8:1:2::9"), "per-source share exceeded");
        assert!(publish(&a, &service(gw, 1, now), "2001:db8:1:3::9"), "another /64 has its own share");
        // 속도 제한: 순간 2개 뒤에는 거부
        let results: Vec<bool> = (0..4).map(|_| publish(&a, &service(gw, 1, now), "198.51.100.4")).collect();
        assert_eq!(results.iter().filter(|ok| **ok).count(), 2, "{results:?}");
    }

    /// 자체 검토 SR-02: 만료된 서비스가 지워지지 않아 누적 상한에 닿으면 새 서비스를 영영 받지 못했다.
    #[test]
    fn expired_services_free_their_slots() {
        let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy::default());
        let gw = gateway(&a);
        let old = unix_now() - SERVICE_TTL - 10;
        {
            let mut st = a.state.lock().unwrap();
            for _ in 0..AUTH_MAX_SERVICES {
                let d = service(gw, 1, old);
                st.services.insert(d.address.clone(), (d, "127.0.0.1".parse().unwrap()));
            }
        }
        assert_eq!(a.counts().1, 0, "expired services are not counted");
        assert!(publish(&a, &service(gw, 1, unix_now()), "127.0.0.1"));
        assert_eq!(a.state.lock().unwrap().services.len(), 1, "expired services were dropped");
    }

    /// 같은 주기 안에서는 언제 받아도 같은 노드 목록. 주기 중간의 합류·재등록은 다음 주기부터 보인다.
    #[test]
    fn period_snapshot_is_fixed() {
        let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy::default());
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
