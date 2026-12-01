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
    let c = build_consensus(&docs, &pks, threshold)?;
    if !crate::consensus_fresh(c.valid_after) {
        return Err(NetError::Other(format!(
            "consensus for period {} is not current (now in period {}); refusing a stale or replayed document",
            c.valid_after,
            crate::period_start()
        )));
    }
    Ok(c)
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
    services: HashMap<String, ServiceDescriptor>,
    /// 서비스 주소 → 처음 게시한 출발지 묶음 (출발지별 상한용)
    service_src: HashMap<String, IpAddr>,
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
/// 동시에 하는 도달성 확인: 새 신원용과 이미 아는 신원용을 따로 둔다 (새 신원이 아는 노드의 재등록을 막지 못하게)
pub const PROBES_NEW: usize = 16;
pub const PROBES_KNOWN: usize = 16;
/// 실패한 도달성 확인을 기억하는 시간: 같은 주소를 곧바로 다시 확인하지 않는다
pub const PROBE_FAIL_TTL: u64 = 60;
/// 서비스 기술자가 합의에 남는 시간 (서비스는 5분마다 다시 게시한다). 지난 기술자는 표에서 지운다.
pub const SERVICE_TTL: u64 = 3600;
/// 게시된 서비스 수 상한. 서비스 기술자 하나는 JSON으로 4 KB 안팎이므로, 합의 문서가 클라이언트의 상한(MAX_DOC)에
/// 한참 못 미치게 한다. 가득 차도 이미 있는 주소의 갱신은 받는다.
pub const MAX_SERVICES: usize = 4096;
/// 출발지 묶음(IPv4 주소, IPv6 /64)마다 게시할 수 있는 서비스 주소 수. 루프백은 제외 (같은 기계).
pub const MAX_SERVICES_PER_SOURCE: usize = 32;
/// 출발지 묶음마다 초당 서비스 게시 요청 수 (순간 두 배까지)
pub const AUTH_PUBLISH_RATE: f64 = 1.0;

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

    fn handle(&self, req: &Value, src: IpAddr) -> Value {
        match req.get("op").and_then(Value::as_str) {
            Some("publish_service") => json!({"ok": self.publish_service(req, src)}),
            Some("consensus") => self.signed_document(),
            _ => json!({"ok": false}),
        }
    }

    /// 서비스 기술자 게시. 출발지별 속도 제한 → 서명 → 지난 기술자 정리 → 총량·출발지별 상한 (AUTH-03).
    /// 상한이 없으면 누구나 키를 바꿔 가며 기술자를 쌓아, 합의 문서를 클라이언트가 받지 않는 크기(MAX_DOC)로
    /// 키워 망 전체를 멈추거나, 표를 채워 새 서비스의 게시를 영구히 막을 수 있었다.
    fn publish_service(&self, req: &Value, src: IpAddr) -> bool {
        let now = unix_now();
        let local = src.is_loopback();
        if !local && !self.publish_rate.take(src) {
            return false;
        }
        let Ok(d) = ServiceDescriptor::from_json(&req["descriptor"]) else { return false };
        if !(d.verify() && now.abs_diff(d.published) < 600) {
            return false;
        }
        let Ok(mut st) = self.state.lock() else { return false };
        let st = &mut *st;
        st.services.retain(|_, s| now.saturating_sub(s.published) < SERVICE_TTL);
        st.service_src.retain(|a, _| st.services.contains_key(a));
        if let Some(old) = st.services.get(&d.address) {
            if old.published > d.published {
                return true; // 더 새 기술자가 이미 있다
            }
        } else {
            if st.services.len() >= MAX_SERVICES {
                return false;
            }
            let key = crate::node::source_key(src);
            if !local && st.service_src.values().filter(|k| **k == key).count() >= MAX_SERVICES_PER_SOURCE {
                return false;
            }
            st.service_src.insert(d.address.clone(), key);
        }
        st.services.insert(d.address.clone(), d);
        true
    }

    /// 지금 처리 중인 연결 수 (지표·테스트용)
    pub fn conn_count(&self) -> usize {
        self.conns.total()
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
        let (descs, nodeinfo) = st.snapshot(start);
        let mut svcs: Vec<&ServiceDescriptor> =
            st.services.values().filter(|d| now.saturating_sub(d.published) < SERVICE_TTL).collect();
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

    fn svc(published: u64) -> ServiceDescriptor {
        let (sk, pk) = C::ed_keygen();
        let mut d = ServiceDescriptor {
            address: mosaic_core::e2e::service_address(&pk),
            identity_pk: pk.to_vec(),
            x25519_pk: vec![1; 32],
            mlkem_pk: vec![2; C::MLKEM_PK_LEN],
            intros: vec![([3; 16], [4; 16])],
            published,
            sig: vec![],
        };
        d.sign(&sk);
        d
    }

    fn publish(a: &Authority, d: &ServiceDescriptor, src: &str) -> bool {
        a.publish_service(&json!({"op": "publish_service", "descriptor": d.to_json()}), src.parse().unwrap())
    }

    /// AUTH-03: service publishing is rate limited and capped per source and in total, and stale descriptors are
    /// collected, so nobody can grow the consensus past what clients accept or lock new services out for good.
    #[test]
    fn service_publishing_is_bounded() {
        let a = Authority::new(*C::ed_keygen().0, AdmissionPolicy::default());
        let now = unix_now();
        // per-source rate: a burst of 2, then 1/s
        let src = "203.0.113.7";
        assert!(publish(&a, &svc(now), src));
        assert!(publish(&a, &svc(now), src));
        assert!(!publish(&a, &svc(now), src), "rate limited");
        // per-source cap (filled directly, so the rate limit doesn't slow the test down)
        {
            let mut st = a.state.lock().unwrap();
            let key = crate::node::source_key("198.51.100.9".parse().unwrap());
            for _ in 0..MAX_SERVICES_PER_SOURCE {
                let d = svc(now);
                st.service_src.insert(d.address.clone(), key);
                st.services.insert(d.address.clone(), d);
            }
        }
        assert!(!publish(&a, &svc(now), "198.51.100.9"), "per-source cap");
        assert!(publish(&a, &svc(now), "198.51.100.10"), "another source still can");
        // total cap; an existing address can still update
        let kept = svc(now);
        assert!(publish(&a, &kept, "127.0.0.1"));
        while a.counts().1 < MAX_SERVICES {
            assert!(publish(&a, &svc(now), "127.0.0.1"));
        }
        assert!(!publish(&a, &svc(now), "127.0.0.1"), "table full");
        assert!(publish(&a, &kept, "127.0.0.1"), "an existing service can republish when full");
        // stale descriptors are collected, which makes room again
        {
            let mut st = a.state.lock().unwrap();
            for d in st.services.values_mut() {
                d.published = now - SERVICE_TTL - 1;
            }
        }
        assert!(publish(&a, &svc(now), "127.0.0.1"));
        assert_eq!(a.counts().1, 1);
    }
}
