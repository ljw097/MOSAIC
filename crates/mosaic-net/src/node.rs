//! MOSAIC 노드: 게이트웨이 · 믹스 · 출구. (Poisson 믹싱, epoch 키, 재전송 캐시 fail-closed,
//! 게이트웨이 우편함과 하향 커버, F_FORWARD 지연 전달, 노드 루프 커버).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mosaic_core::crypto as C;
use mosaic_core::directory::{Consensus, Descriptor};
use mosaic_core::sphinx::{self as S, HopKey, Routing};
use mosaic_core::wire as W;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};
use tokio::time::{sleep, timeout};

use crate::directory_net::{fetch_consensus, register, AuthoritySpec, NodeKeys};
use crate::exit::{ExitService, Mode};
use crate::link::{self, LinkTx};
use crate::{current_epoch, epoch_len, NetError};

pub const MAX_DELAY_MS: u32 = 30_000;
pub const GATEWAY_MEAN_DELAY: f64 = 0.02;
/// 우편함 하나에 쌓이는 메시지 수 상한 (넘치면 오래된 것부터 버린다)
pub const MAILBOX_LIMIT: usize = 4096;
pub const MAILBOX_TTL: Duration = Duration::from_secs(600);
pub const MAX_MAILBOXES: usize = 100_000;
pub const REPLAY_LIMIT: usize = 4_000_000;

/// 자원 상한. 공개 인터넷에서 연결·메모리를 무한히 쓰게 만드는 공격을 막는다.
#[derive(Clone, Debug)]
pub struct NodeLimits {
    /// 동시에 받는 링크 수
    pub max_conns: usize,
    /// 한 IP에서 동시에 받는 링크 수 (NAT 뒤의 여러 사용자를 생각해 너무 낮추지 않는다)
    pub max_conns_per_ip: usize,
    /// 이 시간 동안 프레임이 하나도 오지 않은 링크는 닫는다 (클라이언트는 커버 트래픽을, 노드는 keepalive를 보낸다)
    pub idle_timeout: Duration,
    /// 게이트웨이: 클라이언트 링크 하나가 초당 보낼 수 있는 F_FORWARD 프레임 수 (순간 허용량은 두 배)
    pub client_frames_per_sec: f64,
    /// 게이트웨이: 한 출발지(IPv4 주소, IPv6 /64)의 모든 클라이언트 링크를 합쳐 초당 F_FORWARD 프레임 수
    pub client_frames_per_ip: f64,
    /// 노드 신원을 증명하지 않은 링크 하나가 초당 보낼 수 있는 F_PACKET 수. 증명한 노드(F_AUTH)는 제한하지 않는다.
    pub untrusted_packets_per_sec: f64,
    /// 같은 값을 한 출발지(IPv4 주소, IPv6 /64)의 모든 미인증 링크에 합쳐서 적용
    pub untrusted_packets_per_ip: f64,
    /// 노드 전체: 미인증 링크에서 받는 F_FORWARD + F_PACKET의 초당 합
    pub unauthenticated_frames_per_sec: f64,
    /// 모든 우편함에 쌓인 바이트 합의 상한
    pub mailbox_bytes: usize,
    /// 우편함 메시지의 수명, 그리고 링크가 끊긴 우편함을 지우기까지의 시간
    pub mailbox_ttl: Duration,
    /// 지연 대기 중인 패킷 수 상한 (패킷마다 약 14 KB)
    pub max_inflight: usize,
    /// 인증한 노드 하나(모든 링크 합계)가 초당 보낼 수 있는 F_PACKET 수 (순간 허용량은 두 배)
    pub node_packets_per_sec: f64,
    /// epoch마다 재전송 캐시에 넣을 수 있는 태그 수 (가득 차면 그 epoch의 새 패킷을 거부한다)
    pub replay_limit: usize,
    /// 출발지 하나(노드 또는 주소)가 재전송 캐시에서 쓸 수 있는 몫 (0..1)
    pub replay_share: f64,
}

impl Default for NodeLimits {
    fn default() -> Self {
        Self {
            max_conns: 4096,
            max_conns_per_ip: 32,
            idle_timeout: Duration::from_secs(120),
            client_frames_per_sec: 200.0,
            client_frames_per_ip: 1600.0,
            untrusted_packets_per_sec: 50.0,
            untrusted_packets_per_ip: 50.0,
            unauthenticated_frames_per_sec: 20_000.0,
            mailbox_bytes: 256 << 20,
            mailbox_ttl: MAILBOX_TTL,
            max_inflight: 32_768,
            node_packets_per_sec: 5000.0,
            replay_limit: REPLAY_LIMIT,
            replay_share: 0.25,
        }
    }
}

#[derive(Clone)]
pub struct NodeConfig {
    pub role: String,
    pub listen_host: String,
    pub port: u16,
    pub public_host: String,
    pub authorities: Vec<AuthoritySpec>,
    pub threshold: usize,
    pub loop_rate: f64,
    pub downstream_rate: f64,
    pub family: String,
    pub allow_private: bool,
    pub upstream_proxy: Option<(String, u16)>,
    pub name: String,
    pub limits: NodeLimits,
}

/// epoch 키 하나의 수명 동안 본 모든 태그. 절대 잊지 않고, 가득 차면 거부한다.
struct ReplayCache {
    tags: HashSet<[u8; 16]>,
    limit: usize,
    /// 출발지마다 이 epoch에 캐시에 넣은 태그 수
    per_source: HashMap<Source, usize>,
    /// 출발지 하나가 넣을 수 있는 태그 수 (limit × replay_share)
    quota: usize,
}

/// 패킷이 어디서 왔는가. 재전송 캐시의 몫을 나누는 단위.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// F_AUTH로 신원을 증명한 노드
    Node([u8; 16]),
    /// 증명하지 않은 링크의 출발지 (IPv4 주소 / IPv6 /64)
    Addr(IpAddr),
    /// 이 노드 자신 (루프 커버가 돌아옴, 자기에게 보낸 패킷)
    Local,
}

enum Verdict {
    Ok,
    Replay,
    Full,
    /// 이 출발지가 자기 몫을 다 썼다
    Quota,
}

impl ReplayCache {
    fn new(limit: usize, share: f64) -> Self {
        let quota = ((limit as f64) * share.clamp(0.0, 1.0)) as usize;
        Self { tags: HashSet::new(), limit, per_source: HashMap::new(), quota: quota.max(1) }
    }

    /// 재전송이면 거부. 아니면 넣는다. 출발지 하나는 캐시의 일부(quota)만 채울 수 있다: 악성 노드 하나가 유효한
    /// 패킷을 쏟아부어도 자기 몫만 채우고, 다른 노드의 패킷은 계속 처리된다 (외부 감사 10차).
    fn check(&mut self, tag: &[u8; 32], src: Source) -> Verdict {
        let mut t = [0u8; 16];
        t.copy_from_slice(&tag[..16]);
        if self.tags.contains(&t) {
            return Verdict::Replay;
        }
        if self.tags.len() >= self.limit {
            return Verdict::Full;
        }
        if src != Source::Local {
            let n = self.per_source.entry(src).or_default();
            if *n >= self.quota {
                return Verdict::Quota;
            }
            *n += 1;
        }
        self.tags.insert(t);
        Verdict::Ok
    }
}

struct Mailbox {
    queue: VecDeque<(Instant, Vec<u8>)>,
    link: Option<Arc<LinkTx>>,
    generation: u64,
    /// 링크가 끊긴 시각. mailbox_ttl 동안 다시 등록되지 않으면 지운다.
    idle_since: Option<Instant>,
}

impl Mailbox {
    fn new() -> Self {
        Self { queue: VecDeque::new(), link: None, generation: 0, idle_since: Some(Instant::now()) }
    }
}

/// 우편함은 REGISTER(비밀값 증명)로만 생긴다. 전달(DELIVER_MAILBOX)은 있는 우편함에만 쌓인다.
#[derive(Default)]
struct Mailboxes {
    map: HashMap<[u8; 16], Mailbox>,
    /// 모든 큐의 본문 바이트 합
    bytes: usize,
}

impl Mailboxes {
    fn pop(&mut self, id: &[u8; 16], ttl: Duration) -> Option<Option<Vec<u8>>> {
        let mb = self.map.get_mut(id)?;
        let mut out = None;
        while let Some((t, b)) = mb.queue.pop_front() {
            self.bytes -= b.len();
            if t.elapsed() < ttl {
                out = Some(b);
                break;
            }
        }
        Some(out)
    }

    /// 만료된 메시지와, 링크 없이 ttl이 지난 우편함을 지운다.
    fn gc(&mut self, ttl: Duration) {
        let mut freed = 0;
        self.map.retain(|_, mb| {
            while mb.queue.front().is_some_and(|(t, _)| t.elapsed() >= ttl) {
                if let Some((_, b)) = mb.queue.pop_front() {
                    freed += b.len();
                }
            }
            // 닫힌 링크는 없는 것으로 본다 (끊김을 늦게 알아챈 경우도 정리되게)
            if mb.link.as_ref().is_some_and(|l| l.is_closed()) {
                mb.link = None;
                mb.idle_since.get_or_insert_with(Instant::now);
            }
            let keep = mb.link.is_some() || mb.idle_since.is_none_or(|t| t.elapsed() < ttl);
            if !keep {
                freed += mb.queue.iter().map(|(_, b)| b.len()).sum::<usize>();
            }
            keep
        });
        self.bytes -= freed;
    }
}

/// 연결 수 세기 (전체, IP별). 가드가 drop되면 줄어든다.
#[derive(Default)]
pub(crate) struct ConnTracker {
    total: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

pub(crate) struct ConnGuard {
    t: Arc<ConnTracker>,
    ip: IpAddr,
}

impl ConnTracker {
    /// 전체 max개, 출발지 묶음(IPv4 주소, IPv6 /64)마다 per_ip개까지
    pub(crate) fn acquire(self: &Arc<Self>, ip: IpAddr, max: usize, per_ip: usize) -> Option<ConnGuard> {
        let ip = source_key(ip);
        let mut m = self.per_ip.lock().ok()?;
        if self.total.load(Ordering::Relaxed) >= max {
            return None;
        }
        let c = m.entry(ip).or_default();
        if *c >= per_ip {
            return None;
        }
        *c += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(ConnGuard { t: self.clone(), ip })
    }

    pub(crate) fn total(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.t.per_ip.lock() {
            if let Some(c) = m.get_mut(&self.ip) {
                *c -= 1;
                if *c == 0 {
                    m.remove(&self.ip);
                }
            }
        }
        self.t.total.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 출발지 묶음: IPv4는 주소, IPv6는 /64 (주소를 바꿔 가며 상한을 피하지 못하게). IPv4 매핑 IPv6는 IPv4로.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// 속도 제한 표 하나가 기억하는 출발지 묶음 수 (RATE-01). 거부될 요청도 출발지 항목을 만들므로, 주소를 많이 가진
/// 쪽(IPv6 /48 하나에 /64가 6만 5천 개)이 상한 없이 메모리를 늘리지 못하게 한다.
pub const RATE_TABLE_MAX: usize = 65_536;
/// 빈 버킷이 다시 가득 차는 시간 (2·rate개를 초당 rate개로). 이만큼 쓰지 않은 버킷은 새 버킷과 같아서 지워도 된다.
const BUCKET_REFILL: Duration = Duration::from_secs(2);

/// 출발지 묶음별로 공유하는 토큰 버킷
pub(crate) struct RateTable {
    rate: f64,
    max: usize,
    map: Mutex<RateInner>,
}

struct RateInner {
    buckets: HashMap<IpAddr, Bucket>,
    /// 표가 가득 찼을 때 처음 보는 출발지들이 함께 쓰는 버킷 (출발지 하나의 몫)
    overflow: Bucket,
    pruned: Option<Instant>,
}

impl RateTable {
    pub(crate) fn new(rate: f64) -> Self {
        Self::with_max(rate, RATE_TABLE_MAX)
    }

    pub(crate) fn with_max(rate: f64, max: usize) -> Self {
        let inner = RateInner { buckets: HashMap::new(), overflow: Bucket::new(rate), pruned: None };
        Self { rate, max: max.max(1), map: Mutex::new(inner) }
    }

    pub(crate) fn take(&self, src: IpAddr) -> bool {
        let Ok(mut m) = self.map.lock() else { return false };
        let m = &mut *m;
        let key = source_key(src);
        if let Some(b) = m.buckets.get_mut(&key) {
            return b.take();
        }
        if m.buckets.len() >= self.max {
            // 쉬고 있는 버킷을 지운다 (훑기는 초당 한 번까지). 그래도 가득 차면 새 출발지는 공유 버킷을 쓴다.
            if m.pruned.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                m.buckets.retain(|_, b| b.at.elapsed() < BUCKET_REFILL);
                m.pruned = Some(Instant::now());
            }
            if m.buckets.len() >= self.max {
                return m.overflow.take();
            }
        }
        m.buckets.entry(key).or_insert_with(|| Bucket::new(self.rate)).take()
    }

    /// 가득 찬(한동안 쓰지 않은) 버킷을 지운다
    pub(crate) fn gc(&self) {
        if let Ok(mut m) = self.map.lock() {
            m.buckets.retain(|_, b| b.at.elapsed() < BUCKET_REFILL);
        }
    }

    /// 기억하는 출발지 수 (테스트용)
    #[cfg(test)]
    fn sources(&self) -> usize {
        self.map.lock().map(|m| m.buckets.len()).unwrap_or(0)
    }
}

/// 초당 rate개, 순간 2·rate개까지 허용하는 토큰 버킷
struct Bucket {
    rate: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: f64) -> Self {
        Self { rate, tokens: 2.0 * rate, at: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * self.rate).min(2.0 * self.rate);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// 수신 링크의 노드 인증 상태. F_AUTH의 서명을 합의에 있는 그 노드의 신원 키로 검증한다. 처음 받을 때 내 합의가
/// 그 노드를 아직 모르면, 합의가 바뀔 때마다 다시 검증한다.
#[derive(Default)]
struct LinkAuth {
    claim: Option<([u8; 16], Vec<u8>)>,
    verified: bool,
    checked_at: Option<u64>,
}

impl LinkAuth {
    fn claim(&mut self, body: &[u8]) {
        if self.claim.is_none() && body.len() >= W::AUTH_LEN {
            let mut id = [0u8; 16];
            id.copy_from_slice(&body[..16]);
            self.claim = Some((id, body[16..W::AUTH_LEN].to_vec()));
        }
    }

    /// 검증된 노드 id (trusted가 참일 때만 의미가 있다)
    fn node_id(&self) -> [u8; 16] {
        self.claim.as_ref().map_or([0; 16], |c| c.0)
    }

    /// 이 링크가 지금 합의에 있는 노드의 것인가. 결과는 합의 주기(valid_after)마다 한 번 계산한다: 주기가 바뀌면
    /// 노드가 아직 목록에 있는지와 서명을 다시 확인한다. 목록에서 빠진 노드(폐기·키 유출)의 링크는 그 주기부터
    /// 미인증 링크로 강등된다 (외부 감사 11차).
    fn trusted(&mut self, node: &Node, binding: &[u8; 32]) -> bool {
        let Some((id, sig)) = &self.claim else { return false };
        let Some(c) = node.consensus() else { return false };
        if self.checked_at == Some(c.valid_after) {
            return self.verified;
        }
        self.checked_at = Some(c.valid_after);
        let was = self.verified;
        self.verified = c.nodes.get(id).is_some_and(|d| C::ed_verify(&d.identity_pk, sig, &W::auth_message(binding)));
        if was && !self.verified {
            tracing::info!(
                "{}: node {} left the consensus; its link is now untrusted",
                node.cfg.name,
                hex::encode(&id[..4])
            );
        }
        self.verified
    }
}

/// 지연 대기 중인 패킷 하나. drop되면 수가 줄어든다.
struct Inflight(Arc<AtomicUsize>);

impl Drop for Inflight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct NodeStats {
    pub input: AtomicU64,
    pub relayed: AtomicU64,
    pub delivered: AtomicU64,
    pub dropped: AtomicU64,
    pub replays: AtomicU64,
    pub undecryptable: AtomicU64,
    pub loops_absorbed: AtomicU64,
    pub replay_cache_full: AtomicU64,
    pub send_failed: AtomicU64,
    /// 연결 상한으로 거절한 연결
    pub conns_refused: AtomicU64,
    /// 속도 제한으로 버린 프레임
    pub rate_limited: AtomicU64,
    /// 지연 대기 상한·우편함 예산을 넘어 버린 패킷
    pub overload_dropped: AtomicU64,
    /// 없는 우편함으로 온 전달
    pub no_mailbox: AtomicU64,
    /// 출발지가 재전송 캐시의 자기 몫을 다 써서 거부한 패킷
    pub replay_quota_refused: AtomicU64,
}

pub struct Node {
    pub cfg: NodeConfig,
    pub keys: NodeKeys,
    link_kem: C::DecapKey,
    epoch_keys: Mutex<BTreeMap<u64, Arc<HopKey>>>,
    replays: Mutex<HashMap<u64, ReplayCache>>,
    pub consensus: RwLock<Option<Arc<Consensus>>>,
    pool: tokio::sync::Mutex<HashMap<[u8; 16], Arc<LinkTx>>>,
    mailboxes: Mutex<Mailboxes>,
    conns: Arc<ConnTracker>,
    inflight: Arc<AtomicUsize>,
    forward_per_ip: RateTable,
    untrusted_per_ip: RateTable,
    unauthenticated: Mutex<Bucket>,
    /// 인증한 노드별 F_PACKET 버킷
    node_rate: Mutex<HashMap<[u8; 16], Bucket>>,
    mailbox_notify: Notify,
    pub exit: Option<Arc<ExitService>>,
    pub stats: NodeStats,
    /// 알 수 없는 다음 홉을 만났을 때의 즉시 갱신 (2초에 한 번까지).
    stale_refresh: tokio::sync::Mutex<Option<Instant>>,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::NodeHooks,
}

impl Node {
    pub fn new(cfg: NodeConfig, keys: NodeKeys) -> Result<Arc<Self>, NetError> {
        if cfg.public_host.parse::<IpAddr>().is_err() {
            return Err(NetError::Other(format!(
                "public host {:?} must be an IP address (descriptors with host names are refused)",
                cfg.public_host
            )));
        }
        let link_kem = keys.link_kem()?;
        let (tx, rx) = mpsc::channel::<([u8; 16], Vec<u8>)>(4096);
        let exit = (cfg.role == "exit").then(|| {
            ExitService::new(
                Mode::Exit { allow_private: cfg.allow_private, upstream: cfg.upstream_proxy.clone() },
                tx,
                None,
            )
        });
        let lim = cfg.limits.clone();
        let node = Arc::new(Self {
            cfg,
            keys,
            link_kem,
            epoch_keys: Mutex::new(BTreeMap::new()),
            replays: Mutex::new(HashMap::new()),
            consensus: RwLock::new(None),
            pool: tokio::sync::Mutex::new(HashMap::new()),
            mailboxes: Mutex::new(Mailboxes::default()),
            conns: Arc::default(),
            inflight: Arc::default(),
            forward_per_ip: RateTable::new(lim.client_frames_per_ip),
            untrusted_per_ip: RateTable::new(lim.untrusted_packets_per_ip),
            unauthenticated: Mutex::new(Bucket::new(lim.unauthenticated_frames_per_sec)),
            node_rate: Mutex::new(HashMap::new()),
            mailbox_notify: Notify::new(),
            exit,
            stats: NodeStats::default(),
            stale_refresh: tokio::sync::Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            hooks: Default::default(),
        });
        node.rotate();
        // 출구 서비스가 내보내는 SURB 응답 패킷을 망으로
        let weak = Arc::downgrade(&node);
        let mut rx = rx;
        tokio::spawn(async move {
            while let Some((first, pkt)) = rx.recv().await {
                let Some(n) = weak.upgrade() else { break };
                n.send_packet(first, pkt).await;
            }
        });
        Ok(node)
    }

    pub fn node_id(&self) -> [u8; 16] {
        self.keys.node_id()
    }

    fn rotate(&self) -> bool {
        let e = current_epoch();
        let mut changed = false;
        let (Ok(mut keys), Ok(mut reps)) = (self.epoch_keys.lock(), self.replays.lock()) else { return false };
        for x in [e, e + 1] {
            if let std::collections::btree_map::Entry::Vacant(v) = keys.entry(x) {
                v.insert(Arc::new(HopKey::generate()));
                reps.insert(x, ReplayCache::new(self.cfg.limits.replay_limit, self.cfg.limits.replay_share));
                changed = true;
            }
        }
        let old: Vec<u64> = keys.keys().copied().filter(|x| *x + 1 < e).collect();
        for x in old {
            keys.remove(&x); // HopKey의 비밀은 drop 시 zeroize된다
            reps.remove(&x);
            changed = true;
        }
        changed
    }

    pub fn descriptor(&self) -> Descriptor {
        let e = current_epoch();
        let epochs: BTreeMap<u64, Vec<u8>> = self
            .epoch_keys
            .lock()
            .map(|k| k.iter().filter(|(x, _)| **x == e || **x == e + 1).map(|(x, k)| (*x, k.public.clone())).collect())
            .unwrap_or_default();
        let cur = epochs.get(&e).cloned().unwrap_or_default();
        let mut d = Descriptor {
            node_id: self.node_id(),
            role: self.cfg.role.clone(),
            host: self.cfg.public_host.clone(),
            port: self.cfg.port,
            identity_pk: self.keys.identity_pk.to_vec(),
            sphinx_pk: cur,
            link_pk: self.keys.link_pk.to_vec(),
            mlkem_pk: self.keys.mlkem_pk.clone(),
            published: mosaic_core::directory::unix_now(),
            exit_policy: self.exit.as_ref().map_or_else(|| json!({}), |x| x.policy()),
            sig: vec![],
            layer: -1,
            sphinx_epochs: epochs,
            family: self.cfg.family.chars().take(64).collect(),
        };
        d.sign(&self.keys.identity_sk);
        d
    }

    pub async fn start(self: &Arc<Self>) -> Result<(), NetError> {
        let listener = TcpListener::bind((self.cfg.listen_host.as_str(), self.cfg.port)).await?;
        // 권한 서버가 등록 때 이 주소로 핸드셰이크를 해 보므로, 등록 전에 연결을 받기 시작한다.
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let (stream, addr) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => {
                        sleep(Duration::from_millis(50)).await; // 파일 기술자 고갈 등: 바쁜 반복을 피한다
                        continue;
                    }
                };
                let Some(guard) = me.conns.acquire(addr.ip(), me.cfg.limits.max_conns, me.cfg.limits.max_conns_per_ip)
                else {
                    me.stats.conns_refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let n = me.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    n.on_conn(stream, addr.ip()).await;
                });
            }
        });
        // 첫 기술자부터 epoch 키를 실어야 한다. 그렇지 않으면 초기 합의를 받은 클라이언트가 쓸 수 없는 키로 암호화한다.
        self.rotate();
        register(&self.cfg.authorities, &self.descriptor()).await;
        let me = self.clone();
        tokio::spawn(async move { me.maintenance().await });
        if self.cfg.loop_rate > 0.0 && (self.cfg.role == "mix" || self.cfg.role == "gateway") {
            let me = self.clone();
            tokio::spawn(async move { me.loop_cover().await });
        }
        tracing::info!("{} listening on {}:{}", self.cfg.name, self.cfg.listen_host, self.cfg.port);
        Ok(())
    }

    pub async fn refresh(&self) {
        match fetch_consensus(&self.cfg.authorities, self.cfg.threshold).await {
            Ok(c) => {
                if let Ok(mut g) = self.consensus.write() {
                    // 이미 받은 것보다 옛 주기의 문서로는 바꾸지 않는다 (재전송된 옛 문서로 되돌리기 방지)
                    if g.as_ref().is_none_or(|o| c.valid_after >= o.valid_after) {
                        *g = Some(Arc::new(c));
                    }
                }
            }
            Err(e) => tracing::warn!("{}: consensus fetch failed: {e}", self.cfg.name),
        }
    }

    /// 알 수 없는 다음 홉을 만났을 때. 내 합의가 지난 주기의 것이면 바로 새 주기 문서를 받는다 (클라이언트가 나보다
    /// 먼저 새 주기 목록을 받은 경우). 같은 주기라면 다시 받아도 같은 목록이므로, 권한 서버에 닿지 못했던 경우를
    /// 위한 재시도만 2초에 한 번 한다. 잠금 덕분에 동시에 기다리는 패킷이 많아도 한 번만 받는다.
    async fn refresh_if_stale(&self) {
        let mut g = self.stale_refresh.lock().await;
        let stale = self.consensus().is_none_or(|c| c.stale(crate::period_start()));
        if !stale && g.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
            return;
        }
        *g = Some(Instant::now());
        self.refresh().await;
    }

    pub fn consensus(&self) -> Option<Arc<Consensus>> {
        self.consensus.read().ok().and_then(|g| g.clone())
    }

    async fn maintenance(self: Arc<Self>) {
        let mut last_refresh = Instant::now() - Duration::from_secs(3600);
        let mut last_register = Instant::now();
        let mut last_log = Instant::now();
        let mut last_keepalive = Instant::now();
        let mut anomalies = [0u64; 8];
        loop {
            if last_log.elapsed() > Duration::from_secs(20) {
                self.log_anomalies(&mut anomalies);
                last_log = Instant::now();
            }
            if let Ok(mut mbs) = self.mailboxes.lock() {
                mbs.gc(self.cfg.limits.mailbox_ttl);
            }
            self.forward_per_ip.gc();
            if let Ok(mut m) = self.node_rate.lock() {
                m.retain(|_, b| b.at.elapsed() < Duration::from_secs(60));
            }
            self.untrusted_per_ip.gc();
            // 보내는 쪽 링크가 조용해도 상대의 유휴 시간 제한에 닫히지 않게 (닫힌 링크에 쓴 패킷은 사라질 수 있다)
            if last_keepalive.elapsed() > self.cfg.limits.idle_timeout / 4 {
                let links: Vec<Arc<LinkTx>> = self.pool.lock().await.values().cloned().collect();
                for l in links {
                    if !l.is_closed() && l.send(W::F_DUMMY, b"").await.is_err() {
                        l.mark_closed();
                    }
                }
                last_keepalive = Instant::now();
            }
            let rotated = self.rotate();
            if rotated || last_register.elapsed() > Duration::from_secs(300) {
                register(&self.cfg.authorities, &self.descriptor()).await;
                last_register = Instant::now();
            }
            // 새 주기가 시작되면 곧바로 그 주기의 목록을 받는다 (틱이 2초 이하이므로 경계 직후)
            let fresh = self.consensus().is_some_and(|c| c.usable() && !c.stale(crate::period_start()));
            if rotated || !fresh || last_refresh.elapsed() > Duration::from_secs(60) {
                self.refresh().await;
                last_refresh = Instant::now();
            }
            sleep(Duration::from_secs_f64((epoch_len() as f64 / 8.0).clamp(0.25, 2.0))).await;
        }
    }

    async fn on_conn(self: Arc<Self>, stream: tokio::net::TcpStream, peer: IpAddr) {
        let Ok((tx, mut rx)) = link::accept(stream, &self.keys.link_sk, &self.link_kem).await else { return };
        let mut mailbox: Option<[u8; 16]> = None;
        let lim = &self.cfg.limits;
        let mut forward_bucket = Bucket::new(lim.client_frames_per_sec);
        let mut packet_bucket = Bucket::new(lim.untrusted_packets_per_sec);
        // 노드 신원 (F_AUTH). 출발지 IP로는 신뢰하지 않는다: 같은 IP를 쓰는 다른 접속자도 있을 수 있다.
        let mut auth = LinkAuth::default();
        loop {
            let Ok(Ok((ftype, body))) = timeout(lim.idle_timeout, rx.recv()).await else { break };
            match ftype {
                W::F_AUTH => auth.claim(&body),
                W::F_PACKET => {
                    let src = if auth.trusted(&self, &tx.binding) {
                        let id = auth.node_id();
                        // 인증한 노드도 제한한다 (높게): 악성 노드가 재전송 캐시를 빠르게 채우지 못하게
                        if !self.take_node(&id) {
                            self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Source::Node(id)
                    } else {
                        let ok =
                            packet_bucket.take() && self.untrusted_per_ip.take(peer) && self.take_unauthenticated();
                        if !ok {
                            self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Source::Addr(source_key(peer))
                    };
                    self.on_packet_from(body[..S::PACKET_LEN.min(body.len())].to_vec(), src);
                }
                W::F_FORWARD if self.cfg.role == "gateway" && mailbox.is_some() && body.len() >= 16 + S::PACKET_LEN => {
                    if !(forward_bucket.take() && self.forward_per_ip.take(peer) && self.take_unauthenticated()) {
                        self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some(slot) = self.reserve_inflight() else { continue };
                    // 클라이언트 패킷(v2에서 게이트웨이는 Sphinx 홉이 아니다)과 서비스의 SURB 응답: 자기 지연 후 첫 홉으로
                    let mut target = [0u8; 16];
                    target.copy_from_slice(&body[..16]);
                    // 첫 홉을 내 합의가 아직 모를 수 있다 (클라이언트가 더 새 합의를 받았을 때). 버리지 않고 전달 경로로
                    // 넘긴다: send_packet이 합의를 즉시 다시 받아 찾고, 그래도 없으면 send_failed로 센다.
                    let pkt = body[16..16 + S::PACKET_LEN].to_vec();
                    let me = self.clone();
                    let delay = C::expovariate(1.0 / GATEWAY_MEAN_DELAY);
                    tokio::spawn(async move {
                        let _slot = slot;
                        sleep(Duration::from_secs_f64(delay)).await;
                        me.forward(target, pkt).await;
                    });
                }
                // 링크 하나에 우편함 하나. 클라이언트는 게이트웨이 링크마다 한 번만 등록한다. 여러 번 받으면 앞서 등록한
                // 우편함이 링크에 묶인 채 남아 GC되지 않았다 (외부 감사 MOSAIC-02).
                W::F_REGISTER if self.cfg.role == "gateway" && mailbox.is_none() => {
                    let id = W::mailbox_id(&body[..32.min(body.len())]); // 비밀값 증명
                    let gen = {
                        let Ok(mut mbs) = self.mailboxes.lock() else { break };
                        if !mbs.map.contains_key(&id) && mbs.map.len() >= MAX_MAILBOXES {
                            continue;
                        }
                        let mb = mbs.map.entry(id).or_insert_with(Mailbox::new);
                        mb.generation += 1;
                        mb.link = Some(tx.clone());
                        mb.idle_since = None;
                        mb.generation
                    };
                    mailbox = Some(id);
                    let me = self.clone();
                    let link = tx.clone();
                    tokio::spawn(async move { me.downstream(id, link, gen).await });
                }
                _ => {} // F_DUMMY 등
            }
        }
        tx.mark_closed();
        if let (Some(id), Ok(mut mbs)) = (mailbox, self.mailboxes.lock()) {
            if let Some(mb) = mbs.map.get_mut(&id) {
                if mb.link.as_ref().is_some_and(|l| Arc::ptr_eq(l, &tx)) {
                    mb.link = None;
                    mb.idle_since = Some(Instant::now());
                }
            }
        }
    }

    fn take_node(&self, id: &[u8; 16]) -> bool {
        let Ok(mut m) = self.node_rate.lock() else { return false };
        let rate = self.cfg.limits.node_packets_per_sec;
        m.entry(*id).or_insert_with(|| Bucket::new(rate)).take()
    }

    fn take_unauthenticated(&self) -> bool {
        self.unauthenticated.lock().is_ok_and(|mut b| b.take())
    }

    /// 지연 대기 칸 하나를 잡는다. 상한을 넘으면 None (패킷을 버린다).
    fn reserve_inflight(&self) -> Option<Inflight> {
        if self.inflight.fetch_add(1, Ordering::Relaxed) >= self.cfg.limits.max_inflight {
            self.inflight.fetch_sub(1, Ordering::Relaxed);
            self.stats.overload_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Inflight(self.inflight.clone()))
    }

    /// (우편함 수, 쌓인 바이트) — 지표용
    pub fn mailbox_usage(&self) -> (usize, usize) {
        self.mailboxes.lock().map(|m| (m.map.len(), m.bytes)).unwrap_or((0, 0))
    }

    /// 지금 열린 링크 수 — 지표용
    pub fn open_conns(&self) -> usize {
        self.conns.total.load(Ordering::Relaxed)
    }

    /// 지금 epoch의 재전송 캐시에 든 태그 수 — 지표용
    pub fn replay_cache_len(&self) -> usize {
        self.replays.lock().map(|r| r.get(&current_epoch()).map_or(0, |c| c.tags.len())).unwrap_or(0)
    }

    /// (테스트) 우편함 GC를 지금 돌린다
    #[cfg(feature = "test-hooks")]
    pub fn test_gc_mailboxes(&self) {
        if let Ok(mut m) = self.mailboxes.lock() {
            m.gc(self.cfg.limits.mailbox_ttl);
        }
    }

    /// (테스트) 우편함이 있는가
    #[cfg(feature = "test-hooks")]
    pub fn test_has_mailbox(&self, id: &[u8; 16]) -> bool {
        self.mailboxes.lock().is_ok_and(|m| m.map.contains_key(id))
    }

    /// (테스트) 지금 보관 중인 epoch 키
    #[cfg(feature = "test-hooks")]
    pub fn test_epoch_keys(&self) -> Vec<(u64, Arc<HopKey>)> {
        self.epoch_keys.lock().map(|k| k.iter().map(|(x, k)| (*x, k.clone())).collect()).unwrap_or_default()
    }

    /// (테스트) 시작하지 않은 노드의 epoch 키를 준비한다
    #[cfg(feature = "test-hooks")]
    pub fn test_rotate(&self) -> bool {
        self.rotate()
    }

    /// (테스트) 게이트웨이 우편함에 본문을 넣는다
    #[cfg(feature = "test-hooks")]
    pub fn test_put_mailbox(&self, id: [u8; 16], body: Vec<u8>) {
        if let Ok(mut mbs) = self.mailboxes.lock() {
            mbs.bytes += body.len();
            let mb = mbs.map.entry(id).or_insert_with(Mailbox::new);
            mb.queue.push_back((Instant::now(), body));
        }
        self.mailbox_notify.notify_waiters();
    }

    /// (테스트) 우편함에 연결된 링크가 있는가
    #[cfg(feature = "test-hooks")]
    pub fn test_mailbox_linked(&self, id: &[u8; 16]) -> bool {
        self.mailboxes.lock().map(|m| m.map.get(id).is_some_and(|mb| mb.link.is_some())).unwrap_or(false)
    }

    /// 이 노드 자신에게서 온 패킷 (루프 커버, 자기에게 보낸 패킷)
    pub fn on_packet(self: &Arc<Self>, packet: Vec<u8>) {
        self.on_packet_from(packet, Source::Local);
    }

    pub fn on_packet_from(self: &Arc<Self>, packet: Vec<u8>, src: Source) {
        #[cfg(feature = "test-hooks")]
        if !crate::hooks::filter(&self.hooks.on_packet, &packet) {
            return;
        }
        self.stats.input.fetch_add(1, Ordering::Relaxed);
        let e = current_epoch();
        let keys: Vec<(u64, Arc<HopKey>)> = match self.epoch_keys.lock() {
            Ok(k) => {
                let mut v: Vec<(u64, Arc<HopKey>)> = k.iter().map(|(x, k)| (*x, k.clone())).collect();
                v.sort_by_key(|(x, _)| (*x != e, std::cmp::Reverse(*x)));
                v
            }
            Err(_) => return,
        };
        let mut found = None;
        for (x, k) in keys {
            if let Ok(p) = S::process_packet(&k, &packet) {
                found = Some((x, p));
                break;
            }
        }
        let Some((epoch, p)) = found else {
            self.stats.undecryptable.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let verdict = match self.replays.lock() {
            Ok(mut r) => r.get_mut(&epoch).map_or(Verdict::Full, |c| c.check(&p.tag, src)),
            Err(_) => Verdict::Full,
        };
        match verdict {
            Verdict::Replay => {
                self.stats.replays.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Verdict::Full => {
                self.stats.replay_cache_full.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Verdict::Quota => {
                self.stats.replay_quota_refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Verdict::Ok => {}
        }
        let r: Routing = p.routing;
        match r.flag {
            S::RELAY => {
                if let Some(next) = p.packet {
                    let Some(slot) = self.reserve_inflight() else { return };
                    let me = self.clone();
                    let delay = Duration::from_millis(u64::from(r.delay_ms.min(MAX_DELAY_MS)));
                    tokio::spawn(async move {
                        let _slot = slot;
                        sleep(delay).await;
                        me.forward(r.target, next).await;
                    });
                }
            }
            S::DELIVER_EXIT if self.exit.is_some() => {
                self.stats.delivered.fetch_add(1, Ordering::Relaxed);
                if let Some(x) = &self.exit {
                    x.on_payload(&p.payload);
                }
            }
            S::DELIVER_ENDPOINT if self.exit.is_some() => {
                self.stats.delivered.fetch_add(1, Ordering::Relaxed);
                if let Some(x) = &self.exit {
                    x.on_endpoint_payload(&p.payload);
                }
            }
            S::DELIVER_MAILBOX if self.cfg.role == "gateway" => {
                let mut body = r.extra[..S::SURB_ID_LEN].to_vec();
                body.extend_from_slice(&p.payload);
                let Ok(mut mbs) = self.mailboxes.lock() else { return };
                if mbs.bytes + body.len() > self.cfg.limits.mailbox_bytes {
                    self.stats.overload_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let Mailboxes { map, bytes } = &mut *mbs;
                let Some(mb) = map.get_mut(&r.target) else {
                    // 등록되지 않은 우편함: 만들지 않는다 (아무나 우편함을 만들어 메모리를 채울 수 없게)
                    self.stats.no_mailbox.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                self.stats.delivered.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "test-hooks")]
                crate::hooks::spy(&self.hooks.on_mailbox, &body);
                *bytes += body.len();
                mb.queue.push_back((Instant::now(), body));
                while mb.queue.len() > MAILBOX_LIMIT {
                    if let Some((_, b)) = mb.queue.pop_front() {
                        *bytes -= b.len();
                    }
                }
                drop(mbs);
                self.mailbox_notify.notify_waiters();
            }
            S::FINAL_DROP => {
                self.stats.loops_absorbed.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn forward(self: Arc<Self>, target: [u8; 16], pkt: Vec<u8>) {
        self.stats.relayed.fetch_add(1, Ordering::Relaxed);
        self.send_packet(target, pkt).await;
    }

    pub async fn send_packet(self: &Arc<Self>, target: [u8; 16], pkt: Vec<u8>) {
        if target == self.node_id() {
            self.on_packet(pkt);
            return;
        }
        if !self.consensus().is_some_and(|c| c.nodes.contains_key(&target)) {
            // 내 합의가 상대 노드 등록 전에 받은 부분본일 수 있다 → 즉시 다시 받는다 (속도 제한)
            self.refresh_if_stale().await;
        }
        let mut why = "no link (not in consensus, or connect failed)";
        for _ in 0..2 {
            let Some(link) = self.link_to(&target).await else { break };
            if link.send(W::F_PACKET, &pkt).await.is_ok() {
                return;
            }
            why = "link send failed";
            link.mark_closed();
        }
        let n = self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
        if n < 20 {
            let known = self.consensus().map(|c| (c.nodes.contains_key(&target), c.nodes.len()));
            tracing::warn!(
                "{}: dropped packet to {}: {why} (in consensus, size: {known:?})",
                self.cfg.name,
                hex::encode(&target[..4])
            );
        }
    }

    /// 이상 카운터(복호 실패·재전송·드롭·전송 실패)가 늘었으면 기록한다. 패킷 손실을 진단할 수 있게.
    fn log_anomalies(&self, last: &mut [u64; 8]) {
        let s = &self.stats;
        let now = [
            s.undecryptable.load(Ordering::Relaxed),
            s.replays.load(Ordering::Relaxed),
            s.dropped.load(Ordering::Relaxed),
            s.send_failed.load(Ordering::Relaxed),
            s.replay_cache_full.load(Ordering::Relaxed),
            s.conns_refused.load(Ordering::Relaxed),
            s.rate_limited.load(Ordering::Relaxed),
            s.overload_dropped.load(Ordering::Relaxed),
        ];
        if now != *last {
            tracing::warn!(
                "{}: undecryptable={} replays={} dropped={} send_failed={} replay_cache_full={} conns_refused={} \
                 rate_limited={} overload_dropped={} (input={})",
                self.cfg.name,
                now[0],
                now[1],
                now[2],
                now[3],
                now[4],
                now[5],
                now[6],
                now[7],
                s.input.load(Ordering::Relaxed)
            );
            *last = now;
        }
        let fill = self.replay_cache_len();
        if fill > REPLAY_LIMIT / 2 {
            tracing::warn!(
                "{}: replay cache for this epoch is {}% full; when full, new packets are refused until the next epoch",
                self.cfg.name,
                fill * 100 / REPLAY_LIMIT
            );
        }
    }

    async fn link_to(&self, target: &[u8; 16]) -> Option<Arc<LinkTx>> {
        let mut pool = self.pool.lock().await;
        if let Some(l) = pool.get(target).filter(|l| !l.is_closed()) {
            return Some(l.clone());
        }
        let d = self.consensus()?.nodes.get(target)?.clone();
        let x: [u8; 32] = d.link_pk.as_slice().try_into().ok()?;
        match link::connect(&d.host, d.port, &x, &d.mlkem_pk).await {
            Ok((tx, mut rx)) => {
                // 노드 신원 증명: 상대가 이 링크의 패킷을 노드 트래픽으로 받게 (속도 제한 면제)
                let mut auth = self.node_id().to_vec();
                auth.extend_from_slice(&C::ed_sign(&self.keys.identity_sk, &W::auth_message(&tx.binding)));
                if tx.send(W::F_AUTH, &auth).await.is_err() {
                    return None;
                }
                // 송신 전용 링크지만, 상대가 닫으면 알 수 있게 읽기 태스크를 둔다
                let tx2 = tx.clone();
                tokio::spawn(async move {
                    while rx.recv().await.is_ok() {}
                    tx2.mark_closed();
                });
                pool.insert(*target, tx.clone());
                Some(tx)
            }
            Err(e) => {
                tracing::warn!("{}: connect to {} failed: {e}", self.cfg.name, hex::encode(&target[..4]));
                None
            }
        }
    }

    /// 게이트웨이 → 클라이언트: λ_down Poisson 송출, 실제 메시지가 없으면 더미.
    async fn downstream(self: Arc<Self>, id: [u8; 16], link: Arc<LinkTx>, gen: u64) {
        let rate = self.cfg.downstream_rate.max(0.1);
        loop {
            sleep(Duration::from_secs_f64(C::expovariate(rate))).await;
            let body = {
                let Ok(mut mbs) = self.mailboxes.lock() else { return };
                let Some(mb) = mbs.map.get_mut(&id) else { return };
                if mb.generation != gen || link.is_closed() {
                    if link.is_closed() && mb.link.as_ref().is_some_and(|l| Arc::ptr_eq(l, &link)) {
                        mb.link = None;
                        mb.idle_since = Some(Instant::now());
                    }
                    return;
                }
                mbs.pop(&id, self.cfg.limits.mailbox_ttl).flatten()
            };
            let res = match body {
                Some(b) => link.send(W::F_DELIVER, &b).await,
                None => link.send(W::F_DUMMY, b"").await,
            };
            if res.is_err() {
                link.mark_closed();
                return;
            }
        }
    }

    async fn loop_cover(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs_f64(C::expovariate(self.cfg.loop_rate))).await;
            let Some(c) = self.consensus() else { continue };
            if !c.usable() {
                continue;
            }
            let Some(me) = c.nodes.get(&self.node_id()) else { continue };
            let e = current_epoch();
            let mut path: Vec<&Descriptor> = (0..3)
                .filter_map(|l| {
                    let layer = c.layer(l);
                    (!layer.is_empty()).then(|| layer[C::uniform(layer.len())])
                })
                .collect();
            if path.len() != 3 {
                continue;
            }
            path.push(me);
            let hops: Vec<S::Hop> =
                path.iter().map(|d| S::Hop { node_id: d.node_id, bundle: d.sphinx_key(e).to_vec() }).collect();
            let mut routes: Vec<Routing> = (0..3)
                .map(|i| Routing::new(S::RELAY, (C::expovariate(1.0 / 50.0)) as u32, &path[i + 1].node_id, b""))
                .collect();
            routes.push(Routing::new(S::FINAL_DROP, 0, b"", b""));
            if let Ok((pkt, _)) = S::create_packet(&hops, &routes, b"") {
                let first = path[0].node_id;
                self.send_packet(first, pkt).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RATE-01: the per-source tables stay bounded however many sources show up; sources over the cap share one
    /// source's budget, idle buckets (equal to fresh ones) are dropped, and known sources keep their own bucket.
    #[test]
    fn rate_table_is_bounded() {
        let t = RateTable::with_max(1.0, 100);
        let v6 = |i: u32| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, (i >> 16) as u16, i as u16, 0, 0, 0, 1));
        let known = v6(0);
        assert!(t.take(known));
        for i in 1..10_000 {
            t.take(v6(i));
        }
        assert_eq!(t.sources(), 100, "capped");
        // the overflow bucket allows a burst of 2, then 1/s, for every new source together
        assert!(!t.take(v6(20_000)) && !t.take(v6(20_001)));
        assert!(t.take(known), "a known source keeps its own bucket");
        // addresses in the same /64 are one source
        let same = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 1, 2, 3, 4));
        assert!(!t.take(same), "same /64 as `known`: one bucket, whose burst of 2 is used up");
        // idle buckets are dropped
        {
            let mut m = t.map.lock().unwrap();
            for b in m.buckets.values_mut() {
                b.at = Instant::now().checked_sub(BUCKET_REFILL).unwrap();
            }
        }
        t.gc();
        assert_eq!(t.sources(), 0);
        assert!(t.take(v6(30_000)), "room again");
    }

    /// 재전송 캐시는 키가 살아 있는 동안 아무것도 잊지 않고, 가득 차면 새 패킷을 거부한다 (fail-closed).
    #[test]
    fn replay_cache_never_forgets_and_fails_closed() {
        let mut rc = ReplayCache::new(1000, 1.0);
        let first: [u8; 32] = C::rand_bytes();
        assert!(matches!(rc.check(&first, Source::Local), Verdict::Ok));
        for _ in 0..999 {
            assert!(matches!(rc.check(&C::rand_bytes(), Source::Local), Verdict::Ok));
        }
        assert!(matches!(rc.check(&C::rand_bytes(), Source::Local), Verdict::Full));
        assert!(matches!(rc.check(&first, Source::Local), Verdict::Replay));
    }

    /// 출발지 하나는 캐시의 몫만 채운다: 악성 노드가 몫을 다 써도 다른 노드의 패킷은 들어간다.
    #[test]
    fn replay_cache_shares_per_source() {
        let mut rc = ReplayCache::new(100, 0.25);
        let evil = Source::Node([1; 16]);
        let mut refused = 0;
        for _ in 0..100 {
            if matches!(rc.check(&C::rand_bytes(), evil), Verdict::Quota) {
                refused += 1;
            }
        }
        assert_eq!(refused, 75, "the attacker fills only its 25 % share");
        assert!(matches!(rc.check(&C::rand_bytes(), Source::Node([2; 16])), Verdict::Ok), "honest nodes go on");
        assert!(matches!(rc.check(&C::rand_bytes(), Source::Addr([9, 9, 9, 9].into())), Verdict::Ok));
    }
}
