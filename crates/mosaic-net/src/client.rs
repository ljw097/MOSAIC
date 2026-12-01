//! MOSAIC 클라이언트:
//! 게이트웨이 링크별 Poisson 송신(실제/루프/드롭), 독립 그룹 경로, k-of-n 분할, epoch SURB 묶음과 슬로 스타트,
//! 재조립, .mosaic·다중 입구 목적지의 E2E 래칫.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mosaic_core::cells::{self as K, Cell};
use mosaic_core::crypto as C;
use mosaic_core::directory::{Consensus, Descriptor, EndpointDescriptor, ServiceDescriptor};
use mosaic_core::e2e::{self as E, ClientSession};
use mosaic_core::sphinx::{self as S, Routing, SurbKeys};
use mosaic_core::split::{self as P, Reassembler};
use mosaic_core::wire as W;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

use crate::directory_net::{fetch_consensus, AuthoritySpec};
use crate::exit::{entry_header, piece_cap};
use crate::link::{self, LinkTx};
use crate::{current_epoch, epoch_len, NetError};

pub const INITIAL_SETS: usize = 2;

#[derive(Clone, Debug)]
pub struct Profile {
    pub name: &'static str,
    pub rate_payload: f64,
    pub rate_loop: f64,
    pub rate_drop: f64,
    pub mean_delay_ms: f64,
    pub window: usize,
    pub gateways: usize,
    pub split_k: (usize, usize),
    pub split_extra: (usize, usize),
    pub reply_k: usize,
    pub reply_n: usize,
}

pub fn profile(name: &str) -> Profile {
    match name {
        "balanced" => Profile {
            name: "balanced",
            rate_payload: 10.0,
            rate_loop: 1.5,
            rate_drop: 1.5,
            mean_delay_ms: 100.0,
            window: 8,
            gateways: 2,
            split_k: (2, 3),
            split_extra: (1, 2),
            reply_k: 3,
            reply_n: 4,
        },
        "paranoid" => Profile {
            name: "paranoid",
            rate_payload: 6.0,
            rate_loop: 2.0,
            rate_drop: 2.0,
            mean_delay_ms: 800.0,
            window: 6,
            gateways: 3,
            split_k: (3, 4),
            split_extra: (2, 3),
            reply_k: 3,
            reply_n: 5,
        },
        _ => Profile {
            name: "interactive",
            rate_payload: 15.0,
            rate_loop: 1.0,
            rate_drop: 1.0,
            mean_delay_ms: 20.0,
            window: 8,
            gateways: 2,
            split_k: (2, 3),
            split_extra: (1, 2),
            reply_k: 3,
            reply_n: 4,
        },
    }
}

fn rand_between(lo: usize, hi: usize) -> usize {
    lo + C::uniform(hi.saturating_sub(lo) + 1)
}

#[derive(Clone)]
pub enum Dest {
    Exit(Descriptor),
    Service { desc: ServiceDescriptor, intros: Vec<(Descriptor, [u8; 16])> },
    Endpoint(EndpointDescriptor),
}

impl Dest {
    fn cap(&self) -> usize {
        match self {
            Dest::Endpoint(d) => piece_cap(&d.host),
            _ => P::FRAG_CAP,
        }
    }
}

// ---------------------------------------------------------------- 경로 선택 (독립 그룹)
/// 메시지 하나의 경로들. `mixes[i]`는 조각 i의 L1·L2·L3, `finals[i]`는 (엔드포인트일 때) 조각 i의 출구.
#[derive(Clone, Debug)]
pub struct PathPlan {
    pub mixes: Vec<Vec<Descriptor>>,
    pub finals: Vec<Descriptor>,
}

/// 층마다 n개의 칸을 두고, 모든 칸(층·경로를 통틀어)에 서로 다른 독립 그룹을 배정한다. 그룹 하나는 메시지당 많아야
/// 조각 하나만 본다. 이분 매칭(Kuhn)이므로 배정이 있으면 반드시 찾는다. 배정이 없으면 None: 그룹을 다시 쓰는 대체
/// 경로는 없다 (감사 지적: 독립 경로가 모자라면 같은 그룹을 다시 쓰던 동작).
fn assign<'a>(
    c: &Consensus,
    layers: &[Vec<&'a Descriptor>],
    n: usize,
    exclude: &HashSet<String>,
    random: bool,
) -> Option<Vec<Vec<&'a Descriptor>>> {
    let now = mosaic_core::directory::unix_now();
    if n == 0 {
        return Some(vec![vec![]; layers.len()]);
    }
    // 층별 그룹 → 그 층의 노드
    let mut names: Vec<String> = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut members: Vec<HashMap<usize, Vec<&'a Descriptor>>> = vec![HashMap::new(); layers.len()];
    for (li, layer) in layers.iter().enumerate() {
        for d in layer {
            let g = c.group(&d.node_id);
            if exclude.contains(&g) {
                continue;
            }
            let gi = *index.entry(g.clone()).or_insert_with(|| {
                names.push(g);
                names.len() - 1
            });
            members[li].entry(gi).or_default().push(d);
        }
    }
    let slots = layers.len() * n;
    // 매칭이 그룹을 시도하는 순서: 가중치(나이·가동률)에 비례한 무작위 순서 (지수 경주: 키 = Exp(1)/w, 작은 것부터).
    // 배정이 있으면 매칭은 반드시 찾으므로 순서는 "누가 뽑히기 쉬운가"만 바꾼다.
    let adj: Vec<Vec<usize>> = (0..slots)
        .map(|s| {
            let mut v: Vec<usize> = members[s / n].keys().copied().collect();
            v.sort_unstable();
            if random {
                let mut keyed: Vec<(f64, usize)> = v
                    .iter()
                    .map(|g| {
                        let w = members[s / n][g].iter().map(|d| c.weight(&d.node_id, now)).fold(0.0, f64::max);
                        (C::expovariate(1.0) / w.max(1e-9), *g)
                    })
                    .collect();
                keyed.sort_by(|a, b| a.0.total_cmp(&b.0));
                v = keyed.into_iter().map(|(_, g)| g).collect();
            }
            v
        })
        .collect();
    if adj.iter().any(Vec::is_empty) {
        return None;
    }
    fn augment(s: usize, adj: &[Vec<usize>], owner: &mut [Option<usize>], seen: &mut [bool]) -> bool {
        for &g in &adj[s] {
            if seen[g] {
                continue;
            }
            seen[g] = true;
            if owner[g].is_none_or(|o| augment(o, adj, owner, seen)) {
                owner[g] = Some(s);
                return true;
            }
        }
        false
    }
    let mut owner: Vec<Option<usize>> = vec![None; names.len()];
    for s in 0..slots {
        let mut seen = vec![false; names.len()];
        if !augment(s, &adj, &mut owner, &mut seen) {
            return None;
        }
    }
    let mut slot_group = vec![0usize; slots];
    for (g, o) in owner.iter().enumerate() {
        if let Some(s) = o {
            slot_group[*s] = g;
        }
    }
    Some(
        (0..layers.len())
            .map(|li| {
                (0..n)
                    .map(|j| {
                        let m = &members[li][&slot_group[li * n + j]];
                        weighted_pick(m, |d| c.weight(&d.node_id, now))
                    })
                    .collect()
            })
            .collect(),
    )
}

/// 가중치에 비례해 하나를 고른다
fn weighted_pick<'a>(m: &[&'a Descriptor], w: impl Fn(&Descriptor) -> f64) -> &'a Descriptor {
    // 지수 경주: 키 = Exp(1)/w가 가장 작은 것 (가중치 비례 표집)
    m.iter()
        .map(|d| (C::expovariate(1.0) / w(d).max(1e-9), *d))
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map_or(m[0], |x| x.1)
}

/// 경로 후보. mature_only면 성숙한 노드(오래 알려지고 꾸준히 응답한 노드)만.
fn plan_layers<'a>(c: &'a Consensus, finals: Option<&[&'a Descriptor]>, mature_only: bool) -> Vec<Vec<&'a Descriptor>> {
    let now = mosaic_core::directory::unix_now();
    let keep = |d: &&Descriptor| !mature_only || c.mature(&d.node_id, now);
    let mut layers: Vec<Vec<&Descriptor>> = (0..3).map(|l| c.layer(l).into_iter().filter(keep).collect()).collect();
    if let Some(f) = finals {
        layers.push(f.iter().copied().filter(keep).collect());
    }
    layers
}

/// 그룹을 다시 쓰지 않고 만들 수 있는 경로 수의 최댓값 (0일 수 있다). `finals`는 경로마다 다른 마지막 노드가 필요할
/// 때(엔드포인트 출구)의 후보, `exclude`는 경로에 넣지 않을 그룹(내 게이트웨이와 목적지의 그룹).
pub fn independent_capacity(c: &Consensus, finals: Option<&[&Descriptor]>, exclude: &HashSet<String>) -> usize {
    independent_capacity_in(c, finals, exclude, false)
}

/// [`independent_capacity`]를 성숙한 노드로만 (mature_only) 또는 모든 노드로 센다
pub fn independent_capacity_in(
    c: &Consensus,
    finals: Option<&[&Descriptor]>,
    exclude: &HashSet<String>,
    mature_only: bool,
) -> usize {
    let layers = plan_layers(c, finals, mature_only);
    let mut n = 0;
    while n < P::MAX_N && assign(c, &layers, n + 1, exclude, false).is_some() {
        n += 1;
    }
    n
}

/// 독립 경로 n개. 모든 홉(그리고 `finals`가 있으면 마지막 노드)의 그룹이 서로 다르고 `exclude`에 없다.
/// 불가능하면 None.
pub fn plan_paths(
    c: &Consensus,
    n: usize,
    finals: Option<&[&Descriptor]>,
    exclude: &HashSet<String>,
) -> Option<PathPlan> {
    plan_paths_in(c, n, finals, exclude, false)
}

/// 성숙한 노드를 우선한다: 성숙한 노드만으로 `need`개의 독립 경로를 만들 수 있으면 그것으로만, 아니면 모든 노드로.
/// 돌려주는 값은 (성숙한 노드만 쓰는가, 그 풀의 용량).
pub fn choose_pool(
    c: &Consensus,
    finals: Option<&[&Descriptor]>,
    exclude: &HashSet<String>,
    need: usize,
) -> (bool, usize) {
    if !c.info.is_empty() {
        let m = independent_capacity_in(c, finals, exclude, true);
        if m >= need.max(1) {
            return (true, m);
        }
    }
    (false, independent_capacity_in(c, finals, exclude, false))
}

pub fn plan_paths_in(
    c: &Consensus,
    n: usize,
    finals: Option<&[&Descriptor]>,
    exclude: &HashSet<String>,
    mature_only: bool,
) -> Option<PathPlan> {
    let layers = plan_layers(c, finals, mature_only);
    let a = assign(c, &layers, n, exclude, true)?;
    let mixes = (0..n).map(|j| (0..3).map(|l| a[l][j].clone()).collect()).collect();
    let finals = if finals.is_some() { a[3].iter().map(|d| (*d).clone()).collect() } else { vec![] };
    Some(PathPlan { mixes, finals })
}

// ---------------------------------------------------------------- 레인 (게이트웨이 링크)
pub struct Lane {
    pub gateway: Descriptor,
    mailbox_secret: [u8; 32],
    pub mailbox: [u8; 16],
    link: tokio::sync::RwLock<Option<Arc<LinkTx>>>,
    queue_tx: mpsc::UnboundedSender<(u8, Vec<u8>)>,
    queue_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(u8, Vec<u8>)>>,
    queued: AtomicUsize,
    /// 게이트웨이가 마지막으로 F_BUSY(정원 초과)를 보냈고, 그 뒤로 아직 받아 주지 않았다
    busy: AtomicBool,
}

// ---------------------------------------------------------------- 스트림
struct StreamState {
    up_seq: u32,
    down_next: u32,
    down_pending: BTreeMap<u32, Cell>,
    sets: VecDeque<u32>,
    target: usize,
    eof: bool,
    connected: Option<oneshot::Sender<Result<(), String>>>,
    e2e: Option<ClientSession>,
    e2e_pending: Vec<Vec<u8>>,
    closed_local: bool,
}

pub struct StreamInner {
    pub sid: [u8; 16],
    dest: Dest,
    cap: usize,
    overhead: usize,
    st: Mutex<StreamState>,
    data_tx: mpsc::UnboundedSender<Option<Vec<u8>>>,
    /// 받았지만 애플리케이션이 아직 읽지 않은 바이트
    buffered: AtomicUsize,
    /// 버퍼가 차서 SURB 공급을 멈췄는가 (읽으면 다시 공급한다)
    paused: std::sync::atomic::AtomicBool,
}

/// 서비스 응답이 레인 큐에 쌓일 수 있는 패킷 수 (넘으면 넣는 쪽이 기다린다)
pub const FORWARD_BACKLOG: usize = 1024;

/// 스트림 하나에 쌓아 둘 수 있는 받은 데이터. 넘으면 SURB를 더 주지 않아 상대가 보내지 못하게 한다 (역압력).
pub const STREAM_RECV_LIMIT: usize = 4 << 20;
/// 모든 스트림을 합친 상한
pub const CLIENT_RECV_LIMIT: usize = 64 << 20;

/// 스트림 = 읽기 반쪽 + 쓰기 반쪽. into_split()으로 나눠 서로 다른 태스크에서 동시에 쓴다
/// (HTTP처럼 요청 뒤 쓰기를 닫지 않는 프로토콜에서 순차 처리하면 교착된다).
pub struct StreamHandle {
    pub reader: StreamReader,
    pub writer: StreamWriter,
}

impl StreamHandle {
    pub async fn write(&self, data: &[u8]) -> Result<(), NetError> {
        self.writer.write(data).await
    }

    /// 빈 Vec = EOF
    pub async fn read(&mut self) -> Result<Vec<u8>, NetError> {
        self.reader.read().await
    }

    pub fn close(&self) {
        self.writer.close();
    }

    pub fn into_split(self) -> (StreamReader, StreamWriter) {
        (self.reader, self.writer)
    }
}

pub struct StreamWriter {
    client: Arc<Client>,
    inner: Arc<StreamInner>,
}

impl StreamWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), NetError> {
        let step = self.client.max_data(&self.inner);
        {
            let Ok(mut st) = self.inner.st.lock() else { return Err(NetError::Proto("lock")) };
            self.client.refill(&self.inner, &mut st);
            for chunk in data.chunks(step.max(1)) {
                self.client.send_cell(&self.inner, &mut st, K::C_DATA, chunk.to_vec());
            }
        }
        while self.client.backlog() > 1024 {
            sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.inner.st.lock() {
            if !st.closed_local {
                st.closed_local = true;
                self.client.send_cell(&self.inner, &mut st, K::C_CLOSE, vec![]);
            }
        }
    }
}

impl Drop for StreamWriter {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct StreamReader {
    rx: mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    eof: bool,
    client: Arc<Client>,
    inner: Arc<StreamInner>,
}

impl Drop for StreamReader {
    /// 읽지 않고 남긴 데이터를 전체 예산에서 돌려준다
    fn drop(&mut self) {
        let _g = self.inner.st.lock();
        let n = self.inner.buffered.swap(0, Ordering::Relaxed);
        self.client.recv_buffered.fetch_sub(n, Ordering::Relaxed);
    }
}

impl StreamReader {
    /// 빈 Vec = EOF
    pub async fn read(&mut self) -> Result<Vec<u8>, NetError> {
        if self.eof {
            return Ok(vec![]);
        }
        match timeout(Duration::from_secs(120), self.rx.recv()).await {
            Err(_) => Err(NetError::Other("mixnet read timeout".into())),
            Ok(None) | Ok(Some(None)) => {
                self.eof = true;
                Ok(vec![])
            }
            Ok(Some(Some(d))) => {
                self.inner.buffered.fetch_sub(d.len(), Ordering::Relaxed);
                self.client.recv_buffered.fetch_sub(d.len(), Ordering::Relaxed);
                // 버퍼가 차서 멈췄던 SURB 공급을 다시 연다
                if self.inner.paused.load(Ordering::Relaxed) {
                    if let Ok(mut st) = self.inner.st.lock() {
                        self.client.refill(&self.inner, &mut st);
                    }
                }
                Ok(d)
            }
        }
    }
}

// ---------------------------------------------------------------- 클라이언트
#[derive(Default)]
pub struct ClientStats {
    pub sent_real: AtomicU64,
    pub sent_cover: AtomicU64,
    pub sent_loop: AtomicU64,
    pub loops_back: AtomicU64,
    pub recv_real: AtomicU64,
    pub recv_dummy: AtomicU64,
    pub messages_split: AtomicU64,
    pub fragments_sent: AtomicU64,
    pub messages_reassembled: AtomicU64,
    pub streams_opened: AtomicU64,
    pub paths_clamped: AtomicU64,
    /// 독립 경로가 모자라 보내지 않은 메시지
    pub messages_refused: AtomicU64,
    pub loop_rtt_us: AtomicU64,
}

type SurbEntry = (SurbKeys, [u8; 16], Instant);

pub struct Client {
    pub profile: RwLock<Profile>,
    authorities: Vec<AuthoritySpec>,
    threshold: usize,
    consensus: RwLock<Arc<Consensus>>,
    pub lanes: Vec<Arc<Lane>>,
    surb_keys: Mutex<HashMap<[u8; 8], SurbEntry>>,
    loops: Mutex<HashMap<[u8; 8], Instant>>,
    streams: Mutex<HashMap<[u8; 16], Arc<StreamInner>>>,
    exit_for: Mutex<HashMap<String, Descriptor>>,
    pub endpoints: Mutex<HashMap<String, EndpointDescriptor>>,
    reasm: Mutex<Reassembler>,
    /// 서비스 모드: SURB가 아닌 우편함 전달(정방향 조각)을 넘길 곳
    pub forward_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pub stats: ClientStats,
    /// 모든 스트림에서 받았지만 아직 읽지 않은 바이트
    pub recv_buffered: AtomicUsize,
    /// (스트림당, 전체) 받은 데이터 상한. 기본 STREAM_RECV_LIMIT, CLIENT_RECV_LIMIT
    recv_limits: (AtomicUsize, AtomicUsize),
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::ClientHooks,
}

impl Client {
    pub async fn start(
        authorities: Vec<AuthoritySpec>,
        threshold: usize,
        prof: Profile,
    ) -> Result<Arc<Self>, NetError> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let consensus = loop {
            match fetch_consensus(&authorities, threshold).await {
                Ok(c) if c.usable() => break c,
                Ok(_) | Err(_) if Instant::now() > deadline => {
                    return Err(NetError::Other("no usable consensus (need gateway, 3 mix layers, exit)".into()))
                }
                _ => sleep(Duration::from_secs(1)).await,
            }
        };
        let mut gws: Vec<Descriptor> = consensus.by_role("gateway").into_iter().cloned().collect();
        C::shuffle(&mut gws);
        gws.truncate(prof.gateways.max(1));
        let lanes: Vec<Arc<Lane>> = gws
            .into_iter()
            .map(|g| {
                let secret = C::rand_bytes::<32>();
                let (tx, rx) = mpsc::unbounded_channel();
                Arc::new(Lane {
                    gateway: g,
                    mailbox_secret: secret,
                    mailbox: W::mailbox_id(&secret),
                    link: tokio::sync::RwLock::new(None),
                    queue_tx: tx,
                    queue_rx: tokio::sync::Mutex::new(rx),
                    queued: AtomicUsize::new(0),
                    busy: AtomicBool::new(false),
                })
            })
            .collect();
        let client = Arc::new(Self {
            profile: RwLock::new(prof),
            authorities,
            threshold,
            consensus: RwLock::new(Arc::new(consensus)),
            lanes,
            surb_keys: Mutex::new(HashMap::new()),
            loops: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            exit_for: Mutex::new(HashMap::new()),
            endpoints: Mutex::new(HashMap::new()),
            reasm: Mutex::new(Reassembler::default()),
            forward_tx: Mutex::new(None),
            stats: ClientStats::default(),
            recv_buffered: AtomicUsize::new(0),
            recv_limits: (AtomicUsize::new(STREAM_RECV_LIMIT), AtomicUsize::new(CLIENT_RECV_LIMIT)),
            #[cfg(feature = "test-hooks")]
            hooks: Default::default(),
        });
        for lane in client.lanes.clone() {
            client.connect_lane(&lane).await?;
            for kind in 0..3 {
                let (c, l) = (client.clone(), lane.clone());
                tokio::spawn(async move { c.lane_loop(l, kind).await });
            }
        }
        let c = client.clone();
        tokio::spawn(async move { c.maintenance().await });
        Ok(client)
    }

    /// 받았지만 읽지 않은 데이터의 상한을 바꾼다 (스트림당, 전체)
    pub fn set_recv_limits(&self, per_stream: usize, total: usize) {
        self.recv_limits.0.store(per_stream, Ordering::Relaxed);
        self.recv_limits.1.store(total, Ordering::Relaxed);
    }

    fn prof(&self) -> Profile {
        self.profile.read().map(|p| p.clone()).unwrap_or_else(|_| profile("interactive"))
    }

    pub fn set_profile(&self, name: &str) {
        if let Ok(mut p) = self.profile.write() {
            *p = profile(name);
        }
    }

    pub fn consensus(&self) -> Arc<Consensus> {
        self.consensus.read().map(|c| c.clone()).unwrap_or_default()
    }

    fn fresh(&self, d: &Descriptor) -> Descriptor {
        self.consensus().nodes.get(&d.node_id).cloned().unwrap_or_else(|| d.clone())
    }

    /// 지금 정원 초과로 거절 중인 게이트웨이 수
    pub fn full_gateways(&self) -> usize {
        self.lanes.iter().filter(|l| l.busy.load(Ordering::Relaxed)).count()
    }

    pub fn backlog(&self) -> usize {
        self.lanes.iter().map(|l| l.queued.load(Ordering::Relaxed)).sum()
    }

    // ------------------------------------------------------------ 레인
    /// 명시적인 Send 박스 future: connect_lane → 수신 태스크 → reconnect → connect_lane 재귀 때문에 필요하다.
    fn connect_lane<'a>(
        self: &'a Arc<Self>,
        lane: &'a Arc<Lane>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), NetError>> + Send + 'a>> {
        Box::pin(async move { self.connect_lane_inner(lane).await })
    }

    async fn connect_lane_inner(self: &Arc<Self>, lane: &Arc<Lane>) -> Result<(), NetError> {
        let g = &lane.gateway;
        let x: [u8; 32] = g.link_pk.as_slice().try_into().map_err(|_| NetError::Proto("gateway key"))?;
        let (tx, mut rx) = link::connect(&g.host, g.port, &x, &g.mlkem_pk).await?;
        tx.send(W::F_REGISTER, &lane.mailbox_secret).await?;
        *lane.link.write().await = Some(tx.clone());
        let (c, l) = (self.clone(), lane.clone());
        tokio::spawn(async move {
            while let Ok((t, body)) = rx.recv().await {
                if t == W::F_BUSY {
                    // 게이트웨이가 정원 초과로 거절했다. 링크는 곧 닫히고 reconnect가 간격을 늘리며 다시 시도한다.
                    if !l.busy.swap(true, Ordering::Relaxed) {
                        tracing::warn!(
                            "gateway {} is full (max clients); retrying later",
                            hex::encode(&l.gateway.node_id[..5])
                        );
                    }
                    continue;
                }
                l.busy.store(false, Ordering::Relaxed);
                if t == W::F_DELIVER && body.len() >= S::SURB_ID_LEN + S::PAYLOAD_LEN {
                    let mut id = [0u8; 8];
                    id.copy_from_slice(&body[..8]);
                    c.on_deliver(id, &body[8..8 + S::PAYLOAD_LEN]);
                } else {
                    c.stats.recv_dummy.fetch_add(1, Ordering::Relaxed);
                }
            }
            tx.mark_closed();
            let fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
                Box::pin(async move { c.reconnect(&l).await });
            fut.await;
        });
        Ok(())
    }

    async fn reconnect(self: &Arc<Self>, lane: &Arc<Lane>) {
        for attempt in 0..30u32 {
            if lane.link.read().await.as_ref().is_some_and(|l| !l.is_closed()) {
                return;
            }
            if self.connect_lane(lane).await.is_ok() {
                return;
            }
            sleep(Duration::from_secs(2u64.pow(attempt.min(5)))).await;
        }
    }

    async fn transmit(self: &Arc<Self>, lane: &Arc<Lane>, ftype: u8, body: &[u8]) {
        let link = lane.link.read().await.clone();
        if let Some(l) = link.filter(|l| !l.is_closed()) {
            if l.send(ftype, body).await.is_err() {
                l.mark_closed();
            }
        }
    }

    /// kind 0: 페이로드(실제 없으면 드롭 커버), 1: 루프, 2: 드롭
    async fn lane_loop(self: Arc<Self>, lane: Arc<Lane>, kind: u8) {
        loop {
            let p = self.prof();
            let rate = [p.rate_payload, p.rate_loop, p.rate_drop][kind as usize];
            if rate <= 0.0 {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            sleep(Duration::from_secs_f64(C::expovariate(rate))).await;
            match kind {
                0 => {
                    let item = lane.queue_rx.lock().await.try_recv().ok();
                    match item {
                        Some((t, b)) => {
                            lane.queued.fetch_sub(1, Ordering::Relaxed);
                            self.stats.sent_real.fetch_add(1, Ordering::Relaxed);
                            self.transmit(&lane, t, &b).await;
                        }
                        None => self.send_drop(&lane).await,
                    }
                }
                1 => self.send_loop(&lane).await,
                _ => self.send_drop(&lane).await,
            }
        }
    }

    fn forward_packet(
        &self,
        mixes: &[Descriptor],
        final_: &Descriptor,
        final_routing: Routing,
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let e = current_epoch();
        let delay = self.prof().mean_delay_ms;
        let mut path: Vec<Descriptor> = mixes.iter().map(|d| self.fresh(d)).collect();
        path.push(self.fresh(final_));
        let hops: Vec<S::Hop> =
            path.iter().map(|d| S::Hop { node_id: d.node_id, bundle: d.sphinx_key(e).to_vec() }).collect();
        let mut routes: Vec<Routing> = (0..path.len() - 1)
            .map(|i| {
                Routing::new(
                    S::RELAY,
                    if delay > 0.0 { C::expovariate(1.0 / delay) as u32 } else { 0 },
                    &path[i + 1].node_id,
                    b"",
                )
            })
            .collect();
        routes.push(final_routing);
        let (pkt, _) = S::create_packet(&hops, &routes, body).ok()?;
        let mut out = path[0].node_id.to_vec();
        out.extend_from_slice(&pkt);
        Some(out)
    }

    async fn send_drop(self: &Arc<Self>, lane: &Arc<Lane>) {
        let c = self.consensus();
        let exits = c.by_role("exit");
        if exits.is_empty() {
            return;
        }
        let x = exits[C::uniform(exits.len())].clone();
        let Some(mixes) = self.cover_path(&c, &x) else { return };
        let body = Cell { kind: K::C_DROP, session: C::rand_bytes(), seq: 0, data: vec![] }.pack();
        if let Some(b) = self.forward_packet(&mixes, &x, Routing::new(S::DELIVER_EXIT, 0, b"", b""), &body) {
            self.stats.sent_cover.fetch_add(1, Ordering::Relaxed);
            self.transmit(lane, W::F_FORWARD, &b).await;
        }
    }

    async fn send_loop(self: &Arc<Self>, lane: &Arc<Lane>) {
        let c = self.consensus();
        let lid = C::rand_bytes::<8>();
        let Some(mixes) = self.cover_path(&c, &lane.gateway) else { return };
        if let Some(b) =
            self.forward_packet(&mixes, &lane.gateway, Routing::new(S::DELIVER_MAILBOX, 0, &lane.mailbox, &lid), b"")
        {
            if let Ok(mut l) = self.loops.lock() {
                l.insert(lid, Instant::now());
            }
            self.stats.sent_loop.fetch_add(1, Ordering::Relaxed);
            self.transmit(lane, W::F_FORWARD, &b).await;
        }
    }

    fn lanes_for(&self, n: usize) -> Vec<Arc<Lane>> {
        let off = C::uniform(self.lanes.len().max(1));
        (0..n).map(|i| self.lanes[(off + i) % self.lanes.len()].clone()).collect()
    }

    /// 경로에 넣지 않을 그룹: 내 게이트웨이들과 목적지(출구·소개 게이트웨이)의 그룹. 이들은 이미 메시지의 끝을 보므로
    /// 같은 그룹이 중간 홉까지 맡으면 양 끝을 잇는 관찰이 쉬워진다.
    fn exclusions(&self, c: &Consensus, dest: &Dest) -> HashSet<String> {
        let mut x: HashSet<String> = self.lanes.iter().map(|l| c.group(&l.gateway.node_id)).collect();
        match dest {
            Dest::Exit(d) => {
                x.insert(c.group(&d.node_id));
            }
            Dest::Service { intros, .. } => x.extend(intros.iter().map(|(g, _)| c.group(&g.node_id))),
            Dest::Endpoint(_) => {}
        }
        x
    }

    fn capacity(&self, c: &Consensus, dest: &Dest) -> usize {
        let exits: Vec<&Descriptor> = c.by_role("exit");
        independent_capacity(
            c,
            matches!(dest, Dest::Endpoint(_)).then_some(exits.as_slice()),
            &self.exclusions(c, dest),
        )
    }

    /// 커버 패킷의 경로 하나. 독립 경로를 못 만들면 그룹 제외 없이 한 번 더 시도한다 (커버는 내용이 없다).
    fn cover_path(&self, c: &Consensus, last: &Descriptor) -> Option<Vec<Descriptor>> {
        let mut x: HashSet<String> = self.lanes.iter().map(|l| c.group(&l.gateway.node_id)).collect();
        x.insert(c.group(&last.node_id));
        let (mature, _) = choose_pool(c, None, &x, 1);
        plan_paths_in(c, 1, None, &x, mature)
            .or_else(|| plan_paths(c, 1, None, &HashSet::new()))
            .and_then(|p| p.mixes.into_iter().next())
    }

    /// 메시지 하나를 k-of-n으로 쪼개 마름모 경로로 보낸다. 조각 하나를 실을 독립 경로마저 모자라면 보내지 않는다:
    /// 같은 그룹을 두 번 쓰는 경로로 낮춰 보내지 않는다.
    fn send_message(&self, dest: &Dest, msg: &[u8]) {
        let p = self.prof();
        let c = self.consensus();
        let cap = dest.cap();
        let need = (msg.len() + P::TAG_LEN).div_ceil(cap);
        let mut k = if need == 1 { 1 } else { rand_between(p.split_k.0, p.split_k.1).max(need) };
        let mut n = (k + rand_between(p.split_extra.0, p.split_extra.1)).min(P::MAX_N);
        let exits: Vec<&Descriptor> = c.by_role("exit");
        let finals = matches!(dest, Dest::Endpoint(_)).then_some(exits.as_slice());
        let exclude = self.exclusions(&c, dest);
        let (mature, avail) = choose_pool(&c, finals, &exclude, need);
        if need > avail {
            let r = self.stats.messages_refused.fetch_add(1, Ordering::Relaxed);
            if r < 5 || r.is_power_of_two() {
                tracing::warn!(
                    "message refused: needs {need} independent paths, only {avail} available (refused so far: {})",
                    r + 1
                );
            }
            return;
        }
        if n > avail {
            self.stats.paths_clamped.fetch_add(1, Ordering::Relaxed);
            n = avail;
            k = need.max(k.min(n - 1));
        }
        let Ok(frags) = P::split(msg, k, n, cap) else { return };
        let Some(plan) = plan_paths_in(&c, n, finals, &exclude, mature) else {
            self.stats.messages_refused.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let paths = plan.mixes;
        let lanes = self.lanes_for(n);
        let ex_for = matches!(dest, Dest::Endpoint(_)).then_some(plan.finals);
        #[cfg(feature = "test-hooks")]
        let mut log: Vec<crate::hooks::PathIds> = vec![];
        for (i, (f, mixes)) in frags.iter().zip(paths.iter()).enumerate() {
            let body = match dest {
                Dest::Exit(x) => self.forward_packet(mixes, x, Routing::new(S::DELIVER_EXIT, 0, b"", b""), &f.pack()),
                Dest::Service { intros, .. } => {
                    let (gw, mb) = &intros[i % intros.len()];
                    self.forward_packet(mixes, gw, Routing::new(S::DELIVER_MAILBOX, 0, mb, &[0u8; 8]), &f.pack())
                }
                Dest::Endpoint(d) => {
                    let mut b = entry_header(&d.host, d.ports[i % d.ports.len()], &d.link_fp);
                    b.extend_from_slice(&f.pack());
                    let x = ex_for.as_ref().map(|v| v[i].clone());
                    x.and_then(|x| self.forward_packet(mixes, &x, Routing::new(S::DELIVER_ENDPOINT, 0, b"", b""), &b))
                }
            };
            #[cfg(feature = "test-hooks")]
            {
                let last = match dest {
                    Dest::Exit(x) => x.node_id,
                    Dest::Service { intros, .. } => intros[i % intros.len()].0.node_id,
                    Dest::Endpoint(_) => ex_for.as_ref().map_or([0; 16], |v| v[i].node_id),
                };
                let mut p = vec![lanes[i].gateway.node_id];
                p.extend(mixes.iter().map(|d| d.node_id));
                p.push(last);
                log.push(p);
            }
            if let Some(b) = body {
                let lane = &lanes[i];
                lane.queued.fetch_add(1, Ordering::Relaxed);
                let _ = lane.queue_tx.send((W::F_FORWARD, b));
            }
        }
        self.stats.messages_split.fetch_add(1, Ordering::Relaxed);
        self.stats.fragments_sent.fetch_add(n as u64, Ordering::Relaxed);
        #[cfg(feature = "test-hooks")]
        if let Ok(mut l) = self.hooks.path_log.lock() {
            l.push(log);
        }
    }

    fn surb_epoch() -> u32 {
        let now = mosaic_core::directory::unix_now();
        let cur = now / epoch_len();
        (if (now % epoch_len()) as f64 > 0.75 * epoch_len() as f64 { cur + 1 } else { cur }) as u32
    }

    /// 응답용 SURB 묶음 하나 (reply_n개, 독립 경로마다 하나). 독립 경로가 모자라면 그만큼 적게 만든다.
    fn make_surb_set(&self, dest: &Dest, sid: [u8; 16], epoch: u32) -> Vec<S::Surb> {
        let p = self.prof();
        let c = self.consensus();
        let exclude = self.exclusions(&c, dest);
        let (mature, cap) = choose_pool(&c, None, &exclude, p.reply_n.min(p.reply_k.max(1)));
        let n = p.reply_n.min(cap);
        let Some(plan) = plan_paths_in(&c, n, None, &exclude, mature) else { return vec![] };
        let mut out = vec![];
        for (mixes, lane) in plan.mixes.into_iter().zip(self.lanes_for(n)) {
            let mut path: Vec<Descriptor> = mixes.iter().map(|d| self.fresh(d)).collect();
            path.push(self.fresh(&lane.gateway));
            let hops: Vec<S::Hop> = path
                .iter()
                .map(|d| S::Hop { node_id: d.node_id, bundle: d.sphinx_key(u64::from(epoch)).to_vec() })
                .collect();
            let surb_id = C::rand_bytes::<8>();
            let mut routes: Vec<Routing> = (0..3)
                .map(|i| {
                    Routing::new(
                        S::RELAY,
                        C::expovariate(1.0 / p.mean_delay_ms.max(0.001)) as u32,
                        &path[i + 1].node_id,
                        b"",
                    )
                })
                .collect();
            routes.push(Routing::new(S::DELIVER_MAILBOX, 0, &lane.mailbox, &surb_id));
            if let Ok((surb, keys)) = S::create_surb(&hops, &routes) {
                if let Ok(mut sk) = self.surb_keys.lock() {
                    sk.insert(surb_id, (keys, sid, Instant::now()));
                }
                out.push(surb);
            }
        }
        out
    }

    // ------------------------------------------------------------ 스트림 내부
    /// 셀 하나에 싣는 데이터 상한. 지금 만들 수 있는 독립 경로 수보다 많은 조각이 필요하지 않게 한다.
    fn max_data(&self, s: &StreamInner) -> usize {
        let k = self.prof().split_k.0.min(self.capacity(&self.consensus(), &s.dest)).max(1);
        P::max_message(k, s.cap).saturating_sub(K::HDR_LEN + s.overhead)
    }

    fn send_cell(&self, s: &StreamInner, st: &mut StreamState, kind: u8, data: Vec<u8>) {
        let cell = Cell { kind, session: s.sid, seq: st.up_seq, data };
        st.up_seq += 1;
        let mut msg = cell.pack();
        if let Some(e) = st.e2e.as_mut() {
            msg = e.seal(&msg);
        }
        self.send_message(&s.dest, &msg);
    }

    fn supply_surbs(&self, s: &StreamInner, st: &mut StreamState, mut nsets: usize) {
        let c = self.consensus();
        let reply_n = self.prof().reply_n.min(independent_capacity(&c, None, &self.exclusions(&c, &s.dest))).max(1);
        let per = ((self.max_data(s).saturating_sub(K::SETS_HDR)) / (reply_n * S::SURB_LEN)).max(1);
        while nsets > 0 {
            let k = nsets.min(per);
            let epoch = Self::surb_epoch();
            let sets: Vec<Vec<S::Surb>> = (0..k).map(|_| self.make_surb_set(&s.dest, s.sid, epoch)).collect();
            if sets.iter().any(Vec::is_empty) {
                return; // 독립 응답 경로가 없다: 다음 refill에서 다시 시도
            }
            self.send_cell(s, st, K::C_SURBS, K::pack_surb_sets(&sets, epoch));
            st.sets.extend(std::iter::repeat_n(epoch, k));
            nsets -= k;
        }
    }

    fn refill(&self, s: &StreamInner, st: &mut StreamState) {
        let cur = current_epoch() as u32;
        while st.sets.front().is_some_and(|e| *e < cur) {
            st.sets.pop_front();
        }
        // 역압력: 읽지 않은 데이터가 상한을 넘으면 SURB를 더 주지 않는다. 상대는 SURB 없이 보낼 수 없으므로
        // 쌓이는 양은 상한 + 이미 준 묶음 수만큼으로 묶인다.
        let full = s.buffered.load(Ordering::Relaxed) >= self.recv_limits.0.load(Ordering::Relaxed)
            || self.recv_buffered.load(Ordering::Relaxed) >= self.recv_limits.1.load(Ordering::Relaxed);
        s.paused.store(full, Ordering::Relaxed);
        if full {
            return;
        }
        let w = st.target;
        if !st.eof && st.sets.len() + (w / 4).max(1) <= w {
            let n = w - st.sets.len();
            self.supply_surbs(s, st, n);
        }
    }

    fn on_cell(&self, s: &Arc<StreamInner>, cell: Cell) {
        let Ok(mut st) = s.st.lock() else { return };
        if cell.seq < st.down_next {
            return;
        }
        st.down_pending.insert(cell.seq, cell);
        while let Some(c) = {
            let n = st.down_next;
            st.down_pending.remove(&n)
        } {
            st.down_next += 1;
            st.sets.pop_front();
            match c.kind {
                K::D_CONNECTED => {
                    if let Some(tx) = st.connected.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                K::D_DATA => {
                    // st 잠금 안에서 센다: StreamReader가 drop될 때도 이 잠금을 잡고 셈을 되돌린다
                    let n = c.data.len();
                    s.buffered.fetch_add(n, Ordering::Relaxed);
                    self.recv_buffered.fetch_add(n, Ordering::Relaxed);
                    if s.data_tx.send(Some(c.data)).is_err() {
                        s.buffered.fetch_sub(n, Ordering::Relaxed); // 읽는 쪽이 이미 없다
                        self.recv_buffered.fetch_sub(n, Ordering::Relaxed);
                    }
                    st.target = (st.target + 1).min(self.prof().window);
                }
                K::D_CLOSE | K::D_ERROR => {
                    if let Some(tx) = st.connected.take() {
                        let _ = tx.send(Err(String::from_utf8_lossy(&c.data).into_owned()));
                    }
                    st.eof = true;
                    let _ = s.data_tx.send(None);
                    if let Ok(mut m) = self.streams.lock() {
                        m.remove(&s.sid);
                    }
                    return;
                }
                _ => {}
            }
        }
        self.refill(s, &mut st);
    }

    fn deliver_msg(&self, s: &Arc<StreamInner>, msg: Vec<u8>) {
        let mut cells = vec![];
        {
            let Ok(mut st) = s.st.lock() else { return };
            if let Some(e) = st.e2e.as_mut() {
                let was = e.ratcheted();
                match e.open(&msg) {
                    Ok(pt) => {
                        cells.push(pt);
                        if !was && e.ratcheted() {
                            let pending = std::mem::take(&mut st.e2e_pending);
                            if let Some(e) = st.e2e.as_mut() {
                                cells.extend(pending.iter().filter_map(|m| e.open(m).ok()));
                            }
                        }
                    }
                    Err(mosaic_core::Error::E2ePending) => {
                        if st.e2e_pending.len() < 64 {
                            st.e2e_pending.push(msg);
                        }
                        return;
                    }
                    Err(_) => return,
                }
            } else {
                cells.push(msg);
            }
        }
        for pt in cells {
            if let Ok(cell) = Cell::unpack(&pt) {
                if cell.session == s.sid {
                    self.on_cell(s, cell);
                }
            }
        }
    }

    fn on_deliver(self: &Arc<Self>, surb_id: [u8; 8], payload: &[u8]) {
        if let Some(t) = self.loops.lock().ok().and_then(|mut l| l.remove(&surb_id)) {
            // 루프 왕복 시간의 지수 이동 평균 (µs). 망 지연과 혼잡을 사용자에게 보여 준다.
            let rtt = t.elapsed().as_micros() as u64;
            let old = self.stats.loop_rtt_us.load(Ordering::Relaxed);
            let new = if old == 0 { rtt } else { (old * 4 + rtt) / 5 };
            self.stats.loop_rtt_us.store(new, Ordering::Relaxed);
            self.stats.loops_back.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let entry = self.surb_keys.lock().ok().and_then(|mut m| m.remove(&surb_id));
        let Some((keys, sid, _)) = entry else {
            // 서비스 모드: 정방향 조각
            let tx = self.forward_tx.lock().ok().and_then(|g| g.clone());
            if let Some(tx) = tx {
                let _ = tx.try_send(payload.to_vec());
            }
            return;
        };
        let Ok(body) = S::open_surb_reply(&keys, payload) else { return };
        let Some(frag) = P::parse(&body) else { return };
        self.stats.recv_real.fetch_add(1, Ordering::Relaxed);
        let Some(msg) = self.reasm.lock().ok().and_then(|mut r| r.add(frag)) else { return };
        self.stats.messages_reassembled.fetch_add(1, Ordering::Relaxed);
        let s = self.streams.lock().ok().and_then(|m| m.get(&sid).cloned());
        if let Some(s) = s {
            self.deliver_msg(&s, msg);
        }
    }

    async fn maintenance(self: Arc<Self>) {
        let mut last_epoch = current_epoch();
        let mut last_refresh = Instant::now();
        let mut last_gc = Instant::now();
        loop {
            sleep(Duration::from_secs_f64((epoch_len() as f64 / 16.0).clamp(0.1, 1.0))).await;
            let cur = current_epoch();
            if cur != last_epoch {
                last_epoch = cur;
                let streams: Vec<Arc<StreamInner>> =
                    self.streams.lock().map(|m| m.values().cloned().collect()).unwrap_or_default();
                for s in streams {
                    if let Ok(mut st) = s.st.lock() {
                        self.refill(&s, &mut st);
                    }
                }
            }
            // 새 합의 주기가 시작되면 (약간의 무작위 지연 뒤) 그 주기의 목록을 받는다. 노드들도 경계 직후에 받으므로
            // 모두가 같은 목록으로 넘어간다. 서비스 기술자를 위해 60초마다도 받는다.
            let start = crate::period_start();
            let jitter = Duration::from_secs_f64(
                C::uniform(1000) as f64 / 1000.0 * (crate::consensus_period() as f64 / 4.0).min(2.0),
            );
            // 소수 초로 계산한다: 정수 초면 1초 주기에서 경계 뒤 경과가 늘 0이라 새 주기를 영영 감지하지 못했다.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let since_boundary = Duration::from_secs_f64((now - start as f64).max(0.0));
            let new_period = self.consensus().stale(start) && since_boundary >= jitter;
            // 지금(또는 미리 굴리는 다음) epoch의 키가 빠진 노드가 있으면 목록이 낡은 것이다. 그대로 두면 노드가
            // 갖지 않은 예비 키로 패킷을 만들어 조용히 사라진다 → 곧바로 다시 받는다 (초당 1회까지).
            let (e_now, e_next) = (current_epoch(), u64::from(Self::surb_epoch()));
            let missing_keys = self.consensus().nodes.values().any(|d| {
                !d.sphinx_epochs.is_empty()
                    && !(d.sphinx_epochs.contains_key(&e_now) && d.sphinx_epochs.contains_key(&e_next))
            });
            let due = new_period || (missing_keys && last_refresh.elapsed() > Duration::from_secs(1));
            if due || last_refresh.elapsed() > Duration::from_secs(60) {
                last_refresh = Instant::now();
                let cur_valid = self.consensus().valid_after;
                if let Ok(c) = fetch_consensus(&self.authorities, self.threshold).await {
                    if c.usable() && c.valid_after >= cur_valid {
                        if let Ok(mut g) = self.consensus.write() {
                            *g = Arc::new(c);
                        }
                    }
                }
            }
            if last_gc.elapsed() > Duration::from_secs(30) {
                last_gc = Instant::now();
                if let Ok(mut m) = self.surb_keys.lock() {
                    m.retain(|_, v| v.2.elapsed() < Duration::from_secs(900));
                }
                if let Ok(mut l) = self.loops.lock() {
                    l.retain(|_, t| t.elapsed() < Duration::from_secs(60));
                }
                if let Ok(mut r) = self.reasm.lock() {
                    r.gc(false);
                }
            }
        }
    }

    // ------------------------------------------------------------ 공개 API
    fn exit_for_key(&self, iso: &str) -> Option<Descriptor> {
        let c = self.consensus();
        let exits = c.by_role("exit");
        let mut m = self.exit_for.lock().ok()?;
        if let Some(d) = m.get(iso).filter(|d| c.nodes.contains_key(&d.node_id)) {
            return Some(d.clone());
        }
        let d = exits.get(C::uniform(exits.len().max(1)))?.to_owned().clone();
        m.insert(iso.to_string(), d.clone());
        Some(d)
    }

    /// 서비스·엔드포인트가 SURB 응답 패킷을 자기 게이트웨이 링크의 Poisson 큐에 넣는다 (F_FORWARD).
    /// 레인 큐가 FORWARD_BACKLOG를 넘으면 빠질 때까지 기다린다: 기다리는 동안 호출자(응답 채널 → 출구 서비스 →
    /// 백엔드 TCP 읽기)가 멈춰 역압력이 백엔드까지 전해진다. 큐는 상한을 넘어 자라지 않는다 (외부 감사 11차).
    pub async fn enqueue_forward(&self, first_hop: [u8; 16], packet: Vec<u8>) {
        if self.lanes.is_empty() {
            return;
        }
        while self.backlog() >= FORWARD_BACKLOG {
            sleep(Duration::from_millis(20)).await;
        }
        let lane = &self.lanes[C::uniform(self.lanes.len())];
        let mut body = first_hop.to_vec();
        body.extend_from_slice(&packet);
        lane.queued.fetch_add(1, Ordering::Relaxed);
        let _ = lane.queue_tx.send((W::F_FORWARD, body));
    }

    /// 한 사이트(격리 키)만 새 출구로. 다른 사이트에는 영향을 주지 않는다.
    pub fn new_route(&self, isolation: &str) {
        if let Ok(mut m) = self.exit_for.lock() {
            m.remove(isolation);
        }
    }

    pub fn open_streams(&self) -> usize {
        self.streams.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn endpoint_domains(&self) -> Vec<String> {
        let mut v: Vec<String> = self.endpoints.lock().map(|m| m.keys().cloned().collect()).unwrap_or_default();
        v.sort();
        v
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let s = &self.stats;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        serde_json::json!({
            "sent_real": g(&s.sent_real), "sent_cover": g(&s.sent_cover), "sent_loop": g(&s.sent_loop),
            "loops_back": g(&s.loops_back), "recv_real": g(&s.recv_real), "recv_dummy": g(&s.recv_dummy),
            "messages_split": g(&s.messages_split), "fragments_sent": g(&s.fragments_sent),
            "messages_reassembled": g(&s.messages_reassembled), "streams_opened": g(&s.streams_opened),
            "paths_clamped": g(&s.paths_clamped), "messages_refused": g(&s.messages_refused),
            "loop_rtt_ms": g(&s.loop_rtt_us) as f64 / 1000.0,
        })
    }

    pub fn new_identity(&self) {
        if let Ok(mut m) = self.exit_for.lock() {
            m.clear();
        }
    }

    pub fn add_endpoint(&self, d: EndpointDescriptor) {
        if d.verify() {
            if let Ok(mut m) = self.endpoints.lock() {
                if m.get(&d.domain).is_none_or(|o| o.published <= d.published) {
                    m.insert(d.domain.clone(), d);
                }
            }
        }
    }

    async fn service_dest(&self, address: &str) -> Result<Dest, NetError> {
        let mut c = self.consensus();
        if !c.services.contains_key(address) {
            if let Ok(nc) = fetch_consensus(&self.authorities, self.threshold).await {
                if nc.usable() {
                    if let Ok(mut g) = self.consensus.write() {
                        if nc.valid_after >= g.valid_after {
                            *g = Arc::new(nc); // 이미 받은 것보다 옛 주기의 문서로는 바꾸지 않는다
                        }
                    }
                    c = self.consensus();
                }
            }
        }
        let d =
            c.services.get(address).cloned().ok_or_else(|| NetError::Other(format!("unknown service {address}")))?;
        let intros: Vec<(Descriptor, [u8; 16])> = d
            .intros
            .iter()
            .filter_map(|(g, m)| c.nodes.get(g).filter(|n| n.role == "gateway").map(|n| (n.clone(), *m)))
            .collect();
        if intros.is_empty() {
            return Err(NetError::Other("service has no reachable intro gateway".into()));
        }
        Ok(Dest::Service { desc: d, intros })
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        isolation: &str,
    ) -> Result<StreamHandle, NetError> {
        let sid = C::rand_bytes::<16>();
        let h = host.to_lowercase();
        let h = h.trim_end_matches('.');
        let ep = self.endpoints.lock().ok().and_then(|m| m.get(h).cloned());
        let (dest, e2e) = if let Some(ep) = ep {
            let x: [u8; 32] = ep.x25519_pk.as_slice().try_into().map_err(|_| NetError::Proto("endpoint key"))?;
            let s = ClientSession::new(sid, &x, &ep.mlkem_pk)?;
            (Dest::Endpoint(ep), Some(s))
        } else if h.ends_with(".mosaic") {
            let dest = self.service_dest(h).await?;
            let Dest::Service { desc, .. } = &dest else { return Err(NetError::Proto("dest")) };
            let x: [u8; 32] = desc.x25519_pk.as_slice().try_into().map_err(|_| NetError::Proto("service key"))?;
            let s = ClientSession::new(sid, &x, &desc.mlkem_pk)?;
            (dest, Some(s))
        } else {
            let iso = if isolation.is_empty() { h } else { isolation };
            (Dest::Exit(self.exit_for_key(iso).ok_or(NetError::Proto("no exit"))?), None)
        };
        let (data_tx, rx) = mpsc::unbounded_channel();
        let (ctx, crx) = oneshot::channel();
        let p = self.prof();
        let inner = Arc::new(StreamInner {
            sid,
            cap: dest.cap(),
            overhead: if e2e.is_some() { E::OVERHEAD } else { 0 },
            dest,
            st: Mutex::new(StreamState {
                up_seq: 0,
                down_next: 0,
                down_pending: BTreeMap::new(),
                sets: VecDeque::new(),
                target: INITIAL_SETS.min(p.window),
                eof: false,
                connected: Some(ctx),
                e2e,
                e2e_pending: vec![],
                closed_local: false,
            }),
            data_tx,
            buffered: AtomicUsize::new(0),
            paused: std::sync::atomic::AtomicBool::new(false),
        });
        if let Ok(mut m) = self.streams.lock() {
            m.insert(sid, inner.clone());
        }
        {
            let Ok(mut st) = inner.st.lock() else { return Err(NetError::Proto("lock")) };
            let open = json!({"host": host, "port": port, "reply_k": p.reply_k}).to_string().into_bytes();
            self.send_cell(&inner, &mut st, K::C_OPEN, open);
            let t = st.target;
            self.supply_surbs(&inner, &mut st, t);
        }
        self.stats.streams_opened.fetch_add(1, Ordering::Relaxed);
        match timeout(Duration::from_secs(60), crx).await {
            Ok(Ok(Ok(()))) => Ok(StreamHandle {
                reader: StreamReader { rx, eof: false, client: self.clone(), inner: inner.clone() },
                writer: StreamWriter { client: self.clone(), inner },
            }),
            Ok(Ok(Err(e))) => Err(NetError::Other(e)),
            _ => {
                if let Ok(mut m) = self.streams.lock() {
                    m.remove(&sid);
                }
                Err(NetError::Other("connect timeout".into()))
            }
        }
    }
}
