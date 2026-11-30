//! 출구 서비스(일반 인터넷) / 백엔드 세션(.mosaic 서비스·엔드포인트). `mosaic/exit.py`와 같은 셀 프로토콜.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mosaic_core::cells::{self as K, Cell};
use mosaic_core::directory::is_global;
use mosaic_core::sphinx::{self as S, Surb};
use mosaic_core::split::{self as P, Reassembler};
use mosaic_core::wire as W;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio::time::{sleep, timeout};

use crate::e2e_rx::E2eReceiver;
use crate::link::{self, LinkTx};
use crate::{current_epoch, NetError};

/// (호스트, 포트, 링크 지문)
type EndpointKey = (String, u16, Vec<u8>);
/// 엔드포인트 하나로 가는 링크 자리. 연결은 이 자리의 잠금 안에서만 맺으므로, 느린 목적지가 다른 목적지를 막지 않는다.
type EndpointSlot = Arc<tokio::sync::Mutex<Option<EndpointLink>>>;

/// 엔드포인트로 열린 링크와 그 응답을 읽는 태스크 (자리를 비울 때 함께 끊는다)
struct EndpointLink {
    tx: Arc<LinkTx>,
    reader: tokio::task::AbortHandle,
}

/// 동시에 처리하는 엔드포인트 조각 수 (연결 대기 포함). 넘치면 조각을 버린다 (분할 경로가 n−k개까지 견딘다).
pub const MAX_ENDPOINT_INFLIGHT: usize = 256;
/// 출구가 열어 두는 엔드포인트 링크(목적지·포트·지문) 수
pub const MAX_ENDPOINT_LINKS: usize = 1024;
/// 엔드포인트 링크 하나가 믹스넷에 넣을 수 있는 응답 패킷의 초당 수 (클라이언트 IP당 한도와 같다)
pub const ENDPOINT_REPLY_RATE: f64 = 1600.0;
/// 모든 엔드포인트 링크를 합친 응답 패킷의 초당 수 (미인증 링크 전체 한도와 같다)
pub const ENDPOINT_REPLY_RATE_TOTAL: f64 = 20_000.0;

pub const SESSION_IDLE: Duration = Duration::from_secs(300);
/// 닫힌 세션 id를 기억하는 시간
pub const CLOSED_TTL: Duration = Duration::from_secs(3600);
pub const MAX_UP_BUFFER: usize = 512;
/// C_OPEN을 아직 처리하지 않은 세션이 쌓아 둘 수 있는 셀 수 (순서가 바뀌어 OPEN보다 먼저 온 셀)
pub const MAX_UP_BUFFER_UNOPENED: usize = 64;
/// OPEN되지 않은 세션은 이 시간이 지나면 지운다
pub const UNOPENED_IDLE: Duration = Duration::from_secs(30);
/// 세션 하나가 쌓아 둘 수 있는 SURB 묶음 수 (정직한 클라이언트의 창은 8 이하)
pub const MAX_SURB_SETS: usize = 32;
/// 모든 세션이 쌓아 둔 SURB 묶음·대기 셀·연결 전 데이터의 바이트 합 상한
pub const SESSION_MEM_BUDGET: usize = 256 << 20;

/// 세션 메모리 예산 (출구 전체가 공유)
#[derive(Default)]
pub struct Budget(AtomicUsize);

impl Budget {
    fn charge(&self, n: usize) -> bool {
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            if cur + n > SESSION_MEM_BUDGET {
                return false;
            }
            match self.0.compare_exchange_weak(cur, cur + n, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(x) => cur = x,
            }
        }
    }

    fn release(&self, n: usize) {
        self.0.fetch_sub(n, Ordering::Relaxed);
    }

    pub fn used(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn set_bytes(set: &[Surb]) -> usize {
    set.len() * S::SURB_LEN
}
pub const MAX_SESSIONS: usize = 10_000;
/// 닫힌 세션 id 기록(재전송 방지, 1시간)의 상한. 차면 새 세션을 받지 않는다 (기록을 버리지 않는다).
pub const MAX_CLOSED: usize = 100_000;
pub const BLOCKED_PORTS: [u16; 3] = [25, 465, 587];

pub type PacketSink = mpsc::Sender<([u8; 16], Vec<u8>)>;

pub enum Mode {
    /// 일반 인터넷 출구. upstream: 테스트 환경용 HTTP CONNECT 프록시.
    Exit { allow_private: bool, upstream: Option<(String, u16)> },
    /// .mosaic 서비스·엔드포인트: 요청된 host와 무관하게 로컬 백엔드로만 연결 (가상 포트별 매핑).
    Backend { default: Option<(String, u16)>, port_map: HashMap<u16, (String, u16)> },
}

struct SessionState {
    surb_sets: VecDeque<(u32, Vec<Surb>)>,
    reply_k: usize,
    next_up: u32,
    pending: BTreeMap<u32, Cell>,
    next_down: u32,
    writer: Option<OwnedWriteHalf>,
    connecting: bool,
    pending_data: Vec<u8>,
    close_after_connect: bool,
    last: Instant,
    closed: bool,
    /// 첫 셀(C_OPEN)을 처리했는가. 그 전에는 다른 셀(특히 C_SURBS)을 받지 않는다 (외부 감사 7차)
    opened: bool,
    /// 이 세션이 예산에서 쓰는 바이트
    held: usize,
}

struct Session {
    sid: [u8; 16],
    st: tokio::sync::Mutex<SessionState>,
    surb_notify: Notify,
    budget: Arc<Budget>,
}

impl Session {
    fn charge(&self, st: &mut SessionState, n: usize) -> bool {
        let ok = self.budget.charge(n);
        if ok {
            st.held += n;
        }
        ok
    }

    fn release(&self, st: &mut SessionState, n: usize) {
        let n = n.min(st.held);
        st.held -= n;
        self.budget.release(n);
    }

    /// 지난 epoch의 SURB 묶음을 버리고 남은 수를 돌려준다
    fn fresh_sets(&self, st: &mut SessionState) -> usize {
        let cur = current_epoch() as u32;
        while st.surb_sets.front().is_some_and(|(e, _)| *e < cur) {
            if let Some((_, set)) = st.surb_sets.pop_front() {
                self.release(st, set_bytes(&set));
            }
        }
        st.surb_sets.len()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let held = self.st.get_mut().held;
        self.budget.release(held);
    }
}

pub struct ExitService {
    mode: Mode,
    sink: PacketSink,
    /// 응답 셀을 E2E로 감싸는 수신기 (Backend 모드).
    pub e2e: Option<Arc<Mutex<E2eReceiver>>>,
    sessions: Mutex<HashMap<[u8; 16], Arc<Session>>>,
    closed_ids: Mutex<HashMap<[u8; 16], Instant>>,
    reasm: Mutex<Reassembler>,
    /// 목적지별 링크 자리와 마지막으로 쓴 때
    endpoint_links: Mutex<HashMap<EndpointKey, (EndpointSlot, Instant)>>,
    endpoint_replies: Arc<Mutex<ReplyBucket>>,
    endpoint_inflight: Arc<tokio::sync::Semaphore>,
    pub budget: Arc<Budget>,
    pub fragments_seen: std::sync::atomic::AtomicU64,
    pub endpoint_relayed: std::sync::atomic::AtomicU64,
    /// 상한(처리 중 조각, 링크 수) 때문에 버린 엔드포인트 조각
    pub endpoint_dropped: std::sync::atomic::AtomicU64,
    #[cfg(feature = "test-hooks")]
    pub hooks: crate::hooks::ExitHooks,
}

impl ExitService {
    /// e2e: Backend 모드(.mosaic 서비스·엔드포인트)에서 응답 셀을 E2E로 감쌀 수신기.
    pub fn new(mode: Mode, sink: PacketSink, e2e: Option<Arc<Mutex<E2eReceiver>>>) -> Arc<Self> {
        let me = Arc::new(Self {
            mode,
            sink,
            e2e,
            sessions: Mutex::new(HashMap::new()),
            closed_ids: Mutex::new(HashMap::new()),
            reasm: Mutex::new(Reassembler::default()),
            endpoint_links: Mutex::new(HashMap::new()),
            endpoint_replies: Arc::new(Mutex::new(ReplyBucket::new(ENDPOINT_REPLY_RATE_TOTAL))),
            endpoint_inflight: Arc::new(tokio::sync::Semaphore::new(MAX_ENDPOINT_INFLIGHT)),
            budget: Arc::default(),
            fragments_seen: 0.into(),
            endpoint_relayed: 0.into(),
            endpoint_dropped: 0.into(),
            #[cfg(feature = "test-hooks")]
            hooks: Default::default(),
        });
        let weak = Arc::downgrade(&me);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(30)).await;
                let Some(me) = weak.upgrade() else { break };
                me.gc();
            }
        });
        me
    }

    pub fn policy(&self) -> Value {
        match &self.mode {
            Mode::Exit { allow_private, .. } => {
                serde_json::json!({"reject_private": !allow_private, "reject_ports": BLOCKED_PORTS})
            }
            Mode::Backend { .. } => serde_json::json!({}),
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    fn gc(&self) {
        let now = Instant::now();
        if let Ok(mut c) = self.closed_ids.lock() {
            c.retain(|_, t| now.duration_since(*t) < CLOSED_TTL);
        }
        if let Ok(mut r) = self.reasm.lock() {
            r.gc(false);
        }
        let idle: Vec<Arc<Session>> = self.sessions.lock().map(|s| s.values().cloned().collect()).unwrap_or_default();
        for s in idle {
            if let Ok(st) = s.st.try_lock() {
                let limit = if st.opened { SESSION_IDLE } else { UNOPENED_IDLE };
                if st.last.elapsed() > limit {
                    let opened = st.opened;
                    drop(st);
                    self.teardown_as(&s.sid, opened);
                }
            }
        }
    }

    // ------------------------------------------------------------ 상향
    pub fn on_payload(self: &Arc<Self>, payload: &[u8]) {
        let Ok(body) = S::check_integrity(payload) else { return };
        let Some(frag) = P::parse(body) else { return }; // 분할되지 않은 페이로드 = 드롭 커버
        self.fragments_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let msg = match self.reasm.lock() {
            Ok(mut r) => r.add(frag),
            Err(_) => None,
        };
        if let Some(msg) = msg {
            if let Ok(cell) = Cell::unpack(&msg) {
                self.on_cell(cell);
            }
        }
    }

    /// (테스트) 세션이 쌓아 둔 SURB 묶음 수
    #[cfg(feature = "test-hooks")]
    pub async fn test_surb_sets(&self, sid: &[u8; 16]) -> Option<usize> {
        let s = self.sessions.lock().ok()?.get(sid).cloned()?;
        let n = s.st.lock().await.surb_sets.len();
        Some(n)
    }

    pub fn on_cell(self: &Arc<Self>, cell: Cell) {
        if cell.kind == K::C_DROP {
            return;
        }
        {
            let Ok(mut c) = self.closed_ids.lock() else { return };
            if c.contains_key(&cell.session) {
                return;
            }
            if c.len() >= MAX_CLOSED && !self.sessions.lock().is_ok_and(|m| m.contains_key(&cell.session)) {
                let now = Instant::now();
                c.retain(|_, t| now.duration_since(*t) < CLOSED_TTL);
                if c.len() >= MAX_CLOSED {
                    return; // 기록이 가득 찼다: 재전송 방지를 포기하지 않고 새 세션을 받지 않는다
                }
            }
        }
        let sess = {
            let Ok(mut map) = self.sessions.lock() else { return };
            if let Some(s) = map.get(&cell.session) {
                s.clone()
            } else {
                if map.len() >= MAX_SESSIONS {
                    return;
                }
                let s = Arc::new(Session {
                    sid: cell.session,
                    st: tokio::sync::Mutex::new(SessionState {
                        surb_sets: VecDeque::new(),
                        reply_k: 2,
                        next_up: 0,
                        pending: BTreeMap::new(),
                        next_down: 0,
                        writer: None,
                        connecting: false,
                        pending_data: vec![],
                        close_after_connect: false,
                        last: Instant::now(),
                        closed: false,
                        opened: false,
                        held: 0,
                    }),
                    surb_notify: Notify::new(),
                    budget: self.budget.clone(),
                });
                map.insert(cell.session, s.clone());
                s
            }
        };
        let me = self.clone();
        tokio::spawn(async move { me.ingest(sess, cell).await });
    }

    async fn ingest(self: Arc<Self>, s: Arc<Session>, cell: Cell) {
        let mut ready = vec![];
        {
            let mut st = s.st.lock().await;
            st.last = Instant::now();
            let cap = if st.opened { MAX_UP_BUFFER } else { MAX_UP_BUFFER_UNOPENED };
            if cell.seq < st.next_up || st.pending.len() >= cap || st.pending.contains_key(&cell.seq) {
                return;
            }
            if !s.charge(&mut st, cell.data.len()) {
                return; // 출구 전체 메모리 예산 초과
            }
            st.pending.insert(cell.seq, cell);
            while let Some(c) = {
                let n = st.next_up;
                st.pending.remove(&n)
            } {
                s.release(&mut st, c.data.len());
                st.next_up += 1;
                ready.push(c);
            }
        }
        for c in ready {
            self.handle(&s, c).await;
        }
    }

    async fn handle(self: &Arc<Self>, s: &Arc<Session>, c: Cell) {
        let mut st = s.st.lock().await;
        if !st.opened {
            // 세션의 첫 셀(seq 0)은 C_OPEN이어야 한다. 연결 없이 SURB만 쌓는 세션을 만들지 못하게.
            if c.kind != K::C_OPEN {
                drop(st);
                self.teardown_as(&s.sid, false);
                return;
            }
            st.opened = true;
        }
        match c.kind {
            K::C_SURBS => {
                if let Ok((sets, epoch)) = K::unpack_surb_sets(&c.data) {
                    for set in sets {
                        // 세션별 묶음 수 상한과 출구 전체 바이트 예산. 넘는 묶음은 버린다.
                        if st.surb_sets.len() >= MAX_SURB_SETS || !s.charge(&mut st, set_bytes(&set)) {
                            break;
                        }
                        st.surb_sets.push_back((epoch, set));
                    }
                    s.surb_notify.notify_waiters();
                }
            }
            K::C_OPEN => {
                if st.writer.is_none() && !st.connecting {
                    st.connecting = true;
                    let me = self.clone();
                    let s2 = s.clone();
                    tokio::spawn(async move { me.open(s2, c.data).await });
                }
            }
            K::C_DATA => {
                if let Some(w) = st.writer.as_mut() {
                    let _ = w.write_all(&c.data).await;
                } else if st.pending_data.len() < 1 << 20 && s.charge(&mut st, c.data.len()) {
                    st.pending_data.extend_from_slice(&c.data);
                }
            }
            K::C_CLOSE => {
                if let Some(w) = st.writer.as_mut() {
                    let _ = w.shutdown().await;
                } else {
                    st.close_after_connect = true;
                }
            }
            _ => {}
        }
    }

    async fn connect_target(&self, host: &str, port: u16) -> Result<TcpStream, NetError> {
        match &self.mode {
            Mode::Backend { default, port_map } => {
                let (h, p) = port_map.get(&port).or(default.as_ref()).ok_or(NetError::Proto("no backend for port"))?;
                Ok(timeout(Duration::from_secs(20), TcpStream::connect((h.as_str(), *p)))
                    .await
                    .map_err(|_| NetError::Timeout)??)
            }
            Mode::Exit { allow_private, upstream } => {
                if BLOCKED_PORTS.contains(&port) || port == 0 {
                    return Err(NetError::Proto("exit policy rejects port"));
                }
                if !valid_host(host) {
                    return Err(NetError::Proto("exit policy rejects destination"));
                }
                let loopback = host == "127.0.0.1" || host == "::1" || host == "localhost";
                if let (Some((ph, pp)), true) = (upstream, *allow_private) {
                    // 시험망: 사설 목적지를 허용했으므로 이름 그대로 프록시에 맡긴다 (루프백은 직접)
                    if !loopback {
                        return via_proxy(ph, *pp, host, port).await;
                    }
                }
                // 목적지는 언제나 여기서 해석하고 정책을 검사한다. 업스트림 프록시가 있어도 검사한 IP로만 CONNECT
                // 하므로, 프록시가 이름을 사설·루프백 주소로 해석해 내부망에 닿는 일이 없다 (DNS 재바인딩 포함).
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
                let addr = addrs
                    .iter()
                    .copied()
                    .find(|a| *allow_private || is_global(&a.ip()))
                    .ok_or(NetError::Proto("exit policy rejects destination"))?;
                if let Some((ph, pp)) = upstream {
                    return via_proxy(ph, *pp, &addr.ip().to_string(), port).await;
                }
                // 해석한 주소로 바로 연결 (DNS 재바인딩 TOCTOU 없음)
                Ok(timeout(Duration::from_secs(20), TcpStream::connect(addr))
                    .await
                    .map_err(|_| NetError::Timeout)??)
            }
        }
    }

    async fn open(self: Arc<Self>, s: Arc<Session>, data: Vec<u8>) {
        let req: Value = serde_json::from_slice(&data).unwrap_or(Value::Null);
        let host = req.get("host").and_then(Value::as_str).unwrap_or_default().to_string();
        let port = req.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
        {
            let mut st = s.st.lock().await;
            st.reply_k = req.get("reply_k").and_then(Value::as_u64).map_or(2, |k| (k as usize).clamp(1, P::MAX_N));
        }
        match self.connect_target(&host, port).await {
            Ok(stream) => {
                let (r, w) = stream.into_split();
                let (pending, close) = {
                    let mut st = s.st.lock().await;
                    st.writer = Some(w);
                    let pending = std::mem::take(&mut st.pending_data);
                    s.release(&mut st, pending.len());
                    (pending, st.close_after_connect)
                };
                {
                    let mut st = s.st.lock().await;
                    if let Some(w) = st.writer.as_mut() {
                        if !pending.is_empty() {
                            let _ = w.write_all(&pending).await;
                        }
                        if close {
                            let _ = w.shutdown().await;
                        }
                    }
                }
                self.reply(&s, K::D_CONNECTED, vec![]).await;
                let me = self.clone();
                tokio::spawn(async move { me.pump(s, r).await });
            }
            Err(e) => {
                let msg = e.to_string();
                self.reply(&s, K::D_ERROR, msg.as_bytes()[..msg.len().min(200)].to_vec()).await;
                self.teardown(&s.sid);
            }
        }
    }

    async fn pump(self: Arc<Self>, s: Arc<Session>, mut r: tokio::net::tcp::OwnedReadHalf) {
        let overhead = if self.e2e.is_some() { mosaic_core::e2e::OVERHEAD } else { 0 };
        loop {
            let k_eff = loop {
                let notified = s.surb_notify.notified();
                {
                    let mut st = s.st.lock().await;
                    if s.fresh_sets(&mut st) > 1 {
                        let size = st.surb_sets.front().map_or(1, |x| x.1.len());
                        break st.reply_k.min(size).max(1);
                    }
                }
                if timeout(SESSION_IDLE, notified).await.is_err() {
                    self.reply(&s, K::D_CLOSE, vec![]).await;
                    self.teardown(&s.sid);
                    return;
                }
            };
            let mut buf = vec![0u8; K::data_max(k_eff, P::FRAG_CAP) - overhead];
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.truncate(n);
                    s.st.lock().await.last = Instant::now();
                    self.reply(&s, K::D_DATA, buf).await;
                }
            }
        }
        self.reply(&s, K::D_CLOSE, vec![]).await;
        self.teardown(&s.sid);
    }

    async fn reply(&self, s: &Arc<Session>, kind: u8, data: Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let (set, seq, reply_k) = loop {
            let notified = s.surb_notify.notified();
            {
                let mut st = s.st.lock().await;
                if s.fresh_sets(&mut st) > 0 {
                    let set = st.surb_sets.pop_front().map(|x| x.1).unwrap_or_default();
                    s.release(&mut st, set_bytes(&set));
                    let seq = st.next_down;
                    st.next_down += 1;
                    break (set, seq, st.reply_k);
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || timeout(left, notified).await.is_err() {
                return;
            }
        };
        let mut msg = Cell { kind, session: s.sid, seq, data }.pack();
        if let Some(rx) = &self.e2e {
            match rx.lock().ok().and_then(|mut r| r.wrap(&s.sid, &msg)) {
                Some(m) => msg = m,
                None => return,
            }
        }
        let k = reply_k.min(set.len()).max(1);
        let Ok(frags) = P::split(&msg, k, set.len(), P::FRAG_CAP) else { return };
        for (f, surb) in frags.iter().zip(set.iter()) {
            if let Ok((first, pkt)) = S::use_surb(surb, &f.pack()) {
                let _ = self.sink.send((first, pkt)).await;
            }
        }
    }

    /// 닫힌 세션 id 수 (지표·테스트용)
    pub fn closed_count(&self) -> usize {
        self.closed_ids.lock().map(|c| c.len()).unwrap_or(0)
    }

    fn teardown(&self, sid: &[u8; 16]) {
        self.teardown_as(sid, true);
    }

    /// remember: 닫힌 id를 재전송 방지 기록에 남기는가. OPEN되지 않은 세션(첫 셀이 C_OPEN이 아니었거나 OPEN 없이
    /// 만료된 것)은 남기지 않는다: 연결도 응답도 없었으니 막을 재전송이 없고, 남기면 아무 id로나 기록을 채울 수 있다.
    fn teardown_as(&self, sid: &[u8; 16], remember: bool) {
        let s = self.sessions.lock().ok().and_then(|mut m| m.remove(sid));
        if remember {
            if let Ok(mut c) = self.closed_ids.lock() {
                c.insert(*sid, Instant::now());
            }
        }
        if let Some(s) = s {
            tokio::spawn(async move {
                let mut st = s.st.lock().await;
                st.closed = true;
                if let Some(mut w) = st.writer.take() {
                    let _ = w.shutdown().await;
                }
            });
        }
    }

    pub fn has_session(&self, sid: &[u8; 16]) -> bool {
        self.sessions.lock().map(|m| m.contains_key(sid)).unwrap_or(false)
    }

    // ------------------------------------------------------------ 다중 입구 엔드포인트로 조각 중계
    pub fn on_endpoint_payload(self: &Arc<Self>, payload: &[u8]) {
        let Ok(body) = S::check_integrity(payload) else { return };
        let Some((host, port, fp, frag)) = parse_entry(body) else { return };
        #[cfg(feature = "test-hooks")]
        if !crate::hooks::filter(&self.hooks.on_endpoint_fragment, &frag) {
            return;
        }
        // 처리 중인 조각 수에 상한: 닿지 않는 목적지로 조각을 쏟아부어 태스크와 메모리를 쌓지 못하게
        let Ok(permit) = self.endpoint_inflight.clone().try_acquire_owned() else {
            self.endpoint_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            me.to_endpoint(host, port, fp, frag).await
        });
    }

    /// 이 목적지의 링크 자리. 표가 가득 차면 쓰지 않는 자리를 비운다: 링크가 없거나 닫힌 자리부터, 그다음 가장 오래
    /// 쓰지 않은 열린 링크를 끊는다 (열어 둔 링크로 표를 채워 다른 엔드포인트를 막지 못하게). 모두 사용 중이면 None.
    fn endpoint_slot(&self, key: &EndpointKey) -> Option<EndpointSlot> {
        let mut map = self.endpoint_links.lock().ok()?;
        let now = Instant::now();
        if let Some((slot, used)) = map.get_mut(key) {
            *used = now;
            return Some(slot.clone());
        }
        if map.len() >= MAX_ENDPOINT_LINKS {
            map.retain(|_, (slot, _)| match slot.try_lock() {
                Ok(l) => l.as_ref().is_some_and(|l| !l.tx.is_closed()),
                Err(_) => true, // 사용 중
            });
        }
        if map.len() >= MAX_ENDPOINT_LINKS {
            let oldest = map
                .iter()
                .filter(|(_, (slot, _))| slot.try_lock().is_ok())
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())?;
            if let Some((slot, _)) = map.remove(&oldest) {
                if let Some(l) = slot.try_lock().ok().and_then(|mut g| g.take()) {
                    l.reader.abort(); // 읽는 쪽을 끊고, 쓰는 쪽은 마지막 참조와 함께 닫힌다
                    l.tx.mark_closed();
                }
            }
        }
        let slot: EndpointSlot = Arc::default();
        map.insert(key.clone(), (slot.clone(), now));
        Some(slot)
    }

    pub fn endpoint_link_count(&self) -> usize {
        self.endpoint_links.lock().map(|m| m.len()).unwrap_or(0)
    }

    async fn to_endpoint(self: Arc<Self>, host: String, port: u16, fp: Vec<u8>, frag: Vec<u8>) {
        let key = (host.clone(), port, fp.clone());
        let Some(slot) = self.endpoint_slot(&key) else {
            self.endpoint_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let link = {
            // 이 목적지의 자리만 잠근다: 연결을 맺는 동안(최대 수십 초) 다른 목적지로 가는 조각은 막히지 않는다
            let mut cur = slot.lock().await;
            match cur.as_ref().filter(|l| !l.tx.is_closed()) {
                Some(l) => Some(l.tx.clone()),
                None => {
                    let res = async {
                        let stream = self.connect_target(&host, port).await?;
                        link::connect_pinned(stream, &fp).await
                    }
                    .await;
                    match res {
                        Ok((tx, mut rx)) => {
                            let sink = self.sink.clone();
                            let tx2 = tx.clone();
                            let total = self.endpoint_replies.clone();
                            let reader = tokio::spawn(async move {
                                // 엔드포인트(누구나 세울 수 있다)가 이 링크로 믹스넷에 넣는 응답에도 속도 제한을 둔다:
                                // 링크마다, 그리고 모든 엔드포인트 링크를 합쳐서
                                let mut bucket = ReplyBucket::new(ENDPOINT_REPLY_RATE);
                                while let Ok((t, body)) = rx.recv().await {
                                    let ok = t == W::F_FORWARD
                                        && body.len() >= 16 + S::PACKET_LEN
                                        && bucket.take()
                                        && total.lock().map(|mut b| b.take()).unwrap_or(false);
                                    if ok {
                                        let mut first = [0u8; 16];
                                        first.copy_from_slice(&body[..16]);
                                        let _ = sink.send((first, body[16..16 + S::PACKET_LEN].to_vec())).await;
                                    }
                                }
                                tx2.mark_closed();
                            });
                            *cur = Some(EndpointLink { tx: tx.clone(), reader: reader.abort_handle() });
                            Some(tx)
                        }
                        Err(e) => {
                            tracing::debug!("an endpoint entry port was unreachable: {e}"); // 목적지는 기록하지 않는다
                            None
                        }
                    }
                }
            }
        };
        if let Some(l) = link {
            if l.send(W::F_ENDPOINT_FRAG, &frag).await.is_ok() {
                self.endpoint_relayed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

/// 초당 rate개, 순간 rate개까지 허용하는 토큰 버킷 (엔드포인트 응답용)
struct ReplyBucket {
    rate: f64,
    tokens: f64,
    at: Instant,
}

impl ReplyBucket {
    fn new(rate: f64) -> Self {
        Self { rate, tokens: rate, at: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * self.rate).min(self.rate);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// 입구 헤더: 0xED ‖ port(2) ‖ hlen(1) ‖ host ‖ link_fp(32) ‖ fragment
pub fn parse_entry(body: &[u8]) -> Option<(String, u16, Vec<u8>, Vec<u8>)> {
    if body.len() < 4 || body[0] != 0xED {
        return None;
    }
    let port = u16::from_be_bytes([body[1], body[2]]);
    let hl = body[3] as usize;
    let off = 4 + hl;
    if body.len() < off + 32 {
        return None;
    }
    let host = String::from_utf8(body[4..off].to_vec()).ok()?;
    let fp = body[off..off + 32].to_vec();
    let rest = &body[off + 32..];
    let f = P::parse(rest)?;
    let flen = P::FRAG_HDR_LEN + f.piece.len();
    Some((host, port, fp, rest[..flen].to_vec()))
}

pub fn entry_header(host: &str, port: u16, fp: &[u8]) -> Vec<u8> {
    let mut v = vec![0xED];
    v.extend_from_slice(&port.to_be_bytes());
    v.push(host.len() as u8);
    v.extend_from_slice(host.as_bytes());
    v.extend_from_slice(fp);
    v
}

pub fn piece_cap(host: &str) -> usize {
    P::FRAG_CAP.saturating_sub(4 + host.len() + 32)
}

/// 목적지 이름으로 쓸 수 있는 문자열인가: DNS 이름 또는 IP 리터럴만 (CONNECT 줄에 헤더를 끼워 넣지 못하게).
pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && (host.parse::<std::net::IpAddr>().is_ok()
            || host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'))
}

async fn via_proxy(ph: &str, pp: u16, host: &str, port: u16) -> Result<TcpStream, NetError> {
    if !valid_host(host) {
        return Err(NetError::Proto("exit policy rejects destination"));
    }
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut s =
        timeout(Duration::from_secs(20), TcpStream::connect((ph, pp))).await.map_err(|_| NetError::Timeout)??;
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await?;
    let mut r = BufReader::new(&mut s);
    let mut status = String::new();
    r.read_line(&mut status).await?;
    if !status.contains(" 200") {
        return Err(NetError::Other(format!("upstream proxy: {}", status.trim())));
    }
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).await? == 0 || l == "\r\n" || l == "\n" {
            break;
        }
    }
    Ok(s)
}
