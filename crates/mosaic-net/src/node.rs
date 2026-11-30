//! MOSAIC 노드: 게이트웨이 · 믹스 · 출구. `mosaic/node.py`와 같은 동작 (Poisson 믹싱, epoch 키, 재전송 캐시 fail-closed,
//! 게이트웨이 우편함과 하향 커버, F_FORWARD 지연 전달, 노드 루프 커버).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mosaic_core::crypto as C;
use mosaic_core::directory::{Consensus, Descriptor};
use mosaic_core::sphinx::{self as S, HopKey, Routing};
use mosaic_core::wire as W;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};
use tokio::time::sleep;

use crate::directory_net::{fetch_consensus, register, AuthoritySpec, NodeKeys};
use crate::exit::{ExitService, Mode};
use crate::link::{self, LinkTx};
use crate::{current_epoch, epoch_len, NetError};

pub const MAX_DELAY_MS: u32 = 30_000;
pub const GATEWAY_MEAN_DELAY: f64 = 0.02;
pub const MAILBOX_LIMIT: usize = 4096;
pub const MAILBOX_TTL: Duration = Duration::from_secs(600);
pub const MAX_MAILBOXES: usize = 100_000;
pub const REPLAY_LIMIT: usize = 4_000_000;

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
}

/// epoch 키 하나의 수명 동안 본 모든 태그. 절대 잊지 않고, 가득 차면 거부한다.
struct ReplayCache {
    tags: HashSet<[u8; 16]>,
    limit: usize,
}

enum Verdict {
    Ok,
    Replay,
    Full,
}

impl ReplayCache {
    fn check(&mut self, tag: &[u8; 32]) -> Verdict {
        let mut t = [0u8; 16];
        t.copy_from_slice(&tag[..16]);
        if self.tags.contains(&t) {
            return Verdict::Replay;
        }
        if self.tags.len() >= self.limit {
            return Verdict::Full;
        }
        self.tags.insert(t);
        Verdict::Ok
    }
}

struct Mailbox {
    queue: VecDeque<(Instant, Vec<u8>)>,
    link: Option<Arc<LinkTx>>,
    generation: u64,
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
}

pub struct Node {
    pub cfg: NodeConfig,
    pub keys: NodeKeys,
    link_kem: C::DecapKey,
    epoch_keys: Mutex<BTreeMap<u64, Arc<HopKey>>>,
    replays: Mutex<HashMap<u64, ReplayCache>>,
    pub consensus: RwLock<Option<Arc<Consensus>>>,
    pool: tokio::sync::Mutex<HashMap<[u8; 16], Arc<LinkTx>>>,
    mailboxes: Mutex<HashMap<[u8; 16], Mailbox>>,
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
        let link_kem = keys.link_kem()?;
        let (tx, rx) = mpsc::channel::<([u8; 16], Vec<u8>)>(4096);
        let exit = (cfg.role == "exit").then(|| {
            ExitService::new(
                Mode::Exit { allow_private: cfg.allow_private, upstream: cfg.upstream_proxy.clone() },
                tx,
                None,
            )
        });
        let node = Arc::new(Self {
            cfg,
            keys,
            link_kem,
            epoch_keys: Mutex::new(BTreeMap::new()),
            replays: Mutex::new(HashMap::new()),
            consensus: RwLock::new(None),
            pool: tokio::sync::Mutex::new(HashMap::new()),
            mailboxes: Mutex::new(HashMap::new()),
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
                reps.insert(x, ReplayCache { tags: HashSet::new(), limit: REPLAY_LIMIT });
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
        // 첫 기술자부터 epoch 키를 실어야 한다. 그렇지 않으면 초기 합의를 받은 클라이언트가 쓸 수 없는 키로 암호화한다.
        self.rotate();
        register(&self.cfg.authorities, &self.descriptor()).await;
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                let n = me.clone();
                tokio::spawn(async move { n.on_conn(stream).await });
            }
        });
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
                    *g = Some(Arc::new(c));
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
        let mut anomalies = [0u64; 5];
        loop {
            if last_log.elapsed() > Duration::from_secs(20) {
                self.log_anomalies(&mut anomalies);
                last_log = Instant::now();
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

    async fn on_conn(self: Arc<Self>, stream: tokio::net::TcpStream) {
        let Ok((tx, mut rx)) = link::accept(stream, &self.keys.link_sk, &self.link_kem).await else { return };
        let mut mailbox: Option<[u8; 16]> = None;
        while let Ok((ftype, body)) = rx.recv().await {
            match ftype {
                W::F_PACKET => self.on_packet(body[..S::PACKET_LEN.min(body.len())].to_vec()),
                W::F_FORWARD if self.cfg.role == "gateway" && mailbox.is_some() && body.len() >= 16 + S::PACKET_LEN => {
                    // 클라이언트 패킷(v2에서 게이트웨이는 Sphinx 홉이 아니다)과 서비스의 SURB 응답: 자기 지연 후 첫 홉으로
                    let mut target = [0u8; 16];
                    target.copy_from_slice(&body[..16]);
                    // 첫 홉을 내 합의가 아직 모를 수 있다 (클라이언트가 더 새 합의를 받았을 때). 버리지 않고 전달 경로로
                    // 넘긴다: send_packet이 합의를 즉시 다시 받아 찾고, 그래도 없으면 send_failed로 센다.
                    let pkt = body[16..16 + S::PACKET_LEN].to_vec();
                    let me = self.clone();
                    let delay = C::expovariate(1.0 / GATEWAY_MEAN_DELAY);
                    tokio::spawn(async move {
                        sleep(Duration::from_secs_f64(delay)).await;
                        me.forward(target, pkt).await;
                    });
                }
                W::F_REGISTER if self.cfg.role == "gateway" => {
                    let id = W::mailbox_id(&body[..32.min(body.len())]); // 비밀값 증명
                    let gen = {
                        let Ok(mut mbs) = self.mailboxes.lock() else { break };
                        if !mbs.contains_key(&id) && mbs.len() >= MAX_MAILBOXES {
                            continue;
                        }
                        let mb = mbs.entry(id).or_insert(Mailbox { queue: VecDeque::new(), link: None, generation: 0 });
                        mb.generation += 1;
                        mb.link = Some(tx.clone());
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
            if let Some(mb) = mbs.get_mut(&id) {
                if mb.link.as_ref().is_some_and(|l| Arc::ptr_eq(l, &tx)) {
                    mb.link = None;
                }
            }
        }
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
            let mb = mbs.entry(id).or_insert(Mailbox { queue: VecDeque::new(), link: None, generation: 0 });
            mb.queue.push_back((Instant::now(), body));
        }
        self.mailbox_notify.notify_waiters();
    }

    /// (테스트) 우편함에 연결된 링크가 있는가
    #[cfg(feature = "test-hooks")]
    pub fn test_mailbox_linked(&self, id: &[u8; 16]) -> bool {
        self.mailboxes.lock().map(|m| m.get(id).is_some_and(|mb| mb.link.is_some())).unwrap_or(false)
    }

    pub fn on_packet(self: &Arc<Self>, packet: Vec<u8>) {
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
            Ok(mut r) => r.get_mut(&epoch).map_or(Verdict::Full, |c| c.check(&p.tag)),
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
            Verdict::Ok => {}
        }
        let r: Routing = p.routing;
        match r.flag {
            S::RELAY => {
                if let Some(next) = p.packet {
                    let me = self.clone();
                    let delay = Duration::from_millis(u64::from(r.delay_ms.min(MAX_DELAY_MS)));
                    tokio::spawn(async move {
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
                let Ok(mut mbs) = self.mailboxes.lock() else { return };
                if !mbs.contains_key(&r.target) && mbs.len() >= MAX_MAILBOXES {
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.stats.delivered.fetch_add(1, Ordering::Relaxed);
                let mb = mbs.entry(r.target).or_insert(Mailbox { queue: VecDeque::new(), link: None, generation: 0 });
                let mut body = r.extra[..S::SURB_ID_LEN].to_vec();
                body.extend_from_slice(&p.payload);
                #[cfg(feature = "test-hooks")]
                crate::hooks::spy(&self.hooks.on_mailbox, &body);
                mb.queue.push_back((Instant::now(), body));
                while mb.queue.len() > MAILBOX_LIMIT {
                    mb.queue.pop_front();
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
    fn log_anomalies(&self, last: &mut [u64; 5]) {
        let s = &self.stats;
        let now = [
            s.undecryptable.load(Ordering::Relaxed),
            s.replays.load(Ordering::Relaxed),
            s.dropped.load(Ordering::Relaxed),
            s.send_failed.load(Ordering::Relaxed),
            s.replay_cache_full.load(Ordering::Relaxed),
        ];
        if now != *last {
            tracing::warn!(
                "{}: undecryptable={} replays={} dropped={} send_failed={} replay_cache_full={} (input={})",
                self.cfg.name,
                now[0],
                now[1],
                now[2],
                now[3],
                now[4],
                s.input.load(Ordering::Relaxed)
            );
            *last = now;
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
                let Some(mb) = mbs.get_mut(&id) else { return };
                if mb.generation != gen || link.is_closed() {
                    return;
                }
                let mut out = None;
                while let Some((t, b)) = mb.queue.pop_front() {
                    if t.elapsed() < MAILBOX_TTL {
                        out = Some(b);
                        break;
                    }
                }
                out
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

    /// 재전송 캐시는 키가 살아 있는 동안 아무것도 잊지 않고, 가득 차면 새 패킷을 거부한다 (fail-closed).
    #[test]
    fn replay_cache_never_forgets_and_fails_closed() {
        let mut rc = ReplayCache { tags: HashSet::new(), limit: 1000 };
        let first: [u8; 32] = C::rand_bytes();
        assert!(matches!(rc.check(&first), Verdict::Ok));
        for _ in 0..999 {
            assert!(matches!(rc.check(&C::rand_bytes()), Verdict::Ok));
        }
        assert!(matches!(rc.check(&C::rand_bytes()), Verdict::Full));
        assert!(matches!(rc.check(&first), Verdict::Replay));
    }
}
