//! 조각 → 복원 → E2E 복호 → 셀. .mosaic 서비스와 다중 입구 엔드포인트가 공유한다.
//! 모든 대기열은 추가하기 '전에' 상한을 검사한다 (외부 감사 MOSAIC-03).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mosaic_core::crypto::DecapKey;
use mosaic_core::e2e::{self as E, ServerSession};
use mosaic_core::split::{self as P, Reassembler};
use zeroize::Zeroizing;

pub const PENDING_LIMIT: usize = 64;
pub const MAX_PENDING_CONNS: usize = 1_000;
pub const MAX_PENDING_BYTES: usize = 16 * 1024 * 1024;
pub const PENDING_TTL: Duration = Duration::from_secs(60);
pub const MAX_SESSIONS: usize = 20_000;
pub const SESSION_IDLE: Duration = Duration::from_secs(600);

pub struct E2eReceiver {
    x_sk: Zeroizing<[u8; 32]>,
    kem: DecapKey,
    reasm: Reassembler,
    sessions: HashMap<[u8; 16], (ServerSession, Instant)>,
    waiting: HashMap<[u8; 16], Vec<(Instant, Vec<u8>)>>,
    waiting_bytes: usize,
    tombstones: HashMap<[u8; 16], Instant>,
    pub rejected: u64,
    pub e2e_fail: u64,
}

impl E2eReceiver {
    pub fn new(x_sk: [u8; 32], kem: DecapKey) -> Self {
        Self {
            x_sk: Zeroizing::new(x_sk),
            kem,
            reasm: Reassembler::default(),
            sessions: HashMap::new(),
            waiting: HashMap::new(),
            waiting_bytes: 0,
            tombstones: HashMap::new(),
            rejected: 0,
            e2e_fail: 0,
        }
    }

    /// 조각 하나를 받아, 완성된 메시지들(연결 id, 셀 평문)을 돌려준다.
    pub fn on_fragment_body(&mut self, body: &[u8]) -> Vec<([u8; 16], Vec<u8>)> {
        let Some(frag) = P::parse(body) else { return vec![] };
        let Some(msg) = self.reasm.add(frag) else { return vec![] };
        self.on_message(&msg)
    }

    fn on_message(&mut self, msg: &[u8]) -> Vec<([u8; 16], Vec<u8>)> {
        let Some((t, conn)) = E::peek(msg) else { return vec![] };
        let mut out = vec![];
        match t {
            E::T_INIT => {
                if self.sessions.contains_key(&conn)
                    || self.tombstones.contains_key(&conn)
                    || self.sessions.len() >= MAX_SESSIONS
                {
                    return out;
                }
                match ServerSession::accept(msg, &self.x_sk, &self.kem) {
                    Ok((s, pt)) => {
                        self.sessions.insert(conn, (s, Instant::now()));
                        out.push((conn, pt));
                        for (_t, m) in self.unbuffer(&conn) {
                            if let Some((s, last)) = self.sessions.get_mut(&conn) {
                                match s.open(&m) {
                                    Ok(pt) => {
                                        *last = Instant::now();
                                        out.push((conn, pt));
                                    }
                                    Err(_) => self.e2e_fail += 1,
                                }
                            }
                        }
                    }
                    Err(_) => self.e2e_fail += 1,
                }
            }
            E::T_UP | E::T_UP2 => match self.sessions.get_mut(&conn) {
                Some((s, last)) => match s.open(msg) {
                    Ok(pt) => {
                        *last = Instant::now();
                        out.push((conn, pt));
                    }
                    Err(_) => self.e2e_fail += 1,
                },
                None => self.buffer(conn, msg.to_vec()),
            },
            _ => {}
        }
        out
    }

    fn buffer(&mut self, conn: [u8; 16], msg: Vec<u8>) {
        let now = Instant::now();
        if !self.waiting.contains_key(&conn)
            && (self.waiting.len() >= MAX_PENDING_CONNS || self.waiting_bytes + msg.len() > MAX_PENDING_BYTES)
        {
            self.expire_waiting();
        }
        if !self.waiting.contains_key(&conn) {
            if self.waiting.len() >= MAX_PENDING_CONNS {
                self.rejected += 1;
                return;
            }
            self.waiting.insert(conn, vec![]);
        }
        let over = self.waiting_bytes + msg.len() > MAX_PENDING_BYTES;
        let Some(q) = self.waiting.get_mut(&conn) else { return };
        if q.len() >= PENDING_LIMIT || over {
            self.rejected += 1;
            return;
        }
        self.waiting_bytes += msg.len();
        q.push((now, msg));
    }

    fn unbuffer(&mut self, conn: &[u8; 16]) -> Vec<(Instant, Vec<u8>)> {
        let q = self.waiting.remove(conn).unwrap_or_default();
        self.waiting_bytes -= q.iter().map(|(_, m)| m.len()).sum::<usize>();
        q
    }

    fn expire_waiting(&mut self) {
        let mut freed = 0;
        self.waiting.retain(|_, q| {
            let before: usize = q.iter().map(|(_, m)| m.len()).sum();
            q.retain(|(t, _)| t.elapsed() < PENDING_TTL);
            freed += before - q.iter().map(|(_, m)| m.len()).sum::<usize>();
            !q.is_empty()
        });
        self.waiting_bytes -= freed;
    }

    /// 응답 셀을 E2E로 감싼다 (DOWN_R 또는 DOWN2).
    pub fn wrap(&mut self, conn: &[u8; 16], cell: &[u8]) -> Option<Vec<u8>> {
        self.sessions.get_mut(conn).map(|(s, _)| s.seal(cell))
    }

    pub fn gc(&mut self, live: &dyn Fn(&[u8; 16]) -> bool) {
        let idle: Vec<[u8; 16]> = self
            .sessions
            .iter()
            .filter(|(c, (_, t))| t.elapsed() > SESSION_IDLE && !live(c))
            .map(|(c, _)| *c)
            .collect();
        for c in idle {
            self.sessions.remove(&c);
            self.tombstones.insert(c, Instant::now());
        }
        let ttl = Duration::from_secs(2 * E::INIT_MAX_AGE);
        self.tombstones.retain(|_, t| t.elapsed() < ttl);
        self.reasm.gc(false);
        self.expire_waiting();
    }

    pub fn waiting_conns(&self) -> usize {
        self.waiting.len()
    }

    pub fn waiting_bytes(&self) -> usize {
        self.waiting_bytes
    }
}
