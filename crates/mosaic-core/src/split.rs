//! k-of-n 임계 분산 (Krawczyk SSMS): AEAD + Rabin IDA over GF(2^8) + Shamir 키 분할. 형식은 참조 벡터(`tests/reference_vectors.rs`)로 고정한다.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crate::crypto as C;
use crate::sphinx::{BODY_MAX, PAYLOAD_LEN};
use crate::Error;

pub const MAGIC: u8 = 0xF5;
pub const FRAG_HDR_LEN: usize = 56; // >B16sBBBH32sH
pub const BODY_LEN: usize = BODY_MAX;
pub const FRAG_CAP: usize = BODY_LEN - FRAG_HDR_LEN;
pub const TAG_LEN: usize = 16;
pub const MAX_N: usize = 16;
pub const MAX_COMBO_TRIES: usize = 32;
const AD: &[u8] = b"MOSAIC-split-v1";
const _: () = assert!(PAYLOAD_LEN > FRAG_HDR_LEN + TAG_LEN);

pub const fn max_message(k: usize, cap: usize) -> usize {
    k * cap - TAG_LEN
}

// ---------------------------------------------------------------- GF(2^8)
struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_gf() -> Gf {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        let hi = x & 0x80 != 0;
        x ^= (x << 1) ^ if hi { 0x11B } else { 0 };
        x &= 0xFF;
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Gf { exp, log }
}

static GF: Gf = build_gf();

pub fn gmul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
}

pub fn ginv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    Some(GF.exp[255 - GF.log[a as usize] as usize])
}

pub fn gpow(a: u8, e: usize) -> u8 {
    if e == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    GF.exp[(GF.log[a as usize] as usize * e) % 255]
}

fn lincomb(coeffs: &[u8], vecs: &[&[u8]]) -> Vec<u8> {
    let len = vecs.first().map_or(0, |v| v.len());
    let mut acc = vec![0u8; len];
    for (c, v) in coeffs.iter().zip(vecs) {
        if *c == 0 {
            continue;
        }
        for (a, b) in acc.iter_mut().zip(v.iter()) {
            *a ^= gmul(*c, *b);
        }
    }
    acc
}

fn matinv(m: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Error> {
    let n = m.len();
    let mut a: Vec<Vec<u8>> = m
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let mut r = row.clone();
            r.extend((0..n).map(|j| u8::from(i == j)));
            r
        })
        .collect();
    for col in 0..n {
        let piv = (col..n).find(|&r| a[r][col] != 0).ok_or(Error::Split("singular matrix"))?;
        a.swap(col, piv);
        let inv = ginv(a[col][col]).ok_or(Error::Split("singular matrix"))?;
        a[col] = a[col].iter().map(|v| gmul(inv, *v)).collect();
        for r in 0..n {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                let pivot_row = a[col].clone();
                for (v, w) in a[r].iter_mut().zip(pivot_row.iter()) {
                    *v ^= gmul(f, *w);
                }
            }
        }
    }
    Ok(a.into_iter().map(|row| row[n..].to_vec()).collect())
}

// ---------------------------------------------------------------- 조각
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub msg_id: [u8; 16],
    pub idx: u8,
    pub k: u8,
    pub n: u8,
    pub total: u16,
    pub key_share: [u8; 32],
    pub piece: Vec<u8>,
}

impl Fragment {
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(FRAG_HDR_LEN + self.piece.len());
        v.push(MAGIC);
        v.extend_from_slice(&self.msg_id);
        v.extend_from_slice(&[self.idx, self.k, self.n]);
        v.extend_from_slice(&self.total.to_be_bytes());
        v.extend_from_slice(&self.key_share);
        v.extend_from_slice(&(self.piece.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.piece);
        v
    }

    pub fn size(&self) -> usize {
        self.piece.len() + 32
    }
}

pub fn parse(body: &[u8]) -> Option<Fragment> {
    if body.len() < FRAG_HDR_LEN || body[0] != MAGIC {
        return None;
    }
    let (idx, k, n) = (body[17], body[18], body[19]);
    let total = u16::from_be_bytes([body[20], body[21]]);
    let plen = u16::from_be_bytes([body[54], body[55]]) as usize;
    if !(1 <= k && k <= n && (n as usize) <= MAX_N) || idx >= n || plen > FRAG_CAP || FRAG_HDR_LEN + plen > body.len() {
        return None;
    }
    let mut msg_id = [0u8; 16];
    msg_id.copy_from_slice(&body[1..17]);
    let mut key_share = [0u8; 32];
    key_share.copy_from_slice(&body[22..54]);
    Some(Fragment { msg_id, idx, k, n, total, key_share, piece: body[FRAG_HDR_LEN..FRAG_HDR_LEN + plen].to_vec() })
}

pub fn split(msg: &[u8], k: usize, n: usize, cap: usize) -> Result<Vec<Fragment>, Error> {
    if !(1 <= k && k <= n && n <= MAX_N) {
        return Err(Error::Split("need 1 <= k <= n <= 16"));
    }
    if msg.len() > max_message(k, cap.min(FRAG_CAP)) {
        return Err(Error::Split("message too large for k"));
    }
    let key = zeroize::Zeroizing::new(C::rand_bytes::<32>());
    let ct = C::aead_seal(&key, &[0u8; 12], msg, AD);
    let l = ct.len().div_ceil(k);
    let mut padded = ct.clone();
    padded.resize(k * l, 0);
    let rows: Vec<&[u8]> = padded.chunks(l.max(1)).take(k).collect();
    let mut poly: Vec<Vec<u8>> = vec![key.to_vec()];
    for _ in 1..k {
        poly.push(C::rand_vec(32));
    }
    let poly_refs: Vec<&[u8]> = poly.iter().map(|v| v.as_slice()).collect();
    let msg_id = C::rand_bytes::<16>();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let x = (i + 1) as u8;
        let coeffs: Vec<u8> = (0..k).map(|j| gpow(x, j)).collect();
        let ks = lincomb(&coeffs, &poly_refs);
        let mut key_share = [0u8; 32];
        key_share.copy_from_slice(&ks);
        out.push(Fragment {
            msg_id,
            idx: i as u8,
            k: k as u8,
            n: n as u8,
            total: ct.len() as u16,
            key_share,
            piece: lincomb(&coeffs, &rows),
        });
    }
    Ok(out)
}

pub fn combine(frags: &[&Fragment]) -> Result<Vec<u8>, Error> {
    let first = frags.first().ok_or(Error::Split("no fragments"))?;
    let k = first.k as usize;
    let idxs: BTreeSet<u8> = frags.iter().map(|f| f.idx).collect();
    if frags.len() != k || idxs.len() != k {
        return Err(Error::Split("need k distinct fragments"));
    }
    let plen = first.piece.len();
    if frags.iter().any(|f| f.piece.len() != plen) {
        return Err(Error::Split("inconsistent piece lengths"));
    }
    let v: Vec<Vec<u8>> = frags.iter().map(|f| (0..k).map(|j| gpow(f.idx + 1, j)).collect()).collect();
    let inv = matinv(&v)?;
    let shares: Vec<&[u8]> = frags.iter().map(|f| f.key_share.as_slice()).collect();
    let key_v = lincomb(&inv[0], &shares);
    let key: [u8; 32] = key_v.as_slice().try_into().map_err(|_| Error::Split("key"))?;
    let pieces: Vec<&[u8]> = frags.iter().map(|f| f.piece.as_slice()).collect();
    let mut ct = Vec::with_capacity(k * plen);
    for row in inv.iter().take(k) {
        ct.extend_from_slice(&lincomb(row, &pieces));
    }
    let total = first.total as usize;
    if total > ct.len() {
        return Err(Error::Split("bad total"));
    }
    ct.truncate(total);
    C::aead_open(&key, &[0u8; 12], &ct, AD).map_err(|_| Error::Split("fragment authentication failed"))
}

// ---------------------------------------------------------------- 재조립기 (모든 상한은 fail-closed)
struct Pending {
    frags: HashMap<u8, Fragment>,
    t: Instant,
    tried: usize,
    tried_set: BTreeSet<Vec<u8>>,
}

pub struct Reassembler {
    ttl: Duration,
    max_pending: usize,
    max_bytes: usize,
    max_done: usize,
    pending: HashMap<[u8; 16], Pending>,
    done: HashMap<[u8; 16], Instant>,
    bytes: usize,
    pub rejected: u64,
    pub bad: u64,
    pub messages: u64,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(Duration::from_secs(180), 20_000, 64 * 1024 * 1024, 200_000)
    }
}

fn combos(items: &[u8], k: usize, out: &mut Vec<Vec<u8>>, cur: &mut Vec<u8>, start: usize, limit: usize) {
    if out.len() >= limit {
        return;
    }
    if cur.len() == k {
        out.push(cur.clone());
        return;
    }
    for i in start..items.len() {
        cur.push(items[i]);
        combos(items, k, out, cur, i + 1, limit);
        cur.pop();
        if out.len() >= limit {
            return;
        }
    }
}

impl Reassembler {
    pub fn new(ttl: Duration, max_pending: usize, max_bytes: usize, max_done: usize) -> Self {
        Self {
            ttl,
            max_pending,
            max_bytes,
            max_done,
            pending: HashMap::new(),
            done: HashMap::new(),
            bytes: 0,
            rejected: 0,
            bad: 0,
            messages: 0,
        }
    }

    /// 완료 기록 수 (재전송 방지용, 상한 max_done)
    pub fn done_len(&self) -> usize {
        self.done.len()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    fn full(&self, extra: usize) -> bool {
        self.pending.len() >= self.max_pending || self.bytes + extra > self.max_bytes
    }

    fn drop_msg(&mut self, id: &[u8; 16]) {
        if let Some(p) = self.pending.remove(id) {
            self.bytes -= p.frags.values().map(Fragment::size).sum::<usize>();
        }
    }

    pub fn gc(&mut self, force: bool) {
        let ttl = if force { self.ttl / 4 } else { self.ttl };
        let old: Vec<[u8; 16]> = self.pending.iter().filter(|(_, p)| p.t.elapsed() >= ttl).map(|(k, _)| *k).collect();
        for id in old {
            self.drop_msg(&id);
        }
        let ttl2 = self.ttl * 2;
        self.done.retain(|_, t| t.elapsed() < ttl2);
    }

    pub fn add(&mut self, f: Fragment) -> Option<Vec<u8>> {
        if self.done.contains_key(&f.msg_id) {
            return None;
        }
        let size = f.size();
        if !self.pending.contains_key(&f.msg_id) {
            // 완료 기록은 재전송 방지에 쓰이므로 오래되기 전에는 지우지 않는다. 대신 상한이 차면 새 메시지를 받지 않는다
            // (fail-closed). 진행 중인 메시지도 끝나면 완료 기록이 되므로 둘을 합쳐 센다: done은 max_done을 넘지 않는다.
            if self.done.len() + self.pending.len() >= self.max_done {
                self.gc(false);
                if self.done.len() + self.pending.len() >= self.max_done {
                    self.rejected += 1;
                    return None;
                }
            }
            if self.full(size) {
                self.gc(true);
                if self.full(size) {
                    self.rejected += 1;
                    return None;
                }
            }
            self.pending.insert(
                f.msg_id,
                Pending { frags: HashMap::new(), t: Instant::now(), tried: 0, tried_set: BTreeSet::new() },
            );
        } else if self.bytes + size > self.max_bytes {
            self.rejected += 1;
            return None;
        }
        let id = f.msg_id;
        let (k, consistent, dup) = {
            let p = self.pending.get(&id)?;
            let consistent = p.frags.values().next().is_none_or(|x| (x.k, x.n, x.total) == (f.k, f.n, f.total));
            (f.k as usize, consistent, p.frags.contains_key(&f.idx))
        };
        if !consistent {
            self.bad += 1;
            return None;
        }
        if dup {
            return None;
        }
        self.bytes += size;
        let p = self.pending.get_mut(&id)?;
        p.frags.insert(f.idx, f);
        if p.frags.len() < k {
            return None;
        }
        let mut idxs: Vec<u8> = p.frags.keys().copied().collect();
        idxs.sort_unstable();
        let mut all = Vec::new();
        combos(&idxs, k, &mut all, &mut Vec::new(), 0, MAX_COMBO_TRIES * 4);
        for combo in all {
            let p = self.pending.get_mut(&id)?;
            if p.tried_set.contains(&combo) {
                continue;
            }
            if p.tried >= MAX_COMBO_TRIES {
                self.drop_msg(&id);
                self.done.insert(id, Instant::now());
                self.bad += 1;
                return None;
            }
            p.tried += 1;
            p.tried_set.insert(combo.clone());
            let sel: Vec<&Fragment> = combo.iter().filter_map(|i| p.frags.get(i)).collect();
            match combine(&sel) {
                Ok(msg) => {
                    self.drop_msg(&id);
                    self.done.insert(id, Instant::now());
                    self.messages += 1;
                    return Some(msg);
                }
                Err(_) => self.bad += 1,
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_k_of_n() {
        for (k, n) in [(1, 1), (2, 3), (3, 5), (5, 9)] {
            let m = C::rand_vec(1000);
            let fr = split(&m, k, n, FRAG_CAP).unwrap();
            for f in &fr {
                assert_eq!(parse(&f.pack()).unwrap(), *f);
            }
            let sel: Vec<&Fragment> = fr.iter().rev().take(k).collect();
            assert_eq!(combine(&sel).unwrap(), m);
        }
    }

    #[test]
    fn reassembler_limits_and_tamper() {
        let mut r = Reassembler::new(Duration::from_secs(180), 50, 1 << 30, 1000);
        for _ in 0..500 {
            r.add(split(b"xx", 3, 4, FRAG_CAP).unwrap().remove(0));
        }
        assert!(r.pending_len() <= 50 && r.rejected >= 450);
        let mut r = Reassembler::default();
        let m = C::rand_vec(3000);
        let mut fr = split(&m, 2, 4, FRAG_CAP).unwrap();
        fr[0].piece[0] ^= 1;
        assert!(r.add(fr[0].clone()).is_none());
        assert!(r.add(fr[1].clone()).is_none());
        assert_eq!(r.add(fr[2].clone()).unwrap(), m);
    }

    /// 위조 조각으로 k-조합 시도를 폭발시킬 수 없다 (C(16,8) = 12870). 포기한 메시지는 다시 시도하지 않는다.
    #[test]
    fn combination_explosion_capped() {
        let mut r = Reassembler::default();
        let mut frags = split(&[b'm'; 500], 8, 16, FRAG_CAP).unwrap();
        for f in &mut frags {
            f.piece = vec![0; f.piece.len()];
        }
        let t0 = std::time::Instant::now();
        for f in &frags {
            assert!(r.add(f.clone()).is_none());
        }
        assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}", t0.elapsed());
        assert_eq!(r.pending_len(), 0, "abandoned message is not kept pending");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod done_limit_tests {
    use super::*;

    /// Review: `max_done` is a real limit. Completed-message ids are kept for replay protection until they expire,
    /// so at the limit new messages are refused instead of old records being dropped.
    #[test]
    fn completed_ids_are_capped_fail_closed() {
        let mut r = Reassembler::new(Duration::from_secs(180), 100, 1 << 24, 10);
        let mut first = None;
        for i in 0..10u8 {
            let frags = split(&[i; 100], 1, 2, FRAG_CAP).unwrap();
            first.get_or_insert_with(|| frags[1].clone());
            assert!(r.add(frags[0].clone()).is_some());
        }
        assert_eq!(r.done_len(), 10);
        let more = split(b"one too many", 1, 1, FRAG_CAP).unwrap();
        assert!(r.add(more[0].clone()).is_none(), "full: a new message is refused");
        assert_eq!(r.done_len(), 10, "and the table doesn't grow");
        assert!(r.add(first.unwrap()).is_none(), "replays of completed messages are still blocked");
    }
}
