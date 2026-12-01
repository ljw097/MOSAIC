//! 패킷 포맷 v2: 하이브리드 포스트-양자 Sphinx (홉별 X25519 + ML-KEM-768). 형식은 참조 벡터(`tests/reference_vectors.rs`)로 고정한다.

use zeroize::Zeroizing;

use crate::crypto::{self as C, DecapKey, MLKEM_CT_LEN, MLKEM_PK_LEN};
use crate::Error;

/// 홉별 공유 비밀 (SURB 응답 복호와 테스트에 쓰인다). drop 시 소거된다.
pub type HopSecrets = Vec<Zeroizing<Vec<u8>>>;

pub const VERSION: u8 = 2;
pub const MAX_HOPS: usize = 4;
pub const ROUTING_LEN: usize = 32;
pub const GAMMA_LEN: usize = 32;
pub const KEM_LEN: usize = 32 + MLKEM_CT_LEN; // 1120
pub const HOP_LEN: usize = ROUTING_LEN + GAMMA_LEN + KEM_LEN; // 1184
pub const BETA_LEN: usize = MAX_HOPS * HOP_LEN; // 4736
pub const HEADER_LEN: usize = KEM_LEN + BETA_LEN + GAMMA_LEN; // 5888
pub const PAYLOAD_LEN: usize = 8192;
pub const PACKET_LEN: usize = HEADER_LEN + PAYLOAD_LEN; // 14080
pub const BUNDLE_LEN: usize = 32 + MLKEM_PK_LEN; // 1216
pub const ID_LEN: usize = 16;
pub const INTEGRITY_LEN: usize = 16;
pub const BODY_MAX: usize = PAYLOAD_LEN - INTEGRITY_LEN;

pub const RELAY: u8 = 0x01;
pub const DELIVER_EXIT: u8 = 0x02;
pub const DELIVER_MAILBOX: u8 = 0x03;
pub const FINAL_DROP: u8 = 0x04;
pub const DELIVER_ENDPOINT: u8 = 0x05;

pub const SURB_ID_LEN: usize = 8;
pub const SURB_LEN: usize = ID_LEN + HEADER_LEN + 32;

/// 노드의 한 epoch 패킷 키.
pub struct HopKey {
    x_sk: Zeroizing<[u8; 32]>,
    kem: DecapKey,
    pub public: Vec<u8>, // BUNDLE_LEN
}

impl HopKey {
    pub fn generate() -> Self {
        let (x_sk, x_pk) = C::x25519_keygen();
        let (_seed, kem) = C::mlkem_keygen();
        let mut public = x_pk.to_vec();
        public.extend_from_slice(&C::mlkem_public(&kem));
        Self { x_sk, kem, public }
    }

    pub fn from_parts(x_sk: [u8; 32], kem_seed: &[u8]) -> Result<Self, Error> {
        let kem = C::mlkem_from_seed(kem_seed)?;
        let mut public = C::x25519_pub(&x_sk).to_vec();
        public.extend_from_slice(&C::mlkem_public(&kem));
        Ok(Self { x_sk: Zeroizing::new(x_sk), kem, public })
    }
}

#[derive(Clone, Debug)]
pub struct Hop {
    pub node_id: [u8; 16],
    pub bundle: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routing {
    pub flag: u8,
    pub delay_ms: u32,
    pub target: [u8; 16],
    pub extra: [u8; 11],
}

impl Routing {
    pub fn new(flag: u8, delay_ms: u32, target: &[u8], extra: &[u8]) -> Self {
        let mut t = [0u8; 16];
        let mut e = [0u8; 11];
        let tl = target.len().min(16);
        t[..tl].copy_from_slice(&target[..tl]);
        let el = extra.len().min(11);
        e[..el].copy_from_slice(&extra[..el]);
        Self { flag, delay_ms, target: t, extra: e }
    }

    pub fn pack(&self) -> [u8; ROUTING_LEN] {
        let mut b = [0u8; ROUTING_LEN];
        b[0] = self.flag;
        b[1..5].copy_from_slice(&self.delay_ms.to_be_bytes());
        b[5..21].copy_from_slice(&self.target);
        b[21..32].copy_from_slice(&self.extra);
        b
    }

    pub fn unpack(b: &[u8; ROUTING_LEN]) -> Self {
        let mut target = [0u8; 16];
        target.copy_from_slice(&b[5..21]);
        let mut extra = [0u8; 11];
        extra.copy_from_slice(&b[21..32]);
        Self { flag: b[0], delay_ms: u32::from_be_bytes([b[1], b[2], b[3], b[4]]), target, extra }
    }
}

struct Keys {
    rho: Zeroizing<[u8; 32]>,
    mu: Zeroizing<[u8; 32]>,
    pi: Zeroizing<[u8; 32]>,
    /// 재전송 태그도 홉 비밀값에서 파생되므로 다른 파생값처럼 지운다 (MOS-03)
    tag: Zeroizing<[u8; 32]>,
}

fn keys(s: &[u8]) -> Keys {
    Keys {
        rho: Zeroizing::new(C::kdf(s, b"rho")),
        mu: Zeroizing::new(C::kdf(s, b"mu")),
        pi: Zeroizing::new(C::kdf(s, b"pi")),
        tag: Zeroizing::new(C::kdf(s, b"replay")),
    }
}

fn combine(dh: &[u8], ss: &[u8], e_pk: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(dh);
    ikm.extend_from_slice(ss);
    let mut info = b"MOSAIC sphinx v2".to_vec();
    info.extend_from_slice(e_pk);
    info.extend_from_slice(&C::h(&[ct], 32));
    C::hkdf_sha256(&ikm, &info, 32)
}

/// 송신자: 홉 하나의 (KEM 재료 E = e ‖ ct, 홉 비밀).
fn encap(bundle: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    if bundle.len() != BUNDLE_LEN {
        return Err(Error::Sphinx("bad node key bundle"));
    }
    let x_pk: [u8; 32] = bundle[..32].try_into().map_err(|_| Error::Sphinx("bundle"))?;
    let (e_sk, e_pk) = C::x25519_keygen();
    let dh = Zeroizing::new(C::x25519(&e_sk, &x_pk).map_err(|_| Error::Sphinx("bad node key"))?);
    let (ss, ct) = C::mlkem_encaps(&bundle[32..]).map_err(|_| Error::Sphinx("bad node key"))?;
    let s = combine(&*dh, &*ss, &e_pk, &ct);
    let mut e = e_pk.to_vec();
    e.extend_from_slice(&ct);
    Ok((e, s))
}

fn decap(key: &HopKey, e: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if e.len() != KEM_LEN {
        return Err(Error::Sphinx("bad KEM material"));
    }
    let e_pk: [u8; 32] = e[..32].try_into().map_err(|_| Error::Sphinx("e"))?;
    let ct = &e[32..];
    let dh = Zeroizing::new(C::x25519(&key.x_sk, &e_pk).map_err(|_| Error::Sphinx("bad KEM material"))?);
    let ss = C::mlkem_decaps(&key.kem, ct).map_err(|_| Error::Sphinx("bad KEM material"))?;
    Ok(combine(&*dh, &*ss, &e_pk, ct))
}

/// routes[i] = hops[i]가 처리 후 따를 지시. 반환: (헤더, 홉별 비밀).
pub fn create_header(hops: &[Hop], routes: &[Routing]) -> Result<(Vec<u8>, HopSecrets), Error> {
    let n = hops.len();
    if n == 0 || n > MAX_HOPS || routes.len() != n {
        return Err(Error::Sphinx("bad path length"));
    }
    let mut es = Vec::with_capacity(n);
    let mut secrets = Vec::with_capacity(n);
    for hop in hops {
        let (e, s) = encap(&hop.bundle)?;
        es.push(e);
        secrets.push(s);
    }
    let ks: Vec<Keys> = secrets.iter().map(|s| keys(s)).collect();
    let streams: Vec<Vec<u8>> = ks.iter().map(|k| C::stream(&k.rho, BETA_LEN + HOP_LEN)).collect();

    // 필러
    let mut phi: Vec<u8> = Vec::new();
    for st in streams.iter().take(n - 1) {
        let mut next = phi.clone();
        next.extend_from_slice(&[0u8; HOP_LEN]);
        let start = BETA_LEN + HOP_LEN - next.len();
        C::xor_into(&mut next, &st[start..]);
        phi = next;
    }
    let pad_len = BETA_LEN - HOP_LEN * (n - 1) - ROUTING_LEN;
    let mut beta = routes[n - 1].pack().to_vec();
    beta.extend_from_slice(&C::rand_vec(pad_len));
    C::xor_into(&mut beta, &streams[n - 1]);
    beta.extend_from_slice(&phi);
    let mut gamma = C::mac(&*ks[n - 1].mu, &beta);
    for i in (0..n - 1).rev() {
        let mut plain = Vec::with_capacity(BETA_LEN);
        plain.extend_from_slice(&routes[i].pack());
        plain.extend_from_slice(&gamma);
        plain.extend_from_slice(&es[i + 1]);
        plain.extend_from_slice(&beta[..BETA_LEN - HOP_LEN]);
        C::xor_into(&mut plain, &streams[i]);
        beta = plain;
        gamma = C::mac(&*ks[i].mu, &beta);
    }
    let mut header = es.swap_remove(0);
    header.extend_from_slice(&beta);
    header.extend_from_slice(&gamma);
    debug_assert_eq!(header.len(), HEADER_LEN);
    Ok((header, secrets))
}

pub fn wrap_payload(secrets: &[Zeroizing<Vec<u8>>], body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() > BODY_MAX {
        return Err(Error::Sphinx("payload too large"));
    }
    let mut p = vec![0u8; PAYLOAD_LEN];
    p[INTEGRITY_LEN..INTEGRITY_LEN + body.len()].copy_from_slice(body);
    for s in secrets.iter().rev() {
        C::Lioness::new(&*keys(s).pi).encrypt(&mut p);
    }
    Ok(p)
}

pub fn create_packet(hops: &[Hop], routes: &[Routing], body: &[u8]) -> Result<(Vec<u8>, HopSecrets), Error> {
    let (mut header, secrets) = create_header(hops, routes)?;
    header.extend_from_slice(&wrap_payload(&secrets, body)?);
    Ok((header, secrets))
}

pub struct Processed {
    pub routing: Routing,
    pub packet: Option<Vec<u8>>,
    pub payload: Vec<u8>,
    /// 재전송 캐시 키. 캐시는 앞 16바이트만 보관한다.
    pub tag: Zeroizing<[u8; 32]>,
}

pub fn process_packet(key: &HopKey, packet: &[u8]) -> Result<Processed, Error> {
    if packet.len() != PACKET_LEN {
        return Err(Error::Sphinx("bad packet length"));
    }
    let e = &packet[..KEM_LEN];
    let beta = &packet[KEM_LEN..KEM_LEN + BETA_LEN];
    let gamma = &packet[KEM_LEN + BETA_LEN..HEADER_LEN];
    let s = decap(key, e)?;
    let k = keys(&s);
    if !C::ct_eq(&C::mac(&*k.mu, beta), gamma) {
        return Err(Error::Sphinx("header MAC mismatch"));
    }
    let mut b = beta.to_vec();
    b.extend_from_slice(&[0u8; HOP_LEN]);
    C::stream_xor_in_place(&k.rho, &mut b);
    let mut r = [0u8; ROUTING_LEN];
    r.copy_from_slice(&b[..ROUTING_LEN]);
    let routing = Routing::unpack(&r);
    let mut payload = packet[HEADER_LEN..].to_vec();
    C::Lioness::new(&*k.pi).decrypt(&mut payload);
    let next = if routing.flag == RELAY {
        let mut out = Vec::with_capacity(PACKET_LEN);
        out.extend_from_slice(&b[ROUTING_LEN + GAMMA_LEN..HOP_LEN]); // E'
        out.extend_from_slice(&b[HOP_LEN..]); // beta'
        out.extend_from_slice(&b[ROUTING_LEN..ROUTING_LEN + GAMMA_LEN]); // gamma'
        out.extend_from_slice(&payload);
        Some(out)
    } else {
        None
    };
    Ok(Processed { routing, packet: next, payload, tag: k.tag })
}

pub fn check_integrity(payload: &[u8]) -> Result<&[u8], Error> {
    if payload.len() < INTEGRITY_LEN || payload[..INTEGRITY_LEN].iter().any(|b| *b != 0) {
        return Err(Error::Sphinx("payload integrity failure (tagging?)"));
    }
    Ok(&payload[INTEGRITY_LEN..])
}

// ---------------------------------------------------------------- SURB
/// 응답용 단일 사용 경로. `k0`는 응답 페이로드를 감싸는 일회용 키라서, 놓을 때(복제본 포함) 메모리에서 지운다.
/// 설계상 SURB를 받은 쪽(출구·서비스)도 이 키를 알므로 기밀은 아니지만, 쓴 뒤 메모리에 남길 이유도 없다.
#[derive(Clone)]
pub struct Surb {
    pub first_hop: [u8; 16],
    pub header: Vec<u8>,
    pub k0: Zeroizing<[u8; 32]>,
}

impl Surb {
    /// 직렬화. 결과에 `k0`가 들어 있으므로 놓을 때 지워지는 버퍼로 돌려준다.
    pub fn pack(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(SURB_LEN));
        v.extend_from_slice(&self.first_hop);
        v.extend_from_slice(&self.header);
        v.extend_from_slice(&*self.k0);
        v
    }

    pub fn unpack(b: &[u8]) -> Result<Self, Error> {
        if b.len() < SURB_LEN {
            return Err(Error::Sphinx("short SURB"));
        }
        let mut first_hop = [0u8; 16];
        first_hop.copy_from_slice(&b[..ID_LEN]);
        let mut k0 = Zeroizing::new([0u8; 32]);
        k0.copy_from_slice(&b[ID_LEN + HEADER_LEN..SURB_LEN]);
        Ok(Self { first_hop, header: b[ID_LEN..ID_LEN + HEADER_LEN].to_vec(), k0 })
    }
}

pub struct SurbKeys {
    pub k0: Zeroizing<[u8; 32]>,
    pub secrets: Vec<Zeroizing<Vec<u8>>>,
}

pub fn create_surb(hops: &[Hop], routes: &[Routing]) -> Result<(Surb, SurbKeys), Error> {
    let (header, secrets) = create_header(hops, routes)?;
    let k0 = Zeroizing::new(C::rand_bytes::<32>());
    Ok((Surb { first_hop: hops[0].node_id, header, k0: k0.clone() }, SurbKeys { k0, secrets }))
}

pub fn use_surb(surb: &Surb, body: &[u8]) -> Result<([u8; 16], Vec<u8>), Error> {
    if body.len() > BODY_MAX {
        return Err(Error::Sphinx("payload too large"));
    }
    let mut p = vec![0u8; PAYLOAD_LEN];
    p[INTEGRITY_LEN..INTEGRITY_LEN + body.len()].copy_from_slice(body);
    C::Lioness::new(&*surb.k0).encrypt(&mut p);
    let mut pkt = surb.header.clone();
    pkt.extend_from_slice(&p);
    Ok((surb.first_hop, pkt))
}

pub fn open_surb_reply(keys_: &SurbKeys, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() != PAYLOAD_LEN {
        return Err(Error::Sphinx("bad reply length"));
    }
    let mut p = payload.to_vec();
    for s in keys_.secrets.iter().rev() {
        C::Lioness::new(&*keys(s).pi).encrypt(&mut p);
    }
    C::Lioness::new(&*keys_.k0).decrypt(&mut p);
    Ok(check_integrity(&p)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(n: usize) -> (Vec<HopKey>, Vec<Hop>, Vec<Routing>) {
        let keys: Vec<HopKey> = (0..n).map(|_| HopKey::generate()).collect();
        let hops: Vec<Hop> = keys.iter().map(|k| Hop { node_id: C::rand_bytes(), bundle: k.public.clone() }).collect();
        let mut routes: Vec<Routing> =
            (0..n - 1).map(|i| Routing::new(RELAY, i as u32, &hops[i + 1].node_id, b"")).collect();
        routes.push(Routing::new(DELIVER_EXIT, 0, b"dest", b"fin"));
        (keys, hops, routes)
    }

    #[test]
    fn forward_and_surb_all_lengths() {
        for n in 1..=MAX_HOPS {
            let (keys, hops, routes) = path(n);
            let (mut pkt, _) = create_packet(&hops, &routes, b"hello").unwrap();
            assert_eq!(pkt.len(), PACKET_LEN);
            let mut last = None;
            for (i, k) in keys.iter().enumerate() {
                let p = process_packet(k, &pkt).unwrap();
                assert_eq!(p.routing, routes[i]);
                if let Some(next) = p.packet.clone() {
                    assert_ne!(next[..KEM_LEN], pkt[..KEM_LEN]);
                    pkt = next;
                }
                last = Some(p);
            }
            let body = check_integrity(&last.unwrap().payload).unwrap().to_vec();
            assert_eq!(&body[..5], b"hello");

            let (surb, sk) = create_surb(&hops, &routes).unwrap();
            let surb = Surb::unpack(&surb.pack()).unwrap();
            let (_, mut pkt) = use_surb(&surb, b"reply").unwrap();
            let mut payload = vec![];
            for k in &keys {
                let p = process_packet(k, &pkt).unwrap();
                payload = p.payload.clone();
                if let Some(n) = p.packet {
                    pkt = n;
                }
            }
            assert_eq!(&open_surb_reply(&sk, &payload).unwrap()[..5], b"reply");
        }
    }

    #[test]
    fn tamper_and_wrong_key_rejected() {
        let (keys, hops, routes) = path(3);
        let (pkt, _) = create_packet(&hops, &routes, b"x").unwrap();
        let mut bad = pkt.clone();
        bad[KEM_LEN + 10] ^= 1;
        assert!(process_packet(&keys[0], &bad).is_err());
        assert!(process_packet(&HopKey::generate(), &pkt).is_err());
        assert!(process_packet(&keys[0], &pkt[..100]).is_err());
    }
}
