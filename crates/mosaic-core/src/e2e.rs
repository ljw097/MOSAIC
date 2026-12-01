//! 종단 간 암호 + 하이브리드 래칫 (클라이언트 ↔ .mosaic 서비스 / 다중 입구 엔드포인트). 형식은 참조 벡터(`tests/reference_vectors.rs`)로 고정한다.

use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::crypto::{self as C, DecapKey, MLKEM_CT_LEN, MLKEM_PK_LEN};
use crate::Error;

/// (송신 키, 수신 키)
type KeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

pub const T_INIT: u8 = 0xE1;
pub const T_UP: u8 = 0xE2;
pub const T_DOWN: u8 = 0xE3;
pub const T_DOWN_R: u8 = 0xE4;
pub const T_UP2: u8 = 0xE5;
pub const T_DOWN2: u8 = 0xE6;
pub const INIT_MAX_AGE: u64 = 600;
pub const HDR_LEN: usize = 29; // type(1) conn(16) nonce(12)
pub const OVERHEAD: usize = HDR_LEN + 16;
pub const INIT_EXTRA: usize = 32 + MLKEM_CT_LEN;
pub const INIT_OVERHEAD: usize = OVERHEAD + INIT_EXTRA + 8 + MLKEM_PK_LEN;
pub const RATCHET_EXTRA: usize = 32 + MLKEM_CT_LEN;
/// 첫 UP2 뒤에도 늦게 도착한 UP(래칫 전에 봉인됨)를 받는 시간. 믹스넷은 메시지 순서를 바꾸므로, 래칫 전에 보낸 UP가
/// 뒤에 보낸 UP2보다 늦게 올 수 있다. 전에는 이를 영원히 거부해 스트림이 멈췄다.
pub const UP_GRACE: std::time::Duration = std::time::Duration::from_secs(120);
/// 그 시간 안에 받는 늦은 UP 수의 상한
pub const UP_GRACE_MAX: u32 = 64;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn service_address(identity_pk: &[u8]) -> String {
    let h = C::h(&[b"mosaic-service", identity_pk], 20);
    base32::encode(base32::Alphabet::Rfc4648 { padding: true }, &h).to_lowercase() + ".mosaic"
}

fn keys(
    ss1: &[u8],
    ss2: &[u8],
    conn: &[u8],
    e_pk: &[u8],
    ct: &[u8],
    svc_pk: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new(ss1.to_vec());
    ikm.extend_from_slice(ss2);
    let mut info = b"MOSAIC e2e v1".to_vec();
    info.extend_from_slice(conn);
    info.extend_from_slice(e_pk);
    info.extend_from_slice(&C::h(&[ct], 32));
    info.extend_from_slice(svc_pk);
    split64(&C::hkdf_sha256(&ikm, &info, 64))
}

#[allow(clippy::too_many_arguments)]
fn ratchet_keys(
    dh: &[u8],
    ss: &[u8],
    conn: &[u8],
    e_c: &[u8],
    e_s: &[u8],
    ct2: &[u8],
    k_up: &[u8],
    k_down: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new(dh.to_vec());
    ikm.extend_from_slice(ss);
    let mut info = b"MOSAIC e2e ratchet v1".to_vec();
    for p in [conn, e_c, e_s] {
        info.extend_from_slice(p);
    }
    info.extend_from_slice(&C::h(&[ct2], 32));
    info.extend_from_slice(k_up);
    info.extend_from_slice(k_down);
    split64(&C::hkdf_sha256(&ikm, &info, 64))
}

fn split64(okm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..64]);
    (a, b)
}

fn seal(key: &[u8; 32], t: u8, conn: &[u8; 16], pt: &[u8], extra: &[u8]) -> Vec<u8> {
    let nonce = C::rand_bytes::<12>();
    let mut hdr = vec![t];
    hdr.extend_from_slice(conn);
    let ad = hdr.clone(); // type ‖ conn
    hdr.extend_from_slice(&nonce);
    hdr.extend_from_slice(extra);
    hdr.extend_from_slice(&C::aead_seal(key, &nonce, pt, &ad));
    hdr
}

fn open(key: &[u8; 32], msg: &[u8], extra_len: usize) -> Result<Vec<u8>, Error> {
    if msg.len() < HDR_LEN + extra_len + 16 {
        return Err(Error::E2e("short message"));
    }
    let nonce: [u8; 12] = msg[17..29].try_into().map_err(|_| Error::E2e("nonce"))?;
    C::aead_open(key, &nonce, &msg[HDR_LEN + extra_len..], &msg[..17])
        .map_err(|_| Error::E2e("e2e authentication failed"))
}

pub fn peek(msg: &[u8]) -> Option<(u8, [u8; 16])> {
    if msg.len() < HDR_LEN || !(T_INIT..=T_DOWN2).contains(&msg[0]) {
        return None;
    }
    let mut c = [0u8; 16];
    c.copy_from_slice(&msg[1..17]);
    Some((msg[0], c))
}

pub struct ClientSession {
    pub conn: [u8; 16],
    e_sk: Option<Zeroizing<[u8; 32]>>,
    e_pk: [u8; 32],
    ct: Vec<u8>,
    k_up: Zeroizing<[u8; 32]>,
    k_down: Zeroizing<[u8; 32]>,
    ek: Option<DecapKey>,
    ek_pk: Vec<u8>,
    k2: Option<KeyPair>,
    sent_init: bool,
}

impl ClientSession {
    pub fn new(conn: [u8; 16], svc_x25519: &[u8; 32], svc_mlkem: &[u8]) -> Result<Self, Error> {
        let (e_sk, e_pk) = C::x25519_keygen();
        let (ss2, ct) = C::mlkem_encaps(svc_mlkem)?;
        let ss1 = Zeroizing::new(C::x25519(&e_sk, svc_x25519)?);
        let (k_up, k_down) = keys(&*ss1, &*ss2, &conn, &e_pk, &ct, svc_x25519);
        let (_seed, ek) = C::mlkem_keygen();
        let ek_pk = C::mlkem_public(&ek);
        Ok(Self { conn, e_sk: Some(e_sk), e_pk, ct, k_up, k_down, ek: Some(ek), ek_pk, k2: None, sent_init: false })
    }

    pub fn ratcheted(&self) -> bool {
        self.k2.is_some()
    }

    pub fn seal(&mut self, cell: &[u8]) -> Vec<u8> {
        if !self.sent_init {
            self.sent_init = true;
            let mut pt = now().to_be_bytes().to_vec();
            pt.extend_from_slice(&self.ek_pk);
            pt.extend_from_slice(cell);
            let mut extra = self.e_pk.to_vec();
            extra.extend_from_slice(&self.ct);
            return seal(&self.k_up, T_INIT, &self.conn, &pt, &extra);
        }
        match &self.k2 {
            Some((up, _)) => seal(up, T_UP2, &self.conn, cell, &[]),
            None => seal(&self.k_up, T_UP, &self.conn, cell, &[]),
        }
    }

    pub fn open(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let (t, conn) = peek(msg).ok_or(Error::E2e("unexpected e2e message"))?;
        if conn != self.conn {
            return Err(Error::E2e("unexpected e2e message"));
        }
        match t {
            T_DOWN_R => {
                if let Some((_, down)) = &self.k2 {
                    return open(down, msg, RATCHET_EXTRA);
                }
                if msg.len() < HDR_LEN + RATCHET_EXTRA {
                    return Err(Error::E2e("short ratchet"));
                }
                let e_s: [u8; 32] = msg[HDR_LEN..HDR_LEN + 32].try_into().map_err(|_| Error::E2e("e_s"))?;
                let ct2 = &msg[HDR_LEN + 32..HDR_LEN + RATCHET_EXTRA];
                let (Some(e_sk), Some(ek)) = (&self.e_sk, &self.ek) else { return Err(Error::E2e("bad ratchet")) };
                let dh = Zeroizing::new(C::x25519(e_sk, &e_s).map_err(|_| Error::E2e("bad ratchet"))?);
                let ss = C::mlkem_decaps(ek, ct2).map_err(|_| Error::E2e("bad ratchet"))?;
                let (u, d) = ratchet_keys(&*dh, &*ss, &self.conn, &self.e_pk, &e_s, ct2, &*self.k_up, &*self.k_down);
                let pt = open(&d, msg, RATCHET_EXTRA)?; // 인증 성공 뒤에만 래칫 확정
                self.k2 = Some((u, d));
                self.e_sk = None; // 일회용 비밀키 삭제 (zeroize on drop)
                self.ek = None;
                Ok(pt)
            }
            T_DOWN2 => match &self.k2 {
                Some((_, d)) => open(d, msg, 0),
                None => Err(Error::E2ePending),
            },
            T_DOWN if self.k2.is_none() => open(&self.k_down, msg, 0),
            _ => Err(Error::E2e("unexpected e2e message")),
        }
    }
}

pub struct ServerSession {
    pub conn: [u8; 16],
    k_up: Zeroizing<[u8; 32]>,
    k2_up: Zeroizing<[u8; 32]>,
    k2_down: Zeroizing<[u8; 32]>,
    ratchet_hdr: Vec<u8>,
    sent_ratchet: bool,
    /// 클라이언트의 첫 UP2를 받은 시각
    client_ratcheted: Option<std::time::Instant>,
    late_up: u32,
}

impl ServerSession {
    /// INIT 수락 → (세션, 첫 셀 평문)
    pub fn accept(msg: &[u8], x25519_sk: &[u8; 32], kem: &DecapKey) -> Result<(Self, Vec<u8>), Error> {
        let (t, conn) = peek(msg).ok_or(Error::E2e("not an INIT"))?;
        if t != T_INIT || msg.len() < HDR_LEN + INIT_EXTRA + 16 {
            return Err(Error::E2e("not an INIT"));
        }
        let e_pk: [u8; 32] = msg[HDR_LEN..HDR_LEN + 32].try_into().map_err(|_| Error::E2e("e"))?;
        let ct = &msg[HDR_LEN + 32..HDR_LEN + INIT_EXTRA];
        let ss1 = Zeroizing::new(C::x25519(x25519_sk, &e_pk).map_err(|_| Error::E2e("bad INIT"))?);
        let ss2 = C::mlkem_decaps(kem, ct).map_err(|_| Error::E2e("bad INIT"))?;
        let (k_up, k_down) = keys(&*ss1, &*ss2, &conn, &e_pk, ct, &C::x25519_pub(x25519_sk));
        let pt = open(&k_up, msg, INIT_EXTRA)?;
        if pt.len() < 8 + MLKEM_PK_LEN {
            return Err(Error::E2e("short INIT"));
        }
        let ts = u64::from_be_bytes(pt[..8].try_into().map_err(|_| Error::E2e("ts"))?);
        if now().abs_diff(ts) > INIT_MAX_AGE {
            return Err(Error::E2e("stale INIT (replay?)"));
        }
        let ek_c = &pt[8..8 + MLKEM_PK_LEN];
        let (es_sk, es_pk) = C::x25519_keygen();
        let dh = Zeroizing::new(C::x25519(&es_sk, &e_pk).map_err(|_| Error::E2e("bad ratchet key"))?);
        let (ss_kem, ct2) = C::mlkem_encaps(ek_c).map_err(|_| Error::E2e("bad ratchet key"))?;
        let (k2_up, k2_down) = ratchet_keys(&*dh, &*ss_kem, &conn, &e_pk, &es_pk, &ct2, &*k_up, &*k_down);
        let mut ratchet_hdr = es_pk.to_vec();
        ratchet_hdr.extend_from_slice(&ct2);
        Ok((
            Self { conn, k_up, k2_up, k2_down, ratchet_hdr, sent_ratchet: false, client_ratcheted: None, late_up: 0 },
            pt[8 + MLKEM_PK_LEN..].to_vec(),
        ))
    }

    pub fn open(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let (t, conn) = peek(msg).ok_or(Error::E2e("unexpected e2e message"))?;
        if conn != self.conn {
            return Err(Error::E2e("unexpected e2e message"));
        }
        match t {
            T_UP2 => {
                let pt = open(&self.k2_up, msg, 0)?;
                self.client_ratcheted.get_or_insert_with(std::time::Instant::now);
                Ok(pt)
            }
            // 래칫 뒤에는 옛 키를 받지 않는다 (장기 키를 가진 공격자의 주입·다운그레이드 방지). 단, 래칫 전에 봉인되어
            // 늦게 도착한 UP는 짧은 유예 동안, 정해진 수까지만 받는다.
            T_UP => match self.client_ratcheted {
                None => open(&self.k_up, msg, 0),
                Some(t) if t.elapsed() < UP_GRACE && self.late_up < UP_GRACE_MAX => {
                    let pt = open(&self.k_up, msg, 0)?;
                    self.late_up += 1;
                    Ok(pt)
                }
                Some(_) => Err(Error::E2e("old key after ratchet")),
            },
            _ => Err(Error::E2e("unexpected e2e message")),
        }
    }

    pub fn seal(&mut self, cell: &[u8]) -> Vec<u8> {
        if !self.sent_ratchet {
            self.sent_ratchet = true;
            return seal(&self.k2_down, T_DOWN_R, &self.conn, cell, &self.ratchet_hdr);
        }
        seal(&self.k2_down, T_DOWN2, &self.conn, cell, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_ratchet_reorder_downgrade() {
        let (x_sk, x_pk) = C::x25519_keygen();
        let (_s, kem) = C::mlkem_keygen();
        let conn = [7u8; 16];
        let mut cli = ClientSession::new(conn, &x_pk, &C::mlkem_public(&kem)).unwrap();
        let init = cli.seal(b"open");
        let (mut srv, pt) = ServerSession::accept(&init, &x_sk, &kem).unwrap();
        assert_eq!(pt, b"open");
        let r = srv.seal(b"connected");
        let early = srv.seal(b"second");
        assert_eq!(cli.open(&early), Err(Error::E2ePending));
        assert_eq!(cli.open(&r).unwrap(), b"connected");
        assert_eq!(cli.open(&early).unwrap(), b"second");
        let up = cli.seal(b"data");
        assert_eq!(up[0], T_UP2);
        assert_eq!(srv.open(&up).unwrap(), b"data");
        // An UP sealed before the ratchet may arrive after a UP2 (the mixnet reorders): accepted, but only for a
        // bounded grace period and number.
        let late = seal(&srv.k_up.clone(), T_UP, &conn, b"late", &[]);
        assert_eq!(srv.open(&late).unwrap(), b"late");
        srv.late_up = UP_GRACE_MAX;
        let old = seal(&srv.k_up.clone(), T_UP, &conn, b"downgrade", &[]);
        assert!(srv.open(&old).is_err(), "no more old-key messages once the grace budget is spent");
        srv.late_up = 0;
        if let Some(t) = std::time::Instant::now().checked_sub(UP_GRACE) {
            srv.client_ratcheted = Some(t);
            assert!(srv.open(&old).is_err(), "nor after the grace period");
        }
    }

    fn pair() -> ([u8; 32], DecapKey, ClientSession, ServerSession, Vec<u8>) {
        let (x_sk, x_pk) = C::x25519_keygen();
        let (_s, kem) = C::mlkem_keygen();
        let mut cli = ClientSession::new([3u8; 16], &x_pk, &C::mlkem_public(&kem)).unwrap();
        let init = cli.seal(b"open");
        let (srv, _) = ServerSession::accept(&init, &x_sk, &kem).unwrap();
        (*x_sk, kem, cli, srv, init)
    }

    /// 녹화한 트래픽 + 나중에 유출된 서비스 장기 키: INIT(접속 요청)만 풀리고, 래칫 뒤의 데이터는 풀리지 않는다.
    #[test]
    fn ratchet_protects_data_after_long_term_key_compromise() {
        let (x_sk, kem, mut cli, mut srv, init) = pair();
        let down_r = srv.seal(b"CONNECTED");
        let later_down = srv.seal(b"server secret");
        assert_eq!((down_r[0], later_down[0]), (T_DOWN_R, T_DOWN2));
        assert_eq!(cli.open(&down_r).unwrap(), b"CONNECTED");
        assert!(cli.ratcheted() && cli.e_sk.is_none() && cli.ek.is_none(), "one-time secrets erased");
        let up = cli.seal(b"client secret");
        assert_eq!(up[0], T_UP2);
        assert_eq!(srv.open(&up).unwrap(), b"client secret");
        assert_eq!(cli.open(&later_down).unwrap(), b"server secret");

        // 공격자는 장기 키로 INIT을 다시 수락할 수 있다 (접속 요청 셀은 풀린다)
        let (stolen, pt) = ServerSession::accept(&init, &x_sk, &kem).unwrap();
        assert_eq!(pt, b"open");
        // 래칫 전 키(k_up, k_down)를 직접 계산해도 래칫 뒤 메시지는 열리지 않는다
        let e_pk: [u8; 32] = init[HDR_LEN..HDR_LEN + 32].try_into().unwrap();
        let ct = &init[HDR_LEN + 32..HDR_LEN + INIT_EXTRA];
        let ss1 = C::x25519(&x_sk, &e_pk).unwrap();
        let ss2 = C::mlkem_decaps(&kem, ct).unwrap();
        let (k_up, k_down) = keys(&ss1, &*ss2, &[3u8; 16], &e_pk, ct, &C::x25519_pub(&x_sk));
        for (msg, extra) in [(&up, 0), (&later_down, 0), (&down_r, RATCHET_EXTRA)] {
            for k in [&k_up, &k_down, &stolen.k2_up, &stolen.k2_down] {
                assert!(open(k, msg, extra).is_err());
            }
        }
        // 다시 수락해도 같은 래칫 키를 얻지 못한다 (서비스의 일회용 키는 무작위이고 지워졌다)
        assert_ne!(*stolen.k2_up, *srv.k2_up);
    }

    /// 녹화한 INIT을 10분 뒤에 재전송하면 거부된다.
    #[test]
    fn stale_init_rejected() {
        let (x_sk, x_pk) = C::x25519_keygen();
        let (_s, kem) = C::mlkem_keygen();
        let cli = ClientSession::new([4u8; 16], &x_pk, &C::mlkem_public(&kem)).unwrap();
        let mut pt = (now() - INIT_MAX_AGE - 60).to_be_bytes().to_vec();
        pt.extend_from_slice(&cli.ek_pk);
        pt.extend_from_slice(b"old");
        let mut extra = cli.e_pk.to_vec();
        extra.extend_from_slice(&cli.ct);
        let old = seal(&cli.k_up, T_INIT, &cli.conn, &pt, &extra);
        assert!(matches!(ServerSession::accept(&old, &x_sk, &kem), Err(Error::E2e(_))));
    }

    /// A whole session (INIT, UP, DOWN_R with the ratchet, UP2, DOWN2) produced by the former Python reference
    /// implementation with recorded randomness. Rust recomputes every shared secret and key from the recorded
    /// secrets and opens every message, so the key schedule, the ratchet and the message layout are checked against
    /// an independent implementation, not only against themselves (MOS-02 follow-up).
    #[test]
    fn session_from_the_reference() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/reference.json")).expect("vectors parse");
        let v = &all["e2e_session"];
        let b = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let a32 = |k: &str| -> [u8; 32] { b(k).try_into().unwrap() };
        let conn: [u8; 16] = b("conn").try_into().unwrap();
        let (init, up, down_r, up2, down2) = (b("init"), b("up"), b("down_r"), b("up2"), b("down2"));
        for (m, t) in [(&init, T_INIT), (&up, T_UP), (&down_r, T_DOWN_R), (&up2, T_UP2), (&down2, T_DOWN2)] {
            assert_eq!(peek(m), Some((t, conn)));
        }

        // INIT: service side
        let svc_sk = a32("svc_x25519_sk");
        let svc_kem = C::mlkem_from_seed(&b("svc_mlkem_seed")).unwrap();
        let e_pk: [u8; 32] = init[HDR_LEN..HDR_LEN + 32].try_into().unwrap();
        assert_eq!(e_pk, C::x25519_pub(&a32("client_e_sk")));
        let ct = &init[HDR_LEN + 32..HDR_LEN + INIT_EXTRA];
        let ss1 = C::x25519(&svc_sk, &e_pk).unwrap();
        assert_eq!(ss1, C::x25519(&a32("client_e_sk"), &C::x25519_pub(&svc_sk)).unwrap());
        let ss2 = C::mlkem_decaps(&svc_kem, ct).unwrap();
        assert_eq!(ss2[..], b("ss2")[..]);
        let (k_up, k_down) = keys(&ss1, &*ss2, &conn, &e_pk, ct, &C::x25519_pub(&svc_sk));
        assert_eq!(k_up[..], b("k_up")[..]);
        assert_eq!(k_down[..], b("k_down")[..]);
        let pt = open(&k_up, &init, INIT_EXTRA).unwrap();
        let ek = C::mlkem_from_seed(&b("client_ek_seed")).unwrap();
        assert_eq!(pt[8..8 + MLKEM_PK_LEN], C::mlkem_public(&ek)[..], "one-time ML-KEM key in the INIT");
        assert_eq!(pt[8 + MLKEM_PK_LEN..], b("pt_init")[..]);
        assert_eq!(open(&k_up, &up, 0).unwrap(), b("pt_up"));
        // the timestamp is big-endian Unix seconds in both implementations (the vectors were made after 2026-12-01)
        let ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        assert!((1_796_083_200..=now()).contains(&ts), "INIT timestamp {ts}");

        // ratchet: both sides' views of the shared secrets agree with the reference
        let e_s: [u8; 32] = down_r[HDR_LEN..HDR_LEN + 32].try_into().unwrap();
        assert_eq!(e_s, C::x25519_pub(&a32("server_es_sk")));
        let ct2 = &down_r[HDR_LEN + 32..HDR_LEN + RATCHET_EXTRA];
        let dh = C::x25519(&a32("client_e_sk"), &e_s).unwrap();
        assert_eq!(dh, C::x25519(&a32("server_es_sk"), &e_pk).unwrap());
        let ss_kem = C::mlkem_decaps(&ek, ct2).unwrap();
        assert_eq!(ss_kem[..], b("ss_kem")[..]);
        let (k2_up, k2_down) = ratchet_keys(&dh, &*ss_kem, &conn, &e_pk, &e_s, ct2, &*k_up, &*k_down);
        assert_eq!(k2_up[..], b("k2_up")[..]);
        assert_eq!(k2_down[..], b("k2_down")[..]);
        assert_eq!(open(&k2_down, &down_r, RATCHET_EXTRA).unwrap(), b("pt_down_r"));
        assert_eq!(open(&k2_up, &up2, 0).unwrap(), b("pt_up2"));
        assert_eq!(open(&k2_down, &down2, 0).unwrap(), b("pt_down2"));
        // the old keys don't open the new messages
        assert!(open(&k_down, &down2, 0).is_err() && open(&k_up, &up2, 0).is_err());
    }
}
