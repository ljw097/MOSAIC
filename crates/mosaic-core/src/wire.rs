//! 링크 계층 (sans-io): 하이브리드 PQ 핸드셰이크와 고정 길이 AEAD 프레임. 형식은 참조 벡터(`tests/reference_vectors.rs`)로 고정한다.
//!
//!   I → R : "MOSAIC/2" ‖ e_I(32) ‖ ML-KEM.Encaps(K_R).ct(1088)
//!   R → I : e_R(32) ‖ HMAC(k_c, "responder-confirm")
//!   k_ir ‖ k_ri ‖ k_c = HKDF(DH(e_I,S_R) ‖ ss_kem ‖ DH(e_I,e_R), "MOSAIC link v1" ‖ h("transcript", transcript))

use zeroize::Zeroizing;

use crate::crypto::{self as C, DecapKey, MLKEM_CT_LEN, MLKEM_PK_LEN};
use crate::sphinx::PACKET_LEN;
use crate::Error;

/// (송신 키, 수신 키, 채널 바인딩)
type DerivedKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

pub const MAGIC: &[u8; 8] = b"MOSAIC/2";
pub const MSG1_LEN: usize = 8 + 32 + MLKEM_CT_LEN;
pub const MSG2_LEN: usize = 64;
pub const BUNDLE_LEN: usize = 32 + MLKEM_PK_LEN;
pub const FRAME_PT: usize = 1 + 16 + PACKET_LEN + 7;
pub const FRAME_CT: usize = FRAME_PT + 16;

pub const F_PACKET: u8 = 1;
pub const F_DELIVER: u8 = 2;
pub const F_REGISTER: u8 = 3;
pub const F_DUMMY: u8 = 4;
pub const F_FORWARD: u8 = 5;
pub const F_ENDPOINT_FRAG: u8 = 6;
/// 노드 → 노드: 링크를 연 쪽이 자기 노드 신원을 증명한다. 본문 = node_id(16) ‖ Ed25519 서명(64),
/// 서명 대상 = "MOSAIC link auth v1" ‖ 링크 바인딩. 바인딩은 핸드셰이크마다 다르므로 재사용할 수 없다.
pub const F_AUTH: u8 = 7;
pub const AUTH_LEN: usize = 16 + 64;

pub struct LinkKeys {
    pub send: Zeroizing<[u8; 32]>,
    pub recv: Zeroizing<[u8; 32]>,
    /// 채널 바인딩: 양쪽이 같은 값을 갖고, 핸드셰이크마다 다르다 (`MAC(k_c, "MOSAIC link binding")`).
    pub binding: [u8; 32],
}

/// F_AUTH에서 서명하는 메시지
pub fn auth_message(binding: &[u8; 32]) -> Vec<u8> {
    let mut m = b"MOSAIC link auth v1".to_vec();
    m.extend_from_slice(binding);
    m
}

fn derive(ss1: &[u8], ss2: &[u8], ss3: &[u8], transcript: &[u8]) -> DerivedKeys {
    let th = C::h(&[b"transcript", transcript], 32);
    let mut ikm = Zeroizing::new(ss1.to_vec());
    ikm.extend_from_slice(ss2);
    ikm.extend_from_slice(ss3);
    let mut info = b"MOSAIC link v1".to_vec();
    info.extend_from_slice(&th);
    let okm = C::hkdf_sha256(&ikm, &info, 96);
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);
    let mut c = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..64]);
    c.copy_from_slice(&okm[64..96]);
    (a, b, c)
}

/// 개시자: 첫 메시지를 만들고, 응답을 받아 키를 확정한다 (응답자 인증).
pub struct Initiator {
    e_sk: Zeroizing<[u8; 32]>,
    ss2: Zeroizing<[u8; 32]>,
    pub msg1: Vec<u8>,
    static_x: [u8; 32],
}

impl Initiator {
    pub fn new(static_x25519: &[u8; 32], static_mlkem: &[u8]) -> Result<Self, Error> {
        let (e_sk, e_pk) = C::x25519_keygen();
        let (ss2, ct) = C::mlkem_encaps(static_mlkem)?;
        let mut msg1 = MAGIC.to_vec();
        msg1.extend_from_slice(&e_pk);
        msg1.extend_from_slice(&ct);
        Ok(Self { e_sk, ss2, msg1, static_x: *static_x25519 })
    }

    pub fn finish(self, msg2: &[u8]) -> Result<LinkKeys, Error> {
        if msg2.len() != MSG2_LEN {
            return Err(Error::Format("bad handshake reply"));
        }
        let e_r: [u8; 32] = msg2[..32].try_into().map_err(|_| Error::Format("e_r"))?;
        let ss1 = Zeroizing::new(C::x25519(&self.e_sk, &self.static_x)?);
        let ss3 = Zeroizing::new(C::x25519(&self.e_sk, &e_r)?);
        let mut transcript = self.msg1.clone();
        transcript.extend_from_slice(&e_r);
        transcript.extend_from_slice(&self.static_x);
        let (k_ir, k_ri, k_c) = derive(&*ss1, &*self.ss2, &*ss3, &transcript);
        if !C::ct_eq(&msg2[32..], &C::mac(&*k_c, b"responder-confirm")) {
            return Err(Error::Crypto("responder authentication failed"));
        }
        let binding = C::mac(&*k_c, b"MOSAIC link binding");
        Ok(LinkKeys { send: k_ir, recv: k_ri, binding })
    }
}

/// 응답자: 첫 메시지를 받아 응답과 키를 만든다.
pub fn respond(msg1: &[u8], static_x25519_sk: &[u8; 32], kem: &DecapKey) -> Result<(Vec<u8>, LinkKeys), Error> {
    if msg1.len() != MSG1_LEN || &msg1[..8] != MAGIC {
        return Err(Error::Format("bad magic"));
    }
    let e_i: [u8; 32] = msg1[8..40].try_into().map_err(|_| Error::Format("e_i"))?;
    let ss1 = Zeroizing::new(C::x25519(static_x25519_sk, &e_i)?);
    let ss2 = C::mlkem_decaps(kem, &msg1[40..])?;
    let (er_sk, er_pk) = C::x25519_keygen();
    let ss3 = Zeroizing::new(C::x25519(&er_sk, &e_i)?);
    let mut transcript = msg1.to_vec();
    transcript.extend_from_slice(&er_pk);
    transcript.extend_from_slice(&C::x25519_pub(static_x25519_sk));
    let (k_ir, k_ri, k_c) = derive(&*ss1, &*ss2, &*ss3, &transcript);
    let mut msg2 = er_pk.to_vec();
    msg2.extend_from_slice(&C::mac(&*k_c, b"responder-confirm"));
    let binding = C::mac(&*k_c, b"MOSAIC link binding");
    Ok((msg2, LinkKeys { send: k_ri, recv: k_ir, binding }))
}

/// 고정 길이 프레임의 암·복호 (방향별 카운터 nonce).
pub struct FrameCodec {
    keys: LinkKeys,
    ntx: u64,
    nrx: u64,
}

impl FrameCodec {
    pub fn new(keys: LinkKeys) -> Self {
        Self { keys, ntx: 0, nrx: 0 }
    }

    pub fn binding(&self) -> [u8; 32] {
        self.keys.binding
    }

    pub fn seal(&mut self, ftype: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
        if body.len() > FRAME_PT - 1 {
            return Err(Error::Format("frame body too large"));
        }
        let mut pt = vec![0u8; FRAME_PT];
        pt[0] = ftype;
        pt[1..1 + body.len()].copy_from_slice(body);
        let ct = C::aead_seal(&self.keys.send, &C::aead_nonce_counter(self.ntx), &pt, b"");
        self.ntx += 1;
        Ok(ct)
    }

    /// -> (type, body[FRAME_PT-1])
    pub fn open(&mut self, ct: &[u8]) -> Result<(u8, Vec<u8>), Error> {
        if ct.len() != FRAME_CT {
            return Err(Error::Format("bad frame length"));
        }
        let pt = C::aead_open(&self.keys.recv, &C::aead_nonce_counter(self.nrx), ct, b"")?;
        self.nrx += 1;
        Ok((pt[0], pt[1..].to_vec()))
    }
}

/// 송신 전용 반쪽 (동시에 다른 태스크가 수신할 수 있게 코덱을 둘로 나눈다).
pub struct Sealer {
    key: Zeroizing<[u8; 32]>,
    n: u64,
}

/// 수신 전용 반쪽.
pub struct Opener {
    key: Zeroizing<[u8; 32]>,
    n: u64,
}

impl FrameCodec {
    pub fn into_split(self) -> (Sealer, Opener) {
        (Sealer { key: self.keys.send, n: self.ntx }, Opener { key: self.keys.recv, n: self.nrx })
    }
}

impl Sealer {
    pub fn seal(&mut self, ftype: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
        if body.len() > FRAME_PT - 1 {
            return Err(Error::Format("frame body too large"));
        }
        let mut pt = vec![0u8; FRAME_PT];
        pt[0] = ftype;
        pt[1..1 + body.len()].copy_from_slice(body);
        let ct = C::aead_seal(&self.key, &C::aead_nonce_counter(self.n), &pt, b"");
        self.n += 1;
        Ok(ct)
    }
}

impl Opener {
    pub fn open(&mut self, ct: &[u8]) -> Result<(u8, Vec<u8>), Error> {
        if ct.len() != FRAME_CT {
            return Err(Error::Format("bad frame length"));
        }
        let pt = C::aead_open(&self.key, &C::aead_nonce_counter(self.n), ct, b"")?;
        self.n += 1;
        Ok((pt[0], pt[1..].to_vec()))
    }
}

pub fn mailbox_id(secret: &[u8]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&C::h(&[b"MOSAIC mailbox", secret], 16));
    id
}

pub fn bundle_fingerprint(static_x25519: &[u8], static_mlkem: &[u8]) -> [u8; 32] {
    C::h32(&[b"MOSAIC link bundle", static_x25519, static_mlkem])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_frames() {
        let (sk, pk) = C::x25519_keygen();
        let (_s, kem) = C::mlkem_keygen();
        let ini = Initiator::new(&pk, &C::mlkem_public(&kem)).unwrap();
        let (msg2, rk) = respond(&ini.msg1, &sk, &kem).unwrap();
        let ik = ini.finish(&msg2).unwrap();
        let (mut a, mut b) = (FrameCodec::new(ik), FrameCodec::new(rk));
        let ct = a.seal(F_DUMMY, b"hi").unwrap();
        assert_eq!(ct.len(), FRAME_CT);
        let (t, body) = b.open(&ct).unwrap();
        assert_eq!((t, &body[..2]), (F_DUMMY, &b"hi"[..]));
        let ct2 = a.seal(F_PACKET, b"x").unwrap();
        let mut bad = ct2.clone();
        bad[5] ^= 1;
        assert!(b.open(&bad).is_err());
    }

    #[test]
    fn impostor_rejected() {
        let (sk, _pk) = C::x25519_keygen();
        let (_o, other_pk) = C::x25519_keygen();
        let (_s, kem) = C::mlkem_keygen();
        let ini = Initiator::new(&other_pk, &C::mlkem_public(&kem)).unwrap();
        let (msg2, _) = respond(&ini.msg1, &sk, &kem).unwrap();
        assert!(ini.finish(&msg2).is_err());
    }

    /// A whole link handshake and one frame each way, run by the former Python reference implementation (initiator
    /// and responder) with recorded randomness. Rust recomputes both sides' secrets from the recorded keys and must
    /// produce the responder's reply and the frames byte for byte (MOS-02 follow-up).
    #[test]
    fn handshake_from_the_reference() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/reference.json")).expect("vectors parse");
        let v = &all["link_handshake"];
        let b = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let a32 = |k: &str| -> [u8; 32] { b(k).try_into().unwrap() };
        let (msg1, msg2) = (b("msg1"), b("msg2"));
        assert_eq!(msg1.len(), MSG1_LEN);
        assert_eq!(&msg1[..8], MAGIC);
        let (s_sk, e_sk, er_sk) = (a32("static_x25519_sk"), a32("initiator_e_sk"), a32("responder_e_sk"));
        let kem = C::mlkem_from_seed(&b("static_mlkem_seed")).unwrap();
        let e_i: [u8; 32] = msg1[8..40].try_into().unwrap();
        assert_eq!(e_i, C::x25519_pub(&e_sk));
        let er_pk = C::x25519_pub(&er_sk);
        // responder's view
        let ss1 = C::x25519(&s_sk, &e_i).unwrap();
        let ss2 = C::mlkem_decaps(&kem, &msg1[40..]).unwrap();
        assert_eq!(ss2[..], b("ss_kem")[..]);
        let ss3 = C::x25519(&er_sk, &e_i).unwrap();
        // initiator's view of the same secrets
        assert_eq!(ss1, C::x25519(&e_sk, &C::x25519_pub(&s_sk)).unwrap());
        assert_eq!(ss3, C::x25519(&e_sk, &er_pk).unwrap());
        let mut transcript = msg1.clone();
        transcript.extend_from_slice(&er_pk);
        transcript.extend_from_slice(&C::x25519_pub(&s_sk));
        let (k_ir, k_ri, k_c) = derive(&ss1, &*ss2, &ss3, &transcript);
        let mut reply = er_pk.to_vec();
        reply.extend_from_slice(&C::mac(&*k_c, b"responder-confirm"));
        assert_eq!(reply, msg2, "responder reply");
        let binding = C::mac(&*k_c, b"MOSAIC link binding");
        assert_eq!(binding, a32("binding"));
        // frames: the responder opens the initiator's frame and seals its own exactly as the reference did
        let mut responder = FrameCodec::new(LinkKeys { send: k_ri.clone(), recv: k_ir.clone(), binding });
        let (t, body) = responder.open(&b("frame_i2r")).unwrap();
        assert_eq!(t, F_PACKET);
        assert!(body.starts_with(&b("body_i2r")) && body[b("body_i2r").len()..].iter().all(|x| *x == 0));
        assert_eq!(responder.seal(F_DELIVER, &b("body_r2i")).unwrap(), b("frame_r2i"));
        let mut initiator = FrameCodec::new(LinkKeys { send: k_ir, recv: k_ri, binding });
        let (t, body) = initiator.open(&b("frame_r2i")).unwrap();
        assert_eq!(t, F_DELIVER);
        assert!(body.starts_with(&b("body_r2i")));
    }
}
