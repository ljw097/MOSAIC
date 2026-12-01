//! 암호 프리미티브. 참조 벡터(`tests/reference_vectors.rs`)와 바이트 단위로 같은 결과를 낸다.

use blake2::digest::consts::U32;
use blake2::digest::{Update, VariableOutput};
use blake2::{Blake2bMac, Blake2bVar};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{Decapsulate, EncapsulationKey, KeyExport, MlKem768};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;

pub const MLKEM_PK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const MLKEM_SEED_LEN: usize = 64;

pub type DecapKey = ml_kem::DecapsulationKey<MlKem768>;

/// OS CSPRNG. 실패하면 프로세스를 멈춘다 (릴리스 빌드는 panic = "abort"). 의도된 fail-closed 동작이다: 키, nonce,
/// 경로, 지연이 모두 이 난수에 기대므로 난수 없이 계속하는 안전한 방법이 없고, 오류를 호출자에게 돌려줘도 결국 할 수
/// 있는 일은 멈추는 것뿐이다. 약한 난수로 대체하지 않는다. (getrandom은 Linux에서 엔트로피가 준비될 때까지 기다리므로
/// 실제로 실패하는 경우는 OS가 난수 장치를 막은 경우 정도다.)
pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill(&mut b);
    b
}

pub fn rand_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    fill(&mut b);
    b
}

fn fill(b: &mut [u8]) {
    if let Err(e) = getrandom::getrandom(b) {
        // 멈추기 전에 이유를 남긴다 (abort는 되감지 않는다)
        eprintln!("MOSAIC: the operating system's random number generator failed ({e}); stopping, because no key or nonce can be made safely without it");
        std::process::abort();
    }
}

/// 지수분포 난수 (CSPRNG 기반). rate = 1/평균.
pub fn expovariate(rate: f64) -> f64 {
    let u = u64::from_le_bytes(rand_bytes::<8>()) >> 11; // 53비트
    let x = (u as f64 + 0.5) / (1u64 << 53) as f64; // (0,1)
    -x.ln() / rate
}

/// [0, n) 균등 정수 (거부 표집으로 편향 없음).
pub fn uniform(n: usize) -> usize {
    assert!(n > 0);
    let n = n as u64;
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let v = u64::from_le_bytes(rand_bytes::<8>());
        if v < zone {
            return (v % n) as usize;
        }
    }
}

pub fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = uniform(i + 1);
        v.swap(i, j);
    }
}

// ---------------------------------------------------------------- X25519
/// clamp(scalar) · point. 결과가 0이면(저차수 점) 오류 — Python cryptography와 같은 동작.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> Result<[u8; 32], Error> {
    let out = x25519_dalek::x25519(*scalar, *point);
    if out.ct_eq(&[0u8; 32]).into() {
        return Err(Error::Crypto("x25519 low-order point"));
    }
    Ok(out)
}

pub fn x25519_pub(scalar: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*scalar, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub fn x25519_keygen() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let sk = Zeroizing::new(rand_bytes::<32>());
    let pk = x25519_pub(&sk);
    (sk, pk)
}

// ---------------------------------------------------------------- ML-KEM-768
pub fn mlkem_from_seed(seed: &[u8]) -> Result<DecapKey, Error> {
    let arr: [u8; 64] = seed.try_into().map_err(|_| Error::Crypto("bad ML-KEM seed"))?;
    Ok(DecapKey::from_seed(arr.into()))
}

pub fn mlkem_keygen() -> (Zeroizing<[u8; 64]>, DecapKey) {
    let seed = Zeroizing::new(rand_bytes::<64>());
    let dk = DecapKey::from_seed((*seed).into());
    (seed, dk)
}

pub fn mlkem_public(dk: &DecapKey) -> Vec<u8> {
    dk.encapsulation_key().to_bytes().to_vec()
}

/// -> (공유비밀, 암호문)
pub fn mlkem_encaps(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(pk)
        .map_err(|_| Error::Crypto("bad ML-KEM public key length"))?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::Crypto("bad ML-KEM public key"))?;
    let m = Zeroizing::new(rand_bytes::<32>());
    let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    Ok((out, ct.to_vec()))
}

pub fn mlkem_decaps(dk: &DecapKey, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct).map_err(|_| Error::Crypto("bad ML-KEM ciphertext length"))?;
    let ss = dk.decapsulate(&ct);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ss);
    Ok(out)
}

// ---------------------------------------------------------------- Ed25519
pub fn ed_keygen() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let sk = Zeroizing::new(rand_bytes::<32>());
    let pk = ed25519_dalek::SigningKey::from_bytes(&sk).verifying_key().to_bytes();
    (sk, pk)
}

pub fn ed_public(sk: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(sk).verifying_key().to_bytes()
}

pub fn ed_sign(sk: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(sk).sign(msg).to_bytes()
}

pub fn ed_verify(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    use ed25519_dalek::Verifier;
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else { return false };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
    vk.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

// ---------------------------------------------------------------- 해시 / KDF / MAC
/// h(*parts, n): 길이(4바이트 BE)를 앞에 붙인 조각들의 BLAKE2b.
pub fn h(parts: &[&[u8]], n: usize) -> Vec<u8> {
    let mut d = Blake2bVar::new(n).expect("valid blake2b size");
    for p in parts {
        d.update(&(p.len() as u32).to_be_bytes());
        d.update(p);
    }
    let mut out = vec![0u8; n];
    d.finalize_variable(&mut out).expect("size");
    out
}

pub fn h32(parts: &[&[u8]]) -> [u8; 32] {
    h(parts, 32).try_into().expect("32")
}

/// kdf(secret, label): BLAKE2b(secret, key="MOSAIC-v1", person=label[:16] 0채움), 32바이트.
pub fn kdf(secret: &[u8], label: &[u8]) -> [u8; 32] {
    let mut person = [0u8; 16];
    let l = label.len().min(16);
    person[..l].copy_from_slice(&label[..l]);
    let mut m = Blake2bMac::<U32>::new_with_salt_and_personal(b"MOSAIC-v1", &[], &person).expect("blake2b params");
    blake2::digest::Mac::update(&mut m, secret);
    m.finalize().into_bytes().into()
}

pub fn hkdf_sha256(ikm: &[u8], info: &[u8], n: usize) -> Zeroizing<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new(vec![0u8; n]);
    hk.expand(info, &mut out).expect("hkdf length");
    out
}

pub fn mac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn blake2b_keyed32(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = Blake2bMac::<U32>::new_with_salt_and_personal(key, &[], &[]).expect("blake2b key");
    blake2::digest::Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

// ---------------------------------------------------------------- 스트림
/// ChaCha20 키스트림 (카운터 0, nonce 0) — Python의 16바이트 0 nonce와 같다.
pub fn stream(key: &[u8; 32], n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut c = ChaCha20::new(key.into(), &[0u8; 12].into());
    c.apply_keystream(&mut buf);
    buf
}

pub fn stream_xor_in_place(key: &[u8; 32], data: &mut [u8]) {
    let mut c = ChaCha20::new(key.into(), &[0u8; 12].into());
    c.apply_keystream(data);
}

pub fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

// ---------------------------------------------------------------- LIONESS
/// 4라운드 LIONESS. 페이로드 전체를 하나의 블록으로 다뤄, 한 비트 변조도 전체를 무작위로 바꾼다.
pub struct Lioness {
    k: [Zeroizing<[u8; 32]>; 4],
}

impl Lioness {
    const L: usize = 32;

    pub fn new(key: &[u8]) -> Self {
        let k = |i: u8| Zeroizing::new(kdf(key, format!("lioness-{i}").as_bytes()));
        Self { k: [k(0), k(1), k(2), k(3)] }
    }

    fn s(k: &[u8; 32], l: &[u8], r: &mut [u8]) {
        let mut kk = Zeroizing::new(*k); // 라운드 키 = 하위 키 ⊕ 왼쪽 반: 쓴 뒤 지운다
        xor_into(&mut *kk, l);
        stream_xor_in_place(&kk, r);
    }

    pub fn encrypt(&self, m: &mut [u8]) {
        let (l, r) = m.split_at_mut(Self::L);
        Self::s(&self.k[0], l, r);
        xor_into(l, &blake2b_keyed32(&*self.k[1], r));
        Self::s(&self.k[2], l, r);
        xor_into(l, &blake2b_keyed32(&*self.k[3], r));
    }

    pub fn decrypt(&self, c: &mut [u8]) {
        let (l, r) = c.split_at_mut(Self::L);
        xor_into(l, &blake2b_keyed32(&*self.k[3], r));
        Self::s(&self.k[2], l, r);
        xor_into(l, &blake2b_keyed32(&*self.k[1], r));
        Self::s(&self.k[0], l, r);
    }
}

// ---------------------------------------------------------------- AEAD
pub fn aead_nonce_counter(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&n.to_le_bytes());
    nonce
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], pt: &[u8], ad: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg: pt, aad: ad })
        .expect("chacha20poly1305 encrypt")
}

pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, Error> {
    ChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: ct, aad: ad })
        .map_err(|_| Error::Crypto("AEAD authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lioness_roundtrip() {
        let l = Lioness::new(&[7u8; 32]);
        let m = rand_vec(8192);
        let mut c = m.clone();
        l.encrypt(&mut c);
        assert_ne!(c, m);
        l.decrypt(&mut c);
        assert_eq!(c, m);
    }

    #[test]
    fn mlkem_roundtrip() {
        let (_seed, dk) = mlkem_keygen();
        let pk = mlkem_public(&dk);
        assert_eq!(pk.len(), MLKEM_PK_LEN);
        let (ss, ct) = mlkem_encaps(&pk).unwrap();
        assert_eq!(ct.len(), MLKEM_CT_LEN);
        assert_eq!(*mlkem_decaps(&dk, &ct).unwrap(), *ss);
    }

    #[test]
    fn uniform_and_expo_sane() {
        for _ in 0..1000 {
            assert!(uniform(7) < 7);
            assert!(expovariate(10.0) >= 0.0);
        }
    }
}
