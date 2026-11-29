//! 적대적 입력에 대한 강건성 (속성 기반 퍼징).
//!
//! 네트워크에서 오는 모든 바이트는 공격자가 고를 수 있다. 다음 두 가지를 검사한다.
//! 1. 무작위 바이트: 어떤 파서도 패닉하지 않는다 (릴리스 빌드는 panic=abort이므로 패닉 = 노드 정지 = DoS).
//! 2. 유효한 메시지의 변조: 한 바이트라도 바뀌면 거부된다 (무결성). 무작위 바이트보다 훨씬 깊은 코드까지 닿는다.
#![allow(clippy::unwrap_used)]

use mosaic_core::cells::{pack_surb_sets, unpack_surb_sets, Cell};
use mosaic_core::crypto as C;
use mosaic_core::e2e::{ClientSession, ServerSession};
use mosaic_core::json::canonical;
use mosaic_core::sphinx::{self as S, Hop, HopKey, Routing};
use mosaic_core::split::{self as P, Reassembler};
use mosaic_core::wire::{self as W, FrameCodec, Initiator};
use proptest::prelude::*;
use std::sync::LazyLock;

struct Fixture {
    keys: Vec<HopKey>,
    hops: Vec<Hop>,
    routes: Vec<Routing>,
}

static FX: LazyLock<Fixture> = LazyLock::new(|| {
    let keys: Vec<HopKey> = (0..3).map(|_| HopKey::generate()).collect();
    let hops: Vec<Hop> = keys.iter().map(|k| Hop { node_id: C::rand_bytes(), bundle: k.public.clone() }).collect();
    let mut routes: Vec<Routing> = (0..2).map(|i| Routing::new(S::RELAY, 5, &hops[i + 1].node_id, b"")).collect();
    routes.push(Routing::new(S::DELIVER_EXIT, 0, b"dest", b""));
    Fixture { keys, hops, routes }
});

type SvcKeys = (zeroize::Zeroizing<[u8; 32]>, [u8; 32], C::DecapKey, Vec<u8>);

static SVC: LazyLock<SvcKeys> = LazyLock::new(|| {
    let (xsk, xpk) = C::x25519_keygen();
    let (_, dk) = C::mlkem_keygen();
    let pk = C::mlkem_public(&dk);
    (xsk, xpk, dk, pk)
});

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, ..ProptestConfig::default() }
}

proptest! {
    #![proptest_config(cfg(256))]

    #[test]
    fn random_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..20000)) {
        let _ = S::process_packet(&FX.keys[0], &data);
        let _ = S::check_integrity(&data);
        let _ = S::Surb::unpack(&data);
        let _ = P::parse(&data);
        let _ = Cell::unpack(&data);
        let _ = unpack_surb_sets(&data);
        let _ = ServerSession::accept(&data, &SVC.0, &SVC.2);
        let _ = W::respond(&data, &SVC.0, &SVC.2);
        let mut r = Reassembler::default();
        if let Some(f) = P::parse(&data) {
            let _ = r.add(f);
        }
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) {
            let _ = canonical(&v);
            let _ = mosaic_core::directory::Descriptor::from_json(&v);
            let _ = mosaic_core::directory::ServiceDescriptor::from_json(&v);
            let _ = mosaic_core::directory::EndpointDescriptor::from_json(&v);
        }
    }

    #[test]
    fn packet_length_exact_random(data in proptest::collection::vec(any::<u8>(), S::PACKET_LEN..=S::PACKET_LEN)) {
        // 길이가 맞는 무작위 패킷은 헤더 MAC에서 거부된다 (복호 키와 무관하게)
        prop_assert!(S::process_packet(&FX.keys[0], &data).is_err());
    }
}

proptest! {
    #![proptest_config(cfg(48))]

    /// Sphinx 패킷의 어느 바이트를 바꿔도: 헤더 쪽이면 첫 홉이 거부하고, 페이로드 쪽이면 마지막에 무결성 검사가 거부한다.
    #[test]
    fn sphinx_tamper_detected(pos in 0usize..S::PACKET_LEN, bit in 0u8..8) {
        let (mut pkt, _) = S::create_packet(&FX.hops, &FX.routes, b"secret body").unwrap();
        pkt[pos] ^= 1 << bit;
        let mut cur = pkt;
        let mut rejected = false;
        for k in &FX.keys {
            match S::process_packet(k, &cur) {
                Err(_) => { rejected = true; break; }
                Ok(p) => match p.packet {
                    Some(n) => cur = n,
                    None => { rejected = S::check_integrity(&p.payload).is_err(); break; }
                },
            }
        }
        prop_assert!(rejected, "tampered byte {pos} went undetected");
    }

    /// 조각 변조: 머리(56 B)나 본문의 어느 바이트를 바꿔도, 합쳐진 메시지가 원문과 다르게 나오는 일은 없다
    /// (AEAD로 거부되거나, 원문 그대로이거나).
    #[test]
    fn fragment_tamper_never_yields_wrong_message(msg in proptest::collection::vec(any::<u8>(), 1..3000),
                                                  which in 0usize..4, pos in 0usize..4000, bit in 0u8..8) {
        let frags = P::split(&msg, 2, 4, P::FRAG_CAP).unwrap();
        let mut packed: Vec<Vec<u8>> = frags.iter().map(|f| f.pack()).collect();
        let w = which % packed.len();
        let p = pos % packed[w].len();
        packed[w][p] ^= 1 << bit;
        let mut r = Reassembler::default();
        let mut out = None;
        for b in &packed {
            if let Some(f) = P::parse(b) {
                if let Some(m) = r.add(f) { out = Some(m); }
            }
        }
        if let Some(m) = out {
            prop_assert_eq!(m, msg);
        }
    }

    /// E2E: 클라이언트 INIT 메시지의 어느 바이트를 바꿔도 서버가 받아들이지 않거나, 받아들여도 다른 평문을 내지 않는다.
    #[test]
    fn e2e_tamper_rejected(pos in 0usize..3000, bit in 0u8..8) {
        let mut cli = ClientSession::new(C::rand_bytes(), &SVC.1, &SVC.3).unwrap();
        let mut m = cli.seal(b"GET / HTTP/1.1");
        let p = pos % m.len();
        m[p] ^= 1 << bit;
        if let Ok((_, pt)) = ServerSession::accept(&m, &SVC.0, &SVC.2) {
            prop_assert_eq!(pt, b"GET / HTTP/1.1".to_vec());
        }
    }

    /// 링크 프레임: 변조된 암호문은 거부된다.
    #[test]
    fn link_frame_tamper_rejected(body in proptest::collection::vec(any::<u8>(), 0..2000), pos in 0usize..20000, bit in 0u8..8) {
        let (lsk, lpk) = C::x25519_keygen();
        let (_, dk) = C::mlkem_keygen();
        let ini = Initiator::new(&lpk, &C::mlkem_public(&dk)).unwrap();
        let (msg2, rkeys) = W::respond(&ini.msg1, &lsk, &dk).unwrap();
        let ikeys = ini.finish(&msg2).unwrap();
        let (mut tx, _) = FrameCodec::new(ikeys).into_split();
        let (_, mut rx) = FrameCodec::new(rkeys).into_split();
        let mut ct = tx.seal(W::F_PACKET, &body).unwrap();
        let p = pos % ct.len();
        ct[p] ^= 1 << bit;
        prop_assert!(rx.open(&ct).is_err());
    }

    /// SURB 묶음: 직렬화 왕복과, 임의 절단에서의 무패닉
    #[test]
    fn surb_sets_roundtrip_and_truncation(cut in 0usize..20000, epoch in any::<u32>()) {
        let (surb, _) = S::create_surb(&FX.hops, &FX.routes).unwrap();
        let data = pack_surb_sets(&[vec![surb.clone(), surb.clone()], vec![surb.clone(), surb.clone()]], epoch);
        // 크기가 다른 묶음도 깨진 바이트가 아니라 유효한(잘린) 형식이 된다
        prop_assert!(unpack_surb_sets(&pack_surb_sets(&[vec![surb.clone(), surb.clone()], vec![surb]], epoch)).is_ok());
        let (sets, e) = unpack_surb_sets(&data).unwrap();
        prop_assert_eq!(e, epoch);
        prop_assert_eq!(sets.len(), 2);
        let _ = unpack_surb_sets(&data[..cut.min(data.len())]);
    }
}
