//! Byte-level vectors frozen from the former Python reference implementation (removed in 0.4.8). Every value was
//! produced by an independent implementation of the protocol, so these tests keep the Rust code honest against the
//! specification ([docs/en/protocol.md](../../../docs/en/protocol.md)): constants, primitives, the link key schedule
//! and frames, Sphinx packets and SURBs, splitting, cells, canonical JSON, descriptors and consensus.
//! The handshakes and E2E sessions draw fresh randomness (and E2E INITs expire), so they can't be replayed through
//! the public API; their parts are covered here (KEM, X25519, key schedule, AEAD frames). Whole transcripts recorded
//! from the reference with their randomness (`link_handshake`, `e2e_session`, generators in `vectors/gen/`) are
//! checked byte for byte by the unit tests in `wire.rs` and `e2e.rs`, which reach the private key schedules.
#![allow(clippy::unwrap_used)]

use std::sync::LazyLock;

use mosaic_core::{cells, crypto as C, directory as D, e2e, json, sphinx as S, split, wire};
use serde_json::Value;
use zeroize::Zeroizing;

static V: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("vectors/reference.json")).expect("vectors parse"));

fn b(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(v: &Value) -> [u8; 32] {
    b(v).try_into().unwrap()
}

fn a16(v: &Value) -> [u8; 16] {
    b(v).try_into().unwrap()
}

#[test]
fn constants() {
    let c = &V["constants"];
    assert_eq!(c["packet_len"], S::PACKET_LEN);
    assert_eq!(c["header_len"], S::HEADER_LEN);
    assert_eq!(c["payload_len"], S::PAYLOAD_LEN);
    assert_eq!(c["frame_ct"], wire::FRAME_CT);
    assert_eq!(c["frag_cap"], split::FRAG_CAP);
    assert_eq!(c["surb_len"], S::SURB_LEN);
}

#[test]
fn symmetric_primitives() {
    for p in V["primitives"].as_array().unwrap() {
        assert_eq!(C::kdf(&b(&p["secret"]), &b(&p["label"])).to_vec(), b(&p["kdf"]));
        let parts: Vec<Vec<u8>> = p["parts"].as_array().unwrap().iter().map(b).collect();
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert_eq!(C::h(&refs, 20), b(&p["h20"]));
        let mut m = b(&p["lioness_pt"]);
        C::Lioness::new(&b(&p["lioness_key"])).encrypt(&mut m);
        assert_eq!(m, b(&p["lioness_ct"]));
        C::Lioness::new(&b(&p["lioness_key"])).decrypt(&mut m);
        assert_eq!(m, b(&p["lioness_pt"]));
        assert_eq!(*C::hkdf_sha256(&b(&p["hkdf_ikm"]), &b(&p["hkdf_info"]), 96), b(&p["hkdf96"]));
        assert_eq!(C::mac(&b(&p["mac_key"]), &b(&p["mac_data"])).to_vec(), b(&p["mac"]));
        assert_eq!(C::stream(&a32(&p["stream_key"]), 100), b(&p["stream100"]));
    }
}

#[test]
fn asymmetric_primitives() {
    for p in V["asymmetric"].as_array().unwrap() {
        let x_sk = a32(&p["x_sk"]);
        assert_eq!(C::x25519_pub(&x_sk), a32(&p["x_pk"]));
        assert_eq!(C::x25519(&x_sk, &a32(&p["x_peer"])).unwrap(), a32(&p["x_shared"]));
        let dk = C::mlkem_from_seed(&b(&p["kem_seed"])).unwrap();
        assert_eq!(C::mlkem_public(&dk), b(&p["kem_pk"]));
        assert_eq!(*C::mlkem_decaps(&dk, &b(&p["kem_ct"])).unwrap(), a32(&p["kem_ss"]));
        let ed = a32(&p["ed_sk"]);
        assert_eq!(C::ed_public(&ed), a32(&p["ed_pk"]));
        assert_eq!(C::ed_sign(&ed, &b(&p["ed_msg"])).to_vec(), b(&p["ed_sig"]), "Ed25519 is deterministic");
        assert!(C::ed_verify(&b(&p["ed_pk"]), &b(&p["ed_sig"]), &b(&p["ed_msg"])));
    }
}

#[test]
fn encodings() {
    let e = &V["encoding"];
    assert_eq!(String::from_utf8(json::canonical(&e["canonical_in"])).unwrap(), e["canonical_out"].as_str().unwrap());
    assert_eq!(e2e::service_address(&b(&e["service_pk"])), e["service_address"].as_str().unwrap());
    assert_eq!(wire::mailbox_id(&b(&e["mailbox_secret"])).to_vec(), b(&e["mailbox_id"]));
}

/// The link key schedule (`HKDF(ss1‖ss2‖ss3, "MOSAIC link v1"‖H("transcript", transcript))`), the confirmation and
/// channel binding MACs, and AEAD frames with counter nonces.
#[test]
fn link_keys_and_frames() {
    let l = &V["link"];
    let th = C::h(&[b"transcript", &b(&l["transcript"])], 32);
    let mut ikm = b(&l["ss1"]);
    ikm.extend(b(&l["ss2"]));
    ikm.extend(b(&l["ss3"]));
    let mut info = b"MOSAIC link v1".to_vec();
    info.extend(&th);
    let okm = C::hkdf_sha256(&ikm, &info, 96);
    assert_eq!(okm[..32], b(&l["k_ir"])[..]);
    assert_eq!(okm[32..64], b(&l["k_ri"])[..]);
    assert_eq!(okm[64..], b(&l["k_c"])[..]);
    let k_c = b(&l["k_c"]);
    assert_eq!(C::mac(&k_c, b"responder-confirm").to_vec(), b(&l["confirm"]));
    assert_eq!(C::mac(&k_c, b"MOSAIC link binding").to_vec(), b(&l["binding"]));
    let keys = || wire::LinkKeys {
        send: Zeroizing::new(a32(&l["k_ir"])),
        recv: Zeroizing::new(a32(&l["k_ir"])),
        binding: a32(&l["binding"]),
    };
    let mut tx = wire::FrameCodec::new(keys());
    let t = l["frame_type"].as_u64().unwrap() as u8;
    assert_eq!(tx.seal(t, &b(&l["frame_body"])).unwrap(), b(&l["frame0"]), "frame 0, sealed by Rust");
    let mut rx = wire::FrameCodec::new(keys());
    let (ft, body) = rx.open(&b(&l["frame0"])).unwrap();
    assert_eq!(ft, t);
    assert!(body.starts_with(&b(&l["frame_body"])));
    let (ft, _) = rx.open(&b(&l["frame1"])).unwrap();
    assert_eq!(ft, wire::F_DUMMY, "frame 1 uses nonce 1");
}

#[test]
fn sphinx_packets_from_the_reference() {
    for case in V["sphinx"].as_array().unwrap() {
        let mut pkt = b(&case["packet"]);
        let mut last = None;
        for (hop, step) in case["hops"].as_array().unwrap().iter().zip(case["steps"].as_array().unwrap()) {
            let k = S::HopKey::from_parts(a32(&hop["x_sk"]), &b(&hop["kem_seed"])).unwrap();
            assert_eq!(k.public, b(&hop["pub"]), "hop bundle");
            let p = S::process_packet(&k, &pkt).unwrap();
            assert_eq!(u64::from(p.routing.flag), step["flag"].as_u64().unwrap());
            assert_eq!(u64::from(p.routing.delay_ms), step["delay"].as_u64().unwrap());
            assert_eq!(p.routing.target.to_vec(), b(&step["target"]));
            assert_eq!(p.routing.extra.to_vec(), b(&step["extra"]));
            assert_eq!(p.tag.to_vec(), b(&step["tag"]), "replay tag");
            if let Some(next) = p.packet.clone() {
                pkt = next;
            }
            last = Some(p);
        }
        let p = last.unwrap();
        assert_eq!(p.payload, b(&case["payload"]));
        let body = S::check_integrity(&p.payload).unwrap();
        assert!(body.starts_with(&b(&case["body"])));
    }
}

#[test]
fn surb_from_the_reference() {
    let s = &V["surb"];
    let surb = S::Surb::unpack(&b(&s["surb"])).unwrap();
    let (first, pkt) = S::use_surb(&surb, &b(&s["body"])).unwrap();
    assert_eq!(first.to_vec(), b(&s["first"]));
    assert_eq!(pkt, b(&s["packet"]), "using a SURB is deterministic");
    let mut pkt = pkt;
    let mut payload = vec![];
    for hop in s["hops"].as_array().unwrap() {
        let k = S::HopKey::from_parts(a32(&hop["x_sk"]), &b(&hop["kem_seed"])).unwrap();
        let p = S::process_packet(&k, &pkt).unwrap();
        payload = p.payload.clone();
        if let Some(next) = p.packet {
            pkt = next;
        }
    }
    assert_eq!(payload, b(&s["final_payload"]));
    let keys = S::SurbKeys {
        k0: Zeroizing::new(a32(&s["k0"])),
        secrets: s["secrets"].as_array().unwrap().iter().map(|x| Zeroizing::new(b(x))).collect(),
    };
    let body = S::open_surb_reply(&keys, &payload).unwrap();
    assert!(body.starts_with(&b(&s["body"])));
}

#[test]
fn split_fragments_from_the_reference() {
    for c in V["split"].as_array().unwrap() {
        let (k, n) = (c["k"].as_u64().unwrap() as usize, c["n"].as_u64().unwrap() as usize);
        let frags: Vec<split::Fragment> =
            c["frags"].as_array().unwrap().iter().map(|f| split::parse(&b(f)).unwrap()).collect();
        assert_eq!(frags.len(), n);
        for f in &frags {
            assert_eq!(f.pack(), b(&c["frags"][f.idx as usize]), "parse → pack round-trips");
        }
        let last: Vec<&split::Fragment> = frags[n - k..].iter().collect();
        assert_eq!(split::combine(&last).unwrap(), b(&c["msg"]), "any k fragments");
    }
}

#[test]
fn cells() {
    let c = &V["cell"];
    let cell = cells::Cell {
        kind: c["kind"].as_u64().unwrap() as u8,
        session: a16(&c["session"]),
        seq: c["seq"].as_u64().unwrap() as u32,
        data: b(&c["data"]),
    };
    assert_eq!(cell.pack(), b(&c["packed"]));
}

#[test]
fn descriptors_signed_by_the_reference() {
    let d = &V["descriptors"];
    assert!(D::Descriptor::from_json(&d["node"]).unwrap().verify(), "non-ASCII family: canonical JSON escapes match");
    assert!(!D::Descriptor::from_json(&d["node_tampered"]).map(|x| x.verify()).unwrap_or(false));
    assert!(D::ServiceDescriptor::from_json(&d["service"]).unwrap().verify());
    assert!(D::EndpointDescriptor::from_json(&d["endpoint"]).unwrap().verify());
}

#[test]
fn consensus_from_reference_authorities() {
    let c = &V["consensus"];
    let pks: Vec<Vec<u8>> = c["pks"].as_array().unwrap().iter().map(b).collect();
    let r = D::build_consensus(c["docs"].as_array().unwrap(), &pks, c["threshold"].as_u64().unwrap() as usize).unwrap();
    let mut ids: Vec<String> = r.nodes.keys().map(hex::encode).collect();
    ids.sort();
    let want: Vec<String> = c["nodes"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(ids, want);
    assert_eq!(r.epoch, c["epoch"].as_u64().unwrap());
    assert_eq!(r.valid_after, c["valid_after"].as_u64().unwrap());
    for (id, n) in &r.nodes {
        assert_eq!(i64::from(n.layer), c["layers"][hex::encode(id)].as_i64().unwrap(), "same layer assignment");
    }
}
