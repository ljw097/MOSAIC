//! Python 참조 구현과의 교차 검증용 도구. 표준입력으로 JSON 한 줄 명령을 받아 한 줄 결과를 돌려준다.
//! 세션 상태(E2E, 링크 코덱)를 프로세스 안에 유지해 다단계 프로토콜도 언어를 넘나들며 검증한다.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead, Write};

use mosaic_core::{cells, crypto as C, directory as D, e2e, json, sphinx as S, split, wire};
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn hx(v: &Value, k: &str) -> Vec<u8> {
    v.get(k).and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).unwrap_or_default()
}

fn arr32(b: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&b[..32]);
    a
}

fn arr16(b: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    let n = b.len().min(16);
    a[..n].copy_from_slice(&b[..n]);
    a
}

#[derive(Default)]
struct State {
    clients: HashMap<String, e2e::ClientSession>,
    servers: HashMap<String, e2e::ServerSession>,
    initiators: HashMap<String, wire::Initiator>,
    codecs: HashMap<String, wire::FrameCodec>,
    surbs: HashMap<String, S::SurbKeys>,
}

fn run(st: &mut State, req: &Value) -> Result<Value, String> {
    let op = req.get("op").and_then(Value::as_str).unwrap_or_default();
    let e = |e: mosaic_core::Error| e.to_string();
    Ok(match op {
        "constants" => json!({"packet_len": S::PACKET_LEN, "header_len": S::HEADER_LEN, "frame_ct": wire::FRAME_CT,
                              "frag_cap": split::FRAG_CAP, "surb_len": S::SURB_LEN}),
        "kdf" => json!(hex::encode(C::kdf(&hx(req, "secret"), &hx(req, "label")))),
        "h" => {
            let parts: Vec<Vec<u8>> = req["parts"]
                .as_array()
                .unwrap_or(&vec![])
                .iter()
                .map(|p| hex::decode(p.as_str().unwrap_or_default()).unwrap_or_default())
                .collect();
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            json!(hex::encode(C::h(&refs, req["n"].as_u64().unwrap_or(32) as usize)))
        }
        "lioness_enc" => {
            let mut d = hx(req, "data");
            C::Lioness::new(&hx(req, "key")).encrypt(&mut d);
            json!(hex::encode(d))
        }
        "canonical" => json!(String::from_utf8_lossy(&json::canonical(&req["value"]))),
        "service_address" => json!(e2e::service_address(&hx(req, "pk"))),
        "mailbox_id" => json!(hex::encode(wire::mailbox_id(&hx(req, "secret")))),
        "hopkey_pub" => {
            let k = S::HopKey::from_parts(arr32(&hx(req, "x_sk")), &hx(req, "kem_seed")).map_err(e)?;
            json!(hex::encode(&k.public))
        }
        "sphinx_create" => {
            let hops: Vec<S::Hop> = req["hops"]
                .as_array()
                .ok_or("hops")?
                .iter()
                .map(|h| S::Hop { node_id: arr16(&hx(h, "node_id")), bundle: hx(h, "bundle") })
                .collect();
            let routes: Vec<S::Routing> = req["routes"]
                .as_array()
                .ok_or("routes")?
                .iter()
                .map(|r| {
                    S::Routing::new(
                        r["flag"].as_u64().unwrap_or(0) as u8,
                        r["delay"].as_u64().unwrap_or(0) as u32,
                        &hx(r, "target"),
                        &hx(r, "extra"),
                    )
                })
                .collect();
            let (pkt, _) = S::create_packet(&hops, &routes, &hx(req, "body")).map_err(e)?;
            json!(hex::encode(pkt))
        }
        "sphinx_process" => {
            let k = S::HopKey::from_parts(arr32(&hx(req, "x_sk")), &hx(req, "kem_seed")).map_err(e)?;
            let p = S::process_packet(&k, &hx(req, "packet")).map_err(e)?;
            json!({"flag": p.routing.flag, "delay": p.routing.delay_ms, "target": hex::encode(p.routing.target),
                   "extra": hex::encode(p.routing.extra), "next": p.packet.map(hex::encode),
                   "payload": hex::encode(&p.payload), "tag": hex::encode(p.tag)})
        }
        "surb_create" => {
            let hops: Vec<S::Hop> = req["hops"]
                .as_array()
                .ok_or("hops")?
                .iter()
                .map(|h| S::Hop { node_id: arr16(&hx(h, "node_id")), bundle: hx(h, "bundle") })
                .collect();
            let routes: Vec<S::Routing> = req["routes"]
                .as_array()
                .ok_or("routes")?
                .iter()
                .map(|r| S::Routing::new(r["flag"].as_u64().unwrap_or(0) as u8, 0, &hx(r, "target"), &hx(r, "extra")))
                .collect();
            let (surb, keys) = S::create_surb(&hops, &routes).map_err(e)?;
            st.surbs.insert(req["id"].as_str().unwrap_or("s").into(), keys);
            json!(hex::encode(surb.pack()))
        }
        "surb_use" => {
            let surb = S::Surb::unpack(&hx(req, "surb")).map_err(e)?;
            let (first, pkt) = S::use_surb(&surb, &hx(req, "body")).map_err(e)?;
            json!({"first": hex::encode(first), "packet": hex::encode(pkt)})
        }
        "surb_open" => {
            let k = st.surbs.get(req["id"].as_str().unwrap_or("s")).ok_or("no surb")?;
            json!(hex::encode(S::open_surb_reply(k, &hx(req, "payload")).map_err(e)?))
        }
        "split" => {
            let fr = split::split(
                &hx(req, "msg"),
                req["k"].as_u64().unwrap_or(1) as usize,
                req["n"].as_u64().unwrap_or(1) as usize,
                split::FRAG_CAP,
            )
            .map_err(e)?;
            json!(fr.iter().map(|f| hex::encode(f.pack())).collect::<Vec<_>>())
        }
        "combine" => {
            let fr: Vec<split::Fragment> = req["frags"]
                .as_array()
                .ok_or("frags")?
                .iter()
                .filter_map(|f| split::parse(&hex::decode(f.as_str().unwrap_or_default()).unwrap_or_default()))
                .collect();
            let refs: Vec<&split::Fragment> = fr.iter().collect();
            json!(hex::encode(split::combine(&refs).map_err(e)?))
        }
        "cell_pack" => json!(hex::encode(
            cells::Cell {
                kind: req["kind"].as_u64().unwrap_or(0) as u8,
                session: arr16(&hx(req, "session")),
                seq: req["seq"].as_u64().unwrap_or(0) as u32,
                data: hx(req, "data")
            }
            .pack()
        )),
        "e2e_client_new" => {
            let s = e2e::ClientSession::new(arr16(&hx(req, "conn")), &arr32(&hx(req, "svc_x")), &hx(req, "svc_kem"))
                .map_err(e)?;
            st.clients.insert(req["id"].as_str().unwrap_or("c").into(), s);
            json!(true)
        }
        "e2e_client_seal" => {
            let s = st.clients.get_mut(req["id"].as_str().unwrap_or("c")).ok_or("no client")?;
            json!(hex::encode(s.seal(&hx(req, "pt"))))
        }
        "e2e_client_open" => {
            let s = st.clients.get_mut(req["id"].as_str().unwrap_or("c")).ok_or("no client")?;
            match s.open(&hx(req, "msg")) {
                Ok(pt) => json!({"pt": hex::encode(pt), "ratcheted": s.ratcheted()}),
                Err(mosaic_core::Error::E2ePending) => json!({"pending": true}),
                Err(x) => return Err(x.to_string()),
            }
        }
        "e2e_server_accept" => {
            let kem = C::mlkem_from_seed(&hx(req, "kem_seed")).map_err(e)?;
            let (s, pt) = e2e::ServerSession::accept(&hx(req, "msg"), &arr32(&hx(req, "x_sk")), &kem).map_err(e)?;
            st.servers.insert(req["id"].as_str().unwrap_or("s").into(), s);
            json!(hex::encode(pt))
        }
        "e2e_server_seal" => {
            let s = st.servers.get_mut(req["id"].as_str().unwrap_or("s")).ok_or("no server")?;
            json!(hex::encode(s.seal(&hx(req, "pt"))))
        }
        "e2e_server_open" => {
            let s = st.servers.get_mut(req["id"].as_str().unwrap_or("s")).ok_or("no server")?;
            json!(hex::encode(s.open(&hx(req, "msg")).map_err(e)?))
        }
        "link_initiate" => {
            let i = wire::Initiator::new(&arr32(&hx(req, "static_x")), &hx(req, "static_kem")).map_err(e)?;
            let m = hex::encode(&i.msg1);
            st.initiators.insert(req["id"].as_str().unwrap_or("l").into(), i);
            json!(m)
        }
        "link_finish" => {
            let i = st.initiators.remove(req["id"].as_str().unwrap_or("l")).ok_or("no initiator")?;
            let k = i.finish(&hx(req, "msg2")).map_err(e)?;
            st.codecs.insert(req["id"].as_str().unwrap_or("l").into(), wire::FrameCodec::new(k));
            json!(true)
        }
        "link_respond" => {
            let kem = C::mlkem_from_seed(&hx(req, "kem_seed")).map_err(e)?;
            let (m2, k) = wire::respond(&hx(req, "msg1"), &arr32(&hx(req, "x_sk")), &kem).map_err(e)?;
            st.codecs.insert(req["id"].as_str().unwrap_or("l").into(), wire::FrameCodec::new(k));
            json!(hex::encode(m2))
        }
        "link_binding" => {
            let c = st.codecs.get(req["id"].as_str().unwrap_or("l")).ok_or("no codec")?;
            json!(hex::encode(c.binding()))
        }
        "frame_seal" => {
            let c = st.codecs.get_mut(req["id"].as_str().unwrap_or("l")).ok_or("no codec")?;
            json!(hex::encode(c.seal(req["type"].as_u64().unwrap_or(4) as u8, &hx(req, "body")).map_err(e)?))
        }
        "frame_open" => {
            let c = st.codecs.get_mut(req["id"].as_str().unwrap_or("l")).ok_or("no codec")?;
            let (t, b) = c.open(&hx(req, "ct")).map_err(e)?;
            json!({"type": t, "body": hex::encode(b)})
        }
        "desc_verify" => json!(D::Descriptor::from_json(&req["desc"]).map(|d| d.verify()).unwrap_or(false)),
        "svc_verify" => json!(D::ServiceDescriptor::from_json(&req["desc"]).map(|d| d.verify()).unwrap_or(false)),
        "endpoint_verify" => json!(D::EndpointDescriptor::from_json(&req["desc"]).map(|d| d.verify()).unwrap_or(false)),
        "desc_make" => {
            // Rust가 서명한 기술자 → Python이 검증
            let isk = Zeroizing::new(arr32(&hx(req, "identity_sk")));
            let ipk = C::ed_public(&isk);
            let k = S::HopKey::generate();
            let (_s, link_kem) = C::mlkem_keygen();
            let mut d = D::Descriptor {
                node_id: D::node_id_of(&ipk),
                role: req["role"].as_str().unwrap_or("mix").into(),
                host: req["host"].as_str().unwrap_or("127.0.0.1").into(),
                port: req["port"].as_u64().unwrap_or(1) as u16,
                identity_pk: ipk.to_vec(),
                sphinx_pk: k.public.clone(),
                link_pk: C::x25519_keygen().1.to_vec(),
                mlkem_pk: C::mlkem_public(&link_kem),
                published: D::unix_now(),
                exit_policy: json!({}),
                sig: vec![],
                layer: -1,
                sphinx_epochs: [(1u64, k.public.clone())].into_iter().collect(),
                family: req["family"].as_str().unwrap_or_default().into(),
            };
            d.sign(&isk);
            d.to_json()
        }
        "consensus" => {
            let pks: Vec<Vec<u8>> = req["pks"]
                .as_array()
                .ok_or("pks")?
                .iter()
                .map(|p| hex::decode(p.as_str().unwrap_or_default()).unwrap_or_default())
                .collect();
            let c = D::build_consensus(
                req["docs"].as_array().ok_or("docs")?,
                &pks,
                req["threshold"].as_u64().unwrap_or(1) as usize,
            )
            .map_err(e)?;
            let mut ids: Vec<String> = c.nodes.keys().map(hex::encode).collect();
            ids.sort();
            let layers: Value = c
                .nodes
                .values()
                .map(|d| (hex::encode(d.node_id), json!(d.layer)))
                .collect::<serde_json::Map<_, _>>()
                .into();
            json!({"nodes": ids, "epoch": c.epoch, "valid_after": c.valid_after, "layers": layers})
        }
        _ => return Err(format!("unknown op {op}")),
    })
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut st = State::default();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => match run(&mut st, &req) {
                Ok(v) => json!({"ok": v}),
                Err(err) => json!({"err": err}),
            },
            Err(err) => json!({"err": err.to_string()}),
        };
        let _ = writeln!(out, "{resp}");
        let _ = out.flush();
    }
}
