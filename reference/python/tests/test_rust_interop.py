"""Rust 구현(crates/mosaic-core)과 Python 참조 구현의 바이트 단위 상호운용 검증.

두 구현이 서로가 만든 패킷·조각·E2E 메시지·링크 프레임·서명을 처리할 수 있어야 한다. 언어가 다른 두 구현이
같은 결과를 내면, 명세(docs/en/protocol.md)를 정확히 구현했다는 가장 강한 근거가 된다.
Rust 도구가 없으면 건너뛴다: 저장소 루트에서 `cargo build --release -p mosaic-core --bin mosaic-interop`.
"""
import json
import os
import pathlib
import struct
import subprocess

import pytest

from mosaic import cells as K
from mosaic import crypto as C
from mosaic import e2e as E
from mosaic import sphinx as S
from mosaic import split as P
from mosaic import wire as W
from mosaic.directory import (Authority, Descriptor, NodeKeys, ServiceDescriptor, ServiceKeys, build_consensus,
                              canonical)

BIN = pathlib.Path(os.environ.get("MOSAIC_RUST_INTEROP",
                                  pathlib.Path(__file__).resolve().parents[3] / "target/release/mosaic-interop"))
pytestmark = pytest.mark.skipif(not BIN.exists(), reason="Rust interop binary not built")


class Rust:
    def __init__(self):
        self.p = subprocess.Popen([str(BIN)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, op, **kw):
        self.p.stdin.write(json.dumps({"op": op, **kw}) + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        if "err" in r:
            raise RuntimeError(r["err"])
        return r["ok"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(5)


@pytest.fixture(scope="module")
def rs():
    r = Rust()
    yield r
    r.close()


def hx(b: bytes) -> str:
    return b.hex()


def test_constants(rs):
    c = rs("constants")
    assert c == {"packet_len": S.PACKET_LEN, "header_len": S.HEADER_LEN, "frame_ct": W.FRAME_CT,
                 "frag_cap": P.FRAG_CAP, "surb_len": S.SURB_LEN}


def test_primitives(rs):
    for _ in range(20):
        s, label = os.urandom(40), os.urandom(5)
        assert rs("kdf", secret=hx(s), label=hx(label)) == C.kdf(s, label).hex()
        parts = [os.urandom(n) for n in (0, 3, 70)]
        assert rs("h", parts=[hx(p) for p in parts], n=20) == C.h(*parts, n=20).hex()
        key, data = os.urandom(32), os.urandom(S.PAYLOAD_LEN)
        assert rs("lioness_enc", key=hx(key), data=hx(data)) == C.Lioness(key).encrypt(data).hex()
    v = {"z": [1, True, None, "é\"\\\n\x7f😀"], "a": {"y": 2, "b": "x"}, "port": 7000}
    assert rs("canonical", value=v) == canonical(v).decode()
    pk = os.urandom(32)
    assert rs("service_address", pk=hx(pk)) == E.service_address(pk)
    sec = os.urandom(32)
    assert rs("mailbox_id", secret=hx(sec)) == W.mailbox_id(sec).hex()


def _keys(n):
    out = []
    for _ in range(n):
        x_sk = os.urandom(32)
        from cryptography.hazmat.primitives.asymmetric import mlkem
        seed = mlkem.MLKEM768PrivateKey.generate().private_bytes_raw()
        out.append((x_sk, seed, S.HopKey(x_sk, seed)))
    return out


def _routes(n, ids):
    rs_ = [S.Routing(S.RELAY, 7 * i, ids[i + 1], b"") for i in range(n - 1)]
    rs_.append(S.Routing(S.DELIVER_EXIT, 0, b"T" * 16, b"extra-bytes"))
    return rs_


def test_hopkey_bundle_matches(rs):
    for x_sk, seed, k in _keys(3):
        assert rs("hopkey_pub", x_sk=hx(x_sk), kem_seed=hx(seed)) == k.pub.hex()


@pytest.mark.parametrize("n", range(1, S.MAX_HOPS + 1))
def test_sphinx_python_to_rust_and_back(rs, n):
    keys = _keys(n)
    ids = [os.urandom(16) for _ in range(n)]
    routes = _routes(n, ids)
    hops = [S.Hop(ids[i], keys[i][2].pub) for i in range(n)]
    # Python이 만들고 Rust가 홉마다 처리
    pkt, _ = S.create_packet(hops, routes, b"python->rust")
    for i, (x_sk, seed, _k) in enumerate(keys):
        r = rs("sphinx_process", x_sk=hx(x_sk), kem_seed=hx(seed), packet=pkt.hex())
        assert r["flag"] == routes[i].flag and r["delay"] == routes[i].delay_ms
        assert bytes.fromhex(r["target"]) == routes[i].target.ljust(16, b"\0")
        if r["next"]:
            pkt = bytes.fromhex(r["next"])
    assert S.check_integrity(bytes.fromhex(r["payload"])).rstrip(b"\0") == b"python->rust"
    # Rust가 만들고 Python이 홉마다 처리
    pkt = bytes.fromhex(rs("sphinx_create", hops=[{"node_id": hx(h.node_id), "bundle": hx(h.pubkey)} for h in hops],
                           routes=[{"flag": r.flag, "delay": r.delay_ms, "target": hx(r.target), "extra": hx(r.extra)}
                                   for r in routes], body=hx(b"rust->python")))
    for i, (_x, _s, k) in enumerate(keys):
        p = S.process_packet(k, pkt)
        assert p.routing.flag == routes[i].flag
        pkt = p.packet or pkt
    assert S.check_integrity(p.payload).rstrip(b"\0") == b"rust->python"


def test_surb_cross(rs):
    n = 4
    keys = _keys(n)
    ids = [os.urandom(16) for _ in range(n)]
    hops = [S.Hop(ids[i], keys[i][2].pub) for i in range(n)]
    routes = [S.Routing(S.RELAY, 0, ids[i + 1], b"") for i in range(n - 1)] + \
             [S.Routing(S.DELIVER_MAILBOX, 0, b"M" * 16, b"surbid01")]
    # Rust SURB → Python이 사용·처리 → Rust가 연다
    surb = rs("surb_create", id="a", hops=[{"node_id": hx(h.node_id), "bundle": hx(h.pubkey)} for h in hops],
              routes=[{"flag": r.flag, "target": hx(r.target), "extra": hx(r.extra)} for r in routes])
    first, pkt = S.use_surb(S.SURB.unpack(bytes.fromhex(surb)), b"reply via rust surb")
    assert first == ids[0]
    for _x, _s, k in keys:
        p = S.process_packet(k, pkt)
        pkt = p.packet or pkt
    assert bytes.fromhex(rs("surb_open", id="a", payload=p.payload.hex())).rstrip(b"\0") == b"reply via rust surb"
    # Python SURB → Rust가 사용 → Python이 처리·연다
    surb2, sk2 = S.create_surb(hops, routes)
    r = rs("surb_use", surb=surb2.pack().hex(), body=hx(b"reply via python surb"))
    pkt = bytes.fromhex(r["packet"])
    for _x, _s, k in keys:
        p = S.process_packet(k, pkt)
        pkt = p.packet or pkt
    assert S.open_surb_reply(sk2, p.payload).rstrip(b"\0") == b"reply via python surb"


def test_split_cross(rs):
    for k, n in [(1, 2), (2, 3), (3, 5), (8, 16)]:
        m = os.urandom(min(5000, P.max_message(k)))
        frags = P.split(m, k, n)
        assert bytes.fromhex(rs("combine", frags=[f.pack().hex() for f in frags[n - k:]])) == m
        rf = [P.parse(bytes.fromhex(x)) for x in rs("split", msg=m.hex(), k=k, n=n)]
        assert P.combine(rf[:k]) == m


def test_cell_pack_same(rs):
    sid = os.urandom(16)
    assert rs("cell_pack", kind=K.D_DATA, session=sid.hex(), seq=99, data=hx(b"abc")) == \
        K.Cell(K.D_DATA, sid, 99, b"abc").pack().hex()


def test_e2e_rust_client_python_server(rs):
    k = ServiceKeys.generate()
    conn = os.urandom(16)
    rs("e2e_client_new", id="c1", conn=conn.hex(), svc_x=k.x25519_pk.hex(), svc_kem=k.mlkem_pk.hex())
    init = bytes.fromhex(rs("e2e_client_seal", id="c1", pt=hx(b"OPEN")))
    srv, pt = E.ServerSession.accept(init, k.x25519_sk, k.mlkem_seed)
    assert pt == b"OPEN"
    down_r, down2 = srv.seal(b"CONNECTED"), srv.seal(b"second")
    assert rs("e2e_client_open", id="c1", msg=down2.hex()) == {"pending": True}
    r = rs("e2e_client_open", id="c1", msg=down_r.hex())
    assert bytes.fromhex(r["pt"]) == b"CONNECTED" and r["ratcheted"]
    up = bytes.fromhex(rs("e2e_client_seal", id="c1", pt=hx(b"DATA")))
    assert up[0] == E.T_UP2 and srv.open(up) == b"DATA"


def test_e2e_python_client_rust_server(rs):
    k = ServiceKeys.generate()
    conn = os.urandom(16)
    cli = E.ClientSession(conn, k.x25519_pk, k.mlkem_pk)
    init = cli.seal(b"OPEN")
    assert bytes.fromhex(rs("e2e_server_accept", id="s1", msg=init.hex(), x_sk=k.x25519_sk.hex(),
                            kem_seed=k.mlkem_seed.hex())) == b"OPEN"
    down_r = bytes.fromhex(rs("e2e_server_seal", id="s1", pt=hx(b"CONNECTED")))
    assert cli.open(down_r) == b"CONNECTED" and cli.ratcheted
    assert bytes.fromhex(rs("e2e_server_open", id="s1", msg=cli.seal(b"DATA").hex())) == b"DATA"


def _py_frame(key, n, ftype, body):
    pt = bytes([ftype]) + body.ljust(W.FRAME_PT - 1, b"\0")
    return C.AEAD(key).seal(n, pt)


def test_link_handshake_and_frames_cross(rs):
    nk = NodeKeys.generate()
    # Python 개시자 → Rust 응답자
    e_sk, e_pk = C.x25519_keygen()
    ss2, ct = C.mlkem_encaps(nk.mlkem_pk)
    msg1 = W.MAGIC + e_pk + ct
    msg2 = bytes.fromhex(rs("link_respond", id="r1", msg1=msg1.hex(), x_sk=nk.link_sk.hex(), kem_seed=nk.mlkem_seed.hex()))
    e_r, confirm = msg2[:32], msg2[32:]
    k_ir, k_ri, k_c = W._derive(C.x25519(e_sk, nk.link_pk), ss2, C.x25519(e_sk, e_r), msg1 + e_r + nk.link_pk)
    assert C.ct_eq(confirm, C.mac(k_c, b"responder-confirm"))
    # 채널 바인딩(F_AUTH 서명 대상)이 두 구현에서 같다
    assert bytes.fromhex(rs("link_binding", id="r1")) == C.mac(k_c, b"MOSAIC link binding")
    ct1 = _py_frame(k_ir, 0, W.F_PACKET, b"hello rust")
    r = rs("frame_open", id="r1", ct=ct1.hex())
    assert r["type"] == W.F_PACKET and bytes.fromhex(r["body"]).startswith(b"hello rust")
    back = bytes.fromhex(rs("frame_seal", id="r1", type=W.F_DUMMY, body=hx(b"hello python")))
    assert C.AEAD(k_ri).open(0, back)[1:].startswith(b"hello python")
    # Rust 개시자 → Python 응답자
    msg1 = bytes.fromhex(rs("link_initiate", id="i1", static_x=nk.link_pk.hex(), static_kem=nk.mlkem_pk.hex()))
    assert msg1[:8] == W.MAGIC
    e_i, ct = msg1[8:40], msg1[40:]
    ss1, ss2 = C.x25519(nk.link_sk, e_i), C.mlkem_decaps(nk.mlkem_seed, ct)
    er_sk, er_pk = C.x25519_keygen()
    k_ir, k_ri, k_c = W._derive(ss1, ss2, C.x25519(er_sk, e_i), msg1 + er_pk + nk.link_pk)
    assert rs("link_finish", id="i1", msg2=(er_pk + C.mac(k_c, b"responder-confirm")).hex()) is True
    assert bytes.fromhex(rs("link_binding", id="i1")) == C.mac(k_c, b"MOSAIC link binding")
    ct = bytes.fromhex(rs("frame_seal", id="i1", type=W.F_REGISTER, body=hx(b"S" * 32)))
    assert C.AEAD(k_ir).open(0, ct)[:33] == bytes([W.F_REGISTER]) + b"S" * 32
    with pytest.raises(RuntimeError):            # 사칭 응답자 거부
        rs("link_initiate", id="i2", static_x=nk.link_pk.hex(), static_kem=nk.mlkem_pk.hex())
        rs("link_finish", id="i2", msg2=(er_pk + b"\0" * 32).hex())


def test_descriptors_and_consensus_cross(rs):
    # Python 기술자 → Rust 검증 (가족 이름에 비ASCII 포함: 정규 JSON 이스케이프까지 일치해야 한다)
    d = Descriptor.create(NodeKeys.generate(), "mix", "203.0.113.5", 7100, family="운영자-α")
    assert rs("desc_verify", desc=d.to_json()) is True
    bad = d.to_json()
    bad["port"] = 7101
    assert rs("desc_verify", desc=bad) is False
    # Rust 기술자 → Python 검증
    rd = rs("desc_make", identity_sk=C.ed_keygen()[0].hex(), role="exit", host="10.1.2.3", port=9, family="fam-x")
    assert Descriptor.from_json(rd).verify()
    # 서비스 기술자
    sk = ServiceKeys.generate()
    sd = ServiceDescriptor.create(sk, [(os.urandom(16), os.urandom(16))])
    assert rs("svc_verify", desc=sd.to_json()) is True
    # 합의: 같은 문서 → 같은 노드 집합과 같은 계층 배정
    descs = [Descriptor.create(NodeKeys.generate(), r, "10.0.0.1", i)
             for i, r in enumerate(["gateway"] + ["mix"] * 7 + ["exit"] * 2)]
    docs, pks = [], []
    for _ in range(3):
        a = Authority(C.ed_keygen()[0], "127.0.0.1", 0, allow_private_hosts=True)
        for x in descs:
            a.add_descriptor(x, at=0)
        docs.append(a.signed_document())
        pks.append(a.pk)
    py = build_consensus(docs, pks, 2)
    r = rs("consensus", docs=docs, pks=[p.hex() for p in pks], threshold=2)
    assert sorted(r["nodes"]) == sorted(n.hex() for n in py.nodes)
    assert r["epoch"] == py.epoch
    assert r["valid_after"] == py.valid_after > 0
    assert {k: v for k, v in r["layers"].items()} == {d.node_id.hex(): d.layer for d in py.nodes.values()}
