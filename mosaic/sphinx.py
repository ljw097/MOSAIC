"""MOSAIC 패킷 포맷 v2: 하이브리드 포스트-양자 Sphinx (홉별 X25519 + ML-KEM-768 KEM 양파).

왜 바꿨나
  v1은 Sphinx(Danezis & Goldberg)의 X25519 구현이었다. 링크는 이미 하이브리드 PQ라서 회선을 녹화하는 외부
  관찰자는 헤더를 보지 못한다. 하지만 **악성 노드는 자기가 중계하는 패킷 헤더를 평문으로 본다.** 그것을 녹화해
  두었다가 양자컴퓨터가 생기면, 다른 노드들이 디렉터리에 **공개한** X25519 epoch 공개키로부터 비밀키를 계산해
  헤더의 나머지 층을 벗기고 경로 전체(송신자 게이트웨이 ↔ 목적지)를 소급해서 이을 수 있다.
  epoch 키를 지워도 소용없다: 공개키가 공개돼 있으므로 양자 공격자는 비밀키를 다시 계산한다.

v2 구조 (Outfox 계열의 KEM 기반 Sphinx)
  홉마다 독립된 일회용 X25519 키와 ML-KEM-768 캡슐화를 쓴다. 홉 비밀은 둘을 묶어 유도한다:
      s_i = HKDF(X25519(e_i, X_i) ‖ ML-KEM.Decaps(K_i, ct_i), "MOSAIC sphinx v2" ‖ e_i ‖ H(ct_i))
  X25519가 깨져도 ML-KEM이, ML-KEM에 결함이 있어도 X25519가 지킨다 (둘 다 깨야 헤더가 열린다).
  홉 i의 KEM 재료 E_{i+1} = e_{i+1} ‖ ct_{i+1}은 홉 i의 스트림 키로 암호화된 beta 안에 있으므로, 홉마다
  헤더 전체가 다른 바이트열이 된다 (입력·출력 패킷 비연결성). 길이를 맞추는 필러(filler)와 홉별 MAC은
  Sphinx와 같은 방식이다. 블라인딩 체인이 없어 홉 비밀이 서로 독립이다.

  PACKET = E_0(1120) ‖ beta(MAX_HOPS × 1184) ‖ gamma(32) ‖ payload
  beta의 홉 단위 = routing(32) ‖ gamma_next(32) ‖ E_next(1120)

  게이트웨이는 더 이상 Sphinx 홉이 아니다 (클라이언트 IP를 이미 아는 노드에 KEM 층을 하나 더 씌워도 얻는
  것이 없다). 클라이언트는 첫 믹스 앞으로 만든 패킷을 게이트웨이에 맡기고(F_FORWARD), 게이트웨이는 자기
  무작위 지연을 거쳐 전달한다. 그래서 MAX_HOPS = 4 (L1, L2, L3, 마지막)이다.

그 밖의 성질 (v1과 같음)
  - 모든 패킷은 길이가 같다. 경로 길이·위치가 드러나지 않는다.
  - 페이로드는 LIONESS 광폭 블록 암호 → 변조(tagging) 시 최종 수신자가 감지한다.
  - SURB(Single-Use Reply Block)로 수신자가 송신자를 모른 채 답장한다.
  - 재전송 방지 태그는 홉 비밀에서 유도한다.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import mlkem

from . import crypto as C

VERSION = 2
MAX_HOPS = 4
ROUTING_LEN = 32           # flag(1) delay_ms(4) node/mailbox id(16) extra(11)
GAMMA_LEN = 32
KEM_LEN = 32 + C.MLKEM_CT_LEN                    # 1120: e ‖ ct
HOP_LEN = ROUTING_LEN + GAMMA_LEN + KEM_LEN      # 1184
BETA_LEN = MAX_HOPS * HOP_LEN                    # 4736
HEADER_LEN = KEM_LEN + BETA_LEN + GAMMA_LEN      # 5888
PAYLOAD_LEN = 8192
PACKET_LEN = HEADER_LEN + PAYLOAD_LEN            # 14080
BUNDLE_LEN = 32 + C.MLKEM_PK_LEN                 # 노드 공개키 묶음: X25519 ‖ ML-KEM-768 (1216)
ID_LEN = 16
INTEGRITY = b"\0" * 16                           # 페이로드 앞 16바이트: 태깅 탐지용

# 라우팅 플래그
RELAY = 0x01          # 다음 노드로 지연 후 전달
DELIVER_EXIT = 0x02   # 이 노드(출구)가 최종 수신자
DELIVER_MAILBOX = 0x03  # 이 노드(게이트웨이)가 클라이언트 우편함으로 전달
FINAL_DROP = 0x04     # 커버(루프) 트래픽: 폐기
DELIVER_ENDPOINT = 0x05  # 이 노드(출구)가 페이로드의 조각을 MOSAIC 엔드포인트의 입구 포트로 전달


class SphinxError(Exception):
    pass


class HopKey:
    """노드의 한 epoch 패킷 키: X25519 비밀키 + ML-KEM-768 비밀키(복원된 객체로 캐시). pub = 공개키 묶음."""

    __slots__ = ("x_sk", "kem", "pub")

    def __init__(self, x_sk: bytes, kem_seed: bytes):
        self.x_sk = x_sk
        self.kem = mlkem.MLKEM768PrivateKey.from_seed_bytes(kem_seed)
        self.pub = C.x25519_pub(x_sk) + self.kem.public_key().public_bytes_raw()


def keygen() -> HopKey:
    return HopKey(os.urandom(32), mlkem.MLKEM768PrivateKey.generate().private_bytes_raw())


@dataclass
class Hop:
    node_id: bytes     # 16 bytes
    pubkey: bytes      # BUNDLE_LEN: X25519 ‖ ML-KEM-768 공개키


@dataclass
class Routing:
    flag: int
    delay_ms: int
    target: bytes      # 다음 노드 id 혹은 우편함 id
    extra: bytes       # 11 bytes (SURB id 등)

    def pack(self) -> bytes:
        return struct.pack(">BI", self.flag, self.delay_ms) + self.target.ljust(16, b"\0")[:16] + self.extra.ljust(11, b"\0")[:11]

    @classmethod
    def unpack(cls, b: bytes) -> "Routing":
        flag, delay = struct.unpack(">BI", b[:5])
        return cls(flag, delay, b[5:21], b[21:32])


def _keys(s: bytes) -> dict:
    return {
        "rho": C.kdf(s, b"rho"),
        "mu": C.kdf(s, b"mu"),
        "pi": C.kdf(s, b"pi"),
        "tag": C.kdf(s, b"replay"),
    }


def _combine(dh: bytes, ss_kem: bytes, e_pk: bytes, ct: bytes) -> bytes:
    """하이브리드 KEM 결합. 두 비밀과 함께 이 홉의 공개 재료(e, ct)를 묶어, 재료를 바꿔 끼우는 공격을 막는다."""
    return C.hkdf(dh + ss_kem, b"MOSAIC sphinx v2" + e_pk + C.h(ct), 32)


def _encap(bundle: bytes) -> tuple[bytes, bytes]:
    """송신자 측: 홉 하나의 (KEM 재료 E, 홉 비밀 s)."""
    if len(bundle) != BUNDLE_LEN:
        raise SphinxError("bad node key bundle")
    x_pk, kem_pk = bundle[:32], bundle[32:]
    try:
        e_sk, e_pk = C.x25519_keygen()
        dh = C.x25519(e_sk, x_pk)
        ss, ct = C.mlkem_encaps(kem_pk)
    except ValueError as e:
        raise SphinxError("bad node key") from e
    return e_pk + ct, _combine(dh, ss, e_pk, ct)


def _decap(key: HopKey, E: bytes) -> bytes:
    e_pk, ct = E[:32], E[32:KEM_LEN]
    try:
        dh = C.x25519(key.x_sk, e_pk)
        ss = key.kem.decapsulate(ct)
    except Exception as e:      # noqa: BLE001
        raise SphinxError("bad KEM material") from e
    return _combine(dh, ss, e_pk, ct)


def create_header(hops: list[Hop], routes: list[Routing]) -> tuple[bytes, list[bytes]]:
    """routes[i] = hops[i]가 처리 후 따를 라우팅 지시. 반환: (header, 홉별 비밀)."""
    n = len(hops)
    if not 1 <= n <= MAX_HOPS or len(routes) != n:
        raise SphinxError("bad path length")
    mats = [_encap(h.pubkey) for h in hops]
    Es = [m[0] for m in mats]
    secrets = [m[1] for m in mats]
    ks = [_keys(s) for s in secrets]
    streams = [C.stream(k["rho"], BETA_LEN + HOP_LEN) for k in ks]

    # 필러(filler): 앞 홉들이 헤더 끝에 덧붙이는 스트림 조각을 미리 계산해 MAC이 전체를 덮게 한다
    phi = b""
    for i in range(n - 1):
        phi = C.xor(phi + b"\0" * HOP_LEN, streams[i][BETA_LEN + HOP_LEN - len(phi) - HOP_LEN:])
    pad_len = BETA_LEN - HOP_LEN * (n - 1) - ROUTING_LEN
    last_plain = routes[-1].pack() + os.urandom(pad_len)
    beta = C.xor(last_plain, streams[-1][: len(last_plain)]) + phi
    gamma = C.mac(ks[-1]["mu"], beta)
    for i in range(n - 2, -1, -1):
        plain = routes[i].pack() + gamma + Es[i + 1] + beta[: BETA_LEN - HOP_LEN]
        beta = C.xor(plain, streams[i][:BETA_LEN])
        gamma = C.mac(ks[i]["mu"], beta)
    return Es[0] + beta + gamma, secrets


def wrap_payload(secrets: list[bytes], body: bytes) -> bytes:
    """정방향 페이로드: 마지막 홉부터 역순으로 LIONESS 암호화."""
    if len(body) > PAYLOAD_LEN - len(INTEGRITY):
        raise SphinxError("payload too large")
    p = INTEGRITY + body.ljust(PAYLOAD_LEN - len(INTEGRITY), b"\0")
    for s in reversed(secrets):
        p = C.Lioness(_keys(s)["pi"]).encrypt(p)
    return p


def create_packet(hops: list[Hop], routes: list[Routing], body: bytes) -> tuple[bytes, list[bytes]]:
    header, secrets = create_header(hops, routes)
    return header + wrap_payload(secrets, body), secrets


@dataclass
class Processed:
    routing: Routing
    packet: bytes | None    # RELAY일 때 다음 패킷
    payload: bytes          # 이 홉에서 복호화된 페이로드
    tag: bytes


def process_packet(key: HopKey, packet: bytes) -> Processed:
    if len(packet) != PACKET_LEN:
        raise SphinxError("bad packet length")
    E = packet[:KEM_LEN]
    beta = packet[KEM_LEN: KEM_LEN + BETA_LEN]
    gamma = packet[KEM_LEN + BETA_LEN: HEADER_LEN]
    payload = packet[HEADER_LEN:]
    s = _decap(key, E)
    k = _keys(s)
    if not C.ct_eq(C.mac(k["mu"], beta), gamma):
        raise SphinxError("header MAC mismatch")
    B = C.xor(beta + b"\0" * HOP_LEN, C.stream(k["rho"], BETA_LEN + HOP_LEN))
    routing = Routing.unpack(B[:ROUTING_LEN])
    new_payload = C.Lioness(k["pi"]).decrypt(payload)
    if routing.flag == RELAY:
        next_gamma = B[ROUTING_LEN:ROUTING_LEN + GAMMA_LEN]
        next_E = B[ROUTING_LEN + GAMMA_LEN:HOP_LEN]
        next_beta = B[HOP_LEN:]
        return Processed(routing, next_E + next_beta + next_gamma + new_payload, new_payload, k["tag"])
    return Processed(routing, None, new_payload, k["tag"])


def check_integrity(payload: bytes) -> bytes:
    if payload[:16] != INTEGRITY:
        raise SphinxError("payload integrity failure (tagging?)")
    return payload[16:]


# ---------------------------------------------------------------- SURB
SURB_ID_LEN = 8
SURB_LEN = ID_LEN + HEADER_LEN + 32   # first hop id + header + k0


@dataclass
class SURB:
    first_hop: bytes
    header: bytes
    k0: bytes

    def pack(self) -> bytes:
        return self.first_hop + self.header + self.k0

    @classmethod
    def unpack(cls, b: bytes) -> "SURB":
        return cls(b[:ID_LEN], b[ID_LEN:ID_LEN + HEADER_LEN], b[ID_LEN + HEADER_LEN:SURB_LEN])


@dataclass
class SURBKeys:
    k0: bytes
    secrets: list[bytes]


def create_surb(hops: list[Hop], routes: list[Routing]) -> tuple[SURB, SURBKeys]:
    header, secrets = create_header(hops, routes)
    k0 = os.urandom(32)
    return SURB(hops[0].node_id, header, k0), SURBKeys(k0, secrets)


def use_surb(surb: SURB, body: bytes) -> tuple[bytes, bytes]:
    """응답자 측: (first_hop_id, packet)"""
    if len(body) > PAYLOAD_LEN - len(INTEGRITY):
        raise SphinxError("payload too large")
    p = INTEGRITY + body.ljust(PAYLOAD_LEN - len(INTEGRITY), b"\0")
    return surb.first_hop, surb.header + C.Lioness(surb.k0).encrypt(p)


def open_surb_reply(keys: SURBKeys, payload: bytes) -> bytes:
    """SURB 생성자(클라이언트) 측: 각 홉이 적용한 LIONESS 복호화를 되돌린다."""
    p = payload
    for s in reversed(keys.secrets):
        p = C.Lioness(_keys(s)["pi"]).encrypt(p)
    p = C.Lioness(keys.k0).decrypt(p)
    return check_integrity(p)
