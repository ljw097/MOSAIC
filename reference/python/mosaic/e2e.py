"""종단 간(E2E) 암호 계층: 클라이언트 ↔ MOSAIC 네이티브 서비스(.mosaic) / 다중 입구 엔드포인트.

일반 인터넷 접속에서는 마름모의 오른쪽 꼭짓점이 출구 노드라는 제3자다. 네이티브 서비스에서는
그 꼭짓점이 **목적지 자신**이고, 출구는 아예 존재하지 않는다. 조각이 마지막으로 거치는 서비스 측
게이트웨이가 조각을 모두 모아 SSMS를 풀더라도 손에 남는 것은 이 계층의 암호문뿐이다.

1단계 핸드셰이크 (첫 메시지, 서비스의 장기 키로 하이브리드 포스트-양자)
  ss1 = X25519(e_c, S_svc),  (ss2, ct) = ML-KEM-768.Encaps(K_svc)
  k_up ‖ k_down = HKDF(ss1 ‖ ss2, "MOSAIC e2e v1" ‖ conn ‖ e_c ‖ H(ct) ‖ S_svc)

2단계 래칫 (전방향 안전성: 장기 키가 나중에 유출돼도 이후 트래픽은 안전)
  클라이언트는 INIT 안에 일회용 ML-KEM 공개키 ek_c를 넣는다.
  서비스는 첫 응답에 일회용 e_s(X25519)와 ct2 = ML-KEM.Encaps(ek_c)를 넣는다.
  k2_up ‖ k2_down = HKDF(X25519(e_s, e_c) ‖ ss_kem2, "MOSAIC e2e ratchet v1" ‖ conn ‖ e_c ‖ e_s ‖ H(ct2) ‖ k_up ‖ k_down)
  양쪽은 e_c·ek_c·e_s의 비밀키를 래칫 직후 지운다. 장기 키로 풀 수 있는 것은 INIT(접속 요청) 하나뿐이고,
  실제 데이터(클라이언트는 CONNECTED를 받은 뒤에야 쓴다)는 양방향 모두 래칫 키로만 보호된다.

메시지 (조각들이 다시 모인 뒤의 평문)
  INIT   : 0xE1 ‖ conn(16) ‖ nonce(12) ‖ e_c(32) ‖ ct(1088) ‖ AEAD(k_up, ts(8) ‖ ek_c(1184) ‖ cell)
  UP     : 0xE2 ‖ conn ‖ nonce ‖ AEAD(k_up, cell)          (래칫 전에만)
  DOWN   : 0xE3 ‖ conn ‖ nonce ‖ AEAD(k_down, cell)        (구버전 호환)
  DOWN_R : 0xE4 ‖ conn ‖ nonce ‖ e_s(32) ‖ ct2(1088) ‖ AEAD(k2_down, cell)   (서비스의 첫 응답)
  UP2    : 0xE5 ‖ conn ‖ nonce ‖ AEAD(k2_up, cell)
  DOWN2  : 0xE6 ‖ conn ‖ nonce ‖ AEAD(k2_down, cell)
  AD = type ‖ conn. nonce는 무작위 (Poisson 지연 때문에 메시지 순서가 뒤바뀌므로 카운터를 쓰지 않는다).
  재전송·순서는 셀의 seq가 막는다 (수신 측이 이미 처리한 seq를 버린다).
"""
from __future__ import annotations

import base64
import os
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import crypto as C

T_INIT, T_UP, T_DOWN, T_DOWN_R, T_UP2, T_DOWN2 = 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6
TYPES = (T_INIT, T_UP, T_DOWN, T_DOWN_R, T_UP2, T_DOWN2)
INIT_MAX_AGE = 600          # INIT 타임스탬프 허용 범위(초). 녹화된 INIT을 나중에 재전송해 요청을 반복시키는 공격 방지
_HDR = struct.Struct(">B16s12s")
OVERHEAD = _HDR.size + 16                                   # 45
INIT_EXTRA = 32 + C.MLKEM_CT_LEN                            # 1120 (헤더 뒤 평문 부분)
INIT_OVERHEAD = OVERHEAD + INIT_EXTRA + 8 + C.MLKEM_PK_LEN  # + ts + 일회용 ML-KEM 공개키
RATCHET_EXTRA = 32 + C.MLKEM_CT_LEN                         # DOWN_R의 e_s ‖ ct2


class E2EError(Exception):
    pass


class E2EPending(E2EError):
    """래칫 응답(DOWN_R)보다 먼저 도착한 DOWN2. 버렸다가 래칫 뒤에 다시 연다."""


def service_address(identity_pk: bytes) -> str:
    """자기 인증 주소: 서비스 신원 공개키 해시의 base32. 주소만 알면 키를 바꿔치기할 수 없다."""
    return base64.b32encode(C.h(b"mosaic-service", identity_pk, n=20)).decode().lower() + ".mosaic"


def _keys(ss1: bytes, ss2: bytes, conn: bytes, e_pk: bytes, ct: bytes, svc_pk: bytes) -> tuple[bytes, bytes]:
    okm = C.hkdf(ss1 + ss2, b"MOSAIC e2e v1" + conn + e_pk + C.h(ct) + svc_pk, 64)
    return okm[:32], okm[32:]


def _ratchet_keys(dh: bytes, ss_kem: bytes, conn: bytes, e_c: bytes, e_s: bytes, ct2: bytes,
                  k_up: bytes, k_down: bytes) -> tuple[bytes, bytes]:
    okm = C.hkdf(dh + ss_kem, b"MOSAIC e2e ratchet v1" + conn + e_c + e_s + C.h(ct2) + k_up + k_down, 64)
    return okm[:32], okm[32:]


def _seal(key: bytes, t: int, conn: bytes, pt: bytes, extra: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    hdr = _HDR.pack(t, conn, nonce)
    return hdr + extra + ChaCha20Poly1305(key).encrypt(nonce, pt, hdr[:17])


def _open(key: bytes, msg: bytes, extra_len: int = 0) -> bytes:
    t, conn, nonce = _HDR.unpack_from(msg)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, msg[_HDR.size + extra_len:], msg[:17])
    except Exception as e:      # noqa: BLE001
        raise E2EError("e2e authentication failed") from e


def peek(msg: bytes) -> tuple[int, bytes] | None:
    if len(msg) < _HDR.size or msg[0] not in TYPES:
        return None
    return msg[0], msg[1:17]


class ClientSession:
    """클라이언트 측. 첫 seal()은 INIT, 래칫 전에는 UP, 래칫 뒤에는 UP2."""

    def __init__(self, conn: bytes, svc_x25519: bytes, svc_mlkem: bytes):
        self.conn = conn
        self._e_sk, self.e_pk = C.x25519_keygen()
        ss2, self.ct = C.mlkem_encaps(svc_mlkem)
        self.k_up, self.k_down = _keys(C.x25519(self._e_sk, svc_x25519), ss2, conn, self.e_pk, self.ct, svc_x25519)
        self._ek_seed, self.ek_pk = C.mlkem_keygen()      # 일회용 ML-KEM (래칫용)
        self.k2_up = self.k2_down = None
        self.sent_init = False

    @property
    def ratcheted(self) -> bool:
        return self.k2_up is not None

    def seal(self, cell: bytes) -> bytes:
        if not self.sent_init:
            self.sent_init = True
            ts = struct.pack(">Q", int(time.time()))      # AEAD 안: 위조·변조 불가
            return _seal(self.k_up, T_INIT, self.conn, ts + self.ek_pk + cell, self.e_pk + self.ct)
        if self.ratcheted:
            return _seal(self.k2_up, T_UP2, self.conn, cell)
        return _seal(self.k_up, T_UP, self.conn, cell)

    def open(self, msg: bytes) -> bytes:
        t = msg[0]
        if msg[1:17] != self.conn:
            raise E2EError("unexpected e2e message")
        if t == T_DOWN_R:
            if not self.ratcheted:
                off = _HDR.size
                e_s, ct2 = msg[off:off + 32], msg[off + 32:off + RATCHET_EXTRA]
                try:
                    dh = C.x25519(self._e_sk, e_s)
                    ss_kem = C.mlkem_decaps(self._ek_seed, ct2)
                except Exception as e:      # noqa: BLE001
                    raise E2EError("bad ratchet") from e
                k2u, k2d = _ratchet_keys(dh, ss_kem, self.conn, self.e_pk, e_s, ct2, self.k_up, self.k_down)
                pt = _open(k2d, msg, RATCHET_EXTRA)          # 인증에 성공한 뒤에만 래칫을 확정한다
                self.k2_up, self.k2_down = k2u, k2d
                self._e_sk = self._ek_seed = None            # 일회용 비밀키 삭제 → 전방향 안전성
                return pt
            return _open(self.k2_down, msg, RATCHET_EXTRA)
        if t == T_DOWN2:
            if not self.ratcheted:
                raise E2EPending("DOWN2 before ratchet")
            return _open(self.k2_down, msg)
        if t == T_DOWN and not self.ratcheted:
            return _open(self.k_down, msg)
        raise E2EError("unexpected e2e message")


UP_GRACE = 120          # 초
UP_GRACE_MAX = 64


class ServerSession:
    def __init__(self, conn: bytes, k_up: bytes, k_down: bytes):
        self.conn, self.k_up, self.k_down = conn, k_up, k_down
        self.k2_up = self.k2_down = None
        self.ratchet_hdr = b""          # 첫 응답(DOWN_R)에 실을 e_s ‖ ct2
        self.sent_ratchet = False
        # 클라이언트의 첫 UP2를 받은 시각. 그 뒤로 옛 키(UP)는 받지 않는다. 단, 래칫 전에 봉인되어 늦게 도착한 UP
        # (믹스넷은 순서를 바꾼다)는 UP_GRACE 동안 UP_GRACE_MAX개까지 받는다. Rust와 같다.
        self.client_ratcheted: float | None = None
        self.late_up = 0

    @classmethod
    def accept(cls, msg: bytes, x25519_sk: bytes, mlkem_seed: bytes) -> tuple["ServerSession", bytes]:
        if msg[0] != T_INIT:
            raise E2EError("not an INIT")
        conn = msg[1:17]
        off = _HDR.size
        e_pk, ct = msg[off:off + 32], msg[off + 32:off + INIT_EXTRA]
        try:
            ss1 = C.x25519(x25519_sk, e_pk)
            ss2 = C.mlkem_decaps(mlkem_seed, ct)
        except Exception as e:      # noqa: BLE001
            raise E2EError("bad INIT") from e
        k_up, k_down = _keys(ss1, ss2, conn, e_pk, ct, C.x25519_pub(x25519_sk))
        s = cls(conn, k_up, k_down)
        pt = _open(k_up, msg, INIT_EXTRA)
        if len(pt) < 8 + C.MLKEM_PK_LEN:
            raise E2EError("short INIT")
        ts = struct.unpack(">Q", pt[:8])[0]
        if abs(time.time() - ts) > INIT_MAX_AGE:
            raise E2EError("stale INIT (replay?)")
        ek_c = pt[8:8 + C.MLKEM_PK_LEN]
        # 래칫: 일회용 e_s와 클라이언트의 일회용 ML-KEM 키로 새 키를 만든다. e_s 비밀키는 이 함수 밖으로 나가지 않는다.
        try:
            es_sk, es_pk = C.x25519_keygen()
            dh = C.x25519(es_sk, e_pk)
            ss_kem, ct2 = C.mlkem_encaps(ek_c)
        except Exception as e:      # noqa: BLE001
            raise E2EError("bad ratchet key") from e
        s.k2_up, s.k2_down = _ratchet_keys(dh, ss_kem, conn, e_pk, es_pk, ct2, k_up, k_down)
        s.ratchet_hdr = es_pk + ct2
        del es_sk, dh, ss_kem
        return s, pt[8 + C.MLKEM_PK_LEN:]

    def open(self, msg: bytes) -> bytes:
        t = msg[0]
        if msg[1:17] != self.conn:
            raise E2EError("unexpected e2e message")
        if t == T_UP2:
            pt = _open(self.k2_up, msg)
            if self.client_ratcheted is None:
                self.client_ratcheted = time.monotonic()
            return pt
        if t == T_UP:
            if self.client_ratcheted is None:
                return _open(self.k_up, msg)
            if time.monotonic() - self.client_ratcheted < UP_GRACE and self.late_up < UP_GRACE_MAX:
                pt = _open(self.k_up, msg)
                self.late_up += 1
                return pt
        raise E2EError("unexpected e2e message")

    def seal(self, cell: bytes) -> bytes:
        if not self.sent_ratchet:
            self.sent_ratchet = True
            return _seal(self.k2_down, T_DOWN_R, self.conn, cell, self.ratchet_hdr)
        return _seal(self.k2_down, T_DOWN2, self.conn, cell)
