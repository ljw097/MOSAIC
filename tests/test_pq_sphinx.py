"""패킷 포맷 v2(하이브리드 PQ Sphinx)가 실제로 막는 것을 v1과 나란히 보여 준다.

위협: 악성 노드가 자기가 중계한 패킷을 녹화해 두었다가, 양자컴퓨터로 다른 노드들이 디렉터리에 공개한
X25519 epoch 공개키에서 비밀키를 계산한다. 테스트에서는 이 공격자를 "모든 노드의 X25519 비밀키를 가진
공격자"로 모델링한다.
"""
import os

import pytest

from mosaic import crypto as C
from mosaic import sphinx as S
from mosaic.sphinx import HopKey

from . import legacy_sphinx_v1 as V1


def _route(n, ids):
    routes = [S.Routing(S.RELAY, 10, ids[i + 1], b"") for i in range(n - 1)]
    routes.append(S.Routing(S.DELIVER_EXIT, 0, b"dest-website-xyz", b""))
    return routes


def test_v1_is_fully_peeled_by_an_x25519_breaking_adversary():
    """v1: X25519 비밀키만 있으면 녹화한 패킷의 경로 전체와 최종 목적지가 드러난다."""
    n = 4
    keys = [C.x25519_keygen() for _ in range(n)]
    ids = [os.urandom(16) for _ in range(n)]
    hops = [V1.Hop(ids[i], keys[i][1]) for i in range(n)]
    pkt, _ = V1.create_packet(hops, [V1.Routing(r.flag, r.delay_ms, r.target, r.extra) for r in _route(n, ids)], b"x")
    recorded = pkt                              # 첫 믹스(악성)가 녹화
    stolen = [sk for sk, _pk in keys]           # 양자 공격: 공개키 → 비밀키
    learned = []
    for sk in stolen:
        p = V1.process_packet(sk, recorded)
        learned.append(p.routing.target)
        recorded = p.packet or recorded
    assert learned[-1] == b"dest-website-xyz"  # 목적지까지 소급해서 연결됨
    assert learned[:-1] == ids[1:]


def test_v2_resists_an_x25519_breaking_adversary():
    """v2: X25519 비밀키를 전부 가져도 ML-KEM을 못 깨면 첫 층조차 열리지 않는다."""
    n = 4
    keys = [S.keygen() for _ in range(n)]
    ids = [os.urandom(16) for _ in range(n)]
    pkt, _ = S.create_packet([S.Hop(ids[i], keys[i].pub) for i in range(n)], _route(n, ids), b"x")
    for k in keys:
        # X25519 비밀은 진짜, ML-KEM 비밀은 모름(다른 키로 대체)
        attacker_key = HopKey(k.x_sk, S.keygen().kem.private_bytes_raw())
        with pytest.raises(S.SphinxError):
            S.process_packet(attacker_key, pkt)
    # 정상 노드는 여전히 처리한다
    assert S.process_packet(keys[0], pkt).routing.target == ids[1]


def test_v2_also_resists_an_mlkem_only_break():
    """반대로 ML-KEM에 결함이 있어 그 비밀만 얻어도, X25519가 남아 있으면 열리지 않는다 (하이브리드)."""
    keys = [S.keygen() for _ in range(2)]
    ids = [os.urandom(16) for _ in range(2)]
    pkt, _ = S.create_packet([S.Hop(ids[i], keys[i].pub) for i in range(2)], _route(2, ids), b"x")
    attacker_key = HopKey(os.urandom(32), keys[0].kem.private_bytes_raw())
    with pytest.raises(S.SphinxError):
        S.process_packet(attacker_key, pkt)


def test_v2_hops_are_unlinkable_and_constant_size():
    n = 4
    keys = [S.keygen() for _ in range(n)]
    ids = [os.urandom(16) for _ in range(n)]
    pkt, _ = S.create_packet([S.Hop(ids[i], keys[i].pub) for i in range(n)], _route(n, ids), b"y" * 100)
    seen = [pkt]
    for k in keys[:-1]:
        pkt = S.process_packet(k, pkt).packet
        seen.append(pkt)
    for a, b in zip(seen, seen[1:]):
        assert len(a) == len(b) == S.PACKET_LEN
        # 헤더의 어떤 32바이트 조각도 다음 홉 패킷에 그대로 나타나지 않는다 (재암호화)
        chunks = {a[i:i + 32] for i in range(0, S.HEADER_LEN, 32)}
        assert not any(b[i:i + 32] in chunks for i in range(0, S.HEADER_LEN, 32))
        diff = sum(x != y for x, y in zip(a, b))
        assert diff > 0.95 * len(a)


def test_v2_kem_material_swap_is_detected():
    """홉 비밀은 e와 ct에 묶여 있다: 다른 패킷의 KEM 재료로 바꿔 끼우면 MAC이 깨진다."""
    k = S.keygen()
    nid = os.urandom(16)
    p1, _ = S.create_packet([S.Hop(nid, k.pub)], [S.Routing(S.DELIVER_EXIT, 0, b"", b"")], b"a")
    p2, _ = S.create_packet([S.Hop(nid, k.pub)], [S.Routing(S.DELIVER_EXIT, 0, b"", b"")], b"b")
    franken = p2[:S.KEM_LEN] + p1[S.KEM_LEN:]
    with pytest.raises(S.SphinxError):
        S.process_packet(k, franken)


def test_v2_sizes():
    assert S.MAX_HOPS == 4 and S.HEADER_LEN == 5888 and S.PACKET_LEN == 14080
    assert S.BUNDLE_LEN == 32 + C.MLKEM_PK_LEN
