"""2차 외부 보안 감사(정적 분석) 지적 사항과, 그 대조 과정에서 추가로 찾은 문제의 회귀 테스트."""
import pathlib
import random
import re
import time

import pytest

from mosaic import cells as K
from mosaic import crypto as C
from mosaic import e2e as E
from mosaic import split as P
from mosaic.browser.fetcher import CookieJar
from mosaic.browser.psl import is_public_suffix, site_of
from mosaic.client import independent_capacity, plan_paths
from mosaic.directory import Authority, Consensus, Descriptor, NodeKeys, ServiceKeys, build_consensus
from mosaic import directory as D
from mosaic.node import ReplayCache


# ---------------------------------------------------------------- MOSAIC-02: Public Suffix List
def test_psl_site_isolation():
    assert site_of("shop.attacker.co.nz") == "attacker.co.nz"
    assert site_of("portal.victim.co.nz") == "victim.co.nz"           # 전에는 둘 다 "co.nz"
    assert site_of("alice.github.io") != site_of("bob.github.io")     # 사설 접미사도 PSL을 따른다
    assert site_of("m.naver.co.kr") == "naver.co.kr"
    assert site_of("127.0.0.1") == "127.0.0.1"
    assert is_public_suffix("co.nz") and is_public_suffix("com") and not is_public_suffix("victim.co.nz")


def test_public_suffix_domain_cookie_rejected():
    jar = CookieJar()
    top = site_of("shop.attacker.co.nz")
    jar.store(top, "shop.attacker.co.nz", ["track=1; Domain=co.nz"])
    jar.store(top, "shop.attacker.co.nz", ["evil=1; Domain=victim.co.nz"])   # 다른 등록 도메인도 무효
    assert jar.header(top, "portal.victim.co.nz") == ""
    assert jar.header(top, "shop.attacker.co.nz") == ""
    jar.store(top, "shop.attacker.co.nz", ["ok=1; Domain=attacker.co.nz"])   # 자기 등록 도메인은 허용
    assert jar.header(top, "www.attacker.co.nz") == "ok=1"


def test_cookie_path_and_expiry():
    jar = CookieJar()
    jar.store("ex.com", "ex.com", ["a=1; Path=/app", "b=2", "c=3; Expires=Wed, 01 Jan 2020 00:00:00 GMT"],
              path="/index.html")
    assert jar.header("ex.com", "ex.com", path="/app/x") == "a=1; b=2"
    assert jar.header("ex.com", "ex.com", path="/application") == "b=2"     # /app은 /application과 다르다
    assert "c=" not in jar.header("ex.com", "ex.com", path="/")
    jar.store("ex.com", "ex.com", ["s=1; Max-Age=1"])
    jar.jars["ex.com"][("ex.com", "/", "s")].expires = time.time() - 1      # 만료된 것으로
    assert "s=" not in jar.header("ex.com", "ex.com")


# ---------------------------------------------------------------- MOSAIC-03: INIT 전 대기열
def _receiver():
    from mosaic.service import E2EReceiver

    class Rx(E2EReceiver):
        async def send_packet(self, first_hop, packet):
            pass

    k = ServiceKeys.generate()
    return Rx(k.x25519_sk, k.mlkem_seed, ("127.0.0.1", 9)), k


def test_pre_init_queue_caps_are_enforced_before_insert(monkeypatch):
    import mosaic.service as S
    monkeypatch.setattr(S, "MAX_PENDING_CONNS", 50)
    monkeypatch.setattr(S, "MAX_PENDING_BYTES", 10_000)
    rx, _ = _receiver()
    for i in range(500):                                  # 서로 다른 연결 id로 인증 전 UP 폭주
        conn = i.to_bytes(16, "big")
        rx._on_message(bytes([E.T_UP]) + conn + b"\0" * 12 + b"x" * 64)
    assert len(rx.waiting) <= 50                          # 전에는 setdefault가 먼저 돌아 상한을 넘었다
    assert rx.waiting_bytes <= 10_000
    assert rx.stats["pending_rejected"] > 0
    conn = (1).to_bytes(16, "big")
    for _ in range(200):
        rx._on_message(bytes([E.T_UP]) + conn + b"\0" * 12 + b"y" * 64)
    assert len(rx.waiting.get(conn, [])) <= S.PENDING_LIMIT
    assert rx.waiting_bytes == sum(len(m) for q in rx.waiting.values() for _t, m in q)


# ---------------------------------------------------------------- MOSAIC-04: 재조립기 상한
def test_reassembler_hard_limits():
    r = P.Reassembler(max_pending=100, max_bytes=10**9)
    for i in range(1000):                                  # 45초 안에 서로 다른 msg_id 폭주 (k개가 안 모임)
        r.add(P.split(b"x" * 100, 3, 4, msg_id=i.to_bytes(16, "big"))[0])
    assert len(r.pending) <= 100 and r.stats["rejected"] >= 900

    r = P.Reassembler(max_pending=10**6, max_bytes=50_000)
    for i in range(1000):
        r.add(P.split(b"x" * 3000, 2, 3, msg_id=i.to_bytes(16, "big"))[0])
    assert r.bytes <= 50_000 and r.stats["rejected"] > 0


def test_reassembler_combination_explosion_capped():
    r = P.Reassembler()
    frags = P.split(b"m" * 500, 8, 16)
    for f in frags:                                         # 조각을 모두 위조 → 어떤 조합도 인증에 실패
        f.piece = bytes(len(f.piece))
    t0 = time.time()
    for f in frags:
        assert r.add(f) is None
    assert time.time() - t0 < 2.0                           # C(16,8)=12870 조합을 다 시도하지 않는다
    assert frags[0].msg_id not in r.pending


# ---------------------------------------------------------------- MOSAIC-06: CSPRNG
def test_no_mersenne_twister_in_protocol_code():
    from mosaic.rand import rng
    assert isinstance(rng, random.SystemRandom)
    root = pathlib.Path(__file__).resolve().parents[1] / "mosaic"
    offenders = [str(p) for p in root.rglob("*.py") if p.name != "rand.py"
                 and re.search(r"(^import random$|\brandom\.(choice|shuffle|sample|random|randint|randrange|expovariate)\()",
                               p.read_text(), re.M)]
    assert offenders == []


# ---------------------------------------------------------------- M-01: 재전송 캐시
def test_replay_cache_never_forgets_and_fails_closed():
    rc = ReplayCache(limit=1000)
    first = C.rand(32)
    assert rc.check(first) == ReplayCache.OK
    for _ in range(999):
        rc.check(C.rand(32))
    assert rc.check(C.rand(32)) == ReplayCache.FULL          # 가득 차면 거부 (전에는 옛 기록을 버렸다)
    assert rc.check(first) == ReplayCache.REPLAY             # 처음 본 태그는 여전히 기억


# ---------------------------------------------------------------- MOSAIC-05 + 추가: 합의
def _doc(auth_sk, descs_json):
    a = Authority(auth_sk, "127.0.0.1", 0, allow_private_hosts=True)
    doc = {"epoch": 1, "descriptors": descs_json, "services": []}
    from mosaic.directory import canonical
    return a.pk, {"authority": a.pk.hex(), "doc": doc, "sig": C.ed_sign(auth_sk, b"MOSAIC-consensus" + canonical(doc)).hex()}


def test_malformed_records_do_not_break_consensus():
    good = [Descriptor.create(NodeKeys.generate(), r, "10.9.0.1", i + 1).to_json()
            for i, r in enumerate(["gateway", "mix", "mix", "mix", "exit"])]
    sks = [C.ed_keygen()[0] for _ in range(3)]
    pk1, d1 = _doc(sks[0], good + [{"node_id": 7}, {"garbage": True}, "not-a-dict"])   # 서명은 맞지만 형식이 깨짐
    pk2, d2 = _doc(sks[1], good)
    pk3, d3 = _doc(sks[2], good)
    broken = {"authority": "zz", "doc": None, "sig": "??"}                             # 문서 전체가 깨짐
    c = build_consensus([broken, d1, d2, d3], [pk1, pk2, pk3], 2)
    assert len(c.nodes) == 5 and c.usable()


def test_single_authority_cannot_double_vote():
    rogue = Descriptor.create(NodeKeys.generate(), "exit", "10.66.6.6", 9).to_json()
    honest = [Descriptor.create(NodeKeys.generate(), r, "10.9.0.1", i + 1).to_json()
              for i, r in enumerate(["gateway", "mix", "mix", "mix", "exit"])]
    sks = [C.ed_keygen()[0] for _ in range(3)]
    pk1, d1 = _doc(sks[0], honest + [rogue, rogue, rogue])     # 같은 기술자를 여러 번 넣어 혼자 임계값을 노림
    pk2, d2 = _doc(sks[1], honest)
    pk3, d3 = _doc(sks[2], honest)
    c = build_consensus([d1, d2, d3], [pk1, pk2, pk3], 2)
    assert bytes.fromhex(rogue["node_id"]) not in c.nodes


# ---------------------------------------------------------------- 경로 독립성 · Sybil
def _consensus(layer_specs):
    """layer_specs: 계층별 (family, host) 목록."""
    nodes = {}
    for role, fam, host in [("gateway", "", "10.0.0.1"), ("exit", "", "10.0.0.2")] + \
            [("mix", f, h) for spec in layer_specs for f, h in spec]:
        d = Descriptor.create(NodeKeys.generate(), role, host, 1, family=fam)
        nodes[d.node_id] = d
    c = Consensus(1, nodes)
    c.assign_layers()
    return c


def _assert_disjoint(c, plan, exclude=frozenset()):
    seen = set()
    for d in [h for p in plan.mixes for h in p] + plan.finals:
        g = c.group(d.node_id)
        assert g not in exclude and g not in seen            # 그룹 하나는 메시지당 조각 하나까지
        seen.add(g)


def test_family_and_subnet_grouping_limits_fanout():
    fam = [("opA", "10.0.0.1")] * 6 + [("", f"10.0.1.{i}") for i in range(3)]   # 운영자 A가 노드 6개를 돌린다
    c = _consensus([fam])                                    # 계층 배정은 해시로 섞인다
    cap = independent_capacity(c)
    assert cap >= 1
    for _ in range(50):
        _assert_disjoint(c, plan_paths(c, cap))
    assert plan_paths(c, cap + 1) is None                    # 그룹을 다시 쓰는 대체 경로는 없다


def test_family_cannot_split_a_network():
    """그룹 = (같은 패밀리 또는 같은 공인 /16)의 연결 성분. 패밀리 이름으로 한 /16을 나눌 수 없다."""
    a = Descriptor.create(NodeKeys.generate(), "mix", "8.8.4.4", 1, family="alpha")
    b = Descriptor.create(NodeKeys.generate(), "mix", "8.8.8.8", 1, family="beta")
    x = Descriptor.create(NodeKeys.generate(), "mix", "1.1.1.1", 1, family="alpha")
    y = Descriptor.create(NodeKeys.generate(), "mix", "9.9.9.9", 1)
    c = Consensus(1, {d.node_id: d for d in (a, b, x, y)})
    c.assign_layers()
    assert c.group(a.node_id) == c.group(b.node_id) == c.group(x.node_id)
    assert c.group(a.node_id) != c.group(y.node_id)


def test_groups_match_rust_rule():
    """Rust와 같은 대표(성분에서 가장 작은 node_id)."""
    ds = [Descriptor.create(NodeKeys.generate(), "mix", ip, 1, family=f)
          for ip, f in [("8.8.4.4", ""), ("8.8.8.8", "z"), ("1.1.1.1", "z"), ("10.0.0.1", "")]]
    g = D.independence_groups({d.node_id: d for d in ds})
    comp = sorted(d.node_id for d in ds[:3])
    assert {g[d.node_id] for d in ds[:3]} == {"grp:" + comp[0].hex()}
    assert g[ds[3].node_id] == "grp:" + ds[3].node_id.hex()


def test_host_names_are_rejected():
    named = Descriptor.create(NodeKeys.generate(), "mix", "mix1.example.org", 1)
    assert not named.verify()                                # 기술자 주소는 IP 리터럴만


def test_endpoint_exits_are_independent():
    nodes = [Descriptor.create(NodeKeys.generate(), "gateway", "10.0.9.1", 1)]
    nodes += [Descriptor.create(NodeKeys.generate(), "mix", f"10.0.8.{i}", 1) for i in range(9)]
    nodes += [Descriptor.create(NodeKeys.generate(), "exit", "10.0.0.1", i + 1, family="opX") for i in range(3)]
    nodes += [Descriptor.create(NodeKeys.generate(), "exit", "10.0.0.2", 9)]
    c = Consensus(1, {d.node_id: d for d in nodes})
    c.assign_layers()
    exits = c.by_role("exit")
    assert independent_capacity(c, exits) == 2
    for _ in range(20):
        _assert_disjoint(c, plan_paths(c, 2, exits))
    assert plan_paths(c, 3, exits) is None


def test_authority_subnet_limit_and_allowlist():
    sk, _ = C.ed_keygen()
    a = Authority(sk, "127.0.0.1", 0, max_per_subnet=2, allow_private_hosts=True, verify_reachability=False)
    for i in range(5):
        d = Descriptor.create(NodeKeys.generate(), "mix", f"45.33.32.{i + 1}", 7000)
        if a.admit(d):
            a.add_descriptor(d, at=0)
    assert len(a.descs) == 2                                 # 같은 /24에서는 2개까지만
    assert a.admit(Descriptor.create(NodeKeys.generate(), "mix", "45.79.1.1", 7000))
    assert a.admit(Descriptor.create(NodeKeys.generate(), "mix", "127.0.0.1", 7000))   # 테스트망 주소는 제한 없음
    assert not a.admit(Descriptor.create(NodeKeys.generate(), "mix", "0.0.0.0", 7000))
    strict = Authority(sk, "127.0.0.1", 0, verify_reachability=False)
    assert not strict.admit(Descriptor.create(NodeKeys.generate(), "mix", "127.0.0.1", 7000))  # 사설 주소는 거부
    k = NodeKeys.generate()
    b = Authority(sk, "127.0.0.1", 0, allowlist={k.identity_pk}, allow_private_hosts=True, verify_reachability=False)
    assert b.admit(Descriptor.create(k, "mix", "127.0.0.1", 1))
    assert not b.admit(Descriptor.create(NodeKeys.generate(), "mix", "127.0.0.1", 1))


def test_family_is_signed():
    d = Descriptor.create(NodeKeys.generate(), "mix", "10.0.0.1", 1, family="opA")
    assert d.verify()
    d.family = "opB"
    assert not d.verify()


# ---------------------------------------------------------------- 서비스 전방향 안전성 (래칫)
def _session_pair():
    k = ServiceKeys.generate()
    conn = b"c" * 16
    cli = E.ClientSession(conn, k.x25519_pk, k.mlkem_pk)
    init = cli.seal(K.Cell(K.C_OPEN, conn, 0, b'{"host":"x","port":1}').pack())
    srv, pt = E.ServerSession.accept(init, k.x25519_sk, k.mlkem_seed)
    return k, conn, cli, srv, init


def test_ratchet_protects_data_after_long_term_key_compromise():
    k, conn, cli, srv, init = _session_pair()
    down_r = srv.seal(b"CONNECTED")
    later_down = srv.seal(b"server secret")
    assert down_r[0] == E.T_DOWN_R and later_down[0] == E.T_DOWN2
    assert cli.open(down_r) == b"CONNECTED" and cli.ratcheted
    assert cli._e_sk is None and cli._ek_seed is None        # 일회용 비밀키 삭제
    up = cli.seal(b"client secret")
    assert up[0] == E.T_UP2 and srv.open(up) == b"client secret"
    assert cli.open(later_down) == b"server secret"

    # 공격자: 녹화한 트래픽 + 나중에 유출된 서비스 장기 키
    stolen, _ = E.ServerSession.accept(init, k.x25519_sk, k.mlkem_seed)   # INIT(접속 요청)은 풀린다
    for msg, key in ((up, stolen.k_up), (later_down, stolen.k_down), (down_r, stolen.k_down)):
        with pytest.raises(E.E2EError):
            E._open(key, msg)
        with pytest.raises(E.E2EError):
            E._open(key, msg, E.RATCHET_EXTRA)
    assert stolen.k2_up != srv.k2_up                          # 재수락해도 같은 래칫 키를 얻지 못한다 (e_s는 무작위·삭제)


def test_ratchet_reordering_and_downgrade():
    k, conn, cli, srv, init = _session_pair()
    down_r = srv.seal(b"first")
    early = srv.seal(b"second")
    with pytest.raises(E.E2EPending):                        # DOWN2가 DOWN_R보다 먼저 도착
        cli.open(early)
    cli.open(down_r)
    assert cli.open(early) == b"second"
    srv.open(cli.seal(b"x"))                                  # UP2 이후
    # 래칫 전에 봉인된 UP가 UP2보다 늦게 도착할 수 있다 (믹스넷은 순서를 바꾼다): 유예 안에서는 받는다
    assert srv.open(E._seal(srv.k_up, E.T_UP, conn, b"late")) == b"late"
    old_style = E._seal(srv.k_up, E.T_UP, conn, b"downgrade")
    srv.late_up = E.UP_GRACE_MAX
    with pytest.raises(E.E2EError):                           # 유예 수를 넘으면 옛 키(UP) 거부
        srv.open(old_style)
    srv.late_up, srv.client_ratcheted = 0, srv.client_ratcheted - E.UP_GRACE
    with pytest.raises(E.E2EError):                           # 유예 시간이 지나도 거부
        srv.open(old_style)
