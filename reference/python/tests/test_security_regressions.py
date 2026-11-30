"""보안 재검토에서 찾은 문제들의 회귀 테스트."""
import asyncio
import time

from mosaic import wire as W
from mosaic.browser.fetcher import CookieJar
from mosaic.directory import Authority, Descriptor, NodeKeys, fetch_consensus
from mosaic.node import Node
from mosaic import crypto as C


def test_mailbox_cannot_be_hijacked_with_public_id():
    """서비스 intro의 우편함 id는 공개된다. id만으로 REGISTER해도 그 우편함을 가로챌 수 없다."""
    async def run():
        sk, _ = C.ed_keygen()
        auth = Authority(sk, "127.0.0.1", 0, allow_private_hosts=True)
        gw = Node(NodeKeys.generate(), "gateway", "127.0.0.1", 0, [], 1, loop_rate=0, downstream_rate=200)
        gw.server = await asyncio.start_server(gw._on_conn, "127.0.0.1", 0)
        port = gw.server.sockets[0].getsockname()[1]
        k = gw.keys
        secret = b"S" * 32
        victim_id = W.mailbox_id(secret)

        owner = await W.connect("127.0.0.1", port, k.link_pk, k.mlkem_pk)
        await owner.send(W.F_REGISTER, secret)
        attacker = await W.connect("127.0.0.1", port, k.link_pk, k.mlkem_pk)
        await attacker.send(W.F_REGISTER, victim_id.ljust(32, b"\0"))     # 옛 방식: 공개 id를 그대로
        await asyncio.sleep(0.2)
        assert gw.mailboxes[victim_id].link is not None
        gw.mailboxes[victim_id].put(b"\x01" * 8 + b"secret-payload".ljust(2048, b"\0"))

        async def first_deliver(link):
            for _ in range(200):
                t, body = await link.recv()
                if t == W.F_DELIVER:
                    return body
            return None

        got = await asyncio.wait_for(first_deliver(owner), 5)
        assert got and b"secret-payload" in got
        # 공격자 링크로는 더미만 온다
        for _ in range(20):
            t, _b = await asyncio.wait_for(attacker.recv(), 5)
            assert t == W.F_DUMMY
        owner.close(); attacker.close()
        for t in gw.tasks:
            t.cancel()
        gw.server.close()
        del auth

    asyncio.run(run())


def test_consensus_larger_than_64kb():
    """노드가 많아 합의 문서가 64KB를 넘어도 받을 수 있어야 한다 (전에는 노드 20여 개에서 실패)."""
    async def run():
        sk, _ = C.ed_keygen()
        a = Authority(sk, "127.0.0.1", 0, allow_private_hosts=True)
        a.server = await asyncio.start_server(a._handle, "127.0.0.1", 0)
        port = a.server.sockets[0].getsockname()[1]
        roles = ["gateway"] * 5 + ["mix"] * 45 + ["exit"] * 10
        for i, r in enumerate(roles):
            d = Descriptor.create(NodeKeys.generate(), r, "10.0.0.1", 7000 + i)
            a.add_descriptor(d, at=0)
        c = await fetch_consensus([("127.0.0.1", port, a.pk)], 1)
        assert len(c.nodes) == 60 and c.usable()
        a.server.close()

    asyncio.run(run())


def test_secure_cookies_never_sent_over_http():
    jar = CookieJar()
    jar.store("ex.com", "ex.com", ["sid=1; Secure; HttpOnly", "pref=dark"], secure=True)
    assert jar.header("ex.com", "ex.com", secure=True) == "sid=1; pref=dark"
    assert jar.header("ex.com", "ex.com", secure=False) == "pref=dark"        # 평문이면 Secure 쿠키 제외
    jar.store("ex.com", "ex.com", ["evil=1; Secure"], secure=False)           # 평문 응답이 Secure 쿠키를 심을 수 없다
    assert "evil" not in jar.header("ex.com", "ex.com")
    jar.store("ex.co.kr", "a.ex.co.kr", ["x=1; Domain=co.kr"], secure=True)   # 공개 접미사 도메인 쿠키 거부
    assert jar.header("ex.co.kr", "other.co.kr") == ""
    jar.store("ex.com", "ex.com", ["pref=; Max-Age=0"], secure=True)          # 삭제
    assert jar.header("ex.com", "ex.com") == "sid=1"


def test_decompression_bomb_is_bounded():
    """압축 폭탄: 30 KB gzip이 30 MB로 풀리는 응답은 상한(MAX_BODY)에서 거부된다."""
    import gzip

    import pytest

    from mosaic.browser.fetcher import MAX_BODY, FetchError, decompress
    assert decompress("gzip", gzip.compress(b"hello")) == b"hello"
    bomb = gzip.compress(b"\0" * (MAX_BODY + (5 << 20)))
    assert len(bomb) < 100_000
    with pytest.raises(FetchError):
        decompress("gzip", bomb)


def test_deliveries_do_not_create_mailboxes_and_idle_ones_are_collected(monkeypatch):
    """5차 검토: 등록되지 않은 우편함으로 온 전달은 아무것도 만들지 않는다. 전역 바이트 예산이 있고, 링크 없이
    TTL이 지난 우편함은 메시지와 함께 지운다."""
    from mosaic import node as N
    from mosaic import sphinx as S
    from mosaic import directory as D

    async def run():
        gw = Node(NodeKeys.generate(), "gateway", "127.0.0.1", 0, [], 1, loop_rate=0, downstream_rate=0.1)
        e = D.current_epoch()
        key = gw.epoch_keys[e][0]

        def pkt(mid):
            hops = [S.Hop(gw.keys.node_id, key.pub)]
            return S.create_packet(hops, [S.Routing(S.DELIVER_MAILBOX, 0, mid, b"\0" * 8)], b"reply")[0]

        stranger = b"x" * 16
        for _ in range(5):
            gw.on_packet(pkt(stranger))
        assert stranger not in gw.mailboxes and gw.stats["no_mailbox"] == 5 and gw.mailbox_bytes == 0

        mid = b"m" * 16
        gw.mailboxes[mid] = N.Mailbox()                  # REGISTER가 만든 것과 같다 (링크 없음)
        one = len(W.pack_deliver(b"\0" * 8, b"\0" * S.PAYLOAD_LEN))
        monkeypatch.setattr(N, "MAILBOX_BUDGET", 3 * one)
        for _ in range(6):
            gw.on_packet(pkt(mid))
        assert gw.mailbox_bytes <= 3 * one and gw.stats["overload_dropped"] >= 3

        gw.mailboxes[mid].idle_since = time.time() - N.MAILBOX_TTL - 1
        gw.gc_mailboxes()
        assert mid not in gw.mailboxes and gw.mailbox_bytes == 0
    asyncio.run(run())


def test_upstream_proxy_cannot_reach_private_destinations():
    """업스트림 프록시가 있어도 사설·루프백 목적지는 프록시에 닿기 전에 거부하고, 프록시에는 출구가 검사한 IP만 묻는다."""
    from mosaic.exit import ExitService, valid_host

    async def run():
        seen = []

        async def proxy(r, w):
            seen.append((await r.readline()).decode().strip())
            while (await r.readline()) not in (b"\r\n", b""):
                pass
            w.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await w.drain()
            w.close()

        srv = await asyncio.start_server(proxy, "127.0.0.1", 0)
        x = ExitService(allow_private=False, upstream_proxy=("127.0.0.1", srv.sockets[0].getsockname()[1]))
        for host in ("127.0.0.1", "localhost", "10.0.0.1", "169.254.169.254", "::1"):
            try:
                await x._connect(host, 80)
                raise AssertionError(host)
            except PermissionError:
                pass
        assert seen == []
        r, w = await x._connect("1.1.1.1", 443)
        w.close()
        assert seen == ["CONNECT 1.1.1.1:443 HTTP/1.1"]
        assert not valid_host("evil.org:80 HTTP/1.1\r\nX: 1") and valid_host("example.org")
        srv.close()
    asyncio.run(run())


def test_key_files_open_to_others_are_refused(tmp_path):
    """외부 감사 MOSAIC-05: 다른 사용자가 읽을 수 있는 키 파일은 경고가 아니라 거부."""
    import os
    import pytest
    p = str(tmp_path / "node.key")
    NodeKeys.load_or_create(p)
    assert os.stat(p).st_mode & 0o777 == 0o600
    os.chmod(p, 0o644)
    with pytest.raises(PermissionError):
        NodeKeys.load_or_create(p)


def test_threshold_defaults_to_majority():
    """외부 감사 MOSAIC-03: 권한 서버가 여럿이면 기본 임계값은 과반수."""
    from types import SimpleNamespace
    from mosaic.cli import _threshold
    assert _threshold(SimpleNamespace(authority=["a"] * 3, threshold=None)) == 2
    assert _threshold(SimpleNamespace(authority=["a"], threshold=None)) == 1
    assert _threshold(SimpleNamespace(authority=["a"] * 5, threshold=None)) == 3


def test_python_nodes_authenticate_their_links():
    """외부 감사 MOSAIC-01: 노드가 연 링크의 첫 프레임은 바인딩에 서명한 F_AUTH다."""
    async def run():
        got = []

        async def on_conn(r, w):
            k = target.keys
            link = await W.accept(r, w, k.link_sk, k.mlkem_seed)
            got.append((await link.recv(), link.binding))

        target = Node(NodeKeys.generate(), "mix", "127.0.0.1", 0, [], 1, loop_rate=0)
        srv = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        me = Node(NodeKeys.generate(), "mix", "127.0.0.1", 0, [], 1, loop_rate=0)
        d = Descriptor.create(target.keys, "mix", "127.0.0.1", port)
        from mosaic.directory import Consensus
        me.consensus = Consensus(1, {d.node_id: d})
        await me.pool.get(d.node_id)
        for _ in range(50):
            if got:
                break
            await asyncio.sleep(0.05)
        (ftype, body), binding = got[0]
        assert ftype == W.F_AUTH and body[:16] == me.keys.node_id
        assert C.ed_verify(me.keys.identity_pk, body[16:80], W.auth_message(binding))
        srv.close()
    asyncio.run(run())


def test_exit_requires_open_first_and_caps_surbs():
    """외부 감사 7차: 세션의 첫 셀은 C_OPEN이어야 하고, 세션당 SURB 묶음 수에 상한이 있다."""
    from mosaic import cells as K
    from mosaic import sphinx as S
    from mosaic.exit import ExitService, MAX_SURB_SETS

    def surbs(sid, seq, n):
        k = S.keygen()
        hop = [S.Hop(os.urandom(16), k.pub)]
        surb, _ = S.create_surb(hop, [S.Routing(S.DELIVER_MAILBOX, 0, os.urandom(16), os.urandom(8))])
        return K.Cell(K.C_SURBS, sid, seq, K.pack_surb_sets([[surb] * 2] * n, 0))

    async def run():
        x = ExitService(allow_private=True)
        x.sink = lambda *a: None
        sid = os.urandom(16)
        x.on_cell(surbs(sid, 0, 3))
        assert sid not in x.sessions                       # OPEN 없이 시작한 세션은 없앤다
        from mosaic.exit import Session
        sid = os.urandom(16)
        s = x.sessions[sid] = Session(sid)
        s.opened, s.next_up = True, 1                      # C_OPEN을 이미 처리한 세션
        for seq in range(1, 30):
            x.on_cell(surbs(sid, seq, 4))
        assert len(x.sessions[sid].surb_sets) <= MAX_SURB_SETS
    import os
    asyncio.run(run())


def test_consensus_votes_per_period_and_stale_refused():
    from mosaic.directory import build_consensus, canonical, consensus_fresh, period_start
    import pytest

    def sign_document(sk, body):
        return {"authority": C.ed25519.Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw().hex(),
                "doc": body, "sig": C.ed_sign(sk, b"MOSAIC-consensus" + canonical(body)).hex()}
    ks = [C.ed_keygen() for _ in range(3)]
    descs = [Descriptor.create(NodeKeys.generate(), r, "10.9.0.1", i + 1).to_json()
             for i, r in enumerate(["gateway", "mix", "mix", "mix", "exit"])]
    doc = lambda k, va: sign_document(k[0], {"epoch": 1, "valid_after": va, "descriptors": descs, "services": []})
    with pytest.raises(RuntimeError):                       # 서로 다른 주기의 문서는 합쳐 세지 않는다
        build_consensus([doc(ks[0], 1000), doc(ks[1], 2000)], [k[1] for k in ks[:2]], 2)
    c = build_consensus([doc(ks[0], 1000), doc(ks[1], 2000), doc(ks[2], 2000)], [k[1] for k in ks], 2)
    assert c.valid_after == 2000 and len(c.nodes) == 5
    assert consensus_fresh(period_start()) and not consensus_fresh(period_start() - 7200)


def test_socks_handshake_timeout_and_cap(monkeypatch):
    """외부 감사 F-02: 아무것도 보내지 않는 SOCKS 연결은 제한 시간 뒤 닫히고, 동시 연결에는 상한이 있다."""
    from mosaic import socks as SK

    async def run():
        monkeypatch.setattr(SK, "HANDSHAKE_TIMEOUT", 0.3)
        monkeypatch.setattr(SK, "MAX_CONNS", 2)
        srv = SK.SocksServer(client=None, port=0)
        await srv.start()
        port = srv.server.sockets[0].getsockname()[1]
        conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        third = await asyncio.wait_for(conns[2][0].read(1), 1)
        assert third == b"", "a connection over the cap is closed at once"
        first = await asyncio.wait_for(conns[0][0].read(1), 2)
        assert first == b"", "a silent connection is closed after the handshake timeout"
        srv.server.close()
    asyncio.run(run())


def test_reassembler_done_cap_is_fail_closed_and_unopened_sessions_unrecorded():
    """외부 감사 9차: 완료 기록 상한은 진짜 상한이고(넘치면 새 메시지 거부, 옛 기록은 지우지 않는다), OPEN되지 않은
    세션은 닫힌 id 기록을 남기지 않는다."""
    import os
    from mosaic import cells as K
    from mosaic import split as P
    from mosaic.exit import ExitService
    r = P.Reassembler(max_done=10)
    first = None
    for i in range(10):
        frags = P.split(bytes([i]) * 100, 1, 2)
        first = first or frags[1]
        assert r.add(frags[0]) is not None
    assert r.add(P.split(b"one too many", 1, 1)[0]) is None and len(r.done) == 10
    assert r.add(first) is None                      # 완료된 메시지의 재전송은 여전히 막힌다

    async def run():
        x = ExitService(allow_private=True)
        for _ in range(200):
            x.on_cell(K.Cell(K.C_DATA, os.urandom(16), 0, b"x"))
        assert not x.sessions and not x.closed_ids
    asyncio.run(run())
