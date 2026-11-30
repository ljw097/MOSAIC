import asyncio
import time

import pytest

from mosaic import crypto as C
from mosaic import wire as W
from mosaic.browser.sanitizer import Rewriter, sanitize_html
from mosaic.browser.server import site_of
from mosaic.directory import Authority, Descriptor, NodeKeys, build_consensus
from mosaic.node import ReplayCache


def test_replay_cache():
    rc = ReplayCache()
    assert not rc.seen(b"a")
    assert rc.seen(b"a")


def test_descriptor_signature():
    k = NodeKeys.generate()
    d = Descriptor.create(k, "mix", "127.0.0.1", 1)
    assert d.verify()
    d.port = 2
    assert not d.verify()


def _authority_doc(descs):
    sk, _ = C.ed_keygen()
    a = Authority(sk, "127.0.0.1", 0, allow_private_hosts=True)
    for d in descs:
        a.add_descriptor(d, at=0)
    return a, a.signed_document()


def test_consensus_threshold_blocks_rogue_authority():
    honest = [Descriptor.create(NodeKeys.generate(), r, "10.9.0.1", i + 1) for i, r in
              enumerate(["gateway", "mix", "mix", "mix", "exit"])]
    rogue_node = Descriptor.create(NodeKeys.generate(), "exit", "10.66.6.6", 9)
    a1, d1 = _authority_doc(honest)
    a2, d2 = _authority_doc(honest)
    a3, d3 = _authority_doc(honest + [rogue_node])
    c = build_consensus([d1, d2, d3], [a1.pk, a2.pk, a3.pk], 2)
    assert rogue_node.node_id not in c.nodes
    assert len(c.nodes) == 5 and c.usable()
    # 서명 위조된 문서는 무시
    d2["doc"]["descriptors"].append(rogue_node.to_json())
    with pytest.raises(RuntimeError):
        build_consensus([d2, d3], [a2.pk, a3.pk], 2)


def test_link_handshake_and_auth():
    async def run():
        k = NodeKeys.generate()
        got = asyncio.Queue()

        async def on(r, w):
            link = await W.accept(r, w, k.link_sk, k.mlkem_seed)
            got.put_nowait(await link.recv())

        srv = await asyncio.start_server(on, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        link = await W.connect("127.0.0.1", port, k.link_pk, k.mlkem_pk)
        await link.send(W.F_DUMMY, b"hi")
        t, body = await asyncio.wait_for(got.get(), 5)
        assert t == W.F_DUMMY and body.startswith(b"hi") and len(body) == W.FRAME_PT - 1
        # 잘못된 정적 키(사칭 노드) → 응답자 인증 실패
        other = NodeKeys.generate()
        with pytest.raises(W.LinkError):
            await W.connect("127.0.0.1", port, other.link_pk, k.mlkem_pk)
        srv.close()
    asyncio.run(run())


def test_sanitizer_removes_scripts_and_rewrites():
    doc = """<!doctype html><html><head><base href="https://cdn.example/"><script>alert(1)</script>
    <meta http-equiv="refresh" content="0;url=https://evil"><link rel="stylesheet" href="a.css">
    <link rel="preconnect" href="https://tracker"></head>
    <body onload="x()"><a href="javascript:alert(1)">j</a><a href="/p?q=1">p</a>
    <img src="//img.example/i.png" srcset="a.png 1x, b.png 2x" onerror="y()">
    <iframe src="https://ads"></iframe><div style="background:url(bg.png)">t</div>
    <form action="/s" method="post"><input name="q"></form><noscript><b>ns</b></noscript>
    <svg><use href="https://x/s.svg#a"/></svg><style>body{background:url('/z.png')} @import "i.css";</style>"""
    out = sanitize_html(doc, "https://site.example/dir/page", Rewriter("/T", "example"), "<div id=tb></div>")
    low = out.lower()
    for bad in ("<script", "alert(", "onload", "onerror", "<iframe", "http-equiv", "javascript:",
                "preconnect", "<base"):
        assert bad not in low, bad
    # 모든 URL이 로컬 프록시 경유
    import re
    for m in re.finditer(r'(?:href|src|action)="([^"]*)"', out):
        assert m.group(1).startswith("/T/"), m.group(1)
    assert "https%3A%2F%2Fcdn.example%2Fp%3Fq%3D1" in out             # <base> 반영
    assert "img.example%2Fi.png" in out and "b.png" in out
    assert 'url("/T/res?u=' in out and '@import "/T/res?u=' in out
    assert "__mosaic_u" in out and "<b>ns</b>" in out and "<div id=tb>" in out


def test_site_of():
    assert site_of("www.news.bbc.co.uk") == "bbc.co.uk"
    assert site_of("a.b.example.com") == "example.com"
    assert site_of("m.naver.co.kr") == "naver.co.kr"
    assert site_of("127.0.0.1") == "127.0.0.1"


def test_consensus_is_fixed_within_a_period(monkeypatch):
    """같은 주기 안에서는 언제 받아도 같은 노드 목록 (주기 시작 전에 등록된 기술자만).
    노드가 합류하는 동안 클라이언트와 믹스가 서로 다른 목록을 보면, 클라이언트가 고른 다음 홉을 믹스가 몰라
    패킷을 버린다 (새로 띄운 망의 패킷 손실 원인)."""
    import time as _t

    from mosaic import directory as D
    monkeypatch.setattr(D, "CONSENSUS_PERIOD", 60)
    monkeypatch.setattr(D, "EPOCH_LEN", 3600)
    now = [1_800_000_030.0]                      # 주기 [1_800_000_000, +60) 의 중간
    monkeypatch.setattr(_t, "time", lambda: now[0])
    sk, _ = C.ed_keygen()
    a = Authority(sk, "127.0.0.1", 0, allow_private_hosts=True)
    old = [Descriptor.create(NodeKeys.generate(), r, "10.9.0.1", i + 1) for i, r in enumerate(["gateway", "mix", "exit"])]
    for d in old:
        a.add_descriptor(d, at=1_799_999_990)    # 이번 주기 시작 전
    first = a.signed_document()
    late = Descriptor.create(NodeKeys.generate(), "mix", "10.9.0.1", 9)
    a.add_descriptor(late, at=now[0])            # 주기 중간에 합류
    now[0] += 20
    second = a.signed_document()
    assert first["doc"]["descriptors"] == second["doc"]["descriptors"]
    assert first["doc"]["valid_after"] == second["doc"]["valid_after"] == 1_800_000_000
    assert late.node_id.hex() not in str(second["doc"]["descriptors"])
    now[0] += 20                                 # 다음 주기
    third = a.signed_document()
    assert third["doc"]["valid_after"] == 1_800_000_060
    c = build_consensus([third], [a.pk], 1)
    assert late.node_id in c.nodes and not c.stale(now[0])
    assert c.stale(now[0] + 60)


def test_reregistration_mid_period_keeps_old_descriptor():
    """기술자를 주기 중간에 다시 등록해도(키 로테이션 등) 이번 주기 문서의 내용은 바뀌지 않는다.
    권한 서버들이 서로 다른 순간의 기술자를 실으면 다이제스트 투표가 갈려 노드가 합의에서 빠질 수 있다."""
    from mosaic import directory as D
    sk, _ = C.ed_keygen()
    a = Authority(sk, "127.0.0.1", 0, allow_private_hosts=True)
    k = NodeKeys.generate()
    d1 = Descriptor.create(k, "mix", "10.9.0.1", 1)
    a.add_descriptor(d1, at=0)
    doc1 = a.signed_document()["doc"]["descriptors"]
    d2 = Descriptor.create(k, "mix", "10.9.0.1", 2)     # 같은 노드, 다른 내용
    a.add_descriptor(d2)                          # 지금 등록 → 다음 주기부터
    doc2 = a.signed_document()["doc"]["descriptors"]
    assert doc1 == doc2 and doc2[0]["port"] == 1
    assert D.period_start() <= time.time()
