"""Round 13: public-address check on IPv6 forms that embed IPv4, and bounded endpoint relaying at the exit."""
import asyncio

from mosaic import split as P
from mosaic import exit as X
from mosaic.directory import is_global
from mosaic.endpoint import entry_header
from mosaic.exit import ExitService

PUBLIC = ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "64:ff9b::808:808", "2002:808:808::1"]
SPECIAL = ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "224.0.0.1", "192.88.99.1", "::1", "::",
           "::7f00:1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1",
           "2002:7f00:1::1", "2002:c0a8:101::1", "2001::1", "fec0::1", "fe80::1", "fd00::1", "ff02::1",
           "2001:db8::1"]


def test_is_global_matches_rust():
    assert all(is_global(a) for a in PUBLIC)
    assert not any(is_global(a) for a in SPECIAL)


def test_exit_refuses_embedded_private_ipv4():
    x = ExitService()
    assert not x._allowed("h", 443, "64:ff9b::7f00:1")
    assert not x._allowed("h", 443, "2002:a00:1::1")
    assert x._allowed("h", 443, "64:ff9b::808:808")


def _payload(port: int, fp: bytes) -> bytes:
    f = P.split(b"hello", 1, 1)[0]
    return b"\0" * 16 + entry_header("127.0.0.1", port, fp) + f.pack()


def test_endpoint_fragments_in_flight_are_capped():
    async def main():
        held = []

        async def hold(r, w):
            held.append(w)
            await asyncio.sleep(30)

        srv = await asyncio.start_server(hold, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        x = ExitService(allow_private=True)
        for i in range(X.MAX_ENDPOINT_INFLIGHT + 50):
            x.on_endpoint_payload(_payload(port, i.to_bytes(32, "big")))
        await asyncio.sleep(0.3)
        assert x.endpoint_stats["fragments_dropped"] >= 50
        assert x.endpoint_inflight <= X.MAX_ENDPOINT_INFLIGHT
        for t in asyncio.all_tasks() - {asyncio.current_task()}:
            t.cancel()
        srv.close()
    asyncio.run(main())


class _FakeLink:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def test_endpoint_table_evicts_least_recently_used_open_link(monkeypatch):
    monkeypatch.setattr(X, "MAX_ENDPOINT_LINKS", 4)
    x = ExitService()
    links = {}
    for i in range(4):
        k = ("127.0.0.1", 7000 + i, b"F" * 32)
        assert x._endpoint_room(k)
        x.endpoint_locks[k] = asyncio.Lock()
        links[k] = x.endpoint_links[k] = _FakeLink()
    first = ("127.0.0.1", 7000, b"F" * 32)
    x._endpoint_room(first)                         # used again: no longer the oldest
    assert x._endpoint_room(("127.0.0.1", 9999, b"F" * 32)), "a full table of open links doesn't refuse forever"
    assert len(x.endpoint_locks) <= 4
    oldest = ("127.0.0.1", 7001, b"F" * 32)
    assert links[oldest].closed and oldest not in x.endpoint_links
    assert not links[first].closed
