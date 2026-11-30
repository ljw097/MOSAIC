"""Round 15: the directory authority bounds connections per source and does cheap checks before outbound probes."""
import asyncio
import socket
import time

from mosaic import crypto as C
from mosaic import directory as D
from mosaic.directory import Authority, Descriptor, NodeKeys


async def _black_hole():
    """A listener that accepts and never answers (a link handshake there waits until it times out)."""
    dialled = []

    async def hold(r, w):
        dialled.append(w)
        await asyncio.sleep(30)

    srv = await asyncio.start_server(hold, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], dialled


def test_source_key_groups_ipv6_by_64():
    assert D._source_key("2001:db8:1:2::1") == D._source_key("2001:db8:1:2:ffff::9")
    assert D._source_key("::ffff:1.2.3.4") == "1.2.3.4"


def test_buckets_limit_per_source():
    b = D._Buckets(1.0)
    assert [b.take("a") for _ in range(3)] == [True, True, False]
    assert b.take("b")


def test_failed_probe_is_cached_per_identity():
    async def main():
        srv, port, dialled = await _black_hole()
        a = Authority(C.ed_keygen()[0], "127.0.0.1", 0, allow_private_hosts=True)
        k = NodeKeys.generate()
        assert not await a.reachable(Descriptor.create(k, "mix", "127.0.0.1", port))
        assert len(dialled) == 1
        t = time.monotonic()
        assert not await a.reachable(Descriptor.create(k, "mix", "127.0.0.1", port))
        assert time.monotonic() - t < 1 and len(dialled) == 1, "answered from the failure cache"
        assert not await a.reachable(Descriptor.create(NodeKeys.generate(), "mix", "127.0.0.1", port))
        assert len(dialled) == 2, "another identity at the same address is still checked"
        srv.close()
    asyncio.run(main())


def test_no_probe_without_room_for_a_new_identity():
    async def main():
        srv, port, dialled = await _black_hole()
        a = Authority(C.ed_keygen()[0], "127.0.0.1", 0, allow_private_hosts=True, max_new_per_hour=1)
        a._joins = [time.time()]                    # this hour's one new identity is used
        d = Descriptor.create(NodeKeys.generate(), "mix", "127.0.0.1", port)
        assert not await a._register({"descriptor": d.to_json()}, "127.0.0.1", True)
        await asyncio.sleep(0.1)
        assert dialled == [], "refused before any outbound probe"
        srv.close()
    asyncio.run(main())


def test_connections_are_capped_per_source():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        local = s.getsockname()[0]
        s.close()
    except OSError:
        return
    if local.startswith("127.") or local == "0.0.0.0":
        return                                      # loopback is exempt: needs a non-loopback address

    async def main():
        a = Authority(C.ed_keygen()[0], local, 0, allow_private_hosts=True)
        await a.start()
        port = a.server.sockets[0].getsockname()[1]
        held = []
        for _ in range(D.AUTH_MAX_CONNS_PER_IP + 4):
            held.append(await asyncio.open_connection(local, port))
        await asyncio.sleep(0.3)
        assert sum(a._conns.values()) <= D.AUTH_MAX_CONNS_PER_IP
        assert a.conns_refused >= 4
        for _, w in held:
            w.close()
        a.server.close()
    asyncio.run(main())
