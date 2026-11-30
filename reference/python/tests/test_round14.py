"""Round 14: the multi-entry endpoint caps connections per source and in total."""
import asyncio

from mosaic import endpoint as EP
from mosaic.endpoint import EndpointHost, EndpointKeys


def test_endpoint_connections_are_capped_per_source():
    async def main():
        h = EndpointHost(EndpointKeys.generate(), "shop.example", "127.0.0.1", [0, 0], ("127.0.0.1", 9))
        await h.start()
        held = []
        for i in range(EP.MAX_CONNS_PER_IP + 10):
            held.append(await asyncio.open_connection("127.0.0.1", h.ports[i % 2]))
        await asyncio.sleep(0.3)
        assert sum(h._conns.values()) == EP.MAX_CONNS_PER_IP
        assert h.conns_refused >= 10
        for _, w in held:
            w.close()
        for _ in range(40):
            if not h._conns:
                break
            await asyncio.sleep(0.25)
        assert not h._conns, "slots are released when connections end"
        await h.stop()
    asyncio.run(main())


def test_source_key_groups_ipv6_by_64():
    assert EP._source_key("2001:db8:1:2:3::1") == EP._source_key("2001:db8:1:2:ffff::9")
    assert EP._source_key("::ffff:1.2.3.4") == "1.2.3.4"
