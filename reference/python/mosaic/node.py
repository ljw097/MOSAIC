"""MOSAIC 노드: 게이트웨이(gateway), 믹스(mix), 출구(exit).

믹스는 Loopix 방식의 연속 시간(Poisson) 믹싱을 한다. 송신자가 홉마다 지수분포 지연을
골라 헤더에 넣으면, 노드는 패킷을 그만큼 붙잡아 두었다 내보낸다. 이렇게 하면 들어온
순서와 나가는 순서가 무작위로 섞여서, 노드를 들여다보는 관찰자도 입력과 출력을 짝지을
수 없다. 노드는 자신에게 돌아오는 루프 커버 트래픽도 내보내므로 (n-1) 공격이나
트래픽 흐름 분석이 어려워진다.

게이트웨이는 클라이언트의 우편함 역할을 한다. 클라이언트에게 가는 하향 트래픽은
Poisson 속도로 흘려보내며, 보낼 실제 메시지가 없으면 더미 프레임을 대신 보낸다. 그래서
ISP 같은 링크 관찰자에게는 실제 수신과 무수신이 똑같아 보인다.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from .rand import rng
import time
from collections import deque

from . import crypto as C
from . import sphinx as S
from . import wire as W
from . import directory as D
from .directory import Consensus, Descriptor, NodeKeys, fetch_consensus, register

log = logging.getLogger("mosaic.node")
MAX_DELAY_MS = 30_000
GATEWAY_MEAN_DELAY = 0.02       # 게이트웨이가 클라이언트 패킷을 첫 믹스로 넘기기 전 평균 지연(초, 지수분포)
MAILBOX_LIMIT = 4096
MAILBOX_TTL = 600
MAX_MAILBOXES = 100_000
MAILBOX_BUDGET = 256 << 20      # 모든 우편함에 쌓인 바이트 합의 상한
MAX_CONNS = 4096                # 동시에 받는 링크 수
MAX_CONNS_PER_IP = 32
IDLE_TIMEOUT = 120              # 이 시간(초) 동안 프레임이 없는 링크는 닫는다


class ReplayCache:
    """epoch 키 하나가 살아 있는 동안 처리한 모든 패킷 태그를 기억한다. 키와 캐시는 함께 만들어지고 함께 지워진다.

    전에는 개수가 상한을 넘으면 오래된 태그 묶음을 조용히 버렸다. 그러면 공격자가 새 패킷을 대량으로 흘려
    기록을 밀어낸 뒤, 같은 키로 아직 열리는 옛 패킷을 재전송할 수 있었다 (2차 외부 감사 M-01).
    지금은 절대 잊지 않고, 가득 차면 새 패킷을 거부한다 (fail-closed). 그 epoch 키로는 더 받지 않고
    다음 epoch를 기다린다. 메모리를 아끼려고 32바이트 태그의 앞 16바이트만 저장한다 (충돌 확률 무시 가능)."""

    OK, REPLAY, FULL = 0, 1, 2

    def __init__(self, limit: int = 4_000_000):
        self.limit = limit
        self.tags: set[bytes] = set()

    def check(self, tag: bytes) -> int:
        t = tag[:16]
        if t in self.tags:
            return self.REPLAY
        if len(self.tags) >= self.limit:
            return self.FULL
        self.tags.add(t)
        return self.OK

    def seen(self, tag: bytes) -> bool:
        """호환용: 재전송이거나 받을 수 없으면 True."""
        return self.check(tag) != self.OK


class LinkPool:
    """노드 id -> 송신 링크. 필요할 때 연결."""

    def __init__(self, node: "Node"):
        self.node = node
        self.links: dict[bytes, W.Link] = {}
        self.locks: dict[bytes, asyncio.Lock] = {}

    async def get(self, node_id: bytes) -> W.Link | None:
        link = self.links.get(node_id)
        if link and not link.closed:
            return link
        lock = self.locks.setdefault(node_id, asyncio.Lock())
        async with lock:
            link = self.links.get(node_id)
            if link and not link.closed:
                return link
            d = self.node.consensus.nodes.get(node_id) if self.node.consensus else None
            if d is None:
                # 내 합의가 상대 노드 등록 전에 받은 부분본일 수 있다 → 즉시 다시 받아 한 번 더 찾는다 (속도 제한)
                await self.node.refresh_if_stale()
                d = self.node.consensus.nodes.get(node_id) if self.node.consensus else None
            if d is None:
                return None
            try:
                link = await W.connect(d.host, d.port, d.link_pk, d.mlkem_pk)
                # 노드 신원 증명 (Rust 노드는 이것으로 노드 트래픽을 구분해 속도 제한을 면제한다)
                k = self.node.keys
                await link.send(W.F_AUTH, k.node_id + C.ed_sign(k.identity_sk, W.auth_message(link.binding)))
            except Exception as e:     # noqa: BLE001
                log.warning("%s: connect to %s failed: %s", self.node.name, node_id.hex()[:8], e)
                return None
            self.links[node_id] = link
            return link

    async def send(self, node_id: bytes, packet: bytes) -> bool:
        for _ in range(2):
            link = await self.get(node_id)
            if link is None:
                break
            try:
                await link.send(W.F_PACKET, packet)
                return True
            except Exception:          # noqa: BLE001
                link.close()
        self.node.stats["send_failed"] += 1
        if self.node.stats["send_failed"] <= 20:
            c = self.node.consensus
            log.warning("%s: dropped packet to %s (in consensus: %s, size %s)", self.node.name, node_id.hex()[:8],
                        bool(c and node_id in c.nodes), len(c.nodes) if c else 0)
        return False


class Mailbox:
    """REGISTER(비밀값 증명)로만 생긴다. 전달은 있는 우편함에만 쌓이고, 링크 없이 MAILBOX_TTL이 지나면 지운다."""

    def __init__(self):
        self.queue: deque[tuple[float, bytes]] = deque()
        self.link: W.Link | None = None
        self.idle_since: float | None = time.time()
        self.event = asyncio.Event()

    def put(self, body: bytes) -> int:
        """넣고, 상한 때문에 버린 바이트 수를 돌려준다."""
        self.queue.append((time.time(), body))
        freed = 0
        while len(self.queue) > MAILBOX_LIMIT:
            freed += len(self.queue.popleft()[1])
        self.event.set()
        return freed

    def pop(self) -> tuple[bytes | None, int]:
        """(보낼 본문, 큐에서 빠진 바이트 수)"""
        now, freed = time.time(), 0
        while self.queue:
            t, b = self.queue.popleft()
            freed += len(b)
            if now - t < MAILBOX_TTL:
                return b, freed
        return None, freed

    def expire(self) -> int:
        now, freed = time.time(), 0
        while self.queue and now - self.queue[0][0] >= MAILBOX_TTL:
            freed += len(self.queue.popleft()[1])
        return freed


class Node:
    def __init__(self, keys: NodeKeys, role: str, host: str, port: int,
                 authorities: list[tuple[str, int, bytes]], threshold: int,
                 loop_rate: float = 1.0, downstream_rate: float = 30.0, exit_service=None,
                 public_host: str | None = None, name: str | None = None, family: str = ""):
        self.keys, self.role, self.host, self.port = keys, role, host, port
        self.public_host = public_host or host
        try:
            ipaddress.ip_address(self.public_host)
        except ValueError:
            raise ValueError(f"public host {self.public_host!r} must be an IP address") from None
        self.authorities, self.threshold = authorities, threshold
        self.loop_rate, self.downstream_rate = loop_rate, downstream_rate
        self.name = name or f"{role}-{keys.node_id.hex()[:6]}"
        self.family = family
        self.consensus: Consensus | None = None
        # epoch별 Sphinx 키와 재전송 캐시. 지난 epoch의 키는 지운다 → 노드를 나중에 압수당해도 과거에
        # 녹화된 패킷을 복호할 수 없다 (전방향 안전성). 캐시도 키와 함께 지워지므로 무한히 커지지 않는다.
        self.epoch_keys: dict[int, tuple[bytes, bytes]] = {}
        self.replays: dict[int, ReplayCache] = {}
        self.rotate()
        self.pool = LinkPool(self)
        self._last_stale_refresh = 0.0
        self._stale_lock = asyncio.Lock()
        self.mailboxes: dict[bytes, Mailbox] = {}
        self.mailbox_bytes = 0
        self._conns: dict[str, int] = {}
        self.exit_service = exit_service
        if exit_service is not None:
            exit_service.node = self
        self.tasks: list[asyncio.Task] = []
        self.server = None
        self.stats = {"in": 0, "relayed": 0, "delivered": 0, "dropped": 0, "replays": 0, "loops_sent": 0,
                      "undecryptable": 0, "loops_absorbed": 0, "replay_cache_full": 0, "send_failed": 0,
                      "conns_refused": 0, "overload_dropped": 0, "no_mailbox": 0}

    # ------------------------------------------------------------ 수명주기
    def rotate(self) -> bool:
        """현재·다음 epoch 키를 준비하고, 이전 epoch(유예 1)보다 오래된 키와 캐시를 지운다."""
        e = D.current_epoch()
        changed = False
        for x in (e, e + 1):
            if x not in self.epoch_keys:
                k = S.keygen()                   # X25519 + ML-KEM-768 (패킷 포맷 v2)
                self.epoch_keys[x] = (k, k.pub)
                self.replays[x] = ReplayCache()
                changed = True
        for x in [x for x in self.epoch_keys if x < e - 1]:
            del self.epoch_keys[x]          # 파이썬에서 메모리 소거는 최선 노력에 그친다
            self.replays.pop(x, None)
            changed = True
        return changed

    def descriptor(self) -> Descriptor:
        policy = self.exit_service.policy() if self.exit_service else {}
        e = D.current_epoch()
        epochs = {x: self.epoch_keys[x][1] for x in (e, e + 1) if x in self.epoch_keys}
        return Descriptor.create(self.keys, self.role, self.public_host, self.port, policy, epochs, self.family)

    async def start(self):
        self.server = await asyncio.start_server(self._on_conn, self.host, self.port)
        await register(self.authorities, self.descriptor())
        self.tasks.append(asyncio.create_task(self._maintenance()))
        if self.loop_rate > 0 and self.role in ("mix", "gateway"):
            self.tasks.append(asyncio.create_task(self._loop_cover()))
        log.info("%s listening on %s:%d", self.name, self.host, self.port)

    async def stop(self):
        for t in self.tasks:
            t.cancel()
        if self.server:
            self.server.close()
        for l in self.pool.links.values():
            l.close()
        if self.exit_service:
            await self.exit_service.close()

    async def refresh(self):
        try:
            c = await fetch_consensus(self.authorities, self.threshold)
            if self.consensus is None or c.valid_after >= self.consensus.valid_after:   # 옛 주기로 되돌리지 않는다
                self.consensus = c
        except Exception as e:      # noqa: BLE001
            log.warning("%s: consensus fetch failed: %s", self.name, e)

    async def refresh_if_stale(self):
        """알 수 없는 다음 홉을 만났을 때. 내 합의가 지난 주기의 것이면 바로 새 주기 문서를 받는다
        (클라이언트가 나보다 먼저 새 주기 목록을 받은 경우). 같은 주기라면 다시 받아도 같은 목록이므로,
        권한 서버에 닿지 못했던 경우를 위한 재시도만 2초에 한 번 한다."""
        async with self._stale_lock:            # 동시에 여러 패킷이 기다려도 한 번만 받는다
            if self.consensus is not None and not self.consensus.stale():
                if time.time() - self._last_stale_refresh < 2.0:
                    return
            self._last_stale_refresh = time.time()
            await self.refresh()

    def _log_anomalies(self):
        """이상 카운터(복호 실패·재전송·드롭·전송 실패)가 늘었으면 기록한다. 패킷 손실을 진단할 수 있게."""
        keys = ("undecryptable", "replays", "dropped", "send_failed", "replay_cache_full")
        now = tuple(self.stats[k] for k in keys)
        if now != getattr(self, "_last_anomalies", (0,) * len(keys)):
            log.warning("%s: %s (in=%d)", self.name, " ".join(f"{k}={v}" for k, v in zip(keys, now)), self.stats["in"])
            self._last_anomalies = now

    def gc_mailboxes(self):
        """만료된 메시지와, 링크 없이 MAILBOX_TTL이 지난 우편함을 지운다."""
        now = time.time()
        for mid in list(self.mailboxes):
            mb = self.mailboxes[mid]
            self.mailbox_bytes -= mb.expire()
            if mb.link is None and mb.idle_since is not None and now - mb.idle_since >= MAILBOX_TTL:
                self.mailbox_bytes -= sum(len(b) for _, b in mb.queue)
                del self.mailboxes[mid]

    async def _keepalive(self):
        """보내는 쪽 링크가 조용해도 상대의 유휴 시간 제한에 닫히지 않게."""
        for link in list(self.pool.links.values()):
            if not link.closed:
                try:
                    await link.send(W.F_DUMMY, b"")
                except Exception:      # noqa: BLE001
                    link.close()

    async def _maintenance(self):
        last_refresh = last_register = last_log = last_keepalive = 0.0
        while True:
            now = time.time()
            self.gc_mailboxes()
            if now - last_keepalive > IDLE_TIMEOUT / 4:
                await self._keepalive()
                last_keepalive = now
            if now - last_log > 20:
                self._log_anomalies()
                last_log = now
            rotated = self.rotate()
            if rotated or now - last_register > 300:
                await register(self.authorities, self.descriptor())
                last_register = now
            # 새 주기가 시작되면 곧바로 그 주기의 목록을 받는다 (틱이 2초 이하이므로 경계 직후)
            fresh = self.consensus is not None and self.consensus.usable() and not self.consensus.stale(now)
            if rotated or not fresh or now - last_refresh > 60:
                await self.refresh()
                last_refresh = now
            await asyncio.sleep(min(2.0, max(0.25, D.EPOCH_LEN / 8)))

    # ------------------------------------------------------------ 수신
    async def _on_conn(self, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        peer = (w.get_extra_info("peername") or ("?",))[0]
        if sum(self._conns.values()) >= MAX_CONNS or self._conns.get(peer, 0) >= MAX_CONNS_PER_IP:
            self.stats["conns_refused"] += 1
            w.close()
            return
        self._conns[peer] = self._conns.get(peer, 0) + 1
        try:
            await self._serve_conn(r, w)
        finally:
            self._conns[peer] -= 1
            if not self._conns[peer]:
                del self._conns[peer]

    async def _serve_conn(self, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        try:
            link = await W.accept(r, w, self.keys.link_sk, self.keys.mlkem_seed)
        except Exception as e:      # noqa: BLE001
            log.debug("%s: handshake failed: %s", self.name, e)
            w.close()
            return
        mailbox_id = None
        try:
            while True:
                ftype, body = await asyncio.wait_for(link.recv(), IDLE_TIMEOUT)
                if ftype == W.F_PACKET:
                    self.on_packet(body[: S.PACKET_LEN])
                elif ftype == W.F_FORWARD and self.role == "gateway" and mailbox_id is not None:
                    # 클라이언트의 모든 패킷(v2에서 게이트웨이는 Sphinx 홉이 아니다)과 서비스의 SURB 응답.
                    # 게이트웨이가 자기 무작위 지연을 거쳐 첫 홉에 전달한다. 클라이언트 IP는 첫 믹스에 드러나지 않는다.
                    # 첫 홉을 내 합의가 아직 모를 수 있다 (클라이언트가 더 새 합의를 받았을 때). 버리지 않고 전달 경로로
                    # 넘긴다: LinkPool이 합의를 즉시 다시 받아 찾고, 그래도 없으면 send_failed로 센다.
                    target, pkt = body[:16], body[16:16 + S.PACKET_LEN]
                    if len(target) == 16 and len(pkt) == S.PACKET_LEN:
                        delay = rng.expovariate(1 / GATEWAY_MEAN_DELAY)
                        asyncio.get_running_loop().call_later(delay, self._forward, target, pkt)
                elif ftype == W.F_REGISTER and self.role == "gateway":
                    # 비밀값 증명: 공개된 우편함 id(예: 서비스 intro)만으로는 남의 우편함을 가로챌 수 없다
                    mid = W.mailbox_id(body[:32])
                    if mid not in self.mailboxes and len(self.mailboxes) >= MAX_MAILBOXES:
                        continue
                    mailbox_id = mid
                    mb = self.mailboxes.setdefault(mailbox_id, Mailbox())
                    mb.link, mb.idle_since = link, None
                    self.tasks.append(asyncio.create_task(self._downstream(mailbox_id, mb, link)))
                # F_DUMMY: 무시
        except (asyncio.IncompleteReadError, ConnectionError, W.LinkError, asyncio.TimeoutError):
            pass
        finally:
            if mailbox_id and self.mailboxes.get(mailbox_id) and self.mailboxes[mailbox_id].link is link:
                self.mailboxes[mailbox_id].link = None
                self.mailboxes[mailbox_id].idle_since = time.time()
            link.close()

    def on_packet(self, packet: bytes):
        self.stats["in"] += 1
        e = D.current_epoch()
        p = epoch = None
        # 헤더에 epoch 표시가 없으므로(연결 가능성 방지) 가진 키를 차례로 시도한다. MAC이 맞는 키는 하나뿐이다.
        for x in sorted(self.epoch_keys, key=lambda x: (x != e, -x)):
            try:
                p = S.process_packet(self.epoch_keys[x][0], packet)
                epoch = x
                break
            except S.SphinxError:
                continue
        if p is None:
            self.stats["undecryptable"] += 1      # 키가 없음(만료·위조) 또는 MAC 불일치
            return
        verdict = self.replays[epoch].check(p.tag)
        if verdict == ReplayCache.REPLAY:
            self.stats["replays"] += 1
            return
        if verdict == ReplayCache.FULL:
            self.stats["replay_cache_full"] += 1     # 재전송 보장을 지킬 수 없으면 처리하지 않는다
            return
        r = p.routing
        if r.flag == S.RELAY:
            delay = min(r.delay_ms, MAX_DELAY_MS) / 1000
            asyncio.get_running_loop().call_later(delay, self._forward, r.target, p.packet)
        elif r.flag == S.DELIVER_EXIT and self.exit_service is not None:
            self.stats["delivered"] += 1
            self.exit_service.on_payload(p.payload)
        elif r.flag == S.DELIVER_ENDPOINT and self.exit_service is not None:
            self.stats["delivered"] += 1
            self.exit_service.on_endpoint_payload(p.payload)
        elif r.flag == S.DELIVER_MAILBOX and self.role == "gateway":
            mb = self.mailboxes.get(r.target)
            if mb is None:          # 등록되지 않은 우편함은 만들지 않는다 (메모리 고갈 공격)
                self.stats["no_mailbox"] += 1
                return
            body = W.pack_deliver(r.extra[: S.SURB_ID_LEN], p.payload)
            if self.mailbox_bytes + len(body) > MAILBOX_BUDGET:
                self.stats["overload_dropped"] += 1
                return
            self.stats["delivered"] += 1
            self.mailbox_bytes += len(body) - mb.put(body)
        elif r.flag == S.FINAL_DROP:
            self.stats["loops_absorbed"] += 1       # 노드 루프 커버가 제자리로 돌아옴
        else:      # 잘못된 역할
            self.stats["dropped"] += 1

    def _forward(self, node_id: bytes, packet: bytes):
        self.stats["relayed"] += 1
        asyncio.create_task(self.pool.send(node_id, packet))

    async def send_packet(self, first_hop: bytes, packet: bytes):
        """출구 서비스가 SURB 응답을 보낼 때 사용."""
        if first_hop == self.keys.node_id:
            self.on_packet(packet)
            return
        await self.pool.send(first_hop, packet)

    # ------------------------------------------------------------ 게이트웨이 하향
    async def _downstream(self, mailbox_id: bytes, mb: Mailbox, link: W.Link):
        """λ_down 속도의 Poisson 송출. 실제 메시지가 없으면 더미."""
        dummy = b""
        try:
            while not link.closed and mb.link is link:
                await asyncio.sleep(rng.expovariate(self.downstream_rate))
                body, freed = mb.pop()
                self.mailbox_bytes -= freed
                if body is not None:
                    await link.send(W.F_DELIVER, body)
                else:
                    await link.send(W.F_DUMMY, dummy)
        except Exception:      # noqa: BLE001
            link.close()

    # ------------------------------------------------------------ 노드 루프 커버
    async def _loop_cover(self):
        while True:
            await asyncio.sleep(rng.expovariate(self.loop_rate))
            c = self.consensus
            if not c or not c.usable():
                continue
            me = c.nodes.get(self.keys.node_id)
            if me is None:
                continue
            path = [rng.choice(c.layer(i)) for i in range(3)] + [me]
            hops = [S.Hop(d.node_id, d.sphinx_key()) for d in path]
            routes = [S.Routing(S.RELAY, int(rng.expovariate(1 / 50)), path[i + 1].node_id, b"")
                      for i in range(3)] + [S.Routing(S.FINAL_DROP, 0, b"", b"")]
            pkt, _ = S.create_packet(hops, routes, b"")
            self.stats["loops_sent"] += 1
            await self.send_packet(path[0].node_id, pkt)
