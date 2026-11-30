"""MOSAIC 출구 서비스: 믹스넷과 일반 인터넷 사이의 다리.

- 출구는 마름모(◇)의 오른쪽 꼭짓점이다. 서로 다른 경로로 들어온 조각을 k개 모아 메시지를 복원한다.
- 응답은 클라이언트가 건넨 SURB 묶음으로 보낸다. 한 묶음은 경로가 서로 겹치지 않는 SURB n개이고,
  응답 하나를 k-of-n으로 쪼개 묶음 안의 SURB에 하나씩 싣는다. 응답 방향도 마름모가 된다.
- 출구는 목적지(host:port)와 바이트 흐름을 본다. 하지만 누가 보냈는지는 모른다.
- DNS 조회는 출구에서 한다. 클라이언트 쪽에서 DNS가 새어 나가지 않는다.
- 내용의 기밀성은 종단 간 TLS가 맡는다 (브라우저는 HTTPS를 우선 사용한다).
- 기본 출구 정책은 사설·루프백·링크로컬 주소와 SMTP 포트를 막는다.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import time

from . import cells as K
from . import sphinx as S
from . import split as P
from .directory import is_global

log = logging.getLogger("mosaic.exit")
SESSION_IDLE = 300
MAX_UP_BUFFER = 512
MAX_UP_BUFFER_UNOPENED = 64     # C_OPEN 전에 쌓아 둘 수 있는 셀 수
UNOPENED_IDLE = 30
MAX_SURB_SETS = 32
MAX_CLOSED = 100_000            # 닫힌 세션 id 기록 상한 (Rust와 같다)              # 세션 하나가 쌓아 둘 수 있는 SURB 묶음 (Rust와 같다)


class Session:
    def __init__(self, sid: bytes):
        self.sid = sid
        self.surb_sets: list[tuple[int, list[S.SURB]]] = []      # (epoch, 묶음)
        self.surb_event = asyncio.Event()
        self.reply_k = 2
        self.next_up = 0
        self.pending: dict[int, K.Cell] = {}
        self.next_down = 0
        self.writer: asyncio.StreamWriter | None = None
        self.reader_task: asyncio.Task | None = None
        self.last = time.time()
        self.closed = False
        self.connecting = False
        self.pending_data = b""
        self.close_after_connect = False
        self.opened = False             # 첫 셀(C_OPEN)을 처리했는가


MAX_ENDPOINT_INFLIGHT = 256     # 동시에 처리하는 엔드포인트 조각 (Rust와 같다)
MAX_ENDPOINT_LINKS = 1024       # 열어 두는 엔드포인트 링크 수
ENDPOINT_REPLY_RATE = 1600.0    # 엔드포인트 링크 하나가 믹스넷에 넣는 응답 패킷의 초당 수
ENDPOINT_REPLY_RATE_TOTAL = 20_000.0   # 모든 엔드포인트 링크 합계


def valid_host(host: str) -> bool:
    """DNS 이름 또는 IP 리터럴만 (CONNECT 줄에 헤더를 끼워 넣지 못하게)."""
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return all(c.isascii() and (c.isalnum() or c in "-._") for c in host)


class ExitService:
    def __init__(self, allow_private: bool = False, blocked_ports=(25, 465, 587),
                 upstream_proxy: tuple[str, int] | None = None):
        self.node = None
        self.allow_private = allow_private
        self.blocked_ports = set(blocked_ports)
        self.upstream_proxy = upstream_proxy
        self.sessions: dict[bytes, Session] = {}
        self.closed_ids: dict[bytes, float] = {}
        self.reasm = P.Reassembler()
        self._gc = None
        self.wrap = None            # 응답 셀 래퍼 (네이티브 서비스의 E2E 암호화)
        self.endpoint_links: dict[tuple, object] = {}
        self.endpoint_locks: dict[tuple, asyncio.Lock] = {}
        self.endpoint_stats = {"fragments_relayed": 0, "replies_relayed": 0, "fragments_dropped": 0}
        self.endpoint_inflight = 0
        self.endpoint_used: dict[tuple, float] = {}
        self._reply_total = [ENDPOINT_REPLY_RATE_TOTAL, time.monotonic()]   # 모든 엔드포인트 링크 합계 (토큰, 시각)
        self.reply_overhead = 0

    def policy(self) -> dict:
        return {"reject_private": not self.allow_private, "reject_ports": sorted(self.blocked_ports)}

    async def close(self):
        for s in list(self.sessions.values()):
            self._teardown(s)

    # ------------------------------------------------------------ 상향 처리
    def on_payload(self, payload: bytes):
        try:
            body = S.check_integrity(payload)
        except S.SphinxError as e:
            log.debug("bad exit payload: %s", e)
            return
        frag = P.parse(body)
        if frag is None:
            return          # 분할되지 않은 페이로드 = 드롭 커버
        msg = self.reasm.add(frag)
        if msg is None:
            return
        try:
            cell = K.Cell.unpack(msg)
        except ValueError:
            return
        self.on_cell(cell)

    # ------------------------------------------------------------ 다중 입구 엔드포인트
    def on_endpoint_payload(self, payload: bytes):
        """조각 하나를 엔드포인트 입구로 넘긴다. 출구는 이 조각을 모으지도, 열지도 못한다 (E2E)."""
        from .endpoint import parse_entry
        try:
            body = S.check_integrity(payload)
        except S.SphinxError:
            return
        e = parse_entry(body)
        if e is None:
            return
        # 처리 중인 조각 수에 상한 (Rust MAX_ENDPOINT_INFLIGHT): 닿지 않는 목적지로 태스크를 쌓지 못하게
        if self.endpoint_inflight >= MAX_ENDPOINT_INFLIGHT:
            self.endpoint_stats["fragments_dropped"] += 1
            return
        self.endpoint_inflight += 1
        task = asyncio.create_task(self._to_endpoint(*e))
        task.add_done_callback(lambda _t: self._endpoint_done())

    def _endpoint_done(self):
        self.endpoint_inflight -= 1

    def _endpoint_room(self, key) -> bool:
        """링크 표에 자리가 있는가. 가득 차면 쓰지 않는 자리(잠기지 않았고 링크가 없거나 닫힘)부터 지우고, 그래도
        가득하면 가장 오래 쓰지 않은 열린 링크를 끊는다 (Rust와 같다)."""
        now = time.monotonic()
        if key in self.endpoint_locks or len(self.endpoint_locks) < MAX_ENDPOINT_LINKS:
            self.endpoint_used[key] = now
            return True
        idle = [k for k, lk in self.endpoint_locks.items() if not lk.locked()]
        for k in idle:
            link = self.endpoint_links.get(k)
            if link is None or link.closed:
                self._drop_endpoint(k)
        if len(self.endpoint_locks) >= MAX_ENDPOINT_LINKS:
            idle = [k for k in idle if k in self.endpoint_locks]
            if not idle:
                return False
            self._drop_endpoint(min(idle, key=lambda k: self.endpoint_used.get(k, 0.0)))
        self.endpoint_used[key] = now
        return True

    def _drop_endpoint(self, k):
        self.endpoint_locks.pop(k, None)
        self.endpoint_used.pop(k, None)
        link = self.endpoint_links.pop(k, None)
        if link is not None and not link.closed:
            link.close()

    async def _to_endpoint(self, host: str, port: int, fp: bytes, frag: bytes):
        from . import wire as W
        key = (host, port, fp)
        if not self._endpoint_room(key):
            self.endpoint_stats["fragments_dropped"] += 1
            return
        link = self.endpoint_links.get(key)
        if link is None or link.closed:
            async with self.endpoint_locks.setdefault(key, asyncio.Lock()):
                link = self.endpoint_links.get(key)
                if link is None or link.closed:
                    try:
                        r, w = await self._connect(host, port)      # 출구 정책·상위 프록시 그대로 적용
                        link = await W.connect_pinned(r, w, fp)
                    except Exception as e:      # noqa: BLE001
                        log.debug("an endpoint entry port was unreachable: %s", e)   # 목적지는 기록하지 않는다
                        return
                    self.endpoint_links[key] = link
                    asyncio.create_task(self._endpoint_reader(link))
        try:
            await link.send(W.F_ENDPOINT_FRAG, frag)
            self.endpoint_stats["fragments_relayed"] += 1
        except Exception:      # noqa: BLE001
            link.close()

    async def _endpoint_reader(self, link):
        """엔드포인트가 이 링크로 돌려보내는 응답 SURB 패킷을 믹스넷에 넣는다."""
        from . import wire as W
        rate = ENDPOINT_REPLY_RATE      # 엔드포인트가 믹스넷에 넣는 응답에도 속도 제한 (토큰 버킷)
        tokens, at = rate, time.monotonic()
        try:
            while True:
                ftype, body = await link.recv()
                if ftype == W.F_FORWARD:
                    now = time.monotonic()
                    tokens, at = min(rate, tokens + (now - at) * rate), now
                    if tokens < 1:
                        continue
                    tot = self._reply_total
                    tot[0], tot[1] = min(ENDPOINT_REPLY_RATE_TOTAL, tot[0] + (now - tot[1]) * ENDPOINT_REPLY_RATE_TOTAL), now
                    if tot[0] < 1:
                        continue
                    tokens -= 1
                    tot[0] -= 1
                    self.endpoint_stats["replies_relayed"] += 1
                    await self.node.send_packet(body[:16], body[16:16 + S.PACKET_LEN])
        except Exception:      # noqa: BLE001
            link.close()

    def on_cell(self, cell: K.Cell):
        if cell.type == K.C_DROP:
            return
        if self._gc is None:
            self._gc = asyncio.create_task(self._gc_loop())
        s = self.sessions.get(cell.session)
        if s is None and cell.session in self.closed_ids:
            return
        if s is None:
            if len(self.sessions) > 10_000:
                return
            if len(self.closed_ids) >= MAX_CLOSED:      # 기록이 가득 찼다: 재전송 방지를 버리지 않고 새 세션을 받지 않는다
                now = time.time()
                self.closed_ids = {k: t for k, t in self.closed_ids.items() if now - t < 3600}
                if len(self.closed_ids) >= MAX_CLOSED:
                    return
            s = self.sessions[cell.session] = Session(cell.session)
        s.last = time.time()
        cap = MAX_UP_BUFFER if s.opened else MAX_UP_BUFFER_UNOPENED
        if cell.seq < s.next_up or len(s.pending) >= cap:
            return
        s.pending[cell.seq] = cell
        while s.next_up in s.pending:
            c = s.pending.pop(s.next_up)
            s.next_up += 1
            self._handle(s, c)

    def _handle(self, s: Session, c: K.Cell):
        if not s.opened:
            # 세션의 첫 셀(seq 0)은 C_OPEN이어야 한다. 연결 없이 SURB만 쌓는 세션을 만들지 못하게 (외부 감사 7차)
            if c.type != K.C_OPEN:
                self._teardown(s, remember=False)    # 연결도 응답도 없었다: 기록을 남기지 않는다
                return
            s.opened = True
        if c.type == K.C_SURBS:
            try:
                sets, epoch = K.unpack_surb_sets(c.data)
                room = max(0, MAX_SURB_SETS - len(s.surb_sets))
                s.surb_sets.extend((epoch, st) for st in sets[:room])
            except Exception:     # noqa: BLE001
                return
            s.surb_event.set()
        elif c.type == K.C_OPEN:
            if s.writer is None and not s.connecting:
                s.connecting = True
                asyncio.create_task(self._open(s, c.data))
        elif c.type == K.C_DATA:
            if s.writer is not None:
                s.writer.write(c.data)
            else:
                s.pending_data += c.data
        elif c.type == K.C_CLOSE:
            if s.writer is not None:
                try:
                    s.writer.write_eof()
                except Exception:     # noqa: BLE001
                    pass
            else:
                s.close_after_connect = True

    def _allowed(self, host: str, port: int, addr: str) -> bool:
        if port in self.blocked_ports or not (0 < port < 65536):
            return False
        if self.allow_private:
            return True
        return is_global(addr)

    async def _open(self, s: Session, data: bytes):
        try:
            req = json.loads(data)
            host, port = str(req["host"]), int(req["port"])
            s.reply_k = max(1, min(int(req.get("reply_k", 2)), P.MAX_N))
            r, w = await self._connect(host, port)
        except Exception as e:     # noqa: BLE001
            log.info("exit open failed: %s", e)
            await self._reply(s, K.D_ERROR, str(e)[:200].encode())
            self._teardown(s)
            return
        s.writer = w
        if s.pending_data:
            w.write(s.pending_data)
            s.pending_data = b""
        await self._reply(s, K.D_CONNECTED, b"")
        if s.close_after_connect:
            w.write_eof()
        s.reader_task = asyncio.create_task(self._pump(s, r))

    async def _connect(self, host: str, port: int):
        if port in self.blocked_ports or not (0 < port < 65536) or not valid_host(host):
            raise PermissionError("exit policy rejects destination")
        if self.upstream_proxy and self.allow_private and host not in ("127.0.0.1", "::1", "localhost"):
            return await self._via_proxy(host, port)       # 시험망: 사설 목적지 허용 → 이름 그대로
        # 목적지는 언제나 여기서 해석하고 검사한다. 업스트림 프록시가 있어도 검사한 IP로만 CONNECT한다
        # (프록시가 이름을 사설 주소로 해석해 내부망에 닿지 못하게, DNS 재바인딩 포함). Rust와 같다.
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addr = next((i[4][0] for i in infos if self._allowed(host, port, i[4][0])), None)
        if addr is None:
            raise PermissionError("exit policy rejects destination")
        if self.upstream_proxy:
            return await self._via_proxy(addr, port)
        return await asyncio.wait_for(asyncio.open_connection(addr, port), 20)

    async def _via_proxy(self, host: str, port: int):
        """테스트 환경용: 상위 HTTP CONNECT 프록시를 거쳐 나간다."""
        if port in self.blocked_ports:
            raise PermissionError("exit policy rejects port")
        if not valid_host(host):
            raise PermissionError("exit policy rejects destination")
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        ph, pp = self.upstream_proxy
        r, w = await asyncio.wait_for(asyncio.open_connection(ph, pp), 20)
        w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        await w.drain()
        status = await r.readline()
        if b" 200" not in status:
            w.close()
            raise ConnectionError(f"upstream proxy: {status.strip().decode(errors='replace')}")
        while (await r.readline()) not in (b"\r\n", b"\n", b""):
            pass
        return r, w

    async def _pump(self, s: Session, r: asyncio.StreamReader):
        try:
            while True:
                while self._fresh_sets(s) <= 1:    # 마지막 묶음 하나는 CLOSE용으로 남긴다
                    s.surb_event.clear()
                    await asyncio.wait_for(s.surb_event.wait(), SESSION_IDLE)
                # 실제로 쓸 SURB 묶음 크기에 맞춘다: 작은 망에서는 클라이언트가 묶음을 reply_k보다 작게 만들 수 있다.
                # (전에는 reply_k 기준으로 읽어, 더 작은 묶음으로 나누다 split()이 실패하고 응답이 멈췄다)
                k_eff = max(1, min(s.reply_k, len(s.surb_sets[0][1])))
                data = await r.read(K.data_max(k_eff) - self.reply_overhead)
                if not data:
                    break
                s.last = time.time()
                await self._reply(s, K.D_DATA, data)
        except Exception:      # noqa: BLE001
            pass
        await self._reply(s, K.D_CLOSE, b"")
        self._teardown(s)

    async def _reply(self, s: Session, t: int, data: bytes):
        deadline = time.time() + 30
        while not self._fresh_sets(s):
            s.surb_event.clear()
            try:
                await asyncio.wait_for(s.surb_event.wait(), max(0.01, deadline - time.time()))
            except asyncio.TimeoutError:
                return
        surb_set = s.surb_sets.pop(0)[1]
        cell = K.Cell(t, s.sid, s.next_down, data)
        s.next_down += 1
        k = min(s.reply_k, len(surb_set))
        msg = cell.pack()
        if self.wrap is not None:
            try:
                msg = self.wrap(s.sid, msg)
            except Exception:     # noqa: BLE001
                return
        # 응답도 k-of-n 분할: 조각 i는 SURB i (서로 다른 경로)로 → 마름모 응답 경로
        for frag, surb in zip(P.split(msg, k, len(surb_set)), surb_set):
            first, pkt = S.use_surb(surb, frag.pack())
            await self.node.send_packet(first, pkt)

    @staticmethod
    def _fresh_sets(s: Session) -> int:
        """지난 epoch의 SURB 묶음은 새로 쓰지 않고 버린다. 노드는 지난 epoch 키를 '이미 전송 중인 패킷'을 위한
        유예로만 남겨 두므로, 지금 보내면 도중에 다음 epoch로 넘어가 사라질 수 있다.
        클라이언트도 같은 규칙과 같은 순서로 만료를 계산해 새 묶음을 보낸다."""
        from .directory import current_epoch
        cur = current_epoch()
        while s.surb_sets and s.surb_sets[0][0] < cur:
            s.surb_sets.pop(0)
        return len(s.surb_sets)

    def _teardown(self, s: Session, remember: bool = True):
        if s.closed:
            return
        s.closed = True
        if s.writer:
            try:
                s.writer.close()
            except Exception:     # noqa: BLE001
                pass
        self.sessions.pop(s.sid, None)
        if remember:
            self.closed_ids[s.sid] = time.time()

    async def _gc_loop(self):
        while True:
            await asyncio.sleep(30)
            now = time.time()
            self.reasm.gc()
            self.closed_ids = {k: t for k, t in self.closed_ids.items() if now - t < 3600}
            for s in list(self.sessions.values()):
                if now - s.last > (SESSION_IDLE if s.opened else UNOPENED_IDLE):
                    if s.reader_task:
                        s.reader_task.cancel()
                    self._teardown(s, remember=s.opened)
