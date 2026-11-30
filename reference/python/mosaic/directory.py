"""MOSAIC 디렉터리: 노드 기술자(descriptor), 다중 권한 서버, 합의(consensus).

- 각 노드는 Ed25519 신원키로 서명한 기술자를 모든 디렉터리 권한 서버에 등록한다.
- 각 권한 서버는 자신이 본 기술자 목록에 서명해서 배포한다.
- 클라이언트는 권한 서버들의 공개키를 미리 알고 있으며(pinning), 서명이 유효한
  문서들 중 threshold 개 이상의 권한 서버가 공통으로 수록한 기술자만 신뢰한다.
  → 소수의 권한 서버가 장악되어도 가짜 노드를 주입하거나 클라이언트마다 다른 목록을
    보여주는 분할(partitioning) 공격이 어렵다.
- 믹스 계층 배정은 노드가 고르지 않는다. 합의 epoch와 노드 id의 해시로 결정된다.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import logging
import time
from collections import Counter
from dataclasses import dataclass, field

from . import crypto as C

log = logging.getLogger("mosaic.directory")
DESCRIPTOR_TTL = 3600
EPOCH_LEN = 3600            # Sphinx 키 로테이션 주기 (초). 테스트에서 줄일 수 있다.
# 합의 주기(초). 권한 서버의 문서는 주기마다 고정된다: 주기 k의 노드 목록 = 주기 시작 전에 등록된 기술자들.
# 그래서 같은 주기 안에서는 모든 노드와 클라이언트가 똑같은 노드 목록을 본다 (언제 받았는지와 무관하게).
# 전에는 각자 받은 순간의 목록을 써서, 노드가 합류하는 동안 클라이언트가 고른 다음 홉을 믹스가 모르는 일이 생겼다.
CONSENSUS_PERIOD = int(os.environ.get("MOSAIC_CONSENSUS_PERIOD", "300"))


def current_epoch(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // EPOCH_LEN)


def consensus_period() -> int:
    """실제 합의 주기. epoch 키 로테이션이 epoch의 1/4 안에 퍼지도록 EPOCH_LEN/8을 넘지 않는다."""
    return max(1, min(CONSENSUS_PERIOD, EPOCH_LEN // 8))


def period_start(now: float | None = None) -> int:
    p = consensus_period()
    return int((time.time() if now is None else now) // p) * p
NUM_LAYERS = 3
ROLES = ("gateway", "mix", "exit")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# ---------------------------------------------------------------- 키
@dataclass
class NodeKeys:
    identity_sk: bytes
    identity_pk: bytes
    sphinx_sk: bytes
    sphinx_pk: bytes
    link_sk: bytes
    link_pk: bytes
    mlkem_seed: bytes
    mlkem_pk: bytes

    @property
    def node_id(self) -> bytes:
        return C.h(b"node-id", self.identity_pk, n=16)

    @classmethod
    def generate(cls) -> "NodeKeys":
        isk, ipk = C.ed_keygen()
        ssk, spk = C.x25519_keygen()
        lsk, lpk = C.x25519_keygen()
        ms, mp = C.mlkem_keygen()
        return cls(isk, ipk, ssk, spk, lsk, lpk, ms, mp)

    def to_json(self) -> dict:
        return {k: getattr(self, k).hex() for k in self.__dataclass_fields__}

    @classmethod
    def from_json(cls, d: dict) -> "NodeKeys":
        return cls(**{k: bytes.fromhex(d[k]) for k in cls.__dataclass_fields__})

    @classmethod
    def load_or_create(cls, path: str) -> "NodeKeys":
        import os
        if os.path.exists(path):
            check_private(path)
            with open(path) as f:
                return cls.from_json(json.load(f))
        k = cls.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(k.to_json(), f)
        return k


def check_private(path: str) -> None:
    """비밀키 파일이 소유자 외에게 열려 있으면 거부한다 (Unix). Rust `read_private`와 같다."""
    import os
    import stat
    if os.name == "posix" and os.stat(path).st_mode & 0o077:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        raise PermissionError(f"key file {path} is accessible by other users (mode {mode:o}); fix: chmod 600 {path}")


# ---------------------------------------------------------------- 기술자
@dataclass
class Descriptor:
    node_id: bytes
    role: str
    host: str
    port: int
    identity_pk: bytes
    sphinx_pk: bytes
    link_pk: bytes
    mlkem_pk: bytes
    published: int
    exit_policy: dict = field(default_factory=dict)
    sig: bytes = b""
    layer: int = -1           # 합의에서 계산 (서명 대상 아님)
    sphinx_epochs: dict = field(default_factory=dict)    # epoch → 그 epoch의 Sphinx 공개키 (로테이션)
    family: str = ""          # 운영자 패밀리 (자기 신고). 같은 운영자의 노드들은 한 메시지에서 독립으로 치지 않는다

    def body(self) -> dict:
        b = {
            "node_id": self.node_id.hex(), "role": self.role, "host": self.host, "port": self.port,
            "identity_pk": self.identity_pk.hex(), "sphinx_pk": self.sphinx_pk.hex(),
            "link_pk": self.link_pk.hex(), "mlkem_pk": self.mlkem_pk.hex(),
            "published": self.published, "exit_policy": self.exit_policy,
        }
        if self.family:
            b["family"] = self.family
        if self.sphinx_epochs:
            b["sphinx_epochs"] = {str(e): pk.hex() for e, pk in sorted(self.sphinx_epochs.items())}
        return b

    def host_ip(self):
        """기술자 주소. IP 리터럴만 유효하다: 호스트 이름은 /24 제한과 /16 독립 그룹을 우회하는 데 쓰일 수 있다."""
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None

    def group_keys(self) -> list[str]:
        """독립 그룹 열쇠: 서명된 운영자 패밀리(있으면)와 공인 IPv4 /16 · IPv6 /32. 열쇠 하나라도 같으면 한 그룹이다
        (Consensus.group이 연결 성분으로 묶는다). 패밀리는 그룹을 합칠 뿐 나눌 수 없다."""
        keys = []
        if self.family:
            keys.append("fam:" + self.family)
        ip = self.host_ip()
        if ip is not None and is_global(ip):
            keys.append("net:" + str(ipaddress.ip_network(f"{ip}/{16 if ip.version == 4 else 32}", strict=False)))
        return keys

    def sphinx_key(self, epoch: int | None = None) -> bytes:
        """패킷을 만들 시점의 epoch 키. 로테이션을 하지 않는 노드면 고정 키."""
        return self.sphinx_epochs.get(current_epoch() if epoch is None else epoch, self.sphinx_pk)

    def to_json(self) -> dict:
        d = self.body()
        d["sig"] = self.sig.hex()
        return d

    @classmethod
    def from_json(cls, d: dict) -> "Descriptor":
        return cls(bytes.fromhex(d["node_id"]), d["role"], d["host"], int(d["port"]),
                   bytes.fromhex(d["identity_pk"]), bytes.fromhex(d["sphinx_pk"]),
                   bytes.fromhex(d["link_pk"]), bytes.fromhex(d["mlkem_pk"]), int(d["published"]),
                   d.get("exit_policy", {}), bytes.fromhex(d.get("sig", "")), -1,
                   {int(e): bytes.fromhex(pk) for e, pk in d.get("sphinx_epochs", {}).items()},
                   str(d.get("family", ""))[:64])

    @classmethod
    def create(cls, keys: NodeKeys, role: str, host: str, port: int, exit_policy: dict | None = None,
               sphinx_epochs: dict | None = None, family: str = "") -> "Descriptor":
        from .sphinx import BUNDLE_LEN
        # 실제 노드는 epoch 키 묶음(X25519 ‖ ML-KEM)을 게시한다. 묶음이 없을 때(테스트용 기술자)의 대체값.
        fallback = (keys.sphinx_pk + keys.mlkem_pk)[:BUNDLE_LEN]
        cur = (sphinx_epochs or {}).get(current_epoch(), fallback)
        d = cls(keys.node_id, role, host, port, keys.identity_pk, cur, keys.link_pk, keys.mlkem_pk,
                int(time.time()), exit_policy or {}, sphinx_epochs=dict(sphinx_epochs or {}), family=family[:64])
        d.sig = C.ed_sign(keys.identity_sk, b"MOSAIC-desc" + canonical(d.body()))
        return d

    def verify(self) -> bool:
        if self.role not in ROLES:
            return False
        if self.host_ip() is None:
            return False            # 호스트 이름은 받지 않는다 (§9)
        if self.node_id != C.h(b"node-id", self.identity_pk, n=16):
            return False
        from .sphinx import BUNDLE_LEN
        if len(self.sphinx_pk) != BUNDLE_LEN or len(self.link_pk) != 32 or len(self.mlkem_pk) != C.MLKEM_PK_LEN:
            return False
        if len(self.sphinx_epochs) > 4 or any(len(pk) != BUNDLE_LEN for pk in self.sphinx_epochs.values()):
            return False
        return C.ed_verify(self.identity_pk, self.sig, b"MOSAIC-desc" + canonical(self.body()))

    def digest(self) -> str:
        return C.h(canonical(self.to_json())).hex()


# ---------------------------------------------------------------- 서비스 기술자
SERVICE_TTL = 3600


@dataclass
class ServiceKeys:
    identity_sk: bytes
    identity_pk: bytes
    x25519_sk: bytes
    x25519_pk: bytes
    mlkem_seed: bytes
    mlkem_pk: bytes

    @property
    def address(self) -> str:
        from .e2e import service_address
        return service_address(self.identity_pk)

    @classmethod
    def generate(cls) -> "ServiceKeys":
        isk, ipk = C.ed_keygen()
        xsk, xpk = C.x25519_keygen()
        ms, mp = C.mlkem_keygen()
        return cls(isk, ipk, xsk, xpk, ms, mp)

    @classmethod
    def load_or_create(cls, path: str) -> "ServiceKeys":
        import os
        if os.path.exists(path):
            check_private(path)
            with open(path) as f:
                d = json.load(f)
            return cls(**{k: bytes.fromhex(d[k]) for k in cls.__dataclass_fields__})
        k = cls.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({f_: getattr(k, f_).hex() for f_ in cls.__dataclass_fields__}, f)
        return k


@dataclass
class ServiceDescriptor:
    """네이티브 서비스 기술자. 주소 = H(identity_pk)이므로 자기 인증된다. 권한 서버를 믿을 필요가 없다.
    intros: 서비스가 조각을 받는 (게이트웨이 id, 우편함 id) 목록. 마름모의 오른쪽 꼭짓점을 넓히는 데 쓴다."""
    address: str
    identity_pk: bytes
    x25519_pk: bytes
    mlkem_pk: bytes
    intros: list[tuple[bytes, bytes]]
    published: int
    sig: bytes = b""

    def body(self) -> dict:
        return {"address": self.address, "identity_pk": self.identity_pk.hex(), "x25519_pk": self.x25519_pk.hex(),
                "mlkem_pk": self.mlkem_pk.hex(), "intros": [[g.hex(), m.hex()] for g, m in self.intros],
                "published": self.published}

    def to_json(self) -> dict:
        d = self.body()
        d["sig"] = self.sig.hex()
        return d

    @classmethod
    def from_json(cls, d: dict) -> "ServiceDescriptor":
        return cls(d["address"], bytes.fromhex(d["identity_pk"]), bytes.fromhex(d["x25519_pk"]),
                   bytes.fromhex(d["mlkem_pk"]), [(bytes.fromhex(g), bytes.fromhex(m)) for g, m in d["intros"]],
                   int(d["published"]), bytes.fromhex(d.get("sig", "")))

    @classmethod
    def create(cls, keys: ServiceKeys, intros: list[tuple[bytes, bytes]]) -> "ServiceDescriptor":
        d = cls(keys.address, keys.identity_pk, keys.x25519_pk, keys.mlkem_pk, intros, int(time.time()))
        d.sig = C.ed_sign(keys.identity_sk, b"MOSAIC-svc" + canonical(d.body()))
        return d

    def verify(self) -> bool:
        from .e2e import service_address
        if self.address != service_address(self.identity_pk) or not self.intros or len(self.intros) > 16:
            return False
        if len(self.x25519_pk) != 32 or len(self.mlkem_pk) != C.MLKEM_PK_LEN:
            return False
        return C.ed_verify(self.identity_pk, self.sig, b"MOSAIC-svc" + canonical(self.body()))


def is_global(ip) -> bool:
    """공인 주소인가 (IANA 특수 목적 대역 제외). Rust `directory::is_global`과 같다: IPv4를 품은 IPv6 주소
    (NAT64 64:ff9b::/96, 6to4 2002::/16)는 안의 IPv4로 판단하고, IPv4 호환·사상 주소, Teredo, 사이트 로컬,
    지역용 NAT64, 멀티캐스트는 공인이 아니다."""
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    if ip.version == 4:
        o = ip.packed
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                    or o[0] == 0 or o[0] >= 240 or o == b"\xff\xff\xff\xff"
                    or (o[0] == 10) or (o[0] == 172 and 16 <= o[1] < 32) or (o[0] == 192 and o[1] == 168)
                    or (o[0] == 100 and (o[1] & 0xC0) == 64)
                    or (o[0] == 192 and o[1] == 0 and o[2] in (0, 2)) or (o[0] == 192 and o[1] == 88 and o[2] == 99)
                    or (o[0] == 198 and (o[1] & 0xFE) == 18) or (o[0] == 198 and o[1] == 51 and o[2] == 100)
                    or (o[0] == 203 and o[1] == 0 and o[2] == 113))
    b = ip.packed
    seg = [int.from_bytes(b[i:i + 2], "big") for i in range(0, 16, 2)]
    if seg[0] == 0x64 and seg[1] == 0xff9b and seg[2:6] == [0, 0, 0, 0]:
        return is_global(ipaddress.IPv4Address(b[12:16]))
    if seg[0] == 0x2002:
        return is_global(ipaddress.IPv4Address(b[2:6]))
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast
                or seg[0:6] == [0, 0, 0, 0, 0, 0]
                or (seg[0] & 0xfe00) == 0xfc00 or (seg[0] & 0xffc0) == 0xfe80 or (seg[0] & 0xffc0) == 0xfec0
                or (seg[0] == 0x64 and seg[1] == 0xff9b and seg[2] == 1)
                or (seg[0] == 0x2001 and seg[1] == 0x0db8) or (seg[0] == 0x2001 and seg[1] == 0)
                or seg[0:4] == [0x0100, 0, 0, 0] or ip.ipv4_mapped is not None)

# ---------------------------------------------------------------- 권한 서버
def _subnet(host: str) -> str | None:
    """권한 서버 등록 제한용 대역: 공인 IPv4 /24, IPv6 /48. 사설·루프백(테스트망)은 None."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if not is_global(ip):
        return None
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


AUTH_MAX_CONNS = 512           # 동시에 처리하는 연결 수 (Rust와 같다)
AUTH_MAX_CONNS_PER_IP = 16     # 출발지 묶음(IPv4 주소, IPv6 /64)마다. 루프백은 제외 (같은 기계)
AUTH_CONN_RATE = 10.0          # 출발지 묶음마다 초당 새 연결 (순간 두 배까지)
AUTH_REGISTER_RATE = 1.0       # 출발지 묶음마다 초당 등록 요청 (순간 두 배까지)
AUTH_REQUEST_TIMEOUT = 5       # 요청 한 줄을 받는 기한 (초)
PROBES_NEW = 16                # 동시에 하는 도달성 확인: 새 신원용
PROBES_KNOWN = 16              # 이미 아는 신원용
PROBE_FAIL_TTL = 60            # 실패한 확인을 기억하는 시간 (초)


def _source_key(peer: str) -> str:
    """출발지 묶음: IPv4는 주소, IPv6는 /64, IPv4 매핑 IPv6는 IPv4로 (Rust `node::source_key`와 같다)."""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class _Buckets:
    """출발지 묶음마다 초당 rate개, 순간 2·rate개까지 허용하는 토큰 버킷."""

    def __init__(self, rate: float):
        self.rate, self.b = rate, {}

    def take(self, key: str) -> bool:
        now = time.monotonic()
        if len(self.b) > 100_000:
            self.b = {k: v for k, v in self.b.items() if now - v[1] < 60}
        tokens, at = self.b.get(key, (2 * self.rate, now))
        tokens = min(2 * self.rate, tokens + (now - at) * self.rate)
        if tokens < 1:
            self.b[key] = (tokens, now)
            return False
        self.b[key] = (tokens - 1, now)
        return True


class Authority:
    """Sybil 대응: 같은 대역(/24, /48)에서 등록할 수 있는 노드 수를 제한하고, 선택적으로 허가 목록(identity 공개키)만
    받는다. 이것만으로 Sybil을 막을 수는 없다 (공격자는 여러 대역을 빌릴 수 있다). 운영망에는 운영자 검증과
    대역폭 측정이 더 필요하다."""

    def __init__(self, sk: bytes, host: str, port: int, max_per_subnet: int = 2,
                 allowlist: set[bytes] | None = None, allow_private_hosts: bool = False,
                 verify_reachability: bool = True, max_new_per_hour: int = 30):
        self.sk, self.pk = sk, C.ed25519.Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()
        self.host, self.port = host, port
        self.descs: dict[bytes, Descriptor] = {}           # 노드별 최신 기술자 (등록 상한 판정용)
        # 노드별 등록 이력 (등록 시각, 기술자). 주기 문서는 "주기 시작 전 마지막 등록"으로 만든다.
        self.history: dict[bytes, list[tuple[float, Descriptor]]] = {}
        self._snap: tuple[int, list[dict]] | None = None
        self.services: dict[str, ServiceDescriptor] = {}
        self.server: asyncio.base_events.Server | None = None
        self.max_per_subnet, self.allowlist = max_per_subnet, allowlist
        self.allow_private_hosts, self.verify_reachability = allow_private_hosts, verify_reachability
        self._reached: dict[tuple[bytes, str, int], float] = {}     # (node, 주소, 포트) → 확인 시각
        self._unreached: dict[tuple[bytes, str, int], float] = {}   # (node, 주소, 포트) → 실패한 시각
        self._probes = {False: PROBES_NEW, True: PROBES_KNOWN}       # 남은 확인 자리 (새 신원, 아는 신원)
        self._probing_nets: set[str] = set()
        self.max_new_per_hour = max_new_per_hour
        self._joins: list[float] = []                                # 최근 1시간에 받은 새 신원의 시각
        self._conns: dict[str, int] = {}
        self._conn_rate, self._register_rate = _Buckets(AUTH_CONN_RATE), _Buckets(AUTH_REGISTER_RATE)
        self.conns_refused = 0

    def admit(self, d: "Descriptor") -> bool:
        if self.allowlist is not None and d.identity_pk not in self.allowlist:
            return False
        ip = d.host_ip()
        if ip is None or ip.is_unspecified or not d.port:
            return False
        net = _subnet(d.host)
        if net is None:
            return self.allow_private_hosts
        if self.max_per_subnet <= 0:
            return True
        others = sum(1 for x in self.descs.values() if x.node_id != d.node_id and _subnet(x.host) == net)
        return others < self.max_per_subnet

    def _join_room(self, now: float) -> bool:
        self._joins = [t for t in self._joins if now - t < 3600]
        return self.max_new_per_hour <= 0 or len(self._joins) < self.max_new_per_hour

    async def reachable(self, d: "Descriptor", known: bool = False) -> bool:
        """기술자의 주소에서 그 링크 키를 가진 노드가 응답하는가 (주소를 사칭한 기술자를 거른다). Rust와 같은 자원
        제한: 실패 캐시(신원·주소·포트), 새 신원과 아는 신원의 확인 자리를 따로, 공인 대역마다 한 번에 하나."""
        if not self.verify_reachability:
            return True
        key, now = (d.node_id, d.host, d.port), time.time()
        if now - self._reached.get(key, 0) < 1800:
            return True
        if now - self._unreached.get(key, 0) < PROBE_FAIL_TTL:
            return False
        if self._probes[known] <= 0:
            return False
        net = _subnet(d.host)
        if net is not None and net in self._probing_nets:
            return False
        self._probes[known] -= 1
        if net is not None:
            self._probing_nets.add(net)
        from . import wire as W
        try:
            link = await W.connect(d.host, d.port, d.link_pk, d.mlkem_pk, timeout=5)
            link.close()
        except Exception:      # noqa: BLE001
            log.info("authority: %s:%d did not answer with the descriptor's link key", d.host, d.port)
            self._unreached = {k: t for k, t in self._unreached.items() if now - t < PROBE_FAIL_TTL}
            if len(self._unreached) < 100_000:
                self._unreached[key] = now
            return False
        finally:
            self._probes[known] += 1
            self._probing_nets.discard(net)
        self._unreached.pop(key, None)
        self._reached = {k: t for k, t in self._reached.items() if now - t < 1800}
        self._reached[key] = now
        return True

    async def start(self):
        self.server = await asyncio.start_server(self._handle, self.host, self.port)
        log.info("authority %s listening on %s:%d", self.pk.hex()[:16], self.host, self.port)

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        peer = (w.get_extra_info("peername") or ("?",))[0]
        try:
            local = ipaddress.ip_address(peer).is_loopback
        except ValueError:
            local = False
        src = _source_key(peer)
        per_ip = AUTH_MAX_CONNS if local else AUTH_MAX_CONNS_PER_IP
        if ((not local and not self._conn_rate.take(src)) or sum(self._conns.values()) >= AUTH_MAX_CONNS
                or self._conns.get(src, 0) >= per_ip):
            self.conns_refused += 1
            w.close()
            return
        self._conns[src] = self._conns.get(src, 0) + 1
        try:
            await self._serve(r, w, src, local)
        finally:
            self._conns[src] -= 1
            if self._conns[src] <= 0:
                del self._conns[src]

    async def _register(self, req: dict, src: str, local: bool) -> bool:
        """싼 검사부터, 밖으로 나가는 도달성 확인은 마지막에 (Rust `register_descriptor`와 같은 순서)."""
        if not local and not self._register_rate.take(src):
            return False
        d = Descriptor.from_json(req["descriptor"])
        if not (d.verify() and abs(time.time() - d.published) < 600 and self.admit(d)):
            return False
        known = d.node_id in self.history
        if not known and not self._join_room(time.time()):
            log.info("authority: new-identity rate limit reached; registration deferred")
            return False
        if not (await self.reachable(d, known) and self.admit(d)):
            return False
        if d.node_id not in self.history:
            if not self._join_room(time.time()):
                return False
            self._joins.append(time.time())
        old = self.descs.get(d.node_id)
        if old is None or old.published <= d.published:
            self.add_descriptor(d)
        return True

    async def _serve(self, r: asyncio.StreamReader, w: asyncio.StreamWriter, src: str, local: bool):
        try:
            line = await asyncio.wait_for(r.readline(), AUTH_REQUEST_TIMEOUT)
            if len(line) > 1 << 16:
                return
            req = json.loads(line)
            if req.get("op") == "register":
                resp = {"ok": await self._register(req, src, local)}
            elif req.get("op") == "publish_service":
                d = ServiceDescriptor.from_json(req["descriptor"])
                ok = d.verify() and abs(time.time() - d.published) < 600 and len(self.services) < 100_000
                if ok:
                    old = self.services.get(d.address)
                    if old is None or old.published <= d.published:
                        self.services[d.address] = d
                resp = {"ok": ok}
            elif req.get("op") == "consensus":
                resp = self.signed_document()
            else:
                resp = {"ok": False}
            w.write(canonical(resp) + b"\n")
            await w.drain()
        except Exception as e:      # noqa: BLE001
            log.debug("authority request error: %s", e)
        finally:
            w.close()

    def add_descriptor(self, d: "Descriptor", at: float | None = None) -> None:
        """검증을 마친 기술자를 등록 이력에 넣는다. at = 등록 시각 (기본: 지금)."""
        self.descs[d.node_id] = d
        h = self.history.setdefault(d.node_id, [])
        h.append((time.time() if at is None else at, d))
        h.sort(key=lambda x: x[0])
        del h[:-4]                  # 주기 경계 앞뒤를 덮을 만큼만 남긴다
        self._snap = None

    def snapshot(self, start: int) -> list[dict]:
        """주기 start의 노드 목록: 노드마다 start 전에 등록된 마지막 기술자. 언제 계산해도 같은 결과다."""
        if self._snap is not None and self._snap[0] == start:
            return self._snap[1]
        out = []
        for nid in sorted(self.history):
            before = [d for t, d in self.history[nid] if t < start]
            if before and start - before[-1].published < DESCRIPTOR_TTL:
                out.append(before[-1].to_json())
        self._snap = (start, out)
        return out

    def signed_document(self) -> dict:
        now = time.time()
        start = period_start(now)
        svcs = sorted((d for d in self.services.values() if now - d.published < SERVICE_TTL),
                      key=lambda d: d.address)
        # 서비스 기술자는 합의 문서에 통째로 싣는다 → 조회해도 권한 서버는 어떤 서비스를 찾는지 모른다
        doc = {"epoch": int(now // EPOCH_LEN), "valid_after": start, "descriptors": self.snapshot(start),
               "services": [d.to_json() for d in svcs]}
        return {"authority": self.pk.hex(), "doc": doc,
                "sig": C.ed_sign(self.sk, b"MOSAIC-consensus" + canonical(doc)).hex()}


MAX_DOC = 64 * 1024 * 1024      # 합의 문서 최대 크기. 기본 readline 한도(64KB)로는 노드가 20개만 넘어도 받지 못한다


async def _request(host: str, port: int, req: dict, timeout: float = 10) -> dict:
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port, limit=MAX_DOC), timeout)
    try:
        w.write(canonical(req) + b"\n")
        await w.drain()
        line = await asyncio.wait_for(r.readline(), timeout)
        return json.loads(line)
    finally:
        w.close()


async def publish_service(authorities: list[tuple[str, int, bytes]], desc: ServiceDescriptor) -> int:
    ok = 0
    for host, port, _pk in authorities:
        try:
            resp = await _request(host, port, {"op": "publish_service", "descriptor": desc.to_json()})
            ok += bool(resp.get("ok"))
        except Exception as e:     # noqa: BLE001
            log.warning("publish_service at %s:%d failed: %s", host, port, e)
    return ok


async def register(authorities: list[tuple[str, int, bytes]], desc: Descriptor) -> int:
    ok = 0
    for host, port, _pk in authorities:
        try:
            resp = await _request(host, port, {"op": "register", "descriptor": desc.to_json()})
            ok += bool(resp.get("ok"))
        except Exception as e:     # noqa: BLE001
            log.warning("register at %s:%d failed: %s", host, port, e)
    return ok


# ---------------------------------------------------------------- 합의
def independence_groups(nodes: dict[bytes, "Descriptor"]) -> dict[bytes, str]:
    """독립 그룹 = 같은 패밀리 또는 같은 공인 /16(/32)을 공유하는 노드들의 연결 성분. 이름은 가장 작은 node_id.
    Rust `independence_groups`와 같은 결과."""
    ids = sorted(nodes)
    parent = list(range(len(ids)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    first: dict[str, int] = {}
    for i, nid in enumerate(ids):
        for k in nodes[nid].group_keys():
            if k in first:
                a, b = find(i), find(first[k])
                parent[max(a, b)] = min(a, b)
            else:
                first[k] = i
    return {nid: "grp:" + ids[find(i)].hex() for i, nid in enumerate(ids)}


@dataclass
class Consensus:
    epoch: int
    nodes: dict[bytes, Descriptor]
    services: dict[str, ServiceDescriptor] = field(default_factory=dict)
    valid_after: int = 0            # 이 노드 목록이 유효해지는 주기 시작 시각
    groups: dict[bytes, str] = field(default_factory=dict)     # node_id → 독립 그룹 (assign_layers가 채운다)

    def group(self, node_id: bytes) -> str:
        return self.groups.get(node_id) or "grp:" + node_id.hex()

    def stale(self, now: float | None = None) -> bool:
        """새 주기가 시작되어 더 새 노드 목록이 있을 수 있는가"""
        return self.valid_after < period_start(now)

    def by_role(self, role: str) -> list[Descriptor]:
        return [d for d in self.nodes.values() if d.role == role]

    def layer(self, i: int) -> list[Descriptor]:
        return [d for d in self.nodes.values() if d.role == "mix" and d.layer == i]

    def assign_layers(self) -> None:
        self.groups = independence_groups(self.nodes)
        mixes = sorted(self.by_role("mix"), key=lambda d: C.h(b"layer", self.epoch.to_bytes(8, "big"), d.node_id))
        for i, d in enumerate(mixes):
            d.layer = i % NUM_LAYERS

    def usable(self) -> bool:
        return bool(self.by_role("gateway")) and bool(self.by_role("exit")) and all(
            self.layer(i) for i in range(NUM_LAYERS))


def build_consensus(documents: list[dict], authority_pks: list[bytes], threshold: int) -> Consensus:
    """권한 서버 문서들을 기술자 단위로 투표해 합의를 만든다. Rust `build_consensus`와 같다.

    - 문서 하나·기술자 하나의 형식 오류가 전체를 멈추지 않는다 (레코드마다 격리, 2차 외부 감사 MOSAIC-05).
    - 한 권한 서버는 같은 기술자에 한 표만 던진다.
    - 같은 합의 주기(valid_after)의 문서끼리만 센다. 임계값을 넘는 가장 새 주기를 고른다. 서로 다른 주기의 문서
      (재전송된 옛 문서 포함)를 섞어 표를 모으지 못하게 한다 (외부 감사 7차)."""
    trusted = {pk.hex() for pk in authority_pks}
    voted: set[str] = set()
    valid: list[tuple[int, int, list, list]] = []     # (valid_after, epoch, descriptors, services)
    for doc in documents:
        try:
            a = str(doc.get("authority", ""))
            body = doc["doc"]
            if a not in trusted or a in voted or not isinstance(body, dict):
                continue
            if not C.ed_verify(bytes.fromhex(a), bytes.fromhex(str(doc.get("sig", ""))),
                               b"MOSAIC-consensus" + canonical(body)):
                log.warning("bad consensus signature from %s", a[:16])
                continue
            epoch = int(body["epoch"])
            valid_after = int(body.get("valid_after", 0))
            descs, svcs = body.get("descriptors", []), body.get("services", [])
            if not isinstance(descs, list) or not isinstance(svcs, list):
                continue
        except Exception as e:     # noqa: BLE001
            log.warning("malformed consensus document ignored: %s", e)
            continue
        voted.add(a)
        valid.append((valid_after, epoch, descs, svcs))
    if len(valid) < threshold:
        raise RuntimeError(f"only {len(valid)} valid authority documents (< threshold {threshold})")
    per_period = Counter(v[0] for v in valid)
    ok = [va for va, n in per_period.items() if n >= threshold]
    if not ok:
        raise RuntimeError(f"no consensus period has {threshold} authority documents")
    valid_after = max(ok)
    votes: Counter[str] = Counter()
    seen: dict[str, Descriptor] = {}
    epochs: Counter[int] = Counter()
    services: dict[str, ServiceDescriptor] = {}
    for va, epoch, descs, svcs in valid:
        if va != valid_after:
            continue
        epochs[epoch] += 1
        for sj in svcs:
            try:
                sd = ServiceDescriptor.from_json(sj)
                if sd.verify() and (sd.address not in services or services[sd.address].published < sd.published):
                    services[sd.address] = sd
            except Exception:     # noqa: BLE001
                continue
        mine: set[str] = set()      # 이 권한 서버가 이미 표를 던진 기술자
        for dj in descs:
            try:
                d = Descriptor.from_json(dj)
                if not d.verify():
                    continue
                dg = d.digest()
            except Exception:     # noqa: BLE001
                continue            # 잘못된 기술자 하나는 건너뛰고 나머지를 계속 처리한다
            if dg in mine:
                continue
            mine.add(dg)
            votes[dg] += 1
            seen[dg] = d
    nodes: dict[bytes, Descriptor] = {}
    for dg, n in votes.items():
        if n >= threshold:
            d = seen[dg]
            if d.node_id not in nodes or nodes[d.node_id].published < d.published:
                nodes[d.node_id] = d
    c = Consensus(max(epochs.items(), key=lambda x: (x[1], x[0]))[0], nodes, services, valid_after)
    c.assign_layers()
    return c


def consensus_fresh(valid_after: int, now: float | None = None) -> bool:
    """합의 주기가 지금 쓸 만한가: 지금 주기에서 세 주기 + 60초 이내, 미래로 60초 이내. Rust와 같다."""
    now = time.time() if now is None else now
    return valid_after <= now + 60 and valid_after + 3 * consensus_period() + 60 >= period_start(now)


async def fetch_consensus(authorities: list[tuple[str, int, bytes]], threshold: int) -> Consensus:
    docs = []
    for host, port, _pk in authorities:
        try:
            docs.append(await _request(host, port, {"op": "consensus"}))
        except Exception as e:     # noqa: BLE001
            log.warning("consensus fetch from %s:%d failed: %s", host, port, e)
    c = build_consensus(docs, [pk for _, _, pk in authorities], threshold)
    if not consensus_fresh(c.valid_after):
        raise RuntimeError(f"consensus for period {c.valid_after} is not current; refusing a stale or replayed document")
    return c


def parse_authorities(spec: list[str]) -> list[tuple[str, int, bytes]]:
    """'host:port:pubkeyhex' 목록"""
    out = []
    for s in spec:
        host, port, pk = s.rsplit(":", 2)
        out.append((host, int(port), bytes.fromhex(pk)))
    return out
