"""MOSAIC SOCKS5를 경유하는 HTTP/1.1 클라이언트. 모든 사용자가 같은 지문을 갖도록 헤더를 통일한다."""
from __future__ import annotations

import http.client
import socket
import ssl
import struct
import threading
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# 모든 MOSAIC 사용자가 똑같은 헤더를 보낸다 (군중 속에 숨기)
UNIFORM_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}
MAX_BODY = 25 * 1024 * 1024


class FetchError(Exception):
    pass


def socks_connect(proxy: tuple[str, int], host: str, port: int, isolation: str, timeout: float) -> socket.socket:
    s = socket.create_connection(proxy, timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x02")
        if s.recv(2) != b"\x05\x02":
            raise FetchError("SOCKS auth negotiation failed")
        u = isolation.encode()[:255]
        s.sendall(b"\x01" + bytes([len(u)]) + u + b"\x01x")
        if s.recv(2)[1:2] != b"\x00":
            raise FetchError("SOCKS auth failed")
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
        resp = _recvn(s, 10)
        if resp[1] != 0:
            raise FetchError(f"mixnet could not reach {host}:{port} (SOCKS code {resp[1]})")
        return s
    except Exception:
        s.close()
        raise


def _recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise FetchError("SOCKS connection closed")
        b += c
    return b


@dataclass
class Response:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    url: str

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return default

    def headers_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]


@dataclass
class _Cookie:
    value: str
    secure: bool
    host_only: bool
    expires: float | None          # None = 세션 쿠키 (메모리에만 있으므로 셸을 닫으면 어차피 사라진다)


MAX_COOKIE_BYTES = 4096            # 쿠키 하나(이름+값) (Rust와 같다)
MAX_COOKIES_PER_SITE = 180
MAX_COOKIES_TOTAL = 10_000
MAX_COOKIE_BYTES_TOTAL = 16 << 20
MAX_IDLE_TOTAL = 64                # 모든 키를 합친 유휴 연결 수


@dataclass
class CookieJar:
    """최상위 사이트별로 분리된 메모리 쿠키 저장소 (first-party isolation). 디스크에 남지 않는다.
    RFC 6265bis의 Domain·Path·Expires·Max-Age·Secure 규칙을 따른다. 공개 접미사 판정은 PSL을 쓴다."""
    jars: dict[str, dict[tuple[str, str, str], _Cookie]] = field(default_factory=dict)   # top → (domain, path, name)
    lock: threading.Lock = field(default_factory=threading.Lock)
    _used: dict[str, int] = field(default_factory=dict)       # 사이트 → 마지막 사용 (LRU)
    _tick: object = field(default_factory=lambda: __import__("itertools").count())

    @staticmethod
    def _domain_match(host: str, domain: str, host_only: bool) -> bool:
        return host == domain or (not host_only and host.endswith("." + domain))

    @staticmethod
    def _path_match(req: str, cpath: str) -> bool:
        return req == cpath or (req.startswith(cpath) and (cpath.endswith("/") or req[len(cpath):len(cpath) + 1] == "/"))

    def header(self, top: str, host: str, secure: bool = True, path: str = "/") -> str:
        """secure=False(평문 HTTP)이면 Secure 쿠키는 보내지 않는다. 출구가 세션 쿠키를 훔쳐보지 못하게."""
        from .psl import normalize
        host, now = normalize(host), time.time()
        with self.lock:
            j = self.jars.get(top, {})
            for key in [k for k, c in j.items() if c.expires is not None and c.expires <= now]:
                del j[key]
            hits = [(k, c) for k, c in j.items()
                    if self._domain_match(host, k[0], c.host_only) and self._path_match(path or "/", k[1])
                    and (secure or not c.secure)]
            hits.sort(key=lambda kc: -len(kc[0][1]))         # 경로가 긴 것 먼저 (RFC 6265 5.4)
            return "; ".join(f"{k[2]}={c.value}" for k, c in hits)

    def store(self, top: str, host: str, set_cookies: list[str], secure: bool = True, path: str = "/"):
        from email.utils import parsedate_to_datetime

        from .psl import is_ip, is_public_suffix, normalize
        host, now = normalize(host), time.time()
        with self.lock:
            j = self.jars.setdefault(top, {})
            self._used[top] = next(self._tick)
            for sc in set_cookies:
                if len(sc) > 2 * MAX_COOKIE_BYTES:
                    continue
                parts = [p.strip() for p in sc.split(";")]
                if "=" not in parts[0]:
                    continue
                name, value = (x.strip() for x in parts[0].split("=", 1))
                if not name:
                    continue
                attrs = {}
                for p in parts[1:]:
                    k, _, v = p.partition("=")
                    attrs[k.strip().lower()] = v.strip()
                is_secure = "secure" in attrs or name.startswith(("__Secure-", "__Host-"))
                if is_secure and not secure:
                    continue                       # 평문 응답이 Secure 쿠키를 심는 것은 거부
                # Domain: 공개 접미사(co.nz, com, github.io…)에 거는 쿠키는 버린다. 호스트와 같으면 호스트 전용.
                d = normalize(attrs.get("domain", "").lstrip("."))
                host_only = True
                domain = host
                if d and not name.startswith("__Host-"):
                    if is_public_suffix(d):
                        if d != host:
                            continue
                    elif is_ip(host) or not (host == d or host.endswith("." + d)):
                        continue                   # 다른 도메인이나 IP에 대한 Domain 지정은 무효
                    else:
                        domain, host_only = d, False
                cpath = attrs.get("path", "")
                if not cpath.startswith("/"):
                    cpath = path.rsplit("/", 1)[0] or "/" if path else "/"
                if name.startswith("__Host-") and cpath != "/":
                    continue
                expires = None
                try:
                    if "max-age" in attrs:
                        expires = now + int(attrs["max-age"])
                    elif "expires" in attrs:
                        expires = parsedate_to_datetime(attrs["expires"]).timestamp()
                except (ValueError, TypeError, OverflowError):
                    expires = None
                key = (domain, cpath, name)
                if expires is not None and expires <= now:
                    j.pop(key, None)               # 삭제 요청
                    continue
                if len(name) + len(value) > MAX_COOKIE_BYTES:
                    continue                       # 너무 큰 쿠키는 저장하지 않는다
                j.pop(key, None)
                j[key] = _Cookie(value, is_secure, host_only, expires)
                while len(j) > MAX_COOKIES_PER_SITE:   # 사이트당 상한: 가장 오래된 것부터
                    j.pop(next(iter(j)))
            self._enforce_totals(top)

    def _enforce_totals(self, current: str):
        """전체 상한: 만료와 빈 사이트를 지우고, 넘으면 가장 오래 쓰지 않은 사이트의 가장 오래된 쿠키부터 버린다."""
        now = time.time()
        for t in list(self.jars):
            self.jars[t] = {k: c for k, c in self.jars[t].items() if c.expires is None or c.expires > now}
            if not self.jars[t]:
                del self.jars[t]
                self._used.pop(t, None)
        size = lambda k, c: len(k[0]) + len(k[1]) + len(k[2]) + len(c.value) + 32     # noqa: E731
        count = sum(len(j) for j in self.jars.values())
        total = sum(size(k, c) for j in self.jars.values() for k, c in j.items())
        while count > MAX_COOKIES_TOTAL or total > MAX_COOKIE_BYTES_TOTAL:
            site = min(self.jars, key=lambda t: (t == current, self._used.get(t, 0)))
            j = self.jars[site]
            k = next(iter(j))
            total -= size(k, j.pop(k))
            count -= 1
            if not j:
                del self.jars[site]
                self._used.pop(site, None)

    def clear(self):
        with self.lock:
            self.jars.clear()
            self._used.clear()


def _inflate(data: bytes, wbits: int) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, MAX_BODY + 1)
    if len(out) > MAX_BODY or d.unconsumed_tail:
        raise FetchError("decompressed response too large")
    return out


def decompress(enc: str, data: bytes) -> bytes:
    """압축 해제. 출력도 MAX_BODY로 제한한다 (압축 폭탄: 수십 KB가 수 GB로 풀리는 응답)."""
    try:
        if enc in ("gzip", "x-gzip"):
            return _inflate(data, 16 + zlib.MAX_WBITS)
        if enc == "deflate":
            try:
                return _inflate(data, zlib.MAX_WBITS)
            except zlib.error:
                return _inflate(data, -zlib.MAX_WBITS)
    except zlib.error as e:
        raise FetchError(f"decompression failed: {e}") from e
    return data


def _secure_transport(sp, secure_hosts) -> bool:
    """출구가 내용을 볼 수 없는 연결인가: TLS, .mosaic(E2E), 다중 입구 엔드포인트(E2E)."""
    h = sp.hostname or ""
    return sp.scheme == "https" or h.endswith(".mosaic") or h in secure_hosts


class ConnPool:
    """사이트(격리 키)별 keep-alive 연결 풀. 연결 하나 = 믹스넷 스트림 하나이므로, 재사용하면 스트림마다
    드는 SURB 공급(상향 패킷)과 연결 지연이 사라진다. 격리 키가 키에 들어가 사이트끼리 연결을 공유하지 않는다."""

    def __init__(self, max_idle: int = 6, ttl: float = 25):
        self.max_idle, self.ttl = max_idle, ttl
        self.idle: dict[tuple, list[tuple["_Conn", float]]] = {}
        self.lock = threading.Lock()
        self.stats = {"new": 0, "reused": 0, "retried": 0}

    def _purge(self, now: float):
        """만료된 연결을 닫고 빈 키를 지운다 (풀에 손댈 때마다)."""
        for k in list(self.idle):
            keep = []
            for conn, t in self.idle[k]:
                if now - t < self.ttl and conn.sock is not None:
                    keep.append((conn, t))
                else:
                    conn.close()
            if keep:
                self.idle[k] = keep
            else:
                del self.idle[k]

    def get(self, key: tuple, factory) -> tuple["_Conn", bool]:
        now = time.monotonic()
        with self.lock:
            self._purge(now)
            lst = self.idle.get(key, [])
            while lst:
                conn, t = lst.pop()
                if now - t < self.ttl and conn.sock is not None:
                    self.stats["reused"] += 1
                    return conn, True
                conn.close()
            self.stats["new"] += 1
        return factory(), False

    def put(self, key: tuple, conn: "_Conn"):
        """키마다 max_idle개, 모두 합쳐 MAX_IDLE_TOTAL개까지. 넘치면 가장 오래 쉰 연결을 닫는다. Rust와 같다."""
        now = time.monotonic()
        with self.lock:
            self._purge(now)
            lst = self.idle.setdefault(key, [])
            if len(lst) >= self.max_idle:
                conn.close()
                return
            lst.append((conn, now))
            while sum(len(v) for v in self.idle.values()) > MAX_IDLE_TOTAL:
                k = min(self.idle, key=lambda x: min(t for _, t in self.idle[x]))
                i = min(range(len(self.idle[k])), key=lambda n: self.idle[k][n][1])
                self.idle[k].pop(i)[0].close()
                if not self.idle[k]:
                    del self.idle[k]

    def drop(self, isolation: str):
        """한 격리 키(사이트)의 유휴 연결만 닫는다."""
        with self.lock:
            for key in [k for k in self.idle if k[3] == isolation]:
                for conn, _ in self.idle.pop(key):
                    conn.close()

    def clear(self):
        with self.lock:
            for lst in self.idle.values():
                for conn, _ in lst:
                    conn.close()
            self.idle.clear()


POOL = ConnPool()
_RETRYABLE = (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError,
              ConnectionAbortedError, http.client.CannotSendRequest)


class _Conn(http.client.HTTPConnection):
    def __init__(self, host, port, proxy, isolation, timeout, tls: bool):
        super().__init__(host, port, timeout=timeout)
        self._proxy, self._iso, self._tls = proxy, isolation, tls

    def connect(self):
        s = socks_connect(self._proxy, self.host, self.port, self._iso, self.timeout)
        if self._tls:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            s = ctx.wrap_socket(s, server_hostname=self.host)
        self.sock = s


HTTPS_ONLY_BLOCK = "HTTPS-only mode: blocked a plain-HTTP request/redirect: "


def fetch(proxy: tuple[str, int], url: str, isolation: str, jar: CookieJar | None = None, top: str = "",
          method: str = "GET", body: bytes | None = None, extra: dict | None = None,
          timeout: float = 120, max_redirects: int = 8, insecure_sites=frozenset(),
          secure_hosts: frozenset = frozenset()) -> Response:
    """insecure_sites: 사용자가 평문 HTTP를 허락한 사이트(eTLD+1). 리다이렉트마다 목적지 사이트로 다시 검사한다
    (한 사이트의 허락이 다른 사이트로 번지지 않게, 외부 감사 F-01). Rust와 같다."""
    from .psl import site_of
    for _ in range(max_redirects + 1):
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https") or not sp.hostname:
            raise FetchError("unsupported URL")
        if (sp.scheme == "http" and not sp.hostname.endswith(".mosaic") and site_of(sp.hostname) not in insecure_sites
                and sp.hostname not in secure_hosts):
            raise FetchError(HTTPS_ONLY_BLOCK + url)
        port = sp.port or (443 if sp.scheme == "https" else 80)
        key = (sp.scheme, sp.hostname, port, isolation, proxy)

        def factory():
            return _Conn(sp.hostname, port, proxy, isolation, timeout, sp.scheme == "https")
        headers = dict(UNIFORM_HEADERS)
        if extra:
            headers.update(extra)
        if jar is not None:
            c = jar.header(top, sp.hostname, secure=_secure_transport(sp, secure_hosts), path=sp.path or "/")
            if c:
                headers["Cookie"] = c
        path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        for attempt in range(2):
            conn, reused = POOL.get(key, factory)
            try:
                conn.request(method, path, body=body, headers=headers)
                r = conn.getresponse()
                data = r.read(MAX_BODY + 1)
                break
            except _RETRYABLE:
                conn.close()
                # 재사용한 연결이 그새 닫혔을 때만, 그리고 멱등 요청일 때만 새 연결로 한 번 더
                if not (reused and method in ("GET", "HEAD") and attempt == 0):
                    raise
                POOL.stats["retried"] += 1
            except Exception:
                conn.close()
                raise
        if r.will_close or len(data) > MAX_BODY:
            conn.close()
        else:
            POOL.put(key, conn)
        if len(data) > MAX_BODY:
            raise FetchError("response too large")
        hdrs = r.getheaders()
        if jar is not None:
            jar.store(top, sp.hostname, [v for k, v in hdrs if k.lower() == "set-cookie"],
                      secure=_secure_transport(sp, secure_hosts), path=sp.path or "/")
        data = decompress(r.getheader("Content-Encoding", "").lower().strip(), data)
        if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
            from urllib.parse import urljoin
            url = urljoin(url, r.getheader("Location"))
            if r.status in (301, 302, 303):
                method, body = "GET", None
            continue
        return Response(r.status, r.reason, hdrs, data, url)
    raise FetchError("too many redirects")
