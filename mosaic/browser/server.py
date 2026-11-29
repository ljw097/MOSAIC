"""MOSAIC 브라우저: 렌더링은 사용자의 기존 브라우저가 맡고, 네트워크·정책은 MOSAIC이 맡는다.

http://127.0.0.1:8118/<token>/ 을 열면 된다.
- 모든 요청은 MOSAIC 믹스넷을 거친다. 사이트(eTLD+1)마다 출구와 쿠키 저장소가 따로다.
- 스크립트는 실행되지 않는다 (정화 + CSP script-src 'none'). WebRTC·Canvas·폰트 열거 같은
  JS 기반 지문채취와 IP 누출이 원천적으로 막힌다.
- 같은 User-Agent, 같은 Accept-*, Referer 없음. 모든 사용자의 요청이 똑같아 보인다.
- HTTPS 전용이다. 평문 HTTP는 사용자가 매번 확인해야 하고, HTTPS→HTTP 리다이렉트와 HTTP 하위 리소스는 막는다.
- .mosaic 주소는 출구 없이 서비스까지 E2E로 간다.
- 무작위 토큰이 경로에 들어간다. 같은 컴퓨터의 다른 웹페이지가 이 프록시를 악용(CSRF)
  하기 어렵다.
"""
from __future__ import annotations

import html
import json
import logging
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlencode, urlsplit  # noqa: F401

from ..client import PROFILES
from .fetcher import CookieJar, FetchError, fetch
from .i18n import DEFAULT as DEFAULT_LANG
from .i18n import LANGS, tr
from .sanitizer import Rewriter, rewrite_css, sanitize_html

log = logging.getLogger("mosaic.browser")

CSP = ("default-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; object-src 'none'; frame-src 'none'; "
       "worker-src 'none'; connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'")
# 셸(우리 코드)만 스크립트를 실행한다. 외부 출처는 하나도 허용하지 않는다.
SHELL_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-src 'self'; "
             "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
STATIC_DIR = __import__("pathlib").Path(__file__).with_name("static")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".html": "text/html; charset=utf-8"}
GEM = ('<svg viewBox="0 0 16 16"><path d="M8 1.5l6.5 6.5L8 14.5 1.5 8z" fill="none" stroke="currentColor" '
       'stroke-width="1.4"/><path d="M8 5.2L10.8 8 8 10.8 5.2 8z" fill="currentColor"/></svg>')
ICO_WARN = ('<svg viewBox="0 0 16 16"><path d="M8 2l6.5 11.5h-13z" fill="none" stroke="currentColor" stroke-width="1.5" '
            'stroke-linejoin="round"/><path d="M8 6.5v3.2M8 11.6v.1" stroke="currentColor" stroke-width="1.6" '
            'stroke-linecap="round"/></svg>')
ICO_ERR = ('<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.5"/>'
           '<path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>')
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}
# PDF는 뺐다: 외부 뷰어로 열면 MOSAIC 밖에서 인터넷에 접속할 수 있으므로 다운로드 확인을 거친다
PASS_TYPES = ("image/", "font/", "audio/", "video/", "text/plain", "application/font",
              "application/x-font", "application/vnd.ms-fontobject")
MULTI_SUFFIX = {"co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr", "co.uk", "org.uk", "ac.uk", "co.jp",
                "ne.jp", "or.jp", "com.au", "net.au", "com.cn", "com.br", "co.in", "github.io"}


def is_secure(url: str, endpoints=()) -> bool:
    """출구 노드가 내용을 읽을 수 없는 URL인가: HTTPS(종단 TLS), .mosaic(E2E, 출구 없음),
    또는 다중 입구 엔드포인트 도메인(E2E, 출구는 조각 하나씩만 중계)."""
    sp = urlsplit(url)
    host = sp.hostname or ""
    return sp.scheme == "https" or host.endswith(".mosaic") or host in endpoints


def site_of(host: str) -> str:
    import ipaddress
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    labels = (host or "").lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


STYLE = """
#mosaic-bar{all:initial;position:sticky;top:0;z-index:2147483647;display:flex;gap:8px;align-items:center;
 padding:8px 12px;background:#101418;color:#e8edf2;font:14px/1.4 system-ui,sans-serif;border-bottom:2px solid #3fb68b}
#mosaic-bar *{font:inherit;color:inherit}
#mosaic-bar form{display:flex;flex:1;gap:6px;margin:0}
#mosaic-bar input[type=text]{flex:1;min-width:0;padding:6px 10px;border-radius:6px;border:1px solid #3a4550;background:#1b2229}
#mosaic-bar button,#mosaic-bar a.btn{padding:6px 10px;border-radius:6px;border:1px solid #3a4550;background:#222b33;
 cursor:pointer;text-decoration:none;white-space:nowrap}
#mosaic-bar .logo{font-weight:700;color:#3fb68b;text-decoration:none}
#mosaic-warn{all:initial;display:block;padding:6px 12px;background:#5a2a00;color:#ffd9b0;font:13px system-ui,sans-serif}
"""


class BrowserServer:
    def __init__(self, socks: tuple[str, int], host: str = "127.0.0.1", port: int = 8118, client=None, loop=None,
                 lang: str = DEFAULT_LANG):
        self.socks, self.host, self.port = socks, host, port
        self.client, self.loop = client, loop
        self.token = secrets.token_urlsafe(16)
        self.jar = CookieJar()
        self.downloads: dict[str, tuple[bytes, str, str, float]] = {}    # id → (본문, MIME, 파일명, 시각)
        self.lang = lang if lang in LANGS else DEFAULT_LANG     # UI 언어 (기본 영어)
        self.http_ok: set[str] = set()      # 이번 세션에 사용자가 평문 HTTP를 허락한 사이트 (새 신원이면 지움)
        self.dl_lock = threading.Lock()
        self.httpd: ThreadingHTTPServer | None = None

    @property
    def prefix(self) -> str:
        return f"/{self.token}"

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.prefix}/"

    def start(self):
        srv = self

        class H(Handler):
            server_ref = srv

        self.httpd = ThreadingHTTPServer((self.host, self.port), H)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True, name="mosaic-browser").start()
        log.info("MOSAIC browser at %s", self.url)

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()

    def endpoint_domains(self) -> frozenset:
        return frozenset(self.client.endpoints) if self.client is not None else frozenset()

    def discover_endpoint(self, url: str):
        """HTTPS 응답에 Mosaic-Endpoint 헤더가 있으면 .well-known 기술자를 HTTPS로 받아 검증하고 등록한다.
        도메인 인증서가 키 결합을 보증한다 (Tor의 Onion-Location과 같은 발상)."""
        from .fetcher import fetch as _fetch
        from ..endpoint import WELL_KNOWN, parse_well_known
        sp = urlsplit(url)
        if sp.scheme != "https" or self.client is None or sp.hostname in self.client.endpoints:
            return
        try:
            r = _fetch(self.socks, f"https://{sp.netloc}{WELL_KNOWN}", "site:" + site_of(sp.hostname), None, "",
                       extra={"Accept": "application/json"})
            if r.status == 200 and urlsplit(r.url).scheme == "https":
                d = parse_well_known(sp.hostname, r.body)
                self.loop.call_soon_threadsafe(self.client.add_endpoint, d)
                log.info("endpoint discovered for %s: %d entry ports", sp.hostname, len(d.ports))
        except Exception as e:      # noqa: BLE001
            log.info("endpoint discovery for %s failed: %s", sp.hostname, e)

    def new_route(self, host: str):
        """이 사이트만 새 출구·새 연결. 쿠키와 다른 사이트는 그대로."""
        from .fetcher import POOL
        if not host:
            return
        iso = "site:" + site_of(host)
        POOL.drop(iso)
        if self.client and self.loop:
            self.loop.call_soon_threadsafe(self.client.new_route, "user:" + iso)

    def new_identity(self):
        from .fetcher import POOL
        self.jar.clear()
        POOL.clear()            # 기존 스트림(=기존 출구)을 재사용하지 않는다
        self.http_ok.clear()
        if self.client and self.loop:
            self.loop.call_soon_threadsafe(self.client.new_identity)

    def toolbar(self, url: str, insecure: bool = False) -> str:
        p = self.prefix
        host = urlsplit(url).hostname or ""
        badge = ""
        if host in self.endpoint_domains():
            badge = f'<span class="btn" title="{tr(self.lang, "bar.multi.title")}">{tr(self.lang, "bar.multi")}</span>'
        elif host.endswith(".mosaic"):
            badge = f'<span class="btn" title="{tr(self.lang, "bar.mosaic.title")}">◇ .mosaic</span>'
        warn = (f'<div id="mosaic-warn">{tr(self.lang, "bar.http")}</div>'
                if insecure else "")
        return (f'<style>{STYLE}</style><div id="mosaic-bar"><a class="logo" href="{p}/">MOSAIC</a>'
                f'<form action="{p}/view" method="get"><input type="text" name="u" value="{html.escape(url)}" '
                f'placeholder="{tr(self.lang, "bar.placeholder")}" autocomplete="off"><button type="submit">{tr(self.lang, "bar.go")}</button></form>'
                f'<form action="{p}/newid" method="post" style="flex:0"><button type="submit" '
                f'title="{tr(self.lang, "bar.newid.title")}">{tr(self.lang, "bar.newid")}</button></form>{badge}'
                f'<a class="btn" href="{p}/status">{tr(self.lang, "bar.status")}</a></div>{warn}')


class Handler(BaseHTTPRequestHandler):
    server_ref: BrowserServer
    protocol_version = "HTTP/1.1"
    server_version = "MOSAIC"
    sys_version = ""

    def log_message(self, fmt, *args):
        log.debug("browser: " + fmt, *args)

    # ------------------------------------------------------------ 응답 헬퍼
    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # extra가 같은 헤더(예: CSP)를 주면 기본값을 대체한다. 두 번 보내면 브라우저가 둘 다 적용한다.
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def t(self, key: str, **kw) -> str:
        return tr(self.server_ref.lang, key, **kw)

    @property
    def framed(self) -> bool:
        """셸의 iframe 안에서 요청됐는가. 그렇다면 페이지에 도구 막대를 넣지 않는다 (셸이 가진다)."""
        return self.headers.get("Sec-Fetch-Dest") == "iframe"

    def bar(self, url: str, insecure: bool = False) -> str:
        if self.framed:
            return ""
        return self.server_ref.toolbar(url, insecure)

    def _page(self, title: str, inner: str, status: int = 200, url: str = ""):
        s = self.server_ref
        doc = (f'<!doctype html><html lang="{s.lang}"><head><meta charset="utf-8"><meta name="viewport" '
               f'content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>'
               f'<link rel="stylesheet" href="{s.prefix}/static/page.css"></head><body>'
               f'{self.bar(url)}{inner}</body></html>')
        self._send(status, doc.encode(), "text/html; charset=utf-8")

    def _notice(self, title: str, heading: str, url: str, body_html: str, actions: list[tuple[str, str, str]],
                warn: bool = False, detail: str = "", status: int = 200):
        acts = "".join(f'<a class="btn {c}" href="{html.escape(h)}">{html.escape(t)}</a>' for c, h, t in actions)
        det = f'<div class="detail">{html.escape(detail)}</div>' if detail else ""
        self._page(title, f'<div class="notice {"warn" if warn else ""}"><div class="ico">{ICO_WARN if warn else ICO_ERR}'
                          f'</div><h1>{html.escape(heading)}</h1><div class="url">{html.escape(url)}</div>{body_html}'
                          f'<div class="actions">{acts}</div>{det}</div>', status, url)

    def _err(self, msg: str, status: int = 502, url: str = ""):
        s = self.server_ref
        acts = [("primary", f"{s.prefix}/view?u={quote(url, safe='')}", self.t("err.retry"))] if url else []
        acts.append(("quiet", f"{s.prefix}/start", self.t("err.newtab")))
        self._notice(self.t("err.title"), self.t("err.head"), url, self.t("err.body"), acts, detail=msg, status=status)

    # ------------------------------------------------------------ 라우팅
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._route("GET", None)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 10 * 1024 * 1024)) if n else b""
        self._route("POST", body)

    def _route(self, method: str, body: bytes | None):
        s = self.server_ref
        sp = urlsplit(self.path)
        if not sp.path.startswith(s.prefix + "/") and sp.path != s.prefix:
            self._send(404, b"not found", "text/plain")
            return
        route = sp.path[len(s.prefix):] or "/"
        q = {k: v[0] for k, v in parse_qs(sp.query, keep_blank_values=True).items()}
        try:
            if sp.path == s.prefix:
                self.send_response(301)
                self.send_header("Location", s.prefix + "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif route == "/":
                self._shell()
            elif route.startswith("/static/"):
                self._static(route[len("/static/"):], SHELL_CSP)
            elif route == "/start":
                self._start()
            elif route == "/blocked":
                self._notice(self.t("blocked.title"), self.t("blocked.head"), "", self.t("blocked.body"),
                             [("quiet", f"{s.prefix}/start", self.t("err.newtab"))], warn=True)
            elif route == "/api/lang" and method == "POST":
                if q.get("l") not in LANGS:
                    self._send(400, b"bad lang", "text/plain")
                else:
                    s.lang = q["l"]
                    self._send(204, b"", "text/plain")
            elif route == "/download":
                self._download(q.get("id", ""))
            elif route == "/go":
                self._go(q.get("q", ""))
            elif route == "/api/status":
                self._api_status()
            elif route == "/api/newid" and method == "POST":
                s.new_identity()
                self._send(204, b"", "text/plain")
            elif route == "/api/newroute" and method == "POST":
                s.new_route(q.get("host", ""))
                self._send(204, b"", "text/plain")
            elif route == "/api/profile" and method == "POST":
                name = q.get("name", "")
                if s.client is None or name not in PROFILES:
                    self._send(400, b"bad profile", "text/plain")
                else:
                    s.loop.call_soon_threadsafe(s.client.set_profile, name)
                    self._send(204, b"", "text/plain")
            elif route == "/view" and "u" in q:
                self._view(q["u"], method="GET", ok=q.get("ok") == "1")
            elif route == "/res" and "u" in q:
                self._res(q["u"], q.get("top", ""))
            elif route == "/form":
                self._form(method, q, body)
            elif route == "/newid" and method == "POST":
                s.new_identity()
                self._page(self.t("newid.title"), self.t("newid.body"))
            elif route == "/status":
                self._status()
            else:
                self._send(404, b"not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _shell(self):
        body = (STATIC_DIR / "shell.html").read_bytes().replace(b"{{LANG}}", self.server_ref.lang.encode())
        self._send(200, body, "text/html; charset=utf-8", {"Content-Security-Policy": SHELL_CSP})

    def _static(self, name: str, csp: str):
        f = STATIC_DIR / name
        if "/" in name or ".." in name or f.suffix not in STATIC_TYPES or not f.is_file():
            self._send(404, b"not found", "text/plain")
            return
        hdrs = {"Content-Security-Policy": csp}
        if name == "page.css":
            hdrs = {}
        self._send(200, f.read_bytes(), STATIC_TYPES[f.suffix], hdrs)

    def _send_json(self, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self._send(200, body, "application/json; charset=utf-8")

    def _api_status(self):
        c = self.server_ref.client
        if c is None:
            self._send_json({"stats": {}, "endpoints": [], "services": []})
            return
        self._send_json({
            "stats": c.stats, "profile": c.profile.name, "profiles": list(PROFILES), "lang": self.server_ref.lang,
            "profile_info": {n: {"delay_ms": p.mean_delay_ms, "rate": p.rate_payload,
                                 "split": f"{p.split_k[0]}..{p.split_k[1]}+{p.split_extra[0]}..{p.split_extra[1]}"}
                             for n, p in PROFILES.items()},
            "gateways": [l.gateway.node_id.hex()[:10] for l in c.lanes],
            "split_forward": f"k∈{{{c.profile.split_k[0]}..{c.profile.split_k[1]}}}, n=k+{{{c.profile.split_extra[0]}..{c.profile.split_extra[1]}}}",
            "split_reply": f"{c.profile.reply_k}-of-{c.profile.reply_n}",
            "nodes": len(c.consensus.nodes) if c.consensus else 0,
            "open_streams": len(c.streams),
            "endpoints": sorted(c.endpoints),
            "services": sorted(c.consensus.services) if c.consensus else [],
        })

    def _go(self, query: str):
        """새 탭 검색창: 주소처럼 보이면 열고, 아니면 JS 없이 동작하는 DuckDuckGo HTML 검색."""
        qs = query.strip()
        host = qs.split("/")[0].split(":")[0].lower()
        if not qs:
            self._start()
        elif "://" in qs or (" " not in qs and "." in host):
            self._view(qs)
        else:
            self._view("https://html.duckduckgo.com/html/?" + urlencode({"q": qs}))

    def _start(self):
        s = self.server_ref
        c = s.client
        tiles = ""
        if c is not None:
            for d in sorted(c.endpoints):
                tiles += (f'<a class="tile" href="{s.prefix}/view?u={quote("http://" + d + "/", safe="")}">'
                          f'<b>◇ {html.escape(d)}</b><span>{self.t("start.tile.multi")}</span></a>')
            for a in (sorted(c.consensus.services)[:6] if c.consensus else []):
                tiles += (f'<a class="tile" href="{s.prefix}/view?u={quote("http://" + a + "/", safe="")}">'
                          f'<b>{self.t("start.tile.svc")}</b><span>{html.escape(a)}</span></a>')
        prof = c.profile.name if c else "-"
        quick = f'<h2 class="sec">{self.t("start.native")}</h2><div class="tiles">{tiles}</div>' if tiles else ""
        t = self.t
        self._page(t("start.title"), f"""<div class="wrap">
<div class="hero">{GEM}<h1>MOSAIC</h1><p>{t("start.tagline")}</p></div>
<form class="search" action="{s.prefix}/go" method="get"><input name="q" placeholder="{t("start.placeholder")}"
 autocomplete="off" aria-label="{t("start.search")}"><button type="submit">{t("start.go")}</button></form>
<div class="status"><span class="tag">{t("start.tag.cover")}</span><span class="tag">{t("start.tag.split")}</span>
<span class="tag">{t("start.tag.link")}</span><span class="tag">{t("start.tag.scripts")}</span><span class="tag">{t("start.tag.profile", p=html.escape(prof))}</span></div>
{quick}
<h2 class="sec">{t("start.modes")}</h2>
<div class="modes">
<div class="mode"><h3>{t("start.m.multi")} <span class="k">{t("start.m.multi.k")}</span></h3><p>{t("start.m.multi.p")}</p></div>
<div class="mode"><h3>◇ .mosaic <span class="k">{t("start.m.mosaic.k")}</span></h3><p>{t("start.m.mosaic.p")}</p></div>
<div class="mode"><h3>🔒 HTTPS <span class="k mid">{t("start.m.https.k")}</span></h3><p>{t("start.m.https.p")}</p></div>
</div></div>""")

    def _status(self):
        c = self.server_ref.client
        rows = ""
        if c is not None:
            st = dict(c.stats)
            st["profile"] = c.profile.name
            st["gateways"] = ", ".join(l.gateway.node_id.hex()[:12] for l in c.lanes) or "-"
            st["split_forward"] = f"k∈{c.profile.split_k}, n=k+{c.profile.split_extra}"
            st["split_reply"] = f"{c.profile.reply_k}-of-{c.profile.reply_n}"
            st["nodes_in_consensus"] = len(c.consensus.nodes) if c.consensus else 0
            st["open_streams"] = len(c.streams)
            rows = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>" for k, v in st.items())
        self._page(self.t("status.title"), f'<div class="wrap"><h2>{self.t("status.head")}</h2>'
                   f'<table class="kv">{rows}</table><p>{self.t("status.note")}</p></div>')

    # ------------------------------------------------------------ 페이지
    def _normalize(self, u: str) -> str:
        u = u.strip()
        if "://" in u:
            return u
        host = u.split("/")[0].split(":")[0].lower()
        # .mosaic은 E2E 터널 안이므로 http로 충분하다. 일반 인터넷은 HTTPS만 쓴다 (http로 자동 후퇴하지 않음)
        return ("http://" if host.endswith(".mosaic") else "https://") + u

    def _view(self, raw: str, method: str = "GET", body: bytes | None = None, ctype: str | None = None,
              ok: bool = False):
        s = self.server_ref
        url = self._normalize(raw)
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https") or not sp.hostname:
            self._err(self.t("err.scheme"), 400, raw)
            return
        site = site_of(sp.hostname)
        if ok and sp.scheme == "http":
            s.http_ok.add(site)          # 한 번 허락하면 같은 사이트의 다른 페이지에서 다시 묻지 않는다
        ok = ok or site in s.http_ok
        if not is_secure(url, s.endpoint_domains()) and not ok:
            self._https_only(url, method)
            return
        top = site_of(sp.hostname)
        extra = {"Content-Type": ctype} if ctype else None
        try:
            r = fetch(s.socks, url, "site:" + top, s.jar, top, method, body, extra, allow_insecure=ok,
                      secure_hosts=s.endpoint_domains())
        except Exception as e:      # noqa: BLE001
            self._err(f"{type(e).__name__}: {e}", url=url)
            return
        self._deliver(r, top)

    def _https_only(self, url: str, method: str):
        s = self.server_ref
        https = "https://" + url.split("://", 1)[1]
        acts = [("primary", f"{s.prefix}/view?u={quote(https, safe='')}", self.t("https.open"))]
        if method == "GET":
            acts.append(("", f"{s.prefix}/view?u={quote(url, safe='')}&ok=1", self.t("https.continue")))
        self._notice(self.t("https.title"), self.t("https.head"), url, self.t("https.body"), acts, warn=True)

    def _deliver(self, r, top: str, view: bool = True):
        s = self.server_ref
        ctype = r.header("Content-Type", "application/octet-stream")
        mime = ctype.split(";")[0].strip().lower()
        insecure = not is_secure(r.url, s.endpoint_domains())
        if r.header("Mosaic-Endpoint") and urlsplit(r.url).scheme == "https":
            threading.Thread(target=s.discover_endpoint, args=(r.url,), daemon=True).start()
        if mime in ("text/html", "application/xhtml+xml"):
            text = r.body.decode(_charset(ctype, r.body), errors="replace")
            rw = Rewriter(s.prefix, top)
            out = sanitize_html(text, r.url, rw, self.bar(r.url, insecure))
            out = '<meta charset="utf-8">' + out if "<head" not in out[:2000].lower() else out.replace(
                "<head>", '<head><meta charset="utf-8">', 1)
            self._send(r.status, out.encode("utf-8"), "text/html; charset=utf-8")
        elif mime == "text/css":
            css = r.body.decode(_charset(ctype, r.body), errors="replace")
            self._send(r.status, rewrite_css(css, r.url, Rewriter(s.prefix, top)).encode(), "text/css; charset=utf-8")
        elif mime.startswith(PASS_TYPES) or mime in ("image/svg+xml",):
            extra = {"Content-Disposition": "inline"}
            if mime == "image/svg+xml":
                extra["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
            self._send(r.status, r.body, mime, extra)
        elif not view:
            self._send(204, b"", "text/plain")       # 하위 리소스로 받은 파일은 저장시키지 않는다
        else:
            self._download_prompt(r, mime)

    def _download_prompt(self, r, mime: str):
        """파일을 저장하기 전에 경고한다. 외부 프로그램(PDF·오피스·미디어 플레이어)은 문서 안의 링크·이미지를
        MOSAIC을 거치지 않고 직접 불러와 IP를 드러낼 수 있다 (Tor Browser도 같은 경고를 한다)."""
        s = self.server_ref
        name = _filename(r)
        did = secrets.token_urlsafe(12)
        with s.dl_lock:
            now = time.time()
            s.downloads = {k: v for k, v in s.downloads.items() if now - v[3] < 600}
            while len(s.downloads) >= 20 or sum(len(v[0]) for v in s.downloads.values()) > 200 * 1024 * 1024:
                s.downloads.pop(next(iter(s.downloads)))
            s.downloads[did] = (r.body, mime, name, now)
        size = len(r.body)
        human = f"{size / 1048576:.1f} MB" if size > 1048576 else f"{size / 1024:.0f} KB"
        self._notice(self.t("dl.title"), self.t("dl.head"), r.url,
                     f"<p><b>{html.escape(name)}</b> · {html.escape(mime)} · {human}</p>" + self.t("dl.body"),
                     [("primary", f"{s.prefix}/download?id={did}", self.t("dl.save")),
                      ("quiet", f"{s.prefix}/start", self.t("dl.cancel"))], warn=True)

    def _download(self, did: str):
        s = self.server_ref
        with s.dl_lock:
            item = s.downloads.pop(did, None)
        if item is None:
            self._send(404, self.t("dl.expired").encode(), "text/plain; charset=utf-8")
            return
        body, _mime, name, _t = item
        self._send(200, body, "application/octet-stream",
                   {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name, safe='')}"})

    def _res(self, url: str, top: str):
        s = self.server_ref
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https"):
            self._send(400, b"", "text/plain")
            return
        top = top or site_of(sp.hostname or "")
        http_ok = site_of(sp.hostname or "") in s.http_ok
        if not is_secure(url, s.endpoint_domains()) and not http_ok:
            self._send(204, b"", "text/plain")    # 평문 HTTP 하위 리소스 차단 (출구가 읽을 수 있음)
            return
        try:
            r = fetch(s.socks, url, "site:" + top, s.jar, top, extra={"Accept": "*/*"},
                      secure_hosts=s.endpoint_domains(), allow_insecure=http_ok)
        except Exception:      # noqa: BLE001
            self._send(502, b"", "text/plain")
            return
        mime = r.header("Content-Type", "").split(";")[0].strip().lower()
        if mime in ("application/javascript", "text/javascript", "application/x-javascript", "text/html"):
            self._send(204, b"", "text/plain")   # 스크립트/문서는 리소스로 쓰지 않는다
            return
        self._deliver(r, top, view=False)

    def _form(self, method: str, q: dict, body: bytes | None):
        if method == "GET":
            target = q.pop("__mosaic_u", "")
            sp = urlsplit(target)
            url = target.split("?")[0] + "?" + urlencode(q) if q else target
            if sp.scheme in ("http", "https"):
                self._view(url, ok=False)
            else:
                self._err(self.t("err.form"), 400)
            return
        fields = parse_qs((body or b"").decode(errors="replace"), keep_blank_values=True)
        target = (fields.pop("__mosaic_u", [""]) or [""])[0]
        if urlsplit(target).scheme not in ("http", "https"):
            self._err(self.t("err.form"), 400)
            return
        data = urlencode([(k, v) for k, vs in fields.items() for v in vs]).encode()
        self._view(target, "POST", data, "application/x-www-form-urlencoded")


def _filename(r) -> str:
    import os.path
    import re
    cd = r.header("Content-Disposition", "")
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", cd, re.I)
    name = m.group(1) if m else os.path.basename(urlsplit(r.url).path) or "download"
    from urllib.parse import unquote
    name = unquote(name).replace("/", "_").replace("\\", "_").strip(". ") or "download"
    return name[:120]


def _charset(ctype: str, body: bytes) -> str:
    import codecs
    import re
    m = re.search(r"charset=([\w-]+)", ctype, re.I) or re.search(rb"""<meta[^>]+charset=["']?([\w-]+)""",
                                                                 body[:4096], re.I)
    if m:
        cs = m.group(1)
        cs = cs.decode() if isinstance(cs, bytes) else cs
        try:
            codecs.lookup(cs)
            return cs
        except LookupError:
            pass
    return "utf-8"


__all__ = ["BrowserServer", "site_of", "json", "quote"]
