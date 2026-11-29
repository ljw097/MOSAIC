"""HTML/CSS 정화기와 URL 재작성기.

목표: 렌더링하는 브라우저가 MOSAIC을 거치지 않고는 단 한 바이트도 외부로 보내지 못하게
하고, 지문채취(fingerprinting) 수단인 스크립트를 실행하지 못하게 하는 것.
- <script>, 이벤트 핸들러(on*), iframe/object/embed, <base>, meta refresh를 없앤다.
- javascript:/vbscript: URL을 없앤다. data: URL은 이미지에만 허용한다.
- 모든 링크와 리소스 URL을 로컬 프록시 경로로 재작성한다.
- 추가 방어선으로 서버가 CSP `default-src 'self'; script-src 'none'`을 붙인다.
  정화기를 빠져나간 것이 있더라도 실행되거나 밖으로 나가지 못한다.
"""
from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit

DROP_WITH_CONTENT = {"script", "iframe", "frame", "frameset", "object", "applet", "noembed", "template",
                     "portal", "fencedframe"}
# SVG SMIL 애니메이션은 href 등 속성을 실행 중에 바꿀 수 있어(정화 이후에!) 링크 재작성을 우회한다 → 태그를 버린다
DROP_TAG = {"embed", "base", "param", "set", "animate", "animatemotion", "animatetransform", "animatecolor", "discard"}
FRAME_TAGS = {"iframe", "frame", "frameset", "object", "applet", "portal", "fencedframe", "embed"}
# URL을 담을 수 있는 모든 속성. 어떤 요소에 있든 프록시 경로로 재작성하거나 버린다 (기본 거부).
URL_ATTRS = {"href", "xlink:href", "src", "action", "data", "poster", "background", "cite", "longdesc", "usemap",
             "codebase", "profile", "icon", "archive", "classid", "itemtype", "itemid", "attributionsrc"}
NAV_TAGS = {"a", "area"}
UNWRAP = {"noscript"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
        "track", "wbr"}
URL_ATTRS_NAV = {("a", "href"), ("area", "href")}
URL_ATTRS_RES = {("img", "src"), ("source", "src"), ("video", "src"), ("video", "poster"), ("audio", "src"),
                 ("track", "src"), ("input", "src"), ("link", "href"), ("image", "href"), ("use", "href"),
                 ("body", "background"), ("table", "background"), ("td", "background")}
DROP_ATTRS = {"srcdoc", "formaction", "ping", "integrity", "nonce", "xmlns:xlink", "download", "manifest",
              "http-equiv", "dynsrc", "lowsrc", "attributename", "values", "from", "to", "by"}
BAD_SCHEMES = ("javascript:", "vbscript:", "livescript:", "file:", "blob:", "filesystem:")

_css_url = re.compile(r"""url\(\s*(['"]?)(.*?)\1\s*\)""", re.I | re.S)
_css_import = re.compile(r"""@import\s+(['"])(.*?)\1""", re.I)
_css_at_import = re.compile(r"@import", re.I)
_css_url_open = re.compile(r"(?<![\w-])url\(", re.I)
_css_bad = re.compile(r"expression\s*\(|behavior\s*:|-moz-binding", re.I)


class Rewriter:
    def __init__(self, prefix: str, top: str):
        self.prefix, self.top = prefix, top

    def nav(self, url: str) -> str:
        return f"{self.prefix}/view?u={quote(url, safe='')}"

    def res(self, url: str) -> str:
        return f"{self.prefix}/res?u={quote(url, safe='')}&top={quote(self.top, safe='')}"


def _clean_url(raw: str, base: str) -> str | None:
    u = "".join(ch for ch in html.unescape(raw).strip() if ch >= " ")
    low = u.lower().replace(" ", "")
    if not u or low.startswith(BAD_SCHEMES):
        return None
    if low.startswith("#"):
        return u
    absu = urljoin(base, u)
    if urlsplit(absu).scheme not in ("http", "https", "data"):
        return None
    return absu


_css_esc = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\\([^\n0-9a-fA-F])")


def _unescape_css_idents(css: str) -> str:
    """식별자 문자로 풀리는 CSS 이스케이프만 푼다 (u\\72l( → url( ). 따옴표·괄호 등은 그대로 둔다."""
    def one(m):
        try:
            ch = chr(int(m.group(1), 16)) if m.group(1) else m.group(2)
        except (ValueError, OverflowError):
            return m.group(0)
        return ch if ch.isascii() and (ch.isalnum() or ch in "-_@") else m.group(0)
    return _css_esc.sub(one, css) if "\\" in css else css


def rewrite_css(css: str, base: str, rw: Rewriter) -> str:
    css = _unescape_css_idents(css)
    css = _css_bad.sub("/*blocked*/", css)

    def sub(m):
        u = _clean_url(m.group(2), base)
        if u is None or u.startswith("data:") and not u.startswith("data:image/"):
            return "url()"
        if u.startswith("data:"):
            return m.group(0)
        return f'url("{rw.res(u)}")'

    css = _css_url.sub(sub, css)
    css = _css_import.sub(lambda m: f'@import "{rw.res(u)}"' if (u := _clean_url(m.group(2), base)) else "", css)
    # 기본 거부: 위에서 재작성되지 않은 @import·url( 는 무력화한다. CSS에서는 EOF에서 끝나는 문자열과
    # 닫히지 않은 url(...)도 유효하므로, 따옴표·괄호 짝을 요구하는 정규식만으로는 빠져나간다.
    ok_res = f'"{rw.prefix}/res?'
    css = _css_at_import.sub(
        lambda m: m.group(0) if css[m.end():].lstrip().startswith((ok_res, "url(" + ok_res)) else "@blocked-import", css)
    css = _css_url_open.sub(
        lambda m: m.group(0) if css[m.end():].startswith((ok_res, '"#', '"data:image/', ")", "'data:image/", "data:image/")) else "blocked-url(",
        css)
    return css


class _Sanitizer(HTMLParser):
    def __init__(self, base: str, rw: Rewriter, toolbar: str):
        super().__init__(convert_charrefs=True)
        self.base, self.rw, self.toolbar = base, rw, toolbar
        self.out: list[str] = []
        self.skip = 0
        self.in_style = False
        self.injected = False
        self.blocked = {"scripts": 0, "handlers": 0, "frames": 0, "bad_urls": 0, "animations": 0, "refresh": 0}

    def _inject(self):
        if not self.injected:
            self.out.append(self.toolbar)
            self.injected = True

    def handle_decl(self, decl):
        if not self.out:
            self.out.append(f"<!{html.escape(decl)}>")

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, False)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, True)

    def _start(self, tag, attrs, selfclose):
        if self.skip:
            if tag in DROP_WITH_CONTENT and not selfclose:
                self.skip += 1
            return
        if tag in DROP_WITH_CONTENT:
            self.blocked["scripts" if tag == "script" else "frames"] += 1
            if not selfclose:
                self.skip = 1
            return
        if tag in FRAME_TAGS:
            self.blocked["frames"] += 1
        if tag in DROP_TAG and tag not in ("base", "param", "embed"):
            self.blocked["animations"] += 1
        if tag in DROP_TAG or tag in UNWRAP:
            if tag == "base":
                for k, v in attrs:
                    if k == "href" and v and (u := _clean_url(v, self.base)) and not u.startswith("data:"):
                        self.base = u
            return
        if tag == "meta":
            d = {k: (v or "") for k, v in attrs}
            if "refresh" in d.get("http-equiv", "").lower():
                self.blocked["refresh"] += 1
            if "http-equiv" in d or "charset" in d or d.get("name", "").lower() == "mosaic-blocked":
                return
        if tag == "link":
            rel = (dict(attrs).get("rel") or "").lower()
            if not any(r in rel for r in ("stylesheet", "icon")):
                return
        out_attrs = []
        for k, v in attrs:
            k = k.lower()
            v = v or ""
            if k.startswith("on"):
                self.blocked["handlers"] += 1
                continue
            if k in DROP_ATTRS or k == "target":
                continue
            if k in ("srcset", "imagesrcset"):
                parts = []
                for item in v.split(","):
                    bits = item.strip().split()
                    if not bits:
                        continue
                    u = _clean_url(bits[0], self.base)
                    if u and not u.startswith(("data:", "#")):
                        parts.append(" ".join([self.rw.res(u)] + bits[1:]))
                v = ", ".join(parts)
            elif k == "style":
                v = rewrite_css(v, self.base, self.rw)
            elif tag == "form" and k == "action":
                continue
            elif k in URL_ATTRS:
                u = _clean_url(v, self.base)
                if u is None:
                    if v.strip():
                        self.blocked["bad_urls"] += 1
                    continue
                if u.startswith("#"):
                    v = u                       # 문서 내부 참조 (SVG gradient, 앵커 등)
                elif tag in NAV_TAGS or (tag == "a" and k == "xlink:href"):
                    v = self.rw.nav(u)          # 이동 링크 → /view
                elif u.startswith("data:"):
                    if tag != "img" or not u.startswith("data:image/"):
                        self.blocked["bad_urls"] += 1
                        continue
                    v = u
                elif tag in ("img", "source", "video", "audio", "track", "input", "link", "image", "use", "body",
                             "table", "td", "th", "feimage", "pattern", "lineargradient", "radialgradient",
                             "filter", "textpath", "mpath", "tref", "script", "cursor", "font-face-uri"):
                    v = self.rw.res(u)          # 하위 리소스 → /res
                else:
                    v = self.rw.nav(u)          # 그 밖의 URL 속성(cite 등)은 이동으로 취급, 원본 URL은 절대 남기지 않는다
            out_attrs.append((k, v))
        if tag == "form":
            action = _clean_url(dict(attrs).get("action") or self.base, self.base) or self.base
            method = (dict(attrs).get("method") or "get").lower()
            out_attrs = [(k, v) for k, v in out_attrs if k != "method"]
            out_attrs += [("action", f"{self.rw.prefix}/form"), ("method", "post" if method == "post" else "get")]
        a = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in out_attrs)
        self.out.append(f"<{tag}{a}{' /' if selfclose and tag in VOID else ''}>")
        if tag == "form":
            action = _clean_url(dict(attrs).get("action") or self.base, self.base) or self.base
            self.out.append(f'<input type="hidden" name="__mosaic_u" value="{html.escape(action, quote=True)}">')
        if tag == "style" and not selfclose:
            self.in_style = True
        if tag == "body":
            self._inject()

    def handle_endtag(self, tag):
        if self.skip:
            if tag in DROP_WITH_CONTENT:
                self.skip -= 1
            return
        if tag in DROP_TAG or tag in UNWRAP or tag in VOID:
            return
        if tag == "style":
            self.in_style = False
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if self.skip:
            return
        if self.in_style:
            self.out.append(rewrite_css(data, self.base, self.rw).replace("</", "<\\/"))
        else:
            self.out.append(html.escape(data, quote=False))

    def handle_comment(self, data):
        pass

    def handle_pi(self, data):
        pass


def sanitize_html(doc: str, base: str, rw: Rewriter, toolbar: str, stats: dict | None = None) -> str:
    p = _Sanitizer(base, rw, toolbar)
    p.feed(doc)
    p.close()
    if not p.injected:
        p.out.insert(1 if p.out and p.out[0].startswith("<!") else 0, toolbar)
    # 셸이 읽어 "차단됨" 배지에 보여 준다. 페이지가 같은 이름의 meta를 넣어 위조하는 것은 위에서 막았다.
    summary = ";".join(f"{k}={v}" for k, v in p.blocked.items())
    p.out.append(f'<meta name="mosaic-blocked" content="{summary}">')
    if stats is not None:
        stats.update(p.blocked)
    return "".join(p.out)
