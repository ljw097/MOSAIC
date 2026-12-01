//! MOSAIC 브라우저 서버. 셸 경로·API·보안 헤더를 제공한다.
//!
//! http://127.0.0.1:8118/<token>/ 을 연다. 모든 요청은 믹스넷을 거치고, 사이트(eTLD+1)마다 출구와 쿠키 저장소가
//! 따로다. 스크립트는 실행되지 않는다 (정화 + CSP). HTTPS 전용이다. 경로의 무작위 토큰이 같은 컴퓨터의 다른
//! 웹페이지가 이 프록시를 악용(CSRF)하기 어렵게 한다.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use mosaic_core::directory::EndpointDescriptor;
use mosaic_net::client::{profile, Client};
use regex::Regex;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::fetcher::{FetchError, Fetcher, Request, Response};
use crate::i18n::{tr, LANGS};
use crate::psl::site_of;
use crate::sanitizer::{enc, escape_attr, escape_text, rewrite_css, sanitize_html, Rewriter};

pub const CSP: &str =
    "default-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; object-src 'none'; \
frame-src 'none'; worker-src 'none'; connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";
/// 셸(우리 코드)만 스크립트를 실행한다. 외부 출처는 하나도 허용하지 않는다.
pub const SHELL_CSP: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("Content-Security-Policy", CSP),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
];
// PDF는 뺐다: 외부 뷰어로 열면 MOSAIC 밖에서 인터넷에 접속할 수 있으므로 다운로드 확인을 거친다
const PASS_TYPES: &[&str] = &[
    "image/",
    "font/",
    "audio/",
    "video/",
    "text/plain",
    "application/font",
    "application/x-font",
    "application/vnd.ms-fontobject",
];
const WELL_KNOWN: &str = "/.well-known/mosaic.json";

const SHELL_HTML: &str = include_str!("../static/shell.html");
const STATIC: &[(&str, &str, &str)] = &[
    ("shell.css", "text/css; charset=utf-8", include_str!("../static/shell.css")),
    ("shell.js", "text/javascript; charset=utf-8", include_str!("../static/shell.js")),
    ("i18n.js", "text/javascript; charset=utf-8", include_str!("../static/i18n.js")),
    ("page.css", "text/css; charset=utf-8", include_str!("../static/page.css")),
];

const GEM: &str = r#"<svg viewBox="0 0 16 16"><path d="M8 1.5l6.5 6.5L8 14.5 1.5 8z" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 5.2L10.8 8 8 10.8 5.2 8z" fill="currentColor"/></svg>"#;
const ICO_WARN: &str = r#"<svg viewBox="0 0 16 16"><path d="M8 2l6.5 11.5h-13z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 6.5v3.2M8 11.6v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>"#;
const ICO_ERR: &str = r#"<svg viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>"#;
const STYLE: &str = "#mosaic-bar{all:initial;position:sticky;top:0;z-index:2147483647;display:flex;gap:8px;align-items:center;\
padding:8px 12px;background:#101418;color:#e8edf2;font:14px/1.4 system-ui,sans-serif;border-bottom:2px solid #3fb68b}\
#mosaic-bar *{font:inherit;color:inherit}#mosaic-bar form{display:flex;flex:1;gap:6px;margin:0}\
#mosaic-bar input[type=text]{flex:1;min-width:0;padding:6px 10px;border-radius:6px;border:1px solid #3a4550;background:#1b2229}\
#mosaic-bar button,#mosaic-bar a.btn{padding:6px 10px;border-radius:6px;border:1px solid #3a4550;background:#222b33;\
cursor:pointer;text-decoration:none;white-space:nowrap}#mosaic-bar .logo{font-weight:700;color:#3fb68b;text-decoration:none}\
#mosaic-warn{all:initial;display:block;padding:6px 12px;background:#5a2a00;color:#ffd9b0;font:13px system-ui,sans-serif}";
const MAX_REQ_BODY: usize = 10 * 1024 * 1024;
/// 동시에 받는 브라우저 연결 수
const MAX_CONNS: usize = 256;
/// 요청 하나(머리와 본문)를 다 받기까지의 기한
const REQ_DEADLINE: Duration = Duration::from_secs(30);

type Download = (Vec<u8>, String, String, Instant);

pub struct BrowserServer {
    pub host: String,
    pub port: u16,
    pub token: String,
    pub client: Option<Arc<Client>>,
    pub fetcher: Fetcher,
    lang: RwLock<&'static str>,
    http_ok: Mutex<HashSet<String>>,
    downloads: Mutex<HashMap<String, Download>>,
    /// 공개 테스트넷의 내장 권한 서버 목록으로 연결했다 (화면에 표시한다)
    testnet: AtomicBool,
}

/// 들어온 요청
pub struct Req {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
}

/// 나가는 응답
pub struct Resp {
    pub status: u16,
    pub ctype: String,
    pub body: Vec<u8>,
    pub extra: Vec<(String, String)>,
}

impl Resp {
    fn new(status: u16, body: impl Into<Vec<u8>>, ctype: &str) -> Self {
        Self { status, ctype: ctype.into(), body: body.into(), extra: vec![] }
    }
    fn with(mut self, k: &str, v: &str) -> Self {
        self.extra.push((k.into(), v.into()));
        self
    }
    fn text(status: u16, s: &str) -> Self {
        Self::new(status, s.as_bytes().to_vec(), "text/plain; charset=utf-8")
    }
    fn json(v: serde_json::Value) -> Self {
        Self::new(200, v.to_string().into_bytes(), "application/json; charset=utf-8")
    }

    fn serialize(&self, head_only: bool) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            204 => "No Content",
            301 => "Moved Permanently",
            400 => "Bad Request",
            404 => "Not Found",
            413 => "Payload Too Large",
            502 => "Bad Gateway",
            _ => "Status",
        };
        let mut h = format!(
            "HTTP/1.1 {} {reason}\r\nServer: MOSAIC\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
            self.status,
            self.ctype,
            self.body.len()
        );
        // extra가 같은 헤더(예: CSP)를 주면 기본값을 대체한다. 두 번 보내면 브라우저가 둘 다 적용한다.
        for (k, v) in SECURITY_HEADERS {
            if !self.extra.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        for (k, v) in &self.extra {
            if !v.is_empty() && !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        h.push_str("\r\n");
        let mut out = h.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

pub fn is_secure(u: &Url, endpoints: &[String]) -> bool {
    let h = u.host_str().unwrap_or("");
    u.scheme() == "https" || h.ends_with(".mosaic") || endpoints.iter().any(|e| e == h)
}

#[allow(clippy::unwrap_used)]
static META_CHARSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<meta[^>]+charset=["']?([\w-]+)"#).unwrap());
#[allow(clippy::unwrap_used)]
static CT_CHARSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)charset=([\w-]+)").unwrap());
#[allow(clippy::unwrap_used)]
static CD_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)filename\*?=(?:UTF-8'')?"?([^";]+)"#).unwrap());

pub fn decode_text(ctype: &str, body: &[u8]) -> String {
    let label = CT_CHARSET.captures(ctype).map(|c| c[1].to_string()).or_else(|| {
        let head = String::from_utf8_lossy(&body[..body.len().min(4096)]).into_owned();
        META_CHARSET.captures(&head).map(|c| c[1].to_string())
    });
    let enc = label.and_then(|l| encoding_rs::Encoding::for_label(l.as_bytes())).unwrap_or(encoding_rs::UTF_8);
    enc.decode(body).0.into_owned() // BOM이 있으면 BOM을 따른다
}

fn filename(r: &Response) -> String {
    let from_cd = r.header("Content-Disposition").and_then(|cd| CD_NAME.captures(cd).map(|c| c[1].to_string()));
    let raw = from_cd.unwrap_or_else(|| {
        r.url.path_segments().and_then(|mut s| s.next_back().map(str::to_string)).unwrap_or_default()
    });
    let name: String = url::form_urlencoded::parse(format!("x={}", raw.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or(raw);
    let name = name.replace(['/', '\\'], "_");
    let name = name.trim_matches(|c| c == '.' || c == ' ');
    let name = if name.is_empty() { "download" } else { name };
    name.chars().filter(|c| !c.is_control()).take(120).collect()
}

fn pct(s: &str) -> String {
    enc(s)
}

impl BrowserServer {
    pub fn new(socks: (String, u16), host: &str, port: u16, client: Option<Arc<Client>>, lang: &str) -> Arc<Self> {
        Arc::new(Self {
            host: host.into(),
            port,
            token: hex::encode(mosaic_core::crypto::rand_bytes::<16>()),
            client,
            fetcher: Fetcher::new(socks),
            lang: RwLock::new(LANGS.iter().copied().find(|l| *l == lang).unwrap_or("en")),
            http_ok: Mutex::new(HashSet::new()),
            downloads: Mutex::new(HashMap::new()),
            testnet: AtomicBool::new(false),
        })
    }

    /// 공개 테스트넷에 붙었음을 표시한다 (시작 페이지, 상태 페이지, 셸의 표시)
    pub fn set_testnet(&self, on: bool) {
        self.testnet.store(on, Ordering::Relaxed);
    }

    fn is_testnet(&self) -> bool {
        self.testnet.load(Ordering::Relaxed)
    }

    pub fn prefix(&self) -> String {
        format!("/{}", self.token)
    }

    pub fn url(&self) -> String {
        format!("http://{}:{}{}/", self.host, self.port, self.prefix())
    }

    fn lang(&self) -> &'static str {
        self.lang.read().map(|l| *l).unwrap_or("en")
    }

    fn t(&self, key: &str) -> String {
        tr(self.lang(), key).to_string()
    }

    fn endpoints(&self) -> Vec<String> {
        self.client.as_ref().map(|c| c.endpoint_domains()).unwrap_or_default()
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        tracing::info!("MOSAIC browser at {}", self.url());
        // 동시 연결 상한: 같은 기계의 다른 프로세스가 연결을 쌓아 자원을 고갈시키지 못하게 (외부 감사 MOSAIC-06)
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
        loop {
            let Ok((s, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else { continue }; // 넘치면 닫는다
            let me = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = me.conn(s).await;
            });
        }
    }

    async fn conn(self: Arc<Self>, mut s: TcpStream) -> std::io::Result<()> {
        let mut buf: Vec<u8> = vec![];
        loop {
            // 헤더 읽기 (64 KB 상한). 다음 요청을 기다리는 동안은 유휴 120초, 요청이 시작되면 끝까지 REQ_DEADLINE.
            let mut started: Option<tokio::time::Instant> = (!buf.is_empty()).then(tokio::time::Instant::now);
            let end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                if buf.len() > 64 * 1024 {
                    return Ok(());
                }
                let mut tmp = [0u8; 8192];
                let wait = match started {
                    Some(t) => REQ_DEADLINE.saturating_sub(t.elapsed()),
                    None => Duration::from_secs(120),
                };
                let n = match tokio::time::timeout(wait, s.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return Ok(()),
                };
                started.get_or_insert_with(tokio::time::Instant::now);
                buf.extend_from_slice(&tmp[..n]);
            };
            let started = started.unwrap_or_else(tokio::time::Instant::now);
            let mut hs = [httparse::EMPTY_HEADER; 64];
            let mut r = httparse::Request::new(&mut hs);
            if !matches!(r.parse(&buf[..end]), Ok(httparse::Status::Complete(_))) {
                s.write_all(&Resp::text(400, "bad request").serialize(false)).await?;
                return Ok(());
            }
            let method = r.method.unwrap_or("GET").to_string();
            let target = r.path.unwrap_or("/").to_string();
            let headers: Vec<(String, String)> =
                r.headers.iter().map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned())).collect();
            let close = r.version == Some(0)
                || headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.to_lowercase().contains("close"));
            let clen: usize = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            if clen > MAX_REQ_BODY {
                s.write_all(&Resp::text(413, "too large").serialize(false)).await?;
                return Ok(());
            }
            buf.drain(..end);
            while buf.len() < clen {
                let mut tmp = [0u8; 16384];
                let n = match tokio::time::timeout(REQ_DEADLINE.saturating_sub(started.elapsed()), s.read(&mut tmp))
                    .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return Ok(()), // 본문을 기한 안에 다 보내지 않았다
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            let body: Vec<u8> = buf.drain(..clen).collect();
            let req = Req { method, target, headers, body };
            let head = req.method == "HEAD";
            let resp = self.clone().route(&req).await;
            s.write_all(&resp.serialize(head)).await?;
            if close {
                return Ok(());
            }
        }
    }

    // ------------------------------------------------------------ 라우팅
    pub async fn route(self: Arc<Self>, req: &Req) -> Resp {
        let p = self.prefix();
        let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        if path == p {
            return Resp::new(301, vec![], "text/plain").with("Location", &format!("{p}/"));
        }
        let Some(route) = path.strip_prefix(&p).filter(|r| r.starts_with('/')) else {
            return Resp::text(404, "not found");
        };
        let q: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let qv = |k: &str| q.get(k).cloned().unwrap_or_default();
        let post = req.method == "POST";
        let framed = req.header("Sec-Fetch-Dest") == Some("iframe");
        match route {
            "/" => Resp::new(200, SHELL_HTML.replace("{{LANG}}", self.lang()).into_bytes(), "text/html; charset=utf-8")
                .with("Content-Security-Policy", SHELL_CSP),
            r if r.starts_with("/static/") => self.static_file(&r["/static/".len()..]),
            "/start" => self.start_page(framed),
            "/blocked" => self.notice(
                framed,
                "blocked.title",
                "blocked.head",
                "",
                &self.t("blocked.body"),
                &[("quiet", format!("{p}/start"), self.t("err.newtab"))],
                true,
                "",
                200,
            ),
            "/api/lang" if post => match LANGS.iter().find(|l| **l == qv("l")) {
                Some(l) => {
                    if let Ok(mut g) = self.lang.write() {
                        *g = *l;
                    }
                    Resp::text(204, "")
                }
                None => Resp::text(400, "bad lang"),
            },
            "/download" => self.download(&qv("id")),
            "/go" => self.clone().go(&qv("q"), framed).await,
            "/api/status" => self.api_status(),
            "/api/newid" if post => {
                self.new_identity();
                Resp::text(204, "")
            }
            "/api/newroute" if post => {
                self.new_route(&qv("host"));
                Resp::text(204, "")
            }
            "/api/profile" if post => {
                let name = qv("name");
                match &self.client {
                    Some(c) if ["interactive", "balanced", "paranoid"].contains(&name.as_str()) => {
                        c.set_profile(&name);
                        Resp::text(204, "")
                    }
                    _ => Resp::text(400, "bad profile"),
                }
            }
            "/view" if q.contains_key("u") => {
                self.clone().view(&qv("u"), "GET", None, None, qv("ok") == "1", framed).await
            }
            "/res" if q.contains_key("u") => self.clone().res(&qv("u"), &qv("top")).await,
            "/form" => self.clone().form(req, q, framed).await,
            "/newid" if post => {
                self.new_identity();
                self.page(framed, &self.t("newid.title"), &self.t("newid.body"), 200, "")
            }
            "/status" => self.status_page(framed),
            _ => Resp::text(404, "not found"),
        }
    }

    fn static_file(&self, name: &str) -> Resp {
        match STATIC.iter().find(|(n, _, _)| *n == name) {
            Some((n, ct, body)) => {
                let r = Resp::new(200, body.as_bytes().to_vec(), ct);
                if *n == "page.css" {
                    r
                } else {
                    r.with("Content-Security-Policy", SHELL_CSP)
                }
            }
            None => Resp::text(404, "not found"),
        }
    }

    pub fn new_identity(&self) {
        self.fetcher.jar.clear();
        self.fetcher.pool.clear(); // 기존 스트림(=기존 출구)을 재사용하지 않는다
        if let Ok(mut h) = self.http_ok.lock() {
            h.clear();
        }
        if let Some(c) = &self.client {
            c.new_identity();
        }
    }

    /// 이 사이트만 새 출구·새 연결. 쿠키와 다른 사이트는 그대로.
    pub fn new_route(&self, host: &str) {
        if host.is_empty() {
            return;
        }
        let iso = format!("site:{}", site_of(host));
        self.fetcher.pool.drop_isolation(&iso);
        if let Some(c) = &self.client {
            c.new_route(&format!("user:{iso}"));
        }
    }

    // ------------------------------------------------------------ 페이지 틀
    fn toolbar(&self, url: &str, insecure: bool) -> String {
        let p = self.prefix();
        let host = Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        let badge = if self.endpoints().contains(&host) {
            format!(r#"<span class="btn" title="{}">{}</span>"#, self.t("bar.multi.title"), self.t("bar.multi"))
        } else if host.ends_with(".mosaic") {
            format!(r#"<span class="btn" title="{}">◇ .mosaic</span>"#, self.t("bar.mosaic.title"))
        } else {
            String::new()
        };
        let warn =
            if insecure { format!(r#"<div id="mosaic-warn">{}</div>"#, self.t("bar.http")) } else { String::new() };
        format!(
            r#"<style>{STYLE}</style><div id="mosaic-bar"><a class="logo" href="{p}/">MOSAIC</a><form action="{p}/view" method="get"><input type="text" name="u" value="{}" placeholder="{}" autocomplete="off"><button type="submit">{}</button></form><form action="{p}/newid" method="post" style="flex:0"><button type="submit" title="{}">{}</button></form>{badge}<a class="btn" href="{p}/status">{}</a></div>{warn}"#,
            escape_attr(url),
            self.t("bar.placeholder"),
            self.t("bar.go"),
            self.t("bar.newid.title"),
            self.t("bar.newid"),
            self.t("bar.status")
        )
    }

    /// 셸의 iframe 안에서 요청됐다면 도구 막대를 넣지 않는다 (셸이 가진다)
    fn bar(&self, framed: bool, url: &str, insecure: bool) -> String {
        if framed {
            String::new()
        } else {
            self.toolbar(url, insecure)
        }
    }

    fn page(&self, framed: bool, title: &str, inner: &str, status: u16, url: &str) -> Resp {
        let doc = format!(
            r#"<!doctype html><html lang="{}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><link rel="stylesheet" href="{}/static/page.css"></head><body>{}{inner}</body></html>"#,
            self.lang(),
            escape_text(title),
            self.prefix(),
            self.bar(framed, url, false)
        );
        Resp::new(status, doc.into_bytes(), "text/html; charset=utf-8")
    }

    #[allow(clippy::too_many_arguments)]
    fn notice(
        &self,
        framed: bool,
        title: &str,
        heading: &str,
        url: &str,
        body_html: &str,
        actions: &[(&str, String, String)],
        warn: bool,
        detail: &str,
        status: u16,
    ) -> Resp {
        let acts: String = actions
            .iter()
            .map(|(c, h, t)| format!(r#"<a class="btn {c}" href="{}">{}</a>"#, escape_attr(h), escape_text(t)))
            .collect();
        let det = if detail.is_empty() {
            String::new()
        } else {
            format!(r#"<div class="detail">{}</div>"#, escape_text(detail))
        };
        let inner = format!(
            r#"<div class="notice {}"><div class="ico">{}</div><h1>{}</h1><div class="url">{}</div>{body_html}<div class="actions">{acts}</div>{det}</div>"#,
            if warn { "warn" } else { "" },
            if warn { ICO_WARN } else { ICO_ERR },
            escape_text(&self.t(heading)),
            escape_text(url)
        );
        self.page(framed, &self.t(title), &inner, status, url)
    }

    fn err_page(&self, framed: bool, msg: &str, status: u16, url: &str) -> Resp {
        let p = self.prefix();
        let mut acts = vec![];
        if !url.is_empty() {
            acts.push(("primary", format!("{p}/view?u={}", pct(url)), self.t("err.retry")));
        }
        acts.push(("quiet", format!("{p}/start"), self.t("err.newtab")));
        // 기술적인 오류 문구 대신, 사용자가 무엇을 하면 되는지 알 수 있게 가장 그럴듯한 원인을 먼저 보여 준다
        let low = msg.to_lowercase();
        let cause = if low.contains("unknown service") || low.contains("no reachable intro") {
            Some("err.cause.service")
        } else if low.contains("timeout") || low.contains("timed out") {
            Some("err.cause.timeout")
        } else if low.contains("tls") || low.contains("certificate") {
            Some("err.cause.tls")
        } else if low.contains("too large") {
            Some("err.cause.toolarge")
        } else if low.contains("could not reach") || low.contains("socks code") {
            Some("err.cause.unreachable")
        } else {
            None
        };
        let body = match cause {
            Some(k) => format!(
                r#"<p class="cause"><b>{}:</b> {}</p>{}"#,
                self.t("err.cause.label"),
                self.t(k),
                self.t("err.body")
            ),
            None => self.t("err.body"),
        };
        self.notice(framed, "err.title", "err.head", url, &body, &acts, false, msg, status)
    }

    // ------------------------------------------------------------ 상태
    fn api_status(&self) -> Resp {
        let Some(c) = &self.client else {
            return Resp::json(
                json!({"stats": {}, "endpoints": [], "services": [], "network": self.is_testnet().then_some("testnet")}),
            );
        };
        let pr = c.profile.read().map(|p| p.clone()).unwrap_or_else(|_| profile("interactive"));
        let cons = c.consensus();
        let mut services: Vec<String> = cons.services.keys().cloned().collect();
        services.sort();
        let infos: serde_json::Map<String, serde_json::Value> = ["balanced", "interactive", "paranoid"]
            .iter()
            .map(|n| {
                let p = profile(n);
                (
                    (*n).to_string(),
                    json!({"delay_ms": p.mean_delay_ms, "rate": p.rate_payload,
                "split": format!("{}..{}+{}..{}", p.split_k.0, p.split_k.1, p.split_extra.0, p.split_extra.1)}),
                )
            })
            .collect();
        Resp::json(json!({
            "stats": c.stats_json(), "profile": pr.name, "profiles": ["balanced", "interactive", "paranoid"], "lang": self.lang(),
            "profile_info": infos,
            "gateways": c.lanes.iter().map(|l| hex::encode(&l.gateway.node_id[..5])).collect::<Vec<_>>(),
            "split_forward": format!("k∈{{{}..{}}}, n=k+{{{}..{}}}", pr.split_k.0, pr.split_k.1, pr.split_extra.0, pr.split_extra.1),
            "split_reply": format!("{}-of-{}", pr.reply_k, pr.reply_n),
            "nodes": cons.nodes.len(), "open_streams": c.open_streams(),
            "endpoints": c.endpoint_domains(), "version": env!("CARGO_PKG_VERSION"), "services": services, "implementation": "rust",
            "network": self.is_testnet().then_some("testnet"), "gateways_full": c.full_gateways(),
        }))
    }

    fn status_page(&self, framed: bool) -> Resp {
        let mut rows = String::new();
        if let Some(c) = &self.client {
            let pr = c.profile.read().map(|p| p.clone()).unwrap_or_else(|_| profile("interactive"));
            let mut kv: Vec<(String, String)> = c
                .stats_json()
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.to_string())).collect())
                .unwrap_or_default();
            kv.push(("profile".into(), pr.name.into()));
            kv.push((
                "gateways".into(),
                c.lanes.iter().map(|l| hex::encode(&l.gateway.node_id[..6])).collect::<Vec<_>>().join(", "),
            ));
            kv.push(("split_forward".into(), format!("k∈{:?}, n=k+{:?}", pr.split_k, pr.split_extra)));
            kv.push(("split_reply".into(), format!("{}-of-{}", pr.reply_k, pr.reply_n)));
            kv.push(("nodes_in_consensus".into(), c.consensus().nodes.len().to_string()));
            kv.push(("open_streams".into(), c.open_streams().to_string()));
            kv.push(("implementation".into(), "rust".into()));
            if self.is_testnet() {
                kv.push(("network".into(), self.t("testnet.short")));
            }
            kv.push(("gateways_full".into(), c.full_gateways().to_string()));
            rows = kv
                .iter()
                .map(|(k, v)| format!("<tr><td>{}</td><td>{}</td></tr>", escape_text(k), escape_text(v)))
                .collect();
        }
        self.page(
            framed,
            &self.t("status.title"),
            &format!(
                r#"<div class="wrap"><h2>{}</h2><table class="kv">{rows}</table><p>{}</p></div>"#,
                self.t("status.head"),
                self.t("status.note")
            ),
            200,
            "",
        )
    }

    fn start_page(&self, framed: bool) -> Resp {
        let p = self.prefix();
        let mut tiles = String::new();
        let mut prof = "-".to_string();
        if let Some(c) = &self.client {
            for d in c.endpoint_domains() {
                tiles += &format!(
                    r#"<a class="tile" href="{p}/view?u={}"><b>◇ {}</b><span>{}</span></a>"#,
                    pct(&format!("http://{d}/")),
                    escape_text(&d),
                    self.t("start.tile.multi")
                );
            }
            let mut svcs: Vec<String> = c.consensus().services.keys().cloned().collect();
            svcs.sort();
            for a in svcs.iter().take(6) {
                tiles += &format!(
                    r#"<a class="tile" href="{p}/view?u={}"><b>{}</b><span>{}</span></a>"#,
                    pct(&format!("http://{a}/")),
                    self.t("start.tile.svc"),
                    escape_text(a)
                );
            }
            prof = c.profile.read().map(|p| p.name.to_string()).unwrap_or_default();
        }
        let quick = if tiles.is_empty() {
            String::new()
        } else {
            format!(r#"<h2 class="sec">{}</h2><div class="tiles">{tiles}</div>"#, self.t("start.native"))
        };
        let t = |k: &str| self.t(k);
        let testnet = if self.is_testnet() {
            format!(r#"<p class="note-line testnet">{}</p>"#, escape_text(&t("testnet.notice")))
        } else {
            String::new()
        };
        let inner = format!(
            r#"<div class="wrap">
<div class="hero">{GEM}<h1>MOSAIC</h1><p>{}</p></div>
<form class="search" action="{p}/go" method="get"><input name="q" placeholder="{}" autocomplete="off" aria-label="{}"><button type="submit">{}</button></form>
<div class="status"><span class="tag">{}</span><span class="tag">{}</span><span class="tag">{}</span><span class="tag">{}</span><span class="tag">{}</span></div>
{testnet}<p class="note-line">{}</p>
{quick}
<h2 class="sec">{}</h2>
<div class="modes">
<div class="mode"><h3>{} <span class="k">{}</span></h3><p>{}</p></div>
<div class="mode"><h3>◇ .mosaic <span class="k">{}</span></h3><p>{}</p></div>
<div class="mode"><h3>🔒 HTTPS <span class="k mid">{}</span></h3><p>{}</p></div>
</div></div>"#,
            t("start.tagline"),
            t("start.placeholder"),
            t("start.search"),
            t("start.go"),
            t("start.tag.cover"),
            t("start.tag.split"),
            t("start.tag.link"),
            t("start.tag.scripts"),
            t("start.tag.level").replace("{p}", &escape_text(&t(&format!("lvl.{prof}")))),
            t("start.note"),
            t("start.modes"),
            t("start.m.multi"),
            t("start.m.multi.k"),
            t("start.m.multi.p"),
            t("start.m.mosaic.k"),
            t("start.m.mosaic.p"),
            t("start.m.https.k"),
            t("start.m.https.p")
        );
        self.page(framed, &t("start.title"), &inner, 200, "")
    }

    // ------------------------------------------------------------ 페이지 가져오기
    fn normalize(u: &str) -> String {
        let u = u.trim();
        if u.contains("://") {
            return u.to_string();
        }
        let host = u.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
        // .mosaic은 E2E 터널 안이므로 http로 충분하다. 일반 인터넷은 HTTPS만 쓴다 (http로 자동 후퇴하지 않음)
        format!("{}{u}", if host.ends_with(".mosaic") { "http://" } else { "https://" })
    }

    async fn go(self: Arc<Self>, query: &str, framed: bool) -> Resp {
        let qs = query.trim();
        let host = qs.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
        if qs.is_empty() {
            self.start_page(framed)
        } else if qs.contains("://") || (!qs.contains(' ') && host.contains('.')) {
            self.view(qs, "GET", None, None, false, framed).await
        } else {
            let q: String = url::form_urlencoded::Serializer::new(String::new()).append_pair("q", qs).finish();
            self.view(&format!("https://html.duckduckgo.com/html/?{q}"), "GET", None, None, false, framed).await
        }
    }

    async fn view(
        self: Arc<Self>,
        raw: &str,
        method: &str,
        body: Option<Vec<u8>>,
        ctype: Option<&str>,
        ok: bool,
        framed: bool,
    ) -> Resp {
        let url = Self::normalize(raw);
        let Some(u) =
            Url::parse(&url).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        else {
            return self.err_page(framed, &self.t("err.scheme"), 400, raw);
        };
        let site = site_of(u.host_str().unwrap_or(""));
        let ok = {
            let Ok(mut h) = self.http_ok.lock() else { return Resp::text(500, "") };
            if ok && u.scheme() == "http" {
                h.insert(site.clone()); // 한 번 허락하면 같은 사이트의 다른 페이지에서 다시 묻지 않는다
            }
            ok || h.contains(&site)
        };
        let eps = self.endpoints();
        if !is_secure(&u, &eps) && !ok {
            return self.https_only(framed, &u, method);
        }
        let iso = format!("site:{site}");
        let rq = Request {
            method,
            url: u.clone(),
            isolation: &iso,
            top: &site,
            body,
            extra: ctype.map(|c| vec![("Content-Type".to_string(), c.to_string())]).unwrap_or_default(),
            insecure_sites: self.http_sites(),
            secure_hosts: &eps,
        };
        match self.fetcher.fetch(rq, true).await {
            Ok(r) => self.deliver(r, &site, true, framed),
            // 리다이렉트가 허락받지 않은 평문 HTTP 사이트로 향했다: 그 사이트에 대해 따로 묻는다
            Err(FetchError(e)) => {
                match e.strip_prefix(crate::fetcher::HTTPS_ONLY_BLOCK).and_then(|t| Url::parse(t).ok()) {
                    Some(target) => self.https_only(framed, &target, "GET"),
                    None => self.err_page(framed, &e, 502, u.as_str()),
                }
            }
        }
    }

    /// 사용자가 평문 HTTP를 허락한 사이트들
    fn http_sites(&self) -> Vec<String> {
        self.http_ok.lock().map(|h| h.iter().cloned().collect()).unwrap_or_default()
    }

    fn https_only(&self, framed: bool, u: &Url, method: &str) -> Resp {
        let p = self.prefix();
        let mut https = u.clone();
        let _ = https.set_scheme("https");
        let mut acts = vec![("primary", format!("{p}/view?u={}", pct(https.as_str())), self.t("https.open"))];
        if method == "GET" {
            acts.push(("", format!("{p}/view?u={}&ok=1", pct(u.as_str())), self.t("https.continue")));
        }
        self.notice(framed, "https.title", "https.head", u.as_str(), &self.t("https.body"), &acts, true, "", 200)
    }

    fn deliver(self: Arc<Self>, r: Response, top: &str, view: bool, framed: bool) -> Resp {
        let ctype = r.header("Content-Type").unwrap_or("application/octet-stream").to_string();
        let mime = ctype.split(';').next().unwrap_or("").trim().to_lowercase();
        let eps = self.endpoints();
        let insecure = !is_secure(&r.url, &eps);
        if r.header("Mosaic-Endpoint").is_some() && r.url.scheme() == "https" {
            let me = self.clone();
            let u = r.url.clone();
            tokio::spawn(async move { me.discover_endpoint(u).await });
        }
        if mime == "text/html" || mime == "application/xhtml+xml" {
            let text = decode_text(&ctype, &r.body);
            let rw = Rewriter::new(&self.prefix(), top);
            let (out, _) = sanitize_html(&text, &r.url, &rw, &self.bar(framed, r.url.as_str(), insecure));
            let out = format!("<meta charset=\"utf-8\">{out}");
            Resp::new(r.status, out.into_bytes(), "text/html; charset=utf-8")
        } else if mime == "text/css" {
            let css = decode_text(&ctype, &r.body);
            Resp::new(
                r.status,
                rewrite_css(&css, &r.url, &Rewriter::new(&self.prefix(), top)).into_bytes(),
                "text/css; charset=utf-8",
            )
        } else if PASS_TYPES.iter().any(|p| mime.starts_with(p)) || mime == "image/svg+xml" {
            let mut resp = Resp::new(r.status, r.body, &mime).with("Content-Disposition", "inline");
            if mime == "image/svg+xml" {
                resp = resp.with("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
            }
            resp
        } else if !view {
            Resp::text(204, "") // 하위 리소스로 받은 파일은 저장시키지 않는다
        } else {
            self.download_prompt(r, &mime, framed)
        }
    }

    /// 파일을 저장하기 전에 경고한다. 외부 프로그램은 문서 안의 링크·이미지를 MOSAIC 없이 불러올 수 있다.
    fn download_prompt(&self, r: Response, mime: &str, framed: bool) -> Resp {
        let name = filename(&r);
        let did = hex::encode(mosaic_core::crypto::rand_bytes::<12>());
        let size = r.body.len();
        let url = r.url.to_string();
        if let Ok(mut d) = self.downloads.lock() {
            d.retain(|_, v| v.3.elapsed() < Duration::from_secs(600));
            while d.len() >= 20 || d.values().map(|v| v.0.len()).sum::<usize>() > 200 * 1024 * 1024 {
                let Some(oldest) = d.iter().min_by_key(|(_, v)| v.3).map(|(k, _)| k.clone()) else { break };
                d.remove(&oldest);
            }
            d.insert(did.clone(), (r.body, mime.to_string(), name.clone(), Instant::now()));
        }
        let human = if size > 1_048_576 {
            format!("{:.1} MB", size as f64 / 1_048_576.0)
        } else {
            format!("{:.0} KB", size as f64 / 1024.0)
        };
        let p = self.prefix();
        self.notice(
            framed,
            "dl.title",
            "dl.head",
            &url,
            &format!("<p><b>{}</b> · {} · {human}</p>{}", escape_text(&name), escape_text(mime), self.t("dl.body")),
            &[
                ("primary", format!("{p}/download?id={did}"), self.t("dl.save")),
                ("quiet", format!("{p}/start"), self.t("dl.cancel")),
            ],
            true,
            "",
            200,
        )
    }

    fn download(&self, id: &str) -> Resp {
        let item = self.downloads.lock().ok().and_then(|mut d| d.remove(id));
        match item {
            Some((body, _, name, _)) => Resp::new(200, body, "application/octet-stream")
                .with("Content-Disposition", &format!("attachment; filename*=UTF-8''{}", pct(&name))),
            None => Resp::text(404, &self.t("dl.expired")),
        }
    }

    async fn res(self: Arc<Self>, url: &str, top: &str) -> Resp {
        let Some(u) = Url::parse(url).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        else {
            return Resp::text(400, "");
        };
        let site = site_of(u.host_str().unwrap_or(""));
        let top = if top.is_empty() { site.clone() } else { top.to_string() };
        let http_ok = self.http_ok.lock().map(|h| h.contains(&site)).unwrap_or(false);
        let eps = self.endpoints();
        if !is_secure(&u, &eps) && !http_ok {
            return Resp::text(204, ""); // 평문 HTTP 하위 리소스 차단 (출구가 읽을 수 있음)
        }
        let iso = format!("site:{top}");
        let rq = Request {
            method: "GET",
            url: u,
            isolation: &iso,
            top: &top,
            body: None,
            extra: vec![("Accept".into(), "*/*".into())],
            insecure_sites: self.http_sites(),
            secure_hosts: &eps,
        };
        let Ok(r) = self.fetcher.fetch(rq, true).await else { return Resp::text(502, "") };
        let mime = r.header("Content-Type").unwrap_or("").split(';').next().unwrap_or("").trim().to_lowercase();
        if ["application/javascript", "text/javascript", "application/x-javascript", "text/html"]
            .contains(&mime.as_str())
        {
            return Resp::text(204, ""); // 스크립트/문서는 리소스로 쓰지 않는다
        }
        self.deliver(r, &top, false, true)
    }

    async fn form(self: Arc<Self>, req: &Req, mut q: HashMap<String, String>, framed: bool) -> Resp {
        if req.method != "POST" {
            let target = q.remove("__mosaic_u").unwrap_or_default();
            let Some(mut u) = Url::parse(&target).ok().filter(|u| matches!(u.scheme(), "http" | "https")) else {
                return self.err_page(framed, &self.t("err.form"), 400, "");
            };
            if !q.is_empty() {
                let mut pairs: Vec<(String, String)> = q.into_iter().collect();
                pairs.sort();
                u.set_query(None);
                u.query_pairs_mut().extend_pairs(pairs);
            }
            return self.view(u.as_str(), "GET", None, None, false, framed).await;
        }
        let mut fields: Vec<(String, String)> = url::form_urlencoded::parse(&req.body).into_owned().collect();
        let target = fields.iter().position(|(k, _)| k == "__mosaic_u").map(|i| fields.remove(i).1).unwrap_or_default();
        if Url::parse(&target).ok().filter(|u| matches!(u.scheme(), "http" | "https")).is_none() {
            return self.err_page(framed, &self.t("err.form"), 400, "");
        }
        let data = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish().into_bytes();
        self.view(&target, "POST", Some(data), Some("application/x-www-form-urlencoded"), false, framed).await
    }

    /// HTTPS 응답에 Mosaic-Endpoint 헤더가 있으면 .well-known 기술자를 HTTPS로 받아 검증하고 등록한다.
    /// 도메인 인증서가 키 결합을 보증한다.
    async fn discover_endpoint(self: Arc<Self>, page: Url) {
        let Some(c) = self.client.clone() else { return };
        let Some(host) = page.host_str().map(str::to_lowercase) else { return };
        if page.scheme() != "https" || c.endpoint_domains().contains(&host) {
            return;
        }
        let Ok(u) = page.join(WELL_KNOWN) else { return };
        let iso = format!("site:{}", site_of(&host));
        let rq = Request {
            method: "GET",
            url: u,
            isolation: &iso,
            top: "",
            body: None,
            extra: vec![("Accept".into(), "application/json".into())],
            insecure_sites: vec![],
            secure_hosts: &[],
        };
        let r = match self.fetcher.fetch(rq, false).await {
            // 리디렉션으로 다른 호스트에서 받은 기술자는 쓰지 않는다 (그 도메인의 인증서가 보증하는 것이 아니다)
            Ok(r)
                if r.status == 200
                    && r.url.scheme() == "https"
                    && r.url.host_str().map(str::to_lowercase).as_deref() == Some(host.as_str()) =>
            {
                r
            }
            _ => return,
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body) else { return };
        let Ok(d) = EndpointDescriptor::from_json(&v) else { return };
        if d.domain == host.trim_end_matches('.') && d.verify() {
            tracing::debug!("endpoint discovered for {host}: {} entry ports", d.ports.len());
            c.add_endpoint(d);
        }
    }
}
