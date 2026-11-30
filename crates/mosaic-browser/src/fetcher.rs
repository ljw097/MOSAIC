//! MOSAIC SOCKS5를 경유하는 HTTP/1.1 클라이언트. `mosaic/browser/fetcher.py`와 같은 정책.
//! - 모든 사용자가 같은 헤더를 보낸다 (군중 속에 숨기).
//! - 사이트(격리 키)별 keep-alive 연결 풀: 연결 하나 = 믹스넷 스트림 하나.
//! - 압축 해제 결과도 상한을 둔다 (압축 폭탄: 25 MB 응답이 수 GB로 풀리는 것을 막는다).
//! - 최상위 사이트별 메모리 쿠키 저장소 (RFC 6265bis, PSL 기반 Domain 검사).

use std::collections::HashMap;
use std::io::Read;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::Url;

use crate::psl::{is_ip, is_public_suffix, normalize};

pub const UNIFORM_HEADERS: &[(&str, &str)] = &[
    ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("Accept-Language", "en-US,en;q=0.5"),
    ("Accept-Encoding", "gzip, deflate"),
    ("Connection", "keep-alive"),
    ("Upgrade-Insecure-Requests", "1"),
];
pub const MAX_BODY: usize = 25 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;

#[derive(Debug)]
pub struct FetchError(pub String);

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(s: impl Into<String>) -> Result<T, FetchError> {
    Err(FetchError(s.into()))
}

impl From<std::io::Error> for FetchError {
    fn from(e: std::io::Error) -> Self {
        FetchError(format!("io: {e}"))
    }
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct Conn {
    io: Pin<Box<dyn Io>>,
    buf: Vec<u8>,
}

impl Conn {
    async fn fill(&mut self) -> Result<usize, FetchError> {
        let mut tmp = [0u8; 16384];
        let n = self.io.read(&mut tmp).await?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    async fn read_line(&mut self) -> Result<Vec<u8>, FetchError> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line = self.buf[..i].to_vec();
                self.buf.drain(..i + 2);
                return Ok(line);
            }
            if self.buf.len() > MAX_HEAD {
                return err("line too long");
            }
            if self.fill().await? == 0 {
                return err("connection closed");
            }
        }
    }

    async fn read_exact_n(&mut self, n: usize) -> Result<Vec<u8>, FetchError> {
        while self.buf.len() < n {
            if self.fill().await? == 0 {
                return err("connection closed mid-body");
            }
        }
        Ok(self.buf.drain(..n).collect())
    }
}

pub async fn socks_connect(
    proxy: (&str, u16),
    host: &str,
    port: u16,
    isolation: &str,
) -> Result<TcpStream, FetchError> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 2]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [5, 2] {
        return err("SOCKS auth negotiation failed");
    }
    let u = &isolation.as_bytes()[..isolation.len().min(255)];
    let mut m = vec![1, u.len() as u8];
    m.extend_from_slice(u);
    m.extend_from_slice(&[1, b'x']);
    s.write_all(&m).await?;
    s.read_exact(&mut r).await?;
    if r[1] != 0 {
        return err("SOCKS auth failed");
    }
    let h = host.as_bytes();
    if h.len() > 255 {
        return err("host name too long");
    }
    let mut req = vec![5, 1, 0, 3, h.len() as u8];
    req.extend_from_slice(h);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut resp = [0u8; 10];
    s.read_exact(&mut resp).await?;
    if resp[1] != 0 {
        return err(format!("mixnet could not reach {host}:{port} (SOCKS code {})", resp[1]));
    }
    Ok(s)
}

static TLS: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    // 기본 버전 집합 = TLS 1.2 + 1.3. 인증서 검증은 끌 수 없다.
    Arc::new(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
});

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub url: Url,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn headers_all(&self, name: &str) -> Vec<String> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
    }
}

// ---------------------------------------------------------------- 쿠키
#[derive(Clone)]
struct Cookie {
    value: String,
    secure: bool,
    host_only: bool,
    expires: Option<f64>,
    seq: u64,
}

/// 최상위 사이트 하나의 쿠키: (도메인, 경로, 이름) → 쿠키
type SiteJar = HashMap<(String, String, String), Cookie>;

#[derive(Default)]
pub struct CookieJar {
    jars: Mutex<HashMap<String, SiteJar>>,
    seq: std::sync::atomic::AtomicU64,
}

fn now_f() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn domain_match(host: &str, domain: &str, host_only: bool) -> bool {
    host == domain || (!host_only && host.ends_with(&format!(".{domain}")))
}

fn path_match(req: &str, cpath: &str) -> bool {
    req == cpath || (req.starts_with(cpath) && (cpath.ends_with('/') || req[cpath.len()..].starts_with('/')))
}

fn parse_cookie_date(s: &str) -> Option<f64> {
    let s = s.trim();
    let t = httpdate::parse_http_date(s).or_else(|_| httpdate::parse_http_date(&s.replace('-', " "))).ok()?;
    Some(t.duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0))
}

impl CookieJar {
    /// secure=false(평문 HTTP)이면 Secure 쿠키는 보내지 않는다. 출구가 세션 쿠키를 훔쳐보지 못하게.
    pub fn header(&self, top: &str, host: &str, secure: bool, path: &str) -> String {
        let host = normalize(host);
        let now = now_f();
        let Ok(mut jars) = self.jars.lock() else { return String::new() };
        let Some(j) = jars.get_mut(top) else { return String::new() };
        j.retain(|_, c| c.expires.is_none_or(|e| e > now));
        let path = if path.is_empty() { "/" } else { path };
        let mut hits: Vec<(&(String, String, String), &Cookie)> = j
            .iter()
            .filter(|(k, c)| domain_match(&host, &k.0, c.host_only) && path_match(path, &k.1) && (secure || !c.secure))
            .collect();
        hits.sort_by(|a, b| b.0 .1.len().cmp(&a.0 .1.len()).then(a.1.seq.cmp(&b.1.seq))); // 경로가 긴 것 먼저
        hits.iter().map(|(k, c)| format!("{}={}", k.2, c.value)).collect::<Vec<_>>().join("; ")
    }

    pub fn store(&self, top: &str, host: &str, set_cookies: &[String], secure: bool, path: &str) {
        let host = normalize(host);
        let now = now_f();
        let Ok(mut jars) = self.jars.lock() else { return };
        let j = jars.entry(top.to_string()).or_default();
        for sc in set_cookies {
            let mut parts = sc.split(';').map(str::trim);
            let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else { continue };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty() {
                continue;
            }
            let attrs: HashMap<String, String> = parts
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (k.trim().to_lowercase(), v.trim().to_string())
                })
                .collect();
            let is_secure =
                attrs.contains_key("secure") || name.starts_with("__Secure-") || name.starts_with("__Host-");
            if is_secure && !secure {
                continue; // 평문 응답이 Secure 쿠키를 심는 것은 거부
            }
            let d = normalize(attrs.get("domain").map_or("", |s| s.trim_start_matches('.')));
            let (mut domain, mut host_only) = (host.clone(), true);
            if !d.is_empty() && !name.starts_with("__Host-") {
                if is_public_suffix(&d) {
                    if d != host {
                        continue; // 공개 접미사(co.nz, com, github.io…)에 거는 쿠키는 버린다
                    }
                } else if is_ip(&host) || !(host == d || host.ends_with(&format!(".{d}"))) {
                    continue;
                } else {
                    domain = d;
                    host_only = false;
                }
            }
            let mut cpath = attrs.get("path").cloned().unwrap_or_default();
            if !cpath.starts_with('/') {
                cpath = match path.rsplit_once('/') {
                    Some((p, _)) if !p.is_empty() => p.to_string(),
                    _ => "/".into(),
                };
            }
            if name.starts_with("__Host-") && cpath != "/" {
                continue;
            }
            let expires = if let Some(ma) = attrs.get("max-age") {
                ma.parse::<i64>().ok().map(|s| now + s as f64)
            } else {
                attrs.get("expires").and_then(|e| parse_cookie_date(e))
            };
            let key = (domain, cpath, name.to_string());
            if expires.is_some_and(|e| e <= now) {
                j.remove(&key); // 삭제 요청
                continue;
            }
            let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            j.insert(key, Cookie { value: value.to_string(), secure: is_secure, host_only, expires, seq });
            if j.len() > 3000 {
                if let Some(oldest) = j.iter().min_by_key(|(_, c)| c.seq).map(|(k, _)| k.clone()) {
                    j.remove(&oldest);
                }
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut j) = self.jars.lock() {
            j.clear();
        }
    }
}

// ---------------------------------------------------------------- 연결 풀
type PoolKey = (String, String, u16, String);

pub struct ConnPool {
    idle: Mutex<HashMap<PoolKey, Vec<(Conn, Instant)>>>,
    max_idle: usize,
    ttl: Duration,
    pub new: std::sync::atomic::AtomicU64,
    pub reused: std::sync::atomic::AtomicU64,
}

impl Default for ConnPool {
    fn default() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            max_idle: 6,
            ttl: Duration::from_secs(25),
            new: 0.into(),
            reused: 0.into(),
        }
    }
}

impl ConnPool {
    fn take(&self, key: &PoolKey) -> Option<Conn> {
        let mut idle = self.idle.lock().ok()?;
        let lst = idle.get_mut(key)?;
        while let Some((c, t)) = lst.pop() {
            if t.elapsed() < self.ttl {
                self.reused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Some(c);
            }
        }
        None
    }

    fn put(&self, key: PoolKey, c: Conn) {
        if let Ok(mut idle) = self.idle.lock() {
            let lst = idle.entry(key).or_default();
            if lst.len() < self.max_idle {
                lst.push((c, Instant::now()));
            }
        }
    }

    /// 한 격리 키(사이트)의 유휴 연결만 닫는다.
    pub fn drop_isolation(&self, iso: &str) {
        if let Ok(mut idle) = self.idle.lock() {
            idle.retain(|k, _| k.3 != iso);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut idle) = self.idle.lock() {
            idle.clear();
        }
    }
}

// ---------------------------------------------------------------- 요청
pub struct Request<'a> {
    pub method: &'a str,
    pub url: Url,
    pub isolation: &'a str,
    pub top: &'a str,
    pub body: Option<Vec<u8>>,
    pub extra: Vec<(String, String)>,
    /// 사용자가 평문 HTTP를 허락한 사이트(eTLD+1). 리다이렉트를 포함해 **요청마다** 그 목적지 사이트로 검사한다.
    /// 한 사이트의 허락이 리다이렉트로 다른 사이트에 번지지 않게 (외부 감사 F-01).
    pub insecure_sites: Vec<String>,
    pub secure_hosts: &'a [String],
}

/// HTTPS 전용 모드가 평문 HTTP 목적지를 막았을 때 오류 문자열의 머리. 뒤에 막힌 URL이 온다.
pub const HTTPS_ONLY_BLOCK: &str = "HTTPS-only mode: blocked a plain-HTTP request/redirect: ";

/// 출구가 내용을 볼 수 없는 연결인가: TLS, .mosaic(E2E), 다중 입구 엔드포인트(E2E).
pub fn secure_transport(u: &Url, secure_hosts: &[String]) -> bool {
    let h = u.host_str().unwrap_or("");
    u.scheme() == "https" || h.ends_with(".mosaic") || secure_hosts.iter().any(|s| s == h)
}

async fn open(proxy: (&str, u16), u: &Url, host: &str, port: u16, iso: &str) -> Result<Conn, FetchError> {
    let tcp = socks_connect(proxy, host, port, iso).await?;
    let io: Pin<Box<dyn Io>> = if u.scheme() == "https" {
        let name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| FetchError("bad TLS name".into()))?;
        let tls = tokio_rustls::TlsConnector::from(TLS.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| FetchError(format!("TLS: {e}")))?;
        Box::pin(tls)
    } else {
        Box::pin(tcp)
    };
    Ok(Conn { io, buf: vec![] })
}

struct RawResp {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    keep: bool,
}

async fn exchange(c: &mut Conn, req: &[u8], head_only: bool) -> Result<RawResp, FetchError> {
    c.io.write_all(req).await?;
    c.io.flush().await?;
    loop {
        // 헤더
        let mut head = vec![];
        loop {
            let line = c.read_line().await?;
            if line.is_empty() {
                break;
            }
            head.extend_from_slice(&line);
            head.extend_from_slice(b"\r\n");
            if head.len() > MAX_HEAD {
                return err("response headers too large");
            }
        }
        head.extend_from_slice(b"\r\n");
        let mut hs = [httparse::EMPTY_HEADER; 128];
        let mut r = httparse::Response::new(&mut hs);
        match r.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return err("malformed response"),
        }
        let status = r.code.unwrap_or(0);
        let reason = r.reason.unwrap_or("").to_string();
        let headers: Vec<(String, String)> =
            r.headers.iter().map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned())).collect();
        if (100..200).contains(&status) && status != 101 {
            continue; // 1xx 중간 응답은 건너뛴다
        }
        let get = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.to_lowercase());
        let close = get("connection").is_some_and(|v| v.contains("close")) || r.version == Some(0);
        let no_body = head_only || status == 204 || status == 304 || (100..200).contains(&status);
        let (body, keep) = if no_body {
            (vec![], !close)
        } else if get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
            let mut body = vec![];
            loop {
                let line = c.read_line().await?;
                let sz = String::from_utf8_lossy(&line);
                let sz = usize::from_str_radix(sz.split(';').next().unwrap_or("").trim(), 16)
                    .map_err(|_| FetchError("bad chunk size".into()))?;
                if sz == 0 {
                    while !c.read_line().await?.is_empty() {} // 트레일러
                    break;
                }
                if body.len() + sz > MAX_BODY {
                    return err("response too large");
                }
                body.extend(c.read_exact_n(sz).await?);
                c.read_line().await?;
            }
            (body, !close)
        } else if let Some(n) = get("content-length") {
            let n: usize = n.trim().parse().map_err(|_| FetchError("bad content-length".into()))?;
            if n > MAX_BODY {
                return err("response too large");
            }
            (c.read_exact_n(n).await?, !close)
        } else {
            while c.buf.len() <= MAX_BODY {
                if c.fill().await? == 0 {
                    break;
                }
            }
            if c.buf.len() > MAX_BODY {
                return err("response too large");
            }
            (std::mem::take(&mut c.buf), false)
        };
        return Ok(RawResp { status, reason, headers, body, keep });
    }
}

/// 압축 해제. 출력도 MAX_BODY로 제한한다 (압축 폭탄).
pub fn decompress(enc: &str, data: &[u8]) -> Result<Vec<u8>, FetchError> {
    let mut out = vec![];
    let lim = (MAX_BODY + 1) as u64;
    let res = match enc {
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(data).take(lim).read_to_end(&mut out),
        "deflate" => {
            let r = flate2::read::ZlibDecoder::new(data).take(lim).read_to_end(&mut out);
            if r.is_err() {
                out.clear();
                flate2::read::DeflateDecoder::new(data).take(lim).read_to_end(&mut out)
            } else {
                r
            }
        }
        "" | "identity" => return Ok(data.to_vec()),
        other => return err(format!("unsupported content-encoding {other}")),
    };
    res.map_err(|e| FetchError(format!("decompression failed: {e}")))?;
    if out.len() > MAX_BODY {
        return err("decompressed response too large");
    }
    Ok(out)
}

pub struct Fetcher {
    pub proxy: (String, u16),
    pub jar: CookieJar,
    pub pool: ConnPool,
    pub timeout: Duration,
}

impl Fetcher {
    pub fn new(proxy: (String, u16)) -> Self {
        Self { proxy, jar: CookieJar::default(), pool: ConnPool::default(), timeout: Duration::from_secs(120) }
    }

    pub async fn fetch(&self, mut rq: Request<'_>, use_jar: bool) -> Result<Response, FetchError> {
        for _ in 0..=8 {
            let u = rq.url.clone();
            let host = u.host_str().ok_or(FetchError("unsupported URL".into()))?.trim_matches(['[', ']']).to_string();
            if !matches!(u.scheme(), "http" | "https") {
                return err("unsupported URL");
            }
            if u.scheme() == "http"
                && !host.ends_with(".mosaic")
                && !rq.insecure_sites.contains(&crate::psl::site_of(&host))
                && !rq.secure_hosts.contains(&host)
            {
                return err(format!("{HTTPS_ONLY_BLOCK}{u}"));
            }
            let port = u.port_or_known_default().unwrap_or(443);
            let key: PoolKey = (u.scheme().into(), host.clone(), port, rq.isolation.into());
            let mut hdr = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\n",
                rq.method,
                &u[url::Position::BeforePath..url::Position::AfterQuery],
                &u[url::Position::BeforeHost..url::Position::AfterPort]
            );
            let mut extra = rq.extra.clone();
            for (k, v) in UNIFORM_HEADERS {
                if !extra.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
                    extra.insert(0, ((*k).into(), (*v).into()));
                }
            }
            let secure = secure_transport(&u, rq.secure_hosts);
            if use_jar {
                let c = self.jar.header(rq.top, &host, secure, u.path());
                if !c.is_empty() {
                    extra.push(("Cookie".into(), c));
                }
            }
            for (k, v) in &extra {
                if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
                    return err("invalid header");
                }
                hdr.push_str(&format!("{k}: {v}\r\n"));
            }
            if let Some(b) = &rq.body {
                hdr.push_str(&format!("Content-Length: {}\r\n", b.len()));
            }
            hdr.push_str("\r\n");
            let mut req = hdr.into_bytes();
            if let Some(b) = &rq.body {
                req.extend_from_slice(b);
            }
            let idempotent = matches!(rq.method, "GET" | "HEAD");
            let mut attempt = 0;
            let (resp, conn) = loop {
                let (mut c, reused) = match self.pool.take(&key) {
                    Some(c) => (c, true),
                    None => {
                        self.pool.new.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let c =
                            timeout(self.timeout, open((&self.proxy.0, self.proxy.1), &u, &host, port, rq.isolation))
                                .await
                                .map_err(|_| FetchError("connect timeout".into()))??;
                        (c, false)
                    }
                };
                match timeout(self.timeout, exchange(&mut c, &req, rq.method == "HEAD")).await {
                    Ok(Ok(r)) => break (r, c),
                    Ok(Err(e)) if !(reused && idempotent && attempt == 0) => return Err(e),
                    Err(_) => return err("timeout"),
                    Ok(Err(_)) => attempt += 1, // 재사용한 연결이 그새 닫혔다 → 새 연결로 한 번 더 (멱등 요청만)
                }
            };
            if resp.keep {
                self.pool.put(key, conn);
            }
            if use_jar {
                let sc: Vec<String> = resp
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, v)| v.clone())
                    .collect();
                self.jar.store(rq.top, &host, &sc, secure, u.path());
            }
            let enc = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                .map(|(_, v)| v.trim().to_lowercase())
                .unwrap_or_default();
            let body = decompress(&enc, &resp.body)?;
            let loc = resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("location")).map(|(_, v)| v.clone());
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if let Some(next) = loc.and_then(|l| u.join(&l).ok()) {
                    rq.url = next;
                    if matches!(resp.status, 301..=303) {
                        rq.method = "GET";
                        rq.body = None;
                        rq.extra.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
                    }
                    continue;
                }
            }
            return Ok(Response { status: resp.status, reason: resp.reason, headers: resp.headers, body, url: u });
        }
        err("too many redirects")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cookies_psl_and_secure() {
        let j = CookieJar::default();
        j.store(
            "victim.co.nz",
            "a.victim.co.nz",
            &["s=1; Domain=co.nz".into(), "t=2; Domain=victim.co.nz".into()],
            true,
            "/",
        );
        assert_eq!(j.header("victim.co.nz", "b.victim.co.nz", true, "/"), "t=2");
        j.store("ex.com", "ex.com", &["sec=1; Secure".into()], false, "/");
        assert_eq!(j.header("ex.com", "ex.com", true, "/"), "");
        j.store("ex.com", "ex.com", &["sec=1; Secure".into(), "plain=2".into()], true, "/");
        assert_eq!(j.header("ex.com", "ex.com", false, "/"), "plain=2");
        j.store("ex.com", "ex.com", &["p=1; Path=/a".into(), "q=2; Path=/a/b".into()], true, "/");
        assert!(j.header("ex.com", "ex.com", true, "/a/b/c").starts_with("q=2; p=1"));
        assert!(!j.header("ex.com", "ex.com", true, "/ab").contains("p=1"));
        j.store("ex.com", "ex.com", &["plain=; Max-Age=0".into()], true, "/");
        assert!(!j.header("ex.com", "ex.com", true, "/").contains("plain"));
        j.store("ex.com", "ex.com", &["old=1; Expires=Wed, 21-Oct-2015 07:28:00 GMT".into()], true, "/");
        assert!(!j.header("ex.com", "ex.com", true, "/").contains("old"));
        j.store("ex.com", "ex.com", &["__Host-x=1; Secure; Path=/sub".into()], true, "/");
        assert!(!j.header("ex.com", "ex.com", true, "/sub").contains("__Host-x"));
        // 다른 최상위 사이트에서는 보이지 않는다 (first-party isolation)
        assert_eq!(j.header("other.com", "ex.com", true, "/"), "");
    }

    #[test]
    fn bomb_is_bounded() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::best());
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..30 {
            e.write_all(&zeros).unwrap();
        }
        let gz = e.finish().unwrap();
        assert!(gz.len() < 100_000);
        assert!(decompress("gzip", &gz).is_err());
        assert_eq!(
            decompress("gzip", &{
                let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
                e.write_all(b"hello").unwrap();
                e.finish().unwrap()
            })
            .unwrap(),
            b"hello"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod redirect_tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A fake SOCKS5 proxy whose every destination answers like the origin of `http://a.example/` (a redirect to
    /// plain-HTTP `b.example`) or `b.example` itself.
    async fn fake_proxy() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 3];
                    s.read_exact(&mut b).await.unwrap();
                    s.write_all(&[5, 2]).await.unwrap();
                    let mut h = [0u8; 2];
                    s.read_exact(&mut h).await.unwrap();
                    let mut u = vec![0u8; h[1] as usize + 1];
                    s.read_exact(&mut u).await.unwrap();
                    let mut p = vec![0u8; u[u.len() - 1] as usize];
                    s.read_exact(&mut p).await.unwrap();
                    s.write_all(&[1, 0]).await.unwrap();
                    let mut r = [0u8; 5];
                    s.read_exact(&mut r).await.unwrap();
                    let mut host = vec![0u8; r[4] as usize + 2];
                    s.read_exact(&mut host).await.unwrap();
                    let host = String::from_utf8_lossy(&host[..host.len() - 2]).into_owned();
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    let mut req = vec![0u8; 4096];
                    let _ = s.read(&mut req).await;
                    let resp = if host == "a.example" {
                        "HTTP/1.1 302 Found\r\nLocation: http://b.example/\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    fn rq(sites: &[&str]) -> Request<'static> {
        Request {
            method: "GET",
            url: Url::parse("http://a.example/").unwrap(),
            isolation: "site:a.example",
            top: "a.example",
            body: None,
            extra: vec![],
            insecure_sites: sites.iter().map(|s| s.to_string()).collect(),
            secure_hosts: &[],
        }
    }

    /// F-01: approving plain HTTP for one site doesn't carry over a redirect to another site.
    #[tokio::test]
    async fn http_approval_does_not_follow_redirects_to_other_sites() {
        let f = Fetcher::new(("127.0.0.1".into(), fake_proxy().await));
        let e = f.fetch(rq(&["a.example"]), false).await.err().unwrap();
        assert_eq!(e.0, format!("{HTTPS_ONLY_BLOCK}http://b.example/"), "b.example was never approved");
        let r = f.fetch(rq(&["a.example", "b.example"]), false).await.unwrap();
        assert_eq!(r.body, b"ok");
        assert!(f.fetch(rq(&[]), false).await.is_err(), "nothing approved: a.example itself is blocked");
    }
}
