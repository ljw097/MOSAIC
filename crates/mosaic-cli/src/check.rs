//! MHS-1 적합성 검사기 (`mosaic check`). docs/en/hosting-standard.md의 기계 검사 가능한 요구사항을 확인한다.
//!
//! 운영자가 자기 백엔드에 직접 붙어 검사한다 (자기 서버이므로 믹스넷을 거칠 필요가 없다). 결과는 규칙 번호와 함께
//! FAIL(MUST 위반) / WARN(SHOULD 위반) / PASS로 나온다. FAIL이 하나라도 있으면 종료 코드 1.

use std::cell::RefCell;
use std::net::IpAddr;
use std::time::Duration;

use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, CharacterTokens, StartTag, TagToken, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use mosaic_core::directory::{unix_now, EndpointDescriptor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Pass,
    Warn,
    Fail,
}

pub struct Finding {
    pub level: Level,
    pub rule: &'static str,
    pub msg: String,
}

#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    fn add(&mut self, level: Level, rule: &'static str, msg: impl Into<String>) {
        self.findings.push(Finding { level, rule, msg: msg.into() });
    }
    pub fn worst(&self) -> Level {
        self.findings.iter().map(|f| f.level).max().unwrap_or(Level::Pass)
    }
    pub fn print(&self) {
        for f in &self.findings {
            let tag = match f.level {
                Level::Pass => "PASS",
                Level::Warn => "WARN",
                Level::Fail => "FAIL",
            };
            println!("[{tag}] {:<8} {}", f.rule, f.msg);
        }
        let (w, e) = (
            self.findings.iter().filter(|f| f.level == Level::Warn).count(),
            self.findings.iter().filter(|f| f.level == Level::Fail).count(),
        );
        println!("\nMHS-1: {} — {e} failure(s), {w} warning(s)", if e == 0 { "CONFORMANT" } else { "NOT CONFORMANT" });
    }
}

pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
}

/// 백엔드에 직접 HTTP/1.0 GET (리다이렉트를 따르지 않는다: 리다이렉트 자체도 검사 대상이다).
pub async fn get(host: &str, port: u16, vhost: &str, path: &str) -> Result<HttpResp, String> {
    let fut = async {
        let mut s = TcpStream::connect((host, port)).await.map_err(|e| format!("connect {host}:{port}: {e}"))?;
        let req = format!("GET {path} HTTP/1.0\r\nHost: {vhost}\r\nUser-Agent: mosaic-check/1\r\nAccept: */*\r\n\r\n");
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut buf = vec![];
        s.take(32 * 1024 * 1024).read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
        let end = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no header terminator")? + 4;
        let mut hs = [httparse::EMPTY_HEADER; 128];
        let mut r = httparse::Response::new(&mut hs);
        r.parse(&buf[..end]).map_err(|e| e.to_string())?;
        Ok(HttpResp {
            status: r.code.unwrap_or(0),
            headers: r
                .headers
                .iter()
                .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned()))
                .collect(),
            body: buf[end..].to_vec(),
        })
    };
    timeout(Duration::from_secs(20), fut).await.map_err(|_| "timeout".to_string())?
}

#[derive(Default)]
struct Scan {
    scripts: RefCell<u32>,
    handlers: RefCell<u32>,
    external: RefCell<Vec<String>>,
    in_style: RefCell<bool>,
    css: RefCell<String>,
}

const RES_ATTRS: &[&str] =
    &["src", "href", "srcset", "poster", "data", "action", "background", "xlink:href", "formaction"];

fn external_url(v: &str, self_hosts: &[String]) -> Option<String> {
    let v = v.trim();
    let low = v.to_lowercase();
    let host_part = if let Some(r) = low.strip_prefix("//") {
        r
    } else if let Some((scheme, r)) = low.split_once("://") {
        if !matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp") {
            return None;
        }
        r
    } else {
        return None;
    };
    let host = host_part.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("");
    let host = host.split(':').next().unwrap_or("").trim_matches(['[', ']']);
    (!self_hosts.iter().any(|h| h == host)).then(|| v.to_string())
}

impl TokenSink for Scan {
    type Handle = ();
    fn process_token(&self, t: Token, _: u64) -> TokenSinkResult<()> {
        match t {
            TagToken(tag) if tag.kind == StartTag => {
                let n = tag.name.to_string();
                if n == "script" {
                    *self.scripts.borrow_mut() += 1;
                }
                for a in &tag.attrs {
                    let k = a.name.local.to_string().to_lowercase();
                    if k.starts_with("on") {
                        *self.handlers.borrow_mut() += 1;
                    }
                    if RES_ATTRS.contains(&k.as_str()) || k == "style" {
                        self.external.borrow_mut().push(format!("{k}={}", a.value));
                    }
                }
                *self.in_style.borrow_mut() = n == "style";
                return match n.as_str() {
                    "style" => TokenSinkResult::RawData(RawKind::Rawtext),
                    "script" => TokenSinkResult::RawData(RawKind::ScriptData),
                    _ => TokenSinkResult::Continue,
                };
            }
            TagToken(_) => *self.in_style.borrow_mut() = false,
            CharacterTokens(c) if *self.in_style.borrow() => self.css.borrow_mut().push_str(&c),
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// 페이지 하나를 검사한다.
pub fn check_page(rep: &mut Report, path: &str, r: &HttpResp, self_hosts: &[String]) {
    // MHS-1 §6.1: 버전·스택 노출 헤더
    for h in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "Via"] {
        if let Some(v) = r.header(h) {
            if v.chars().any(|c| c.is_ascii_digit()) || h != "Server" {
                rep.add(Level::Warn, "MHS-6.1", format!("{path}: header '{h}: {v}' reveals software/version"));
            }
        }
    }
    // §5.4: 다른 호스트로의 리다이렉트
    if (300..400).contains(&r.status) {
        if let Some(l) = r.header("Location") {
            if let Some(x) = external_url(l, self_hosts) {
                rep.add(Level::Fail, "MHS-5.4", format!("{path}: redirects off-site to {x}"));
            }
        }
    }
    // §5.5: 클라이언트 식별 헤더 요구
    if r.header("Alt-Svc").is_some() {
        rep.add(
            Level::Warn,
            "MHS-5.5",
            format!("{path}: Alt-Svc advertises another transport (clients will ignore it)"),
        );
    }
    let ct = r.header("Content-Type").unwrap_or("").to_lowercase();
    if !ct.starts_with("text/html") {
        return;
    }
    let tok = Tokenizer::new(Scan::default(), TokenizerOpts::default());
    let q = BufferQueue::default();
    q.push_back(String::from_utf8_lossy(&r.body).as_ref().into());
    let _ = tok.feed(&q);
    tok.end();
    let s = &tok.sink;
    // §5.1: 제3자 자원 금지
    let mut ext = vec![];
    for kv in s.external.borrow().iter() {
        let (k, v) = kv.split_once('=').unwrap_or(("", kv));
        if k == "href" || k == "action" || k == "formaction" {
            continue; // 이동 링크는 허용 (사용자가 누를 때만, MOSAIC 브라우저가 다시 경유시킨다)
        }
        let vals: Vec<&str> =
            if k == "srcset" { v.split(',').filter_map(|p| p.split_whitespace().next()).collect() } else { vec![v] };
        for u in vals {
            if let Some(x) = external_url(u, self_hosts) {
                ext.push(x);
            }
        }
        if k == "style" {
            ext.extend(css_external(v, self_hosts));
        }
    }
    ext.extend(css_external(&s.css.borrow(), self_hosts));
    if ext.is_empty() {
        rep.add(Level::Pass, "MHS-5.1", format!("{path}: no third-party subresources"));
    } else {
        ext.sort();
        ext.dedup();
        rep.add(
            Level::Fail,
            "MHS-5.1",
            format!("{path}: third-party subresources: {}", ext.iter().take(5).cloned().collect::<Vec<_>>().join(", ")),
        );
    }
    // §5.2: 스크립트 없이 동작
    let (sc, hd) = (*s.scripts.borrow(), *s.handlers.borrow());
    if sc + hd > 0 {
        rep.add(Level::Warn, "MHS-5.2", format!("{path}: {sc} script(s), {hd} event handler(s) — the MOSAIC browser never runs them; the page must work without"));
    } else {
        rep.add(Level::Pass, "MHS-5.2", format!("{path}: works without scripts"));
    }
}

fn css_external(css: &str, self_hosts: &[String]) -> Vec<String> {
    let mut out = vec![];
    let low = css.to_lowercase();
    for key in ["url(", "@import"] {
        let mut i = 0;
        while let Some(p) = low[i..].find(key) {
            let start = i + p + key.len();
            let rest = css[start..]
                .trim_start()
                .trim_start_matches(['\'', '"', '('])
                .trim_start_matches("url(")
                .trim_start_matches(['\'', '"']);
            let u: String = rest.chars().take_while(|c| !matches!(c, '\'' | '"' | ')' | ';' | ' ' | '\n')).collect();
            if let Some(x) = external_url(&u, self_hosts) {
                out.push(x);
            }
            i = start;
        }
    }
    out
}

pub fn check_target(rep: &mut Report, host: &str) {
    // §4.1: 백엔드는 루프백(또는 사설 격리망)에만 묶여야 한다. 공인 주소에 열려 있으면 서비스와 IP가 연결된다.
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => rep.add(Level::Pass, "MHS-4.1", format!("backend {host} is loopback")),
        Ok(_) => rep.add(
            Level::Warn,
            "MHS-4.1",
            format!("backend {host} is not loopback — make sure it is not reachable from the internet"),
        ),
        Err(_) if host == "localhost" => rep.add(Level::Pass, "MHS-4.1", "backend is localhost"),
        Err(_) => rep.add(Level::Warn, "MHS-4.1", format!("backend {host} is a host name — prefer 127.0.0.1/::1")),
    }
}

/// §3: 다중 입구 엔드포인트의 .well-known 기술자
pub fn check_well_known(rep: &mut Report, domain: &str, doc: &[u8]) {
    let v: serde_json::Value = match serde_json::from_slice(doc) {
        Ok(v) => v,
        Err(e) => return rep.add(Level::Fail, "MHS-3.1", format!("well-known is not JSON: {e}")),
    };
    let d = match EndpointDescriptor::from_json(&v) {
        Ok(d) => d,
        Err(e) => return rep.add(Level::Fail, "MHS-3.1", format!("well-known is not an endpoint descriptor: {e}")),
    };
    if d.domain != domain.to_lowercase().trim_end_matches('.') {
        rep.add(Level::Fail, "MHS-3.2", format!("descriptor is for '{}', not '{domain}'", d.domain));
    } else {
        rep.add(Level::Pass, "MHS-3.2", "descriptor domain matches");
    }
    if d.verify() {
        rep.add(Level::Pass, "MHS-3.3", "descriptor signature valid");
    } else {
        rep.add(Level::Fail, "MHS-3.3", "descriptor signature INVALID");
    }
    if d.ports.len() < 3 {
        rep.add(
            Level::Warn,
            "MHS-3.4",
            format!(
                "{} entry port(s); at least 3 are recommended so no exit carries more than one fragment",
                d.ports.len()
            ),
        );
    } else {
        rep.add(Level::Pass, "MHS-3.4", format!("{} entry ports", d.ports.len()));
    }
    let age = unix_now().saturating_sub(d.published);
    if age > 7 * 86400 {
        rep.add(
            Level::Warn,
            "MHS-3.5",
            format!("descriptor published {} days ago; republish at least weekly", age / 86400),
        );
    } else {
        rep.add(Level::Pass, "MHS-3.5", "descriptor is fresh");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn resp(ct: &str, body: &str, extra: &[(&str, &str)]) -> HttpResp {
        let mut headers = vec![("Content-Type".to_string(), ct.to_string())];
        headers.extend(extra.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())));
        HttpResp { status: 200, headers, body: body.as_bytes().to_vec() }
    }

    #[test]
    fn detects_third_party_and_scripts() {
        let hosts = vec!["abc.mosaic".to_string()];
        let mut rep = Report::default();
        check_page(
            &mut rep,
            "/",
            &resp(
                "text/html",
                r#"<link rel=stylesheet href="https://cdn.example/a.css"><img src="https://tracker.example/p.gif"><style>b{background:url(//fonts.example/x)}</style><script src="/a.js"></script><a href="https://elsewhere.example/">ok</a>"#,
                &[("X-Powered-By", "PHP/8.1")],
            ),
            &hosts,
        );
        let fails: Vec<&Finding> = rep.findings.iter().filter(|f| f.level == Level::Fail).collect();
        assert_eq!(fails.len(), 1);
        assert!(fails[0].msg.contains("tracker.example") && fails[0].msg.contains("fonts.example"));
        assert!(!fails[0].msg.contains("elsewhere.example"), "navigation links are allowed");
        assert!(rep.findings.iter().any(|f| f.rule == "MHS-5.2" && f.level == Level::Warn));
        assert!(rep.findings.iter().any(|f| f.rule == "MHS-6.1"));
    }

    #[test]
    fn clean_page_passes() {
        let hosts = vec!["abc.mosaic".to_string()];
        let mut rep = Report::default();
        check_page(
            &mut rep,
            "/",
            &resp(
                "text/html",
                r#"<link rel=stylesheet href="/s.css"><img src="http://abc.mosaic/i.png"><a href="/x">x</a>"#,
                &[],
            ),
            &hosts,
        );
        assert_eq!(rep.worst(), Level::Pass);
        let mut rep = Report::default();
        check_page(
            &mut rep,
            "/",
            &HttpResp {
                status: 302,
                headers: vec![("Location".into(), "https://other.example/".into())],
                body: vec![],
            },
            &hosts,
        );
        assert_eq!(rep.worst(), Level::Fail);
    }
}
