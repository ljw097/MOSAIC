//! 사이트(eTLD+1) 판정: 컴파일 시 내장된 Mozilla Public Suffix List (`psl` 크레이트).
//! 실행 중에 목록을 받지 않는다 (받는 행위 자체가 누출이다). `mosaic/browser/psl.py`와 같은 의미.

use std::net::IpAddr;

/// 소문자, 끝 점 제거, 대괄호 제거, IDNA → ASCII. 해석할 수 없는 이름은 소문자 그대로.
pub fn normalize(host: &str) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase();
    if h.is_empty() || h.is_ascii() {
        return h;
    }
    match url::Host::parse(&h) {
        Ok(url::Host::Domain(d)) => d,
        _ => h,
    }
}

pub fn is_ip(host: &str) -> bool {
    normalize(host).parse::<IpAddr>().is_ok()
}

/// co.nz, com, github.io처럼 누구나 그 아래에 사이트를 만들 수 있는 접미사인가. 한 단어 이름도 포함.
pub fn is_public_suffix(domain: &str) -> bool {
    let d = normalize(domain);
    if d.is_empty() || !d.contains('.') {
        return true;
    }
    psl::suffix_str(&d) == Some(d.as_str())
}

/// 등록 가능한 도메인(eTLD+1). IP 주소와 공개 접미사 자체는 그대로 하나의 사이트로 본다.
pub fn site_of(host: &str) -> String {
    let h = normalize(host);
    if h.is_empty() || is_ip(&h) {
        return h;
    }
    psl::domain_str(&h).map(str::to_string).unwrap_or(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites() {
        assert_eq!(site_of("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("attacker.co.nz"), "attacker.co.nz");
        assert_ne!(site_of("attacker.co.nz"), site_of("victim.co.nz"));
        assert_eq!(site_of("x.github.io"), "x.github.io");
        assert_eq!(site_of("WWW.Example.COM."), "example.com");
        assert_eq!(site_of("127.0.0.1"), "127.0.0.1");
        assert_eq!(site_of("[::1]"), "::1");
        assert_eq!(site_of("abc.mosaic"), "abc.mosaic");
        assert!(is_public_suffix("co.nz"));
        assert!(is_public_suffix("com"));
        assert!(is_public_suffix("github.io"));
        assert!(!is_public_suffix("example.com"));
        assert_eq!(site_of("bücher.example"), "xn--bcher-kva.example");
    }
}
