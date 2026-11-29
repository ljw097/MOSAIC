//! 브라우저 서버가 그리는 페이지의 문자열. 원본은 `i18n/*.json` (Python 참조 구현도 같은 파일을 읽는다).
//! 새 언어를 더하려면 JSON 파일 하나를 추가하고 아래 `TABLES`에 한 줄을 넣는다.

use std::collections::HashMap;
use std::sync::LazyLock;

const TABLES: &[(&str, &str)] = &[
    ("en", include_str!("../i18n/en.json")),
    ("ko", include_str!("../i18n/ko.json")),
];

/// 지원 언어 코드 (CLI 선택지용, TABLES와 같은 순서)
pub const LANG_CODES: &[&str] = &["en", "ko"];

/// 지원 언어 (첫 번째가 기본)
pub static LANGS: LazyLock<Vec<&'static str>> = LazyLock::new(|| TABLES.iter().map(|(l, _)| *l).collect());

static STRINGS: LazyLock<HashMap<&'static str, HashMap<String, String>>> = LazyLock::new(|| {
    TABLES.iter().map(|(l, j)| (*l, serde_json::from_str(j).unwrap_or_default())).collect()
});

pub fn tr(lang: &str, key: &str) -> String {
    let get = |l: &str| STRINGS.get(l).and_then(|t| t.get(key)).cloned();
    get(lang).or_else(|| get("en")).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_and_parsable() {
        let en = &STRINGS["en"];
        assert!(en.len() > 40, "en.json failed to parse");
        for l in LANGS.iter() {
            for k in en.keys() {
                assert!(STRINGS[l].contains_key(k), "{l} missing {k}");
            }
        }
        assert_eq!(tr("en", "bar.go"), "Go");
        assert_eq!(tr("ko", "bar.go"), "이동");
        assert_eq!(tr("xx", "bar.go"), "Go");
        assert_eq!(LANG_CODES, LANGS.as_slice());
    }
}
