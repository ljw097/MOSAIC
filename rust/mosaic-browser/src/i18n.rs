//! 브라우저 서버가 그리는 페이지의 문자열. 표는 `mosaic/browser/i18n.py`에서 생성한다 (gen_i18n.py).

#[path = "i18n_table.rs"]
mod table;

pub const LANGS: &[&str] = &["en", "ko"];

pub fn tr(lang: &str, key: &str) -> &'static str {
    let tab = if lang == "ko" { table::KO } else { table::EN };
    tab.iter().chain(table::EN.iter()).find(|(k, _)| *k == key).map_or("", |(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete() {
        for (k, _) in table::EN {
            assert!(table::KO.iter().any(|(kk, _)| kk == k), "ko missing {k}");
        }
        assert_eq!(tr("en", "bar.go"), "Go");
        assert_eq!(tr("ko", "bar.go"), "이동");
    }
}
