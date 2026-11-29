//! 정규 JSON: Python `json.dumps(obj, sort_keys=True, separators=(",", ":"))`(ensure_ascii=True)와 바이트 단위로 같다.
//! 기술자·합의 문서의 서명이 이 표현 위에서 계산되므로 두 구현이 정확히 일치해야 한다.

use serde_json::Value;

pub fn canonical(v: &Value) -> Vec<u8> {
    let mut out = String::new();
    write(v, &mut out);
    out.into_bytes()
}

fn write(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort(); // UTF-8 바이트 순서 = 코드 포인트 순서 = Python 문자열 정렬
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                if let Some(x) = m.get(*k) {
                    write(x, out);
                }
            }
            out.push('}');
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut buf = [0u16; 2];
                for u in ch.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python() {
        // python3 -c 'import json;print(json.dumps({"b":[1,True,None],"a":"é\"\\\n\x7f😀"},sort_keys=True,separators=(",",":")))'
        let v: Value = serde_json::from_str(r#"{"b":[1,true,null],"a":"é\"\\\n\u007f😀"}"#).unwrap();
        let expected = "{\"a\":\"\\u00e9\\\"\\\\\\n\\u007f\\ud83d\\ude00\",\"b\":[1,true,null]}";
        assert_eq!(String::from_utf8(canonical(&v)).unwrap(), expected);
    }
}
