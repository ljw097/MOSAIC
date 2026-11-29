//! 설정 파일 (`--config FILE`, TOML).
//!
//! 설정 파일의 키는 명령행 플래그 이름과 같다 (`public-host`와 `public_host` 모두 허용). 파일의 값은 하위 명령 바로
//! 뒤에 플래그로 끼워 넣고, 명령행에 직접 준 플래그가 그보다 뒤에 오므로 **명령행이 이긴다**(clap의 args_override_self).
//! 여러 번 줄 수 있는 플래그(`authority`, `backend` 등)는 TOML 배열로 쓴다.
//!
//! ```toml
//! # /etc/mosaic/node.toml
//! role = "mix"
//! key = "/var/lib/mosaic/node.key"
//! listen = "0.0.0.0:7100"
//! public-host = "m1.example.org"
//! authority = ["dir1.example.org:7000:<pk1>", "dir2.example.org:7000:<pk2>", "dir3.example.org:7000:<pk3>"]
//! threshold = 2
//! metrics = "127.0.0.1:9101"
//! ```
//!
//! 한 파일에 여러 역할을 담고 싶으면 `[node]`, `[client]`처럼 하위 명령 이름의 표를 쓴다. 표가 있으면 그 표를,
//! 없으면 최상위 키를 쓴다.

use std::ffi::OsString;

/// 값을 받지 않는 전역 플래그 (하위 명령을 찾을 때 건너뛴다)
const GLOBAL_SWITCHES: &[&str] = &["-v", "--verbose", "-q", "--quiet"];
/// 값을 하나 받는 전역 플래그
const GLOBAL_VALUED: &[&str] = &["--log-format", "--config"];

/// argv에서 `--config FILE`을 찾아 설정 값을 하위 명령 뒤에 끼워 넣는다. 설정 파일이 없으면 그대로 돌려준다.
pub fn expand(args: Vec<OsString>) -> Result<Vec<OsString>, String> {
    let strs: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut path = None;
    for (i, a) in strs.iter().enumerate() {
        if a == "--config" {
            path = strs.get(i + 1).cloned();
        } else if let Some(p) = a.strip_prefix("--config=") {
            path = Some(p.to_string());
        }
    }
    let Some(path) = path else { return Ok(args) };
    // 하위 명령 위치: 프로그램 이름 뒤에서 전역 플래그를 건너뛴 첫 인자
    let mut i = 1;
    while i < strs.len() {
        let a = strs[i].as_str();
        if GLOBAL_SWITCHES.contains(&a) || GLOBAL_VALUED.iter().any(|g| a.starts_with(&format!("{g}="))) {
            i += 1;
        } else if GLOBAL_VALUED.contains(&a) {
            i += 2;
        } else {
            break;
        }
    }
    let Some(sub) = strs.get(i).cloned() else { return Ok(args) };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("config {path}: {e}"))?;
    let extra = to_args(&text, &sub).map_err(|e| format!("config {path}: {e}"))?;
    let mut out = args[..=i].to_vec();
    out.extend(extra.into_iter().map(OsString::from));
    out.extend(args[i + 1..].iter().cloned());
    Ok(out)
}

/// TOML 문서 → 플래그 목록
pub fn to_args(text: &str, sub: &str) -> Result<Vec<String>, String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let table = match doc.get(sub) {
        Some(toml::Value::Table(t)) => t.clone(),
        _ => doc.into_iter().filter(|(_, v)| !v.is_table()).collect(),
    };
    let mut out = vec![];
    for (k, v) in table {
        let flag = format!("--{}", k.replace('_', "-"));
        push(&mut out, &flag, &v)?;
    }
    Ok(out)
}

fn push(out: &mut Vec<String>, flag: &str, v: &toml::Value) -> Result<(), String> {
    match v {
        toml::Value::String(s) => out.extend([flag.to_string(), s.clone()]),
        toml::Value::Integer(n) => out.extend([flag.to_string(), n.to_string()]),
        toml::Value::Float(f) => out.extend([flag.to_string(), f.to_string()]),
        toml::Value::Boolean(true) => out.push(flag.to_string()),
        toml::Value::Boolean(false) => {}
        toml::Value::Array(items) => {
            for it in items {
                push(out, flag, it)?;
            }
        }
        _ => return Err(format!("{flag}: unsupported value type")),
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn flat_and_table() {
        let t = "role = \"mix\"\npublic_host = \"m1\"\nauthority = [\"a:1:aa\", \"b:2:bb\"]\nthreshold = 2\nallow-private = true\nno-browser = false\n";
        let a = to_args(t, "node").unwrap();
        assert_eq!(
            a,
            [
                "--role",
                "mix",
                "--public-host",
                "m1",
                "--authority",
                "a:1:aa",
                "--authority",
                "b:2:bb",
                "--threshold",
                "2",
                "--allow-private"
            ]
        );
        let t2 = "[node]\nrole = \"gateway\"\n[client]\nprofile = \"paranoid\"\n";
        assert_eq!(to_args(t2, "client").unwrap(), ["--profile", "paranoid"]);
        assert_eq!(to_args(t2, "node").unwrap(), ["--role", "gateway"]);
    }

    #[test]
    fn expand_inserts_after_subcommand() {
        let dir = std::env::temp_dir().join(format!("mosaic-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("c.toml");
        std::fs::write(&f, "profile = \"balanced\"\nsocks = 9150\n").unwrap();
        let args: Vec<OsString> = ["mosaic", "-v", "--config", f.to_str().unwrap(), "client", "--socks", "9999"]
            .iter()
            .map(OsString::from)
            .collect();
        let out: Vec<String> = expand(args).unwrap().iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(&out[4..], ["client", "--profile", "balanced", "--socks", "9150", "--socks", "9999"]);
    }
}
