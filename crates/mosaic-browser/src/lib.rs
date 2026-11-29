//! MOSAIC 브라우저 서버 (Rust). 렌더링은 사용자의 브라우저가, 네트워크·정책은 MOSAIC이 맡는다.
//! `mosaic/browser/`와 같은 셸(정적 파일)을 그대로 쓰고, 같은 경로·API를 제공한다.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod psl;
pub mod sanitizer;
pub mod fetcher;
pub mod i18n;
pub mod server;
