//! MOSAIC 모바일 브리지.
//!
//! Android 앱 안에서 데스크톱 `mosaic client`와 같은 스택(믹스넷 클라이언트 + 로컬 SOCKS5 + JS 없는 브라우저 서버)을
//! 돌린다. 코어 크레이트는 고치지 않고 공개 API만 쓴다. 앱은 JNI로 `start` / `stop` / `status` 세 가지만 부른다.
//!
//! 끄기(`stop`)는 이 세션 전용 tokio 런타임을 통째로 내린다. 클라이언트의 모든 작업(커버 트래픽 포함)과 소켓이
//! 함께 사라지므로, 모바일 데이터를 쓰지 않을 때는 확실히 아무것도 보내지 않는다.
#![deny(clippy::unwrap_used)]

mod jni_api;
pub mod session;

/// 공개 테스트넷 내장 목록. CLI와 같은 파일을 그대로 쓴다 (목록이 한 곳에만 있도록).
#[path = "../../mosaic-cli/src/network.rs"]
#[allow(dead_code)]
mod network;
