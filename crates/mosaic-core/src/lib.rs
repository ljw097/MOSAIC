//! MOSAIC protocol core (Rust).
//!
//! 바이트 형식은 독립된 (예전 Python) 참조 구현이 만든 벡터와 같아야 한다 (`tests/reference_vectors.rs`).
//! 메모리 안전성: `unsafe`를 쓰지 않는다. 비밀값은 `zeroize`로 지운다. 모든 파서는 길이를 먼저 검사하고
//! 패닉 대신 `Error`를 돌려준다 (퍼즈 테스트로 확인).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod cells;
pub mod crypto;
pub mod directory;
pub mod e2e;
pub mod json;
pub mod sphinx;
pub mod split;
pub mod wire;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("crypto: {0}")]
    Crypto(&'static str),
    #[error("sphinx: {0}")]
    Sphinx(&'static str),
    #[error("split: {0}")]
    Split(&'static str),
    #[error("e2e: {0}")]
    E2e(&'static str),
    #[error("e2e: message arrived before ratchet")]
    E2ePending,
    #[error("format: {0}")]
    Format(&'static str),
    #[error("directory: {0}")]
    Directory(String),
}

pub type Result<T> = core::result::Result<T, Error>;
