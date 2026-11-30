//! MOSAIC network layer (Rust): nodes, directory authority, client, SOCKS5, .mosaic services, multi-entry endpoints.
//! Python 노드·클라이언트·권한 서버와 같은 망에서 섞여 동작한다 (`tests/test_rust_mixed_network.py`).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

use std::sync::atomic::{AtomicU64, Ordering};

pub mod client;
pub mod directory_net;
pub mod e2e_rx;
pub mod endpoint;
pub mod exit;
#[cfg(feature = "test-hooks")]
pub mod hooks;
pub mod link;
pub mod node;
pub mod service;
pub mod socks;
pub mod testnet;

static EPOCH_LEN: AtomicU64 = AtomicU64::new(mosaic_core::directory::DEFAULT_EPOCH_LEN);

/// Sphinx 키 로테이션 주기(초). 테스트에서 줄일 수 있다 (환경변수 MOSAIC_EPOCH_LEN).
pub fn epoch_len() -> u64 {
    EPOCH_LEN.load(Ordering::Relaxed).max(1)
}

pub fn set_epoch_len(v: u64) {
    EPOCH_LEN.store(v.max(1), Ordering::Relaxed);
}

static CONSENSUS_PERIOD: AtomicU64 = AtomicU64::new(0);

/// 합의 주기(초). 권한 서버 문서는 주기마다 고정된다 (주기 시작 전에 등록된 기술자만). 기본 300초,
/// 환경변수 MOSAIC_CONSENSUS_PERIOD. epoch 키 로테이션이 epoch의 1/4 안에 퍼지도록 epoch_len/8을 넘지 않는다.
pub fn consensus_period() -> u64 {
    let mut p = CONSENSUS_PERIOD.load(Ordering::Relaxed);
    if p == 0 {
        p = std::env::var("MOSAIC_CONSENSUS_PERIOD").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    }
    p.min(epoch_len() / 8).max(1)
}

pub fn set_consensus_period(v: u64) {
    CONSENSUS_PERIOD.store(v.max(1), Ordering::Relaxed);
}

/// 지금 주기의 시작 시각
pub fn period_start() -> u64 {
    let p = consensus_period();
    mosaic_core::directory::unix_now() / p * p
}

pub fn current_epoch() -> u64 {
    mosaic_core::directory::unix_now() / epoch_len()
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("core: {0}")]
    Core(#[from] mosaic_core::Error),
    #[error("protocol: {0}")]
    Proto(&'static str),
    #[error("timeout")]
    Timeout,
    #[error("{0}")]
    Other(String),
}
