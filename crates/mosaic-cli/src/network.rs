//! 바이너리에 내장한 공개 테스트넷 부트스트랩 목록.
//!
//! `--authority`를 하나도 주지 않으면 클라이언트·서비스·노드는 이 목록의 권한 서버에 붙는다 (`--network testnet`,
//! 기본값). `--authority`를 주면 이 목록은 통째로 무시한다 (섞지 않는다). `--network none`은 예전처럼 `--authority`를
//! 요구한다. 신뢰의 근거는 호스트 이름이 아니라 공개키다. 같은 목록을 `docs/*/testnet.md`와 릴리스 노트에도 싣는다.
//!
//! 테스트넷 권한 서버 키는 나중의 운영망에 다시 쓰지 않는다. 프로토콜에 망 이름이 없으므로, 키가 다르다는 것만으로
//! 두 망이 갈린다.

use std::time::{SystemTime, UNIX_EPOCH};

/// `--network` 선택지
pub const NETWORKS: [&str; 2] = ["testnet", "none"];

pub struct Network {
    pub name: &'static str,
    /// host:port:pubkey-hex
    pub authorities: &'static [&'static str],
    /// 이 목록에 쓰는 기본 임계값. 1이면 어느 권한 서버 하나의 서명된 목록으로 충분하다 (한 대가 멈춰도 동작,
    /// 대신 한 대만 뚫려도 가짜 노드가 들어간다).
    pub threshold: usize,
    /// 이 목록을 새 릴리스로 갈아야 하는 시각 (Unix 초). 지나면 경고만 하고 계속 동작한다. 0 = 없음
    pub valid_until: u64,
}

/// 공개 테스트넷: 권한 서버 2대, 임계값 1 (docs/*/testnet.md). 목록이 비어 있으면 `--network testnet`은 안내와 함께
/// 실패한다. 릴리스마다 `valid_until`을 릴리스 날짜 + 90일로 옮긴다.
pub const TESTNET: Network = Network {
    name: "testnet",
    authorities: &[
        "161.33.152.28:7000:072b2c24d2266d3ea6a3918eb62229b45622526dc69af594611c0fce84487721",
        "151.145.68.95:7000:24c7f70a270200309e948eba5dae98cfa8973d321a3ceb6b97988b13954f8c8b",
    ],
    threshold: 1,
    valid_until: 1_803_859_200, // 2027-03-01 00:00 UTC
};

/// 테스트넷 표시 문구 (시작 배너)
pub const TESTNET_NOTICE: &str = "public testnet · unaudited · no anonymity guarantee";

impl Network {
    pub fn published(&self) -> bool {
        !self.authorities.is_empty()
    }

    pub fn specs(&self) -> Vec<String> {
        self.authorities.iter().map(|s| (*s).to_string()).collect()
    }

    /// 내장 목록이 만료됐는가 (지금 시각 기준)
    pub fn expired(&self) -> bool {
        self.expired_at(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
    }

    fn expired_at(&self, now: u64) -> bool {
        self.valid_until != 0 && now > self.valid_until
    }
}

/// 권한 서버 목록이 비었을 때의 안내
pub fn unpublished_hint() -> String {
    "this build has no public testnet authorities yet. Pass your network's authorities with --authority host:port:key \
     (or set them in your config file, see `mosaic init client`)"
        .into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use mosaic_net::directory_net::AuthoritySpec;

    /// 내장 목록은 언제나 파싱되고, 임계값은 1 이상이며 목록 길이를 넘지 않는다
    #[test]
    fn embedded_testnet_list_is_valid() {
        for s in TESTNET.authorities {
            AuthoritySpec::parse(s).unwrap();
        }
        if TESTNET.published() {
            let n = TESTNET.authorities.len();
            assert!(TESTNET.threshold >= 1 && TESTNET.threshold <= n);
        }
    }

    #[test]
    fn expiry() {
        let n = Network { name: "x", authorities: &[], threshold: 1, valid_until: 100 };
        assert!(!n.expired_at(100));
        assert!(n.expired_at(101));
        let never = Network { valid_until: 0, ..n };
        assert!(!never.expired_at(u64::MAX));
    }
}
