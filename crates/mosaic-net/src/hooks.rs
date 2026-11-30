//! 테스트 전용 주입 지점 (cargo 기능 `test-hooks`). 운영 빌드에는 이 모듈도, 호출 경로도 없다.
//!
//! 통합 테스트가 공격자나 장애를 흉내 내는 데 쓴다: 장악된 믹스(패킷 녹화·블랙홀), 장악된 게이트웨이(우편함 엿보기),
//! 장악된 출구(엔드포인트 조각 수집·블랙홀), 그리고 클라이언트가 조각마다 고른 경로 기록.

use std::sync::Mutex;

/// 패킷(또는 조각)을 보고 계속 처리할지 정한다. `false`면 버린다.
pub type Filter = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;
/// 바이트를 엿보기만 한다.
pub type Spy = Box<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Default)]
pub struct NodeHooks {
    /// 노드가 받은 Sphinx 패킷 (복호 전)
    pub on_packet: Mutex<Option<Filter>>,
    /// 게이트웨이가 우편함에 넣는 본문 (`surb_id(8) ‖ payload`)
    pub on_mailbox: Mutex<Option<Spy>>,
}

#[derive(Default)]
pub struct ExitHooks {
    /// 출구가 엔드포인트 입구로 넘기려는 조각
    pub on_endpoint_fragment: Mutex<Option<Filter>>,
}

/// 조각 하나의 경로: [게이트웨이, L1, L2, L3, 마지막 노드(출구 또는 intro 게이트웨이)]
pub type PathIds = Vec<[u8; 16]>;

#[derive(Default)]
pub struct ClientHooks {
    /// 메시지마다, 조각마다의 경로
    pub path_log: Mutex<Vec<Vec<PathIds>>>,
}

pub(crate) fn filter(slot: &Mutex<Option<Filter>>, data: &[u8]) -> bool {
    slot.lock().map(|g| g.as_ref().is_none_or(|f| f(data))).unwrap_or(true)
}

pub(crate) fn spy(slot: &Mutex<Option<Spy>>, data: &[u8]) {
    if let Ok(g) = slot.lock() {
        if let Some(f) = g.as_ref() {
            f(data);
        }
    }
}
