//! 권한 서버 쪽 Sybil 저항: 노드 기록(처음 본 시각, 가동률, ASN), 주소 → ASN 데이터, 상태 파일.
//!
//! 권한 서버는 등록과 주기적 도달성 확인으로 노드를 관찰하고, 그 결과를 합의 문서의 `nodeinfo`에 서명해 싣는다.
//! 클라이언트는 여러 권한 서버의 보고를 보수적으로 합쳐(`mosaic_core::directory::build_consensus`) 오래되고 꾸준한
//! 노드를 우선 쓰고, 같은 ASN의 노드를 한 독립 그룹으로 본다.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use mosaic_core::directory::NodeInfo;
use serde_json::{json, Value};

use crate::NetError;

/// 가동률 지수 이동 평균의 가중치 (확인 한 번의 몫). 10분 간격이면 약 8시간의 기억.
pub const UPTIME_ALPHA: f64 = 0.02;
/// 연속 실패가 이만큼이면 다음 주기 목록에서 뺀다
pub const MAX_PROBE_FAILS: u32 = 3;

/// 권한 서버가 노드 신원마다 기억하는 것
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NodeRecord {
    pub first_seen: u64,
    /// 0.0 ~ 1.0
    pub uptime: f64,
    /// 연속 도달성 확인 실패 수
    pub fails: u32,
    pub asn: u32,
}

impl NodeRecord {
    pub fn new(now: u64, asn: u32) -> Self {
        Self { first_seen: now, uptime: 1.0, fails: 0, asn }
    }

    pub fn probe(&mut self, ok: bool) {
        self.uptime = self.uptime * (1.0 - UPTIME_ALPHA) + if ok { UPTIME_ALPHA } else { 0.0 };
        self.fails = if ok { 0 } else { self.fails.saturating_add(1) };
    }

    pub fn alive(&self) -> bool {
        self.fails < MAX_PROBE_FAILS
    }

    pub fn info(&self) -> NodeInfo {
        NodeInfo { first_seen: self.first_seen, uptime_ppm: (self.uptime.clamp(0.0, 1.0) * 1e6) as u32, asn: self.asn }
    }
}

/// 새 신원 등록 속도 제한 (최근 1시간)
#[derive(Default)]
pub struct JoinLimiter {
    joins: VecDeque<u64>,
}

impl JoinLimiter {
    /// 지금 새 신원 하나를 받을 여유가 있는가 (기록하지 않는다). 비싼 도달성 확인 전에 미리 거른다.
    pub fn has_room(&mut self, now: u64, max: usize) -> bool {
        while self.joins.front().is_some_and(|t| now.saturating_sub(*t) >= 3600) {
            self.joins.pop_front();
        }
        max == 0 || self.joins.len() < max
    }

    /// 새 신원 하나를 받아도 되는가 (받으면 기록한다). max = 0이면 무제한.
    pub fn admit(&mut self, now: u64, max: usize) -> bool {
        while self.joins.front().is_some_and(|t| now.saturating_sub(*t) >= 3600) {
            self.joins.pop_front();
        }
        if max != 0 && self.joins.len() >= max {
            return false;
        }
        self.joins.push_back(now);
        true
    }
}

/// 주소 범위 → ASN. iptoasn.com의 `ip2asn-combined.tsv` 형식 (시작\t끝\tASN\t…)을 읽는다.
#[derive(Default)]
pub struct AsnDb {
    ranges: Vec<(u128, u128, u32)>,
}

impl std::fmt::Debug for AsnDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AsnDb({} ranges)", self.ranges.len())
    }
}

fn key(ip: IpAddr) -> u128 {
    match ip {
        // IPv4는 IPv4 매핑 IPv6 공간에 둔다
        IpAddr::V4(v) => u128::from(v.to_ipv6_mapped()),
        IpAddr::V6(v) => u128::from(v),
    }
}

impl AsnDb {
    pub fn parse(text: &str) -> Self {
        let mut ranges: Vec<(u128, u128, u32)> = text
            .lines()
            .filter_map(|l| {
                let mut f = l.split(['\t', ',']);
                let a: IpAddr = f.next()?.trim().parse().ok()?;
                let b: IpAddr = f.next()?.trim().parse().ok()?;
                let asn: u32 = f.next()?.trim().trim_start_matches("AS").parse().ok()?;
                (asn != 0 && a.is_ipv4() == b.is_ipv4()).then(|| (key(a), key(b), asn))
            })
            .collect();
        ranges.sort_unstable();
        Self { ranges }
    }

    pub fn load(path: &Path) -> Result<Self, NetError> {
        let db = Self::parse(&std::fs::read_to_string(path)?);
        if db.ranges.is_empty() {
            return Err(NetError::Other(format!("{}: no ASN ranges found", path.display())));
        }
        Ok(db)
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// 주소의 ASN. 모르면 0.
    pub fn lookup(&self, ip: IpAddr) -> u32 {
        let k = key(ip);
        let i = self.ranges.partition_point(|r| r.0 <= k);
        if i == 0 {
            return 0;
        }
        let (a, b, asn) = self.ranges[i - 1];
        if a <= k && k <= b {
            asn
        } else {
            0
        }
    }
}

/// 권한 서버 상태 파일: 노드 기록. 다시 시작해도 노드의 나이가 0으로 돌아가지 않게.
pub struct StateFile {
    pub path: PathBuf,
}

impl StateFile {
    pub fn load(&self) -> HashMap<[u8; 16], NodeRecord> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return HashMap::new() };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            tracing::warn!("authority state {} is unreadable; starting with no node history", self.path.display());
            return HashMap::new();
        };
        let mut out = HashMap::new();
        if let Some(Value::Object(m)) = v.get("nodes") {
            for (k, r) in m {
                let Some(id) = hex::decode(k).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else { continue };
                let g = |f: &str| r.get(f).and_then(Value::as_u64).unwrap_or(0);
                out.insert(
                    id,
                    NodeRecord {
                        first_seen: g("first_seen"),
                        uptime: r.get("uptime").and_then(Value::as_f64).unwrap_or(0.0).clamp(0.0, 1.0),
                        fails: u32::try_from(g("fails")).unwrap_or(u32::MAX),
                        asn: u32::try_from(g("asn")).unwrap_or(0),
                    },
                );
            }
        }
        out
    }

    /// 임시 파일에 쓰고 이름을 바꾼다 (쓰는 도중에 멈춰도 옛 파일이 남는다)
    pub fn save(&self, records: &HashMap<[u8; 16], NodeRecord>) -> Result<(), NetError> {
        let mut m = serde_json::Map::new();
        for (id, r) in records {
            m.insert(
                hex::encode(id),
                json!({"first_seen": r.first_seen, "uptime": r.uptime, "fails": r.fails, "asn": r.asn}),
            );
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, json!({"version": 1, "nodes": m}).to_string())?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_lookup() {
        let db = AsnDb::parse(
            "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n\
             8.8.9.0\t8.8.9.255\t0\tNone\tNot routed\n2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64500\tZZ\tDOC\n",
        );
        assert_eq!(db.len(), 3, "unrouted ranges (ASN 0) are skipped");
        assert_eq!(db.lookup("1.0.0.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))), 13335);
        assert_eq!(db.lookup("8.8.8.8".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))), 15169);
        assert_eq!(db.lookup("8.8.9.1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))), 0);
        assert_eq!(db.lookup("9.9.9.9".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))), 0);
        assert_eq!(db.lookup("2001:db8::1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))), 64500);
    }

    #[test]
    fn records_decay_and_drop_out() {
        let mut r = NodeRecord::new(100, 1);
        for _ in 0..MAX_PROBE_FAILS - 1 {
            r.probe(false);
        }
        assert!(r.alive());
        r.probe(false);
        assert!(!r.alive(), "three failed probes in a row");
        r.probe(true);
        assert!(r.alive() && r.uptime < 1.0);
        let mut j = JoinLimiter::default();
        assert!(j.admit(0, 2) && j.admit(1, 2) && !j.admit(2, 2));
        assert!(j.admit(3601, 2), "the window slides");
    }

    #[test]
    fn state_roundtrip() {
        let path = std::env::temp_dir().join(format!("mosaic-auth-state-{}.json", std::process::id()));
        let f = StateFile { path: path.clone() };
        let mut m = HashMap::new();
        m.insert([7u8; 16], NodeRecord { first_seen: 42, uptime: 0.5, fails: 1, asn: 64500 });
        assert!(f.save(&m).is_ok());
        assert_eq!(f.load(), m);
        let _ = std::fs::remove_file(path);
    }
}
