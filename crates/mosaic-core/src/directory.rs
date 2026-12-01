//! 디렉터리: 노드·서비스·엔드포인트 기술자, 권한 서버 문서, 합의.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::crypto as C;
use crate::e2e::service_address;
use crate::json::canonical;
use crate::sphinx::BUNDLE_LEN;
use crate::Error;

pub const NUM_LAYERS: usize = 3;
pub const ROLES: [&str; 3] = ["gateway", "mix", "exit"];
pub const DESCRIPTOR_TTL: u64 = 3600;
pub const DEFAULT_EPOCH_LEN: u64 = 3600;

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn current_epoch(epoch_len: u64) -> u64 {
    unix_now() / epoch_len.max(1)
}

pub fn node_id_of(identity_pk: &[u8]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&C::h(&[b"node-id", identity_pk], 16));
    id
}

fn hexs(v: &Value, k: &str) -> Result<Vec<u8>, Error> {
    let s = v.get(k).and_then(Value::as_str).ok_or_else(|| Error::Directory(format!("missing {k}")))?;
    hex::decode(s).map_err(|_| Error::Directory(format!("bad hex {k}")))
}

fn int(v: &Value, k: &str) -> Result<i64, Error> {
    v.get(k).and_then(Value::as_i64).ok_or_else(|| Error::Directory(format!("missing int {k}")))
}

/// 공인 주소인가 (IANA 특수 목적 대역 제외). IPv4를 품은 IPv6 주소는 안의 IPv4로 판단한다.
pub fn is_global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // IPv4를 품은 주소는 그 IPv4로 판단한다: NAT64(64:ff9b::/96)·6to4(2002::/16)·IPv4 호환(::/96)으로
            // 사설·루프백 IPv4에 닿지 못하게
            let embedded = |a: u16, b: u16| std::net::Ipv4Addr::new((a >> 8) as u8, a as u8, (b >> 8) as u8, b as u8);
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                return is_global(&IpAddr::V4(embedded(s[6], s[7])));
            }
            if s[0] == 0x2002 {
                return is_global(&IpAddr::V4(embedded(s[1], s[2])));
            }
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || s[0..6] == [0, 0, 0, 0, 0, 0] // IPv4 호환(사용 중단)
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0 // 사이트 로컬(사용 중단)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1) // 지역용 NAT64 64:ff9b:1::/48
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0) // Teredo: 안쪽 IPv4가 가려져 있다
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || v.to_ipv4_mapped().is_some())
        }
    }
}

// ---------------------------------------------------------------- 노드 기술자
#[derive(Clone, Debug)]
pub struct Descriptor {
    pub node_id: [u8; 16],
    pub role: String,
    pub host: String,
    pub port: u16,
    pub identity_pk: Vec<u8>,
    pub sphinx_pk: Vec<u8>,
    pub link_pk: Vec<u8>,
    pub mlkem_pk: Vec<u8>,
    pub published: u64,
    pub exit_policy: Value,
    pub sig: Vec<u8>,
    pub layer: i32,
    pub sphinx_epochs: BTreeMap<u64, Vec<u8>>,
    pub family: String,
}

impl Descriptor {
    pub fn body(&self) -> Value {
        let mut b = json!({
            "node_id": hex::encode(self.node_id), "role": self.role, "host": self.host, "port": self.port,
            "identity_pk": hex::encode(&self.identity_pk), "sphinx_pk": hex::encode(&self.sphinx_pk),
            "link_pk": hex::encode(&self.link_pk), "mlkem_pk": hex::encode(&self.mlkem_pk),
            "published": self.published, "exit_policy": self.exit_policy,
        });
        if let Value::Object(m) = &mut b {
            if !self.family.is_empty() {
                m.insert("family".into(), Value::String(self.family.clone()));
            }
            if !self.sphinx_epochs.is_empty() {
                let e: Map<String, Value> =
                    self.sphinx_epochs.iter().map(|(k, v)| (k.to_string(), Value::String(hex::encode(v)))).collect();
                m.insert("sphinx_epochs".into(), Value::Object(e));
            }
        }
        b
    }

    pub fn to_json(&self) -> Value {
        let mut b = self.body();
        if let Value::Object(m) = &mut b {
            m.insert("sig".into(), Value::String(hex::encode(&self.sig)));
        }
        b
    }

    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let node_id: [u8; 16] = hexs(v, "node_id")?.try_into().map_err(|_| Error::Directory("node_id".into()))?;
        let mut sphinx_epochs = BTreeMap::new();
        if let Some(Value::Object(m)) = v.get("sphinx_epochs") {
            for (k, pk) in m {
                let e: u64 = k.parse().map_err(|_| Error::Directory("epoch".into()))?;
                let pk = pk
                    .as_str()
                    .and_then(|s| hex::decode(s).ok())
                    .ok_or_else(|| Error::Directory("epoch key".into()))?;
                sphinx_epochs.insert(e, pk);
            }
        }
        Ok(Self {
            node_id,
            role: v.get("role").and_then(Value::as_str).unwrap_or_default().to_string(),
            host: v.get("host").and_then(Value::as_str).unwrap_or_default().to_string(),
            port: u16::try_from(int(v, "port")?).map_err(|_| Error::Directory("port".into()))?,
            identity_pk: hexs(v, "identity_pk")?,
            sphinx_pk: hexs(v, "sphinx_pk")?,
            link_pk: hexs(v, "link_pk")?,
            mlkem_pk: hexs(v, "mlkem_pk")?,
            published: u64::try_from(int(v, "published")?).map_err(|_| Error::Directory("published".into()))?,
            exit_policy: v.get("exit_policy").cloned().unwrap_or_else(|| json!({})),
            sig: v.get("sig").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).unwrap_or_default(),
            layer: -1,
            sphinx_epochs,
            family: v.get("family").and_then(Value::as_str).unwrap_or_default().chars().take(64).collect(),
        })
    }

    pub fn sign(&mut self, identity_sk: &[u8; 32]) {
        let mut msg = b"MOSAIC-desc".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        self.sig = C::ed_sign(identity_sk, &msg).to_vec();
    }

    pub fn verify(&self) -> bool {
        if !ROLES.contains(&self.role.as_str()) || self.node_id != node_id_of(&self.identity_pk) {
            return false;
        }
        if self.host_ip().is_none() {
            return false; // 호스트 이름은 받지 않는다 (§9: 주소 기반 제한의 우회)
        }
        if self.sphinx_pk.len() != BUNDLE_LEN || self.link_pk.len() != 32 || self.mlkem_pk.len() != C::MLKEM_PK_LEN {
            return false;
        }
        if self.sphinx_epochs.len() > 4 || self.sphinx_epochs.values().any(|pk| pk.len() != BUNDLE_LEN) {
            return false;
        }
        let mut msg = b"MOSAIC-desc".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        C::ed_verify(&self.identity_pk, &self.sig, &msg)
    }

    pub fn digest(&self) -> String {
        hex::encode(C::h(&[&canonical(&self.to_json())], 32))
    }

    /// 패킷을 만들 시점의 epoch 키 묶음.
    pub fn sphinx_key(&self, epoch: u64) -> &[u8] {
        self.sphinx_epochs.get(&epoch).map_or(self.sphinx_pk.as_slice(), Vec::as_slice)
    }

    /// 기술자의 주소. IP 리터럴만 유효하다: 이름은 Sybil 제한(/24)과 독립 그룹(/16)을 우회하는 데 쓰일 수 있다.
    pub fn host_ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    /// 이 기술자가 속하는 독립 그룹 열쇠들: 서명된 운영자 패밀리(있으면)와 공인 IPv4 /16 · IPv6 /32.
    /// 열쇠 하나라도 같은 노드는 한 그룹이다 ([`Consensus::group`]이 연결 성분으로 묶는다). 패밀리는 그룹을 합칠 뿐
    /// 나눌 수는 없으므로, 자기 신고 패밀리로 같은 망의 노드를 따로 세게 만들 수 없다.
    pub fn group_keys(&self) -> Vec<String> {
        let mut keys = vec![];
        if !self.family.is_empty() {
            keys.push(format!("fam:{}", self.family));
        }
        if let Some(ip) = self.host_ip().filter(is_global) {
            keys.push(match ip {
                IpAddr::V4(v) => {
                    let o = v.octets();
                    format!("net:{}.{}.0.0/16", o[0], o[1])
                }
                IpAddr::V6(v) => {
                    let s = v.segments();
                    format!("net:{:x}:{:x}::/32", s[0], s[1])
                }
            });
        }
        keys
    }
}

/// 독립 그룹: 같은 패밀리 **또는** 같은 공인 /16(/32)을 공유하는 노드들의 연결 성분. 이름은 성분에서 가장 작은
/// node_id. 어느 열쇠도 없는 노드(사설 주소의 시험망)는 혼자 한 그룹이다.
pub fn independence_groups(
    nodes: &HashMap<[u8; 16], Descriptor>,
    info: &HashMap<[u8; 16], NodeInfo>,
) -> HashMap<[u8; 16], String> {
    let mut ids: Vec<[u8; 16]> = nodes.keys().copied().collect();
    ids.sort();
    let mut parent: Vec<usize> = (0..ids.len()).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let mut first: HashMap<String, usize> = HashMap::new();
    for (i, id) in ids.iter().enumerate() {
        let mut keys = nodes[id].group_keys();
        // 권한 서버들이 확인한 망 운영자(ASN): 같은 업체의 주소를 여러 대역에서 빌려도 한 그룹이다
        if let Some(asn) = info.get(id).map(|i| i.asn).filter(|a| *a != 0) {
            keys.push(format!("asn:{asn}"));
        }
        for k in keys {
            match first.get(&k) {
                Some(&j) => {
                    let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                    // 작은 인덱스(= 작은 node_id)를 대표로
                    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                    parent[hi] = lo;
                }
                None => {
                    first.insert(k, i);
                }
            }
        }
    }
    (0..ids.len()).map(|i| (ids[i], format!("grp:{}", hex::encode(ids[find(&mut parent, i)])))).collect()
}

// ---------------------------------------------------------------- 서비스 기술자
#[derive(Clone, Debug)]
pub struct ServiceDescriptor {
    pub address: String,
    pub identity_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    pub mlkem_pk: Vec<u8>,
    pub intros: Vec<([u8; 16], [u8; 16])>,
    pub published: u64,
    pub sig: Vec<u8>,
}

impl ServiceDescriptor {
    pub fn body(&self) -> Value {
        json!({
            "address": self.address, "identity_pk": hex::encode(&self.identity_pk),
            "x25519_pk": hex::encode(&self.x25519_pk), "mlkem_pk": hex::encode(&self.mlkem_pk),
            "intros": self.intros.iter().map(|(g, m)| json!([hex::encode(g), hex::encode(m)])).collect::<Vec<_>>(),
            "published": self.published,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut b = self.body();
        if let Value::Object(m) = &mut b {
            m.insert("sig".into(), Value::String(hex::encode(&self.sig)));
        }
        b
    }

    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let mut intros = Vec::new();
        for pair in v.get("intros").and_then(Value::as_array).ok_or_else(|| Error::Directory("intros".into()))? {
            let g = pair.get(0).and_then(Value::as_str).and_then(|s| hex::decode(s).ok());
            let m = pair.get(1).and_then(Value::as_str).and_then(|s| hex::decode(s).ok());
            let (Some(g), Some(m)) = (g, m) else { return Err(Error::Directory("intro".into())) };
            intros.push((
                g.try_into().map_err(|_| Error::Directory("intro gw".into()))?,
                m.try_into().map_err(|_| Error::Directory("intro mb".into()))?,
            ));
        }
        Ok(Self {
            address: v.get("address").and_then(Value::as_str).unwrap_or_default().to_string(),
            identity_pk: hexs(v, "identity_pk")?,
            x25519_pk: hexs(v, "x25519_pk")?,
            mlkem_pk: hexs(v, "mlkem_pk")?,
            intros,
            published: u64::try_from(int(v, "published")?).map_err(|_| Error::Directory("published".into()))?,
            sig: v.get("sig").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).unwrap_or_default(),
        })
    }

    pub fn sign(&mut self, identity_sk: &[u8; 32]) {
        let mut msg = b"MOSAIC-svc".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        self.sig = C::ed_sign(identity_sk, &msg).to_vec();
    }

    pub fn verify(&self) -> bool {
        if self.address != service_address(&self.identity_pk) || self.intros.is_empty() || self.intros.len() > 16 {
            return false;
        }
        if self.x25519_pk.len() != 32 || self.mlkem_pk.len() != C::MLKEM_PK_LEN {
            return false;
        }
        let mut msg = b"MOSAIC-svc".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        C::ed_verify(&self.identity_pk, &self.sig, &msg)
    }
}

// ---------------------------------------------------------------- 다중 입구 엔드포인트 기술자
#[derive(Clone, Debug)]
pub struct EndpointDescriptor {
    pub domain: String,
    pub host: String,
    pub ports: Vec<u16>,
    pub identity_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    pub mlkem_pk: Vec<u8>,
    pub link_fp: Vec<u8>,
    pub published: u64,
    pub sig: Vec<u8>,
}

impl EndpointDescriptor {
    pub fn body(&self) -> Value {
        json!({
            "domain": self.domain, "host": self.host, "ports": self.ports,
            "identity_pk": hex::encode(&self.identity_pk), "x25519_pk": hex::encode(&self.x25519_pk),
            "mlkem_pk": hex::encode(&self.mlkem_pk), "link_fp": hex::encode(&self.link_fp), "published": self.published,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut b = self.body();
        if let Value::Object(m) = &mut b {
            m.insert("sig".into(), Value::String(hex::encode(&self.sig)));
        }
        b
    }

    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let ports = v
            .get("ports")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::Directory("ports".into()))?
            .iter()
            .map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| Error::Directory("port".into())))
            .collect::<Result<Vec<u16>, Error>>()?;
        Ok(Self {
            domain: v.get("domain").and_then(Value::as_str).unwrap_or_default().to_lowercase(),
            host: v.get("host").and_then(Value::as_str).unwrap_or_default().to_string(),
            ports,
            identity_pk: hexs(v, "identity_pk")?,
            x25519_pk: hexs(v, "x25519_pk")?,
            mlkem_pk: hexs(v, "mlkem_pk")?,
            link_fp: hexs(v, "link_fp")?,
            published: u64::try_from(int(v, "published")?).map_err(|_| Error::Directory("published".into()))?,
            sig: v.get("sig").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).unwrap_or_default(),
        })
    }

    pub fn sign(&mut self, identity_sk: &[u8; 32]) {
        let mut msg = b"MOSAIC-endpoint".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        self.sig = C::ed_sign(identity_sk, &msg).to_vec();
    }

    pub fn verify(&self) -> bool {
        if self.ports.is_empty() || self.ports.len() > 16 || self.ports.contains(&0) {
            return false;
        }
        if self.x25519_pk.len() != 32 || self.mlkem_pk.len() != C::MLKEM_PK_LEN || self.link_fp.len() != 32 {
            return false;
        }
        if self.host.len() > 253 || crate::split::FRAG_CAP < 4 + self.host.len() + 32 + 512 {
            return false;
        }
        let mut msg = b"MOSAIC-endpoint".to_vec();
        msg.extend_from_slice(&canonical(&self.body()));
        C::ed_verify(&self.identity_pk, &self.sig, &msg)
    }
}

// ---------------------------------------------------------------- Sybil 저항: 노드 정보
/// 권한 서버들이 관찰해 서명한 노드 정보. 노드가 스스로 적는 것이 아니다.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeInfo {
    /// 권한 서버가 이 신원을 처음 본 시각 (unix 초)
    pub first_seen: u64,
    /// 주기적 도달성 확인의 성공률 (백만분율, 지수 이동 평균)
    pub uptime_ppm: u32,
    /// 주소가 속한 자율 시스템 번호. 0 = 모름
    pub asn: u32,
}

/// 노드가 충분히 오래되어 가중치를 다 받기까지의 시간 (기본 14일, 환경변수 MOSAIC_NODE_RAMP 초)
pub fn node_ramp_secs() -> u64 {
    std::env::var("MOSAIC_NODE_RAMP").ok().and_then(|v| v.parse().ok()).unwrap_or(14 * 86_400).max(1)
}

impl NodeInfo {
    /// 경로 선택 가중치: 나이(램프 기간 동안 선형으로 0.02 → 1)와 가동률의 곱. 새로 대량 등록한 노드들은 처음
    /// 몇 주 동안 트래픽을 거의 받지 못한다.
    pub fn weight(&self, now: u64) -> f64 {
        let age = now.saturating_sub(self.first_seen) as f64 / node_ramp_secs() as f64;
        age.clamp(0.02, 1.0) * (f64::from(self.uptime_ppm) / 1e6).clamp(0.01, 1.0)
    }

    /// 성숙한 노드: 램프 기간의 절반 이상 알려졌고 가동률이 90 % 이상
    pub fn mature(&self, now: u64) -> bool {
        now.saturating_sub(self.first_seen) * 2 >= node_ramp_secs() && self.uptime_ppm >= 900_000
    }

    fn to_json(self) -> Value {
        json!({"first_seen": self.first_seen, "uptime": self.uptime_ppm, "asn": self.asn})
    }
}

/// 권한 서버 문서들의 노드 정보를 노드마다 보수적으로 합친다. 보고가 threshold개 미만이면 정보 없음.
/// - first_seen: 새 쪽으로 기운 중앙값 (소수의 악성 권한 서버가 노드를 오래된 것처럼 보이게 하지 못한다)
/// - uptime: 낮은 쪽으로 기운 중앙값
/// - asn: threshold개 이상이 같은 값을 보고했을 때만
fn aggregate_info(reports: &[NodeInfo], threshold: usize) -> Option<NodeInfo> {
    if reports.len() < threshold.max(1) {
        return None;
    }
    let mid = (reports.len() - 1) / 2;
    let mut fs: Vec<u64> = reports.iter().map(|r| r.first_seen).collect();
    fs.sort_unstable_by(|a, b| b.cmp(a)); // 새것부터
    let mut up: Vec<u32> = reports.iter().map(|r| r.uptime_ppm).collect();
    up.sort_unstable(); // 낮은 것부터
    let mut asn_votes: HashMap<u32, usize> = HashMap::new();
    for r in reports {
        *asn_votes.entry(r.asn).or_default() += 1;
    }
    // 표가 가장 많은 ASN, 같으면 작은 번호: 모든 클라이언트가 같은 값을 고른다 (threshold가 과반보다 낮아 두 값이
    // 함께 넘을 때 HashMap 순서에 따라 클라이언트마다 다른 그룹을 계산하던 문제, 자체 검토 SR-05)
    let asn = asn_votes
        .into_iter()
        .filter(|(a, n)| *a != 0 && *n >= threshold)
        .max_by_key(|(a, n)| (*n, std::cmp::Reverse(*a)))
        .map_or(0, |(a, _)| a);
    Some(NodeInfo { first_seen: fs[mid], uptime_ppm: up[mid], asn })
}

/// 문서의 "nodeinfo" 필드 (node_id hex → 정보)
fn parse_nodeinfo(body: &Value) -> HashMap<[u8; 16], NodeInfo> {
    let mut out = HashMap::new();
    if let Some(Value::Object(m)) = body.get("nodeinfo") {
        for (k, v) in m {
            let Some(id) = hex::decode(k).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else { continue };
            let g = |f: &str| v.get(f).and_then(Value::as_u64);
            let (Some(fs), Some(up)) = (g("first_seen"), g("uptime")) else { continue };
            out.insert(
                id,
                NodeInfo {
                    first_seen: fs,
                    uptime_ppm: u32::try_from(up.min(1_000_000)).unwrap_or(0),
                    asn: u32::try_from(g("asn").unwrap_or(0)).unwrap_or(0),
                },
            );
        }
    }
    out
}

/// 권한 서버 문서에 싣는 노드 정보 필드
pub fn nodeinfo_json(info: &HashMap<[u8; 16], NodeInfo>) -> Value {
    let mut m = serde_json::Map::new();
    let mut ids: Vec<&[u8; 16]> = info.keys().collect();
    ids.sort();
    for id in ids {
        m.insert(hex::encode(id), info[id].to_json());
    }
    Value::Object(m)
}

// ---------------------------------------------------------------- 합의
#[derive(Clone, Debug, Default)]
pub struct Consensus {
    pub epoch: u64,
    pub nodes: HashMap<[u8; 16], Descriptor>,
    pub services: HashMap<String, ServiceDescriptor>,
    /// 이 노드 목록이 유효해지는 합의 주기의 시작 시각. 같은 주기 안에서는 모든 참여자가 같은 목록을 본다.
    pub valid_after: u64,
    /// node_id → 독립 그룹 ([`independence_groups`]). [`Consensus::assign_layers`]가 채운다.
    pub groups: HashMap<[u8; 16], String>,
    /// 권한 서버들이 서명한 노드 정보를 합친 것. 비어 있으면 (옛 권한 서버) 모든 노드를 같게 본다.
    pub info: HashMap<[u8; 16], NodeInfo>,
}

impl Consensus {
    /// 경로 선택 가중치. 노드 정보가 전혀 없는 합의에서는 모두 1.
    pub fn weight(&self, id: &[u8; 16], now: u64) -> f64 {
        if self.info.is_empty() {
            return 1.0;
        }
        self.info.get(id).map_or(0.02 * 0.01, |i| i.weight(now))
    }

    /// 성숙한 노드인가. 노드 정보가 없는 합의에서는 모두 성숙하지 않은 것으로 본다 (구분할 근거가 없다).
    pub fn mature(&self, id: &[u8; 16], now: u64) -> bool {
        self.info.get(id).is_some_and(|i| i.mature(now))
    }

    /// 노드의 독립 그룹. 목록에 없는 노드는 혼자 한 그룹.
    pub fn group(&self, id: &[u8; 16]) -> String {
        self.groups.get(id).cloned().unwrap_or_else(|| format!("grp:{}", hex::encode(id)))
    }

    /// 새 주기(period_start)가 시작되어 더 새 노드 목록이 있을 수 있는가
    pub fn stale(&self, period_start: u64) -> bool {
        self.valid_after < period_start
    }

    pub fn by_role(&self, role: &str) -> Vec<&Descriptor> {
        let mut v: Vec<&Descriptor> = self.nodes.values().filter(|d| d.role == role).collect();
        v.sort_by_key(|d| d.node_id);
        v
    }

    pub fn layer(&self, i: usize) -> Vec<&Descriptor> {
        let mut v: Vec<&Descriptor> = self.nodes.values().filter(|d| d.role == "mix" && d.layer == i as i32).collect();
        v.sort_by_key(|d| d.node_id);
        v
    }

    /// 믹스 층 배정과 독립 그룹 계산. 합의를 만들거나 노드 목록을 바꾼 뒤 부른다.
    pub fn assign_layers(&mut self) {
        self.groups = independence_groups(&self.nodes, &self.info);
        let epoch = self.epoch.to_be_bytes();
        let mut mixes: Vec<([u8; 16], Vec<u8>)> = self
            .nodes
            .values()
            .filter(|d| d.role == "mix")
            .map(|d| (d.node_id, C::h(&[b"layer", &epoch, &d.node_id], 32)))
            .collect();
        mixes.sort_by(|a, b| a.1.cmp(&b.1));
        for (i, (id, _)) in mixes.iter().enumerate() {
            if let Some(d) = self.nodes.get_mut(id) {
                d.layer = (i % NUM_LAYERS) as i32;
            }
        }
    }

    pub fn usable(&self) -> bool {
        !self.by_role("gateway").is_empty()
            && !self.by_role("exit").is_empty()
            && (0..NUM_LAYERS).all(|i| !self.layer(i).is_empty())
    }
}

/// 권한 서버 문서 서명.
pub fn sign_document(authority_sk: &[u8; 32], doc: &Value) -> Value {
    let mut msg = b"MOSAIC-consensus".to_vec();
    msg.extend_from_slice(&canonical(doc));
    json!({
        "authority": hex::encode(C::ed_public(authority_sk)),
        "doc": doc,
        "sig": hex::encode(C::ed_sign(authority_sk, &msg)),
    })
}

/// 기술자 단위 투표. 레코드별 격리, 권한 서버당 한 표.
pub fn build_consensus(documents: &[Value], authority_pks: &[Vec<u8>], threshold: usize) -> Result<Consensus, Error> {
    let trusted: HashSet<String> = authority_pks.iter().map(hex::encode).collect();
    // 1) 서명이 맞는 문서를 권한 서버당 하나씩 모은다
    let mut voted: HashSet<String> = HashSet::new();
    let mut valid: Vec<(u64, &Value)> = vec![]; // (valid_after, 본문)
    for doc in documents {
        let a = doc.get("authority").and_then(Value::as_str).unwrap_or_default().to_string();
        let Some(body) = doc.get("doc").filter(|b| b.is_object()) else { continue };
        if !trusted.contains(&a) || voted.contains(&a) {
            continue;
        }
        let sig = doc.get("sig").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).unwrap_or_default();
        let mut msg = b"MOSAIC-consensus".to_vec();
        msg.extend_from_slice(&canonical(body));
        let Ok(apk) = hex::decode(&a) else { continue };
        if !C::ed_verify(&apk, &sig, &msg) || body.get("epoch").and_then(Value::as_u64).is_none() {
            continue;
        }
        voted.insert(a);
        valid.push((body.get("valid_after").and_then(Value::as_u64).unwrap_or(0), body));
    }
    if valid.len() < threshold {
        return Err(Error::Directory(format!(
            "only {} valid authority documents (< threshold {threshold})",
            valid.len()
        )));
    }
    // 2) 같은 합의 주기(valid_after)의 문서만 함께 센다. 임계값을 넘는 가장 새 주기를 고른다. 서로 다른 주기의
    //    문서(재전송된 옛 문서 포함)를 섞어 표를 모으지 못하게 한다 (외부 감사 7차).
    let mut per_period: HashMap<u64, usize> = HashMap::new();
    for (va, _) in &valid {
        *per_period.entry(*va).or_default() += 1;
    }
    let Some(valid_after) = per_period.iter().filter(|(_, n)| **n >= threshold).map(|(va, _)| *va).max() else {
        return Err(Error::Directory(format!(
            "no consensus period has {threshold} authority documents (periods seen: {})",
            per_period.len()
        )));
    };
    let mut votes: HashMap<String, usize> = HashMap::new();
    let mut seen: HashMap<String, Descriptor> = HashMap::new();
    let mut epochs: HashMap<u64, usize> = HashMap::new();
    let mut services: HashMap<String, ServiceDescriptor> = HashMap::new();
    let mut reports: HashMap<[u8; 16], Vec<NodeInfo>> = HashMap::new();
    for (_, body) in valid.iter().filter(|(va, _)| *va == valid_after) {
        for (id, i) in parse_nodeinfo(body) {
            reports.entry(id).or_default().push(i);
        }
        let Some(epoch) = body.get("epoch").and_then(Value::as_u64) else { continue };
        let descs = body.get("descriptors").and_then(Value::as_array).cloned().unwrap_or_default();
        let svcs = body.get("services").and_then(Value::as_array).cloned().unwrap_or_default();
        *epochs.entry(epoch).or_default() += 1;
        for sj in &svcs {
            if let Ok(sd) = ServiceDescriptor::from_json(sj) {
                if sd.verify() && services.get(&sd.address).is_none_or(|o| o.published < sd.published) {
                    services.insert(sd.address.clone(), sd);
                }
            }
        }
        let mut mine: HashSet<String> = HashSet::new();
        for dj in &descs {
            let Ok(d) = Descriptor::from_json(dj) else { continue };
            if !d.verify() {
                continue;
            }
            let dg = d.digest();
            if !mine.insert(dg.clone()) {
                continue;
            }
            *votes.entry(dg.clone()).or_default() += 1;
            seen.insert(dg, d);
        }
    }
    let mut nodes: HashMap<[u8; 16], Descriptor> = HashMap::new();
    for (dg, n) in votes {
        if n >= threshold {
            if let Some(d) = seen.remove(&dg) {
                if nodes.get(&d.node_id).is_none_or(|o| o.published < d.published) {
                    nodes.insert(d.node_id, d);
                }
            }
        }
    }
    let epoch = epochs.into_iter().max_by_key(|(e, n)| (*n, *e)).map(|(e, _)| e).unwrap_or(0);
    let info: HashMap<[u8; 16], NodeInfo> = nodes
        .keys()
        .filter_map(|id| reports.get(id).and_then(|r| aggregate_info(r, threshold)).map(|i| (*id, i)))
        .collect();
    let mut c = Consensus { epoch, nodes, services, valid_after, groups: HashMap::new(), info };
    c.assign_layers();
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 두 ASN이 함께 threshold를 넘어도 모두가 같은 값을 고른다: 표가 많은 쪽, 같으면 작은 번호 (자체 검토 SR-05)
    #[test]
    fn asn_choice_is_deterministic() {
        let r = |asn| NodeInfo { first_seen: 1, uptime_ppm: 1_000_000, asn };
        for _ in 0..64 {
            assert_eq!(aggregate_info(&[r(9), r(7), r(9), r(7)], 2).map(|i| i.asn), Some(7));
            assert_eq!(aggregate_info(&[r(9), r(7), r(9), r(9), r(7)], 2).map(|i| i.asn), Some(9));
        }
        assert_eq!(aggregate_info(&[r(9), r(7), r(0)], 2).map(|i| i.asn), Some(0));
    }
}
