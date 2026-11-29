//! 디렉터리: 노드·서비스·엔드포인트 기술자, 권한 서버 문서, 합의. `mosaic/directory.py`·`endpoint.py`와 서명 호환.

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

/// Python `ipaddress`의 is_global과 같은 판단 (IANA 특수 목적 대역 제외).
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
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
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

    /// 독립 그룹: 운영자 패밀리 → 공인 IPv4 /16 · IPv6 /32 → 노드.
    pub fn independence_group(&self) -> String {
        if !self.family.is_empty() {
            return format!("fam:{}", self.family);
        }
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            if is_global(&ip) {
                return match ip {
                    IpAddr::V4(v) => {
                        let o = v.octets();
                        format!("net:{}.{}.0.0/16", o[0], o[1])
                    }
                    IpAddr::V6(v) => {
                        let s = v.segments();
                        format!("net:{:x}:{:x}::/32", s[0], s[1])
                    }
                };
            }
        }
        format!("node:{}", hex::encode(self.node_id))
    }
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

// ---------------------------------------------------------------- 합의
#[derive(Clone, Debug, Default)]
pub struct Consensus {
    pub epoch: u64,
    pub nodes: HashMap<[u8; 16], Descriptor>,
    pub services: HashMap<String, ServiceDescriptor>,
    /// 이 노드 목록이 유효해지는 합의 주기의 시작 시각. 같은 주기 안에서는 모든 참여자가 같은 목록을 본다.
    pub valid_after: u64,
}

impl Consensus {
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

    pub fn assign_layers(&mut self) {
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
    let mut voted: HashSet<String> = HashSet::new();
    let mut votes: HashMap<String, usize> = HashMap::new();
    let mut seen: HashMap<String, Descriptor> = HashMap::new();
    let mut epochs: HashMap<u64, usize> = HashMap::new();
    let mut periods: HashMap<u64, usize> = HashMap::new();
    let mut services: HashMap<String, ServiceDescriptor> = HashMap::new();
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
        if !C::ed_verify(&apk, &sig, &msg) {
            continue;
        }
        let Some(epoch) = body.get("epoch").and_then(Value::as_u64) else { continue };
        let descs = body.get("descriptors").and_then(Value::as_array).cloned().unwrap_or_default();
        let svcs = body.get("services").and_then(Value::as_array).cloned().unwrap_or_default();
        voted.insert(a);
        *epochs.entry(epoch).or_default() += 1;
        *periods.entry(body.get("valid_after").and_then(Value::as_u64).unwrap_or(0)).or_default() += 1;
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
    if voted.len() < threshold {
        return Err(Error::Directory(format!(
            "only {} valid authority documents (< threshold {threshold})",
            voted.len()
        )));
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
    let valid_after = periods.into_iter().max_by_key(|(e, n)| (*n, *e)).map(|(e, _)| e).unwrap_or(0);
    let mut c = Consensus { epoch, nodes, services, valid_after };
    c.assign_layers();
    Ok(c)
}
