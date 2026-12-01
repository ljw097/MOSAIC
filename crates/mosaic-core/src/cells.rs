//! 종단(클라이언트 ↔ 출구/서비스) 셀. 형식은 참조 벡터(`tests/reference_vectors.rs`)로 고정한다.
//!   type(1) ‖ session(16) ‖ seq(4) ‖ len(2) ‖ data

use crate::sphinx::{Surb, SURB_LEN};
use crate::split::max_message;
use crate::Error;

pub const HDR_LEN: usize = 23;
pub const C_OPEN: u8 = 1;
pub const C_DATA: u8 = 2;
pub const C_CLOSE: u8 = 3;
pub const C_SURBS: u8 = 4;
pub const C_DROP: u8 = 5;
pub const D_CONNECTED: u8 = 11;
pub const D_DATA: u8 = 12;
pub const D_CLOSE: u8 = 13;
pub const D_ERROR: u8 = 14;
pub const SETS_HDR: usize = 6;

pub const fn data_max(k: usize, cap: usize) -> usize {
    max_message(k, cap) - HDR_LEN
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub kind: u8,
    pub session: [u8; 16],
    pub seq: u32,
    pub data: Vec<u8>,
}

impl Cell {
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HDR_LEN + self.data.len());
        v.push(self.kind);
        v.extend_from_slice(&self.session);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.data);
        v
    }

    pub fn unpack(b: &[u8]) -> Result<Self, Error> {
        if b.len() < HDR_LEN {
            return Err(Error::Format("short cell"));
        }
        let n = u16::from_be_bytes([b[21], b[22]]) as usize;
        if HDR_LEN + n > b.len() {
            return Err(Error::Format("bad cell length"));
        }
        let mut session = [0u8; 16];
        session.copy_from_slice(&b[1..17]);
        Ok(Self {
            kind: b[0],
            session,
            seq: u32::from_be_bytes([b[17], b[18], b[19], b[20]]),
            data: b[HDR_LEN..HDR_LEN + n].to_vec(),
        })
    }
}

pub fn pack_surb_sets(sets: &[Vec<Surb>], epoch: u32) -> Vec<u8> {
    // 형식상 모든 묶음의 크기가 같아야 한다. 크기가 다르면 가장 작은 크기에 맞춘다 (깨진 바이트를 만들지 않게).
    let size = sets.iter().map(Vec::len).min().unwrap_or(0).min(16);
    let count = sets.len().min(255);
    let mut v = vec![count as u8, size as u8];
    v.extend_from_slice(&epoch.to_be_bytes());
    for st in &sets[..count] {
        for s in &st[..size] {
            v.extend_from_slice(&s.pack());
        }
    }
    v
}

pub fn unpack_surb_sets(data: &[u8]) -> Result<(Vec<Vec<Surb>>, u32), Error> {
    if data.len() < SETS_HDR {
        return Err(Error::Format("bad surb sets"));
    }
    let (count, size) = (data[0] as usize, data[1] as usize);
    if !(1..=16).contains(&size) || SETS_HDR + count * size * SURB_LEN > data.len() {
        return Err(Error::Format("bad surb sets"));
    }
    let epoch = u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
    let mut out = Vec::with_capacity(count);
    let mut off = SETS_HDR;
    for _ in 0..count {
        let mut st = Vec::with_capacity(size);
        for _ in 0..size {
            st.push(Surb::unpack(&data[off..off + SURB_LEN])?);
            off += SURB_LEN;
        }
        out.push(st);
    }
    Ok((out, epoch))
}
