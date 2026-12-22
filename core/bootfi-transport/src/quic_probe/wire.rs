//! Bounded QUIC packet codec for a single diagnostic exchange (RFC 9000, 9001, 9369).
use crate::varint::{put, take};
use rustls::quic::{DirectionalKeys, Version};

pub(super) fn wire_version(version: Version) -> [u8; 4] {
    if matches!(version, Version::V2) {
        [0x6b, 0x33, 0x43, 0xcf]
    } else {
        1u32.to_be_bytes()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    Initial,
    Handshake,
    Application,
}

pub(super) struct Header<'a> {
    pub version: Version,
    pub dst: &'a [u8],
    pub src: &'a [u8],
    pub level: Level,
}

fn long_type(version: Version, level: Level) -> u8 {
    0xc0 | if matches!(version, Version::V2) {
        0x10
    } else {
        0
    } | if level == Level::Handshake { 0x20 } else { 0 }
}

impl Header<'_> {
    pub fn seal(&self, keys: &DirectionalKeys, pn: u16, mut body: Vec<u8>) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(1200);
        if self.level == Level::Application {
            out.push(0x41);
            out.extend_from_slice(self.dst);
        } else {
            out.push(long_type(self.version, self.level) | 1);
            out.extend_from_slice(&wire_version(self.version));
            for cid in [self.dst, self.src] {
                out.push(cid.len() as u8);
                out.extend_from_slice(cid);
            }
            if self.level == Level::Initial {
                out.push(0);
                let min = 1200 - out.len() - 2 - 2 - keys.packet.tag_len();
                body.resize(min.max(body.len()), 0);
            }
            put(&mut out, (body.len() + 2 + keys.packet.tag_len()) as u32);
        }
        let offset = out.len();
        out.extend_from_slice(&pn.to_be_bytes());
        let tag = keys
            .packet
            .encrypt_in_place(u64::from(pn), &out, &mut body)
            .ok()?;
        body.extend_from_slice(tag.as_ref());
        let (header, number) = out.split_at_mut(offset);
        keys.header
            .encrypt_in_place(
                body.get(2..2 + keys.header.sample_len())?,
                &mut header[0],
                number,
            )
            .ok()?;
        out.extend_from_slice(&body);
        (out.len() <= 1200).then_some(out)
    }
}

fn bytes<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (item, rest) = data.split_at_checked(len)?;
    *data = rest;
    Some(item)
}
fn number(data: &mut &[u8]) -> Option<usize> {
    take(data)?.try_into().ok()
}
fn cid<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = bytes(data, 1)?[0] as usize;
    (len <= 20).then_some(())?;
    bytes(data, len)
}

pub(super) struct Packet<'a> {
    pub level: Level,
    pub peer: &'a [u8],
    pub wire: &'a [u8],
    pub offset: usize,
}

pub(super) fn negotiated(
    mut data: &[u8],
    local: &[u8],
    original: &[u8],
    version: Version,
) -> Option<bool> {
    let prefix = bytes(&mut data, 5)?;
    if prefix[0] & 0x80 == 0 || prefix[1..] != [0; 4] {
        return Some(false);
    }
    Some(
        cid(&mut data)? == local
            && cid(&mut data)? == original
            && !data.is_empty()
            && data.len() % 4 == 0
            && data.chunks_exact(4).all(|v| v != wire_version(version)),
    )
}

pub(super) fn packet<'a>(
    data: &mut &'a [u8],
    version: Version,
    local: &[u8],
) -> Option<Packet<'a>> {
    let start = *data;
    let first = bytes(data, 1)?[0];
    let (level, peer, len) = if first & 0xc0 == 0x40 {
        (bytes(data, local.len())? == local).then_some(())?;
        (Level::Application, &[][..], data.len())
    } else {
        (bytes(data, 4)? == wire_version(version) && cid(data)? == local).then_some(())?;
        let peer = cid(data)?;
        let level = if first & 0xf0 == long_type(version, Level::Initial) {
            (take(data)? == 0).then_some(())?;
            Level::Initial
        } else if first & 0xf0 == long_type(version, Level::Handshake) {
            Level::Handshake
        } else {
            return None;
        };
        (level, peer, number(data)?)
    };
    let offset = start.len() - data.len();
    bytes(data, len)?;
    Some(Packet {
        level,
        peer,
        wire: &start[..offset + len],
        offset,
    })
}

impl Packet<'_> {
    pub fn open(&self, keys: &DirectionalKeys) -> Option<(u32, Vec<u8>)> {
        let mut data = self.wire.to_vec();
        let (head, rest) = data.split_at_mut(self.offset);
        let (num, sample) = rest.split_at_mut_checked(4)?;
        keys.header
            .decrypt_in_place(sample.get(..keys.header.sample_len())?, &mut head[0], num)
            .ok()?;
        let mask = if self.level == Level::Application {
            0x1c
        } else {
            0x0c
        };
        (head[0] & mask == 0).then_some(())?;
        let len = usize::from(head[0] & 3) + 1;
        let pn = num[..len].iter().fold(0u32, |n, b| n << 8 | u32::from(*b));
        let (header, body) = data.split_at_mut(self.offset + len);
        let plain = keys
            .packet
            .decrypt_in_place(u64::from(pn), header, body)
            .ok()?;
        Some((pn, plain.to_vec()))
    }
}

#[derive(Default)]
pub(super) struct Fragments {
    bytes: Vec<u8>,
    present: Vec<bool>,
    read: usize,
}
impl Fragments {
    fn add(&mut self, offset: usize, value: &[u8]) -> Option<()> {
        let end = offset.checked_add(value.len())?;
        (end <= 32768).then_some(())?;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.present.resize(end, false);
        }
        for (index, byte) in (offset..end).zip(value) {
            if self.present[index] && self.bytes[index] != *byte {
                return None;
            }
            self.bytes[index] = *byte;
            self.present[index] = true;
        }
        Some(())
    }
    pub fn contiguous(&mut self) -> &[u8] {
        let from = self.read;
        while self.present.get(self.read) == Some(&true) {
            self.read += 1;
        }
        &self.bytes[from..self.read]
    }

    pub fn parse(&mut self, mut data: &[u8], application: bool) -> Option<()> {
        while !data.is_empty() {
            match take(&mut data)? {
                0 | 1 => {}
                0x1e if application => {}
                kind @ 2..=3 => {
                    take(&mut data)?;
                    take(&mut data)?;
                    let count = number(&mut data)?;
                    if count > 256 {
                        return None;
                    }
                    for _ in 0..(1 + 2 * count + if kind == 3 { 3 } else { 0 }) {
                        take(&mut data)?;
                    }
                }
                6 => {
                    let offset = number(&mut data)?;
                    let size = number(&mut data)?;
                    let part = bytes(&mut data, size)?;
                    if !application {
                        self.add(offset, part)?;
                    }
                }
                0x18 if application => {
                    take(&mut data)?;
                    take(&mut data)?;
                    cid(&mut data)?;
                    bytes(&mut data, 16)?;
                }
                0x07 if application => {
                    let len = number(&mut data)?;
                    bytes(&mut data, len)?;
                }
                0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 if application => {
                    number(&mut data)?;
                }
                0x11 | 0x15 if application => {
                    number(&mut data)?;
                    number(&mut data)?;
                }
                0x1a | 0x1b if application => {
                    bytes(&mut data, 8)?;
                }
                0x1c => {
                    number(&mut data)?;
                    number(&mut data)?;
                    let reason_len = number(&mut data)?;
                    bytes(&mut data, reason_len)?;
                }
                0x1d if application => {
                    number(&mut data)?;
                    let reason_len = number(&mut data)?;
                    bytes(&mut data, reason_len)?;
                }
                kind @ 8..=15 if application => {
                    let id = take(&mut data)?;
                    let offset = if kind & 4 != 0 { number(&mut data)? } else { 0 };
                    let size = if kind & 2 != 0 {
                        number(&mut data)?
                    } else {
                        data.len()
                    };
                    let part = bytes(&mut data, size)?;
                    if id == 0 {
                        self.add(offset, part)?;
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
}

pub(super) fn transport_limits(mut params: &[u8], original: &[u8], peer: &[u8]) -> Option<bool> {
    let mut seen = Vec::new();
    let mut limits = [0; 5];
    while !params.is_empty() {
        let key = take(&mut params)?;
        if seen.len() >= 64 || seen.contains(&key) {
            return None;
        }
        seen.push(key);
        let len = number(&mut params)?;
        let mut value = bytes(&mut params, len)?;
        match key {
            0 if value != original => return None,
            15 if value != peer => return None,
            16 => return None, // no Retry was followed
            4 | 6 | 7 | 8 | 9 => {
                let i = match key {
                    4 => 0,
                    6 => 1,
                    8 => 2,
                    9 => 3,
                    _ => 4,
                };
                limits[i] = take(&mut value)?;
                if !value.is_empty() {
                    return None;
                }
            }
            _ => {}
        }
    }
    (seen.contains(&0) && seen.contains(&15)).then_some(
        limits[0] >= 512 && limits[1] >= 512 && limits[2] >= 1 && limits[3] >= 1 && limits[4] >= 3,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reorders_crypto_and_rejects_conflicting_overlap() -> Result<(), Box<dyn std::error::Error>> {
        let mut f = Fragments::default();
        f.parse(&[6, 2, 2, 3, 4], false)
            .ok_or("invalid wire data")?;
        assert!(f.contiguous().is_empty());
        f.parse(&[6, 0, 2, 1, 2], false)
            .ok_or("invalid wire data")?;
        assert_eq!(f.contiguous(), &[1, 2, 3, 4]);
        assert!(f.parse(&[6, 1, 1, 0], false).is_none());
        assert!(f.add(usize::MAX, &[0]).is_none());
        assert!(f.add(32768, &[0]).is_none());
        Ok(())
    }

    #[test]
    fn regression_fragments_skip_rfc9000_control_frames() {
        let mut f = Fragments::default();
        // NEW_TOKEN (0x07, len=1, byte=0xaa) + MAX_DATA (0x10, val=5) in application space.
        assert!(f.parse(&[0x07, 1, 0xaa, 0x10, 5], true).is_some());
        // CRYPTO (0x06, off=0, len=2, [1,2]) + CONNECTION_CLOSE (0x1c, err=0, ft=0, len=1, 'x') in Initial space.
        assert!(f
            .parse(&[0x06, 0, 2, 1, 2, 0x1c, 0, 0, 1, b'x'], false)
            .is_some());
        assert_eq!(f.contiguous(), &[1, 2]);
    }
}
