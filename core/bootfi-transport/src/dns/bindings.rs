//! RFC 9460 service hints. These are candidates, never a replacement trust anchor.
use super::{decode_dns_name, parse_dns_question};
use bootfi_model::is_private_or_lan_ip;
use std::net::{IpAddr, Ipv6Addr};

#[derive(Debug)]
pub(crate) struct Binding {
    pub priority: u16,
    pub target: String,
    pub ttl: u32,
    pub ips: Vec<IpAddr>,
    pub http11: bool,
    pub h3: bool,
}

fn read<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (field, next) = input.split_at_checked(n)?;
    *input = next;
    Some(field)
}
fn word(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(read(input, 2)?.try_into().ok()?))
}

fn decode(mut data: &[u8], ttl: u32) -> Option<Binding> {
    let priority = word(&mut data)?;
    let mut labels = Vec::new();
    loop {
        let n = usize::from(read(&mut data, 1)?[0]);
        if n == 0 {
            break;
        }
        if n > 63 {
            return None;
        }
        let label = read(&mut data, n)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            || label[0] == b'-'
            || label[n - 1] == b'-'
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
    }
    let target = labels.join(".").to_ascii_lowercase();
    if target.len() > 253 || ttl == 0 || (priority == 0 && target.is_empty()) {
        return None;
    }
    let mut record = Binding {
        priority,
        target,
        ttl,
        ips: Vec::new(),
        http11: true,
        h3: false,
    };
    if priority == 0 {
        return Some(record);
    }
    let mut keys = Vec::new();
    let mut mandatory = Vec::new();
    let mut explicit_http11 = false;
    while !data.is_empty() {
        let key = word(&mut data)?;
        if keys.len() >= 32 || keys.last().is_some_and(|prev| *prev >= key) || key == 65535 {
            return None;
        }
        keys.push(key);
        let n = usize::from(word(&mut data)?);
        let mut value = read(&mut data, n)?;
        match key {
            0 => {
                if n == 0 {
                    return None;
                }
                while !value.is_empty() {
                    let k = word(&mut value)?;
                    if !matches!(k, 1..=4 | 6) || mandatory.last().is_some_and(|prev| *prev >= k) {
                        return None;
                    }
                    mandatory.push(k);
                }
            }
            1 => {
                if n == 0 {
                    return None;
                }
                while !value.is_empty() {
                    let len = usize::from(read(&mut value, 1)?[0]);
                    if len == 0 {
                        return None;
                    }
                    match read(&mut value, len)? {
                        b"h3" => record.h3 = true,
                        b"http/1.1" => explicit_http11 = true,
                        _ => {}
                    }
                }
            }
            2 if n == 0 && keys.contains(&1) => record.http11 = explicit_http11,
            2 => return None,
            3 if n != 2 || word(&mut value)? != 443 => return None,
            4 | 6 => {
                let size = if key == 4 { 4 } else { 16 };
                if n == 0 {
                    return None;
                }
                while !value.is_empty() {
                    let raw = read(&mut value, size)?;
                    let ip = if key == 4 {
                        IpAddr::from(<[u8; 4]>::try_from(raw).ok()?)
                    } else {
                        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?))
                    };
                    if !is_private_or_lan_ip(ip.to_canonical())
                        && !ip.is_multicast()
                        && !ip.is_unspecified()
                        && !record.ips.contains(&ip)
                        && record.ips.len() < 8
                    {
                        record.ips.push(ip);
                    }
                }
            }
            _ => {}
        }
    }
    (mandatory.iter().all(|key| keys.contains(key)) && (record.http11 || record.h3))
        .then_some(record)
}

pub(crate) fn service_binding(packet: &[u8], id: u16, name: &str, qtype: u16) -> Option<Binding> {
    if !matches!(qtype, 64 | 65)
        || parse_dns_question(packet)? != (id, name.to_ascii_lowercase(), qtype)
        || packet[2] & 0xfa != 0x80
        || packet[3] & 15 != 0
        || packet[4..6] != [0, 1]
    {
        return None;
    }
    let count = u16::from_be_bytes([packet[6], packet[7]]);
    if count > 64 {
        return None;
    }
    let (_, next) = decode_dns_name(packet, 12)?;
    if packet.get(next + 2..next + 4)? != [0, 1] {
        return None;
    }
    let mut pos = next + 4;
    let mut best: Option<Binding> = None;
    for _ in 0..count {
        let (owner, start) = decode_dns_name(packet, pos)?;
        let mut rr = packet.get(start..)?;
        let kind = word(&mut rr)?;
        let class = word(&mut rr)?;
        let ttl = u32::from_be_bytes(read(&mut rr, 4)?.try_into().ok()?);
        let n = usize::from(word(&mut rr)?);
        let raw = read(&mut rr, n)?;
        pos = packet.len() - rr.len();
        if !owner.eq_ignore_ascii_case(name) || kind != qtype || class != 1 {
            continue;
        }
        if let Some(candidate) = decode(raw, ttl) {
            if best
                .as_ref()
                .is_none_or(|b| candidate.priority < b.priority)
            {
                best = Some(candidate);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_params_are_ordered_and_mandatory() -> Result<(), Box<dyn std::error::Error>> {
        let mut data = vec![
            0, 1, 0, 0, 0, 0, 2, 0, 1, 0, 1, 0, 3, 2, b'h', b'3', 0, 2, 0, 0, 0, 3, 0, 2, 1, 187,
            0, 4, 0, 8, 10, 0, 0, 1, 8, 8, 8, 8,
        ];
        let b = decode(&data, 20).ok_or("invalid wire data")?;
        assert!(b.h3 && !b.http11);
        assert_eq!(b.ips, vec![IpAddr::from([8, 8, 8, 8])]);
        assert!(decode(&data, 0).is_none());
        data[8] = 5;
        assert!(decode(&data, 20).is_none());
        data[8] = 1;
        data[25] = 80;
        assert!(decode(&data, 20).is_none());
        assert!(decode(&[0, 1, 0, 0, 3, 0, 2, 1, 187, 0, 2, 0, 0], 10).is_none());
        Ok(())
    }
    #[test]
    fn bound_to_original_question_and_lowest_priority() -> Result<(), Box<dyn std::error::Error>> {
        for kind in [64, 65] {
            let mut p = super::super::build_dns_query(10, "a.example", kind)?;
            p[2] = 0x81;
            p[7] = 2;
            for prio in [3, 1] {
                p.extend([192, 12, 0, kind as u8, 0, 1, 0, 0, 0, 9, 0, 3, 0, prio, 0]);
            }
            assert_eq!(
                service_binding(&p, 10, "a.example", kind)
                    .ok_or("invalid wire data")?
                    .priority,
                1
            );
            assert!(service_binding(&p, 11, "a.example", kind).is_none());
            assert!(service_binding(&p, 10, "b.example", kind).is_none());
            for n in 0..p.len() {
                assert!(service_binding(&p[..n], 10, "a.example", kind).is_none());
            }
        }
        Ok(())
    }
}
