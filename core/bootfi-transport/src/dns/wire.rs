use crate::error::TransportError;
use bootfi_model::is_private_or_lan_ip;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parses the primary question `(qname, qtype)` from a raw RFC 1035 DNS query packet.
pub fn parse_dns_question(packet: &[u8]) -> Option<(u16, String, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, next) = decode_dns_name(packet, 12)?;
    if next + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    Some((id, qname, qtype))
}

pub(crate) fn decode_dns_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = offset;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > 128 || offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if (len & 0b1100_0000) == 0b1100_0000 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        // RFC 1035 / RFC 6891: reserved label types 01xxxxxx / 10xxxxxx (0x40..=0xbf) are invalid.
        if len > 63 {
            return None;
        }
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        let l = len as usize;
        if offset + 1 + l > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset + 1..offset + 1 + l]).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset += 1 + l;
    }

    Some((labels.join("."), end_offset))
}

/// Move previously verified addresses to the front of an existing IN A/AAAA RRset.
/// Never synthesize RDATA or change DNSSEC, TTL, CNAME, address family or answer count.
pub fn order_verified_answers(resp: &mut [u8], host: &str, verified: &[IpAddr]) -> Option<()> {
    let (_, name, qtype) = parse_dns_question(resp)?;
    if verified.is_empty()
        || !name.eq_ignore_ascii_case(host)
        || resp[2] & 0xfa != 0x80
        || resp[3] & 15 != 0
        || resp[4..6] != [0, 1]
    {
        return None;
    }
    let size = match qtype {
        1 => 4,
        28 => 16,
        _ => return None,
    };
    let count = u16::from_be_bytes([resp[6], resp[7]]);
    if count > 128 {
        return None;
    }
    let (_, next) = decode_dns_name(resp, 12)?;
    if resp.get(next + 2..next + 4)? != [0, 1] {
        return None;
    }
    let mut pos = next + 4;
    let mut rrset = None;
    let mut addresses = Vec::new();
    for _ in 0..count {
        let (owner, start) = decode_dns_name(resp, pos)?;
        let rr = resp.get(start..start + 10)?;
        let len = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        pos = start + 10 + len;
        let data = resp.get(start + 10..pos)?;
        if rr[..2] != qtype.to_be_bytes() || rr[2..4] != [0, 1] {
            continue;
        }
        let group = (owner, rr[4..8].to_vec());
        if len != size || rrset.as_ref().is_some_and(|other| other != &group) {
            return None;
        }
        rrset = Some(group);
        let ip = if size == 4 {
            IpAddr::from(<[u8; 4]>::try_from(data).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(data).ok()?)
        };
        addresses.push((ip, start + 10));
    }
    let mut first = 0;
    for ip in verified.iter().take(2) {
        if is_private_or_lan_ip(*ip) {
            continue;
        }
        if let Some(index) = addresses
            .iter()
            .enumerate()
            .skip(first)
            .find(|(_, entry)| entry.0 == *ip)
            .map(|(i, _)| i)
        {
            let offset = addresses[first].1;
            let other = addresses[index].1;
            for i in 0..size {
                resp.swap(offset + i, other + i);
            }
            addresses[index].0 = addresses[first].0;
            first += 1;
        }
    }
    Some(())
}

/// Builds a minimal RFC 1035 DNS query packet.
pub fn build_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, TransportError> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid DNS label in '{host}'"
            )));
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    Ok(pkt)
}

/// Builds a minimal RFC 1035 error response (e.g. SERVFAIL=2, REFUSED=5) preserving transaction ID & question.
pub fn build_dns_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, next) = decode_dns_name(query, 12)?;
    if next + 4 > query.len() {
        return None;
    }
    let mut resp = Vec::with_capacity(next + 4);
    resp.extend_from_slice(&query[..next + 4]);
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80 | (rcode & 0x0f); // RA=1, RCODE
    resp[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    Some(resp)
}

/// Builds an empty `NOERROR` (NODATA) DNS response preserving transaction ID and question,
/// used when `prefer_ipv4` suppresses AAAA (`qtype=28`) queries on IPv4-capable links.
pub fn build_dns_nodata_response(query: &[u8]) -> Option<Vec<u8>> {
    build_dns_error_response(query, 0)
}

/// Returns the DNS RCODE (`0` = NOERROR) from a wire response packet.
pub fn dns_response_rcode(resp: &[u8]) -> Option<u8> {
    (resp.len() >= 4).then(|| resp[3] & 0x0f)
}

/// Extracts raw minimum DNS RR TTL in seconds without clamping (preserving `0` for B06/T06).
pub fn extract_dns_min_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(resp, offset)?;
        offset = next + 4;
        if offset > resp.len() {
            return None;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(resp, offset)?;
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > resp.len() {
            break;
        }
        if (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
            min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        }
        offset = rdata_start + rdlen;
    }
    min_ttl
}

/// Extracts A/AAAA IP answers and minimum TTL (`5..=300 s`) from a raw DNS response packet.
pub fn extract_dns_answers(resp: &[u8]) -> Option<(Vec<IpAddr>, u32)> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(resp, offset)?;
        offset = next + 4;
        if offset > resp.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(resp, offset)?;
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            ips.push(IpAddr::V4(ip));
            min_ttl = min_ttl.min(ttl);
        } else if rtype == 28 && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&resp[rdata_start..rdata_start + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            min_ttl = min_ttl.min(ttl);
        }
        offset = rdata_start + rdlen;
    }
    let effective_ttl = if ips.is_empty() { 60 } else { min_ttl.min(300) };
    Some((ips, effective_ttl))
}

/// Parses RFC 9460 SVCB/HTTPS `ipv4hint` (key 4) and `ipv6hint` (key 6) SvcParams.
pub(super) fn extract_svcb_ip_hints(rdata: &[u8]) -> Option<Vec<IpAddr>> {
    // SvcPriority (2 bytes) + TargetName (wire format, uncompressed per RFC 9460).
    if rdata.len() < 3 {
        return None;
    }
    let (_, mut pos) = decode_dns_name(rdata, 2)?;
    let mut hints = Vec::new();
    while pos < rdata.len() {
        if pos + 4 > rdata.len() {
            return None;
        }
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + val_len > rdata.len() {
            return None;
        }
        let val = &rdata[pos..pos + val_len];
        if key == 4 && val_len % 4 == 0 {
            for chunk in val.chunks_exact(4) {
                hints.push(IpAddr::V4(Ipv4Addr::new(
                    chunk[0], chunk[1], chunk[2], chunk[3],
                )));
            }
        } else if key == 6 && val_len % 16 == 0 {
            for chunk in val.chunks_exact(16) {
                if let Ok(arr) = <[u8; 16]>::try_from(chunk) {
                    hints.push(IpAddr::V6(Ipv6Addr::from(arr)));
                }
            }
        }
        pos += val_len;
    }
    Some(hints)
}

/// Returns true if a public domain name resolved to private/loopback/link-local LAN addresses (rebinding risk).
/// Also inspects SVCB/HTTPS `ipv4hint`/`ipv6hint` parameters and fails closed if `ancount > 0`
/// and answer parsing fails mid-response.
pub fn has_dns_rebinding_answer(resp: &[u8], qname: &str) -> bool {
    let lower = qname.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    if resp.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return false;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = decode_dns_name(resp, offset) else {
            return true;
        };
        offset = next + 4;
        if offset > resp.len() {
            return true;
        }
    }
    for _ in 0..ancount {
        let Some((_, next)) = decode_dns_name(resp, offset) else {
            return true;
        };
        if next + 10 > resp.len() {
            return true;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return true;
        };
        if rdata_end > resp.len() {
            return true;
        }
        let rdata = &resp[rdata_start..rdata_end];
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            if is_private_or_lan_ip(ip) {
                return true;
            }
        } else if rtype == 28 && rdlen == 16 {
            let Ok(arr) = <[u8; 16]>::try_from(rdata) else {
                return true;
            };
            if is_private_or_lan_ip(IpAddr::V6(Ipv6Addr::from(arr))) {
                return true;
            }
        } else if rtype == 64 || rtype == 65 {
            let Some(hints) = extract_svcb_ip_hints(rdata) else {
                return true;
            };
            if hints.into_iter().any(is_private_or_lan_ip) {
                return true;
            }
        }
        offset = rdata_end;
    }
    false
}
