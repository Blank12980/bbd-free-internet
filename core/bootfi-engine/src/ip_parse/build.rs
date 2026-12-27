use std::net::{IpAddr, SocketAddrV4, SocketAddrV6};

use super::parse::*;

pub const MAX_IPV4_UDP_PAYLOAD: usize = 65_507;
pub const MAX_IPV6_UDP_PAYLOAD: usize = 65_527;

/// Builds a complete IPv4+UDP packet if `payload.len() <= 65_507`, avoiding u16 length truncation.
pub fn try_build_ipv4_udp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_IPV4_UDP_PAYLOAD {
        return None;
    }
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());

    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let udp_csum = pseudo_checksum_v4(src.ip().octets(), dst.ip().octets(), 17, &pkt[20..]);
    let csum_val = if udp_csum == 0 { 0xffff } else { udp_csum };
    pkt[26..28].copy_from_slice(&csum_val.to_be_bytes());
    Some(pkt)
}

/// Builds a complete IPv4+UDP packet with valid IPv4 header and UDP checksums, clamping oversized payloads.
pub fn build_ipv4_udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let clamped = &payload[..payload.len().min(MAX_IPV4_UDP_PAYLOAD)];
    try_build_ipv4_udp_packet(src, dst, clamped).unwrap_or_default()
}

/// Builds a complete IPv6+UDP packet if `payload.len() <= 65_527`, avoiding u16 length truncation.
pub fn try_build_ipv6_udp_packet(
    src: SocketAddrV6,
    dst: SocketAddrV6,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_IPV6_UDP_PAYLOAD {
        return None;
    }
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; 40 + udp_len as usize];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src.ip().octets());
    pkt[24..40].copy_from_slice(&dst.ip().octets());

    pkt[40..42].copy_from_slice(&src.port().to_be_bytes());
    pkt[42..44].copy_from_slice(&dst.port().to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);

    let udp_csum = pseudo_checksum_v6(src.ip().octets(), dst.ip().octets(), 17, &pkt[40..]);
    let csum_val = if udp_csum == 0 { 0xffff } else { udp_csum };
    pkt[46..48].copy_from_slice(&csum_val.to_be_bytes());
    Some(pkt)
}

/// Builds a complete IPv6+UDP packet with valid UDP checksum, clamping oversized payloads.
pub fn build_ipv6_udp_packet(src: SocketAddrV6, dst: SocketAddrV6, payload: &[u8]) -> Vec<u8> {
    let clamped = &payload[..payload.len().min(MAX_IPV6_UDP_PAYLOAD)];
    try_build_ipv6_udp_packet(src, dst, clamped).unwrap_or_default()
}

/// Builds a TCP RST+ACK packet in response to a blocked TCP SYN or data segment.
pub fn build_tcp_rst_reply(req_pkt: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_ip_packet(req_pkt)?;
    let tcp = parsed.tcp?;
    if tcp.rst {
        return None;
    }

    let payload_len = parsed.total_len.saturating_sub(parsed.payload_offset) as u32;
    let ack_inc = if tcp.syn || tcp.fin {
        1u32
    } else {
        payload_len.max(1)
    };
    let reply_seq = if tcp.ack { tcp.ack_num } else { 0 };
    let reply_ack = tcp.seq.wrapping_add(ack_inc);

    let mut tcp_hdr = [0u8; 20];
    tcp_hdr[0..2].copy_from_slice(&parsed.dst_port.to_be_bytes());
    tcp_hdr[2..4].copy_from_slice(&parsed.src_port.to_be_bytes());
    tcp_hdr[4..8].copy_from_slice(&reply_seq.to_be_bytes());
    tcp_hdr[8..12].copy_from_slice(&reply_ack.to_be_bytes());
    tcp_hdr[12] = 0x50; // 20 bytes
    tcp_hdr[13] = 0x14; // RST | ACK

    match (parsed.dst_ip, parsed.src_ip) {
        (IpAddr::V4(s_ip), IpAddr::V4(d_ip)) => {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&s_ip.octets());
            pkt[16..20].copy_from_slice(&d_ip.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            pkt[20..40].copy_from_slice(&tcp_hdr);
            let tcp_csum = pseudo_checksum_v4(s_ip.octets(), d_ip.octets(), 6, &pkt[20..40]);
            pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s_ip), IpAddr::V6(d_ip)) => {
            let mut pkt = vec![0u8; 60];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s_ip.octets());
            pkt[24..40].copy_from_slice(&d_ip.octets());
            pkt[40..60].copy_from_slice(&tcp_hdr);
            let tcp_csum = pseudo_checksum_v6(s_ip.octets(), d_ip.octets(), 6, &pkt[40..60]);
            pkt[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Builds an ICMPv4 Destination Unreachable (Port Unreachable, Type 3 Code 3) or
/// ICMPv6 Destination Unreachable (Port Unreachable, Type 1 Code 4) packet.
pub fn build_icmp_port_unreachable(req_pkt: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_ip_packet(req_pkt)?;
    if !matches!(parsed.proto, L4Proto::Udp | L4Proto::Tcp) {
        return None;
    }
    match (parsed.dst_ip, parsed.src_ip) {
        (IpAddr::V4(s_ip), IpAddr::V4(d_ip)) => {
            let quoted_len = req_pkt
                .len()
                .min(parsed.l4_offset.saturating_add(8))
                .min(576usize.saturating_sub(28));
            if quoted_len < 20 {
                return None;
            }
            let total_len = (20 + 8 + quoted_len) as u16;
            let mut pkt = vec![0u8; total_len as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1; // ICMP
            pkt[12..16].copy_from_slice(&s_ip.octets());
            pkt[16..20].copy_from_slice(&d_ip.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20] = 3; // Destination Unreachable
            pkt[21] = 3; // Port Unreachable
            pkt[28..].copy_from_slice(&req_pkt[..quoted_len]);
            let icmp_csum = internet_checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s_ip), IpAddr::V6(d_ip)) => {
            let quoted_len = req_pkt.len().min(1232);
            if quoted_len < 40 {
                return None;
            }
            let icmp_len = (8 + quoted_len) as u16;
            let mut pkt = vec![0u8; 40 + icmp_len as usize];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&icmp_len.to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s_ip.octets());
            pkt[24..40].copy_from_slice(&d_ip.octets());

            pkt[40] = 1; // Destination Unreachable
            pkt[41] = 4; // Port Unreachable
            pkt[48..].copy_from_slice(&req_pkt[..quoted_len]);
            let icmp_csum = pseudo_checksum_v6(s_ip.octets(), d_ip.octets(), 58, &pkt[40..]);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Builds an ICMPv4 Fragmentation Needed (PTB) or ICMPv6 Packet Too Big reply when MTU is exceeded.
pub fn build_icmp_ptb(req_pkt: &[u8], next_hop_mtu: u16) -> Option<Vec<u8>> {
    let parsed = parse_ip_packet(req_pkt)?;
    match (parsed.dst_ip, parsed.src_ip) {
        (IpAddr::V4(s_ip), IpAddr::V4(d_ip)) => {
            let quoted_len = req_pkt
                .len()
                .min(parsed.l4_offset.saturating_add(8))
                .min(576 - 28);
            let total_len = (20 + 8 + quoted_len) as u16;
            let mut pkt = vec![0u8; total_len as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1; // ICMP
            pkt[12..16].copy_from_slice(&s_ip.octets());
            pkt[16..20].copy_from_slice(&d_ip.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20] = 3; // Destination Unreachable
            pkt[21] = 4; // Fragmentation Needed
            pkt[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
            pkt[28..].copy_from_slice(&req_pkt[..quoted_len]);
            let icmp_csum = internet_checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s_ip), IpAddr::V6(d_ip)) => {
            let quoted_len = req_pkt.len().min(1232);
            let icmp_len = (8 + quoted_len) as u16;
            let mut pkt = vec![0u8; 40 + icmp_len as usize];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&icmp_len.to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s_ip.octets());
            pkt[24..40].copy_from_slice(&d_ip.octets());

            pkt[40] = 2; // Packet Too Big
            pkt[41] = 0;
            pkt[44..48].copy_from_slice(&u32::from(next_hop_mtu).to_be_bytes());
            pkt[48..].copy_from_slice(&req_pkt[..quoted_len]);
            let icmp_csum = pseudo_checksum_v6(s_ip.octets(), d_ip.octets(), 58, &pkt[40..]);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

pub(super) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn pseudo_checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    sum += u32::from(proto);
    sum += payload.len() as u32;
    let mut chunks = payload.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn pseudo_checksum_v6(src: [u8; 16], dst: [u8; 16], proto: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    sum += payload.len() as u32;
    sum += u32::from(proto);
    let mut chunks = payload.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
