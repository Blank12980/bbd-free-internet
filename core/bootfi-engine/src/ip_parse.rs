use bootfi_model::{FlowKey, TransportProto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeaderInfo {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub seq: u32,
    pub ack_num: u32,
    pub data_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: L4Proto,
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_offset: usize,
    pub payload_offset: usize,
    pub total_len: usize,
    pub tcp: Option<TcpHeaderInfo>,
}

impl ParsedIpPacket {
    pub fn flow_key(&self) -> Option<FlowKey> {
        let proto = match self.proto {
            L4Proto::Tcp => TransportProto::Tcp,
            L4Proto::Udp => TransportProto::Udp,
            _ => return None,
        };
        Some(FlowKey {
            proto,
            src_ip: self.src_ip,
            src_port: self.src_port,
            dst_ip: self.dst_ip,
            dst_port: self.dst_port,
        })
    }
}

/// Parses an IPv4 or IPv6 packet from TUN without panicking on malformed frames.
pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIpPacket> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => parse_ipv4(pkt),
        6 => parse_ipv6(pkt),
        _ => None,
    }
}

fn parse_ipv4(pkt: &[u8]) -> Option<ParsedIpPacket> {
    if pkt.len() < 20 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let proto_num = pkt[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
    let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    let mf_set = (pkt[6] & 0x20) != 0;
    if frag_off != 0 {
        return Some(ParsedIpPacket {
            src_ip,
            dst_ip,
            proto: L4Proto::Other(proto_num),
            src_port: 0,
            dst_port: 0,
            l4_offset: ihl,
            payload_offset: ihl,
            total_len,
            tcp: None,
        });
    }

    parse_l4(pkt, src_ip, dst_ip, proto_num, ihl, total_len, mf_set)
}

fn parse_ipv6(pkt: &[u8]) -> Option<ParsedIpPacket> {
    if pkt.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = 40usize.checked_add(payload_len)?;
    if total_len > pkt.len() {
        return None;
    }
    let mut proto_num = pkt[6];
    let mut offset = 40usize;
    let mut is_initial_fragment = false;
    // Skip common IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60).
    for _ in 0..8 {
        match proto_num {
            0 | 43 | 60 => {
                if offset + 8 > total_len {
                    return None;
                }
                proto_num = pkt[offset];
                let ext_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                offset = offset.checked_add(ext_len)?;
                if offset > total_len {
                    return None;
                }
            }
            44 => {
                if offset + 8 > total_len {
                    return None;
                }
                let next = pkt[offset];
                let frag_off_flags = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                offset += 8;
                proto_num = next;
                if (frag_off_flags & 0xfff8) != 0 {
                    let mut s = [0u8; 16];
                    let mut d = [0u8; 16];
                    s.copy_from_slice(&pkt[8..24]);
                    d.copy_from_slice(&pkt[24..40]);
                    return Some(ParsedIpPacket {
                        src_ip: IpAddr::V6(Ipv6Addr::from(s)),
                        dst_ip: IpAddr::V6(Ipv6Addr::from(d)),
                        proto: L4Proto::Other(proto_num),
                        src_port: 0,
                        dst_port: 0,
                        l4_offset: offset,
                        payload_offset: offset,
                        total_len,
                        tcp: None,
                    });
                }
                if (frag_off_flags & 0x0001) != 0 {
                    is_initial_fragment = true;
                }
            }
            _ => break,
        }
    }
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&pkt[8..24]);
    d.copy_from_slice(&pkt[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(s));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(d));

    parse_l4(
        pkt,
        src_ip,
        dst_ip,
        proto_num,
        offset,
        total_len,
        is_initial_fragment,
    )
}

fn parse_l4(
    pkt: &[u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto_num: u8,
    l4_offset: usize,
    total_len: usize,
    is_initial_fragment: bool,
) -> Option<ParsedIpPacket> {
    match proto_num {
        6 => {
            if l4_offset + 20 > total_len {
                return None;
            }
            let src_port = u16::from_be_bytes([pkt[l4_offset], pkt[l4_offset + 1]]);
            let dst_port = u16::from_be_bytes([pkt[l4_offset + 2], pkt[l4_offset + 3]]);
            let seq = u32::from_be_bytes([
                pkt[l4_offset + 4],
                pkt[l4_offset + 5],
                pkt[l4_offset + 6],
                pkt[l4_offset + 7],
            ]);
            let ack_num = u32::from_be_bytes([
                pkt[l4_offset + 8],
                pkt[l4_offset + 9],
                pkt[l4_offset + 10],
                pkt[l4_offset + 11],
            ]);
            let data_offset = ((pkt[l4_offset + 12] >> 4) as usize) * 4;
            if data_offset < 20 || l4_offset + data_offset > total_len {
                return None;
            }
            let flags = pkt[l4_offset + 13];
            Some(ParsedIpPacket {
                src_ip,
                dst_ip,
                proto: L4Proto::Tcp,
                src_port,
                dst_port,
                l4_offset,
                payload_offset: l4_offset + data_offset,
                total_len,
                tcp: Some(TcpHeaderInfo {
                    syn: (flags & 0x02) != 0,
                    ack: (flags & 0x10) != 0,
                    fin: (flags & 0x01) != 0,
                    rst: (flags & 0x04) != 0,
                    seq,
                    ack_num,
                    data_offset,
                }),
            })
        }
        17 => {
            if l4_offset + 8 > total_len {
                return None;
            }
            let src_port = u16::from_be_bytes([pkt[l4_offset], pkt[l4_offset + 1]]);
            let dst_port = u16::from_be_bytes([pkt[l4_offset + 2], pkt[l4_offset + 3]]);
            let udp_len = u16::from_be_bytes([pkt[l4_offset + 4], pkt[l4_offset + 5]]) as usize;
            if udp_len < 8 || (!is_initial_fragment && l4_offset + udp_len > total_len) {
                return None;
            }
            let effective_total = if is_initial_fragment {
                total_len
            } else {
                l4_offset + udp_len
            };
            Some(ParsedIpPacket {
                src_ip,
                dst_ip,
                proto: L4Proto::Udp,
                src_port,
                dst_port,
                l4_offset,
                payload_offset: l4_offset + 8,
                total_len: effective_total,
                tcp: None,
            })
        }
        1 | 58 => Some(ParsedIpPacket {
            src_ip,
            dst_ip,
            proto: L4Proto::Icmp,
            src_port: 0,
            dst_port: 0,
            l4_offset,
            payload_offset: l4_offset,
            total_len,
            tcp: None,
        }),
        other => Some(ParsedIpPacket {
            src_ip,
            dst_ip,
            proto: L4Proto::Other(other),
            src_port: 0,
            dst_port: 0,
            l4_offset,
            payload_offset: l4_offset,
            total_len,
            tcp: None,
        }),
    }
}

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

fn internet_checksum(data: &[u8]) -> u16 {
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

fn pseudo_checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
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

fn pseudo_checksum_v6(src: [u8; 16], dst: [u8; 16], proto: u8, payload: &[u8]) -> u16 {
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

/// Checks whether `ip` matches any parsed CIDR range in `cidrs`.
pub fn is_ip_in_cidrs(ip: IpAddr, cidrs: &[String]) -> bool {
    cidrs.iter().any(|raw| {
        raw.trim()
            .parse::<ipnet::IpNet>()
            .map(|net| net.contains(&ip))
            .unwrap_or(false)
    })
}

/// Rewrites source and/or destination IP in an IPv4 or IPv6 packet, updating L3 and L4 checksums.
pub fn rewrite_packet_ip(pkt: &mut [u8], new_src: Option<IpAddr>, new_dst: Option<IpAddr>) -> bool {
    let Some(parsed) = parse_ip_packet(pkt) else {
        return false;
    };
    let eff_src = new_src.unwrap_or(parsed.src_ip);
    let eff_dst = new_dst.unwrap_or(parsed.dst_ip);
    let l4 = parsed.l4_offset;
    let total_len = parsed.total_len;

    match (eff_src, eff_dst) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) if (pkt[0] >> 4) == 4 => {
            let old_s = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let old_d = [pkt[16], pkt[17], pkt[18], pkt[19]];
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            pkt[12..16].copy_from_slice(&s4.octets());
            pkt[16..20].copy_from_slice(&d4.octets());
            pkt[10..12].fill(0);
            let ip_csum = internet_checksum(&pkt[..ihl]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            let mf_set = (pkt[6] & 0x20) != 0;
            if frag_off == 0 && !mf_set {
                match parsed.proto {
                    L4Proto::Tcp if l4 + 20 <= total_len => {
                        pkt[l4 + 16..l4 + 18].fill(0);
                        let csum =
                            pseudo_checksum_v4(s4.octets(), d4.octets(), 6, &pkt[l4..total_len]);
                        pkt[l4 + 16..l4 + 18].copy_from_slice(&csum.to_be_bytes());
                    }
                    L4Proto::Udp if l4 + 8 <= total_len => {
                        pkt[l4 + 6..l4 + 8].fill(0);
                        let csum =
                            pseudo_checksum_v4(s4.octets(), d4.octets(), 17, &pkt[l4..total_len]);
                        let val = if csum == 0 { 0xffff } else { csum };
                        pkt[l4 + 6..l4 + 8].copy_from_slice(&val.to_be_bytes());
                    }
                    _ => {}
                }
            } else if frag_off == 0 && mf_set {
                // RFC 1624 incremental checksum adjustment for initial IPv4 fragment.
                match parsed.proto {
                    L4Proto::Tcp if l4 + 20 <= total_len => {
                        let c = u16::from_be_bytes([pkt[l4 + 16], pkt[l4 + 17]]);
                        let next =
                            rfc1624_update_addrs(c, &old_s, &s4.octets(), &old_d, &d4.octets());
                        pkt[l4 + 16..l4 + 18].copy_from_slice(&next.to_be_bytes());
                    }
                    L4Proto::Udp if l4 + 8 <= total_len => {
                        let c = u16::from_be_bytes([pkt[l4 + 6], pkt[l4 + 7]]);
                        if c != 0 {
                            let next =
                                rfc1624_update_addrs(c, &old_s, &s4.octets(), &old_d, &d4.octets());
                            let val = if next == 0 { 0xffff } else { next };
                            pkt[l4 + 6..l4 + 8].copy_from_slice(&val.to_be_bytes());
                        }
                    }
                    _ => {}
                }
            }
            true
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) if (pkt[0] >> 4) == 6 => {
            let mut old_s = [0u8; 16];
            let mut old_d = [0u8; 16];
            old_s.copy_from_slice(&pkt[8..24]);
            old_d.copy_from_slice(&pkt[24..40]);
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());
            let mut is_ipv6_fragment = false;
            let mut is_initial_v6_fragment = false;
            {
                let mut next_hdr = pkt[6];
                let mut off = 40usize;
                for _ in 0..8 {
                    match next_hdr {
                        0 | 43 | 60 => {
                            if off + 8 > total_len {
                                break;
                            }
                            next_hdr = pkt[off];
                            let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                            off = off.saturating_add(ext_len);
                        }
                        44 => {
                            if off + 4 <= total_len {
                                let frag_off_flags =
                                    u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                                if (frag_off_flags & 0xfff8) != 0 || (frag_off_flags & 0x0001) != 0
                                {
                                    is_ipv6_fragment = true;
                                    is_initial_v6_fragment = (frag_off_flags & 0xfff8) == 0
                                        && (frag_off_flags & 0x0001) != 0;
                                }
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
            if !is_ipv6_fragment {
                match parsed.proto {
                    L4Proto::Tcp if l4 + 20 <= total_len => {
                        pkt[l4 + 16..l4 + 18].fill(0);
                        let csum =
                            pseudo_checksum_v6(s6.octets(), d6.octets(), 6, &pkt[l4..total_len]);
                        pkt[l4 + 16..l4 + 18].copy_from_slice(&csum.to_be_bytes());
                    }
                    L4Proto::Udp if l4 + 8 <= total_len => {
                        pkt[l4 + 6..l4 + 8].fill(0);
                        let csum =
                            pseudo_checksum_v6(s6.octets(), d6.octets(), 17, &pkt[l4..total_len]);
                        let val = if csum == 0 { 0xffff } else { csum };
                        pkt[l4 + 6..l4 + 8].copy_from_slice(&val.to_be_bytes());
                    }
                    L4Proto::Icmp if l4 + 4 <= total_len => {
                        pkt[l4 + 2..l4 + 4].fill(0);
                        let csum =
                            pseudo_checksum_v6(s6.octets(), d6.octets(), 58, &pkt[l4..total_len]);
                        pkt[l4 + 2..l4 + 4].copy_from_slice(&csum.to_be_bytes());
                    }
                    _ => {}
                }
            } else if is_initial_v6_fragment {
                match parsed.proto {
                    L4Proto::Tcp if l4 + 20 <= total_len => {
                        let c = u16::from_be_bytes([pkt[l4 + 16], pkt[l4 + 17]]);
                        let next =
                            rfc1624_update_addrs(c, &old_s, &s6.octets(), &old_d, &d6.octets());
                        pkt[l4 + 16..l4 + 18].copy_from_slice(&next.to_be_bytes());
                    }
                    L4Proto::Udp if l4 + 8 <= total_len => {
                        let c = u16::from_be_bytes([pkt[l4 + 6], pkt[l4 + 7]]);
                        let next =
                            rfc1624_update_addrs(c, &old_s, &s6.octets(), &old_d, &d6.octets());
                        let val = if next == 0 { 0xffff } else { next };
                        pkt[l4 + 6..l4 + 8].copy_from_slice(&val.to_be_bytes());
                    }
                    L4Proto::Icmp if l4 + 4 <= total_len => {
                        let c = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
                        let next =
                            rfc1624_update_addrs(c, &old_s, &s6.octets(), &old_d, &d6.octets());
                        pkt[l4 + 2..l4 + 4].copy_from_slice(&next.to_be_bytes());
                    }
                    _ => {}
                }
            }
            true
        }
        _ => false,
    }
}

fn rfc1624_update_addrs(
    old_csum: u16,
    old_src: &[u8],
    new_src: &[u8],
    old_dst: &[u8],
    new_dst: &[u8],
) -> u16 {
    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
    let mut sum = u32::from(!old_csum);
    for (o, n) in old_src
        .chunks_exact(2)
        .zip(new_src.chunks_exact(2))
        .chain(old_dst.chunks_exact(2).zip(new_dst.chunks_exact(2)))
    {
        let m = u16::from_be_bytes([o[0], o[1]]);
        let m_prime = u16::from_be_bytes([n[0], n[1]]);
        sum += u32::from(!m) + u32::from(m_prime);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_non_initial_fragment_does_not_parse_l4_ports() {
        let mut pkt = vec![0u8; 40 + 8 + 8];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&16u16.to_be_bytes());
        pkt[6] = 44; // Fragment header
        pkt[7] = 64;
        pkt[40] = 17; // Next Header = UDP
                      // Fragment offset = 1 (8 bytes) -> 0x0008
        pkt[42..44].copy_from_slice(&0x0008u16.to_be_bytes());
        pkt[48..50].copy_from_slice(&1234u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&53u16.to_be_bytes());
        let Some(parsed) = parse_ip_packet(&pkt) else {
            panic!("parse failed");
        };
        assert_eq!(parsed.proto, L4Proto::Other(17));
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
    }

    #[test]
    fn ipv4_non_initial_fragment_does_not_parse_l4_or_corrupt_payload() {
        let mut pkt = vec![0u8; 20 + 8];
        pkt[0] = 0x45;
        let total_len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        // Offset = 1 (8 bytes) -> 0x0001
        pkt[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let orig_payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        pkt[20..28].copy_from_slice(&orig_payload);
        let Some(parsed) = parse_ip_packet(&pkt) else {
            panic!("parse failed");
        };
        assert_eq!(parsed.proto, L4Proto::Other(17));
        assert_eq!(parsed.src_port, 0);
        assert_eq!(parsed.dst_port, 0);
        assert!(rewrite_packet_ip(
            &mut pkt,
            Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2))),
            None
        ));
        assert_eq!(&pkt[20..28], &orig_payload);
    }

    #[test]
    fn icmpv4_ptb_quotes_full_ip_header_plus_8_bytes_with_options() {
        // IPv4 header with IHL=6 (24 bytes) + 8-byte UDP header = 32 bytes quoted.
        let mut pkt = vec![0u8; 24 + 8];
        pkt[0] = 0x46;
        pkt[2..4].copy_from_slice(&(32u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        pkt[16..20].copy_from_slice(&[203, 0, 113, 1]);
        pkt[24..26].copy_from_slice(&5555u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&443u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&8u16.to_be_bytes());
        let Some(ptb) = build_icmp_ptb(&pkt, 1280) else {
            panic!("build_icmp_ptb returned None");
        };
        assert_eq!(ptb.len(), 20 + 8 + 32);
    }

    #[test]
    fn iter2_udp_length_validation_and_ipv6_fragment_rewrite() {
        // UDP length < 8 must be rejected.
        let mut short_udp = vec![0u8; 20 + 8];
        short_udp[0] = 0x45;
        short_udp[2..4].copy_from_slice(&(28u16).to_be_bytes());
        short_udp[9] = 17;
        short_udp[12..16].copy_from_slice(&[10, 0, 0, 1]);
        short_udp[16..20].copy_from_slice(&[8, 8, 8, 8]);
        short_udp[24..26].copy_from_slice(&4u16.to_be_bytes());
        assert!(parse_ip_packet(&short_udp).is_none());

        // UDP length exceeding IP total length must be rejected.
        let mut over_udp = short_udp.clone();
        over_udp[24..26].copy_from_slice(&64u16.to_be_bytes());
        assert!(parse_ip_packet(&over_udp).is_none());

        // Trailing IPv4 padding after valid UDP length trims parsed total_len.
        let mut padded_udp = vec![0u8; 20 + 12];
        padded_udp[0] = 0x45;
        padded_udp[2..4].copy_from_slice(&(32u16).to_be_bytes());
        padded_udp[9] = 17;
        padded_udp[12..16].copy_from_slice(&[10, 0, 0, 1]);
        padded_udp[16..20].copy_from_slice(&[8, 8, 8, 8]);
        padded_udp[20..22].copy_from_slice(&5555u16.to_be_bytes());
        padded_udp[22..24].copy_from_slice(&53u16.to_be_bytes());
        padded_udp[24..26].copy_from_slice(&8u16.to_be_bytes());
        let Some(parsed) = parse_ip_packet(&padded_udp) else {
            panic!("valid padded UDP should parse");
        };
        assert_eq!(parsed.total_len, 28);

        // IPv6 non-initial fragment rewrite updates src IP without corrupting fragment bytes.
        let mut v6 = vec![0u8; 40 + 8 + 8];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&(16u16).to_be_bytes());
        v6[6] = 44; // Fragment header
        v6[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        v6[24..40]
            .copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
        v6[40] = 17; // UDP
        v6[42..44].copy_from_slice(&0x0008u16.to_be_bytes()); // offset=1, MF=0
        let payload = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        v6[48..56].copy_from_slice(&payload);
        assert!(rewrite_packet_ip(
            &mut v6,
            None,
            Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)))
        ));
        assert_eq!(&v6[48..56], &payload);
    }

    #[test]
    fn iter3_initial_udp_fragments_parse_and_update_checksum_rfc1624() {
        // Build a full IPv4 UDP packet and split conceptually into an initial fragment with MF=1.
        let full_v4 = build_ipv4_udp_packet(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40000),
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
            &[0x11u8; 32],
        );
        let full_v4_csum = u16::from_be_bytes([full_v4[26], full_v4[27]]);
        // Truncate payload to 16 bytes inside initial fragment (udp_len stays 40 > 24).
        let mut frag_v4 = full_v4[..20 + 8 + 16].to_vec();
        let frag_len = frag_v4.len() as u16;
        frag_v4[2..4].copy_from_slice(&frag_len.to_be_bytes());
        frag_v4[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // offset=0, MF=1
        frag_v4[10..12].fill(0);
        let ip_c = internet_checksum(&frag_v4[..20]);
        frag_v4[10..12].copy_from_slice(&ip_c.to_be_bytes());
        let Some(p4) = parse_ip_packet(&frag_v4) else {
            panic!("initial IPv4 UDP fragment should parse");
        };
        assert_eq!(p4.proto, L4Proto::Udp);
        assert_eq!(p4.total_len, frag_v4.len());

        let new_src_v4 = Ipv4Addr::new(198, 18, 0, 99);
        assert!(rewrite_packet_ip(
            &mut frag_v4,
            Some(IpAddr::V4(new_src_v4)),
            None
        ));
        let expected_v4 = build_ipv4_udp_packet(
            SocketAddrV4::new(new_src_v4, 40000),
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
            &[0x11u8; 32],
        );
        let expected_v4_csum = u16::from_be_bytes([expected_v4[26], expected_v4[27]]);
        assert_ne!(full_v4_csum, expected_v4_csum);
        assert_eq!(
            u16::from_be_bytes([frag_v4[26], frag_v4[27]]),
            expected_v4_csum
        );

        // Initial IPv6 UDP fragment with Fragment Header (offset=0, MF=1).
        let old_s6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let new_s6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 99);
        let d6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let full_v6 = build_ipv6_udp_packet(
            SocketAddrV6::new(old_s6, 40000, 0, 0),
            SocketAddrV6::new(d6, 53, 0, 0),
            &[0x22u8; 32],
        );
        let mut frag_v6 = Vec::with_capacity(40 + 8 + 8 + 16);
        frag_v6.extend_from_slice(&full_v6[..40]);
        frag_v6[4..6].copy_from_slice(&(32u16).to_be_bytes());
        frag_v6[6] = 44; // Fragment header
        frag_v6.extend_from_slice(&[17, 0, 0x00, 0x01, 0, 0, 0, 1]); // NH=UDP, offset=0, MF=1
        frag_v6.extend_from_slice(&full_v6[40..40 + 8 + 16]);
        let Some(p6) = parse_ip_packet(&frag_v6) else {
            panic!("initial IPv6 UDP fragment should parse");
        };
        assert_eq!(p6.proto, L4Proto::Udp);
        assert_eq!(p6.total_len, frag_v6.len());

        assert!(rewrite_packet_ip(
            &mut frag_v6,
            Some(IpAddr::V6(new_s6)),
            None
        ));
        let expected_v6 = build_ipv6_udp_packet(
            SocketAddrV6::new(new_s6, 40000, 0, 0),
            SocketAddrV6::new(d6, 53, 0, 0),
            &[0x22u8; 32],
        );
        assert_eq!(
            u16::from_be_bytes([frag_v6[48 + 6], frag_v6[48 + 7]]),
            u16::from_be_bytes([expected_v6[40 + 6], expected_v6[40 + 7]])
        );
    }
}
