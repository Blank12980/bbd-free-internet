use bootfi_model::{FlowKey, TransportProto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

pub(super) fn parse_ipv4(pkt: &[u8]) -> Option<ParsedIpPacket> {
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

pub(super) fn parse_ipv6(pkt: &[u8]) -> Option<ParsedIpPacket> {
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

pub(super) fn parse_l4(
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
