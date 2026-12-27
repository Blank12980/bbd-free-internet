use std::net::IpAddr;

use super::build::*;
use super::parse::*;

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

pub(super) fn rfc1624_update_addrs(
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
