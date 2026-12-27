use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use super::build::*;
use super::parse::*;
use super::rewrite::*;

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
    v6[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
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

#[test]
fn tcp_rst_icmp_ptb_port_unreach_cidrs_and_ipv6_ext_headers() {
    // Invalid short packet and unknown version.
    assert!(parse_ip_packet(&[]).is_none());
    assert!(parse_ip_packet(&[0x30; 20]).is_none());
    assert!(parse_ip_packet(&[0x44; 20]).is_none()); // IHL=4 < 5

    // Build IPv4 TCP SYN -> build_tcp_rst_reply + rewrite_packet_ip (TCP checksum).
    let mut syn4 = vec![0u8; 40];
    syn4[0] = 0x45;
    syn4[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn4[8] = 64;
    syn4[9] = 6;
    syn4[12..16].copy_from_slice(&[10, 88, 0, 1]);
    syn4[16..20].copy_from_slice(&[93, 184, 216, 34]);
    syn4[20..22].copy_from_slice(&45000u16.to_be_bytes());
    syn4[22..24].copy_from_slice(&443u16.to_be_bytes());
    syn4[24..28].copy_from_slice(&1234u32.to_be_bytes());
    syn4[32] = 0x50;
    syn4[33] = 0x02; // SYN
    let ip_csum = internet_checksum(&syn4[..20]);
    syn4[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    let tcp_csum = pseudo_checksum_v4([10, 88, 0, 1], [93, 184, 216, 34], 6, &syn4[20..40]);
    syn4[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

    let Some(rst4) = build_tcp_rst_reply(&syn4) else {
        panic!("rst4");
    };
    assert_eq!(rst4.len(), 40);
    assert_eq!(rst4[33], 0x14);
    assert!(build_tcp_rst_reply(&rst4).is_none()); // RST must not reply to RST
    assert!(rewrite_packet_ip(
        &mut syn4,
        Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2))),
        Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
    ));
    assert!(build_icmp_port_unreachable(&syn4).is_some());

    // IPv6 TCP SYN with Hop-by-Hop + Destination Options -> parse, RST, PTB, PortUnreach, rewrite.
    let mut syn6 = vec![0u8; 40 + 8 + 8 + 20];
    syn6[0] = 0x60;
    syn6[4..6].copy_from_slice(&(36u16).to_be_bytes());
    syn6[6] = 0; // Hop-by-Hop
    syn6[7] = 64;
    syn6[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
    syn6[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1).octets());
    syn6[40] = 60; // Destination Options
    syn6[48] = 6; // TCP
    syn6[56..58].copy_from_slice(&50000u16.to_be_bytes());
    syn6[58..60].copy_from_slice(&443u16.to_be_bytes());
    syn6[60..64].copy_from_slice(&500u32.to_be_bytes());
    syn6[68] = 0x50;
    syn6[69] = 0x02; // SYN
    let Some(parsed6) = parse_ip_packet(&syn6) else {
        panic!("parsed6");
    };
    assert_eq!(parsed6.proto, L4Proto::Tcp);
    assert_eq!(parsed6.dst_port, 443);
    let Some(rst6) = build_tcp_rst_reply(&syn6) else {
        panic!("rst6");
    };
    assert_eq!(rst6.len(), 60);
    assert_eq!(rst6[53], 0x14);
    assert!(build_icmp_ptb(&syn6, 1280).is_some());
    assert!(build_icmp_port_unreachable(&syn6).is_some());
    assert!(rewrite_packet_ip(
        &mut syn6,
        Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2))),
        Some(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))),
    ));

    // CIDR matching including invalid entries.
    let cidrs = vec![
        "10.0.0.0/8".to_string(),
        "2001:db8::/32".to_string(),
        "not-a-cidr".to_string(),
    ];
    assert!(is_ip_in_cidrs(
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        &cidrs
    ));
    assert!(!is_ip_in_cidrs(
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        &cidrs
    ));
    assert!(is_ip_in_cidrs(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
        &cidrs
    ));
}
