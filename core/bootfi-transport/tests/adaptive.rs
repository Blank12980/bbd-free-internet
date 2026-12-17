use bootfi_transport::{
    extract_tls_sni_host, prioritize_distinct_prefix_ips, split_tls_client_hello_record,
};
use std::{error::Error, net::IpAddr, sync::Arc};

#[test]
fn adaptive_reads_name_across_records() -> Result<(), Box<dyn Error>> {
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(Arc::new(cfg), "adaptive.example".try_into()?)?;
    let mut wire = Vec::new();
    client.write_tls(&mut wire)?;
    let (mut head, tail) = split_tls_client_hello_record(&wire, 2).ok_or("split failed")?;
    assert_eq!(extract_tls_sni_host(&head), None);
    assert!(!bootfi_transport::standalone_client_hello(&head));
    head.extend_from_slice(&tail);
    assert!(bootfi_transport::standalone_client_hello(&head));
    let mut early = head.clone();
    early.extend([23, 3, 3, 0, 1, 1]);
    assert!(!bootfi_transport::standalone_client_hello(&early));
    assert_eq!(
        extract_tls_sni_host(&head).as_deref(),
        Some("adaptive.example")
    );
    assert!(extract_tls_sni_host(&head[..head.len() - 1]).is_none());
    Ok(())
}

#[test]
fn adaptive_keeps_both_address_families() -> Result<(), Box<dyn Error>> {
    let v6: IpAddr = "2001:db8::1".parse()?;
    let mut candidates = vec![v6];
    candidates.extend((1..=6).map(|i| IpAddr::from([192, 0, 2, i])));
    let result = prioritize_distinct_prefix_ips(candidates, &[], 6);
    assert!(result[..3].contains(&v6));
    assert_eq!(result.len(), 6);
    Ok(())
}

#[test]
fn dns_only_reorders_verified_members_of_the_current_answer() -> Result<(), Box<dyn Error>> {
    use bootfi_transport::{build_dns_query, extract_dns_answers, order_verified_answers};
    let mut packet = build_dns_query(17, "test.example", 1)?;
    packet[2] = 0x81;
    packet[7] = 3;
    for octet in [8, 1, 9] {
        packet.extend([
            192, 12, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4, octet, octet, octet, octet,
        ]);
    }
    let before = packet.clone();
    let primary = IpAddr::from([9; 4]);
    let backup = IpAddr::from([8; 4]);
    assert!(order_verified_answers(&mut packet, "wrong.example", &[primary]).is_none());
    assert_eq!(packet, before);
    order_verified_answers(&mut packet, "test.example", &[IpAddr::from([4; 4])])
        .ok_or("missing order")?;
    assert_eq!(packet, before);
    order_verified_answers(&mut packet, "test.example", &[primary, backup])
        .ok_or("missing order")?;
    assert_eq!(
        extract_dns_answers(&packet),
        Some((vec![primary, backup, IpAddr::from([1; 4])], 2))
    );
    let mut short = before[..before.len() - 1].to_vec();
    assert!(order_verified_answers(&mut short, "test.example", &[primary]).is_none());
    assert_eq!(short, before[..before.len() - 1]);
    Ok(())
}
