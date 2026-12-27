mod desync_dns;
mod wg_proxy;
mod wg_roam;

pub(crate) fn build_synthetic_pq_client_hello(sni: &str, total_len: usize) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_ext_payload_len = 2 + 1 + 2 + sni_bytes.len();
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    exts.extend_from_slice(&((1 + 2 + sni_bytes.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    let base_hs_prefix_len = 4 + 2 + 32 + 1 + 4 + 2 + 2;
    let record_body_target = total_len.saturating_sub(5);
    let fixed_len = base_hs_prefix_len + exts.len() + 4;
    let pad_len = record_body_target.saturating_sub(fixed_len);
    exts.extend_from_slice(&0x0015u16.to_be_bytes());
    exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
    exts.resize(exts.len() + pad_len, 0xaa);

    let mut hs = Vec::with_capacity(record_body_target);
    hs.push(0x01); // ClientHello
    let hs_body_len = (2 + 32 + 1 + 4 + 2 + 2 + exts.len()) as u32;
    hs.extend_from_slice(&hs_body_len.to_be_bytes()[1..4]);
    hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hs.extend_from_slice(&[0x11u8; 32]); // random
    hs.push(0); // session_id_len
    hs.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
    hs.extend_from_slice(&[0x13, 0x01]);
    hs.push(1); // compression_methods_len
    hs.push(0);
    hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs.extend_from_slice(&exts);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

pub(crate) fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
