use bootfi_model::LocalCompatProfile;
use std::io;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

fn find_tls_sni_mid_offset(rec_payload: &[u8]) -> Option<usize> {
    // Handshake: type(1)=0x01 ClientHello, len(3), legacy_ver(2), random(32) -> sid_len at 38
    if rec_payload.len() < 42 || rec_payload[0] != 0x01 {
        return None;
    }
    let mut pos = 38;
    let sid_len = *rec_payload.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *rec_payload.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(rec_payload.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([rec_payload[pos], rec_payload[pos + 1]]);
        let elen = u16::from_be_bytes([rec_payload[pos + 2], rec_payload[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 6 {
            let name_start = pos + 5;
            let name_end = pos + elen;
            if name_start < name_end {
                return Some(name_start + (name_end - name_start) / 2);
            }
        }
        pos += elen;
    }
    None
}

/// Splits a leading TLS ClientHello record into two valid 5-byte-framed TLS records.
/// Prefers splitting inside the SNI extension when present, preserving any trailing bytes.
pub fn split_tls_client_hello_record(
    data: &[u8],
    split_offset: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() || rec_len < 4 {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let trailing = &data[5 + rec_len..];
    let preferred = find_tls_sni_mid_offset(payload).unwrap_or(split_offset);
    let cut = preferred.clamp(2, rec_len - 2);
    let (p1, p2) = payload.split_at(cut);

    let mut r1 = Vec::with_capacity(5 + p1.len());
    r1.extend_from_slice(&[0x16, data[1], data[2]]);
    r1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
    r1.extend_from_slice(p1);

    let mut r2 = Vec::with_capacity(5 + p2.len() + trailing.len());
    r2.extend_from_slice(&[0x16, data[1], data[2]]);
    r2.extend_from_slice(&(p2.len() as u16).to_be_bytes());
    r2.extend_from_slice(p2);
    r2.extend_from_slice(trailing);

    Some((r1, r2))
}

/// Writes the first TCP payload chunk using userspace-safe local compatibility framing.
pub async fn write_tcp_initial_with_compat(
    stream: &mut TcpStream,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);

    if profile.tls_record_split {
        let split_at = profile.tcp_split_pos.unwrap_or(5).max(2);
        if let Some((r1, r2)) = split_tls_client_hello_record(payload, split_at) {
            stream.write_all(&r1).await?;
            stream.flush().await?;
            stream.write_all(&r2).await?;
            return stream.flush().await;
        }
    }

    if let Some(pos) = profile.tcp_split_pos {
        if pos > 0 && pos < payload.len() {
            let (first, second) = payload.split_at(pos);
            stream.write_all(first).await?;
            stream.flush().await?;
            stream.write_all(second).await?;
            return stream.flush().await;
        }
    }

    stream.write_all(payload).await
}

/// Builds a 1200-byte forged QUIC v2 Long Header decoy sharing DCID/SCID with a QUIC v1 Initial.
pub fn build_quic_v2_upgrade_decoy(real_quic_initial: &[u8]) -> Option<Vec<u8>> {
    // QUIC v1 Long Header: first byte has bit 0x80 set, version bytes [1..5] == 0x00000001
    if real_quic_initial.len() < 7 || (real_quic_initial[0] & 0x80) == 0 {
        return None;
    }
    if real_quic_initial[1..5] != [0x00, 0x00, 0x00, 0x01] {
        return None;
    }
    let dcid_len = real_quic_initial[5] as usize;
    let scid_len_idx = 6 + dcid_len;
    if scid_len_idx >= real_quic_initial.len() {
        return None;
    }
    let scid_len = real_quic_initial[scid_len_idx] as usize;
    let header_end = scid_len_idx + 1 + scid_len;
    if header_end > real_quic_initial.len() || dcid_len > 20 || scid_len > 20 {
        return None;
    }

    let mut out = vec![0u8; 1200];
    // QUIC v2 Initial header byte + version 0x6b3343cf + identical DCID/SCID
    out[0] = 0xd0;
    out[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    out[5..header_end].copy_from_slice(&real_quic_initial[5..header_end]);
    Some(out)
}

/// Sends userspace UDP compatibility datagrams strictly on QUIC Initial packets so ordinary UDP protocols are untouched.
pub async fn send_udp_with_compat(
    sock: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<usize> {
    let is_quic_v1_initial = payload.len() >= 120
        && (payload[0] & 0xf0) == 0xc0
        && payload[1..5] == [0x00, 0x00, 0x00, 0x01];

    if profile.quic_upgrade_v2 && is_quic_v1_initial {
        if let Some(decoy) = build_quic_v2_upgrade_decoy(payload) {
            let _ = sock.send_to(&decoy, target).await;
        }
    }

    if is_quic_v1_initial && profile.udp_decoy_count > 0 {
        let decoy = vec![0u8; 64.min(payload.len())];
        for _ in 0..profile.udp_decoy_count {
            let _ = sock.send_to(&decoy, target).await;
        }
    }

    if is_quic_v1_initial
        && profile.udplen_padding > 0
        && payload.len() + (profile.udplen_padding as usize) <= 1350
    {
        let mut padded = Vec::with_capacity(payload.len() + profile.udplen_padding as usize);
        padded.extend_from_slice(payload);
        padded.resize(payload.len() + profile.udplen_padding as usize, 0);
        sock.send_to(&padded, target).await
    } else {
        sock.send_to(payload, target).await
    }
}
