use super::stream::TelegramWsStream;
use super::ws_protocol::TelegramWsEvent;
use crate::error::TransportError;
use rand::RngCore;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::crypto_dc::*;

/// Splits batched MTProto abridged messages into individual encrypted WebSocket payloads.
#[derive(Debug, Clone)]
pub struct MtprotoAbridgedSplitter {
    cipher: Aes256Ctr,
    remaining_in_msg: usize,
    pending_ext_hdr: [u8; 4],
    pending_ext_len: u8,
}

impl MtprotoAbridgedSplitter {
    pub(super) fn from_keystream_post_init(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let mut cipher = Aes256Ctr::new(key, iv);
        let _ = cipher.keystream_bytes(64);
        Self {
            cipher,
            remaining_in_msg: 0,
            pending_ext_hdr: [0u8; 4],
            pending_ext_len: 0,
        }
    }

    pub fn split_chunk(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut plain = chunk.to_vec();
        self.cipher.apply_keystream(&mut plain);

        let mut boundaries = Vec::new();
        let mut pos = 0usize;

        while pos < plain.len() {
            if self.remaining_in_msg > 0 {
                let take = self.remaining_in_msg.min(plain.len() - pos);
                pos += take;
                self.remaining_in_msg -= take;
                if self.remaining_in_msg == 0 {
                    boundaries.push(pos);
                }
                continue;
            }

            if self.pending_ext_len > 0 {
                let need = 4 - usize::from(self.pending_ext_len);
                let take = need.min(plain.len() - pos);
                let start = usize::from(self.pending_ext_len);
                self.pending_ext_hdr[start..start + take].copy_from_slice(&plain[pos..pos + take]);
                self.pending_ext_len += take as u8;
                pos += take;
                if self.pending_ext_len < 4 {
                    break;
                }
                self.pending_ext_len = 0;
                let msg_words = (self.pending_ext_hdr[1] as usize)
                    | ((self.pending_ext_hdr[2] as usize) << 8)
                    | ((self.pending_ext_hdr[3] as usize) << 16);
                let msg_len = msg_words * 4;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
                continue;
            }

            // Bit 7 (0x80) is the MTProto Abridged Quick-ACK flag.
            let tag = plain[pos] & 0x7f;
            if tag == 0x7f {
                let avail_hdr = plain.len() - pos;
                if avail_hdr < 4 {
                    self.pending_ext_hdr[..avail_hdr].copy_from_slice(&plain[pos..]);
                    self.pending_ext_len = avail_hdr as u8;
                    break;
                }
                let msg_words = (plain[pos + 1] as usize)
                    | ((plain[pos + 2] as usize) << 8)
                    | ((plain[pos + 3] as usize) << 16);
                let msg_len = msg_words * 4;
                pos += 4;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
            } else {
                let msg_len = (tag as usize) * 4;
                pos += 1;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
            }
        }

        if boundaries.len() <= 1 && (boundaries.is_empty() || boundaries[0] == chunk.len()) {
            return vec![chunk.to_vec()];
        }

        let mut out = Vec::with_capacity(boundaries.len() + 1);
        let mut prev = 0usize;
        for b in boundaries {
            if b > prev && b <= chunk.len() {
                out.push(chunk[prev..b].to_vec());
                prev = b;
            }
        }
        if prev < chunk.len() {
            out.push(chunk[prev..].to_vec());
        }
        if out.is_empty() {
            out.push(chunk.to_vec());
        }
        out
    }
}

pub struct MtprotoInitInfo {
    pub dc_id: u8,
    pub is_media: bool,
    pub is_abridged: bool,
    pub patched_init: Vec<u8>,
    pub splitter: Option<MtprotoAbridgedSplitter>,
}

/// Detects an obfuscated2 MTProto 64-byte init packet, resolves `(dc_id, is_media)`, and ensures
/// bytes `[60..62]` encode `dc_id` so Telegram's WebSocket relay can route the session.
pub fn parse_and_patch_mtproto_init(initial: &[u8], dst_ip: IpAddr) -> Option<MtprotoInitInfo> {
    if initial.len() < 64 {
        return None;
    }
    // Reject standard TLS ClientHello or HTTP requests quickly.
    if (initial[0] == 0x16 && initial[1] == 0x03)
        || initial.starts_with(b"GET ")
        || initial.starts_with(b"POST ")
        || initial.starts_with(b"HEAD ")
    {
        return None;
    }

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&initial[8..40]);
    iv.copy_from_slice(&initial[40..56]);

    let mut ks_cipher = Aes256Ctr::new(&key, &iv);
    let ks = ks_cipher.keystream_bytes(64);
    let mut dec = [0u8; 64];
    for i in 0..64 {
        dec[i] = initial[i] ^ ks[i];
    }

    let proto_tag = &dec[56..60];
    let is_abridged = proto_tag == [0xef, 0xef, 0xef, 0xef];
    let is_mtproto_tag = is_abridged
        || proto_tag == [0xee, 0xee, 0xee, 0xee]
        || proto_tag == [0xdd, 0xdd, 0xdd, 0xdd];
    if !is_mtproto_tag {
        return None;
    }

    let raw_dc = i16::from_le_bytes([dec[60], dec[61]]);
    let abs_dc = raw_dc.unsigned_abs();
    let (dc_id, is_media, needs_patch) = if (1..=5).contains(&abs_dc) {
        (abs_dc as u8, raw_dc < 0, false)
    } else if abs_dc == 203 {
        (2, raw_dc < 0, true)
    } else {
        let (mapped_dc, mapped_media) = telegram_ip_to_dc(dst_ip)?;
        (mapped_dc, mapped_media, true)
    };

    let mut patched_init = initial.to_vec();
    if needs_patch {
        let signed_dc: i16 = if is_media {
            -i16::from(dc_id)
        } else {
            i16::from(dc_id)
        };
        let le = signed_dc.to_le_bytes();
        patched_init[60] = ks[60] ^ le[0];
        patched_init[61] = ks[61] ^ le[1];
    }

    let splitter = if is_abridged {
        Some(MtprotoAbridgedSplitter::from_keystream_post_init(&key, &iv))
    } else {
        None
    };

    Some(MtprotoInitInfo {
        dc_id,
        is_media,
        is_abridged,
        patched_init,
        splitter,
    })
}

/// End-to-end obfuscated2 MTProto `req_pq_multi#be7e8ef1` handshake probe payload.
pub struct MtprotoProbePayload {
    pub init: [u8; 64],
    pub request: [u8; 41],
    pub nonce: [u8; 16],
    pub decrypt_cipher: Aes256Ctr,
}

pub(super) fn is_forbidden_obfuscated2_prefix(init: &[u8; 64]) -> bool {
    if init[0] == 0xef || init[4..8] == [0u8; 4] || (init[0] == 0x16 && init[1] == 0x03) {
        return true;
    }
    let head4: [u8; 4] = [init[0], init[1], init[2], init[3]];
    matches!(
        &head4,
        b"HEAD" | b"POST" | b"GET " | b"OPTI" | [0xee, 0xee, 0xee, 0xee] | [0xdd, 0xdd, 0xdd, 0xdd]
    )
}

/// Builds a fresh 64-byte obfuscated2 abridged init header, 41-byte encrypted `req_pq_multi`,
/// 16-byte nonce, and server->client AES-256-CTR decryptor cipher for DC routing verification.
pub fn build_mtproto_req_pq_multi_probe(dc_id: u8) -> MtprotoProbePayload {
    let mut rng = rand::thread_rng();
    let mut init = [0u8; 64];
    rng.fill_bytes(&mut init);
    while is_forbidden_obfuscated2_prefix(&init) {
        let mut head = [0u8; 8];
        rng.fill_bytes(&mut head);
        init[..8].copy_from_slice(&head);
    }

    init[56..60].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
    let effective_dc = if (1..=5).contains(&dc_id) {
        i16::from(dc_id)
    } else {
        2
    };
    init[60..62].copy_from_slice(&effective_dc.to_le_bytes());

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&init[8..40]);
    iv.copy_from_slice(&init[40..56]);
    let mut enc = Aes256Ctr::new(&key, &iv);

    let mut enc_init = init;
    enc.apply_keystream(&mut enc_init);
    init[56..64].copy_from_slice(&enc_init[56..64]);

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = init[55 - i];
    }
    let mut dec_key = [0u8; 32];
    let mut dec_iv = [0u8; 16];
    dec_key.copy_from_slice(&rev[..32]);
    dec_iv.copy_from_slice(&rev[32..48]);
    let decrypt_cipher = Aes256Ctr::new(&dec_key, &dec_iv);

    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce);

    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let msg_id = (unix_secs << 32) & !3u64;

    let mut request = [0u8; 41];
    request[0] = 0x0a; // Abridged length: 10 words = 40 bytes
    request[1..9].copy_from_slice(&0u64.to_le_bytes()); // auth_key_id = 0
    request[9..17].copy_from_slice(&msg_id.to_le_bytes());
    request[17..21].copy_from_slice(&20u32.to_le_bytes()); // message_data_length = 20
    request[21..25].copy_from_slice(&0xbe7e_8ef1u32.to_le_bytes()); // req_pq_multi#be7e8ef1
    request[25..41].copy_from_slice(&nonce);
    enc.apply_keystream(&mut request);

    MtprotoProbePayload {
        init,
        request,
        nonce,
        decrypt_cipher,
    }
}

/// Validates a decrypted MTProto abridged frame for `resPQ#05162463` matching `expected_nonce`.
/// Returns `Ok(false)` when additional bytes are still needed, `Ok(true)` on genuine `resPQ`,
/// or `Err` on transport errors or mismatched/forged frames.
pub fn parse_mtproto_abridged_res_pq(
    plain: &[u8],
    expected_nonce: &[u8; 16],
) -> Result<bool, TransportError> {
    if plain.is_empty() {
        return Ok(false);
    }
    let first = plain[0];
    let (hdr, len) = if (first & 0x7f) == 0x7f {
        if plain.len() < 4 {
            return Ok(false);
        }
        let words = (plain[1] as usize) | ((plain[2] as usize) << 8) | ((plain[3] as usize) << 16);
        (4usize, words * 4)
    } else {
        let words = (first & 0x7f) as usize;
        (1usize, words * 4)
    };
    if len == 0 || len > 65_536 {
        return Err(TransportError::Protocol(format!(
            "Invalid MTProto abridged frame length {len}"
        )));
    }
    if plain.len() < hdr + len {
        return Ok(false);
    }

    let msg = &plain[hdr..hdr + len];
    if msg.len() == 4 {
        let code = i32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
        return Err(TransportError::Protocol(format!(
            "MTProto transport error {code}"
        )));
    }
    if msg.len() < 40 {
        return Err(TransportError::Protocol(format!(
            "Unexpected short MTProto frame ({} bytes)",
            msg.len()
        )));
    }
    if msg[0..8] != [0u8; 8] {
        return Err(TransportError::Protocol(
            "MTProto resPQ response had non-zero auth_key_id".to_string(),
        ));
    }
    let msg_data_len = u32::from_le_bytes([msg[16], msg[17], msg[18], msg[19]]) as usize;
    if msg_data_len < 20 || 20 + msg_data_len > msg.len() {
        return Err(TransportError::Protocol(
            "Invalid MTProto unencrypted message_data_length".to_string(),
        ));
    }
    let constructor = u32::from_le_bytes([msg[20], msg[21], msg[22], msg[23]]);
    if constructor != 0x0516_2463 {
        return Err(TransportError::Protocol(format!(
            "Unexpected MTProto constructor 0x{constructor:08x}"
        )));
    }
    if &msg[24..40] != expected_nonce {
        return Err(TransportError::Protocol(
            "MTProto resPQ nonce mismatch".to_string(),
        ));
    }
    Ok(true)
}

/// Performs an end-to-end obfuscated2 MTProto `req_pq_multi -> resPQ` probe over a raw TCP stream.
pub async fn verify_mtproto_over_tcp<S>(
    stream: &mut S,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let mut out = [0u8; 105];
    out[..64].copy_from_slice(&probe.init);
    out[64..].copy_from_slice(&probe.request);

    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, stream.write_all(&out))
        .await
        .map_err(|_| TransportError::Timeout("MTProto TCP write timed out".to_string()))??;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("MTProto TCP flush timed out".to_string()))??;

    let mut plain_buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 512];
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over TCP".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| TransportError::Timeout("MTProto resPQ read timed out".to_string()))??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF before MTProto resPQ over TCP".to_string(),
            ));
        }
        probe.decrypt_cipher.apply_keystream(&mut tmp[..n]);
        plain_buf.extend_from_slice(&tmp[..n]);
        if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
            return Ok(());
        }
    }
}

/// Performs an end-to-end obfuscated2 MTProto `req_pq_multi -> resPQ` probe over an upgraded
/// `TelegramWsStream` WebSocket connection.
pub async fn verify_mtproto_over_ws(
    ws: &mut TelegramWsStream,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError> {
    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, ws.send_binary(&probe.init))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS init send timed out".to_string()))??;
    tokio::time::timeout(timeout, ws.send_binary(&probe.request))
        .await
        .map_err(|_| {
            TransportError::Timeout("MTProto WS req_pq_multi send timed out".to_string())
        })??;

    let mut plain_buf = Vec::with_capacity(256);
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over WebSocket".to_string(),
            ));
        }
        match tokio::time::timeout(rem, ws.recv_event()).await {
            Ok(Ok(TelegramWsEvent::Binary(mut data))) => {
                probe.decrypt_cipher.apply_keystream(&mut data);
                plain_buf.extend_from_slice(&data);
                if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
                    return Ok(());
                }
            }
            Ok(Ok(TelegramWsEvent::Ping(p))) => {
                let rem_pong = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !rem_pong.is_zero() {
                    let _ = tokio::time::timeout(rem_pong, ws.send_pong(&p)).await;
                }
            }
            Ok(Ok(TelegramWsEvent::Close(_))) | Ok(Ok(TelegramWsEvent::Eof)) => {
                return Err(TransportError::Protocol(
                    "Telegram WS closed before MTProto resPQ".to_string(),
                ));
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                return Err(TransportError::Timeout(
                    "Timed out waiting for MTProto resPQ over WebSocket".to_string(),
                ));
            }
        }
    }
}
