use crate::error::TransportError;
use rand::RngCore;
use std::net::IpAddr;

pub(super) const MAX_WS_FRAME_CHUNK: usize = 32_768;
pub(super) const MAX_WS_INCOMING_FRAME: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWssRelayUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub base_query: Option<String>,
    pub use_tls: bool,
}

/// Returns true only for loopback addresses when compiled with `test` or `test-loopback`.
#[inline]
pub fn allow_test_loopback(ip: IpAddr) -> bool {
    cfg!(any(test, feature = "test-loopback")) && ip.is_loopback()
}

/// Parses a `wss://` or `https://` relay endpoint URL into host, port, and normalized base path.
pub fn parse_wss_relay_url(raw: &str) -> Result<ParsedWssRelayUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(TransportError::InvalidConfig(
            "empty or malformed WSS relay URL".to_string(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, 80u16, r)
    } else {
        return Err(TransportError::InvalidConfig(
            "WSS relay URL must start with wss:// or https://".to_string(),
        ));
    };

    let (authority, path_raw) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/tunnel"),
    };
    let (host, port) = parse_authority(authority, default_port)?;
    if !use_tls {
        let is_test_loop = host.parse::<IpAddr>().is_ok_and(allow_test_loopback);
        if !is_test_loop {
            return Err(TransportError::InvalidConfig(
                "plaintext ws:// relay URLs are forbidden outside loopback tests".to_string(),
            ));
        }
    }
    let no_frag = path_raw.split('#').next().unwrap_or(path_raw);
    let (path_clean, base_query) = match no_frag.split_once('?') {
        Some((p, q)) => {
            let qt = q.trim();
            let norm_p = if p.is_empty() { "/tunnel" } else { p };
            (norm_p, (!qt.is_empty()).then(|| qt.to_string()))
        }
        None => (no_frag, None),
    };
    let base_path = if path_clean.is_empty() || path_clean == "/" {
        "/tunnel".to_string()
    } else {
        path_clean.to_string()
    };

    Ok(ParsedWssRelayUrl {
        host,
        port,
        base_path,
        base_query,
        use_tls,
    })
}

pub(crate) fn parse_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), TransportError> {
    if authority.is_empty() {
        return Err(TransportError::InvalidConfig(
            "missing WSS relay host".to_string(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(TransportError::InvalidConfig(
                "unclosed IPv6 host in WSS relay URL".to_string(),
            ));
        };
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok().filter(|&n| n > 0).ok_or_else(|| {
                TransportError::InvalidConfig("invalid WSS relay port".to_string())
            })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(TransportError::InvalidConfig(
                "invalid authority tail in WSS relay URL".to_string(),
            ));
        };
        return Ok((host, port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    TransportError::InvalidConfig("invalid WSS relay port".to_string())
                })?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((authority.to_string(), default_port))
}

pub(crate) fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn build_wss_tunnel_request_path(
    base_path: &str,
    target_host: &str,
    target_port: u16,
) -> String {
    build_wss_tunnel_request_path_with_query(base_path, None, target_host, target_port)
}

pub fn build_wss_tunnel_request_path_with_query(
    base_path: &str,
    base_query: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> String {
    let clean_base = if base_path.starts_with('/') {
        base_path
    } else {
        "/tunnel"
    };
    let enc_dst = encode_query_component(target_host);
    match base_query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => format!("{clean_base}?{q}&dst={enc_dst}&port={target_port}"),
        None => format!("{clean_base}?dst={enc_dst}&port={target_port}"),
    }
}

pub(super) fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    let len = payload.len();
    let header_len = if len <= 125 {
        6
    } else if len <= 65_535 {
        8
    } else {
        14
    };
    let mut frame = Vec::with_capacity(header_len + len);
    frame.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx & 3]);
    }
    frame
}

pub(super) enum DecodeFrameResult {
    NeedMore,
    Eof,
    Payload {
        opcode: u8,
        data: Vec<u8>,
        consumed: usize,
    },
    ProtocolError,
}

pub(super) fn try_decode_ws_server_frame(buf: &[u8]) -> DecodeFrameResult {
    if buf.len() < 2 {
        return DecodeFrameResult::NeedMore;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let mut pos = 2usize;
    let payload_len: usize = match b1 & 0x7f {
        126 => {
            if buf.len() < 4 {
                return DecodeFrameResult::NeedMore;
            }
            pos = 4;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        }
        127 => {
            if buf.len() < 10 {
                return DecodeFrameResult::NeedMore;
            }
            pos = 10;
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if raw_len > MAX_WS_INCOMING_FRAME as u64 {
                return DecodeFrameResult::ProtocolError;
            }
            raw_len as usize
        }
        small => small as usize,
    };

    if payload_len > MAX_WS_INCOMING_FRAME || (opcode >= 0x8 && (!fin || payload_len > 125)) {
        return DecodeFrameResult::ProtocolError;
    }

    let mask_offset = if masked { 4 } else { 0 };
    let total = pos + mask_offset + payload_len;
    if buf.len() < total {
        return DecodeFrameResult::NeedMore;
    }

    let mut data = buf[pos + mask_offset..total].to_vec();
    if masked {
        let mask = &buf[pos..pos + 4];
        for (idx, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }

    if opcode == 0x8 {
        return DecodeFrameResult::Eof;
    }

    DecodeFrameResult::Payload {
        opcode,
        data,
        consumed: total,
    }
}
