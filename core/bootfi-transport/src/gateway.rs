//! Bounded, unauthenticated Discord Gateway readiness check.
use crate::{
    compute_ws_accept_key, verify_ws_upgrade_headers, L7ProbeOutcome, L7ProbeSpec, TransportError,
};
use base64::Engine;
use bootfi_model::BlockRootCause;
use serde::Deserialize;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const HOST: &str = "gateway.discord.gg";
pub(crate) fn spec() -> L7ProbeSpec {
    L7ProbeSpec {
        http_path: "/".into(),
        ok_http_statuses: vec![101],
        geo_block_markers: vec![],
        check_geo_block: false,
        check_body_20kb: false,
    }
}

#[derive(Deserialize)]
struct Hello {
    op: u8,
    d: Details,
}
#[derive(Deserialize)]
struct Details {
    heartbeat_interval: u32,
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S) -> Result<u16, TransportError> {
    let key = base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 16]>());
    let req=format!("GET /?v=10&encoding=json HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n");
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;
    let bad = || TransportError::Protocol("invalid Gateway handshake".into());
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8192 {
            return Err(bad());
        }
        head.push(io.read_u8().await?);
    }
    let header = std::str::from_utf8(&head).map_err(|_| bad())?;
    let mut words = header.lines().next().ok_or_else(bad)?.split_whitespace();
    if words.next() != Some("HTTP/1.1") {
        return Err(bad());
    }
    let status = words
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(bad)?;
    if status != 101 {
        return Ok(status);
    }
    if !verify_ws_upgrade_headers(header, &compute_ws_accept_key(&key)) {
        return Err(bad());
    }
    let mut msg = Vec::new();
    for idx in 0..8 {
        let op = io.read_u8().await?;
        if op & 0x7f != u8::from(idx == 0) {
            return Err(bad());
        }
        let size = match io.read_u8().await? {
            126 => usize::from(io.read_u16().await?),
            n @ 0..=125 => usize::from(n),
            _ => return Err(bad()),
        };
        let offset = msg.len();
        if offset + size > 4096 {
            return Err(bad());
        }
        msg.resize(offset + size, 0);
        io.read_exact(&mut msg[offset..]).await?;
        if op & 128 != 0 {
            let hello: Hello = serde_json::from_slice(&msg).map_err(|_| bad())?;
            if hello.op != 10 || hello.d.heartbeat_interval == 0 {
                return Err(bad());
            }
            // End the diagnostic socket before Identify. No account token is needed.
            return Ok(101);
        }
    }
    Err(bad())
}

pub(crate) async fn probe<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    limit: Duration,
) -> L7ProbeOutcome {
    let (http_status, root_cause, detail) = match tokio::time::timeout(limit, exchange(io)).await {
        Ok(Ok(101)) => (Some(101), BlockRootCause::None, "Gateway Hello".into()),
        Ok(Ok(code)) => (
            Some(code),
            if code >= 500 || matches!(code, 401 | 403 | 429) {
                BlockRootCause::ServiceOutage
            } else {
                BlockRootCause::PathDpiTls
            },
            format!("Gateway HTTP {code}"),
        ),
        Ok(Err(error)) => (None, BlockRootCause::PathDpiTls, error.to_string()),
        Err(_) => (
            None,
            BlockRootCause::PathDpiTls,
            "Gateway Hello timeout".into(),
        ),
    };
    L7ProbeOutcome {
        retry_after: None,
        ok: http_status == Some(101),
        http_status,
        root_cause,
        detail,
        body_kb: 0,
        stalled_16k: false,
        http_dpi_redirect: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn requires_hello_after_upgrade() -> Result<(), Box<dyn std::error::Error>> {
        for (status, op, expected) in [
            (404, 10, false),
            (426, 10, false),
            (503, 10, false),
            (101, 2, false),
            (101, 10, true),
        ] {
            let (mut client, mut peer) = tokio::io::duplex(2048);
            let server = async {
                let mut req = [0; 1024];
                let n = peer.read(&mut req).await?;
                let text = std::str::from_utf8(&req[..n])?;
                assert!(!text.contains("telegram"));
                assert!(!text.contains("Authorization"));
                let key = text
                    .lines()
                    .find_map(|s| s.strip_prefix("Sec-WebSocket-Key: "))
                    .ok_or("no key")?;
                let response=format!("HTTP/1.1 {status} test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",compute_ws_accept_key(key));
                peer.write_all(response.as_bytes()).await?;
                let message = format!(r#"{{"op":{op},"d":{{"heartbeat_interval":41000}}}}"#);
                peer.write_all(&[129, message.len() as u8]).await?;
                peer.write_all(message.as_bytes()).await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (result, res) = tokio::join!(probe(&mut client, Duration::from_secs(1)), server);
            res?;
            assert_eq!(result.ok, expected);
            if status == 503 {
                assert_eq!(result.root_cause, BlockRootCause::ServiceOutage);
            }
        }
        Ok(())
    }
}
