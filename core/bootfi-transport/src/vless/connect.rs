//! Native `VLESS` v0 client (`TCP`/`REALITY`, `WS` for EdgeTunnel/CFnew, `XHTTP` H2/H1.1, and UDP).
//!
//! Wire format (VLESS v0):
//! - Request: `0x00 || uuid(16) || addons_len(0x00) || cmd(1=TCP, 2=UDP) || port_be16 || atyp || addr`
//!   where `atyp`: `1 = IPv4(4B)`, `2 = Domain(len+utf8)`, `3 = IPv6(16B)`.
//! - Response header (prepended once on first read): `0x00 || addons_len(1B) || addons`.
//! - UDP payload framing: `len_be16 || datagram_bytes`.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
    CLOUDFLARE_ALT_HTTP_PORTS,
};
use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::reality::{connect_reality_stream, parse_reality_params};
use crate::socket::SocketProtector;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wss_relay::{
    dial_relay_stream, resolve_relay_candidates, BoxedAsyncStream, RelayConnectMeta,
};
use crate::xhttp::{random_session_id, read_http_response_head};
use base64::Engine as _;
use bootfi_model::{LocalCompatProfile, VlessConfig, VlessTransport};
use rand::RngCore;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::carriers::*;
use super::wire_stream::*;

pub(super) async fn dial_vless_carrier(
    cfg: &VlessConfig,
    use_h2: bool,
    edge_override: Option<SocketAddr>,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let (mut addrs, saw_cf, blocked_cf) = resolve_relay_candidates(
        &cfg.host,
        cfg.port,
        cfg.allow_ipv6,
        edge_override,
        timeout,
        protector,
    )
    .await?;
    let mut last_err = TransportError::Protocol("VLESS server unreachable".to_string());
    let mut idx = 0usize;
    let mut cf_done = false;
    while idx < addrs.len() && idx < 6 {
        let (addr, is_edge, is_cf) = addrs[idx];
        idx += 1;
        let dial_res = if let Some(pbk) = cfg
            .reality_public_key_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let params = parse_reality_params(
                pbk,
                cfg.reality_short_id_hex.as_deref(),
                sni,
                cfg.fingerprint,
                cfg.sni_push_out,
            )?;
            let tcp = crate::socket::connect_tcp_protected(addr, timeout, protector, true).await?;
            let alpn: &[&[u8]] = if use_h2 { &[b"h2"] } else { &[b"http/1.1"] };
            connect_reality_stream(tcp, &params, alpn, timeout)
                .await
                .map(|s| (Box::new(s) as BoxedAsyncStream, None))
        } else if cfg.tls {
            let mut p = tls_profile.clone();
            p.alpn_http11 = !use_h2;
            p.alpn_h2 = use_h2;
            dial_relay_stream(
                crate::wss_relay::DialRelayStreamReq {
                    addr,
                    use_tls: true,
                    sni,
                    tls_profile: &p,
                    compat,
                    desync_mode: cfg.desync_mode,
                    outer_desync_override: None,
                    allow_outer_desync_cascade: true,
                    timeout,
                },
                protector,
            )
            .await
        } else {
            dial_relay_stream(
                crate::wss_relay::DialRelayStreamReq {
                    addr,
                    use_tls: false,
                    sni,
                    tls_profile,
                    compat,
                    desync_mode: cfg.desync_mode,
                    outer_desync_override: None,
                    allow_outer_desync_cascade: true,
                    timeout,
                },
                protector,
            )
            .await
        };

        match dial_res {
            Ok((s, used_outer)) => {
                return Ok((
                    s,
                    RelayConnectMeta {
                        connected_addr: addr,
                        used_edge_override: is_edge || is_cf,
                        used_cf_clean_edge: is_cf,
                        used_outer_desync: used_outer,
                    },
                ));
            }
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(e) => {
                last_err = e;
                if idx == addrs.len() && saw_cf && !cf_done {
                    cf_done = true;
                    let ports: &[u16] = if cfg.tls {
                        &CLOUDFLARE_ALT_HTTPS_PORTS
                    } else {
                        &CLOUDFLARE_ALT_HTTP_PORTS
                    };
                    for edge in discover_reachable_cloudflare_edge_with_ref(
                        blocked_cf,
                        ports,
                        timeout.min(Duration::from_millis(1200)),
                        protector,
                    )
                    .await
                    .into_iter()
                    .take(3)
                    {
                        if addrs.iter().all(|(e, _, _)| *e != edge) {
                            addrs.push((edge, true, true));
                        }
                    }
                }
            }
        }
    }
    Err(last_err)
}

pub(super) async fn upgrade_ws_stream(
    mut stream: BoxedAsyncStream,
    host_header: &str,
    path: &str,
    timeout: Duration,
) -> Result<BoxedAsyncStream, TransportError> {
    if host_header
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidConfig(
            "VLESS WS host_header or path contains invalid whitespace/control characters"
                .to_string(),
        ));
    }
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let expected_accept = crate::telegram_ws::compute_ws_accept_key(&ws_key);
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS WS upgrade write timed out".to_string()))??;
    let head = read_http_response_head(&mut stream, timeout, "VLESS WS").await?;
    if head.status != 101 {
        return Err(TransportError::Protocol(format!(
            "VLESS WS upgrade rejected with HTTP {}",
            head.status
        )));
    }
    let mut hdr_text = String::new();
    for (k, v) in &head.headers {
        hdr_text.push_str(k);
        hdr_text.push_str(": ");
        hdr_text.push_str(v);
        hdr_text.push_str("\r\n");
    }
    if !crate::telegram_ws::verify_ws_upgrade_headers(&hdr_text, &expected_accept) {
        return Err(TransportError::Protocol(
            "VLESS WS 101 missing valid Upgrade/Connection/Sec-WebSocket-Accept headers"
                .to_string(),
        ));
    }
    Ok(Box::new(SimpleWsStream::new(stream, head.leftover)))
}

pub(super) async fn open_vless_xhttp_h2_stream(
    carrier: BoxedAsyncStream,
    cfg: &VlessConfig,
    timeout: Duration,
) -> Result<BoxedAsyncStream, TransportError> {
    let (mut send_req, conn) = tokio::time::timeout(timeout, h2::client::handshake(carrier))
        .await
        .map_err(|_| TransportError::Timeout("VLESS XHTTP H2 handshake timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("VLESS XHTTP H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let raw_authority = cfg
        .host_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cfg.host);
    let authority = if raw_authority.contains(':') && !raw_authority.starts_with('[') {
        format!("[{raw_authority}]")
    } else {
        raw_authority.to_string()
    };
    let base_path_raw = cfg
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/xhttp");
    let base_path = if base_path_raw.starts_with('/') {
        base_path_raw.to_string()
    } else {
        format!("/{base_path_raw}")
    };
    let sid = random_session_id();
    let scheme = if cfg.tls
        || cfg
            .reality_public_key_b64
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        "https"
    } else {
        "http"
    };
    let uri = format!(
        "{scheme}://{authority}{}/{}",
        base_path.trim_end_matches('/'),
        sid
    );
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .body(())
        .map_err(|e| TransportError::InvalidConfig(format!("invalid XHTTP H2 request: {e}")))?;

    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| TransportError::Protocol(format!("VLESS XHTTP H2 send failed: {e}")))?;

    let (rx_tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(32);
    let (tx, mut tx_rx) = mpsc::channel::<H2UplinkMsg>(32);

    let writer = tokio::spawn(async move {
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                H2UplinkMsg::Data(chunk) => {
                    let mut off = 0usize;
                    while off < chunk.len() {
                        let rem = chunk.len() - off;
                        send_stream.reserve_capacity(rem);
                        let cap =
                            match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                                Some(Ok(c)) if c > 0 => c.min(rem),
                                _ => return,
                            };
                        if send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&chunk[off..off + cap]), false)
                            .is_err()
                        {
                            return;
                        }
                        off += cap;
                    }
                }
                H2UplinkMsg::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
                H2UplinkMsg::Close(reply) => {
                    let res = send_stream
                        .send_data(bytes::Bytes::new(), true)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
                    let _ = reply.send(res);
                    return;
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    });

    let reader = tokio::spawn(async move {
        let resp = match tokio::time::timeout(timeout, resp_fut).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("VLESS XHTTP H2 resp error: {e}"),
                    )))
                    .await;
                return;
            }
            Err(_) => {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "VLESS XHTTP H2 resp timeout",
                    )))
                    .await;
                return;
            }
        };
        if !resp.status().is_success() {
            let _ = rx_tx
                .send(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("VLESS XHTTP H2 unexpected HTTP {}", resp.status()),
                )))
                .await;
            return;
        }
        let mut body = resp.into_body();
        while let Some(item) = body.data().await {
            match item {
                Ok(chunk) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = body.flow_control().release_capacity(len);
                        if rx_tx.send(Ok(chunk.to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        )))
                        .await;
                    return;
                }
            }
        }
        let _ = rx_tx.send(Ok(Vec::new())).await;
    });

    Ok(Box::new(H2DuplexStream {
        rx,
        read_buf: VecDeque::new(),
        tx: Some(tx),
        pending_reserve: None,
        pending_flush: None,
        pending_close: None,
        eof: false,
        reader,
        writer,
    }))
}

/// Input bundle for `connect_vless_stream`.
pub struct VlessStreamConnectReq<'a> {
    pub cfg: &'a VlessConfig,
    pub uuid_str: &'a str,
    pub cmd: VlessCmd,
    pub target: &'a ProxyTarget,
    pub edge_override: Option<SocketAddr>,
    pub compat: &'a LocalCompatProfile,
    pub tls_profile: &'a TlsClientProfile,
    pub timeout: Duration,
}

/// Connects a `VLESS` v0 TCP stream over `TCP`/`REALITY`, `WS` (EdgeTunnel), or `XHTTP` (`H2`/`packet-up`).
pub async fn connect_vless_stream(
    req: VlessStreamConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(VlessStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let VlessStreamConnectReq {
        cfg,
        uuid_str,
        cmd,
        target,
        edge_override,
        compat,
        tls_profile,
        timeout,
    } = req;
    if let Some(flow) = cfg.flow.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Err(TransportError::InvalidConfig(format!(
            "VLESS flow '{flow}' is not supported; leave flow empty"
        )));
    }
    let uuid = parse_vless_uuid(uuid_str)?;

    let (mut carrier, meta) = match cfg.transport {
        VlessTransport::Tcp => {
            dial_vless_carrier(
                cfg,
                false,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?
        }
        VlessTransport::Ws => {
            let (raw, meta) = dial_vless_carrier(
                cfg,
                false,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?;
            let host_hdr = cfg
                .host_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&cfg.host);
            let path = cfg
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/");
            let ws = upgrade_ws_stream(raw, host_hdr, path, timeout).await?;
            (ws, meta)
        }
        VlessTransport::Xhttp => {
            let (raw, meta) = dial_vless_carrier(
                cfg,
                true,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?;
            let h2s = open_vless_xhttp_h2_stream(raw, cfg, timeout).await?;
            (h2s, meta)
        }
    };

    let req_hdr = encode_vless_request(&uuid, cmd, target)?;
    tokio::time::timeout(timeout, async {
        carrier.write_all(&req_hdr).await?;
        carrier.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS request header write timed out".to_string()))??;

    Ok((VlessStream::new(carrier), meta))
}

/// Opens a `VlessUdpTunnel` for relaying UDP datagrams (e.g. Discord/WhatsApp voice or DNS).
pub async fn connect_vless_udp(
    cfg: &VlessConfig,
    uuid_str: &str,
    target: &ProxyTarget,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<VlessUdpTunnel<BoxedAsyncStream>, TransportError> {
    if !cfg.udp_enabled {
        return Err(TransportError::UdpUnsupported);
    }
    let (stream, _) = connect_vless_stream(
        VlessStreamConnectReq {
            cfg,
            uuid_str,
            cmd: VlessCmd::Udp,
            target,
            edge_override: None,
            compat,
            tls_profile,
            timeout,
        },
        protector,
    )
    .await?;
    Ok(VlessUdpTunnel {
        stream,
        incoming: bytes::BytesMut::with_capacity(2048),
    })
}

/// Probes a `VLESS` node by completing an end-to-end TLS probe against `example.com:443`.
pub async fn probe_vless(
    cfg: &VlessConfig,
    uuid_str: &str,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 443,
    };
    let (stream, _) = connect_vless_stream(
        VlessStreamConnectReq {
            cfg,
            uuid_str,
            cmd: VlessCmd::Tcp,
            target: &target,
            edge_override: None,
            compat: &LocalCompatProfile::default(),
            tls_profile,
            timeout,
        },
        protector,
    )
    .await?;
    let mut inner_tls = connect_tls_stream(stream, "example.com", tls_profile, timeout).await?;
    tokio::time::timeout(timeout, async {
        inner_tls
            .write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await?;
        inner_tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS probe write timed out".to_string()))??;
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(timeout, inner_tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("VLESS probe read timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "VLESS probe did not receive valid HTTP response".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}
