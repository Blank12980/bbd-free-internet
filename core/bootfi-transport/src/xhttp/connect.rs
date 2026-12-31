//! SplitHTTP (`XHTTP` `packet-up`) relay transport with STMS uplink chunk sizing,
//! optional asymmetric downlink streaming URL, and XMUX connection rotation budgets.

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{encode_query_component, RelayConnectMeta};
use bootfi_model::{LocalCompatProfile, XhttpRelayConfig};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::stream::*;
use super::url_http::*;

/// Input bundle for `connect_xhttp_relay_with_options` and `connect_xhttp_relay`.
pub struct XhttpRelayConnectReq<'a> {
    pub cfg: &'a XhttpRelayConfig,
    pub target_host: &'a str,
    pub target_port: u16,
    pub auth_token: Option<&'a str>,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub edge_override: Option<SocketAddr>,
    pub outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    pub allow_cf_edge_discovery: bool,
    pub allow_outer_desync_cascade: bool,
    pub timeout: Duration,
}

/// Connects to an `XHTTP` (`SplitHTTP` `packet-up`) relay with optional Layer 1 clean-edge
/// override, Layer 2 outer desync cascade, asymmetric `download_url`, backup URL failover, and XMUX budgeting.
pub async fn connect_xhttp_relay_with_options(
    req: XhttpRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XhttpTunnelStream, RelayConnectMeta), TransportError> {
    let cfg = req.cfg;
    if cfg.backup_urls.is_empty() {
        return connect_xhttp_relay_single(req, protector).await;
    }
    let rotator = RelayUrlRotator::new(&cfg.url, &cfg.backup_urls);
    let total = 1 + cfg.backup_urls.len().min(7);
    let mut last_err = TransportError::Protocol("XHTTP relay unavailable".to_string());
    let mut seen = Vec::with_capacity(total);
    for idx in 0..total {
        let Some(url) = (if idx == 0 {
            rotator.current()
        } else {
            rotator.advance()
        }) else {
            break;
        };
        if seen.contains(&url) {
            continue;
        }
        seen.push(url.clone());
        let mut attempt_cfg = cfg.clone();
        attempt_cfg.url = url;
        match connect_xhttp_relay_single(
            XhttpRelayConnectReq {
                cfg: &attempt_cfg,
                edge_override: if idx == 0 { req.edge_override } else { None },
                ..req
            },
            Arc::clone(&protector),
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(e @ (TransportError::Auth(_) | TransportError::TlsCert(_))) => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub(super) async fn connect_xhttp_relay_single(
    req: XhttpRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XhttpTunnelStream, RelayConnectMeta), TransportError> {
    let XhttpRelayConnectReq {
        cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
    } = req;
    let up_parsed = parse_xhttp_relay_url(&cfg.url)?;
    let dl_parsed = match cfg
        .download_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => parse_xhttp_relay_url(url)?,
        None => up_parsed.clone(),
    };
    let sni_up = cfg
        .sni_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&up_parsed.host)
        .to_string();
    let sni_dl = if cfg.download_url.is_some() {
        dl_parsed.host.clone()
    } else {
        sni_up.clone()
    };

    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;

    let up_ctx = XhttpDialContext {
        parsed: up_parsed,
        sni: sni_up,
        tls_profile: h1_tls.clone(),
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector: Arc::clone(&protector),
        preferred_addr: Arc::new(Mutex::new(None)),
    };
    let dl_ctx = XhttpDialContext {
        parsed: dl_parsed,
        sni: sni_dl,
        tls_profile: h1_tls,
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override: if cfg.download_url.is_some() {
            None
        } else {
            edge_override
        },
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };

    let sid = random_session_id();
    let auth_hdr = format_auth_header(auth_token)?;
    let enc_dst = encode_query_component(target_host);

    let migrated_url = Arc::new(Mutex::new(None::<String>));
    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let max_chunk = (cfg.max_packet_up_bytes as usize).clamp(1024, 65_536);

    if cfg.http2 && up_ctx.parsed.use_tls {
        let mut h2_tls = tls_profile.clone();
        h2_tls.alpn_http11 = false;
        h2_tls.alpn_h2 = true;
        let h2_dial = XhttpDialContext {
            tls_profile: h2_tls,
            ..up_ctx.clone()
        };
        let carrier_res = match h2_dial.dial().await {
            Ok(v) => Some(v),
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(_) => None,
        };
        if let Some((carrier, h2_meta)) = carrier_res {
            let mut builder = h2::client::Builder::new();
            if cfg.h2_header_fragmentation {
                builder.max_frame_size(16_384);
                builder.max_header_list_size(8_192);
            }
            let hs_res = tokio::time::timeout(timeout, builder.handshake(carrier)).await;
            if let Ok(Ok((mut send_req, conn))) = hs_res {
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req_target = h2_dial
                    .parsed
                    .format_request_target(&format!("dst={enc_dst}&port={target_port}&sid={sid}"));
                let uri = format!("https://{}{req_target}", h2_dial.parsed.host_header());
                let mut req_b = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(&uri)
                    .header("content-type", "application/octet-stream")
                    .header("x-session-id", &sid);
                if let Some(tok) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
                    req_b = req_b.header("authorization", format!("Bearer {tok}"));
                }
                if let Ok(req) = req_b.body(()) {
                    if let Ok((resp_fut, mut send_stream)) = send_req.send_request(req, false) {
                        // Await H2 response headers before committing so 404/405/5xx can fall back
                        // cleanly to HTTP/1.1 packet-up instead of failing mid-stream.
                        let resp_wait = timeout.min(Duration::from_millis(2500));
                        let resp_opt = match tokio::time::timeout(resp_wait, resp_fut).await {
                            Ok(Ok(resp)) => {
                                if let Some(raw_mig) = resp
                                    .headers()
                                    .get("x-bootfi-migrate-url")
                                    .and_then(|v| v.to_str().ok())
                                {
                                    if let Some(clean) = validate_migrate_url_same_origin(
                                        raw_mig,
                                        &h2_dial.parsed.host,
                                    ) {
                                        *migrated_url.lock().unwrap_or_else(|e| e.into_inner()) =
                                            Some(clean);
                                    }
                                }
                                if matches!(resp.status().as_u16(), 401 | 403) {
                                    conn_task.abort();
                                    return Err(TransportError::Auth(format!(
                                        "XHTTP H2 auth rejected ({})",
                                        resp.status()
                                    )));
                                }
                                if resp.status().is_success() {
                                    Some(resp)
                                } else {
                                    conn_task.abort();
                                    None
                                }
                            }
                            _ => {
                                conn_task.abort();
                                None
                            }
                        };
                        if let Some(resp) = resp_opt {
                            let (tx, mut cmd_rx) =
                                mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
                            let writer_task = tokio::spawn(async move {
                                while let Some(msg) = cmd_rx.recv().await {
                                    match msg {
                                        UplinkMsg::Data(bytes) => {
                                            for chunk in bytes.chunks(max_chunk) {
                                                let mut off = 0usize;
                                                while off < chunk.len() {
                                                    let rem = chunk.len() - off;
                                                    send_stream.reserve_capacity(rem);
                                                    let cap = match std::future::poll_fn(|cx| {
                                                        send_stream.poll_capacity(cx)
                                                    })
                                                    .await
                                                    {
                                                        Some(Ok(c)) if c > 0 => c.min(rem),
                                                        _ => return,
                                                    };
                                                    if send_stream
                                                        .send_data(
                                                            bytes::Bytes::copy_from_slice(
                                                                &chunk[off..off + cap],
                                                            ),
                                                            false,
                                                        )
                                                        .is_err()
                                                    {
                                                        return;
                                                    }
                                                    off += cap;
                                                }
                                            }
                                        }
                                        UplinkMsg::Flush(reply) => {
                                            let _ = reply.send(Ok(()));
                                        }
                                        UplinkMsg::Close(reply) => {
                                            let _ =
                                                send_stream.send_data(bytes::Bytes::new(), true);
                                            let _ = reply.send(Ok(()));
                                            return;
                                        }
                                    }
                                }
                            });
                            let reader_rx_tx = rx_tx.clone();
                            let reader_task = tokio::spawn(async move {
                                let mut body = resp.into_body();
                                while let Some(item) = body.data().await {
                                    match item {
                                        Ok(chunk) => {
                                            let len = chunk.len();
                                            if len > 0 {
                                                let _ = body.flow_control().release_capacity(len);
                                                if reader_rx_tx
                                                    .send(Ok(chunk.to_vec()))
                                                    .await
                                                    .is_err()
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = reader_rx_tx
                                                .send(Err(io::Error::new(
                                                    io::ErrorKind::ConnectionAborted,
                                                    e.to_string(),
                                                )))
                                                .await;
                                            return;
                                        }
                                    }
                                }
                                let _ = reader_rx_tx.send(Ok(Vec::new())).await;
                            });
                            return Ok((
                                XhttpTunnelStream {
                                    rx,
                                    read_buf: VecDeque::new(),
                                    tx,
                                    pending_reserve: None,
                                    pending_flush: None,
                                    pending_close: None,
                                    eof: false,
                                    reader_task,
                                    writer_task,
                                    conn_task: Some(conn_task),
                                    migrated_url,
                                },
                                h2_meta,
                            ));
                        }
                    }
                }
            }
        }
    }

    let (mut dl_stream, meta) = dl_ctx.dial().await?;
    let dl_target = dl_ctx
        .parsed
        .format_request_target(&format!("dst={enc_dst}&port={target_port}&sid={sid}"));
    let dl_req = format!(
        "GET {dl_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nX-Session-Id: {sid}\r\nAccept: application/octet-stream\r\n{auth_hdr}\r\n",
        dl_ctx.parsed.host_header()
    );
    tokio::time::timeout(timeout, async {
        dl_stream.write_all(dl_req.as_bytes()).await?;
        dl_stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("XHTTP downlink GET write timed out".to_string()))??;
    let dl_head = read_http_response_head(&mut dl_stream, timeout, "XHTTP downlink").await?;
    if dl_head.status == 401 || dl_head.status == 403 {
        return Err(TransportError::Auth(format!(
            "XHTTP downlink rejected credentials (HTTP {})",
            dl_head.status
        )));
    }
    if dl_head.status != 200 {
        return Err(TransportError::Protocol(format!(
            "XHTTP downlink unexpected HTTP status {}",
            dl_head.status
        )));
    }
    if let Some(ref url) = dl_head.migrate_url {
        if let Some(clean) = validate_migrate_url_same_origin(url, &dl_ctx.parsed.host) {
            *migrated_url.lock().unwrap_or_else(|e| e.into_inner()) = Some(clean);
        }
    }

    let reader_task = tokio::spawn(pump_xhttp_downlink(dl_stream, dl_head, rx_tx));

    let xmux_conns = (cfg.xmux_max_connections as usize).clamp(1, 8);
    let xmux_max_reqs = cfg.xmux_max_requests.clamp(10, 10_000);
    let dst_host_owned = target_host.to_string();
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);

    let writer_migrated = Arc::clone(&migrated_url);
    let writer_task = tokio::spawn(async move {
        let mut pool: Vec<PooledConn> = (0..xmux_conns)
            .map(|_| PooledConn {
                stream: None,
                reqs_used: 0,
            })
            .collect();
        let mut pool_idx = 0usize;
        let mut seq = 1u64;
        let mut last_err: Option<io::Error> = None;

        while let Some(msg) = cmd_rx.recv().await {
            match msg {
                UplinkMsg::Data(bytes) => {
                    if last_err.is_some() {
                        break;
                    }
                    for chunk in bytes.chunks(max_chunk) {
                        if let Err(e) = send_xhttp_post(
                            &up_ctx,
                            &mut pool,
                            &mut pool_idx,
                            xmux_max_reqs,
                            XhttpPostReq {
                                target_host: &dst_host_owned,
                                target_port,
                                sid: &sid,
                                seq,
                                auth_hdr: &auth_hdr,
                                body: chunk,
                                close: false,
                            },
                            &writer_migrated,
                        )
                        .await
                        {
                            last_err = Some(transport_to_io(e));
                            break;
                        }
                        seq = seq.saturating_add(1);
                    }
                    if last_err.is_some() {
                        break;
                    }
                }
                UplinkMsg::Flush(reply) => {
                    let res = match &last_err {
                        Some(e) => Err(io::Error::new(e.kind(), e.to_string())),
                        None => Ok(()),
                    };
                    let _ = reply.send(res);
                }
                UplinkMsg::Close(reply) => {
                    let res = if let Some(e) = &last_err {
                        Err(io::Error::new(e.kind(), e.to_string()))
                    } else {
                        send_xhttp_post(
                            &up_ctx,
                            &mut pool,
                            &mut pool_idx,
                            xmux_max_reqs,
                            XhttpPostReq {
                                target_host: &dst_host_owned,
                                target_port,
                                sid: &sid,
                                seq,
                                auth_hdr: &auth_hdr,
                                body: &[],
                                close: true,
                            },
                            &writer_migrated,
                        )
                        .await
                        .map_err(transport_to_io)
                    };
                    let _ = reply.send(res);
                    break;
                }
            }
        }
    });

    Ok((
        XhttpTunnelStream {
            rx,
            read_buf: VecDeque::new(),
            tx,
            pending_reserve: None,
            pending_flush: None,
            pending_close: None,
            eof: false,
            reader_task,
            writer_task,
            conn_task: None,
            migrated_url,
        },
        meta,
    ))
}

pub async fn connect_xhttp_relay(
    req: XhttpRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<XhttpTunnelStream, TransportError> {
    connect_xhttp_relay_with_options(
        XhttpRelayConnectReq {
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            ..req
        },
        protector,
    )
    .await
    .map(|(s, _)| s)
}

/// Probes an `XHTTP` relay by opening a tunnel to `example.com:443` and completing TLS inside.
pub async fn probe_xhttp_relay(
    cfg: &XhttpRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let compat = LocalCompatProfile::default();
    let stream = connect_xhttp_relay(
        XhttpRelayConnectReq {
            cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token,
            tls_profile,
            compat: &compat,
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout,
        },
        protector,
    )
    .await?;
    let mut tls =
        crate::tls::connect_tls_stream(stream, "example.com", tls_profile, timeout).await?;
    let req = b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    tokio::time::timeout(timeout, async {
        tls.write_all(req).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("XHTTP probe write timed out".to_string()))??;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("XHTTP probe read timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "XHTTP relay did not return a valid HTTP response from example.com".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}

/// Returns true if an IP is safe to use as an external XHTTP edge override.
pub fn is_valid_xhttp_edge_ip(ip: IpAddr) -> bool {
    !bootfi_model::is_private_or_lan_ip(ip)
}
