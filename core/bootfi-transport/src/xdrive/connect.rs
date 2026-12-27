//! Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
//!
//! Maps a bidirectional TCP tunnel onto HTTP `PUT` / `GET` / optional `DELETE` object slots
//! rotating modulo `slot_count`, using compact `BXD1` sequence-numbered envelopes to prevent
//! stale or duplicate slot replays.

use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{encode_query_component, BoxedAsyncStream, RelayConnectMeta};
use crate::xhttp::random_session_id;
use bootfi_model::{LocalCompatProfile, XdriveRelayConfig};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::codec_crypto::*;
use super::stream::*;

/// Input bundle for `connect_xdrive_relay_with_secrets`, `connect_xdrive_relay_with_options`,
/// and `connect_xdrive_relay`.
pub struct XdriveRelayConnectReq<'a> {
    pub cfg: &'a XdriveRelayConfig,
    pub target_host: &'a str,
    pub target_port: u16,
    pub auth_token: Option<&'a str>,
    pub s3_secret_key: Option<&'a str>,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub edge_override: Option<SocketAddr>,
    pub outer_desync_override: Option<DesyncStrategy>,
    pub allow_cf_edge_discovery: bool,
    pub allow_outer_desync_cascade: bool,
    pub timeout: Duration,
}

/// Connects to an `XDRIVE` ring-buffer object-store relay with optional S3 SigV4 secret key.
pub async fn connect_xdrive_relay_with_secrets(
    req: XdriveRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XdriveTunnelStream, RelayConnectMeta), TransportError> {
    let XdriveRelayConnectReq {
        cfg,
        target_host,
        target_port,
        auth_token,
        s3_secret_key,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
    } = req;
    let slot_count = u64::from(cfg.slot_count.clamp(2, 32));
    let max_chunk = (cfg.max_chunk_bytes as usize).clamp(1024, 32_768);
    let base_poll_ms = u64::from(cfg.poll_interval_ms.clamp(50, 5000));
    let max_poll_ms = (base_poll_ms.saturating_mul(8)).min(2000);

    let s3_ctx = if cfg.storage_mode == bootfi_model::XdriveStorageMode::S3SigV4 {
        let region = cfg
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing region".into()))?
            .to_string();
        if region
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 region contains whitespace or control characters".into(),
            ));
        }
        let access_key_id = cfg
            .s3_access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing access_key_id".into()))?
            .to_string();
        if access_key_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 access_key_id contains whitespace or control characters".into(),
            ));
        }
        let secret_key = s3_secret_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::Auth("XDRIVE S3 secret key missing".into()))?
            .to_string();
        Some(S3SigV4Ctx {
            region,
            access_key_id,
            secret_key,
        })
    } else {
        None
    };

    let e2e_pubkey: Option<[u8; 32]> = if let Some(hex_pk) = cfg
        .server_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw = hex::decode(hex_pk).map_err(|e| {
            TransportError::InvalidConfig(format!("invalid XDRIVE server_pubkey_hex: {e}"))
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            TransportError::InvalidConfig("XDRIVE server_pubkey_hex must be 32 bytes".into())
        })?;
        if arr == [0u8; 32] {
            return Err(TransportError::Auth(
                "XDRIVE zero server_pubkey_hex rejected".into(),
            ));
        }
        Some(arr)
    } else {
        None
    };

    let sid = random_session_id();
    // Validate templates up front before dialing.
    let (probe_get_parsed, _) =
        expand_xdrive_url_template_with_sid(&cfg.get_url_template, "dn", 0, 1, &sid)?;
    let _ = expand_xdrive_url_template_with_sid(&cfg.put_url_template, "up", 0, 1, &sid)?;
    if let Some(del_tmpl) = cfg
        .delete_url_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = expand_xdrive_url_template_with_sid(del_tmpl, "dn", 0, 1, &sid)?;
    }

    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;

    let dial = XdriveDialContext {
        sni_override: cfg.sni_override.clone(),
        tls_profile: h1_tls,
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };

    // Perform initial TLS/TCP dial up front so Layer 1/2 metadata and reachability errors surface immediately.
    let (initial_stream, meta) = dial.dial(&probe_get_parsed).await?;
    let target_hdr = format!("{}:{target_port}", encode_query_component(target_host));
    let auth_hdr = format_auth_header(auth_token)?;

    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let dl_dial = dial.clone();
    let dl_tmpl = cfg.get_url_template.clone();
    let del_tmpl = cfg
        .delete_url_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let dl_sid = sid.clone();
    let dl_target_hdr = target_hdr.clone();
    let dl_auth_hdr = auth_hdr.clone();
    let dl_s3 = s3_ctx.clone();

    let reader_task = tokio::spawn(async move {
        let mut conn_cache = Some((
            probe_get_parsed.host.clone(),
            probe_get_parsed.port,
            initial_stream,
        ));
        let mut next_seq = 1u64;
        let mut poll_ms = base_poll_ms;
        loop {
            let slot = (next_seq - 1) % slot_count;
            let Ok((parsed, req_target)) =
                expand_xdrive_url_template_with_sid(&dl_tmpl, "dn", slot, next_seq, &dl_sid)
            else {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid XDRIVE get_url_template",
                    )))
                    .await;
                return;
            };
            match xdrive_http_request(
                &dl_dial,
                &mut conn_cache,
                XdriveHttpReq {
                    method: "GET",
                    parsed: &parsed,
                    req_target: &req_target,
                    sid: &dl_sid,
                    target_hdr: &dl_target_hdr,
                    auth_hdr: &dl_auth_hdr,
                    s3_ctx: dl_s3.as_ref(),
                    body: &[],
                    max_resp_bytes: max_chunk + XDRIVE_HEADER_LEN + 48,
                },
            )
            .await
            {
                Ok((404 | 204, _)) => {
                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                    poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                }
                Ok((200, body)) => {
                    if body.is_empty() {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                        continue;
                    }
                    let frame = match decode_xdrive_frame(&body, max_chunk + 48) {
                        Ok(f) => f,
                        Err(e) => {
                            let _ = rx_tx.send(Err(transport_to_io(e))).await;
                            return;
                        }
                    };
                    if frame.seq < next_seq {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                        continue;
                    }
                    if frame.seq > next_seq {
                        let _ = rx_tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "XDRIVE ring overrun: expected seq {next_seq}, got {}",
                                    frame.seq
                                ),
                            )))
                            .await;
                        return;
                    }
                    poll_ms = base_poll_ms;
                    if let Some(ref dtmpl) = del_tmpl {
                        if let Ok((dparsed, dtarget)) = expand_xdrive_url_template_with_sid(
                            dtmpl, "dn", slot, next_seq, &dl_sid,
                        ) {
                            let _ = xdrive_http_request(
                                &dl_dial,
                                &mut conn_cache,
                                XdriveHttpReq {
                                    method: "DELETE",
                                    parsed: &dparsed,
                                    req_target: &dtarget,
                                    sid: &dl_sid,
                                    target_hdr: &dl_target_hdr,
                                    auth_hdr: &dl_auth_hdr,
                                    s3_ctx: dl_s3.as_ref(),
                                    body: &[],
                                    max_resp_bytes: 4096,
                                },
                            )
                            .await;
                        }
                    }
                    next_seq = next_seq.saturating_add(1);
                    if !frame.payload.is_empty() && rx_tx.send(Ok(frame.payload)).await.is_err() {
                        return;
                    }
                    if frame.fin {
                        let _ = rx_tx.send(Ok(Vec::new())).await;
                        return;
                    }
                }
                Ok((status, _)) => {
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("XDRIVE GET unexpected HTTP status {status}"),
                        )))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = rx_tx.send(Err(transport_to_io(e))).await;
                    return;
                }
            }
        }
    });

    let put_tmpl = cfg.put_url_template.clone();
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
    let ul_s3 = s3_ctx;
    let writer_task = tokio::spawn(async move {
        let mut conn_cache: Option<(String, u16, BoxedAsyncStream)> = None;
        let mut seq = 1u64;
        let mut last_err: Option<io::Error> = None;

        while let Some(msg) = cmd_rx.recv().await {
            match msg {
                UplinkMsg::Data(bytes) => {
                    if last_err.is_some() {
                        break;
                    }
                    for chunk in bytes.chunks(max_chunk) {
                        let slot = (seq - 1) % slot_count;
                        let Ok((parsed, req_target)) =
                            expand_xdrive_url_template_with_sid(&put_tmpl, "up", slot, seq, &sid)
                        else {
                            last_err = Some(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid XDRIVE put_url_template",
                            ));
                            break;
                        };
                        let payload_wire = if let Some(ref pk) = e2e_pubkey {
                            match seal_xdrive_e2e_payload_ctx(pk, &sid, "up", seq, false, chunk) {
                                Ok(sealed) => sealed,
                                Err(e) => {
                                    last_err = Some(transport_to_io(e));
                                    break;
                                }
                            }
                        } else {
                            chunk.to_vec()
                        };
                        let frame = encode_xdrive_frame(seq, false, &payload_wire);
                        match xdrive_http_request(
                            &dial,
                            &mut conn_cache,
                            XdriveHttpReq {
                                method: "PUT",
                                parsed: &parsed,
                                req_target: &req_target,
                                sid: &sid,
                                target_hdr: &target_hdr,
                                auth_hdr: &auth_hdr,
                                s3_ctx: ul_s3.as_ref(),
                                body: &frame,
                                max_resp_bytes: 4096,
                            },
                        )
                        .await
                        {
                            Ok((200 | 201 | 204, _)) => {
                                seq = seq.saturating_add(1);
                            }
                            Ok((status, _)) => {
                                last_err = Some(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    format!("XDRIVE PUT unexpected HTTP status {status}"),
                                ));
                                break;
                            }
                            Err(e) => {
                                last_err = Some(transport_to_io(e));
                                break;
                            }
                        }
                    }
                    if last_err.is_some() {
                        // Drop `cmd_rx` immediately so subsequent `poll_write` surfaces BrokenPipe
                        // instead of silently swallowing queued uplink bytes.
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
                        let slot = (seq - 1) % slot_count;
                        match expand_xdrive_url_template_with_sid(&put_tmpl, "up", slot, seq, &sid)
                        {
                            Ok((parsed, req_target)) => {
                                let fin_payload = if let Some(ref pk) = e2e_pubkey {
                                    match seal_xdrive_e2e_payload_ctx(
                                        pk,
                                        &sid,
                                        "up",
                                        seq,
                                        true,
                                        &[],
                                    ) {
                                        Ok(sealed) => sealed,
                                        Err(e) => {
                                            let _ = reply.send(Err(transport_to_io(e)));
                                            break;
                                        }
                                    }
                                } else {
                                    Vec::new()
                                };
                                let fin_frame = encode_xdrive_frame(seq, true, &fin_payload);
                                xdrive_http_request(
                                    &dial,
                                    &mut conn_cache,
                                    XdriveHttpReq {
                                        method: "PUT",
                                        parsed: &parsed,
                                        req_target: &req_target,
                                        sid: &sid,
                                        target_hdr: &target_hdr,
                                        auth_hdr: &auth_hdr,
                                        s3_ctx: ul_s3.as_ref(),
                                        body: &fin_frame,
                                        max_resp_bytes: 4096,
                                    },
                                )
                                .await
                                .and_then(|(status, _)| {
                                    if matches!(status, 200 | 201 | 204) {
                                        Ok(())
                                    } else {
                                        Err(TransportError::Protocol(format!(
                                            "XDRIVE FIN PUT unexpected HTTP status {status}"
                                        )))
                                    }
                                })
                                .map_err(transport_to_io)
                            }
                            Err(e) => Err(transport_to_io(e)),
                        }
                    };
                    let _ = reply.send(res);
                    break;
                }
            }
        }
    });

    Ok((
        XdriveTunnelStream {
            rx,
            read_buf: VecDeque::new(),
            tx,
            pending_reserve: None,
            pending_flush: None,
            pending_close: None,
            eof: false,
            reader_task,
            writer_task,
        },
        meta,
    ))
}

/// Connects to an `XDRIVE` ring-buffer object-store relay and validates initial reachability
/// against slot `0` with optional Layer 1 clean-edge override and Layer 2 outer desync.
pub async fn connect_xdrive_relay_with_options(
    mut req: XdriveRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XdriveTunnelStream, RelayConnectMeta), TransportError> {
    req.s3_secret_key = None;
    connect_xdrive_relay_with_secrets(req, protector).await
}

pub async fn connect_xdrive_relay(
    req: XdriveRelayConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<XdriveTunnelStream, TransportError> {
    connect_xdrive_relay_with_options(
        XdriveRelayConnectReq {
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

/// Probes an `XDRIVE` relay by validating template dial reachability and auth on slot `0`.
pub async fn probe_xdrive_relay(
    cfg: &XdriveRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    probe_xdrive_relay_with_secrets(cfg, auth_token, None, tls_profile, timeout, protector).await
}

/// Probes an `XDRIVE` relay with optional S3 SigV4 secret key.
pub async fn probe_xdrive_relay_with_secrets(
    cfg: &XdriveRelayConfig,
    auth_token: Option<&str>,
    s3_secret_key: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let s3_ctx = if cfg.storage_mode == bootfi_model::XdriveStorageMode::S3SigV4 {
        let region = cfg
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing region".into()))?
            .to_string();
        if region
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 region contains whitespace or control characters".into(),
            ));
        }
        let access_key_id = cfg
            .s3_access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing access_key_id".into()))?
            .to_string();
        if access_key_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 access_key_id contains whitespace or control characters".into(),
            ));
        }
        let secret_key = s3_secret_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::Auth("XDRIVE S3 secret key missing".into()))?
            .to_string();
        Some(S3SigV4Ctx {
            region,
            access_key_id,
            secret_key,
        })
    } else {
        None
    };
    let sid = random_session_id();
    let (parsed, req_target) =
        expand_xdrive_url_template_with_sid(&cfg.get_url_template, "dn", 0, 1, &sid)?;
    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;
    let dial = XdriveDialContext {
        sni_override: cfg.sni_override.clone(),
        tls_profile: h1_tls,
        compat: LocalCompatProfile::default(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override: None,
        outer_desync_override: None,
        allow_cf_edge_discovery: true,
        allow_outer_desync_cascade: false,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };
    let mut conn = None;
    let (status, _) = xdrive_http_request(
        &dial,
        &mut conn,
        XdriveHttpReq {
            method: "GET",
            parsed: &parsed,
            req_target: &req_target,
            sid: &sid,
            target_hdr: "example.com:443",
            auth_hdr: &format_auth_header(auth_token)?,
            s3_ctx: s3_ctx.as_ref(),
            body: &[],
            max_resp_bytes: 4096,
        },
    )
    .await?;
    if !matches!(status, 200 | 204 | 404) {
        return Err(TransportError::Protocol(format!(
            "XDRIVE probe unexpected HTTP status {status}"
        )));
    }
    Ok(started.elapsed().as_millis() as u32)
}
