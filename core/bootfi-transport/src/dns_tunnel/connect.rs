//! Opt-in non-root encrypted DNS tunnel transport (`dnstt` / `XDNS` pattern).
//!
//! Security & clean-DNS invariants:
//! - Strictly separated from BootFI's clean-DNS resolver (v1.0.2 policy unchanged).
//! - Zero raw IP-spoofing (works on standard non-root Android sockets via DoH, DoT, or UDP).
//! - End-to-end authenticated encryption per tunnel session: ephemeral X25519 DH with the pinned
//!   `server_pubkey_hex` -> SHA-256 directional keys -> `ChaCha20-Poly1305` AEAD per frame.
//! - RFC 4648 lowercase unpadded base32 labels strictly capped at `<= 63` bytes and total QNAME
//!   capped at `<= 253` bytes.

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::xhttp::parse_xhttp_relay_url;
use bootfi_model::{DnsTunnelConfig, DnsTunnelTransport, LocalCompatProfile};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::RngCore;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use super::arq::*;
use super::codec_wire::*;
use super::stream::*;

/// Connects an encrypted non-root `DnsTunnelStream` (requires `allowDnsTunneling` consent on Android).
pub async fn connect_dns_tunnel(
    cfg: &DnsTunnelConfig,
    target_host: &str,
    target_port: u16,
    tls_profile: &TlsClientProfile,
    _compat: &LocalCompatProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<DnsTunnelStream, TransportError> {
    let pk_bytes = hex::decode(cfg.server_pubkey_hex.trim())
        .map_err(|e| TransportError::InvalidConfig(format!("invalid server_pubkey_hex: {e}")))?;
    if pk_bytes.len() != 32 {
        return Err(TransportError::InvalidConfig(
            "server_pubkey_hex must decode to 32 bytes".to_string(),
        ));
    }
    let mut srv_pk = [0u8; 32];
    srv_pk.copy_from_slice(&pk_bytes);

    let mut resolver_specs: Vec<String> = vec![cfg.resolver.clone()];
    for extra in &cfg.resolvers {
        let t = extra.trim();
        if !t.is_empty() && !resolver_specs.iter().any(|x| x == t) {
            resolver_specs.push(t.to_string());
        }
    }
    let mut resolved_endpoints: Vec<(SocketAddr, String, String)> = Vec::new();
    for spec in &resolver_specs {
        let resolved = match cfg.transport {
            DnsTunnelTransport::Doh => {
                let Ok(parsed) = parse_xhttp_relay_url(spec) else {
                    continue;
                };
                let Ok(addrs) = crate::wss_relay::resolve_public_host_protected(
                    &parsed.host,
                    parsed.port,
                    cfg.allow_ipv6,
                    timeout,
                    protector.as_ref(),
                )
                .await
                else {
                    continue;
                };
                addrs
                    .into_iter()
                    .next()
                    .map(|sa| (sa, parsed.host, parsed.base_path))
            }
            DnsTunnelTransport::Dot | DnsTunnelTransport::Udp | DnsTunnelTransport::Tcp => {
                let Some((host, port_str)) = spec.rsplit_once(':') else {
                    continue;
                };
                let clean_host = host.trim_matches(['[', ']']);
                let Ok(port) = port_str.parse::<u16>() else {
                    continue;
                };
                let res = if let Ok(ip) = clean_host.parse::<IpAddr>() {
                    if bootfi_model::is_private_or_lan_ip(ip)
                        && !crate::wss_relay::allow_test_loopback(ip)
                    {
                        continue;
                    }
                    if !cfg.allow_ipv6 && ip.is_ipv6() {
                        continue;
                    }
                    Ok(vec![SocketAddr::new(ip, port)])
                } else {
                    crate::wss_relay::resolve_public_host_protected(
                        clean_host,
                        port,
                        cfg.allow_ipv6,
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                };
                res.ok()
                    .and_then(|v| v.into_iter().next())
                    .map(|sa| (sa, clean_host.to_string(), "/dns-query".to_string()))
            }
        };
        if let Some(ep) = resolved {
            resolved_endpoints.push(ep);
        }
    }
    if resolved_endpoints.is_empty() {
        return Err(TransportError::InvalidConfig(
            "cannot resolve any DNS tunnel resolver".to_string(),
        ));
    }

    let (eph_pub, sid, up_key, dn_key) = {
        let mut rng = rand::thread_rng();
        let eph_priv = StaticSecret::random_from_rng(&mut rng);
        let eph_pub = PublicKey::from(&eph_priv).to_bytes();
        let shared = eph_priv.diffie_hellman(&PublicKey::from(srv_pk)).to_bytes();
        if shared == [0u8; 32] {
            return Err(TransportError::Auth(
                "DNS tunnel low-order server public key rejected".to_string(),
            ));
        }
        let mut sid = [0u8; 8];
        rng.fill_bytes(&mut sid);
        let (up_key, dn_key) = derive_dns_tunnel_keys(&shared, &sid)?;
        (eph_pub, sid, up_key, dn_key)
    };

    let init_payload = format!("{target_host}:{target_port}");
    let init_sealed = seal_dns_tunnel_frame(&up_key, 1, 1, 0, init_payload.as_bytes())?;
    let mut init_ok: Option<(usize, u8, Vec<u8>)> = None;
    let mut last_init_err =
        TransportError::Protocol("DNS tunnel init failed across all resolvers".to_string());
    for (ep_i, (resolver_sa, doh_host, doh_path)) in resolved_endpoints.iter().enumerate() {
        let init_tx_id: u16 = rand::random();
        let init_q = match build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
            tx_id: init_tx_id,
            zone: &cfg.domain,
            sid: &sid,
            client_pub: Some(&eph_pub),
            seq: 1,
            sealed: &init_sealed,
            max_label_bytes: cfg.max_label_bytes,
            max_qname_bytes: cfg.max_qname_bytes,
            record_type: cfg.record_type,
        }) {
            Ok(q) => q,
            Err(e) => {
                last_init_err = e;
                continue;
            }
        };
        let init_resp = match send_dns_query(
            SendDnsQueryReq {
                cfg,
                resolver_sa: *resolver_sa,
                doh_host,
                doh_path,
                query: &init_q,
                tls: tls_profile,
                timeout,
            },
            protector.as_ref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                last_init_err = e;
                continue;
            }
        };
        if !is_valid_dns_ok_response(&init_resp, init_tx_id) {
            last_init_err = TransportError::Protocol(
                "DNS tunnel init response failed tx_id/QR/RCODE check".to_string(),
            );
            continue;
        }
        let Some(init_raw) = extract_dns_tunnel_record_payload(&init_resp, cfg.record_type) else {
            last_init_err = TransportError::Protocol(
                "DNS tunnel server returned no answer payload on init".to_string(),
            );
            continue;
        };
        match open_dns_tunnel_frame(&dn_key, 2, 1, &init_raw) {
            Ok((flags, plain)) => {
                init_ok = Some((ep_i, flags, plain));
                break;
            }
            Err(e) => {
                last_init_err = e;
            }
        }
    }
    let Some((start_ep_idx, init_flags, init_plain)) = init_ok else {
        return Err(last_init_err);
    };

    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
    if !init_plain.is_empty() {
        let _ = rx_tx.send(Ok(init_plain)).await;
    }
    if (init_flags & FRAME_FLAG_FIN) != 0 {
        let _ = rx_tx.send(Ok(Vec::new())).await;
    }

    let cfg_c = cfg.clone();
    let tls_c = tls_profile.clone();
    let max_chunk =
        max_dns_tunnel_chunk_bytes(&cfg.domain, cfg.max_label_bytes, cfg.max_qname_bytes, false);
    if max_chunk == 0 {
        return Err(TransportError::InvalidConfig(
            "DNS tunnel zone leaves zero usable payload bytes per query".to_string(),
        ));
    }
    let base_poll_ms = u64::from(cfg.poll_interval_ms.clamp(50, 5000));
    let max_poll_ms = (base_poll_ms.saturating_mul(8)).min(2000);

    let worker = tokio::spawn(async move {
        let mut up_seq = 2u64;
        let mut dn_seq = 2u64;
        let mut poll_ms = base_poll_ms;
        let mut pending_data = VecDeque::<Vec<u8>>::new();
        let mut pending_flush_replies: Vec<oneshot::Sender<io::Result<()>>> = Vec::new();
        let mut pending_close_reply: Option<oneshot::Sender<io::Result<()>>> = None;
        let mut fatal_err: Option<(io::ErrorKind, String)> = None;
        let mut closed = (init_flags & FRAME_FLAG_FIN) != 0;
        let mut ep_idx = start_ep_idx;
        let mut poll_errs = 0u8;
        let use_arq = cfg_c.protocol == bootfi_model::DnsTunnelProtocol::BootfiArq;
        let mut arq = DnsArqSession::with_start_seq(16, 2);

        loop {
            if closed {
                break;
            }
            while let Ok(msg) = cmd_rx.try_recv() {
                match msg {
                    UplinkMsg::Data(bytes) => {
                        for chunk in bytes.chunks(max_chunk) {
                            pending_data.push_back(chunk.to_vec());
                        }
                    }
                    UplinkMsg::Flush(reply) => {
                        pending_flush_replies.push(reply);
                    }
                    UplinkMsg::Close(reply) => {
                        pending_close_reply = Some(reply);
                        break;
                    }
                }
            }

            if use_arq {
                let retransmits = arq.collect_retransmits(Instant::now());
                if arq.exceeded_retries {
                    let msg = "DNS tunnel ARQ max retries exceeded".to_string();
                    fatal_err = Some((io::ErrorKind::TimedOut, msg.clone()));
                    let _ = rx_tx
                        .send(Err(io::Error::new(io::ErrorKind::TimedOut, msg)))
                        .await;
                    closed = true;
                } else {
                    for (rseq, rchunk) in retransmits {
                        let tx_id: u16 = rand::random();
                        let Ok(sealed) =
                            seal_dns_tunnel_frame(&up_key, 1, u64::from(rseq), 0, &rchunk)
                        else {
                            fatal_err = Some((
                                io::ErrorKind::InvalidData,
                                "DNS tunnel retransmit seal failed".to_string(),
                            ));
                            closed = true;
                            break;
                        };
                        let Ok(q) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
                            tx_id,
                            zone: &cfg_c.domain,
                            sid: &sid,
                            client_pub: None,
                            seq: u64::from(rseq),
                            sealed: &sealed,
                            max_label_bytes: cfg_c.max_label_bytes,
                            max_qname_bytes: cfg_c.max_qname_bytes,
                            record_type: cfg_c.record_type,
                        }) else {
                            fatal_err = Some((
                                io::ErrorKind::InvalidData,
                                "DNS tunnel retransmit query build failed".to_string(),
                            ));
                            closed = true;
                            break;
                        };
                        let (cur_sa, ref cur_h, ref cur_p) =
                            resolved_endpoints[ep_idx % resolved_endpoints.len()];
                        if let Ok(resp) = send_dns_query(
                            SendDnsQueryReq {
                                cfg: &cfg_c,
                                resolver_sa: cur_sa,
                                doh_host: cur_h,
                                doh_path: cur_p,
                                query: &q,
                                tls: &tls_c,
                                timeout,
                            },
                            protector.as_ref(),
                        )
                        .await
                        {
                            if is_valid_dns_ok_response(&resp, tx_id) {
                                arq.ack_single(rseq, Instant::now());
                                if let Some(raw_dn) =
                                    extract_dns_tunnel_record_payload(&resp, cfg_c.record_type)
                                {
                                    match try_open_dns_dn_frame(&dn_key, dn_seq, &raw_dn, use_arq) {
                                        Ok((dn_flags, plain, next_seq)) => {
                                            dn_seq = next_seq;
                                            if !plain.is_empty() {
                                                poll_ms = base_poll_ms;
                                                if rx_tx.send(Ok(plain)).await.is_err() {
                                                    closed = true;
                                                    break;
                                                }
                                            }
                                            if (dn_flags & FRAME_FLAG_FIN) != 0 {
                                                let _ = rx_tx.send(Ok(Vec::new())).await;
                                                closed = true;
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            let emsg = e.to_string();
                                            fatal_err =
                                                Some((io::ErrorKind::InvalidData, emsg.clone()));
                                            let _ = rx_tx
                                                .send(Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    emsg,
                                                )))
                                                .await;
                                            closed = true;
                                            break;
                                        }
                                    }
                                }
                            } else {
                                ep_idx = ep_idx.wrapping_add(1);
                            }
                        } else {
                            ep_idx = ep_idx.wrapping_add(1);
                        }
                    }
                }
            }

            // Flush all queued pending_data chunks before acknowledging Flush or Close.
            while !closed {
                if use_arq && !arq.can_send() {
                    break;
                }
                let Some(chunk) = pending_data.pop_front() else {
                    break;
                };
                let arq_seq = if use_arq {
                    arq.enqueue_tx(chunk.clone(), Instant::now())
                } else {
                    None
                };
                let frame_seq = arq_seq.map(u64::from).unwrap_or(up_seq);
                let tx_id: u16 = rand::random();
                let Ok(sealed) = seal_dns_tunnel_frame(&up_key, 1, frame_seq, 0, &chunk) else {
                    fatal_err = Some((
                        io::ErrorKind::InvalidData,
                        "DNS tunnel frame seal failed".to_string(),
                    ));
                    closed = true;
                    break;
                };
                let Ok(q) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
                    tx_id,
                    zone: &cfg_c.domain,
                    sid: &sid,
                    client_pub: None,
                    seq: frame_seq,
                    sealed: &sealed,
                    max_label_bytes: cfg_c.max_label_bytes,
                    max_qname_bytes: cfg_c.max_qname_bytes,
                    record_type: cfg_c.record_type,
                }) else {
                    fatal_err = Some((
                        io::ErrorKind::InvalidData,
                        "DNS tunnel query build failed".to_string(),
                    ));
                    closed = true;
                    break;
                };
                if use_arq {
                    up_seq = u64::from(arq.next_send_seq);
                } else {
                    up_seq = up_seq.saturating_add(1);
                }
                let (cur_sa, ref cur_h, ref cur_p) =
                    resolved_endpoints[ep_idx % resolved_endpoints.len()];
                match send_dns_query(
                    SendDnsQueryReq {
                        cfg: &cfg_c,
                        resolver_sa: cur_sa,
                        doh_host: cur_h,
                        doh_path: cur_p,
                        query: &q,
                        tls: &tls_c,
                        timeout,
                    },
                    protector.as_ref(),
                )
                .await
                {
                    Ok(resp) if is_valid_dns_ok_response(&resp, tx_id) => {
                        poll_errs = 0;
                        if let Some(s) = arq_seq {
                            arq.ack_single(s, Instant::now());
                        }
                        if let Some(raw_dn) =
                            extract_dns_tunnel_record_payload(&resp, cfg_c.record_type)
                        {
                            match try_open_dns_dn_frame(&dn_key, dn_seq, &raw_dn, use_arq) {
                                Ok((dn_flags, plain, next_seq)) => {
                                    dn_seq = next_seq;
                                    if !plain.is_empty() {
                                        poll_ms = base_poll_ms;
                                        if rx_tx.send(Ok(plain)).await.is_err() {
                                            closed = true;
                                            break;
                                        }
                                    }
                                    if (dn_flags & FRAME_FLAG_FIN) != 0 {
                                        let _ = rx_tx.send(Ok(Vec::new())).await;
                                        closed = true;
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let emsg = e.to_string();
                                    fatal_err = Some((io::ErrorKind::InvalidData, emsg.clone()));
                                    let _ = rx_tx
                                        .send(Err(io::Error::new(io::ErrorKind::InvalidData, emsg)))
                                        .await;
                                    closed = true;
                                    break;
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        ep_idx = ep_idx.wrapping_add(1);
                        if !use_arq {
                            let emsg =
                                "DNS tunnel received invalid or non-NOERROR response".to_string();
                            fatal_err = Some((io::ErrorKind::InvalidData, emsg.clone()));
                            let _ = rx_tx
                                .send(Err(io::Error::new(io::ErrorKind::InvalidData, emsg)))
                                .await;
                            closed = true;
                            break;
                        }
                    }
                    Err(e) => {
                        ep_idx = ep_idx.wrapping_add(1);
                        if !use_arq {
                            let emsg = e.to_string();
                            fatal_err = Some((io::ErrorKind::ConnectionAborted, emsg.clone()));
                            let _ = rx_tx
                                .send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, emsg)))
                                .await;
                            closed = true;
                            break;
                        }
                    }
                }
            }
            let drained = pending_data.is_empty() && (!use_arq || !arq.has_in_flight());
            if let Some((kind, ref msg)) = fatal_err {
                for r in pending_flush_replies.drain(..) {
                    let _ = r.send(Err(io::Error::new(kind, msg.clone())));
                }
                if let Some(reply) = pending_close_reply.take() {
                    let _ = reply.send(Err(io::Error::new(kind, msg.clone())));
                }
                break;
            }
            if drained {
                for r in pending_flush_replies.drain(..) {
                    let _ = r.send(Ok(()));
                }
                if let Some(reply) = pending_close_reply.take() {
                    if !closed {
                        let tx_id: u16 = rand::random();
                        if let Ok(sealed) =
                            seal_dns_tunnel_frame(&up_key, 1, up_seq, FRAME_FLAG_FIN, &[])
                        {
                            if let Ok(q) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
                                tx_id,
                                zone: &cfg_c.domain,
                                sid: &sid,
                                client_pub: None,
                                seq: up_seq,
                                sealed: &sealed,
                                max_label_bytes: cfg_c.max_label_bytes,
                                max_qname_bytes: cfg_c.max_qname_bytes,
                                record_type: cfg_c.record_type,
                            }) {
                                let (cur_sa, ref cur_h, ref cur_p) =
                                    resolved_endpoints[ep_idx % resolved_endpoints.len()];
                                let _ = send_dns_query(
                                    SendDnsQueryReq {
                                        cfg: &cfg_c,
                                        resolver_sa: cur_sa,
                                        doh_host: cur_h,
                                        doh_path: cur_p,
                                        query: &q,
                                        tls: &tls_c,
                                        timeout,
                                    },
                                    protector.as_ref(),
                                )
                                .await;
                            }
                        }
                    }
                    let _ = reply.send(Ok(()));
                    closed = true;
                }
            }
            if closed {
                break;
            }

            let tx_id: u16 = rand::random();
            let Ok(sealed) = seal_dns_tunnel_frame(&up_key, 1, up_seq, FRAME_FLAG_POLL, &[]) else {
                break;
            };
            let Ok(q) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
                tx_id,
                zone: &cfg_c.domain,
                sid: &sid,
                client_pub: None,
                seq: up_seq,
                sealed: &sealed,
                max_label_bytes: cfg_c.max_label_bytes,
                max_qname_bytes: cfg_c.max_qname_bytes,
                record_type: cfg_c.record_type,
            }) else {
                break;
            };
            if use_arq {
                // Keep arq.next_send_seq synchronized with POLL frame_seq so DATA never reuses a POLL nonce.
                arq.next_send_seq = (up_seq as u32).wrapping_add(1);
            }
            up_seq = up_seq.saturating_add(1);
            let (cur_sa, ref cur_h, ref cur_p) =
                resolved_endpoints[ep_idx % resolved_endpoints.len()];
            match send_dns_query(
                SendDnsQueryReq {
                    cfg: &cfg_c,
                    resolver_sa: cur_sa,
                    doh_host: cur_h,
                    doh_path: cur_p,
                    query: &q,
                    tls: &tls_c,
                    timeout,
                },
                protector.as_ref(),
            )
            .await
            {
                Ok(resp) if is_valid_dns_ok_response(&resp, tx_id) => {
                    poll_errs = 0;
                    if let Some(raw_dn) =
                        extract_dns_tunnel_record_payload(&resp, cfg_c.record_type)
                    {
                        match try_open_dns_dn_frame(&dn_key, dn_seq, &raw_dn, use_arq) {
                            Ok((dn_flags, plain, next_seq)) => {
                                dn_seq = next_seq;
                                if !plain.is_empty() {
                                    poll_ms = base_poll_ms;
                                    if rx_tx.send(Ok(plain)).await.is_err() {
                                        break;
                                    }
                                } else {
                                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                                    poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                                }
                                if (dn_flags & FRAME_FLAG_FIN) != 0 {
                                    let _ = rx_tx.send(Ok(Vec::new())).await;
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = rx_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )))
                                    .await;
                                break;
                            }
                        }
                    } else {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                    }
                }
                Ok(_) => {
                    ep_idx = ep_idx.wrapping_add(1);
                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                    poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                }
                Err(e) => {
                    poll_errs = poll_errs.saturating_add(1);
                    if use_arq && poll_errs < 5 {
                        ep_idx = ep_idx.wrapping_add(1);
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                        continue;
                    }
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        )))
                        .await;
                    fatal_err.get_or_insert((io::ErrorKind::ConnectionAborted, e.to_string()));
                    break;
                }
            }
        }
        let drain_err = fatal_err
            .unwrap_or_else(|| (io::ErrorKind::BrokenPipe, "DNS tunnel closed".to_string()));
        for r in pending_flush_replies.drain(..) {
            let _ = r.send(Err(io::Error::new(drain_err.0, drain_err.1.clone())));
        }
        if let Some(r) = pending_close_reply.take() {
            let _ = r.send(Err(io::Error::new(drain_err.0, drain_err.1)));
        }
    });

    Ok(DnsTunnelStream {
        rx,
        read_buf: VecDeque::new(),
        tx,
        pending_reserve: None,
        pending_flush: None,
        pending_close: None,
        eof: false,
        worker,
    })
}

/// Probes a `DnsTunnelConfig` by checking resolver reachability and X25519 AEAD handshake.
pub async fn probe_dns_tunnel(
    cfg: &DnsTunnelConfig,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let _stream = connect_dns_tunnel(
        cfg,
        "example.com",
        443,
        tls_profile,
        &LocalCompatProfile::default(),
        timeout,
        protector,
    )
    .await?;
    Ok(started.elapsed().as_millis() as u32)
}
