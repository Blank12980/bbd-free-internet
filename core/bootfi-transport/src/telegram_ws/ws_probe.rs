use crate::error::TransportError;
use crate::local_compat::{resolve_sni_override_mode, resolve_strategy, DesyncStrategy};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::mtproto::*;

use super::ws_protocol::*;

/// Probes a direct Telegram WS gateway or custom WS relay end-to-end: validates HTTP `101 Switching Protocols`
/// AND completes an obfuscated2 MTProto `req_pq_multi -> resPQ` exchange over RFC 6455 binary frames.
pub async fn probe_telegram_ws_e2e_over_stream<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut read_buf = match send_ws_upgrade_handshake_with_path(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(leftover) => leftover,
        WsUpgradeOutcome::RedirectHost(host) => {
            return Err(TransportError::Protocol(format!(
                "Telegram WS redirected to {host}"
            )));
        }
    };

    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let f1 = build_ws_frame(0x02, &probe.init);
    let f2 = build_ws_frame(0x02, &probe.request);
    let rem_write = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_write.is_zero() {
        return Err(TransportError::Timeout(
            "Timed out before MTProto WS write".to_string(),
        ));
    }
    tokio::time::timeout(rem_write, stream.write_all(&f1))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS init write timed out".to_string()))??;
    tokio::time::timeout(rem_write, stream.write_all(&f2))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS req write timed out".to_string()))??;
    tokio::time::timeout(rem_write, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS flush timed out".to_string()))??;

    let mut frag_buf = Vec::new();
    let mut expecting_cont = false;
    let mut plain_buf = Vec::with_capacity(256);
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over WS".to_string(),
            ));
        }
        match tokio::time::timeout(
            rem,
            read_ws_event_from(stream, &mut read_buf, &mut frag_buf, &mut expecting_cont),
        )
        .await
        {
            Ok(Ok(TelegramWsEvent::Binary(mut data))) => {
                probe.decrypt_cipher.apply_keystream(&mut data);
                plain_buf.extend_from_slice(&data);
                if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
                    return Ok(());
                }
            }
            Ok(Ok(TelegramWsEvent::Ping(p))) => {
                let pong = build_ws_frame(0x0a, &p);
                let rem_pong = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !rem_pong.is_zero() {
                    let _ = tokio::time::timeout(rem_pong, async {
                        stream.write_all(&pong).await?;
                        stream.flush().await
                    })
                    .await;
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
                    "Timed out waiting for MTProto resPQ over WS".to_string(),
                ));
            }
        }
    }
}

/// Probes a custom relay/direct WebSocket handshake path (`HTTP/1.1 101 Switching Protocols`).
pub async fn probe_telegram_ws_upgrade_with_path<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match send_ws_upgrade_handshake_with_path(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(_) => Ok(()),
        WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
            "Telegram WS redirected to {host}"
        ))),
    }
}

/// Probes `GET /apiws` over an established TLS stream and verifies `HTTP/1.1 101 Switching Protocols`.
pub async fn probe_telegram_ws_upgrade<S>(
    tls: &mut crate::TlsStream<S>,
    domain: &str,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    probe_telegram_ws_upgrade_with_path(tls, domain, "/apiws", None, timeout).await
}

/// Builds the ordered list of desync strategies for `TelegramWsStream` handshakes,
/// honoring cached winners and per-service `telegram` overrides before plain TLS and fallback DPI chain.
pub fn ws_desync_candidates(
    compat: &LocalCompatProfile,
    cached: Option<Option<DesyncStrategy>>,
    use_desync: bool,
) -> Vec<Option<DesyncStrategy>> {
    if !use_desync {
        return vec![None];
    }
    let mut out: Vec<Option<DesyncStrategy>> = Vec::with_capacity(8);
    let allow_tls_rec = compat.tls_record_split;
    let push_unique = |list: &mut Vec<Option<DesyncStrategy>>, item: Option<DesyncStrategy>| {
        if let Some(s) = item {
            if !allow_tls_rec && crate::local_compat::strategy_uses_tls_record_split(s) {
                return;
            }
        }
        if !list.contains(&item) {
            list.push(item);
        }
    };

    if let Some(c) = cached {
        push_unique(&mut out, c);
    }

    let tg_override =
        resolve_sni_override_mode(Some("kws2.web.telegram.org"), &compat.sni_strategy_map).or_else(
            || {
                compat
                    .sni_strategy_map
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                    .map(|(_, &m)| m)
            },
        );
    if let Some(mode) = tg_override {
        if mode != TcpDesyncMode::Auto {
            push_unique(&mut out, Some(resolve_strategy(mode, None)));
        }
    }

    push_unique(&mut out, None);

    if compat.desync_mode != TcpDesyncMode::Auto {
        push_unique(&mut out, Some(resolve_strategy(compat.desync_mode, None)));
    }

    for strat in [
        DesyncStrategy::RawOobSni,
        DesyncStrategy::Split1OobSni,
        DesyncStrategy::Split1DisorderSni,
        DesyncStrategy::Disorder1TlsRecSni,
        DesyncStrategy::MultiSplitSniTlsRec,
        DesyncStrategy::RawMultiSplitSni,
        DesyncStrategy::MssSplitSni,
        DesyncStrategy::RawSplitSni,
        DesyncStrategy::HostFakeSplit,
        DesyncStrategy::FakeTtl3TlsRecOob,
        DesyncStrategy::MultiDisorderSni,
        DesyncStrategy::WinClampMssDisorder,
        DesyncStrategy::RawDisorderSni,
        DesyncStrategy::FakeTtlTlsRec,
        DesyncStrategy::FakeTtlOob,
        DesyncStrategy::OobPos1,
        DesyncStrategy::HybridMssOob,
        DesyncStrategy::HybridTlsRecOob,
        DesyncStrategy::Ttl2DisorderMss,
        DesyncStrategy::OobMultiSplit,
        DesyncStrategy::SniMicroLadder,
        DesyncStrategy::TlsRecVerFuzzSni,
        DesyncStrategy::HybridWinClampOob,
    ] {
        push_unique(&mut out, Some(strat));
    }

    out
}
