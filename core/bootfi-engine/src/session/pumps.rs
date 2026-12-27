use bootfi_model::{
    FailureClass, IpFamily, NetworkGeneration, NodeConfig, PolicyVersion, QualityProfile,
    SecretBundle, SessionId, TransportProto,
};
use bootfi_transport::{
    restore_tcp_window_clamp, write_tcp_initial_with_compat, MtprotoAbridgedSplitter, ProxyTarget,
    SharedProtector, TelegramWsEvent, TelegramWsStream,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use super::external_dial::*;
use super::tcp_compat_flow::*;
use super::types::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_initial_and_pump_node(
    node: &NodeConfig,
    target: &ProxyTarget,
    eff_family: IpFamily,
    has_ipv6: bool,
    initial: &[u8],
    client_done: bool,
    pre_up_bytes: u64,
    started: Instant,
    secrets: &SecretBundle,
    extra_roots: &[Vec<u8>],
    attempt_timeout: Duration,
    protector: &SharedProtector,
    gfe_domain_hint: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    stacked: &StackedBindingOverrides,
    to_upstream_rx: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    tel_tx: &mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
    quality: QualityProfile,
) -> Result<(), FailureClass> {
    let mut s = connect_external_or_direct(
        node,
        target,
        eff_family,
        has_ipv6,
        secrets,
        extra_roots,
        attempt_timeout,
        protector,
        gfe_domain_hint,
        gfe_cache,
        stacked,
        ngen,
    )
    .await
    .map_err(|e| e.failure_class())?;

    if !initial.is_empty() && s.write_all(initial).await.is_err() {
        return Err(FailureClass::Network);
    }
    if client_done {
        let _ = s.shutdown().await;
    }
    let rtt = started.elapsed().as_millis() as u32;
    let (up_b, down_b, failure) =
        pump_generic_stream(s.as_mut(), to_upstream_rx, from_upstream_tx, wake).await;
    let _ = tel_tx
        .send(TelemetryMsg::FlowOutcome {
            node_id: node.id.clone(),
            session_id: sid,
            net_gen: ngen,
            policy_ver: pver,
            proto: TransportProto::Tcp,
            family: eff_family,
            quality,
            rtt_ms: Some(rtt),
            jitter_ms: None,
            up_bytes: pre_up_bytes.saturating_add(up_b),
            down_bytes: down_b,
            is_one_way: false,
            failure,
        })
        .await;
    Ok(())
}

pub(super) async fn pump_telegram_ws_stream(
    ws: &mut TelegramWsStream,
    mut splitter: Option<MtprotoAbridgedSplitter>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    initial_up: u64,
) -> (u64, u64, Option<FailureClass>) {
    let mut up_bytes = initial_up;
    let mut down_bytes = 0u64;
    let mut client_done = false;
    let mut last_activity_at = Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        let parts = match splitter.as_mut() {
                            Some(sp) => sp.split_chunk(&data),
                            None => vec![data],
                        };
                        for part in parts {
                            if ws.send_binary(&part).await.is_err() {
                                let _ = from_upstream.send(Vec::new()).await;
                                wake.notify_one();
                                return (up_bytes, down_bytes, Some(FailureClass::Network));
                            }
                        }
                    }
                    None => {
                        client_done = true;
                    }
                }
            }
            read_res = ws.recv_event() => {
                match read_res {
                    Ok(TelegramWsEvent::Binary(payload)) => {
                        down_bytes = down_bytes.saturating_add(payload.len() as u64);
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(payload).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled));
                        }
                    }
                    Ok(TelegramWsEvent::Ping(payload)) => {
                        last_activity_at = Instant::now();
                        if ws.send_pong(&payload).await.is_err() {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            return (up_bytes, down_bytes, Some(FailureClass::Network));
                        }
                    }
                    Ok(TelegramWsEvent::Close(payload)) => {
                        let _ = ws.send_close(&payload).await;
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let fail = if down_bytes == 0 {
                            Some(FailureClass::BlackholeZeroDownstream)
                        } else {
                            None
                        };
                        return (up_bytes, down_bytes, fail);
                    }
                    Ok(TelegramWsEvent::Eof) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let fail = if down_bytes == 0 {
                            Some(FailureClass::BlackholeZeroDownstream)
                        } else {
                            None
                        };
                        return (up_bytes, down_bytes, fail);
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, Some(FailureClass::Network));
                    }
                }
            }
            _ = watchdog.tick() => {
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    TCP_READ_IDLE_TIMEOUT
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    let fail = if down_bytes == 0 {
                        Some(FailureClass::BlackholeZeroDownstream)
                    } else {
                        None
                    };
                    return (up_bytes, down_bytes, fail);
                }
            }
        }
    }
}

pub(super) async fn pump_tcp_stream(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
) -> (u64, u64, Option<FailureClass>) {
    let (up, down, fail, _) = pump_tcp_stream_inner(
        stream,
        to_upstream,
        from_upstream,
        wake,
        compat,
        true,
        0,
        0,
        None,
        true,
        TCP_READ_IDLE_TIMEOUT,
    )
    .await;
    (up, down, fail)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pump_tcp_stream_inner(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
    first_write: bool,
    initial_up: u64,
    initial_down: u64,
    restore_clamp_at_bytes: Option<u64>,
    enable_16k_stall_watchdog: bool,
    idle_timeout: Duration,
) -> (u64, u64, Option<FailureClass>, bool) {
    pump_tcp_stream_inner_sampled(
        stream,
        to_upstream,
        from_upstream,
        wake,
        compat,
        first_write,
        initial_up,
        initial_down,
        restore_clamp_at_bytes,
        enable_16k_stall_watchdog,
        idle_timeout,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pump_tcp_stream_inner_sampled(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
    mut first_write: bool,
    initial_up: u64,
    initial_down: u64,
    mut restore_clamp_at_bytes: Option<u64>,
    enable_16k_stall_watchdog: bool,
    idle_timeout: Duration,
    mut first_down_sample: Option<&mut Vec<u8>>,
) -> (u64, u64, Option<FailureClass>, bool) {
    let mut up_bytes = initial_up;
    let mut down_bytes = initial_down;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_activity_at = Instant::now();
    let mut unanswered_up_since: Option<Instant> = None;
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        if unanswered_up_since.is_none() {
                            unanswered_up_since = Some(Instant::now());
                        }
                        let res = if first_write {
                            first_write = false;
                            if let Some(c) = compat {
                                let mut initial = data;
                                if c.tls_record_split {
                                    collect_tls_client_hello_tail(
                                        &mut initial,
                                        to_upstream,
                                        &mut up_bytes,
                                        &mut client_done,
                                    )
                                    .await;
                                }
                                write_tcp_initial_with_compat(stream, &initial, c).await
                            } else {
                                stream.write_all(&data).await
                            }
                        } else {
                            stream.write_all(&data).await
                        };
                        if res.is_err() {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            let mid_stall = enable_16k_stall_watchdog
                                && (8_192..=24_576).contains(&down_bytes);
                            return (up_bytes, down_bytes, Some(FailureClass::Network), mid_stall);
                        }
                    }
                    None => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                }
            }
            read_res = stream.read(&mut rx_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, None, false);
                    }
                    Ok(n) => {
                        down_bytes = down_bytes.saturating_add(n as u64);
                        if let Some(sample) = first_down_sample.as_deref_mut() {
                            if sample.len() < 2048 {
                                let take = n.min(2048 - sample.len());
                                sample.extend_from_slice(&rx_buf[..take]);
                            }
                        }
                        if let Some(threshold) = restore_clamp_at_bytes {
                            if down_bytes >= threshold {
                                restore_tcp_window_clamp(stream);
                                restore_clamp_at_bytes = None;
                            }
                        }
                        unanswered_up_since = None;
                        last_down_at = Instant::now();
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(rx_buf[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled), false);
                        }
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let mid_stall = enable_16k_stall_watchdog
                            && (8_192..=24_576).contains(&down_bytes)
                            && unanswered_up_since.is_some();
                        let fc = if mid_stall {
                            FailureClass::BlackholeZeroDownstream
                        } else {
                            FailureClass::Network
                        };
                        return (up_bytes, down_bytes, Some(fc), mid_stall);
                    }
                }
            }
            _ = watchdog.tick() => {
                if up_bytes >= BLACKHOLE_WATCHDOG_BYTES
                    && down_bytes == 0
                    && last_down_at.elapsed() >= Duration::from_secs(BLACKHOLE_WATCHDOG_SECS)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream), false);
                }
                if enable_16k_stall_watchdog
                    && (8_192..=24_576).contains(&down_bytes)
                    && !client_done
                    && unanswered_up_since
                        .is_some_and(|since| since.elapsed() >= Duration::from_secs(12))
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream), true);
                }
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    idle_timeout
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, None, false);
                }
            }
        }
    }
}

pub(super) async fn pump_generic_stream<S>(
    stream: &mut S,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
) -> (u64, u64, Option<FailureClass>)
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_activity_at = Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        if stream.write_all(&data).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            return (up_bytes, down_bytes, Some(FailureClass::Network));
                        }
                    }
                    None => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                }
            }
            read_res = stream.read(&mut rx_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, None);
                    }
                    Ok(n) => {
                        down_bytes = down_bytes.saturating_add(n as u64);
                        last_down_at = Instant::now();
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(rx_buf[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled));
                        }
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, Some(FailureClass::Network));
                    }
                }
            }
            _ = watchdog.tick() => {
                if up_bytes >= BLACKHOLE_WATCHDOG_BYTES
                    && down_bytes == 0
                    && last_down_at.elapsed() >= Duration::from_secs(BLACKHOLE_WATCHDOG_SECS)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream));
                }
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    TCP_READ_IDLE_TIMEOUT
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, None);
                }
            }
        }
    }
}
