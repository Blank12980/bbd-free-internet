use bootfi_model::{FailureClass, PolicyVersion, QualityProfile, SessionId, TransportProto};
use bootfi_transport::{
    restore_tcp_window_clamp, write_tcp_initial_with_compat, MtprotoAbridgedSplitter,
    TelegramWsEvent, TelegramWsStream,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use super::external_dial::*;
use super::tcp_compat_flow::*;
use super::types::*;

pub(super) struct InitialPumpNodeArgs<'a> {
    pub(super) dial: ExternalDialArgs<'a>,
    pub(super) initial: &'a [u8],
    pub(super) client_done: bool,
    pub(super) pre_up_bytes: u64,
    pub(super) started: Instant,
    pub(super) to_upstream_rx: &'a mut mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: &'a mpsc::Sender<Vec<u8>>,
    pub(super) wake: &'a Notify,
    pub(super) tel_tx: &'a mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) pver: PolicyVersion,
    pub(super) quality: QualityProfile,
}

pub(super) async fn send_initial_and_pump_node(
    args: InitialPumpNodeArgs<'_>,
) -> Result<(), FailureClass> {
    let node_id = args.dial.node.id.clone();
    let eff_family = args.dial.eff_family;
    let ngen = args.dial.ngen;
    let InitialPumpNodeArgs {
        dial,
        initial,
        client_done,
        pre_up_bytes,
        started,
        to_upstream_rx,
        from_upstream_tx,
        wake,
        tel_tx,
        sid,
        pver,
        quality,
    } = args;
    let mut s = connect_external_or_direct(dial)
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
            node_id,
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
    let sleep = tokio::time::sleep(TCP_READ_IDLE_TIMEOUT);
    tokio::pin!(sleep);

    loop {
        let idle_limit = if client_done {
            TCP_HALF_CLOSE_TIMEOUT
        } else {
            TCP_READ_IDLE_TIMEOUT
        };
        sleep.as_mut().reset(tokio::time::Instant::from_std(
            last_activity_at + idle_limit,
        ));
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
            _ = &mut sleep => {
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
        TcpPumpOpts {
            compat,
            first_write: true,
            initial_up: 0,
            initial_down: 0,
            restore_clamp_at_bytes: None,
            enable_16k_stall_watchdog: true,
            idle_timeout: TCP_READ_IDLE_TIMEOUT,
            is_video_quality: false,
        },
    )
    .await;
    (up, down, fail)
}

pub(super) struct TcpPumpOpts<'a> {
    pub(super) compat: Option<&'a bootfi_model::LocalCompatProfile>,
    pub(super) first_write: bool,
    pub(super) initial_up: u64,
    pub(super) initial_down: u64,
    pub(super) restore_clamp_at_bytes: Option<u64>,
    pub(super) enable_16k_stall_watchdog: bool,
    pub(super) idle_timeout: Duration,
    pub(super) is_video_quality: bool,
}

pub(super) async fn pump_tcp_stream_inner(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    opts: TcpPumpOpts<'_>,
) -> (u64, u64, Option<FailureClass>, bool) {
    pump_tcp_stream_inner_sampled(stream, to_upstream, from_upstream, wake, opts, None).await
}

pub(super) async fn pump_tcp_stream_inner_sampled(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    opts: TcpPumpOpts<'_>,
    mut first_down_sample: Option<&mut Vec<u8>>,
) -> (u64, u64, Option<FailureClass>, bool) {
    let TcpPumpOpts {
        compat,
        mut first_write,
        initial_up,
        initial_down,
        mut restore_clamp_at_bytes,
        enable_16k_stall_watchdog,
        idle_timeout,
        is_video_quality,
    } = opts;
    let mut up_bytes = initial_up;
    let mut down_bytes = initial_down;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_activity_at = Instant::now();
    let mut unanswered_up_since: Option<Instant> = None;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        let idle_limit = if client_done {
            TCP_HALF_CLOSE_TIMEOUT
        } else {
            idle_timeout
        };
        let mut next_deadline = last_activity_at + idle_limit;
        if up_bytes >= BLACKHOLE_WATCHDOG_BYTES && down_bytes == 0 {
            let bh = last_down_at + Duration::from_secs(BLACKHOLE_WATCHDOG_SECS);
            if bh < next_deadline {
                next_deadline = bh;
            }
        }
        let stall_limit = if is_video_quality {
            Duration::from_millis(4_500)
        } else {
            Duration::from_secs(12)
        };
        if enable_16k_stall_watchdog && (8_192..=24_576).contains(&down_bytes) && !client_done {
            if let Some(since) = unanswered_up_since {
                let stall_dl = since + stall_limit;
                if stall_dl < next_deadline {
                    next_deadline = stall_dl;
                }
            }
        }
        sleep
            .as_mut()
            .reset(tokio::time::Instant::from_std(next_deadline));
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
            _ = &mut sleep => {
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
                        .is_some_and(|since| since.elapsed() >= stall_limit)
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
    let sleep = tokio::time::sleep(TCP_READ_IDLE_TIMEOUT);
    tokio::pin!(sleep);

    loop {
        let idle_limit = if client_done {
            TCP_HALF_CLOSE_TIMEOUT
        } else {
            TCP_READ_IDLE_TIMEOUT
        };
        let mut next_deadline = last_activity_at + idle_limit;
        if up_bytes >= BLACKHOLE_WATCHDOG_BYTES && down_bytes == 0 {
            let bh = last_down_at + Duration::from_secs(BLACKHOLE_WATCHDOG_SECS);
            if bh < next_deadline {
                next_deadline = bh;
            }
        }
        sleep
            .as_mut()
            .reset(tokio::time::Instant::from_std(next_deadline));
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
            _ = &mut sleep => {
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
