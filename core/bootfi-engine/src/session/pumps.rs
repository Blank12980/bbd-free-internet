use bootfi_model::{FailureClass, PolicyVersion, QualityProfile, SessionId, TransportProto};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    restore_tcp_window_clamp, write_tcp_initial_with_compat, MtprotoAbridgedSplitter,
    TelegramWsEvent, TelegramWsStream,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use super::external_dial::*;
use super::tcp_compat_flow::*;
use super::types::*;

/// Stage 1.1: Incremental 5-byte TLS record framing cursor (no decryption required).
/// Tracks whether downstream bytes currently end in the middle of an incomplete TLS record.
#[derive(Debug, Clone)]
pub(super) struct TlsRecordCursor {
    enabled: bool,
    hdr: [u8; 5],
    hdr_pos: usize,
    remaining: usize,
}

impl TlsRecordCursor {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            hdr: [0u8; 5],
            hdr_pos: 0,
            remaining: 0,
        }
    }

    pub(super) fn feed(&mut self, mut data: &[u8]) {
        if !self.enabled {
            return;
        }
        while !data.is_empty() {
            if self.remaining > 0 {
                let take = data.len().min(self.remaining);
                self.remaining -= take;
                data = &data[take..];
                continue;
            }
            let need = 5 - self.hdr_pos;
            let take = data.len().min(need);
            self.hdr[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&data[..take]);
            self.hdr_pos += take;
            data = &data[take..];
            if self.hdr_pos == 5 {
                let content_type = self.hdr[0];
                let major = self.hdr[1];
                let minor = self.hdr[2];
                let len = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                // Valid TLS record types: ChangeCipherSpec(20), Alert(21), Handshake(22), AppData(23).
                if !(20..=23).contains(&content_type) || major != 3 || minor > 4 || len > 18_432 {
                    self.enabled = false;
                    self.hdr_pos = 0;
                    self.remaining = 0;
                    return;
                }
                self.hdr_pos = 0;
                self.remaining = len;
            }
        }
    }

    pub(super) fn mid_record(&self) -> bool {
        self.enabled && (self.hdr_pos > 0 || self.remaining > 0)
    }
}

/// Exact exit classification for Stage 1.1 three-outcome attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PumpExitReason {
    CleanServerEof,
    MidRecordStall,
    UnansweredRequestStall,
    BoundaryStallSuspected,
    NetworkOutageSilence,
    ClientCancelled,
    NetworkError,
    IdleTimeout,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TcpPumpReport {
    pub(super) up_bytes: u64,
    pub(super) down_bytes: u64,
    pub(super) failure: Option<FailureClass>,
    pub(super) midstream_stall: bool,
    pub(super) exit_reason: PumpExitReason,
}

pub(super) struct TcpDetailedPumpCtx<'a> {
    pub(super) down_prefix: &'a [u8],
    pub(super) is_tls: bool,
    pub(super) tcp_rtt_ms: Option<u32>,
    pub(super) traffic_monitor: Option<&'a Arc<SessionTrafficMonitor>>,
    pub(super) first_down_sample: Option<&'a mut Vec<u8>>,
    pub(super) stall_timeout_override: Option<Duration>,
}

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
    first_down_sample: Option<&mut Vec<u8>>,
) -> (u64, u64, Option<FailureClass>, bool) {
    let report = pump_tcp_stream_detailed(
        stream,
        to_upstream,
        from_upstream,
        wake,
        opts,
        TcpDetailedPumpCtx {
            down_prefix: &[],
            is_tls: false,
            tcp_rtt_ms: None,
            traffic_monitor: None,
            first_down_sample,
            stall_timeout_override: None,
        },
    )
    .await;
    (
        report.up_bytes,
        report.down_bytes,
        report.failure,
        report.midstream_stall,
    )
}

pub(super) async fn pump_tcp_stream_detailed(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    opts: TcpPumpOpts<'_>,
    ctx: TcpDetailedPumpCtx<'_>,
) -> TcpPumpReport {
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
    let TcpDetailedPumpCtx {
        down_prefix,
        is_tls,
        tcp_rtt_ms,
        traffic_monitor,
        mut first_down_sample,
        stall_timeout_override,
    } = ctx;

    let mut cursor = TlsRecordCursor::new(is_tls);
    if !down_prefix.is_empty() {
        cursor.feed(down_prefix);
    }
    let mut up_bytes = initial_up;
    let mut down_bytes = initial_down;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_down_wall_ms = if initial_down > 0 {
        SystemClock.now_ms()
    } else {
        0
    };
    let flow_guard = traffic_monitor.map(|m| m.register_flow(last_down_wall_ms));
    let mut last_activity_at = Instant::now();
    let mut unanswered_up_since: Option<Instant> = None;

    // Stage 1.1: RTT-aware mid-record stall limit = max(4.5 s, 4 * RTT), capped at 15 s.
    let mid_record_limit = stall_timeout_override.unwrap_or_else(|| {
        let rtt_4x = u64::from(tcp_rtt_ms.unwrap_or(0)).saturating_mul(4);
        Duration::from_millis(4_500u64.max(rtt_4x).min(15_000))
    });
    let req_stall_limit = stall_timeout_override.unwrap_or_else(|| {
        if is_video_quality {
            Duration::from_millis(4_500)
        } else {
            Duration::from_secs(12)
        }
    });
    let mid_record_limit_ms = mid_record_limit.as_millis() as u64;
    let req_stall_limit_ms = req_stall_limit.as_millis() as u64;

    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    let check_network_alive = |last_ms: u64, window_ms: u64| -> bool {
        flow_guard
            .as_ref()
            .is_none_or(|g| g.is_network_alive_for_stall(last_ms, window_ms))
    };
    let is_boundary_stall_candidate =
        |cur: &TlsRecordCursor, down: u64, last_at: Instant| -> bool {
            enable_16k_stall_watchdog
                && is_tls
                && !cur.mid_record()
                && (12_288..=40_960).contains(&down)
                && last_at.elapsed() >= mid_record_limit
        };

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
        // Trigger 1 (Stage 1.1): silence >= max(4.5s, 4*RTT) mid-TLS-record with >= 10 KB received.
        if enable_16k_stall_watchdog && is_tls && cursor.mid_record() && down_bytes >= 10_240 {
            let mid_dl = last_down_at + mid_record_limit;
            if mid_dl < next_deadline {
                next_deadline = mid_dl;
            }
        }
        // Trigger 2 (Stage 1.1): client sent data, no server reply for 4.5-12s at 8-40 KB.
        if enable_16k_stall_watchdog && (8_192..=40_960).contains(&down_bytes) && !client_done {
            if let Some(since) = unanswered_up_since {
                let stall_dl = since + req_stall_limit;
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
                                && ((is_tls && cursor.mid_record() && down_bytes >= 10_240)
                                    || (8_192..=40_960).contains(&down_bytes));
                            return TcpPumpReport {
                                up_bytes,
                                down_bytes,
                                failure: Some(FailureClass::Network),
                                midstream_stall: mid_stall,
                                exit_reason: if mid_stall {
                                    PumpExitReason::MidRecordStall
                                } else {
                                    PumpExitReason::NetworkError
                                },
                            };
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
                        // Server FIN right in the middle of an incomplete TLS record at >= 10 KB is a
                        // hard midstream truncation, NOT a clean server EOF!
                        if enable_16k_stall_watchdog
                            && is_tls
                            && cursor.mid_record()
                            && down_bytes >= 10_240
                        {
                            return TcpPumpReport {
                                up_bytes,
                                down_bytes,
                                failure: Some(FailureClass::BlackholeZeroDownstream),
                                midstream_stall: true,
                                exit_reason: PumpExitReason::MidRecordStall,
                            };
                        }
                        return TcpPumpReport {
                            up_bytes,
                            down_bytes,
                            failure: None,
                            midstream_stall: false,
                            exit_reason: PumpExitReason::CleanServerEof,
                        };
                    }
                    Ok(n) => {
                        down_bytes = down_bytes.saturating_add(n as u64);
                        cursor.feed(&rx_buf[..n]);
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
                        last_down_wall_ms = SystemClock.now_ms();
                        if let Some(ref g) = flow_guard {
                            g.record_down(last_down_wall_ms);
                        }
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(rx_buf[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return TcpPumpReport {
                                up_bytes,
                                down_bytes,
                                failure: Some(FailureClass::ClientCancelled),
                                midstream_stall: false,
                                exit_reason: PumpExitReason::ClientCancelled,
                            };
                        }
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let mid_rec = enable_16k_stall_watchdog
                            && is_tls
                            && cursor.mid_record()
                            && down_bytes >= 10_240;
                        let req_stall = enable_16k_stall_watchdog
                            && (8_192..=40_960).contains(&down_bytes)
                            && unanswered_up_since.is_some();
                        let mid_stall = mid_rec || req_stall;
                        let fc = if mid_stall {
                            FailureClass::BlackholeZeroDownstream
                        } else {
                            FailureClass::Network
                        };
                        return TcpPumpReport {
                            up_bytes,
                            down_bytes,
                            failure: Some(fc),
                            midstream_stall: mid_stall,
                            exit_reason: if mid_rec {
                                PumpExitReason::MidRecordStall
                            } else if req_stall {
                                PumpExitReason::UnansweredRequestStall
                            } else {
                                PumpExitReason::NetworkError
                            },
                        };
                    }
                }
            }
            _ = from_upstream.closed() => {
                // Client closed local TUN flow while awaiting server response.
                let reason = if is_boundary_stall_candidate(&cursor, down_bytes, last_down_at)
                    && check_network_alive(last_down_wall_ms, mid_record_limit_ms)
                {
                    PumpExitReason::BoundaryStallSuspected
                } else {
                    PumpExitReason::ClientCancelled
                };
                return TcpPumpReport {
                    up_bytes,
                    down_bytes,
                    failure: Some(FailureClass::ClientCancelled),
                    midstream_stall: false,
                    exit_reason: reason,
                };
            }
            _ = &mut sleep => {
                if up_bytes >= BLACKHOLE_WATCHDOG_BYTES
                    && down_bytes == 0
                    && last_down_at.elapsed() >= Duration::from_secs(BLACKHOLE_WATCHDOG_SECS)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return TcpPumpReport {
                        up_bytes,
                        down_bytes,
                        failure: Some(FailureClass::BlackholeZeroDownstream),
                        midstream_stall: false,
                        exit_reason: PumpExitReason::NetworkError,
                    };
                }
                // Trigger 1: mid-TLS-record silence >= max(4.5s, 4*RTT) with >= 10 KB received.
                if enable_16k_stall_watchdog
                    && is_tls
                    && cursor.mid_record()
                    && down_bytes >= 10_240
                    && last_down_at.elapsed() >= mid_record_limit
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    if !check_network_alive(last_down_wall_ms, mid_record_limit_ms) {
                        return TcpPumpReport {
                            up_bytes,
                            down_bytes,
                            failure: Some(FailureClass::Network),
                            midstream_stall: false,
                            exit_reason: PumpExitReason::NetworkOutageSilence,
                        };
                    }
                    return TcpPumpReport {
                        up_bytes,
                        down_bytes,
                        failure: Some(FailureClass::BlackholeZeroDownstream),
                        midstream_stall: true,
                        exit_reason: PumpExitReason::MidRecordStall,
                    };
                }
                // Trigger 2: unanswered client request silence at 8-40 KB.
                if enable_16k_stall_watchdog
                    && (8_192..=40_960).contains(&down_bytes)
                    && !client_done
                    && unanswered_up_since.is_some_and(|since| since.elapsed() >= req_stall_limit)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    if !check_network_alive(last_down_wall_ms, req_stall_limit_ms) {
                        return TcpPumpReport {
                            up_bytes,
                            down_bytes,
                            failure: Some(FailureClass::Network),
                            midstream_stall: false,
                            exit_reason: PumpExitReason::NetworkOutageSilence,
                        };
                    }
                    return TcpPumpReport {
                        up_bytes,
                        down_bytes,
                        failure: Some(FailureClass::BlackholeZeroDownstream),
                        midstream_stall: true,
                        exit_reason: PumpExitReason::UnansweredRequestStall,
                    };
                }
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    idle_timeout
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    // Level 2 suspicion: connection timed out at 12-40 KB on a TLS record boundary
                    // without clean server EOF while network is alive.
                    let reason = if is_boundary_stall_candidate(&cursor, down_bytes, last_down_at)
                        && check_network_alive(last_down_wall_ms, mid_record_limit_ms)
                    {
                        PumpExitReason::BoundaryStallSuspected
                    } else {
                        PumpExitReason::IdleTimeout
                    };
                    return TcpPumpReport {
                        up_bytes,
                        down_bytes,
                        failure: None,
                        midstream_stall: false,
                        exit_reason: reason,
                    };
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
