//! Shared hedged first-reply race, failure-action attribution, and Stage 1.1 three-outcome pump
//! finalizer used by both `tcp_compat_auto` and `tcp_compat_explicit` (Stages 1.1, 1.3, 1.5, 2.2,
//! 3.1, 3.4, and 4.1).

use bootfi_model::{
    FailureClass, IpFamily, IrProtocolContext, LocalCompatProfile, NetworkGeneration, NodeId,
    PolicyVersion, QualityProfile, SessionId, TransportProto,
};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    read_tcp_info, restore_tcp_window_clamp, strategy_family, strategy_name, strategy_tcp_mss,
    strategy_tcp_window_clamp, write_tcp_initial_with_strategy, ConfirmHostWinnerReq,
    DesyncStrategy, DesyncStrategyCache, HostClaimReq, ObservedFailureKind, SharedProtector,
    StrategyClaimGuard, StrategyFamily, WIN_CLAMP_RESTORE_BYTES,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use crate::inband_orchestrator::{
    detect_pq_or_ech_in_client_hello, is_dpi_http_redirect, InBandContext, InBandFailureSignal,
};

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::types::*;

/// Minimum downstream bytes required to permanently confirm a strategy without clean server EOF.
pub(super) const CONFIRM_MIN_DOWN_BYTES: u64 = 65_536;

/// One candidate attempt participating in a single or hedged race.
pub(super) struct RaceAttempt {
    pub(super) idx_opt: Option<usize>,
    pub(super) strat_opt: Option<DesyncStrategy>,
    pub(super) win_clamp: Option<u32>,
    pub(super) claim: Option<StrategyClaimGuard>,
}

/// One strategy that definitively failed during a race (primary or hedged).
#[derive(Debug, Clone, Copy)]
pub(super) struct RaceLoser {
    pub(super) idx_opt: Option<usize>,
    pub(super) strat_opt: Option<DesyncStrategy>,
    pub(super) kind: ObservedFailureKind,
}

/// Winning connection + first response bytes from `race_first_server_reply`.
pub(super) struct RaceWin {
    pub(super) stream: TcpStream,
    pub(super) first_rx: Vec<u8>,
    pub(super) first_len: usize,
    pub(super) idx_opt: Option<usize>,
    pub(super) strat_opt: Option<DesyncStrategy>,
    pub(super) win_clamp: Option<u32>,
    pub(super) claim: Option<StrategyClaimGuard>,
    pub(super) tcp_rtt_ms: Option<u32>,
    pub(super) losers: Vec<RaceLoser>,
}

pub(super) enum RaceOutcome {
    Won(RaceWin),
    Failed {
        losers: Vec<RaceLoser>,
        last_failure: FailureClass,
    },
    ClientCancelled,
}

/// Reads smoothed TCP RTT (in milliseconds) from `TCP_INFO` when available on Linux/Android.
pub(super) fn read_socket_rtt_ms(stream: &TcpStream) -> Option<u32> {
    let info = read_tcp_info(stream)?;
    if info.rtt_us == 0 {
        None
    } else {
        Some((info.rtt_us / 1000).max(1))
    }
}

/// Stage 2.2: Computes live ServerHello wait timeout from measured TCP RTT (floor 650 ms, cap 2500 ms).
pub(super) fn compute_live_hello_timeout(
    rtt_ms: Option<u32>,
    strat: Option<DesyncStrategy>,
    attempt_num: usize,
    rtt_adaptive: bool,
) -> Duration {
    if rtt_adaptive {
        if let Some(rtt) = rtt_ms {
            let family = strat
                .map(strategy_family)
                .unwrap_or(StrategyFamily::RawSplit);
            let scaled = match family {
                StrategyFamily::HoldTimeout | StrategyFamily::FakeTtl => {
                    u64::from(rtt).saturating_mul(5)
                }
                _ => (u64::from(rtt).saturating_mul(7)) / 2,
            };
            return Duration::from_millis(scaled.clamp(650, 2_500));
        }
    }
    if attempt_num >= 4 {
        Duration::from_millis(1_000)
    } else {
        Duration::from_millis(1_400)
    }
}

pub(super) fn is_tls_fatal_alert(buf: &[u8]) -> bool {
    buf.len() >= 7 && buf[0] == 0x15 && buf[5] == 0x02
}

pub(super) fn classify_first_reply(
    res: &Result<std::io::Result<usize>, tokio::time::error::Elapsed>,
    buf: &[u8],
    is_tls_hello: bool,
    expected_host: Option<&str>,
) -> Option<(ObservedFailureKind, FailureClass)> {
    match res {
        Ok(Ok(n)) if *n > 0 => {
            if is_tls_hello && is_tls_fatal_alert(&buf[..*n]) {
                return Some((ObservedFailureKind::ServerTlsAlert, FailureClass::Network));
            }
            if !is_tls_hello && is_dpi_http_redirect(&buf[..*n], expected_host) {
                return Some((ObservedFailureKind::HandshakeRst, FailureClass::Network));
            }
            None
        }
        Ok(Ok(_)) => Some((ObservedFailureKind::HandshakeRst, FailureClass::Network)),
        Ok(Err(_)) => Some((ObservedFailureKind::HandshakeRst, FailureClass::Network)),
        Err(_) => Some((
            ObservedFailureKind::SilentDrop,
            FailureClass::BlackholeZeroDownstream,
        )),
    }
}

/// Applies Stage 4.1 cached measured TTL and working whitelisted SNI for `FakeTtl*` strategies.
pub(super) fn effective_compat_for_strategy(
    base: &LocalCompatProfile,
    desync_cache: &DesyncStrategyCache,
    ngen: NetworkGeneration,
    dst_ip: IpAddr,
    strat: Option<DesyncStrategy>,
) -> LocalCompatProfile {
    let mut out = base.clone();
    if let Some(s) = strat {
        if strategy_family(s) == StrategyFamily::FakeTtl {
            if let Some((_, safe_ttl)) = desync_cache.measured_ttl_for(ngen, dst_ip) {
                out.fake_ttl = safe_ttl;
            }
            if s == DesyncStrategy::FakeTtlWhitelist && out.fake_sni_whitelist.is_empty() {
                if let Some(domain) = desync_cache.working_fake_sni_for(ngen) {
                    out.fake_sni_whitelist = vec![domain];
                }
            }
        }
    }
    out
}

pub(super) struct FailureRecordCtx<'a> {
    pub(super) desync_cache: &'a DesyncStrategyCache,
    pub(super) gfe_cache: &'a RuntimeVipFailover,
    pub(super) ngen: NetworkGeneration,
    pub(super) dst_ip: IpAddr,
    pub(super) host_key: Option<&'a str>,
    pub(super) inband_host: &'a str,
    pub(super) inband_proto: IrProtocolContext,
    pub(super) eff_family: IpFamily,
    pub(super) initial: &'a [u8],
    pub(super) allow_tls_rec: bool,
    pub(super) nano_live_enabled: bool,
    pub(super) bytes_recv: u64,
    pub(super) syn_rtt_ms: Option<u32>,
}

/// Records a single attributed failure into `DesyncStrategyCache` (Bayesian + Stage 3.1 failure
/// action + legacy fallback index) and optionally into `InBandOrchestrator` when Nano is enabled.
pub(super) fn record_attributed_failure(
    ctx: &FailureRecordCtx<'_>,
    idx_opt: Option<usize>,
    strat_opt: Option<DesyncStrategy>,
    kind: ObservedFailureKind,
    now_ms: u64,
) {
    if kind == ObservedFailureKind::NetworkOffline {
        return;
    }
    let is_v6 = ctx.dst_ip.is_ipv6();
    if let Some(strat) = strat_opt {
        ctx.desync_cache.note_host_failure_with_kind(
            ctx.ngen,
            is_v6,
            ctx.host_key,
            strat,
            kind,
            now_ms,
        );
    }
    if kind != ObservedFailureKind::ServerTlsAlert {
        if let Some(idx) = idx_opt {
            ctx.desync_cache.advance_for_flow_filtered(
                ctx.ngen,
                ctx.dst_ip,
                ctx.host_key,
                idx,
                ctx.allow_tls_rec,
            );
        }
        if ctx.nano_live_enabled {
            let sig = match kind {
                ObservedFailureKind::HandshakeRst => InBandFailureSignal::IncomingRst,
                ObservedFailureKind::MidstreamStall => InBandFailureSignal::TcpStall16k,
                ObservedFailureKind::SilentDrop => InBandFailureSignal::HandshakeTimeout,
                _ => InBandFailureSignal::HandshakeEof,
            };
            let _ = ctx.gfe_cache.inband.record_failure_of(
                ctx.inband_host,
                sig,
                strat_opt.map(strategy_name),
                InBandContext {
                    is_ipv6: ctx.eff_family == IpFamily::V6,
                    protocol: ctx.inband_proto,
                    syn_rtt_ms: ctx.syn_rtt_ms.unwrap_or(25) as f32,
                    bytes_recv: ctx.bytes_recv,
                    ch_bytes: ctx.initial.len().min(u16::MAX as usize) as u16,
                    has_pq_or_ech: detect_pq_or_ech_in_client_hello(ctx.initial),
                    ..Default::default()
                },
                now_ms,
            );
        }
    }
}

pub(super) struct RaceReplyCtx<'a> {
    pub(super) dst_sa: SocketAddr,
    pub(super) attempt_timeout: Duration,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) is_tls_hello: bool,
    pub(super) is_tg_dc: bool,
    pub(super) effective_host: Option<&'a str>,
    pub(super) initial: &'a [u8],
    pub(super) client_done: bool,
    pub(super) protector: &'a SharedProtector,
    pub(super) desync_cache: &'a Arc<DesyncStrategyCache>,
    pub(super) gfe_cache: &'a RuntimeVipFailover,
    pub(super) from_upstream_tx: &'a mpsc::Sender<Vec<u8>>,
    pub(super) ngen: NetworkGeneration,
    pub(super) allow_hedge: bool,
    pub(super) attempt_num: usize,
    pub(super) claim_req: HostClaimReq<'a>,
}

/// Shared single-or-hedged first-reply waiter used by both AUTO and explicit modes.
/// Guarantees every failing branch (primary, hedged, or both) is reported in `losers` so
/// neither strategy's failure is ever silently dropped (Stage 1.3 + Stage 1.5).
pub(super) async fn race_first_server_reply(
    mut s1: TcpStream,
    attempt1: RaceAttempt,
    tried: &mut Vec<DesyncStrategy>,
    ctx: &RaceReplyCtx<'_>,
) -> RaceOutcome {
    let flags = ctx.compat.effective_search_flags();
    let rtt1 = read_socket_rtt_ms(&s1);
    let hello_timeout = compute_live_hello_timeout(
        rtt1,
        attempt1.strat_opt,
        ctx.attempt_num,
        flags.rtt_adaptive_timeout,
    );
    let mut rx1 = vec![0u8; 16_384];
    let mut losers: Vec<RaceLoser> = Vec::new();

    if !ctx.allow_hedge || !ctx.is_tls_hello {
        let res = tokio::select! {
            _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
            r = tokio::time::timeout(hello_timeout, s1.read(&mut rx1)) => r,
        };
        return match classify_first_reply(&res, &rx1, ctx.is_tls_hello, ctx.effective_host) {
            None => {
                let first_len = res.ok().and_then(Result::ok).unwrap_or(0);
                RaceOutcome::Won(RaceWin {
                    stream: s1,
                    first_rx: rx1,
                    first_len,
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    win_clamp: attempt1.win_clamp,
                    claim: attempt1.claim,
                    tcp_rtt_ms: rtt1,
                    losers,
                })
            }
            Some((kind, fc)) => {
                losers.push(RaceLoser {
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    kind,
                });
                RaceOutcome::Failed {
                    losers,
                    last_failure: fc,
                }
            }
        };
    }

    let hedge_wait = Duration::from_millis(500).min(hello_timeout / 2);
    let first_phase = tokio::select! {
        _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
        r = tokio::time::timeout(hedge_wait, s1.read(&mut rx1)) => r,
    };

    if let Ok(inner) = first_phase {
        let wrapped = Ok(inner);
        return match classify_first_reply(&wrapped, &rx1, ctx.is_tls_hello, ctx.effective_host) {
            None => {
                let first_len = wrapped.ok().and_then(Result::ok).unwrap_or(0);
                RaceOutcome::Won(RaceWin {
                    stream: s1,
                    first_rx: rx1,
                    first_len,
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    win_clamp: attempt1.win_clamp,
                    claim: attempt1.claim,
                    tcp_rtt_ms: rtt1,
                    losers,
                })
            }
            Some((kind, fc)) => {
                losers.push(RaceLoser {
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    kind,
                });
                RaceOutcome::Failed {
                    losers,
                    last_failure: fc,
                }
            }
        };
    }

    // Primary did not answer within `hedge_wait`; try claiming a hedged 2nd candidate within
    // the 10-handshakes/10s host budget without blocking.
    let rem_timeout = hello_timeout
        .saturating_sub(hedge_wait)
        .max(Duration::from_millis(250));
    let hedge_guard = ctx
        .desync_cache
        .try_claim_hedge_guarded(&ctx.claim_req, tried);

    let Some(guard2) = hedge_guard else {
        let res = tokio::select! {
            _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
            r = tokio::time::timeout(rem_timeout, s1.read(&mut rx1)) => r,
        };
        return match classify_first_reply(&res, &rx1, ctx.is_tls_hello, ctx.effective_host) {
            None => {
                let first_len = res.ok().and_then(Result::ok).unwrap_or(0);
                RaceOutcome::Won(RaceWin {
                    stream: s1,
                    first_rx: rx1,
                    first_len,
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    win_clamp: attempt1.win_clamp,
                    claim: attempt1.claim,
                    tcp_rtt_ms: rtt1,
                    losers,
                })
            }
            Some((kind, fc)) => {
                losers.push(RaceLoser {
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    kind,
                });
                RaceOutcome::Failed {
                    losers,
                    last_failure: fc,
                }
            }
        };
    };

    let strat2 = guard2.strategy();
    let idx2 = guard2.index();
    tried.push(strat2);
    let eff_compat2 = effective_compat_for_strategy(
        ctx.compat,
        ctx.desync_cache,
        ctx.ngen,
        ctx.dst_sa.ip(),
        Some(strat2),
    );
    let mss2 = strategy_tcp_mss(strat2, &eff_compat2);
    let win_clamp2 = strategy_tcp_window_clamp(strat2);
    let dial2 = connect_tcp_with_fallbacks(TcpFallbackDialOpts {
        dst_sa: ctx.dst_sa,
        attempt_timeout: ctx.attempt_timeout.min(Duration::from_millis(900)),
        protector: ctx.protector,
        tcp_mss: mss2,
        tcp_window_clamp: win_clamp2,
        is_tg_dc: ctx.is_tg_dc,
        sni_host: ctx.effective_host,
        gfe_cache: ctx.gfe_cache,
        ngen: ctx.ngen,
    })
    .await;

    let mut s2 = match dial2 {
        Ok(stream) => stream,
        Err(_) => {
            // Hedge connect failed (do not mark strat2 as DPI block; finish waiting on s1).
            drop(guard2);
            let res = tokio::select! {
                _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
                r = tokio::time::timeout(rem_timeout, s1.read(&mut rx1)) => r,
            };
            return match classify_first_reply(&res, &rx1, ctx.is_tls_hello, ctx.effective_host) {
                None => {
                    let first_len = res.ok().and_then(Result::ok).unwrap_or(0);
                    RaceOutcome::Won(RaceWin {
                        stream: s1,
                        first_rx: rx1,
                        first_len,
                        idx_opt: attempt1.idx_opt,
                        strat_opt: attempt1.strat_opt,
                        win_clamp: attempt1.win_clamp,
                        claim: attempt1.claim,
                        tcp_rtt_ms: rtt1,
                        losers,
                    })
                }
                Some((kind, fc)) => {
                    losers.push(RaceLoser {
                        idx_opt: attempt1.idx_opt,
                        strat_opt: attempt1.strat_opt,
                        kind,
                    });
                    RaceOutcome::Failed {
                        losers,
                        last_failure: fc,
                    }
                }
            };
        }
    };

    if write_tcp_initial_with_strategy(&mut s2, ctx.initial, &eff_compat2, Some(strat2))
        .await
        .is_err()
    {
        losers.push(RaceLoser {
            idx_opt: Some(idx2),
            strat_opt: Some(strat2),
            kind: ObservedFailureKind::HandshakeRst,
        });
        drop(guard2);
        let res = tokio::select! {
            _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
            r = tokio::time::timeout(rem_timeout, s1.read(&mut rx1)) => r,
        };
        return match classify_first_reply(&res, &rx1, ctx.is_tls_hello, ctx.effective_host) {
            None => {
                let first_len = res.ok().and_then(Result::ok).unwrap_or(0);
                RaceOutcome::Won(RaceWin {
                    stream: s1,
                    first_rx: rx1,
                    first_len,
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    win_clamp: attempt1.win_clamp,
                    claim: attempt1.claim,
                    tcp_rtt_ms: rtt1,
                    losers,
                })
            }
            Some((kind, fc)) => {
                losers.push(RaceLoser {
                    idx_opt: attempt1.idx_opt,
                    strat_opt: attempt1.strat_opt,
                    kind,
                });
                RaceOutcome::Failed {
                    losers,
                    last_failure: fc,
                }
            }
        };
    }

    if ctx.client_done {
        let _ = s2.shutdown().await;
    }
    let rtt2 = read_socket_rtt_ms(&s2);
    let mut rx2 = vec![0u8; 16_384];

    let first_event = tokio::select! {
        _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
        r1 = tokio::time::timeout(rem_timeout, s1.read(&mut rx1)) => (true, r1),
        r2 = tokio::time::timeout(rem_timeout, s2.read(&mut rx2)) => (false, r2),
    };

    match first_event {
        (true, r1) => {
            match classify_first_reply(&r1, &rx1, ctx.is_tls_hello, ctx.effective_host) {
                None => {
                    // Primary won! Drop s2 cleanly without falsely penalizing strat2.
                    drop(guard2);
                    let first_len = r1.ok().and_then(Result::ok).unwrap_or(0);
                    RaceOutcome::Won(RaceWin {
                        stream: s1,
                        first_rx: rx1,
                        first_len,
                        idx_opt: attempt1.idx_opt,
                        strat_opt: attempt1.strat_opt,
                        win_clamp: attempt1.win_clamp,
                        claim: attempt1.claim,
                        tcp_rtt_ms: rtt1,
                        losers,
                    })
                }
                Some((kind1, fc1)) => {
                    // Primary failed -> record primary as loser and wait on hedged s2!
                    losers.push(RaceLoser {
                        idx_opt: attempt1.idx_opt,
                        strat_opt: attempt1.strat_opt,
                        kind: kind1,
                    });
                    drop(attempt1.claim);
                    let r2 = tokio::select! {
                        _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
                        r = tokio::time::timeout(rem_timeout, s2.read(&mut rx2)) => r,
                    };
                    match classify_first_reply(&r2, &rx2, ctx.is_tls_hello, ctx.effective_host) {
                        None => {
                            let first_len = r2.ok().and_then(Result::ok).unwrap_or(0);
                            RaceOutcome::Won(RaceWin {
                                stream: s2,
                                first_rx: rx2,
                                first_len,
                                idx_opt: Some(idx2),
                                strat_opt: Some(strat2),
                                win_clamp: win_clamp2,
                                claim: Some(guard2),
                                tcp_rtt_ms: rtt2,
                                losers,
                            })
                        }
                        Some((kind2, fc2)) => {
                            // BOTH failed -> BOTH are recorded in `losers` (Stage 1.3)!
                            losers.push(RaceLoser {
                                idx_opt: Some(idx2),
                                strat_opt: Some(strat2),
                                kind: kind2,
                            });
                            RaceOutcome::Failed {
                                losers,
                                last_failure: if fc2 == FailureClass::BlackholeZeroDownstream {
                                    fc2
                                } else {
                                    fc1
                                },
                            }
                        }
                    }
                }
            }
        }
        (false, r2) => {
            match classify_first_reply(&r2, &rx2, ctx.is_tls_hello, ctx.effective_host) {
                None => {
                    // Hedged s2 won after primary already missed hedge_wait -> record primary as loser!
                    losers.push(RaceLoser {
                        idx_opt: attempt1.idx_opt,
                        strat_opt: attempt1.strat_opt,
                        kind: ObservedFailureKind::SilentDrop,
                    });
                    drop(attempt1.claim);
                    let first_len = r2.ok().and_then(Result::ok).unwrap_or(0);
                    RaceOutcome::Won(RaceWin {
                        stream: s2,
                        first_rx: rx2,
                        first_len,
                        idx_opt: Some(idx2),
                        strat_opt: Some(strat2),
                        win_clamp: win_clamp2,
                        claim: Some(guard2),
                        tcp_rtt_ms: rtt2,
                        losers,
                    })
                }
                Some((kind2, fc2)) => {
                    // Hedged s2 failed -> record s2 as loser and keep waiting on primary s1!
                    losers.push(RaceLoser {
                        idx_opt: Some(idx2),
                        strat_opt: Some(strat2),
                        kind: kind2,
                    });
                    drop(guard2);
                    let r1 = tokio::select! {
                        _ = ctx.from_upstream_tx.closed() => return RaceOutcome::ClientCancelled,
                        r = tokio::time::timeout(rem_timeout, s1.read(&mut rx1)) => r,
                    };
                    match classify_first_reply(&r1, &rx1, ctx.is_tls_hello, ctx.effective_host) {
                        None => {
                            let first_len = r1.ok().and_then(Result::ok).unwrap_or(0);
                            RaceOutcome::Won(RaceWin {
                                stream: s1,
                                first_rx: rx1,
                                first_len,
                                idx_opt: attempt1.idx_opt,
                                strat_opt: attempt1.strat_opt,
                                win_clamp: attempt1.win_clamp,
                                claim: attempt1.claim,
                                tcp_rtt_ms: rtt1,
                                losers,
                            })
                        }
                        Some((kind1, fc1)) => {
                            // BOTH failed -> BOTH are recorded in `losers` (Stage 1.3)!
                            losers.push(RaceLoser {
                                idx_opt: attempt1.idx_opt,
                                strat_opt: attempt1.strat_opt,
                                kind: kind1,
                            });
                            RaceOutcome::Failed {
                                losers,
                                last_failure: if fc1 == FailureClass::BlackholeZeroDownstream {
                                    fc1
                                } else {
                                    fc2
                                },
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) struct PumpFinalizeCtx<'a> {
    pub(super) node_id: NodeId,
    pub(super) eff_family: IpFamily,
    pub(super) dst_ip: IpAddr,
    pub(super) is_tls_hello: bool,
    pub(super) is_plain_http: bool,
    pub(super) allow_tls_rec: bool,
    pub(super) nano_live_enabled: bool,
    pub(super) svc_cat: Option<&'static str>,
    pub(super) host_key: Option<&'a str>,
    pub(super) effective_host: Option<&'a str>,
    pub(super) inband_host: &'a str,
    pub(super) inband_proto: IrProtocolContext,
    pub(super) initial: &'a [u8],
    pub(super) quality: QualityProfile,
    pub(super) started: Instant,
    pub(super) pre_up_bytes: u64,
    pub(super) used_fallback: bool,
    pub(super) explicit_mode_info: Option<(String, String, Option<DesyncStrategy>)>,
    pub(super) desync_cache: &'a DesyncStrategyCache,
    pub(super) gfe_cache: &'a RuntimeVipFailover,
    pub(super) to_upstream_rx: &'a mut mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: &'a mpsc::Sender<Vec<u8>>,
    pub(super) wake: &'a Notify,
    pub(super) tel_tx: &'a mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) ngen: NetworkGeneration,
    pub(super) pver: PolicyVersion,
}

/// Completes a winning race connection:
/// 1. Records all race losers (Stage 1.3)
/// 2. Immediately publishes provisional winner on first good reply (Stage 1.2)
/// 3. Pumps traffic with `TlsRecordCursor` + `SessionTrafficMonitor` (Stage 1.1)
/// 4. Applies the three-outcome rule (Confirmed Success / Confirmed Failure / Neutral + Level 2)
pub(super) async fn finalize_and_pump_compat_win(mut win: RaceWin, ctx: PumpFinalizeCtx<'_>) {
    let now_ms = SystemClock.now_ms();
    let fail_ctx = FailureRecordCtx {
        desync_cache: ctx.desync_cache,
        gfe_cache: ctx.gfe_cache,
        ngen: ctx.ngen,
        dst_ip: ctx.dst_ip,
        host_key: ctx.host_key,
        inband_host: ctx.inband_host,
        inband_proto: ctx.inband_proto,
        eff_family: ctx.eff_family,
        initial: ctx.initial,
        allow_tls_rec: ctx.allow_tls_rec,
        nano_live_enabled: ctx.nano_live_enabled,
        bytes_recv: 0,
        syn_rtt_ms: win.tcp_rtt_ms,
    };
    for loser in &win.losers {
        record_attributed_failure(
            &fail_ctx,
            loser.idx_opt,
            loser.strat_opt,
            loser.kind,
            now_ms,
        );
    }

    // Stage 1.2: publish provisional winner IMMEDIATELY on first good server reply so sibling
    // connections reuse it without waiting for this HTTP/2 / TLS flow to close.
    if let Some(idx) = win.idx_opt {
        ctx.desync_cache
            .publish_provisional_winner(ctx.ngen, ctx.dst_ip, ctx.host_key, idx);
    }
    ctx.desync_cache.record_first_working_answer_ms(
        ctx.started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32,
    );
    // Release the search in-flight claim now that a provisional winner has been published.
    if let Some(claim) = win.claim.take() {
        claim.release();
    }

    let pending_clamp = if win.win_clamp.is_some() {
        if win.first_len >= WIN_CLAMP_RESTORE_BYTES {
            restore_tcp_window_clamp(&win.stream);
            None
        } else {
            Some(WIN_CLAMP_RESTORE_BYTES as u64)
        }
    } else {
        None
    };

    let send_err = ctx
        .from_upstream_tx
        .send(win.first_rx[..win.first_len].to_vec())
        .await
        .is_err();
    ctx.wake.notify_one();
    if send_err {
        let _ = ctx
            .tel_tx
            .send(TelemetryMsg::FlowOutcome {
                node_id: ctx.node_id,
                session_id: ctx.sid,
                net_gen: ctx.ngen,
                policy_ver: ctx.pver,
                proto: TransportProto::Tcp,
                family: ctx.eff_family,
                quality: ctx.quality,
                rtt_ms: None,
                jitter_ms: None,
                up_bytes: ctx.pre_up_bytes,
                down_bytes: win.first_len as u64,
                is_one_way: false,
                failure: Some(FailureClass::ClientCancelled),
            })
            .await;
        return;
    }

    let rtt = ctx.started.elapsed().as_millis() as u32;
    let mut http_sample = if ctx.is_plain_http {
        win.first_rx[..win.first_len.min(2048)].to_vec()
    } else {
        Vec::new()
    };
    let report = pump_tcp_stream_detailed(
        &mut win.stream,
        ctx.to_upstream_rx,
        ctx.from_upstream_tx,
        ctx.wake,
        TcpPumpOpts {
            compat: None,
            first_write: false,
            initial_up: ctx.pre_up_bytes,
            initial_down: win.first_len as u64,
            restore_clamp_at_bytes: pending_clamp,
            enable_16k_stall_watchdog: ctx.is_tls_hello,
            idle_timeout: if ctx.is_tls_hello {
                TCP_READ_IDLE_TIMEOUT
            } else {
                TCP_CHAT_IDLE_TIMEOUT
            },
            is_video_quality: ctx.quality == QualityProfile::Video,
        },
        TcpDetailedPumpCtx {
            down_prefix: &win.first_rx[..win.first_len],
            is_tls: ctx.is_tls_hello,
            tcp_rtt_ms: win.tcp_rtt_ms,
            traffic_monitor: Some(&ctx.gfe_cache.traffic_monitor),
            first_down_sample: ctx.is_plain_http.then_some(&mut http_sample),
            stall_timeout_override: None,
        },
    )
    .await;

    apply_post_pump_outcomes(
        report,
        &http_sample,
        win.idx_opt,
        win.strat_opt,
        win.tcp_rtt_ms,
        rtt,
        ctx,
    )
    .await;
}

/// Applies Stage 1.1 three-outcome attribution + health & telemetry emission after a completed pump.
pub(super) async fn apply_post_pump_outcomes(
    report: TcpPumpReport,
    http_sample: &[u8],
    idx_opt: Option<usize>,
    strat_opt: Option<DesyncStrategy>,
    tcp_rtt_ms: Option<u32>,
    rtt: u32,
    ctx: PumpFinalizeCtx<'_>,
) {
    let now_ms = SystemClock.now_ms();
    let is_v6 = ctx.dst_ip.is_ipv6();
    let http_dpi_redir = ctx.is_plain_http && is_dpi_http_redirect(http_sample, ctx.effective_host);
    let passed_64kb = report.down_bytes >= CONFIRM_MIN_DOWN_BYTES;
    let is_confirmed_success = !http_dpi_redir
        && !report.midstream_stall
        && report.failure.is_none()
        && report.down_bytes > 0
        && (passed_64kb || report.exit_reason == PumpExitReason::CleanServerEof);
    let is_confirmed_failure = http_dpi_redir
        || matches!(
            report.exit_reason,
            PumpExitReason::MidRecordStall | PumpExitReason::UnansweredRequestStall
        )
        || matches!(report.failure, Some(FailureClass::BlackholeZeroDownstream));

    if is_confirmed_success {
        if let Some(idx) = idx_opt {
            ctx.desync_cache.confirm_host_winner(ConfirmHostWinnerReq {
                net_gen: ctx.ngen,
                ip: ctx.dst_ip,
                key: ctx.host_key,
                category: ctx.svc_cat,
                idx,
                passed_64kb,
                now_ms,
            });
        } else if passed_64kb {
            ctx.desync_cache
                .note_host_passed_64kb(ctx.ngen, is_v6, ctx.host_key);
        }
        if ctx.nano_live_enabled {
            ctx.gfe_cache.inband.record_success_of(
                ctx.inband_host,
                ctx.inband_proto,
                strat_opt.map(strategy_name),
                now_ms,
            );
        }
        if let Some((ref flow_cache_key, _, explicit_strat_opt)) = ctx.explicit_mode_info {
            if strat_opt != explicit_strat_opt {
                ctx.desync_cache
                    .record_explicit_fallback(ctx.ngen, flow_cache_key, strat_opt);
            }
        }
    } else if is_confirmed_failure {
        let kind = if http_dpi_redir {
            ObservedFailureKind::HandshakeRst
        } else if report.midstream_stall {
            ObservedFailureKind::MidstreamStall
        } else {
            ObservedFailureKind::SilentDrop
        };
        let fail_ctx = FailureRecordCtx {
            desync_cache: ctx.desync_cache,
            gfe_cache: ctx.gfe_cache,
            ngen: ctx.ngen,
            dst_ip: ctx.dst_ip,
            host_key: ctx.host_key,
            inband_host: ctx.inband_host,
            inband_proto: ctx.inband_proto,
            eff_family: ctx.eff_family,
            initial: ctx.initial,
            allow_tls_rec: ctx.allow_tls_rec,
            nano_live_enabled: ctx.nano_live_enabled,
            bytes_recv: report.down_bytes,
            syn_rtt_ms: tcp_rtt_ms,
        };
        record_attributed_failure(&fail_ctx, idx_opt, strat_opt, kind, now_ms);
        if let Some((ref flow_cache_key, _, _)) = ctx.explicit_mode_info {
            ctx.desync_cache
                .clear_explicit_fallback(ctx.ngen, flow_cache_key);
        }
    } else if report.exit_reason == PumpExitReason::BoundaryStallSuspected {
        // Stage 1.1 Level 2: do NOT confirm or penalize yet; after 3 consecutive boundary stalls
        // without any 64 KB transfer, revoke provisional winner and request targeted 64 KB AutoTune.
        if ctx
            .desync_cache
            .record_boundary_stall_suspicion(ctx.ngen, is_v6, ctx.host_key)
        {
            emit_boundary_stall_suspicion(
                ctx.tel_tx,
                (ctx.ngen, ctx.pver),
                ctx.svc_cat,
                strat_opt.map(|s| strategy_name(s).to_string()),
            )
            .await;
        }
    }
    // Note: NetworkOutageSilence, IdleTimeout, ClientCancelled, and short non-EOF HTTP/2 flows
    // are intentionally Neutral (neither confirming nor penalizing the strategy).

    let failed_explicit =
        ctx.explicit_mode_info
            .as_ref()
            .and_then(|(_, explicit_name, explicit_opt)| {
                if strat_opt != *explicit_opt || report.failure.is_some() || report.midstream_stall
                {
                    Some(explicit_name.clone())
                } else {
                    None
                }
            });
    let effective_failure = if report.exit_reason == PumpExitReason::NetworkOutageSilence {
        // Network loss should not count as a strategy DPI failure in service health.
        Some(FailureClass::ClientCancelled)
    } else {
        report.failure
    };
    emit_service_health_update(
        ctx.tel_tx,
        EmitServiceHealthInput {
            epoch: (ctx.ngen, ctx.pver),
            service_category: ctx.svc_cat,
            strategy_name: strat_opt.map(|st| strategy_name(st).to_string()),
            failed_explicit_strategy: failed_explicit,
            down_bytes: report.down_bytes,
            midstream_stall: report.midstream_stall,
            used_fallback: ctx.used_fallback,
            failure: effective_failure,
        },
    )
    .await;
    let _ = ctx
        .tel_tx
        .send(TelemetryMsg::FlowOutcome {
            node_id: ctx.node_id,
            session_id: ctx.sid,
            net_gen: ctx.ngen,
            policy_ver: ctx.pver,
            proto: TransportProto::Tcp,
            family: ctx.eff_family,
            quality: ctx.quality,
            rtt_ms: Some(rtt),
            jitter_ms: None,
            up_bytes: report.up_bytes,
            down_bytes: report.down_bytes,
            is_one_way: false,
            failure: report.failure,
        })
        .await;
}
