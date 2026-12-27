//! Strategy IR v1 compiler and non-root execution engine over `local_compat` & `socket` primitives.
//!
//! Shared by both production `BootfiSession` / diagnostics and the loopback `dpi_lab` simulator
//! to guarantee Sim-to-Real parity.

use crate::local_compat::{
    build_quic_v2_upgrade_decoy, is_loopback_ip, restore_tcp_ttl, restore_udp_ttl,
    send_fake_chunk_async, send_tcp_oob, set_tcp_ttl, set_udp_ttl, FakeMemfdState, FakePayloadKind,
};
use crate::socket::read_tcp_info;
use bootfi_model::{
    resolve_decoy_ttl, validate_strategy_ir, IrAnchor, IrOp, IrOpcode, IrProtocolContext,
    IrTrigger, RuntimeCaps, StrategyIr, MAX_IR_OPS,
};
use std::io;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use super::compile::compile_strategy_ir;
use super::types::*;

pub(super) struct TcpTtlRestoreGuard<'a> {
    pub(super) stream: &'a mut TcpStream,
    pub(super) orig_ttl: Option<u32>,
}

impl Drop for TcpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        restore_tcp_ttl(self.stream, self.orig_ttl.take());
    }
}

pub(super) struct UdpTtlRestoreGuard<'a> {
    pub(super) sock: &'a UdpSocket,
    pub(super) target: SocketAddr,
    pub(super) orig_ttl: Option<u32>,
}

impl Drop for UdpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        restore_udp_ttl(self.sock, self.target, self.orig_ttl.take());
    }
}

/// Executes a validated `StrategyIr` over an already-connected non-root `TcpStream`.
pub async fn execute_strategy_ir_tcp(
    stream: &mut TcpStream,
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> io::Result<IrExecutionMetrics> {
    let mut effective_ctx = ctx.clone();
    if effective_ctx.dst_port.is_none() {
        effective_ctx.dst_port = stream.peer_addr().ok().map(|sa| sa.port());
    }
    let plan = compile_strategy_ir(ir, payload, &effective_ctx).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid strategy_ir: {e}"),
        )
    })?;
    let _ = stream.set_nodelay(true);
    let mut kept_memfds: Vec<FakeMemfdState> = Vec::new();
    let mut wire_bytes_written = 0usize;
    let is_loopback = stream.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));

    for chunk in &plan.chunks {
        if let Some((fake_ttl, template)) = chunk.use_fake_sendfile {
            if !is_loopback {
                let kind = if template == 0 {
                    FakePayloadKind::FullTlsHello
                } else {
                    FakePayloadKind::MidSniDecoy
                };
                send_fake_chunk_async(
                    stream,
                    &chunk.data,
                    u32::from(fake_ttl),
                    kind,
                    chunk.pause_after,
                    &mut kept_memfds,
                )
                .await?;
                wire_bytes_written = wire_bytes_written.saturating_add(chunk.data.len());
                continue;
            }
        }

        let orig_ttl = if is_loopback {
            None
        } else {
            chunk.ttl.and_then(|t| set_tcp_ttl(stream, t))
        };

        let send_res = {
            let ttl_guard = TcpTtlRestoreGuard { stream, orig_ttl };
            let res = if let Some(oob_byte) = chunk.oob_byte {
                let mut oob_buf = Vec::with_capacity(chunk.data.len() + 1);
                oob_buf.extend_from_slice(&chunk.data);
                oob_buf.push(oob_byte);
                send_tcp_oob(ttl_guard.stream, &oob_buf).await
            } else {
                async {
                    ttl_guard.stream.write_all(&chunk.data).await?;
                    ttl_guard.stream.flush().await
                }
                .await
            };
            if orig_ttl.is_some() && !chunk.pause_after.is_zero() {
                tokio::time::sleep(chunk.pause_after).await;
            }
            res
        };
        send_res?;
        wire_bytes_written = wire_bytes_written.saturating_add(chunk.data.len());

        if orig_ttl.is_none() && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
    }

    let tcp_info = read_tcp_info(stream);
    Ok(IrExecutionMetrics {
        canonical_ir: plan.canonical_ir,
        wire_bytes_written,
        chunk_count: plan.chunks.len(),
        tcp_info,
    })
}

/// Executes a validated UDP / QUIC `StrategyIr` over a protected `UdpSocket`.
pub async fn execute_strategy_ir_udp(
    sock: &UdpSocket,
    target: SocketAddr,
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> io::Result<IrExecutionMetrics> {
    let plan = compile_strategy_ir(ir, payload, ctx).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid strategy_ir: {e}"),
        )
    })?;

    if plan.quic_block_fallback {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "quic_block_fallback_ir",
        ));
    }

    let mut wire_bytes_written = 0usize;
    let mut chunk_count = 0usize;
    let is_loopback = is_loopback_ip(target.ip());

    if let Some((repeats, decoy_ttl, pad_bytes)) = plan.quic_fake_init {
        if !is_loopback {
            let mut decoy =
                build_quic_v2_upgrade_decoy(payload).unwrap_or_else(|| payload.to_vec());
            if usize::from(pad_bytes) > decoy.len() {
                decoy.resize(usize::from(pad_bytes).min(1450), 0x00);
            }
            if let Some(orig_ttl) = set_udp_ttl(sock, target, u32::from(decoy_ttl)) {
                let _ttl_guard = UdpTtlRestoreGuard {
                    sock,
                    target,
                    orig_ttl: Some(orig_ttl),
                };
                for _ in 0..repeats {
                    if let Ok(n) = sock.send_to(&decoy, target).await {
                        wire_bytes_written = wire_bytes_written.saturating_add(n);
                        chunk_count += 1;
                    }
                }
            }
        }
    }

    let mut out_payload = payload.to_vec();
    let is_quic_v1_initial = out_payload.len() >= 5
        && (out_payload[0] & 0xf0) == 0xc0
        && out_payload[1..5] == [0x00, 0x00, 0x00, 0x01];
    if is_quic_v1_initial {
        if let Some((target_len, _v2_hint)) = plan.quic_pad_target {
            let tgt = usize::from(target_len).clamp(1200, 1472);
            if out_payload.len() < tgt {
                out_payload.resize(tgt, 0x00);
            }
        }
    }

    // Never slice an already-AEAD-encrypted QUIC Initial datagram into raw UDP fragments;
    // when `QuicCryptoFrag` is requested on a public target, emit a TTL-limited decoy prefix
    // (optionally out-of-order) while keeping the authentic Initial datagram intact.
    if let Some((split_bytes, out_of_order)) = plan.quic_crypto_frag {
        if !is_loopback && out_payload.len() > usize::from(split_bytes).max(64) {
            let cut = usize::from(split_bytes).clamp(64, out_payload.len().min(512));
            let decoy_slice = if out_of_order {
                &out_payload[out_payload.len() - cut..]
            } else {
                &out_payload[..cut]
            };
            let decoy_ttl = u32::from(resolve_decoy_ttl(Some(2), ctx.estimated_hops, None));
            if let Some(orig_ttl) = set_udp_ttl(sock, target, decoy_ttl) {
                let _ttl_guard = UdpTtlRestoreGuard {
                    sock,
                    target,
                    orig_ttl: Some(orig_ttl),
                };
                if let Ok(n) = sock.send_to(decoy_slice, target).await {
                    wire_bytes_written = wire_bytes_written.saturating_add(n);
                    chunk_count += 1;
                }
            }
        }
    }
    let n = sock.send_to(&out_payload, target).await?;
    wire_bytes_written = wire_bytes_written.saturating_add(n);
    chunk_count += 1;

    Ok(IrExecutionMetrics {
        canonical_ir: plan.canonical_ir,
        wire_bytes_written,
        chunk_count,
        tcp_info: None,
    })
}

/// Deterministic 5–10% exploration trigger gate for Offline RL telemetry collection.
pub const fn should_trigger_exploration(episode_seed: u64, rate_pct: u8) -> bool {
    let bounded = if rate_pct > 20 { 20 } else { rate_pct };
    if bounded == 0 {
        return false;
    }
    (episode_seed % 100) < (bounded as u64)
}

/// Generates a validated, safe exploration mutation from a base `StrategyIr` within `caps` and `protocol`.
pub fn mutate_strategy_ir_for_exploration(
    base: &StrategyIr,
    caps: RuntimeCaps,
    protocol: IrProtocolContext,
    seed: u64,
) -> Option<StrategyIr> {
    let mut candidates: Vec<StrategyIr> = Vec::new();

    match protocol {
        IrProtocolContext::Tls => {
            let mut m0 = base.clone();
            if !m0.ops.iter().any(|o| o.opcode == IrOpcode::TlsRecSplit)
                && m0.ops.len() < MAX_IR_OPS
            {
                m0.trigger = IrTrigger::TlsClientHello;
                m0.ops.insert(
                    0,
                    IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
                );
                candidates.push(m0);
            }
            let mut m1 = base.clone();
            if m1.ops.len() < MAX_IR_OPS {
                m1.ops.push(IrOp::new(IrOpcode::DelayMs, 5, 0));
                candidates.push(m1);
            }
            let mut m2 = base.clone();
            if !m2.ops.iter().any(|o| o.opcode == IrOpcode::WindowClamp)
                && m2.ops.len() < MAX_IR_OPS
            {
                m2.ops.insert(0, IrOp::new(IrOpcode::WindowClamp, 22, 6));
                candidates.push(m2);
            }
        }
        IrProtocolContext::Any => {
            let mut m1 = base.clone();
            if m1.ops.len() < MAX_IR_OPS {
                m1.ops.push(IrOp::new(IrOpcode::DelayMs, 5, 0));
                candidates.push(m1);
            }
            let mut m2 = base.clone();
            if !m2.ops.iter().any(|o| o.opcode == IrOpcode::WindowClamp)
                && m2.ops.len() < MAX_IR_OPS
            {
                m2.ops.insert(0, IrOp::new(IrOpcode::WindowClamp, 22, 6));
                candidates.push(m2);
            }
        }
        IrProtocolContext::Http => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1202220f02100400") {
                candidates.push(m);
            }
        }
        IrProtocolContext::Quic => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1502412320421001") {
                candidates.push(m);
            }
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1501400000") {
                candidates.push(m);
            }
        }
        IrProtocolContext::BinaryNoise => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1412000833080a301600") {
                candidates.push(m);
            }
        }
        IrProtocolContext::Dns => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1701440301") {
                candidates.push(m);
            }
        }
    }

    let valid: Vec<StrategyIr> = candidates
        .into_iter()
        .filter(|c| validate_strategy_ir(c, caps, protocol).is_ok() && c != base)
        .collect();
    if valid.is_empty() {
        return None;
    }
    let idx = (seed as usize) % valid.len();
    valid.into_iter().nth(idx)
}
