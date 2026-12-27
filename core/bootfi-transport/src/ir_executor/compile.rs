//! Strategy IR v1 compiler and non-root execution engine over `local_compat` & `socket` primitives.
//!
//! Shared by both production `BootfiSession` / diagnostics and the loopback `dpi_lab` simulator
//! to guarantee Sim-to-Real parity.

use crate::local_compat::{
    build_http_host_micro_chunks, build_sni_micro_ladder_chunks, is_whatsapp_noise_handshake,
    split_http_host_request, split_tls_client_hello_record_at,
};
use bootfi_model::{
    decode_delay_ms, decode_fake_decoy_params, decode_multi_split_chunks,
    decode_window_clamp_bytes, resolve_decoy_ttl, validate_strategy_ir, IrAnchor, IrOp, IrOpcode,
    IrProtocolContext, IrValidationError, StrategyIr, MAX_TOTAL_DELAY_MS,
    MAX_TOTAL_FAKE_DECOY_REPEATS, SAFE_FALLBACK_DECOY_TTL,
};
use std::time::Duration;

use super::types::*;

pub(super) fn ir_phase3_tier(opcode: IrOpcode) -> u8 {
    match opcode {
        IrOpcode::MultiSplit => 0,
        IrOpcode::Split => 1,
        IrOpcode::Oob => 2,
        IrOpcode::Disorder => 3,
        IrOpcode::FakeDecoy => 4,
        _ => 5,
    }
}

/// Validates and compiles a `StrategyIr` into a deterministic phased execution plan.
pub fn compile_strategy_ir(
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> Result<IrExecutionPlan, IrValidationError> {
    let effective_proto = if ctx.dst_port == Some(5222) || is_whatsapp_noise_handshake(payload) {
        IrProtocolContext::BinaryNoise
    } else {
        ctx.protocol
    };
    validate_strategy_ir(ir, ctx.caps, effective_proto)?;

    let canonical_ir = ir.to_canonical_str()?;
    if !should_trigger_ir(ir, ctx) {
        return Ok(IrExecutionPlan {
            canonical_ir,
            preconnect: IrPreconnectPlan::default(),
            chunks: if payload.is_empty() {
                Vec::new()
            } else {
                vec![IrWireChunk {
                    data: payload.to_vec(),
                    oob_byte: None,
                    ttl: None,
                    use_fake_sendfile: None,
                    pause_after: Duration::ZERO,
                }]
            },
            fake_decoys: Vec::new(),
            quic_block_fallback: false,
            quic_fake_init: None,
            quic_crypto_frag: None,
            quic_pad_target: None,
        });
    }

    let mut preconnect = IrPreconnectPlan::default();
    let mut fake_decoys: Vec<(u8, u8)> = Vec::new();
    let mut quic_block_fallback = false;
    let mut quic_fake_init = None;
    let mut quic_crypto_frag = None;
    let mut quic_pad_target = None;

    // Phase 1: Pre-connect options & QUIC metadata.
    for op in &ir.ops {
        match op.opcode {
            IrOpcode::WindowClamp => {
                let clamp_bytes = decode_window_clamp_bytes(*op).clamp(1024, 16_384);
                preconnect.tcp_window_clamp = Some(clamp_bytes);
                if op.arg1 > 0 {
                    preconnect.window_restore_after_kb = Some(u16::from(op.arg1));
                }
            }
            IrOpcode::MssClamp => {
                let mss = (u16::from(op.arg0) * 8).clamp(88, 1460);
                preconnect.tcp_mss = Some(mss);
            }
            IrOpcode::EdgePoolHint => {
                preconnect.edge_pool_hint = Some((op.arg0, op.arg1));
            }
            IrOpcode::DnsMode => {
                preconnect.dns_mode_hint = Some((op.arg0, op.arg1));
            }
            IrOpcode::HandshakePace => {
                preconnect.handshake_pace_ms = Some(u16::from(op.arg0.clamp(1, 50)) * 10);
            }
            IrOpcode::TcpChunkCap => {
                preconnect.post_handshake_chunk_cap_kb = Some(op.arg0.clamp(1, 16));
                preconnect.post_handshake_chunk_pace_ms = Some(op.arg1.min(50));
            }
            IrOpcode::QuicBlockFallback => {
                quic_block_fallback = true;
            }
            IrOpcode::QuicFakeInit => {
                let repeats = ((op.arg0 >> 4) & 0x0F).clamp(1, 4);
                let raw_ttl = op.arg0 & 0x0F;
                let ttl = if raw_ttl == 0 {
                    resolve_decoy_ttl(Some(2), ctx.estimated_hops, None)
                } else {
                    resolve_decoy_ttl(None, ctx.estimated_hops, Some(raw_ttl))
                };
                let pad_bytes = u16::from(op.arg1).saturating_mul(16);
                quic_fake_init = Some((repeats, ttl, pad_bytes));
            }
            IrOpcode::QuicCryptoFrag => {
                let split_bytes = u16::from(op.arg0.max(8)).saturating_mul(8);
                let out_of_order = (op.arg1 & 0x01) != 0;
                quic_crypto_frag = Some((split_bytes, out_of_order));
            }
            IrOpcode::QuicPad => {
                let target = u16::from(op.arg0.clamp(75, 92)).saturating_mul(16);
                let v2_hint = (op.arg1 & 0x01) != 0;
                quic_pad_target = Some((target, v2_hint));
            }
            _ => {}
        }
    }

    if payload.is_empty() {
        return Ok(IrExecutionPlan {
            canonical_ir,
            preconnect,
            chunks: Vec::new(),
            fake_decoys,
            quic_block_fallback,
            quic_fake_init,
            quic_crypto_frag,
            quic_pad_target,
        });
    }

    // Phase 2: L7 transforms (strictly prior to L4 TCP segmentation).
    let mut working = payload.to_vec();
    let mut l7_segments: Option<Vec<Vec<u8>>> = None;

    for op in &ir.ops {
        match op.opcode {
            IrOpcode::SniPadding => {
                // Wire-level handshake mutation changes ClientHello transcript hash;
                // only permitted when caller explicitly opts out of preserving TLS transcript.
                if !ir.flags.preserve_tls_transcript {
                    working = apply_tls_sni_padding(&working, op.arg0);
                }
            }
            IrOpcode::TlsRecVerFuzz => {
                apply_tls_rec_ver_fuzz(&mut working, op.arg0);
                if let Some(ref mut segs) = l7_segments {
                    for seg in segs.iter_mut() {
                        apply_tls_rec_ver_fuzz(seg, op.arg0);
                    }
                }
            }
            IrOpcode::TlsRecSplit => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniMid);
                let wire_off =
                    resolve_ir_anchor_offset(&working, anchor, op.arg1, ctx.attempt_seed);
                let payload_off = wire_off.saturating_sub(5).max(2);
                if let Some((r1, r2)) = split_tls_client_hello_record_at(&working, payload_off) {
                    let mut combined = Vec::with_capacity(r1.len() + r2.len());
                    combined.extend_from_slice(&r1);
                    combined.extend_from_slice(&r2);
                    working = combined;
                    l7_segments = Some(vec![r1, r2]);
                }
            }
            IrOpcode::HttpMangle => {
                let mix_case = (op.arg0 & 0x02) != 0;
                if let Some((a, b)) = split_http_host_request(&working, mix_case) {
                    let mut combined = Vec::with_capacity(a.len() + b.len());
                    combined.extend_from_slice(&a);
                    combined.extend_from_slice(&b);
                    working = combined;
                    l7_segments = Some(if (op.arg0 & 0x01) != 0 {
                        build_http_host_micro_chunks(&working).unwrap_or_else(|| vec![a, b])
                    } else {
                        vec![a, b]
                    });
                }
            }
            _ => {}
        }
    }

    // Phase 3: L4 TCP segmentation, OOB, Disorder, FakeDecoy, and DelayMs.
    let mut ordered_ops: Vec<IrOp> = ir.ops.clone();
    ordered_ops.sort_by_key(|op| ir_phase3_tier(op.opcode));
    let mut chunks: Vec<IrWireChunk> = match l7_segments.as_deref() {
        Some(segs) => segs
            .iter()
            .filter(|s| !s.is_empty())
            .map(|data| IrWireChunk {
                data: data.clone(),
                oob_byte: None,
                ttl: None,
                use_fake_sendfile: None,
                pause_after: Duration::ZERO,
            })
            .collect(),
        None => vec![IrWireChunk {
            data: working.clone(),
            oob_byte: None,
            ttl: None,
            use_fake_sendfile: None,
            pause_after: Duration::ZERO,
        }],
    };

    let mut total_delay_used_ms: u16 = 0;

    for op in ordered_ops {
        match op.opcode {
            IrOpcode::Split => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniMid);
                if chunks.len() == 1 {
                    let cut = resolve_ir_anchor_offset(
                        &chunks[0].data,
                        anchor,
                        op.arg1,
                        ctx.attempt_seed,
                    );
                    if cut > 0 && cut < chunks[0].data.len() {
                        let tail = chunks[0].data.split_off(cut);
                        chunks.push(IrWireChunk {
                            data: tail,
                            oob_byte: None,
                            ttl: None,
                            use_fake_sendfile: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                } else {
                    let abs_cut = resolve_ir_anchor_offset_multi(
                        &working,
                        l7_segments.as_deref(),
                        anchor,
                        op.arg1,
                        ctx.attempt_seed,
                    );
                    let mut acc = 0usize;
                    let mut target_idx = None;
                    let mut local_cut = 0usize;
                    for (idx, c) in chunks.iter().enumerate() {
                        let next_acc = acc.saturating_add(c.data.len());
                        if abs_cut < next_acc || idx + 1 == chunks.len() {
                            target_idx = Some(idx);
                            local_cut = abs_cut.saturating_sub(acc);
                            break;
                        }
                        acc = next_acc;
                    }
                    if let Some(idx) = target_idx {
                        if let Some(chunk) = chunks.get_mut(idx) {
                            if local_cut > 0
                                && local_cut < chunk.data.len()
                                && chunk.oob_byte.is_none()
                            {
                                let tail = chunk.data.split_off(local_cut);
                                chunks.insert(
                                    idx + 1,
                                    IrWireChunk {
                                        data: tail,
                                        oob_byte: None,
                                        ttl: None,
                                        use_fake_sendfile: None,
                                        pause_after: Duration::ZERO,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            IrOpcode::MultiSplit => {
                let mode = op.arg0 & 0x03;
                let max_chunks = usize::from(decode_multi_split_chunks(op));
                let split_slice = |seg: &[u8], limit: usize| -> Vec<Vec<u8>> {
                    if limit <= 1 || seg.len() <= 2 {
                        return vec![seg.to_vec()];
                    }
                    if mode == 3 {
                        build_sni_micro_ladder_chunks(seg)
                            .unwrap_or_else(|| split_uniform(seg, limit))
                    } else {
                        let step = match mode {
                            0 => 8,
                            1 => 16,
                            _ => (seg.len() / limit).max(4),
                        };
                        let mut out = Vec::new();
                        let mut offset = 0usize;
                        while offset < seg.len() && out.len() + 1 < limit {
                            let end = (offset + step).min(seg.len());
                            out.push(seg[offset..end].to_vec());
                            offset = end;
                        }
                        if offset < seg.len() {
                            out.push(seg[offset..].to_vec());
                        }
                        out
                    }
                };
                // Preserve existing TLS record boundaries (e.g. from `TlsRecSplit`) instead of
                // flattening `&working`, so no TCP chunk crosses an r1|r2 record header boundary.
                let raw_pieces: Vec<Vec<u8>> = if chunks.len() > 1 {
                    let per_seg = (max_chunks / chunks.len()).max(2);
                    let mut out = Vec::new();
                    for c in &chunks {
                        out.extend(split_slice(&c.data, per_seg));
                    }
                    out
                } else {
                    split_slice(&working, max_chunks)
                };
                chunks = raw_pieces
                    .into_iter()
                    .filter(|p| !p.is_empty())
                    .map(|data| IrWireChunk {
                        data,
                        oob_byte: None,
                        ttl: None,
                        use_fake_sendfile: None,
                        pause_after: Duration::ZERO,
                    })
                    .collect();
            }
            IrOpcode::Oob => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniStart);
                let oob_byte = op.arg1;
                let abs_cut = resolve_ir_anchor_offset_multi(
                    &working,
                    l7_segments.as_deref(),
                    anchor,
                    0,
                    ctx.attempt_seed,
                );
                // Locate the chunk spanning `abs_cut` so prior `Split` ops never cause OOB to miss SNI.
                let mut acc = 0usize;
                let mut target_idx = 0usize;
                let mut local_cut = 0usize;
                for (idx, c) in chunks.iter().enumerate() {
                    let next_acc = acc.saturating_add(c.data.len());
                    if abs_cut <= next_acc || idx + 1 == chunks.len() {
                        target_idx = idx;
                        local_cut = abs_cut.saturating_sub(acc);
                        break;
                    }
                    acc = next_acc;
                }
                if chunks
                    .get(target_idx)
                    .is_some_and(|c| c.use_fake_sendfile.is_some())
                {
                    if let Some(next_chunk) = chunks.get_mut(target_idx + 1) {
                        next_chunk.oob_byte.get_or_insert(oob_byte);
                    } else if let Some(chunk) = chunks.get_mut(target_idx) {
                        if chunk.data.len() > 1 {
                            let tail = chunk.data.split_off(1);
                            chunks.insert(
                                target_idx + 1,
                                IrWireChunk {
                                    data: tail,
                                    oob_byte: Some(oob_byte),
                                    ttl: None,
                                    use_fake_sendfile: None,
                                    pause_after: Duration::ZERO,
                                },
                            );
                        } else {
                            chunk.oob_byte.get_or_insert(oob_byte);
                        }
                    }
                } else if let Some(chunk) = chunks.get_mut(target_idx) {
                    if local_cut > 0 && local_cut < chunk.data.len() && chunk.oob_byte.is_none() {
                        let tail = chunk.data.split_off(local_cut);
                        chunk.oob_byte = Some(oob_byte);
                        chunks.insert(
                            target_idx + 1,
                            IrWireChunk {
                                data: tail,
                                oob_byte: None,
                                ttl: None,
                                use_fake_sendfile: None,
                                pause_after: Duration::ZERO,
                            },
                        );
                    } else if chunk.oob_byte.is_none() {
                        chunk.oob_byte = Some(oob_byte);
                    }
                }
            }
            IrOpcode::Disorder => {
                let mode = op.arg0 & 0x03;
                let ttl = u32::from(op.arg1.clamp(1, 4));
                if let Some(first) = chunks.first_mut() {
                    match mode {
                        1 => {
                            first.oob_byte.get_or_insert(0x00);
                        }
                        2 => {
                            first.use_fake_sendfile = Some((ttl as u8, 0));
                        }
                        _ => {
                            first.ttl = Some(ttl);
                        }
                    }
                }
            }
            IrOpcode::FakeDecoy => {
                let (template, ttl_mode, ttl_param, repeats) = decode_fake_decoy_params(op);
                let resolved_ttl = match ttl_mode {
                    0 => resolve_decoy_ttl(None, ctx.estimated_hops, Some(ttl_param.max(1))),
                    1 => resolve_decoy_ttl(Some(ttl_param.clamp(1, 8)), ctx.estimated_hops, None),
                    _ => resolve_decoy_ttl(None, ctx.estimated_hops, Some(SAFE_FALLBACK_DECOY_TTL)),
                };
                for _ in 0..repeats {
                    if fake_decoys.len() < usize::from(MAX_TOTAL_FAKE_DECOY_REPEATS) {
                        fake_decoys.push((template, resolved_ttl));
                    }
                }
                let (saved_oob, saved_ttl) = if let Some(first) = chunks.first_mut() {
                    first.use_fake_sendfile = Some((resolved_ttl, template));
                    (first.oob_byte.take(), first.ttl.take())
                } else {
                    (None, None)
                };
                if saved_oob.is_some() || saved_ttl.is_some() {
                    if let Some(next_chunk) =
                        chunks.get_mut(1).filter(|c| c.use_fake_sendfile.is_none())
                    {
                        if let Some(oob) = saved_oob {
                            next_chunk.oob_byte.get_or_insert(oob);
                        }
                        if let Some(ttl) = saved_ttl {
                            next_chunk.ttl.get_or_insert(ttl);
                        }
                    } else if chunks.first().is_some_and(|c| c.data.len() > 1) {
                        let tail = chunks[0].data.split_off(1);
                        chunks.insert(
                            1,
                            IrWireChunk {
                                data: tail,
                                oob_byte: saved_oob,
                                ttl: saved_ttl,
                                use_fake_sendfile: None,
                                pause_after: Duration::ZERO,
                            },
                        );
                    } else if let Some(first) = chunks.first_mut() {
                        // Single-byte chunk: keep fake-TTL decoy and restore oob_byte/ttl so both execute if fallback occurs.
                        first.oob_byte = saved_oob;
                        first.ttl = saved_ttl;
                    }
                }
            }
            IrOpcode::DelayMs => {
                let req_ms = decode_delay_ms(op);
                let avail = MAX_TOTAL_DELAY_MS.saturating_sub(total_delay_used_ms);
                let applied = req_ms.min(avail);
                match op.arg1 & 0x03 {
                    1 => {
                        let count = chunks.len().max(1) as u16;
                        let per_chunk = applied / count;
                        total_delay_used_ms =
                            total_delay_used_ms.saturating_add(per_chunk.saturating_mul(count));
                        let d = Duration::from_millis(u64::from(per_chunk));
                        for c in &mut chunks {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                    2 => {
                        total_delay_used_ms = total_delay_used_ms.saturating_add(applied);
                        let d = Duration::from_millis(u64::from(applied));
                        if let Some(c) = chunks.get_mut(1) {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                    _ => {
                        total_delay_used_ms = total_delay_used_ms.saturating_add(applied);
                        let d = Duration::from_millis(u64::from(applied));
                        if let Some(c) = chunks.first_mut() {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(IrExecutionPlan {
        canonical_ir,
        preconnect,
        chunks,
        fake_decoys,
        quic_block_fallback,
        quic_fake_init,
        quic_crypto_frag,
        quic_pad_target,
    })
}

pub(super) fn split_uniform(data: &[u8], max_chunks: usize) -> Vec<Vec<u8>> {
    let n = max_chunks.max(2);
    let step = (data.len() / n).max(1);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() && out.len() + 1 < n {
        let end = (off + step).min(data.len());
        out.push(data[off..end].to_vec());
        off = end;
    }
    if off < data.len() {
        out.push(data[off..].to_vec());
    }
    out
}
