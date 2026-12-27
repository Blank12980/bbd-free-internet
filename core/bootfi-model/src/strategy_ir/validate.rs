use super::types::*;

/// Computes the protocol- and capability-aware Action Mask for strategy synthesis.
pub fn action_mask_for(caps: RuntimeCaps, protocol: IrProtocolContext) -> IrActionMask {
    let mut allowed = Vec::new();
    for op in IrOpcode::ALL {
        if op.is_tier_b_raw() && !caps.allow_tier_b_raw {
            continue;
        }
        if !op.is_tier_b_raw() && !caps.allow_tier_a {
            continue;
        }
        if !opcode_allowed_for_protocol(op, protocol) {
            continue;
        }
        allowed.push(op);
    }
    let min_mss_bytes = if protocol == IrProtocolContext::BinaryNoise {
        MIN_BINARY_NOISE_MSS_BYTES
    } else {
        MIN_MSS_CLAMP_BYTES
    };
    IrActionMask {
        allowed_opcodes: allowed,
        min_mss_bytes,
        max_ops: MAX_IR_OPS,
    }
}

fn opcode_allowed_for_protocol(op: IrOpcode, protocol: IrProtocolContext) -> bool {
    match protocol {
        IrProtocolContext::Any => true,
        IrProtocolContext::BinaryNoise => !matches!(
            op,
            IrOpcode::Oob
                | IrOpcode::TlsRecSplit
                | IrOpcode::TlsRecVerFuzz
                | IrOpcode::SniPadding
                | IrOpcode::HttpMangle
                | IrOpcode::FakeDecoy
                | IrOpcode::QuicBlockFallback
                | IrOpcode::QuicFakeInit
                | IrOpcode::QuicCryptoFrag
                | IrOpcode::QuicPad
                | IrOpcode::DnsMode
        ),
        IrProtocolContext::Tls => !matches!(
            op,
            IrOpcode::HttpMangle
                | IrOpcode::QuicBlockFallback
                | IrOpcode::QuicFakeInit
                | IrOpcode::QuicCryptoFrag
                | IrOpcode::QuicPad
                | IrOpcode::DnsMode
        ),
        IrProtocolContext::Http => !matches!(
            op,
            IrOpcode::TlsRecSplit
                | IrOpcode::TlsRecVerFuzz
                | IrOpcode::SniPadding
                | IrOpcode::QuicBlockFallback
                | IrOpcode::QuicFakeInit
                | IrOpcode::QuicCryptoFrag
                | IrOpcode::QuicPad
                | IrOpcode::DnsMode
        ),
        IrProtocolContext::Quic => matches!(
            op,
            IrOpcode::QuicBlockFallback
                | IrOpcode::QuicFakeInit
                | IrOpcode::QuicCryptoFrag
                | IrOpcode::QuicPad
                | IrOpcode::DelayMs
                | IrOpcode::EdgePoolHint
        ),
        IrProtocolContext::Dns => matches!(op, IrOpcode::DnsMode | IrOpcode::DelayMs),
    }
}

fn trigger_allowed_for_protocol(trigger: IrTrigger, protocol: IrProtocolContext) -> bool {
    match protocol {
        IrProtocolContext::Any => true,
        IrProtocolContext::Tls => matches!(
            trigger,
            IrTrigger::DirectNoop
                | IrTrigger::TlsClientHello
                | IrTrigger::TcpFirstPayload
                | IrTrigger::TcpAfterBytes
                | IrTrigger::OnRetransmit
                | IrTrigger::OnRetryAttempt
                | IrTrigger::OutPacketRange
        ),
        IrProtocolContext::Http => matches!(
            trigger,
            IrTrigger::DirectNoop
                | IrTrigger::HttpFirstRequest
                | IrTrigger::TcpFirstPayload
                | IrTrigger::TcpAfterBytes
                | IrTrigger::OnRetransmit
                | IrTrigger::OnRetryAttempt
                | IrTrigger::OutPacketRange
        ),
        IrProtocolContext::BinaryNoise => matches!(
            trigger,
            IrTrigger::DirectNoop
                | IrTrigger::TcpFirstPayload
                | IrTrigger::TcpAfterBytes
                | IrTrigger::OnRetransmit
                | IrTrigger::OnRetryAttempt
                | IrTrigger::OutPacketRange
        ),
        IrProtocolContext::Quic => matches!(
            trigger,
            IrTrigger::DirectNoop
                | IrTrigger::QuicInitial
                | IrTrigger::UdpInitial
                | IrTrigger::OnRetryAttempt
                | IrTrigger::OutPacketRange
        ),
        IrProtocolContext::Dns => matches!(
            trigger,
            IrTrigger::DirectNoop
                | IrTrigger::DnsQuery
                | IrTrigger::UdpInitial
                | IrTrigger::OnRetryAttempt
                | IrTrigger::OutPacketRange
        ),
    }
}

pub const DELAY_MS_UNIT: u16 = 2;
pub const WINDOW_CLAMP_UNIT: u32 = 64;

/// Decodes `MultiSplit` target chunk count (`arg1`) shared by validator and executor.
pub fn decode_multi_split_chunks(op: IrOp) -> u8 {
    op.arg1.clamp(2, 16)
}

/// Decodes `FakeDecoy` packed fields `(template, ttl_mode, ttl_param, repeats)` shared by validator and executor.
pub fn decode_fake_decoy_params(op: IrOp) -> (u8, u8, u8, u8) {
    let template = (op.arg0 >> 4) & 0x0F;
    let ttl_mode = op.arg0 & 0x0F;
    let ttl_param = (op.arg1 >> 3) & 0x1F;
    let repeats = (op.arg1 & 0x07).max(1);
    (template, ttl_mode, ttl_param, repeats)
}

/// Decodes `DelayMs` pause duration in milliseconds (`arg0 * 2 ms`).
pub fn decode_delay_ms(op: IrOp) -> u16 {
    u16::from(op.arg0).saturating_mul(DELAY_MS_UNIT)
}

/// Decodes `WindowClamp` receive window target in bytes (`arg0 * 64 B`).
pub fn decode_window_clamp_bytes(op: IrOp) -> u32 {
    u32::from(op.arg0).saturating_mul(WINDOW_CLAMP_UNIT)
}

/// Safely resolves decoy IP_TTL. Never leaks decoy packets with OS default TTL=64 when hop count is unknown,
/// and never exceeds `estimated_hops` when hop count is known.
pub fn resolve_decoy_ttl(
    auto_ttl_delta: Option<u8>,
    estimated_hops: Option<u8>,
    abs_ttl: Option<u8>,
) -> u8 {
    if let Some(ttl) = abs_ttl {
        return ttl.clamp(1, 16);
    }
    match (auto_ttl_delta, estimated_hops) {
        (Some(delta), Some(hops)) => hops.saturating_sub(delta).clamp(1, 16),
        _ => SAFE_FALLBACK_DECOY_TTL,
    }
}

/// Validates a `StrategyIr` against resource budgets, protocol safety rules, and runtime capabilities.
pub fn validate_strategy_ir(
    ir: &StrategyIr,
    caps: RuntimeCaps,
    protocol: IrProtocolContext,
) -> Result<(), IrValidationError> {
    if ir.version != STRATEGY_IR_VERSION {
        return Err(IrValidationError::UnsupportedVersion(ir.version));
    }
    if ir.flags.has_trigger_arg != ir.trigger_arg.is_some()
        || (ir.trigger == IrTrigger::TcpAfterBytes && ir.trigger_arg.is_none())
        || (ir.trigger == IrTrigger::OutPacketRange && ir.trigger_arg.is_none())
    {
        return Err(IrValidationError::TriggerArgMismatch);
    }
    if ir.trigger == IrTrigger::OutPacketRange {
        if let Some(arg) = ir.trigger_arg {
            let (start, end) = decode_out_packet_range(arg);
            if start == 0 || (end != 0 && end < start) {
                return Err(IrValidationError::TriggerArgMismatch);
            }
        }
    }
    if ir.ops.len() > MAX_IR_OPS {
        return Err(IrValidationError::TooManyOps(ir.ops.len()));
    }
    if !trigger_allowed_for_protocol(ir.trigger, protocol) {
        return Err(IrValidationError::TriggerProtocolMismatch {
            trigger: ir.trigger,
            protocol,
        });
    }

    let mut seen_window_clamp = false;
    let mut seen_mss_clamp = false;
    let mut seen_edge_pool = false;
    let mut seen_tcp_seg = false;
    let mut has_oob = false;
    let mut max_multi_split_chunks = 0u8;
    let mut total_delay_ms = 0u16;
    let mut total_decoy_repeats = 0u8;

    let min_mss = if protocol == IrProtocolContext::BinaryNoise {
        MIN_BINARY_NOISE_MSS_BYTES
    } else {
        MIN_MSS_CLAMP_BYTES
    };

    for op in &ir.ops {
        if op.opcode.is_tier_b_raw() {
            if !caps.allow_tier_b_raw {
                return Err(IrValidationError::TierBNotAllowed(op.opcode));
            }
        } else if !caps.allow_tier_a {
            return Err(IrValidationError::TierANotAllowed(op.opcode));
        }
        if !opcode_allowed_for_protocol(op.opcode, protocol) {
            return Err(IrValidationError::DisallowedForProtocol {
                opcode: op.opcode,
                protocol,
            });
        }

        if op.opcode.is_preconnect_option() {
            let duplicate = match op.opcode {
                IrOpcode::WindowClamp => {
                    let prev = seen_window_clamp;
                    seen_window_clamp = true;
                    prev
                }
                IrOpcode::MssClamp => {
                    let prev = seen_mss_clamp;
                    seen_mss_clamp = true;
                    prev
                }
                IrOpcode::EdgePoolHint => {
                    let prev = seen_edge_pool;
                    seen_edge_pool = true;
                    prev
                }
                _ => false,
            };
            if duplicate {
                return Err(IrValidationError::DuplicatePreconnectOption(op.opcode));
            }
        }

        match op.opcode {
            IrOpcode::Split | IrOpcode::TlsRecSplit | IrOpcode::Oob => {
                if IrAnchor::from_byte(op.arg0).is_none() {
                    return Err(IrValidationError::InvalidAnchor(op.arg0));
                }
                if op.opcode == IrOpcode::TlsRecSplit && seen_tcp_seg {
                    return Err(IrValidationError::TlsRecSplitAfterTcpSplit);
                }
                if op.opcode == IrOpcode::Split || op.opcode == IrOpcode::Oob {
                    seen_tcp_seg = true;
                }
                if op.opcode == IrOpcode::Oob {
                    has_oob = true;
                }
            }
            IrOpcode::MultiSplit => {
                seen_tcp_seg = true;
                let chunks = decode_multi_split_chunks(*op);
                max_multi_split_chunks = max_multi_split_chunks.max(chunks);
            }
            IrOpcode::Disorder => {
                let mode = op.arg0 & 0x03;
                if protocol == IrProtocolContext::BinaryNoise && (mode == 1 || mode == 2) {
                    return Err(IrValidationError::DisallowedForProtocol {
                        opcode: op.opcode,
                        protocol,
                    });
                }
                if mode == 1 {
                    has_oob = true;
                } else if mode == 2 {
                    total_decoy_repeats = total_decoy_repeats.saturating_add(1);
                    if total_decoy_repeats > MAX_TOTAL_FAKE_DECOY_REPEATS {
                        return Err(IrValidationError::FakeDecoyBudgetExceeded(
                            total_decoy_repeats,
                        ));
                    }
                }
                seen_tcp_seg = true;
            }
            IrOpcode::DelayMs => {
                total_delay_ms = total_delay_ms.saturating_add(decode_delay_ms(*op));
                if total_delay_ms > MAX_TOTAL_DELAY_MS {
                    return Err(IrValidationError::DelayBudgetExceeded(total_delay_ms));
                }
            }
            IrOpcode::FakeDecoy => {
                let (_tpl, _ttl_mode, _ttl_param, repeats) = decode_fake_decoy_params(*op);
                total_decoy_repeats = total_decoy_repeats.saturating_add(repeats);
                if total_decoy_repeats > MAX_TOTAL_FAKE_DECOY_REPEATS {
                    return Err(IrValidationError::FakeDecoyBudgetExceeded(
                        total_decoy_repeats,
                    ));
                }
            }
            IrOpcode::MssClamp => {
                let mss_bytes = u16::from(op.arg0) * 8;
                if mss_bytes < min_mss {
                    return Err(IrValidationError::MssBelowMinimum {
                        actual: mss_bytes,
                        min: min_mss,
                    });
                }
            }
            IrOpcode::WindowClamp => {
                let win_bytes = decode_window_clamp_bytes(*op);
                if win_bytes < u32::from(MIN_WINDOW_CLAMP_BYTES) {
                    return Err(IrValidationError::WindowClampBelowMinimum {
                        actual: u16::try_from(win_bytes).unwrap_or(u16::MAX),
                        min: MIN_WINDOW_CLAMP_BYTES,
                    });
                }
            }
            _ => {}
        }
    }

    if has_oob && max_multi_split_chunks > 4 {
        return Err(IrValidationError::OobIncompatibleWithMultiSplit(
            max_multi_split_chunks,
        ));
    }

    Ok(())
}

/// Maps legacy BootFI strategy identifiers (e.g. `early_two`, `split1_oob_sni`, `winclamp_mss_disorder`)
/// into their canonical Strategy IR v1 string (`v1:<hex>`).
pub fn strategy_ir_for_legacy_name(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "plain" | "direct" | "direct_noop" | "none" => Some("v1:1000"),
        "raw_split" | "raw_split_sni" | "split_sni" => Some("v1:1121100200"),
        "split1_oob_sni" | "early_two" | "oob_pos1" => Some("v1:1122100001140100"),
        "raw_oob" | "oob" => Some("v1:1121140100"),
        "raw_disorder" | "split1_disorder_sni" => Some("v1:1122100100130001"),
        "disorder1_tlsrec_sni" | "hybrid_disorder_tlsrec" => Some("v1:1123110200100100130001"),
        "fake_ttl_oob" | "fake_ttl3_tlsrec_oob" | "ttl3_disorder_oob" => {
            Some("v1:1122200112140100")
        }
        "geneva_composite" | "fake_ttl_tlsrec" => Some("v1:1125301606200112110200100100130001"),
        "winclamp_mss_disorder" | "ttl2_disorder_mss" | "hybrid_winclamp_oob" => {
            Some("v1:1124301606311600100100130001")
        }
        "midstream_chunk_cap" | "chunk_cap" => Some("v1:1412000833080a301600"),
        "sni_padding_split" | "sni_micro_ladder" => Some("v1:1121120308"),
        "http_host_micro_split" | "host_fake_split" => Some("v1:1202220f02100400"),
        "quic_block_fallback" | "block_quic_443" => Some("v1:1501400000"),
        "quic_crypto_frag_fake" | "quic_fake_init" => Some("v1:1502412320421001"),
        "dns_doh_desync" => Some("v1:1701440301"),
        "edge_pool_cf_alt" | "cf_clean_edge" => Some("v1:1301500101"),
        _ => None,
    }
}
