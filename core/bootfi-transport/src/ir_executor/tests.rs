//! Strategy IR v1 compiler and non-root execution engine over `local_compat` & `socket` primitives.
//!
//! Shared by both production `BootfiSession` / diagnostics and the loopback `dpi_lab` simulator
//! to guarantee Sim-to-Real parity.

use bootfi_model::{
    validate_strategy_ir, IrAnchor, IrOp, IrOpcode, IrProtocolContext, IrTrigger,
    IrValidationError, RuntimeCaps, StrategyIr, MAX_TOTAL_DELAY_MS, SAFE_FALLBACK_DECOY_TTL,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::compile::*;
use super::execute::*;
use super::types::*;

use bootfi_model::{strategy_ir_for_legacy_name, IrFlags};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

fn sample_tls_client_hello(host: &str) -> Vec<u8> {
    let h = host.as_bytes();
    let sni_list_len = 3 + h.len();
    let sni_ext_len = 2 + sni_list_len;
    let mut body = Vec::with_capacity(96 + h.len());
    body.push(0x01);
    let len_pos = body.len();
    body.extend_from_slice(&[0, 0, 0]);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let exts_len = 4 + sni_ext_len + 4 + 5;
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(h.len() as u16).to_be_bytes());
    body.extend_from_slice(h);
    body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    let hs_len = body.len() - 4;
    body[len_pos] = ((hs_len >> 16) & 0xff) as u8;
    body[len_pos + 1] = ((hs_len >> 8) & 0xff) as u8;
    body[len_pos + 2] = (hs_len & 0xff) as u8;
    let mut rec = Vec::with_capacity(5 + body.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(&body);
    rec
}

#[test]
fn legacy_mappings_compile_and_decoy_ttl_falls_back_safely(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("video-edge-01.example");
    let ctx = IrExecutionContext::default();
    for name in [
        "plain",
        "raw_split_sni",
        "split1_oob_sni",
        "disorder1_tlsrec_sni",
        "fake_ttl_oob",
        "geneva_composite",
        "winclamp_mss_disorder",
        "sni_padding_split",
    ] {
        let canon = strategy_ir_for_legacy_name(name).ok_or("missing legacy ir")?;
        let ir = StrategyIr::from_canonical_str(canon)?;
        let plan = compile_strategy_ir(&ir, &ch, &ctx)?;
        assert_eq!(plan.canonical_ir, canon);
        assert!(!plan.chunks.is_empty());
        for &(_tpl, ttl) in &plan.fake_decoys {
            assert_eq!(ttl, SAFE_FALLBACK_DECOY_TTL);
        }
    }
    Ok(())
}

#[test]
fn binary_noise_whatsapp_rejects_oob_even_when_context_is_any(
) -> Result<(), Box<dyn std::error::Error>> {
    let wa_noise = b"WA\x06\x03\x00\x00\x12noise_handshake_payload";
    let oob_ir = StrategyIr::from_canonical_str("v1:1301140100")?;
    let ctx = IrExecutionContext {
        protocol: IrProtocolContext::Any,
        ..IrExecutionContext::default()
    };
    assert!(compile_strategy_ir(&oob_ir, wa_noise, &ctx).is_err());

    let safe_ir = StrategyIr::from_canonical_str("v1:1412000833080a301600")?;
    assert!(compile_strategy_ir(&safe_ir, wa_noise, &ctx).is_ok());
    Ok(())
}

#[test]
fn tier_b_rejected_on_android_non_root() -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("media-node.example");
    let raw_ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::RawBadSum, 1, 0)],
    };
    assert_eq!(
        compile_strategy_ir(&raw_ir, &ch, &IrExecutionContext::default()),
        Err(IrValidationError::TierBNotAllowed(IrOpcode::RawBadSum))
    );
    Ok(())
}

#[tokio::test]
async fn tcp_executor_splits_client_hello_and_captures_tcp_info(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener
            .accept()
            .await
            .unwrap_or_else(|e| panic!("srv: {e}"));
        let mut first = [0u8; 4096];
        let n1 = s
            .read(&mut first)
            .await
            .unwrap_or_else(|e| panic!("srv: {e}"));
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
        (first[..n1].to_vec(), rest)
    });

    let ch = sample_tls_client_hello("blocked-video.example");
    let ir = StrategyIr::from_canonical_str("v1:1123110200100100130001")?;
    let mut client = TcpStream::connect(addr).await?;
    let metrics =
        execute_strategy_ir_tcp(&mut client, &ir, &ch, &IrExecutionContext::default()).await?;
    let _ = client.shutdown().await;
    let (first, rest) = srv.await?;

    assert!(metrics.chunk_count >= 2);
    assert!(metrics.wire_bytes_written >= ch.len());
    assert!(!first
        .windows(b"blocked-video.example".len())
        .any(|w| w == b"blocked-video.example"));
    assert!(first.len() + rest.len() >= ch.len());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(metrics.tcp_info.is_some());
    Ok(())
}

#[test]
fn exploration_mutator_always_produces_valid_ir_and_respects_rate(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = StrategyIr::from_canonical_str("v1:1121100200")?;
    for seed in 0..32u64 {
        let mutated = mutate_strategy_ir_for_exploration(
            &base,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls,
            seed,
        )
        .ok_or("missing mutation")?;
        assert!(validate_strategy_ir(
            &mutated,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        )
        .is_ok());
        assert_ne!(mutated, base);
    }
    let triggers = (0..100u64)
        .filter(|&s| should_trigger_exploration(s, 8))
        .count();
    assert_eq!(triggers, 8);
    Ok(())
}

#[test]
fn ir_chunks_preserve_exact_client_hello_bytes_and_delay_budget(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("exact-transcript.example");
    let ctx = IrExecutionContext::default();
    for name in [
        "plain",
        "raw_split_sni",
        "split1_oob_sni",
        "raw_oob",
        "raw_disorder",
        "fake_ttl_oob",
        "sni_padding_split",
    ] {
        let ir = StrategyIr::from_canonical_str(
            strategy_ir_for_legacy_name(name).ok_or("missing legacy ir")?,
        )?;
        let plan = compile_strategy_ir(&ir, &ch, &ctx)?;
        let reassembled: Vec<u8> = plan
            .chunks
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        assert_eq!(
            reassembled, ch,
            "strategy {name} corrupted ClientHello bytes"
        );
    }

    let oob_ir = StrategyIr::from_canonical_str("v1:1301140100")?;
    let port_5222_ctx = IrExecutionContext {
        protocol: IrProtocolContext::Any,
        dst_port: Some(5222),
        ..IrExecutionContext::default()
    };
    assert!(compile_strategy_ir(&oob_ir, b"continuation", &port_5222_ctx).is_err());

    let delay_ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::MultiSplit, 0, 8),
            IrOp::new(IrOpcode::DelayMs, 125, 1),
        ],
    };
    let delay_plan = compile_strategy_ir(&delay_ir, &ch, &ctx)?;
    let total_pause_ms: u128 = delay_plan
        .chunks
        .iter()
        .map(|c| c.pause_after.as_millis())
        .sum();
    assert!(total_pause_ms <= u128::from(MAX_TOTAL_DELAY_MS));
    Ok(())
}

#[test]
fn iter2_fake_decoy_on_oob_preserves_oob_byte_and_boundary_split(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("oob-decoy.example");
    let ctx = IrExecutionContext::default();
    let ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::Oob, 1, 0x42),
            IrOp::new(IrOpcode::FakeDecoy, 0, 2),
        ],
    };
    let Ok(plan) = compile_strategy_ir(&ir, &ch, &ctx) else {
        panic!("compile_strategy_ir failed");
    };
    assert!(
        plan.chunks.iter().any(|c| c.oob_byte == Some(0x42)),
        "FakeDecoy colliding with Oob must preserve oob_byte"
    );
    let reassembled: Vec<u8> = plan
        .chunks
        .iter()
        .flat_map(|c| c.data.iter().copied())
        .collect();
    assert_eq!(reassembled, ch);

    // Oob cut at exact boundary of prior Split chunk (pos=5) must keep bytes intact.
    let boundary_ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::Split, 5, 0),
            IrOp::new(IrOpcode::Oob, 5, 0x55),
        ],
    };
    let Ok(b_plan) = compile_strategy_ir(&boundary_ir, &ch, &ctx) else {
        panic!("boundary compile_strategy_ir failed");
    };
    assert!(b_plan.chunks.iter().any(|c| c.oob_byte == Some(0x55)));
    let b_reassembled: Vec<u8> = b_plan
        .chunks
        .iter()
        .flat_map(|c| c.data.iter().copied())
        .collect();
    assert_eq!(b_reassembled, ch);
    Ok(())
}

#[test]
fn conditional_trigger_gates_desync_execution() -> Result<(), Box<dyn std::error::Error>> {
    let ir = StrategyIr {
        version: bootfi_model::STRATEGY_IR_VERSION,
        trigger: IrTrigger::OnRetransmit,
        flags: bootfi_model::IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(2),
        ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4)],
    };
    let payload = b"0123456789abcdef";

    // Below threshold -> clean passthrough (1 unsplit chunk).
    let ctx_clean = IrExecutionContext {
        retrans_count: 0,
        ..IrExecutionContext::default()
    };
    let plan_clean = compile_strategy_ir(&ir, payload, &ctx_clean)?;
    assert_eq!(plan_clean.chunks.len(), 1);
    assert_eq!(plan_clean.chunks[0].data, payload);

    // At threshold -> split activates (2 chunks).
    let ctx_retrans = IrExecutionContext {
        retrans_count: 2,
        ..IrExecutionContext::default()
    };
    let plan_retrans = compile_strategy_ir(&ir, payload, &ctx_retrans)?;
    assert_eq!(plan_retrans.chunks.len(), 2);

    // OutPacketRange [2, 3]
    let ir_range = StrategyIr {
        version: bootfi_model::STRATEGY_IR_VERSION,
        trigger: IrTrigger::OutPacketRange,
        flags: bootfi_model::IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(bootfi_model::encode_out_packet_range(2, 3)),
        ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4)],
    };
    assert!(!should_trigger_ir(
        &ir_range,
        &IrExecutionContext {
            out_packet_index: 1,
            ..IrExecutionContext::default()
        }
    ));
    assert!(should_trigger_ir(
        &ir_range,
        &IrExecutionContext {
            out_packet_index: 2,
            ..IrExecutionContext::default()
        }
    ));
    assert!(should_trigger_ir(
        &ir_range,
        &IrExecutionContext {
            out_packet_index: 3,
            ..IrExecutionContext::default()
        }
    ));
    assert!(!should_trigger_ir(
        &ir_range,
        &IrExecutionContext {
            out_packet_index: 4,
            ..IrExecutionContext::default()
        }
    ));
    Ok(())
}

#[test]
fn iter1_untriggered_ir_does_not_leak_preconnect_or_quic_mutations(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("cond.example");
    let tcp_ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::OnRetransmit,
        flags: bootfi_model::IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(3),
        ops: vec![
            IrOp::new(IrOpcode::WindowClamp, 22, 6),
            IrOp::new(IrOpcode::MssClamp, 22, 0),
            IrOp::new(IrOpcode::Split, IrAnchor::SniMid as u8, 0),
        ],
    };
    let plan = compile_strategy_ir(
        &tcp_ir,
        &ch,
        &IrExecutionContext {
            retrans_count: 0,
            ..IrExecutionContext::default()
        },
    )?;
    assert_eq!(plan.preconnect, IrPreconnectPlan::default());
    assert_eq!(plan.chunks.len(), 1);
    assert_eq!(plan.chunks[0].data, ch);

    let quic_ir = StrategyIr {
        version: 1,
        trigger: IrTrigger::OnRetryAttempt,
        flags: bootfi_model::IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(2),
        ops: vec![
            IrOp::new(IrOpcode::QuicBlockFallback, 0, 0),
            IrOp::new(IrOpcode::QuicFakeInit, 0x23, 0x20),
        ],
    };
    let q_plan = compile_strategy_ir(
        &quic_ir,
        b"quic-init",
        &IrExecutionContext {
            protocol: IrProtocolContext::Quic,
            attempt_index: 0,
            ..IrExecutionContext::default()
        },
    )?;
    assert!(!q_plan.quic_block_fallback);
    assert!(q_plan.quic_fake_init.is_none());
    Ok(())
}

#[test]
fn iter1_canonical_fake_ttl_oob_geneva_and_multisplit_precedence(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("video-edge.example.com");
    let ctx = IrExecutionContext::default();

    // fake_ttl_oob: [FakeDecoy, Oob] must place oob_byte on a separate chunk from fake sendfile.
    let fake_oob = StrategyIr::from_canonical_str("v1:1122200112140100")?;
    let fo_plan = compile_strategy_ir(&fake_oob, &ch, &ctx)?;
    assert!(fo_plan.chunks[0].use_fake_sendfile.is_some());
    assert!(fo_plan.chunks[0].oob_byte.is_none());
    assert!(fo_plan
        .chunks
        .iter()
        .skip(1)
        .any(|c| c.oob_byte.is_some() && c.use_fake_sendfile.is_none()));

    // geneva_composite: Disorder TTL must survive onto chunks[1] instead of being shadowed by chunks[0].use_fake_sendfile.
    let geneva = StrategyIr::from_canonical_str("v1:1125301606200112110200100100130001")?;
    let g_plan = compile_strategy_ir(&geneva, &ch, &ctx)?;
    assert!(g_plan.chunks[0].use_fake_sendfile.is_some());
    assert_eq!(g_plan.chunks[0].ttl, None);
    assert!(g_plan.chunks.len() >= 3);
    assert_eq!(g_plan.chunks[1].ttl, Some(1));

    // Split + MultiSplit: MultiSplit runs first so Split is not wiped out.
    let combo = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: bootfi_model::IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4),
            IrOp::new(IrOpcode::MultiSplit, 0, 3),
        ],
    };
    let c_plan = compile_strategy_ir(&combo, &ch, &ctx)?;
    assert!(c_plan.chunks.len() >= 4);
    let reassembled: Vec<u8> = c_plan
        .chunks
        .iter()
        .flat_map(|c| c.data.iter().copied())
        .collect();
    assert_eq!(reassembled, ch);

    // TlsRecSplit + Split(SniStart) cuts at the real SNI start inside multi-record wire data.
    let tlsrec_split = StrategyIr {
        version: 1,
        trigger: IrTrigger::TlsClientHello,
        flags: bootfi_model::IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
            IrOp::new(IrOpcode::Split, IrAnchor::SniStart as u8, 0),
        ],
    };
    let ts_plan = compile_strategy_ir(&tlsrec_split, &ch, &ctx)?;
    assert_eq!(ts_plan.chunks.len(), 3);
    assert!(ts_plan.chunks[1].data.starts_with(b"video-edge"));
    Ok(())
}

#[test]
fn bug030_sni_micro_ladder_ir_preserves_transcript_and_exact_bytes(
) -> Result<(), Box<dyn std::error::Error>> {
    let ch = sample_tls_client_hello("cdn.example.org");
    let ir = StrategyIr::from_canonical_str("v1:1121120308")?;
    let plan = compile_strategy_ir(&ir, &ch, &IrExecutionContext::default())?;
    assert!(plan.chunks.len() > 2);
    let reassembled: Vec<u8> = plan
        .chunks
        .iter()
        .flat_map(|c| c.data.iter().copied())
        .collect();
    assert_eq!(reassembled, ch);
    Ok(())
}
