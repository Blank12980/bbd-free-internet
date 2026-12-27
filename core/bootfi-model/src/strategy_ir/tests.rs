use super::*;

#[test]
fn canonical_roundtrip_and_binary_size() -> Result<(), IrValidationError> {
    let ir = StrategyIr::from_canonical_str("v1:1122100001140100")?;
    assert_eq!(ir.version, 1);
    assert_eq!(ir.trigger, IrTrigger::TlsClientHello);
    assert!(ir.flags.preserve_tls_transcript);
    assert_eq!(ir.ops.len(), 2);
    assert_eq!(ir.ops[0], IrOp::new(IrOpcode::Split, 0x00, 0x01));
    assert_eq!(ir.ops[1], IrOp::new(IrOpcode::Oob, 0x01, 0x00));
    assert_eq!(ir.to_canonical_str()?, "v1:1122100001140100");
    assert!(
        validate_strategy_ir(&ir, RuntimeCaps::ANDROID_NON_ROOT, IrProtocolContext::Tls).is_ok()
    );
    Ok(())
}

#[test]
fn rejects_tier_b_on_android_non_root_and_allows_in_lab() {
    let ir = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::RawBadSum, 0x01, 0x00)],
    };
    assert_eq!(
        validate_strategy_ir(&ir, RuntimeCaps::ANDROID_NON_ROOT, IrProtocolContext::Tls),
        Err(IrValidationError::TierBNotAllowed(IrOpcode::RawBadSum))
    );
    assert!(validate_strategy_ir(&ir, RuntimeCaps::LINUX_ROOT_LAB, IrProtocolContext::Tls).is_ok());
}

#[test]
fn enforces_binary_noise_restrictions_for_whatsapp() -> Result<(), IrValidationError> {
    let bad_oob = StrategyIr::from_canonical_str("v1:1301140100")?;
    assert_eq!(
        validate_strategy_ir(
            &bad_oob,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::BinaryNoise
        ),
        Err(IrValidationError::DisallowedForProtocol {
            opcode: IrOpcode::Oob,
            protocol: IrProtocolContext::BinaryNoise,
        })
    );

    let small_mss = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TcpFirstPayload,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::MssClamp, 22, 0)],
    };
    assert_eq!(
        validate_strategy_ir(
            &small_mss,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::BinaryNoise
        ),
        Err(IrValidationError::MssBelowMinimum {
            actual: 176,
            min: MIN_BINARY_NOISE_MSS_BYTES,
        })
    );

    let safe_midstream = StrategyIr::from_canonical_str("v1:1412000833080a301600")?;
    assert!(validate_strategy_ir(
        &safe_midstream,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::BinaryNoise
    )
    .is_ok());
    Ok(())
}

#[test]
fn enforces_tlsrec_before_tcp_split_and_oob_multisplit_conflict() {
    let wrong_order = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::Split, IrAnchor::SniMid as u8, 0),
            IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
        ],
    };
    assert_eq!(
        validate_strategy_ir(
            &wrong_order,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::TlsRecSplitAfterTcpSplit)
    );

    let bad_combo = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::MultiSplit, 0, 6),
            IrOp::new(IrOpcode::Oob, IrAnchor::SniStart as u8, 0),
        ],
    };
    assert_eq!(
        validate_strategy_ir(
            &bad_combo,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::OobIncompatibleWithMultiSplit(6))
    );

    let oob_before_tlsrec = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![
            IrOp::new(IrOpcode::Oob, IrAnchor::SniStart as u8, 0),
            IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
        ],
    };
    assert_eq!(
        validate_strategy_ir(
            &oob_before_tlsrec,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::TlsRecSplitAfterTcpSplit)
    );
}

#[test]
fn decoy_ttl_falls_back_safely_without_hop_estimate() {
    assert_eq!(
        resolve_decoy_ttl(Some(2), None, None),
        SAFE_FALLBACK_DECOY_TTL
    );
    assert_eq!(resolve_decoy_ttl(Some(2), Some(8), None), 6);
    assert_eq!(resolve_decoy_ttl(Some(2), Some(2), None), 1);
    assert_eq!(resolve_decoy_ttl(Some(4), Some(2), None), 1);
    assert_eq!(resolve_decoy_ttl(None, None, Some(64)), 16);
}

#[test]
fn validates_fake_decoy_odd_ttl_param_binary_noise_disorder_tier_a_and_hex_case(
) -> Result<(), IrValidationError> {
    let odd_ttl_decoy = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::FakeDecoy, 0x00, (3 << 3) | 1)],
    };
    assert!(validate_strategy_ir(
        &odd_ttl_decoy,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::Tls
    )
    .is_ok());

    for bad_mode in [1u8, 2u8] {
        let noise_disorder = StrategyIr {
            version: STRATEGY_IR_VERSION,
            trigger: IrTrigger::TcpFirstPayload,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: vec![IrOp::new(IrOpcode::Disorder, bad_mode, 1)],
        };
        assert!(validate_strategy_ir(
            &noise_disorder,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::BinaryNoise
        )
        .is_err());
    }

    let tier_a_ir = StrategyIr::from_canonical_str("v1:1121100200")?;
    assert_eq!(
        validate_strategy_ir(
            &tier_a_ir,
            RuntimeCaps {
                allow_tier_a: false,
                allow_tier_b_raw: false,
            },
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::TierANotAllowed(IrOpcode::Split))
    );

    assert_eq!(
        StrategyIr::from_canonical_str("v1:1412000833080A301600"),
        Err(IrValidationError::InvalidHex)
    );
    assert_eq!(
        StrategyIr::from_canonical_str(" v1:1000"),
        Err(IrValidationError::InvalidHex)
    );
    Ok(())
}

#[test]
fn conditional_triggers_roundtrip_and_validate() -> Result<(), IrValidationError> {
    let ir_retrans = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::OnRetransmit,
        flags: IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(2),
        ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::SniMid as u8, 0)],
    };
    let encoded = ir_retrans.to_canonical_str()?;
    let decoded = StrategyIr::from_canonical_str(&encoded)?;
    assert_eq!(decoded, ir_retrans);
    assert!(decoded.trigger.is_conditional());
    assert!(validate_strategy_ir(
        &decoded,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::Tls
    )
    .is_ok());
    assert!(validate_strategy_ir(
        &decoded,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::Quic
    )
    .is_err());

    let ir_range = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::OutPacketRange,
        flags: IrFlags {
            has_trigger_arg: true,
            preserve_tls_transcript: true,
            ipv4_and_ipv6_safe: true,
        },
        trigger_arg: Some(encode_out_packet_range(1, 3)),
        ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::SniStart as u8, 0)],
    };
    assert!(validate_strategy_ir(
        &ir_range,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::Tls
    )
    .is_ok());

    // Invalid range (end < start) must fail validation.
    let mut bad_range = ir_range.clone();
    bad_range.trigger_arg = Some(encode_out_packet_range(4, 2));
    assert_eq!(
        validate_strategy_ir(
            &bad_range,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::TriggerArgMismatch)
    );
    Ok(())
}

#[test]
fn enforces_1024_byte_minimum_window_clamp() {
    let too_small = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::WindowClamp, 15, 0)],
    };
    assert_eq!(
        validate_strategy_ir(
            &too_small,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::Tls
        ),
        Err(IrValidationError::WindowClampBelowMinimum {
            actual: 960,
            min: 1024,
        })
    );

    let min_ok = StrategyIr {
        version: STRATEGY_IR_VERSION,
        trigger: IrTrigger::TlsClientHello,
        flags: IrFlags::default(),
        trigger_arg: None,
        ops: vec![IrOp::new(IrOpcode::WindowClamp, 16, 0)],
    };
    assert!(validate_strategy_ir(
        &min_ok,
        RuntimeCaps::ANDROID_NON_ROOT,
        IrProtocolContext::Tls
    )
    .is_ok());
}
