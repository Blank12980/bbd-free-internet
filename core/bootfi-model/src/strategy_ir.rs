//! Strategy IR v1: compact 5–20 byte bytecode of orthogonal DPI bypass primitives
//! with unified validation, protocol-aware Action Mask, and legacy strategy mapping.

use serde::{Deserialize, Serialize};
use std::fmt;

pub const STRATEGY_IR_VERSION: u8 = 1;
pub const MAX_IR_OPS: usize = 8;
pub const MAX_TOTAL_DELAY_MS: u16 = 250;
pub const MAX_TOTAL_FAKE_DECOY_REPEATS: u8 = 4;
pub const MIN_MSS_CLAMP_BYTES: u16 = 88;
pub const MIN_BINARY_NOISE_MSS_BYTES: u16 = 536;
pub const MIN_WINDOW_CLAMP_BYTES: u16 = 1024;
pub const SAFE_FALLBACK_DECOY_TTL: u8 = 3;

/// Runtime capability flags separating Tier A (Android non-root) from Tier B (raw sockets / root).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuntimeCaps {
    pub allow_tier_a: bool,
    pub allow_tier_b_raw: bool,
}

impl RuntimeCaps {
    pub const ANDROID_NON_ROOT: Self = Self {
        allow_tier_a: true,
        allow_tier_b_raw: false,
    };

    pub const LINUX_ROOT_LAB: Self = Self {
        allow_tier_a: true,
        allow_tier_b_raw: true,
    };
}

impl Default for RuntimeCaps {
    fn default() -> Self {
        Self::ANDROID_NON_ROOT
    }
}

/// Protocol context used by the validator and Action Mask to block unsafe transforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrProtocolContext {
    #[default]
    Any,
    Tls,
    Http,
    Quic,
    /// Binary non-TLS protocols such as WhatsApp Noise (`WA\x06\x03`, port 5222) or raw MTProto.
    BinaryNoise,
    Dns,
}

/// Wire trigger (lower 4 bits of Byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IrTrigger {
    #[default]
    DirectNoop = 0x0,
    TlsClientHello = 0x1,
    HttpFirstRequest = 0x2,
    TcpFirstPayload = 0x3,
    TcpAfterBytes = 0x4,
    QuicInitial = 0x5,
    UdpInitial = 0x6,
    DnsQuery = 0x7,
    /// Conditional predicate (inspired by zapret2 `condition:iff`): fire only when
    /// observed TCP retransmissions >= `trigger_arg.unwrap_or(1)`.
    OnRetransmit = 0x8,
    /// Conditional predicate: fire only on failover/retry attempt >= `trigger_arg.unwrap_or(1)`.
    OnRetryAttempt = 0x9,
    /// Conditional predicate: fire only when outbound packet index is within `[start, end]`
    /// packed into `trigger_arg` as `((start as u16) << 8) | (end as u16)` (1-indexed; `end == 0` means unbounded).
    OutPacketRange = 0xA,
}

impl IrTrigger {
    pub fn from_nibble(n: u8) -> Option<Self> {
        match n & 0x0F {
            0x0 => Some(Self::DirectNoop),
            0x1 => Some(Self::TlsClientHello),
            0x2 => Some(Self::HttpFirstRequest),
            0x3 => Some(Self::TcpFirstPayload),
            0x4 => Some(Self::TcpAfterBytes),
            0x5 => Some(Self::QuicInitial),
            0x6 => Some(Self::UdpInitial),
            0x7 => Some(Self::DnsQuery),
            0x8 => Some(Self::OnRetransmit),
            0x9 => Some(Self::OnRetryAttempt),
            0xA => Some(Self::OutPacketRange),
            _ => None,
        }
    }

    pub fn is_conditional(self) -> bool {
        matches!(
            self,
            Self::OnRetransmit | Self::OnRetryAttempt | Self::OutPacketRange
        )
    }
}

/// Encodes an inclusive 1-based outbound packet range `(start, end)` for `IrTrigger::OutPacketRange`.
/// `end == 0` represents an open upper bound (`>= start`).
pub const fn encode_out_packet_range(start: u8, end: u8) -> u16 {
    ((start as u16) << 8) | (end as u16)
}

/// Decodes `(start, end)` from `IrTrigger::OutPacketRange` `trigger_arg`.
pub const fn decode_out_packet_range(arg: u16) -> (u8, u8) {
    ((arg >> 8) as u8, (arg & 0xFF) as u8)
}

/// Header flags (upper 4 bits of Byte 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct IrFlags {
    pub has_trigger_arg: bool,
    pub preserve_tls_transcript: bool,
    pub ipv4_and_ipv6_safe: bool,
}

impl IrFlags {
    pub fn to_nibble(self) -> u8 {
        let mut bits = 0u8;
        if self.has_trigger_arg {
            bits |= 0x1;
        }
        if self.preserve_tls_transcript {
            bits |= 0x2;
        }
        if self.ipv4_and_ipv6_safe {
            bits |= 0x4;
        }
        bits
    }

    pub fn from_nibble(n: u8) -> Result<Self, IrValidationError> {
        if (n & 0x8) != 0 {
            return Err(IrValidationError::ReservedFlagSet);
        }
        Ok(Self {
            has_trigger_arg: (n & 0x1) != 0,
            preserve_tls_transcript: (n & 0x2) != 0,
            ipv4_and_ipv6_safe: (n & 0x4) != 0,
        })
    }
}

/// Semantic offset anchor inside the target PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IrAnchor {
    #[default]
    Abs = 0x00,
    SniStart = 0x01,
    SniMid = 0x02,
    SniEnd = 0x03,
    HostStart = 0x04,
    HostMid = 0x05,
    TlsExt = 0x06,
    MidPayload = 0x07,
    RandRange = 0x08,
}

impl IrAnchor {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Abs),
            0x01 => Some(Self::SniStart),
            0x02 => Some(Self::SniMid),
            0x03 => Some(Self::SniEnd),
            0x04 => Some(Self::HostStart),
            0x05 => Some(Self::HostMid),
            0x06 => Some(Self::TlsExt),
            0x07 => Some(Self::MidPayload),
            0x08 => Some(Self::RandRange),
            _ => None,
        }
    }
}

/// Strategy IR v1 opcodes grouped into 6 orthogonal classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IrOpcode {
    // Class 1: Segmentation & Reordering (0x10..0x1F)
    Split = 0x10,
    TlsRecSplit = 0x11,
    MultiSplit = 0x12,
    Disorder = 0x13,
    Oob = 0x14,

    // Class 2: Injections & Fooling (0x20..0x2F)
    FakeDecoy = 0x20,
    TlsRecVerFuzz = 0x21,
    HttpMangle = 0x22,
    SniPadding = 0x23,

    // Class 3: Flow & Timing (0x30..0x3F)
    WindowClamp = 0x30,
    MssClamp = 0x31,
    DelayMs = 0x32,
    TcpChunkCap = 0x33,
    HandshakePace = 0x34,

    // Class 4: UDP / QUIC / DNS (0x40..0x4F)
    QuicBlockFallback = 0x40,
    QuicFakeInit = 0x41,
    QuicCryptoFrag = 0x42,
    QuicPad = 0x43,
    DnsMode = 0x44,

    // Class 5: LocalCompat Perimeter (0x50..0x5F)
    EdgePoolHint = 0x50,

    // Class 6: Tier B Raw Reserved (0x60..0x6F)
    RawBadSum = 0x60,
    RawBadSeq = 0x61,
    RawMd5Sig = 0x62,
    RawTcpOverlap = 0x63,
    RawRstInject = 0x64,
}

impl IrOpcode {
    pub const ALL: [Self; 25] = [
        Self::Split,
        Self::TlsRecSplit,
        Self::MultiSplit,
        Self::Disorder,
        Self::Oob,
        Self::FakeDecoy,
        Self::TlsRecVerFuzz,
        Self::HttpMangle,
        Self::SniPadding,
        Self::WindowClamp,
        Self::MssClamp,
        Self::DelayMs,
        Self::TcpChunkCap,
        Self::HandshakePace,
        Self::QuicBlockFallback,
        Self::QuicFakeInit,
        Self::QuicCryptoFrag,
        Self::QuicPad,
        Self::DnsMode,
        Self::EdgePoolHint,
        Self::RawBadSum,
        Self::RawBadSeq,
        Self::RawMd5Sig,
        Self::RawTcpOverlap,
        Self::RawRstInject,
    ];

    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x10 => Some(Self::Split),
            0x11 => Some(Self::TlsRecSplit),
            0x12 => Some(Self::MultiSplit),
            0x13 => Some(Self::Disorder),
            0x14 => Some(Self::Oob),
            0x20 => Some(Self::FakeDecoy),
            0x21 => Some(Self::TlsRecVerFuzz),
            0x22 => Some(Self::HttpMangle),
            0x23 => Some(Self::SniPadding),
            0x30 => Some(Self::WindowClamp),
            0x31 => Some(Self::MssClamp),
            0x32 => Some(Self::DelayMs),
            0x33 => Some(Self::TcpChunkCap),
            0x34 => Some(Self::HandshakePace),
            0x40 => Some(Self::QuicBlockFallback),
            0x41 => Some(Self::QuicFakeInit),
            0x42 => Some(Self::QuicCryptoFrag),
            0x43 => Some(Self::QuicPad),
            0x44 => Some(Self::DnsMode),
            0x50 => Some(Self::EdgePoolHint),
            0x60 => Some(Self::RawBadSum),
            0x61 => Some(Self::RawBadSeq),
            0x62 => Some(Self::RawMd5Sig),
            0x63 => Some(Self::RawTcpOverlap),
            0x64 => Some(Self::RawRstInject),
            _ => None,
        }
    }

    pub fn is_tier_b_raw(self) -> bool {
        (self as u8) >= 0x60
    }

    pub fn is_preconnect_option(self) -> bool {
        matches!(
            self,
            Self::WindowClamp | Self::MssClamp | Self::EdgePoolHint
        )
    }

    pub fn is_l4_tcp_segmentation(self) -> bool {
        matches!(self, Self::Split | Self::MultiSplit | Self::Disorder)
    }
}

/// Fixed 3-byte IR instruction `(opcode, arg0, arg1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrOp {
    pub opcode: IrOpcode,
    pub arg0: u8,
    pub arg1: u8,
}

impl IrOp {
    pub const fn new(opcode: IrOpcode, arg0: u8, arg1: u8) -> Self {
        Self { opcode, arg0, arg1 }
    }
}

/// Decoded Strategy IR v1 program.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StrategyIr {
    pub version: u8,
    pub trigger: IrTrigger,
    pub flags: IrFlags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_arg: Option<u16>,
    pub ops: Vec<IrOp>,
}

/// Validation & decoding errors for Strategy IR v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrValidationError {
    InvalidCanonicalPrefix,
    InvalidHex,
    TruncatedHeader,
    UnsupportedVersion(u8),
    InvalidTrigger(u8),
    ReservedFlagSet,
    TooManyOps(usize),
    LengthMismatch {
        expected: usize,
        actual: usize,
    },
    UnknownOpcode(u8),
    InvalidAnchor(u8),
    TriggerArgMismatch,
    TierANotAllowed(IrOpcode),
    TierBNotAllowed(IrOpcode),
    DisallowedForProtocol {
        opcode: IrOpcode,
        protocol: IrProtocolContext,
    },
    TriggerProtocolMismatch {
        trigger: IrTrigger,
        protocol: IrProtocolContext,
    },
    DuplicatePreconnectOption(IrOpcode),
    TlsRecSplitAfterTcpSplit,
    OobIncompatibleWithMultiSplit(u8),
    DelayBudgetExceeded(u16),
    FakeDecoyBudgetExceeded(u8),
    MssBelowMinimum {
        actual: u16,
        min: u16,
    },
    WindowClampBelowMinimum {
        actual: u16,
        min: u16,
    },
}

impl fmt::Display for IrValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IrValidationError {}

/// Action mask returned for RL/ML decoders and AutoTune mutators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrActionMask {
    pub allowed_opcodes: Vec<IrOpcode>,
    pub min_mss_bytes: u16,
    pub max_ops: usize,
}

impl StrategyIr {
    pub fn direct_noop() -> Self {
        Self {
            version: STRATEGY_IR_VERSION,
            trigger: IrTrigger::DirectNoop,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: Vec::new(),
        }
    }

    pub fn encode_bytes(&self) -> Result<Vec<u8>, IrValidationError> {
        if self.version != STRATEGY_IR_VERSION {
            return Err(IrValidationError::UnsupportedVersion(self.version));
        }
        if self.ops.len() > MAX_IR_OPS {
            return Err(IrValidationError::TooManyOps(self.ops.len()));
        }
        let mut flags = self.flags;
        flags.has_trigger_arg = self.trigger_arg.is_some();

        let cap = 2 + if self.trigger_arg.is_some() { 2 } else { 0 } + self.ops.len() * 3;
        let mut out = Vec::with_capacity(cap);
        out.push(((self.version & 0x0F) << 4) | ((self.trigger as u8) & 0x0F));
        out.push(((flags.to_nibble() & 0x0F) << 4) | ((self.ops.len() as u8) & 0x0F));
        if let Some(arg) = self.trigger_arg {
            out.extend_from_slice(&arg.to_be_bytes());
        }
        for op in &self.ops {
            out.push(op.opcode as u8);
            out.push(op.arg0);
            out.push(op.arg1);
        }
        Ok(out)
    }

    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, IrValidationError> {
        if bytes.len() < 2 {
            return Err(IrValidationError::TruncatedHeader);
        }
        let version = bytes[0] >> 4;
        if version != STRATEGY_IR_VERSION {
            return Err(IrValidationError::UnsupportedVersion(version));
        }
        let trigger_raw = bytes[0] & 0x0F;
        let trigger = IrTrigger::from_nibble(trigger_raw)
            .ok_or(IrValidationError::InvalidTrigger(trigger_raw))?;
        let flags = IrFlags::from_nibble(bytes[1] >> 4)?;
        let op_count = usize::from(bytes[1] & 0x0F);
        if op_count > MAX_IR_OPS {
            return Err(IrValidationError::TooManyOps(op_count));
        }

        let header_len = if flags.has_trigger_arg { 4 } else { 2 };
        let expected_len = header_len + op_count * 3;
        if bytes.len() != expected_len {
            return Err(IrValidationError::LengthMismatch {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        let trigger_arg = if flags.has_trigger_arg {
            Some(u16::from_be_bytes([bytes[2], bytes[3]]))
        } else {
            None
        };

        let mut ops = Vec::with_capacity(op_count);
        let tail = &bytes[header_len..];
        for i in 0..op_count {
            let base = i * 3;
            let opcode = IrOpcode::from_byte(tail[base])
                .ok_or(IrValidationError::UnknownOpcode(tail[base]))?;
            ops.push(IrOp {
                opcode,
                arg0: tail[base + 1],
                arg1: tail[base + 2],
            });
        }

        Ok(Self {
            version,
            trigger,
            flags,
            trigger_arg,
            ops,
        })
    }

    pub fn to_canonical_str(&self) -> Result<String, IrValidationError> {
        let raw = self.encode_bytes()?;
        Ok(format!("v1:{}", hex::encode(raw)))
    }

    pub fn from_canonical_str(s: &str) -> Result<Self, IrValidationError> {
        if s != s.trim() {
            return Err(IrValidationError::InvalidHex);
        }
        let hex_part = s
            .strip_prefix("v1:")
            .ok_or(IrValidationError::InvalidCanonicalPrefix)?;
        if !(4..=56).contains(&hex_part.len())
            || hex_part.len() % 2 != 0
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IrValidationError::InvalidHex);
        }
        let raw = hex::decode(hex_part).map_err(|_| IrValidationError::InvalidHex)?;
        Self::decode_bytes(&raw)
    }
}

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
        "sni_padding_split" | "sni_micro_ladder" => Some("v1:1122236000100200"),
        "http_host_micro_split" | "host_fake_split" => Some("v1:1202220f02100400"),
        "quic_block_fallback" | "block_quic_443" => Some("v1:1501400000"),
        "quic_crypto_frag_fake" | "quic_fake_init" => Some("v1:1502412320421001"),
        "dns_doh_desync" => Some("v1:1701440301"),
        "edge_pool_cf_alt" | "cf_clean_edge" => Some("v1:1301500101"),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_roundtrip_and_binary_size() {
        let ir = StrategyIr::from_canonical_str("v1:1122100001140100").unwrap();
        assert_eq!(ir.version, 1);
        assert_eq!(ir.trigger, IrTrigger::TlsClientHello);
        assert!(ir.flags.preserve_tls_transcript);
        assert_eq!(ir.ops.len(), 2);
        assert_eq!(ir.ops[0], IrOp::new(IrOpcode::Split, 0x00, 0x01));
        assert_eq!(ir.ops[1], IrOp::new(IrOpcode::Oob, 0x01, 0x00));
        assert_eq!(ir.to_canonical_str().unwrap(), "v1:1122100001140100");
        assert!(
            validate_strategy_ir(&ir, RuntimeCaps::ANDROID_NON_ROOT, IrProtocolContext::Tls)
                .is_ok()
        );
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
        assert!(
            validate_strategy_ir(&ir, RuntimeCaps::LINUX_ROOT_LAB, IrProtocolContext::Tls).is_ok()
        );
    }

    #[test]
    fn enforces_binary_noise_restrictions_for_whatsapp() {
        let bad_oob = StrategyIr::from_canonical_str("v1:1301140100").unwrap();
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

        let safe_midstream = StrategyIr::from_canonical_str("v1:1412000833080a301600").unwrap();
        assert!(validate_strategy_ir(
            &safe_midstream,
            RuntimeCaps::ANDROID_NON_ROOT,
            IrProtocolContext::BinaryNoise
        )
        .is_ok());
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
    fn validates_fake_decoy_odd_ttl_param_binary_noise_disorder_tier_a_and_hex_case() {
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

        let tier_a_ir = StrategyIr::from_canonical_str("v1:1121100200").unwrap();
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
    }

    #[test]
    fn conditional_triggers_roundtrip_and_validate() {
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
        let encoded = ir_retrans.to_canonical_str().expect("encode");
        let decoded = StrategyIr::from_canonical_str(&encoded).expect("decode");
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
}
