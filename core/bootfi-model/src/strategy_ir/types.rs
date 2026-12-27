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
