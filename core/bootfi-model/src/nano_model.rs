//! Embedded pure-Rust int8 inference engine for BootFI-Nano (`nano-v0.1-sim2real`).
//!
//! Trained via Sim-to-Real distillation from the 3-head `BootFI-Base` teacher over 48,000
//! synthetic multi-ASN episodes (`scripts/ai/sim2real_pipeline.py`).
//! Zero external ML runtime dependencies; total quantized weights: 4232 bytes.

use crate::strategy_ir::{validate_strategy_ir, IrProtocolContext, RuntimeCaps, StrategyIr};
use crate::telemetry_v2::TelemetryRootCauseV2;
use serde::{Deserialize, Serialize};

pub const NANO_MODEL_VERSION: &str = "nano-v0.1-sim2real";
pub const NANO_INPUT_DIM: usize = 24;
pub const NANO_H1_DIM: usize = 48;
pub const NANO_H2_DIM: usize = 32;
pub const NANO_ROOT_CAUSE_CLASSES: usize = 12;
pub const NANO_NEXT_PROBE_CLASSES: usize = 6;
pub const NANO_STRATEGY_SLOTS: usize = 16;
pub const NANO_OUT_DIM: usize =
    NANO_ROOT_CAUSE_CLASSES + NANO_NEXT_PROBE_CLASSES + NANO_STRATEGY_SLOTS;

/// Canonical 16-slot Strategy IR v1 catalog aligned with BootFI-Base / BootFI-Nano outputs.
pub const NANO_STRATEGY_CATALOG: [(&str, &str); NANO_STRATEGY_SLOTS] = [
    ("direct_noop", "v1:1000"),
    ("raw_split_sni", "v1:1121100200"),
    ("split1_oob_sni", "v1:1122100001140100"),
    ("raw_oob", "v1:1121140100"),
    ("raw_disorder", "v1:1122100100130001"),
    ("disorder1_tlsrec_sni", "v1:1123110200100100130001"),
    ("fake_ttl_oob", "v1:1122200112140100"),
    ("geneva_composite", "v1:1125301606200112110200100100130001"),
    ("winclamp_mss_disorder", "v1:1124301606311600100100130001"),
    ("midstream_chunk_cap", "v1:1412000833080a301600"),
    ("sni_padding_split", "v1:1122236000100200"),
    ("http_host_micro_split", "v1:1202220f02100400"),
    ("quic_block_fallback", "v1:1501400000"),
    ("quic_crypto_frag_fake", "v1:1502412320421001"),
    ("dns_doh_desync", "v1:1701440301"),
    ("edge_pool_cf_alt", "v1:1301500101"),
];

/// Recommended next active diagnostic probe when evidence is still ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NanoNextProbe {
    #[default]
    None,
    DiffNeutralSni,
    Body20kbStall,
    QuicV1V2,
    DomesticWhitelist,
    EdgePoolCheck,
}

impl NanoNextProbe {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::DiffNeutralSni,
            2 => Self::Body20kbStall,
            3 => Self::QuicV1V2,
            4 => Self::DomesticWhitelist,
            5 => Self::EdgePoolCheck,
            _ => Self::None,
        }
    }
}

/// Fixed 24-feature anonymized session context fed into BootFI-Nano.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct NanoSessionFeatures {
    pub is_cellular: bool,
    pub is_ipv6: bool,
    pub mtu: u16,
    pub protocol: IrProtocolContext,
    pub ch_bytes: u16,
    pub has_pq_or_ech: bool,
    pub syn_ok: bool,
    pub syn_rtt_ms: f32,
    pub fail_or_ttfb_ms: f32,
    pub fail_is_rst: bool,
    pub fail_is_timeout: bool,
    pub fail_is_eof: bool,
    pub fail_is_stall_16k: bool,
    pub fail_is_geo_403: bool,
    pub fail_is_429_5xx: bool,
    pub dns_hijacked: bool,
    pub bytes_recv: u64,
    pub tcp_retrans: u32,
    pub diff_neutral_ok_target_fail: bool,
    pub diff_domestic_ok_foreign_fail: bool,
}

impl NanoSessionFeatures {
    pub fn to_vector(&self) -> [f32; NANO_INPUT_DIM] {
        let mtu_val = if self.mtu == 0 {
            1500.0
        } else {
            f32::from(self.mtu)
        };
        let syn = if self.syn_rtt_ms.is_finite() {
            self.syn_rtt_ms.clamp(0.0, 600_000.0)
        } else {
            0.0
        };
        let fail = if self.fail_or_ttfb_ms.is_finite() {
            self.fail_or_ttfb_ms.clamp(0.0, 600_000.0)
        } else {
            0.0
        };
        let ratio = if self.syn_ok {
            (fail / syn.max(1.0)).clamp(0.0, 3.0) / 3.0
        } else {
            1.0
        };
        [
            if self.is_cellular { 1.0 } else { 0.0 },
            if self.is_ipv6 { 1.0 } else { 0.0 },
            (mtu_val - 1280.0) / 220.0,
            if self.protocol == IrProtocolContext::Tls {
                1.0
            } else {
                0.0
            },
            if self.protocol == IrProtocolContext::Http {
                1.0
            } else {
                0.0
            },
            if self.protocol == IrProtocolContext::Quic {
                1.0
            } else {
                0.0
            },
            if self.protocol == IrProtocolContext::BinaryNoise {
                1.0
            } else {
                0.0
            },
            f32::from(self.ch_bytes) / 1500.0,
            if self.has_pq_or_ech { 1.0 } else { 0.0 },
            if self.syn_ok { 1.0 } else { 0.0 },
            syn.ln_1p() / 6.0,
            fail.ln_1p() / 8.0,
            ratio,
            if self.fail_is_rst { 1.0 } else { 0.0 },
            if self.fail_is_timeout { 1.0 } else { 0.0 },
            if self.fail_is_eof { 1.0 } else { 0.0 },
            if self.fail_is_stall_16k { 1.0 } else { 0.0 },
            if self.fail_is_geo_403 { 1.0 } else { 0.0 },
            if self.fail_is_429_5xx { 1.0 } else { 0.0 },
            if self.dns_hijacked { 1.0 } else { 0.0 },
            (self.bytes_recv as f32).ln_1p() / 12.0,
            (self.tcp_retrans.min(10) as f32) / 10.0,
            if self.diff_neutral_ok_target_fail {
                1.0
            } else {
                0.0
            },
            if self.diff_domestic_ok_foreign_fail {
                1.0
            } else {
                0.0
            },
        ]
    }
}

/// Ranked Strategy IR candidate returned by BootFI-Nano after Action Mask filtering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NanoStrategyCandidate {
    pub slot_id: usize,
    pub legacy_name: String,
    pub strategy_ir: String,
    pub probability: f32,
}

/// Unified inference decision contract shared by BootFI-Nano and BootFI-Base.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NanoDecision {
    NextProbe {
        probe: NanoNextProbe,
        confidence: f32,
    },
    TryStrategies {
        candidates: Vec<NanoStrategyCandidate>,
    },
}

/// Full 3-head prediction output from `infer_bootfi_nano`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NanoPrediction {
    pub model_version: String,
    pub root_cause: TelemetryRootCauseV2,
    pub root_cause_confidence: f32,
    pub next_probe: NanoNextProbe,
    pub next_probe_confidence: f32,
    pub top_strategies: Vec<NanoStrategyCandidate>,
    pub decision: NanoDecision,
}

const FC1_SCALE: f32 = 0.01224274;
#[rustfmt::skip]
const FC1_W: [i8; NANO_H1_DIM * NANO_INPUT_DIM] = [
    -7,2,-10,4,-1,14,-3,-4,-3,-8,-16,6,-7,4,-7,-10,15,16,5,-3,1,-10,14,11,1,-1,13,19,-72,32,-50,-3,
    0,17,35,-26,9,18,-19,-54,35,-10,-82,85,6,56,60,-5,12,3,27,-3,68,25,-24,9,2,17,29,-34,1,19,6,20,
    -53,-25,0,71,-2,-110,1,-52,4,2,3,38,71,-44,64,8,-2,-11,-21,40,1,-38,-17,0,-67,52,95,46,51,-99,-31,27,
    26,0,31,16,49,24,18,6,19,-54,-50,55,19,-31,5,14,-9,11,60,42,40,-114,-17,2,9,-1,22,-1,39,53,-43,18,
    7,44,49,-19,7,42,2,-20,86,18,34,-21,-42,-34,5,-4,8,-7,17,30,-71,-72,5,20,-3,-6,-23,26,9,12,27,48,
    12,22,32,86,-58,-41,25,2,17,-5,-5,23,-36,-28,26,-6,14,43,29,-24,15,10,24,37,17,-1,-52,-24,-40,97,8,-6,
    9,0,13,-34,0,43,11,16,-12,-30,6,70,20,-46,12,16,47,61,26,30,-39,42,19,-8,5,-13,9,-12,38,-2,32,-2,
    -1,23,18,-35,17,2,25,20,-10,-37,-10,30,35,-5,56,-39,5,12,15,42,-11,-37,35,24,15,34,-1,10,-11,4,24,-18,
    -41,-36,-62,44,-33,-83,-43,39,-5,5,-3,39,-32,-38,0,4,-1,6,26,-61,28,-30,3,-37,38,-44,-57,70,21,44,68,-36,
    5,4,19,5,42,-37,-49,15,2,39,26,-65,9,16,12,0,29,-20,-60,-60,23,2,24,9,-10,-15,-6,3,5,13,16,-10,
    -15,-10,10,-4,-9,-7,8,16,5,-13,5,-16,-9,-11,-17,-2,3,-1,25,-11,41,38,26,3,-10,-21,23,-44,41,-37,-2,-12,
    15,-42,45,42,61,-66,26,-37,-4,-2,-6,13,-23,-31,-61,10,-4,29,6,-6,-11,-1,8,-20,39,-23,-59,-42,36,103,39,-26,
    15,11,16,-8,21,27,36,32,6,-26,13,25,38,-39,3,-18,22,-39,-48,58,46,59,19,-37,-12,2,-14,22,-56,23,-57,-1,
    12,32,36,8,-10,24,11,17,27,-14,-18,-40,14,43,25,9,-4,-5,3,14,-20,12,6,5,-8,31,31,-17,1,18,25,-3,
    -49,-55,-71,21,-6,-102,-64,-28,7,1,14,20,76,-57,34,6,4,-13,7,-15,31,-55,-27,21,10,-29,53,9,50,80,49,9,
    6,1,6,12,49,4,22,1,-1,34,20,-90,13,8,42,-22,-33,-41,-68,-33,-23,-39,29,-41,-2,-4,1,5,-54,26,-6,19,
    -3,32,16,-22,26,-54,-2,13,38,-37,-35,-55,57,52,58,-14,18,0,17,36,46,-30,12,1,-2,14,-5,-15,9,-8,-1,-37,
    -27,16,26,32,55,-90,11,36,15,4,8,36,-66,-42,6,22,7,26,0,27,-15,12,21,8,-15,-28,-18,-46,32,76,35,60,
    7,3,18,19,45,30,-29,0,-2,17,18,-57,24,21,37,30,-40,-35,27,65,-50,-85,25,-24,5,2,4,-3,-58,25,-14,-2,
    -1,-15,12,32,20,-37,23,28,43,24,47,-40,-42,62,39,-56,10,15,25,11,-26,28,-48,26,-4,-4,21,26,24,23,21,44,
    49,54,38,-3,-72,47,27,-108,0,4,0,29,-30,-1,26,9,5,46,6,49,3,-21,-12,-10,-55,50,-6,-46,23,-2,-60,39,
    14,6,21,24,-41,-13,30,19,6,-2,-3,2,-2,-40,37,7,-56,5,-11,-82,52,-27,-19,59,-5,1,-5,28,-39,-26,-17,-10,
    -11,42,1,4,-4,3,29,44,-38,49,-10,-35,-41,76,26,68,4,-2,17,42,-43,-45,25,5,-3,-14,-13,11,33,-50,35,32,
    -45,-21,1,-47,-14,14,19,-49,2,-3,13,20,76,-31,14,6,-4,12,20,-31,15,18,-25,-29,-42,-2,77,22,52,-83,26,17,
    1,-3,1,-11,-9,49,-44,4,5,38,40,-27,30,26,-1,-33,34,-22,5,-20,17,39,44,30,1,0,-2,45,-49,-39,-30,5,
    2,27,-18,10,-2,34,21,24,-3,6,114,-77,-15,-36,-2,41,-10,-3,13,34,-48,-1,-14,-10,6,40,19,19,-13,25,34,33,
    -21,-9,-25,-35,-46,78,22,37,-2,-7,-15,-3,-8,-7,16,13,2,-6,-6,11,-9,12,-15,-2,-15,-11,-11,-7,-2,-9,-4,-8,
    -5,-6,7,38,-54,-15,6,16,12,-1,-2,23,13,25,4,-17,-46,13,39,24,1,-67,10,39,5,-5,32,-28,51,33,-12,18,
    2,7,30,6,31,47,35,39,51,-16,20,24,-58,4,15,-43,4,-6,40,32,82,-31,34,-1,-9,-24,-34,56,13,-5,-14,6,
    -12,52,14,54,36,-25,-26,32,10,2,14,43,-51,-3,11,24,-3,34,9,-34,9,-4,42,-2,-42,-75,-43,-104,3,-72,17,48,
    0,-2,1,11,-50,-6,-59,16,-8,21,20,22,-10,21,-13,-43,22,-40,-47,-1,28,44,47,-21,3,-8,-13,-9,8,-10,12,-5,
    3,-17,-5,-13,-5,14,-4,12,-7,-5,-4,3,-16,12,12,-9,14,9,15,-9,62,-33,15,12,11,1,-4,-9,30,19,-51,-2,
    29,11,68,57,35,90,39,65,7,-1,19,-4,-27,15,44,16,1,42,27,80,7,53,-61,-24,9,63,-47,-14,9,127,-41,75,
    6,-9,26,-7,-6,1,20,16,-18,37,15,20,5,-42,5,54,-61,-9,3,-69,18,73,-19,65,1,0,5,3,-49,-20,0,2,
    -1,57,53,5,8,-35,-1,57,-55,59,-60,-59,-39,118,2,-20,7,0,16,11,32,1,15,-6,1,46,19,-83,20,20,46,1,
    -28,-43,51,-66,-45,-41,-26,-25,2,1,14,-4,-59,16,10,-1,7,24,8,-13,32,-42,29,42,-35,-24,49,-35,40,53,48,-30,
];
#[rustfmt::skip]
const FC1_B: [f32; NANO_H1_DIM] = [
    -0.040751,0.141680,0.484653,0.394135,0.657867,0.018712,0.372045,-0.183019,0.077899,0.321271,0.431926,0.112933,
    0.268458,-0.194897,0.577736,0.040356,0.282010,0.130418,0.067080,0.433303,0.331940,-0.006159,0.259909,0.001526,
    0.115541,0.106860,0.169652,-0.129457,0.215656,-0.133168,0.069615,0.341136,0.116735,0.246751,0.101240,-0.130756,
    0.170256,0.583842,0.250476,0.068416,-0.190778,-0.083603,0.483636,-0.044123,0.036768,-0.230614,0.132337,-0.010329,
];

const FC2_SCALE: f32 = 0.01096426;
#[rustfmt::skip]
const FC2_W: [i8; NANO_H2_DIM * NANO_H1_DIM] = [
    2,7,-15,-17,-6,7,-3,-3,-11,0,-10,4,2,13,-8,-5,8,-11,-2,-2,6,-6,4,-2,2,1,-6,1,-4,-9,-6,-11,
    -8,8,-7,-7,-6,8,6,-6,-11,-6,2,5,2,-17,9,-16,10,-52,67,65,58,30,28,-34,-39,24,56,-18,26,9,46,-83,
    -36,-48,45,-20,42,-55,60,-45,63,-31,-34,5,8,-58,-4,48,-53,22,-34,-8,33,15,50,30,-50,2,-21,-126,-32,-59,59,-45,
    -4,-27,44,-40,48,8,16,-17,27,22,-23,-32,-5,8,25,-22,19,0,-8,-21,31,16,-20,-23,38,42,46,-42,15,-5,20,-29,
    17,-4,5,-4,-4,46,-14,8,-26,-2,-14,-63,18,-39,18,44,-13,-1,-2,13,2,-12,-8,-5,-12,-11,-10,-11,3,0,-12,7,
    -12,-8,4,-10,9,2,4,8,-7,-6,-13,8,11,6,12,-10,-2,9,-4,-7,13,-5,-1,-9,-3,-5,-5,-9,-1,9,-12,-9,
    7,44,60,4,3,31,-20,14,7,31,4,39,33,-11,34,48,51,29,23,41,43,40,31,-8,10,-15,-14,-17,-16,-31,-20,19,
    29,-58,3,-6,-19,20,32,-38,39,-15,26,45,25,57,-38,2,5,2,49,-7,-15,27,-36,11,-15,18,21,-20,40,-3,5,21,
    -21,8,13,-11,49,-23,21,-19,7,-42,-25,-35,9,-12,-22,17,15,-6,-3,-6,2,14,10,3,7,-7,22,3,9,-9,37,-14,
    11,-11,44,26,-13,32,-14,14,-23,33,19,3,46,-8,18,-16,-27,-3,25,0,50,29,35,-9,42,-13,-15,48,15,28,17,47,
    17,15,-7,5,18,-9,-32,47,10,5,-32,-83,20,24,51,38,-13,19,-30,-2,-27,-64,-12,26,-20,22,-7,16,9,-8,1,32,
    7,12,-24,29,2,29,5,29,-29,-14,-26,41,21,37,26,-2,-8,-5,16,1,14,-20,9,8,18,-8,-19,7,0,31,-37,18,
    1,-41,-3,-19,32,-4,24,5,7,12,-27,33,8,-8,32,-4,13,11,-37,75,13,36,-9,6,17,40,34,-56,-3,15,45,-18,
    0,43,9,5,-21,37,-3,-13,-27,-6,59,-72,27,-11,54,39,-10,34,-3,-28,-30,-49,26,47,-26,32,29,77,3,-3,19,21,
    43,21,34,33,48,51,-14,17,31,25,-13,-21,8,16,36,-39,-2,-24,17,1,-11,-9,-21,46,20,10,-28,-31,11,38,26,48,
    12,-67,71,46,67,-7,41,-56,35,-25,50,-29,-56,-11,50,-91,17,-39,41,-102,-8,-62,51,-50,55,9,30,4,13,-61,29,17,
    -43,11,-24,-1,46,29,43,39,-48,-4,-127,-84,-51,-94,-29,-39,12,-3,0,-10,-12,-6,-1,-13,9,-16,-2,-6,10,-10,6,8,
    -5,4,-11,13,-1,-10,8,-10,8,-8,-15,-2,1,5,9,1,-9,-15,-12,10,9,-7,-2,3,-3,8,4,-10,-8,6,3,-5,
    12,-9,1,-7,8,1,0,-5,-1,-3,-11,3,-9,-8,-4,2,5,-13,-4,-6,-10,8,5,7,1,4,-2,-7,1,-17,7,-3,
    -4,8,-14,12,1,-1,6,3,-3,11,11,-15,0,-2,-8,-8,-12,25,30,44,22,22,48,-19,-17,-5,48,2,-14,-7,-10,-30,
    -34,-14,24,-55,2,-37,37,14,39,-27,-4,-6,22,7,-5,39,-17,28,11,-5,41,-15,15,40,23,-7,-61,-56,-37,-64,-9,-30,
    1,-1,-7,47,-30,-5,-32,-1,-25,1,-7,1,18,-5,-5,-2,-31,18,8,8,14,-3,28,0,4,-32,-33,60,35,20,-14,42,
    10,33,3,-2,17,-18,2,24,12,14,23,32,23,49,34,5,2,29,-44,-53,-41,55,20,35,-3,12,11,31,41,10,-21,46,
    -16,42,11,-26,30,24,-20,42,15,21,29,-10,14,34,13,-36,15,37,28,-12,23,4,-42,52,44,11,-48,-21,10,28,55,22,
    1,26,13,-1,-4,-27,1,-11,-21,25,-2,49,18,6,30,14,20,15,-7,17,49,21,24,10,24,-29,-27,-59,6,-16,-1,30,
    16,11,3,-7,20,-13,-9,35,31,6,-11,-66,-4,-20,-14,14,-1,11,-14,-17,-19,-1,16,26,-27,9,25,36,31,7,-11,34,
    -11,22,10,-11,41,49,10,29,6,-21,-8,-16,27,19,12,7,25,10,2,7,16,5,-14,38,35,-2,-21,-22,0,-21,26,-7,
    -2,-4,-6,-14,-23,-1,-13,-18,5,-11,-20,5,-15,2,-13,-1,-13,-21,-8,2,-7,-4,-8,-6,-2,-12,5,3,-4,0,-17,-13,
    -20,-11,0,7,-2,3,-2,-2,-14,0,-10,-13,-3,-3,-8,-9,-7,-3,-47,10,27,-52,48,24,3,14,-22,49,-12,-8,2,16,
    24,12,-44,43,-38,34,5,37,-34,40,16,-45,-6,30,38,-18,-1,29,22,-12,0,3,28,-3,0,1,29,-25,4,10,-29,38,
    4,-25,-25,9,7,-14,23,18,44,-21,38,-39,-27,11,-39,-18,-1,5,17,-49,-25,-39,-15,5,6,33,32,50,36,50,27,-40,
    -21,1,36,12,15,27,29,8,-42,6,-54,44,58,66,-13,4,-10,-45,22,50,58,-68,15,-44,-13,-8,44,-27,-41,5,35,-47,
    16,-12,29,37,-57,-24,46,19,-13,-47,-40,57,37,-37,25,43,-21,39,-10,-9,44,-38,52,34,-22,3,-11,-8,16,-58,-48,4,
    -7,-5,3,-3,2,13,-10,8,-1,-6,-8,-1,1,9,-1,-8,-3,-10,-10,-10,-8,11,10,-5,1,-12,7,11,1,-8,-6,-12,
    -4,3,6,-11,2,-13,-3,8,-14,6,-1,-2,10,10,4,-10,4,-29,-23,25,31,-10,46,5,39,-18,31,-40,-18,9,-44,8,
    -2,13,13,-51,-43,-45,-14,27,-33,13,39,44,20,42,20,-36,-35,44,31,7,32,13,51,-17,-38,-8,-36,68,27,18,-41,-39,
    -3,-15,-5,7,12,29,46,7,47,-26,47,-64,-45,5,-34,-22,-27,27,33,-63,-52,-37,1,15,31,24,28,56,19,45,17,-32,
    20,37,34,-8,38,6,21,31,-25,-9,-69,56,39,45,-22,0,4,66,40,-37,13,61,1,-19,24,37,-19,56,30,1,54,-4,
    6,19,16,-17,47,16,3,-31,50,5,31,-39,-42,-29,-40,32,55,-6,-5,-4,1,44,-17,-15,49,10,45,-30,-43,-44,65,-18,
    -11,-2,45,-23,-49,30,19,41,-15,11,31,-1,27,-5,-15,-7,-39,17,38,-44,20,-44,-14,-17,34,-5,16,25,-7,43,2,4,
    19,31,30,5,-2,36,-27,33,10,0,-50,-35,17,59,57,-3,-3,-1,-32,55,41,-31,-2,-10,37,-3,-37,-30,-22,-13,9,21,
    20,15,-57,33,-56,23,19,37,-46,29,-3,32,54,43,35,-2,6,4,1,-3,8,-9,46,-13,-34,-7,8,35,46,34,-38,29,
    -4,-32,50,-14,13,-31,-56,-25,-58,33,29,31,44,-1,64,9,22,-12,61,30,62,52,25,-22,40,-30,-45,-16,64,-48,41,37,
    15,-21,-11,0,-15,-1,-35,82,9,2,-31,-83,30,-20,81,52,9,14,-26,-23,-22,22,23,7,-30,5,-23,66,24,-12,-2,33,
    -22,20,-21,29,59,63,13,18,22,18,20,-47,-3,34,12,5,9,29,4,-11,13,-9,-33,47,35,-1,-9,-88,-3,29,32,26,
    11,12,52,30,25,-17,61,-9,28,48,-15,59,-13,8,48,-25,35,-28,-35,74,4,17,10,-21,51,32,29,-61,-21,3,37,22,
    -2,-34,-9,11,11,37,24,-31,-7,-1,62,-61,-18,-22,-28,35,-10,-15,4,3,-3,10,8,-5,-6,-9,-3,5,7,-7,-8,-8,
    -10,-1,-8,-8,-8,-6,-8,-1,-12,5,-14,-13,1,7,0,-7,9,-15,2,-2,-8,-7,6,-5,6,11,7,-9,-3,-5,10,8,
];
#[rustfmt::skip]
const FC2_B: [f32; NANO_H2_DIM] = [
    0.046766,0.350648,0.102819,-0.102039,0.193887,0.254849,0.018409,-0.060894,0.104342,0.013442,0.433108,-0.117155,
    -0.111285,0.191675,0.034721,-0.136750,-0.061435,-0.022294,-0.190516,0.096496,0.089547,0.130561,-0.128670,0.034624,
    0.095159,0.159587,-0.058228,0.089859,0.420036,-0.068740,0.261410,-0.060082,
];

const OUT_SCALE: f32 = 0.01174431;
#[rustfmt::skip]
const OUT_W: [i8; NANO_OUT_DIM * NANO_H2_DIM] = [
    -14,-26,11,5,34,21,17,34,-37,37,38,-6,4,-26,18,-10,37,19,-8,-7,-17,48,-10,-45,-25,-23,-44,10,66,-13,-32,0,
    10,6,-39,-15,8,24,12,-4,-29,3,61,-4,8,32,11,44,18,37,2,-27,-27,-16,5,-17,-2,34,37,-23,0,14,-41,8,
    4,-47,17,-14,-33,-35,26,23,19,34,-75,6,-3,-21,0,35,-10,19,9,17,19,-50,1,-16,16,-48,24,14,10,33,-16,0,
    6,-37,-37,11,37,-1,-45,16,23,-11,-51,-4,7,-23,-13,-26,21,5,-24,38,-21,-47,-10,-8,-27,36,-26,35,-35,-4,20,-16,
    9,-51,37,-10,-13,-12,-26,-19,34,-5,16,-1,-9,-44,-31,2,-12,-23,-5,-20,15,-24,-5,-24,-6,52,-4,-13,21,-1,32,-13,
    -4,51,7,4,34,41,23,-26,25,-37,-127,10,-14,-4,-12,-27,-17,-11,12,-1,-24,-58,5,-1,-57,31,20,-1,37,-44,11,-7,
    4,-63,18,11,-51,5,-66,19,35,20,-37,-12,8,-28,-56,-2,-15,-17,8,49,23,-8,3,38,6,-65,-45,30,-71,-7,37,-1,
    0,41,-4,12,-42,5,-9,-46,-22,-59,67,-11,-9,53,-15,-55,-25,-11,9,-16,19,62,-5,38,35,-39,-46,0,-6,-54,-8,4,
    -5,42,-94,-5,28,-15,-11,-14,-34,50,2,3,12,33,-27,-32,11,-2,11,1,5,26,-14,-10,4,17,19,-43,-26,-31,57,11,
    6,-17,-22,-10,23,4,20,19,-43,-37,-51,-9,-6,-41,33,-46,-15,-28,-9,-8,27,-8,11,28,29,-21,-5,26,-45,-14,5,1,
    -3,44,-33,2,-34,-16,39,-32,31,-42,-67,-18,0,14,22,-15,9,-10,10,9,-19,44,2,-25,-2,21,-1,2,23,2,16,-8,
    -15,50,-7,1,-43,-32,28,-23,-6,24,30,-10,6,35,-15,-5,10,28,-5,-18,12,20,-15,0,-17,-8,0,-32,67,19,12,9,
    -11,21,9,-12,15,13,30,17,21,13,36,2,-7,9,14,-15,35,20,20,7,-25,-4,-5,-46,-21,22,-5,-16,25,21,34,-6,
    -15,33,-28,7,-8,13,18,-6,2,20,-87,-17,-13,1,10,20,-24,19,-8,-16,48,-41,-12,17,37,-19,44,-23,-11,-17,-64,9,
    -2,-4,-40,2,15,-5,-41,4,20,-3,-2,-15,-6,-14,-12,-6,-6,9,-1,22,-39,-33,-15,-35,-27,27,-13,-3,-2,16,10,10,
    -14,-53,29,-8,-11,-7,8,-27,-2,10,16,4,0,-14,-25,13,-3,-9,5,-7,-24,-46,-4,-14,-9,37,-1,-25,19,-22,21,-11,
    6,45,2,3,-21,-18,11,-36,-17,-15,68,-15,-2,40,-26,-28,-37,-1,-2,-7,-13,43,-16,25,-1,-46,-28,-24,-32,-40,0,8,
    4,-65,-5,-7,-37,10,-60,21,-15,-43,-53,-8,-3,-1,19,-11,-15,-25,-20,-2,47,37,-15,46,43,-26,-14,40,-77,3,-20,1,
    10,26,32,-8,-32,-55,33,-5,8,26,0,-16,-8,-5,10,-1,18,30,-8,-4,-61,80,10,-58,-49,-51,-98,-4,86,13,-25,4,
    2,-17,-30,-15,-13,-12,7,-1,-10,-1,-89,-18,-9,2,9,14,-7,8,-17,-8,-27,-29,9,-28,-1,4,13,-47,-12,1,-30,-5,
    0,-3,10,6,-18,-22,24,7,-7,2,-92,-14,-15,6,-17,39,0,10,18,-13,9,-30,-4,-5,2,-16,2,-33,-18,15,-12,6,
    5,-7,-53,6,-17,0,6,-4,-16,17,-95,1,-6,7,10,17,-8,2,-20,-21,-24,-48,-4,-15,-1,4,1,-39,-2,30,-44,-5,
    -7,2,4,-4,-30,-27,13,-8,4,15,-78,1,4,12,-3,38,-3,15,1,-22,-3,-32,8,1,2,-10,3,-19,-17,16,-16,-3,
    5,-8,-18,-8,-23,-5,4,-14,-21,7,-93,9,4,20,-6,30,10,28,-7,-15,1,-28,8,-13,24,9,26,-35,-37,37,-22,-15,
    4,-26,1,-5,-30,-7,35,10,2,29,-72,-11,11,16,-3,66,-1,24,-10,-21,-1,-56,-9,-17,37,-25,38,-56,-24,35,-45,-15,
    5,-31,-42,3,-6,-35,-4,-8,13,21,-62,0,-8,7,-5,87,13,60,4,26,-30,-88,-4,-25,12,25,39,-34,-58,58,-46,-8,
    6,-41,-40,-10,-7,-24,-4,17,-13,30,-72,-11,-12,17,-18,85,18,50,1,19,-30,-92,-5,-23,14,26,46,-40,-62,71,-19,-10,
    -3,-42,-64,-12,31,-28,-50,10,18,-24,-65,10,-8,-23,-8,-28,-12,-1,1,38,-41,-75,12,-40,-34,12,-39,14,-71,2,18,9,
    -5,-12,-38,3,-6,1,3,-10,-20,13,-75,-13,8,8,-5,11,0,-3,1,-9,-12,-34,1,-22,7,-1,-4,-53,-6,17,-28,-1,
    -15,34,24,-10,-8,5,9,-17,-2,-31,-123,-13,3,-30,-24,-32,-9,-15,7,-32,-27,-47,-4,-75,-43,25,1,-27,29,-30,18,-5,
    -10,-98,58,15,-29,-35,-43,-16,29,-28,56,-15,-4,-30,-49,-7,-28,-19,0,-20,-11,-66,2,-25,0,34,-28,-33,17,-22,17,-15,
    5,-37,33,-1,-19,-24,-19,-27,-5,-4,17,-3,-1,-39,-34,-7,-16,-22,-10,-11,5,-59,13,-5,-17,11,-24,-22,-3,-21,3,5,
    10,16,-84,-14,-2,-24,-8,-23,-43,7,120,-15,-14,5,-5,-23,5,-9,4,-55,-10,30,11,-51,-24,3,-11,-33,-25,-35,25,-8,
    -9,-33,-25,12,2,-32,-82,1,-17,-26,9,-12,-9,23,-3,-86,-29,-46,-8,23,31,22,-16,46,0,-70,-28,49,-91,-65,14,-16,
];
#[rustfmt::skip]
const OUT_B: [f32; NANO_OUT_DIM] = [
    0.079333,0.183004,-0.013610,-0.131606,-0.141709,0.021197,-0.001120,-0.297736,-0.016958,0.097258,0.001767,-0.043023,
    0.064259,0.070206,0.060020,-0.033938,-0.023455,-0.007898,-0.029687,0.020429,-0.138849,-0.011681,-0.341005,-0.340879,
    -0.103958,-0.266886,-0.176941,-0.152746,-0.135195,0.068045,0.045710,-0.042703,-0.049138,0.074877,
];

fn dense_relu_i8<const IN: usize, const OUT: usize>(
    input: &[f32; IN],
    weights: &[i8],
    scale: f32,
    bias: &[f32; OUT],
    relu: bool,
) -> [f32; OUT] {
    let mut out = [0.0_f32; OUT];
    for (row_idx, slot) in out.iter_mut().enumerate() {
        let row_start = row_idx * IN;
        let mut acc = bias[row_idx];
        for (col_idx, &x) in input.iter().enumerate() {
            if let Some(&q) = weights.get(row_start + col_idx) {
                acc += x * (f32::from(q) * scale);
            }
        }
        *slot = if relu { acc.max(0.0) } else { acc };
    }
    out
}

fn softmax_argmax(logits: &[f32]) -> (usize, f32) {
    let mut max_v = f32::NEG_INFINITY;
    let mut best_idx = 0usize;
    let mut found_finite = false;
    for (idx, &v) in logits.iter().enumerate() {
        if v.is_finite() && (!found_finite || v > max_v) {
            max_v = v;
            best_idx = idx;
            found_finite = true;
        }
    }
    if !found_finite {
        return (0, 0.0);
    }
    let mut sum = 0.0_f32;
    for &v in logits {
        if v.is_finite() {
            sum += (v - max_v).exp();
        }
    }
    let prob = if sum.is_finite() && sum > 0.0 {
        (1.0 / sum).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (best_idx, prob)
}

fn sigmoid(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    (1.0 / (1.0 + (-x).exp())).clamp(0.0, 1.0)
}

fn root_cause_from_index(idx: usize) -> TelemetryRootCauseV2 {
    match idx {
        0 => TelemetryRootCauseV2::None,
        1 => TelemetryRootCauseV2::TspuSniRst,
        2 => TelemetryRootCauseV2::TspuSniDrop,
        3 => TelemetryRootCauseV2::TspuMidstream16k,
        4 => TelemetryRootCauseV2::TspuQuicDrop,
        5 => TelemetryRootCauseV2::TspuHttpBlock,
        6 => TelemetryRootCauseV2::IpBlackhole,
        7 => TelemetryRootCauseV2::WhitelistForeignDrop,
        8 => TelemetryRootCauseV2::DnsPoisoned,
        9 => TelemetryRootCauseV2::OriginGeoBlock,
        10 => TelemetryRootCauseV2::OriginRateLimit,
        11 => TelemetryRootCauseV2::LocalOffline,
        _ => TelemetryRootCauseV2::Inconclusive,
    }
}

/// Runs pure-Rust int8 BootFI-Nano inference and applies the Strategy IR v1 Action Mask
/// so protocol-unsafe or unsupported strategies are never recommended.
pub fn infer_bootfi_nano(
    features: &NanoSessionFeatures,
    caps: RuntimeCaps,
    top_k: usize,
) -> NanoPrediction {
    let x = features.to_vector();
    let h1 = dense_relu_i8::<NANO_INPUT_DIM, NANO_H1_DIM>(&x, &FC1_W, FC1_SCALE, &FC1_B, true);
    let h2 = dense_relu_i8::<NANO_H1_DIM, NANO_H2_DIM>(&h1, &FC2_W, FC2_SCALE, &FC2_B, true);
    let logits = dense_relu_i8::<NANO_H2_DIM, NANO_OUT_DIM>(&h2, &OUT_W, OUT_SCALE, &OUT_B, false);

    let rc_logits = &logits[0..NANO_ROOT_CAUSE_CLASSES];
    let pr_logits =
        &logits[NANO_ROOT_CAUSE_CLASSES..NANO_ROOT_CAUSE_CLASSES + NANO_NEXT_PROBE_CLASSES];
    let st_logits = &logits[NANO_ROOT_CAUSE_CLASSES + NANO_NEXT_PROBE_CLASSES..NANO_OUT_DIM];

    let (rc_idx, rc_conf) = softmax_argmax(rc_logits);
    let (pr_idx, pr_conf) = softmax_argmax(pr_logits);
    let root_cause = root_cause_from_index(rc_idx);
    let next_probe = NanoNextProbe::from_index(pr_idx);

    let mut ranked: Vec<NanoStrategyCandidate> = Vec::with_capacity(NANO_STRATEGY_SLOTS);
    for (slot_id, &(legacy_name, ir_str)) in NANO_STRATEGY_CATALOG.iter().enumerate() {
        let Ok(ir) = StrategyIr::from_canonical_str(ir_str) else {
            continue;
        };
        let eff_proto = if slot_id == 14
            && (features.dns_hijacked || root_cause == TelemetryRootCauseV2::DnsPoisoned)
        {
            IrProtocolContext::Dns
        } else if slot_id == 15 && features.protocol == IrProtocolContext::Quic {
            IrProtocolContext::Any
        } else {
            features.protocol
        };
        if validate_strategy_ir(&ir, caps, eff_proto).is_err() {
            continue;
        }
        let prob = st_logits.get(slot_id).copied().map(sigmoid).unwrap_or(0.0);
        ranked.push(NanoStrategyCandidate {
            slot_id,
            legacy_name: legacy_name.to_string(),
            strategy_ir: ir_str.to_string(),
            probability: prob,
        });
    }

    ranked.sort_by(|a, b| {
        b.probability
            .partial_cmp(&a.probability)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    ranked.truncate(top_k.max(1));

    let decision = if next_probe != NanoNextProbe::None && pr_conf >= 0.65 {
        NanoDecision::NextProbe {
            probe: next_probe,
            confidence: pr_conf,
        }
    } else {
        NanoDecision::TryStrategies {
            candidates: ranked.clone(),
        }
    };

    NanoPrediction {
        model_version: NANO_MODEL_VERSION.to_string(),
        root_cause,
        root_cause_confidence: rc_conf,
        next_probe,
        next_probe_confidence: pr_conf,
        top_strategies: ranked,
        decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nano_classifies_sni_rst_and_recommends_tls_desync() {
        let feat = NanoSessionFeatures {
            mtu: 1500,
            protocol: IrProtocolContext::Tls,
            ch_bytes: 517,
            syn_ok: true,
            syn_rtt_ms: 40.0,
            fail_or_ttfb_ms: 10.0,
            fail_is_rst: true,
            diff_neutral_ok_target_fail: true,
            ..NanoSessionFeatures::default()
        };
        let pred = infer_bootfi_nano(&feat, RuntimeCaps::ANDROID_NON_ROOT, 3);
        assert_eq!(pred.root_cause, TelemetryRootCauseV2::TspuSniRst);
        assert!(pred.root_cause_confidence > 0.8);
        assert!(!pred.top_strategies.is_empty());
        assert_ne!(pred.top_strategies[0].legacy_name, "direct_noop");
    }

    #[test]
    fn nano_masks_oob_and_tls_ops_for_whatsapp_binary_noise() {
        let feat = NanoSessionFeatures {
            is_cellular: true,
            mtu: 1420,
            protocol: IrProtocolContext::BinaryNoise,
            ch_bytes: 180,
            syn_ok: true,
            syn_rtt_ms: 55.0,
            fail_or_ttfb_ms: 4500.0,
            fail_is_stall_16k: true,
            bytes_recv: 16_384,
            tcp_retrans: 4,
            ..NanoSessionFeatures::default()
        };
        let pred = infer_bootfi_nano(&feat, RuntimeCaps::ANDROID_NON_ROOT, 5);
        assert_eq!(pred.root_cause, TelemetryRootCauseV2::TspuMidstream16k);
        for cand in &pred.top_strategies {
            assert!(!cand.legacy_name.contains("oob"));
            assert!(!cand.legacy_name.contains("tlsrec"));
        }
        assert_eq!(pred.top_strategies[0].legacy_name, "midstream_chunk_cap");
    }

    #[test]
    fn nano_classifies_quic_drop_and_recommends_quic_strategy() {
        let feat = NanoSessionFeatures {
            mtu: 1500,
            protocol: IrProtocolContext::Quic,
            ch_bytes: 1200,
            has_pq_or_ech: true,
            syn_ok: false,
            fail_or_ttfb_ms: 2200.0,
            fail_is_timeout: true,
            ..NanoSessionFeatures::default()
        };
        let pred = infer_bootfi_nano(&feat, RuntimeCaps::ANDROID_NON_ROOT, 3);
        assert_eq!(pred.root_cause, TelemetryRootCauseV2::TspuQuicDrop);
        assert!(pred.top_strategies[0].legacy_name.starts_with("quic_"));
    }

    #[test]
    fn nano_sanitizes_non_finite_inputs_and_allows_dns_desync_when_hijacked() {
        let non_finite = NanoSessionFeatures {
            protocol: IrProtocolContext::Tls,
            syn_ok: true,
            syn_rtt_ms: f32::INFINITY,
            fail_or_ttfb_ms: f32::NAN,
            ..NanoSessionFeatures::default()
        };
        let pred = infer_bootfi_nano(&non_finite, RuntimeCaps::ANDROID_NON_ROOT, 5);
        assert!(pred.root_cause_confidence.is_finite());
        assert!(pred.next_probe_confidence.is_finite());
        for cand in &pred.top_strategies {
            assert!(cand.probability.is_finite());
        }

        let dns_feat = NanoSessionFeatures {
            protocol: IrProtocolContext::Tls,
            dns_hijacked: true,
            syn_ok: false,
            fail_is_rst: true,
            ..NanoSessionFeatures::default()
        };
        let dns_pred = infer_bootfi_nano(&dns_feat, RuntimeCaps::ANDROID_NON_ROOT, 16);
        assert!(dns_pred
            .top_strategies
            .iter()
            .any(|c| c.legacy_name == "dns_doh_desync"));
    }
}
