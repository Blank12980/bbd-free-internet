use super::{
    default_true, AnyTlsConfig, DnsTunnelConfig, HttpProxyConfig, HttpsProxyConfig,
    Hysteria2Config, NodeId, PluginNodeConfig, ProxyPoolConfig, Socks5Config, TrustTunnelConfig,
    TurnRelayConfig, TurnTransport, VlessConfig, WarpConfig, WarpMode, WasmTransportConfig,
    WebRtcSfuConfig, WireGuardConfig, WssRelayConfig, XdriveRelayConfig, XhttpRelayConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Configuration for a single outbound path or node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: NodeId,
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    pub kind: NodeKind,
}

impl NodeConfig {
    /// Creates the built-in direct outbound path.
    pub fn direct_default() -> Self {
        Self {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            enabled: true,
            priority: 100,
            kind: NodeKind::Direct,
        }
    }
}

/// Concrete transport kind of an outbound node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeKind {
    Direct,
    LocalCompat(LocalCompatProfile),
    WireGuard(WireGuardConfig),
    Socks5(Socks5Config),
    HttpProxy(HttpProxyConfig),
    HttpsProxy(HttpsProxyConfig),
    WssRelay(WssRelayConfig),
    XhttpRelay(XhttpRelayConfig),
    XdriveRelay(XdriveRelayConfig),
    WasmTransport(WasmTransportConfig),
    ProxyPool(ProxyPoolConfig),
    DnsTunnel(DnsTunnelConfig),
    Vless(VlessConfig),
    #[serde(rename = "hysteria2")]
    Hysteria2(Hysteria2Config),
    Warp(WarpConfig),
    TrustTunnel(TrustTunnelConfig),
    AnyTls(AnyTlsConfig),
    TurnRelay(TurnRelayConfig),
    WebRtcSfu(WebRtcSfuConfig),
    #[serde(rename = "plugin")]
    Plugin(PluginNodeConfig),
}

impl NodeKind {
    /// Returns true if this path provides an encrypted tunnel to an external trusted node.
    /// Unverified `NodeKind::Plugin` nodes always return false; use
    /// [`Self::is_protected_tunnel_verified`] with a `PluginRegistry` trust check when available.
    pub fn is_protected_tunnel(&self) -> bool {
        match self {
            Self::WireGuard(_) | Self::AnyTls(_) | Self::TrustTunnel(_) => true,
            Self::Plugin(_) => false,
            Self::Hysteria2(h) => {
                !h.insecure
                    || h.pin_sha256_hex
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty())
            }
            Self::Warp(w) => w.mode == WarpMode::WireGuardAwg,
            Self::Vless(v) => {
                v.tls
                    || v.reality_public_key_b64
                        .as_deref()
                        .is_some_and(|k| !k.trim().is_empty())
            }
            Self::TurnRelay(t) => matches!(t.transport, TurnTransport::Tls),
            Self::WebRtcSfu(s) => s
                .peer_pubkey_hex
                .as_deref()
                .map(str::trim)
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
            _ => false,
        }
    }

    /// Returns true if this path provides a verified encrypted tunnel, consulting
    /// `is_trusted_signed_plugin` for `NodeKind::Plugin`.
    pub fn is_protected_tunnel_verified(
        &self,
        is_trusted_signed_plugin: impl Fn(&str) -> bool,
    ) -> bool {
        match self {
            Self::Plugin(p) => p.is_encrypted_tunnel && is_trusted_signed_plugin(&p.plugin_id),
            other => other.is_protected_tunnel(),
        }
    }

    /// Returns true if this path relays traffic through a configured external node (proxy or tunnel).
    pub fn is_external_node(&self) -> bool {
        !matches!(self, Self::Direct | Self::LocalCompat(_))
    }
}

/// Preferred non-root TCP desynchronization strategy for `LocalCompat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpDesyncMode {
    #[default]
    Auto,
    RawSplit,
    #[serde(rename = "raw_multisplit", alias = "raw_multi_split")]
    RawMultiSplit,
    MssSplit,
    Disorder,
    #[serde(rename = "disorder_tlsrec")]
    DisorderTlsRec,
    Split,
    Oob,
    #[serde(rename = "oob_tlsrec")]
    OobTlsRec,
    DisOob,
    #[serde(rename = "hybrid_tlsrec_oob")]
    HybridTlsRecOob,
    #[serde(rename = "hybrid_mss_oob")]
    HybridMssOob,
    #[serde(rename = "hybrid_disorder_tlsrec")]
    HybridDisorderTlsRec,
    #[serde(rename = "oob_multisplit")]
    OobMultiSplit,
    #[serde(rename = "ttl2_disorder_mss")]
    Ttl2DisorderMss,
    #[serde(rename = "ttl3_disorder_oob")]
    Ttl3DisorderOob,
    #[serde(rename = "tlsrec_ver_fuzz")]
    TlsRecVerFuzz,
    #[serde(rename = "sni_micro_ladder")]
    SniMicroLadder,
    #[serde(rename = "hybrid_winclamp_oob")]
    HybridWinClampOob,
    #[serde(rename = "split1_oob_sni")]
    Split1OobSni,
    #[serde(rename = "oob_pos1")]
    OobPos1,
    #[serde(rename = "fake_ttl_tlsrec")]
    FakeTtlTlsRec,
    #[serde(rename = "fake_ttl_oob")]
    FakeTtlOob,
    #[serde(rename = "split1_disorder_sni")]
    Split1DisorderSni,
    #[serde(rename = "disorder1_tlsrec_sni")]
    Disorder1TlsRecSni,
    #[serde(rename = "host_fake_split")]
    HostFakeSplit,
    #[serde(rename = "fake_ttl3_tlsrec_oob")]
    FakeTtl3TlsRecOob,
    #[serde(rename = "multi_disorder_sni")]
    MultiDisorderSni,
    #[serde(rename = "winclamp_mss_disorder")]
    WinClampMssDisorder,
    #[serde(rename = "early_two")]
    EarlyTwo,
    #[serde(rename = "early_four")]
    EarlyFour,
    #[serde(rename = "early_name")]
    EarlyName,
    #[serde(rename = "early_two_paced")]
    EarlyTwoPaced,
    #[serde(rename = "early_four_paced")]
    EarlyFourPaced,
    #[serde(rename = "early_name_paced")]
    EarlyNamePaced,
    #[serde(rename = "early_two_hold")]
    EarlyTwoHold,
    #[serde(rename = "early_name_hold")]
    EarlyNameHold,
    #[serde(rename = "tlsrec_micro_16")]
    TlsRecMicro16,
    #[serde(rename = "tlsrec_micro_sni_oob")]
    TlsRecMicroSniOob,
    #[serde(rename = "disorder_sni_hold")]
    DisorderSniHold,
    #[serde(rename = "fake_ttl_early_name")]
    FakeTtlEarlyName,
    #[serde(rename = "early_two_oob")]
    EarlyTwoOob,
    #[serde(rename = "tlsrec_micro_8")]
    TlsRecMicro8,
    #[serde(rename = "tlsrec_rand_micro")]
    TlsRecRandMicro,
    #[serde(rename = "tlsrec_sni_split_hold")]
    TlsRecSniSplitHold,
    #[serde(rename = "fake_ttl_micro_sni")]
    FakeTtlMicroSni,
    #[serde(rename = "stms_tiny_split")]
    StmsTinySplit,
    #[serde(rename = "disorder_early_two_oob")]
    DisorderEarlyTwoOob,
    #[serde(rename = "http_host_micro_split")]
    HttpHostMicroSplit,
    #[serde(rename = "fake_ttl_whitelist")]
    FakeTtlWhitelist,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Kill switches and rollout toggles for strategy search, stall detection, and new evasion probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategySearchFlags {
    /// Stage 1.1: TLS record framing stall detector + three-outcome accounting.
    #[serde(default = "default_true")]
    pub stall_detection_v2: bool,
    /// Stage 1.2: Shared per-host claim_next, provisional winners, and 10/10s handshake budget.
    #[serde(default = "default_true")]
    pub shared_host_search: bool,
    /// Stage 3.1: Explicit failure-kind action routing (e.g. skip splits on 16–34 KB stalls).
    #[serde(default = "default_true")]
    pub failure_action_routing: bool,
    /// Stage 3.2/3.3: Smoothed Bayesian scoring with 24h decay and provider priors.
    #[serde(default = "default_true")]
    pub bayesian_scoring: bool,
    /// Stage 3.4: Enable BootFI-Nano in live traffic (disabled by default until retrained).
    #[serde(default)]
    pub nano_live_enabled: bool,
    /// Stage 2.1: Split strategy catalogue across blocked targets in AutoTune.
    #[serde(default = "default_true")]
    pub cooperative_autotune: bool,
    /// Stage 2.2: RTT-adaptive strategy timeouts with full-timeout second round.
    #[serde(default = "default_true")]
    pub rtt_adaptive_timeout: bool,
    /// Stage 2.3: Two-stage ServerHello filter + 2x winner confirmation.
    #[serde(default = "default_true")]
    pub two_stage_verify: bool,
    /// Stage 2.4: Verify up to 64 KB response body across all AutoTune targets.
    #[serde(default = "default_true")]
    pub verify_body_64kb: bool,
    /// Stage 2.5: Probe both short and browser-like PQ ML-KEM-768 ClientHello in Stage A.
    #[serde(default = "default_true")]
    pub pq_client_hello_probe: bool,
    /// Stage 4.1: Allow whitelisted-SNI FakeTtl strategy with measured hop TTL.
    #[serde(default = "default_true")]
    pub whitelisted_fake_ttl: bool,
    /// Stage 4.2: Probe QUIC fake CRYPTO frame and decoy variants in AutoTune.
    #[serde(default = "default_true")]
    pub quic_fake_crypto_probe: bool,
    /// Stage 4.2 (research): Auto-allow QUIC for a service once HTTP/3 probe passes.
    #[serde(default)]
    pub quic_auto_allow_h3: bool,
    /// Stage 3.5 (research): Bounded parameter exploration around AutoTune winners.
    #[serde(default)]
    pub param_exploration: bool,
}

impl Default for StrategySearchFlags {
    fn default() -> Self {
        Self {
            stall_detection_v2: true,
            shared_host_search: true,
            failure_action_routing: true,
            bayesian_scoring: true,
            nano_live_enabled: false,
            cooperative_autotune: true,
            rtt_adaptive_timeout: true,
            two_stage_verify: true,
            verify_body_64kb: true,
            pq_client_hello_probe: true,
            whitelisted_fake_ttl: true,
            quic_fake_crypto_probe: true,
            quic_auto_allow_h3: false,
            param_exploration: false,
        }
    }
}

fn default_fake_ttl() -> u8 {
    6
}

pub(crate) mod dc_ip_map_serde {
    use serde::de::Error as DeError;
    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(map: &BTreeMap<u8, String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut ser_map = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser_map.serialize_entry(&k.to_string(), v)?;
        }
        ser_map.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<u8, String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let dc = k
                .parse::<u8>()
                .map_err(|_| D::Error::custom(format!("invalid Telegram DC key: {k}")))?;
            out.insert(dc, v);
        }
        Ok(out)
    }
}

/// Non-root userspace local compatibility parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCompatProfile {
    pub tcp_split_pos: Option<usize>,
    pub tls_record_split: bool,
    pub udp_decoy_count: u8,
    pub quic_upgrade_v2: bool,
    pub udplen_padding: u16,
    pub prefer_ipv4: bool,
    #[serde(default)]
    pub split_delay_ms: u16,
    #[serde(default)]
    pub block_quic_443: bool,
    #[serde(default)]
    pub udp_voice_compat: bool,
    #[serde(default)]
    pub http_host_mix: bool,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default = "default_fake_ttl")]
    pub fake_ttl: u8,
    #[serde(default)]
    pub telegram_ws_bridge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mss: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sni_strategy_map: BTreeMap<String, TcpDesyncMode>,
    /// Session-only preference. Can reorder but never add DNS answers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preferred_addresses: BTreeMap<String, Vec<std::net::IpAddr>>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "dc_ip_map_serde"
    )]
    pub telegram_dc_ips: BTreeMap<u8, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_ws_relay_url: Option<String>,
    #[serde(default = "default_true")]
    pub telegram_cf_proxy_enabled: bool,
    #[serde(default = "default_true")]
    pub telegram_cf_proxy_ws80: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telegram_cf_proxy_domains: Vec<String>,
    /// Stage 4.2: Rewrite outbound QUIC Initial packets with a deterministic high-offset fake CRYPTO frame.
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic_fake_crypto: bool,
    /// Stage 4.1: Optional custom whitelisted SNI domains for FakeTtl decoys (empty = release bundle).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fake_sni_whitelist: Vec<String>,
    /// Rollout kill switches for strategy search stages (None = safe production defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_flags: Option<StrategySearchFlags>,
}

impl LocalCompatProfile {
    /// Returns effective strategy search flags, falling back to production defaults.
    pub fn effective_search_flags(&self) -> StrategySearchFlags {
        self.search_flags.clone().unwrap_or_default()
    }
}

impl Default for LocalCompatProfile {
    fn default() -> Self {
        Self {
            tcp_split_pos: Some(2),
            tls_record_split: true,
            udp_decoy_count: 1,
            quic_upgrade_v2: false,
            udplen_padding: 0,
            prefer_ipv4: false,
            split_delay_ms: 0,
            block_quic_443: false,
            udp_voice_compat: false,
            http_host_mix: false,
            desync_mode: TcpDesyncMode::Auto,
            fake_ttl: 6,
            telegram_ws_bridge: false,
            tcp_mss: None,
            sni_strategy_map: BTreeMap::new(),
            preferred_addresses: BTreeMap::new(),
            telegram_dc_ips: BTreeMap::new(),
            telegram_ws_relay_url: None,
            telegram_cf_proxy_enabled: true,
            telegram_cf_proxy_ws80: true,
            telegram_cf_proxy_domains: Vec::new(),
            quic_fake_crypto: false,
            fake_sni_whitelist: Vec::new(),
            search_flags: None,
        }
    }
}
