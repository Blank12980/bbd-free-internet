use bootfi_plugin_sdk::{
    export_bootfi_plugin, GuestPlugin, Host, HostStreamSocket, PacketAction, PacketMeta,
    PluginCapability, PluginConfigFieldSchema, PluginDiagCheckResult, PluginDiagRequest,
    PluginDiagResponse, PluginError, PluginFieldType, PluginHookKind, PluginInitPayload,
    PluginManifest, PluginNetworkScope, PluginProbeRequest, PluginProbeResponse,
    PluginResourceLimits, StreamMeta, TransportDialRequest, PLUGIN_ABI_VERSION,
    PLUGIN_BUNDLE_FORMAT,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Default, Deserialize)]
struct XorObfsConfig {
    #[serde(default = "default_key_byte")]
    key_byte: u8,
    #[serde(default)]
    upstream_host: String,
    #[serde(default = "default_port")]
    upstream_port: u16,
    #[serde(default)]
    packet_pad_bytes: usize,
}

fn default_key_byte() -> u8 {
    0x5A
}

fn default_port() -> u16 {
    443
}

#[derive(Clone)]
struct ResolvedXorConfig {
    key: u8,
    upstream_host: String,
    upstream_port: u16,
    packet_pad_bytes: usize,
}

impl Default for ResolvedXorConfig {
    fn default() -> Self {
        Self {
            key: 0x5A,
            upstream_host: String::new(),
            upstream_port: 443,
            packet_pad_bytes: 0,
        }
    }
}

struct StreamState {
    key: u8,
}

struct TransportState {
    sock: HostStreamSocket,
    key: u8,
}

#[derive(Default)]
pub struct XorObfsPlugin {
    base: ResolvedXorConfig,
    next_id: u32,
    streams: BTreeMap<u32, StreamState>,
    transports: BTreeMap<u32, TransportState>,
}

impl XorObfsPlugin {
    fn resolve_config(
        base: &ResolvedXorConfig,
        config_json: &str,
        secret_key: Option<&str>,
    ) -> ResolvedXorConfig {
        let mut out = base.clone();
        if !config_json.trim().is_empty() {
            if let Ok(cfg) = serde_json::from_str::<XorObfsConfig>(config_json) {
                if cfg.key_byte != 0 {
                    out.key = cfg.key_byte;
                }
                out.upstream_host = cfg.upstream_host.trim().to_string();
                if cfg.upstream_port > 0 {
                    out.upstream_port = cfg.upstream_port;
                }
                out.packet_pad_bytes = cfg.packet_pad_bytes.min(64);
            }
        }
        if let Some(sec) = secret_key.filter(|s| !s.is_empty()) {
            let folded = sec.bytes().fold(0x5Au8, |acc, b| acc ^ b);
            out.key = if folded == 0 { 0x5A } else { folded };
        } else if out.key == 0 {
            out.key = 0x5A;
        }
        out
    }

    fn alloc_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }
}

impl GuestPlugin for XorObfsPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            format: PLUGIN_BUNDLE_FORMAT.to_string(),
            abi_version: PLUGIN_ABI_VERSION,
            id: "org.bootfi.example.xor-obfs".to_string(),
            name: "XOR Obfuscator Example".to_string(),
            version: "1.0.0".to_string(),
            author: "BootFI".to_string(),
            description: "Reference stream/packet obfuscator and TCP transport plugin".to_string(),
            license: "Apache-2.0".to_string(),
            homepage: None,
            capabilities: vec![
                PluginCapability::StreamTransform,
                PluginCapability::PacketFilter,
                PluginCapability::TransportTcp,
                PluginCapability::DiagnosticProbe,
                PluginCapability::NetTcp,
                PluginCapability::CryptoRandom,
                PluginCapability::Clock,
                PluginCapability::Log,
            ],
            hooks: vec![
                PluginHookKind::StreamTransform,
                PluginHookKind::PacketFilter,
                PluginHookKind::TransportTcp,
                PluginHookKind::DiagnosticProbe,
            ],
            config_schema: vec![
                PluginConfigFieldSchema {
                    key: "key_byte".to_string(),
                    label: "XOR key byte (1-255)".to_string(),
                    description: "Byte mask applied when no secret override is configured"
                        .to_string(),
                    field_type: PluginFieldType::Integer,
                    required: false,
                    default_value: Some("90".to_string()),
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "upstream_host".to_string(),
                    label: "Upstream host".to_string(),
                    description: "Relay host used when attached as a TransportTcp node".to_string(),
                    field_type: PluginFieldType::HostPort,
                    required: false,
                    default_value: None,
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "upstream_port".to_string(),
                    label: "Upstream port".to_string(),
                    description: "TCP port of the upstream relay".to_string(),
                    field_type: PluginFieldType::Integer,
                    required: false,
                    default_value: Some("443".to_string()),
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "obfs_key".to_string(),
                    label: "Shared obfuscation key".to_string(),
                    description: "Optional Keystore secret overriding key_byte".to_string(),
                    field_type: PluginFieldType::SecretRef,
                    required: false,
                    default_value: None,
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "packet_pad_bytes".to_string(),
                    label: "Packet padding bytes (0-64)".to_string(),
                    description: "Extra random bytes appended to framed packets".to_string(),
                    field_type: PluginFieldType::Integer,
                    required: false,
                    default_value: Some("0".to_string()),
                    enum_options: Vec::new(),
                },
            ],
            network_scope: PluginNetworkScope {
                allowed_hosts: vec!["*".to_string()],
                allowed_ports: Vec::new(),
                allow_ipv6: false,
            },
            limits: PluginResourceLimits::default(),
            min_core_version: Some("1.6.2".to_string()),
            wasm_sha256_hex: String::new(),
        }
    }

    fn init(&mut self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        self.base = Self::resolve_config(
            &ResolvedXorConfig::default(),
            &payload.config_json,
            payload.secret("obfs_key"),
        );
        Host::log(1, "xor-obfs plugin initialized");
        Ok(())
    }

    fn open_stream(&mut self, _meta: &StreamMeta) -> Result<u32, PluginError> {
        let id = self.alloc_id();
        self.streams.insert(id, StreamState { key: self.base.key });
        Ok(id)
    }

    fn stream_outbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let key = self
            .streams
            .get(&handle)
            .map(|s| s.key)
            .unwrap_or(self.base.key);
        Ok(data.iter().map(|b| b ^ key).collect())
    }

    fn stream_inbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let key = self
            .streams
            .get(&handle)
            .map(|s| s.key)
            .unwrap_or(self.base.key);
        Ok(data.iter().map(|b| b ^ key).collect())
    }

    fn stream_close(&mut self, handle: u32) {
        self.streams.remove(&handle);
    }

    fn filter_packet_outbound(
        &mut self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if data.is_empty() {
            return Ok(PacketAction::PassThrough);
        }
        let pad_len = self.base.packet_pad_bytes.min(64);
        let mut out = Vec::with_capacity(2 + data.len() + pad_len);
        out.push(self.base.key);
        out.push(pad_len as u8);
        for b in data {
            out.push(b ^ self.base.key);
        }
        if pad_len > 0 {
            let pad = Host::random_bytes(pad_len).unwrap_or_else(|_| vec![0u8; pad_len]);
            out.extend_from_slice(&pad);
        }
        Ok(PacketAction::Modified(out))
    }

    fn filter_packet_inbound(
        &mut self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if data.len() < 2 {
            return Ok(PacketAction::PassThrough);
        }
        let key = data[0];
        let pad_len = usize::from(data[1]);
        if data.len() < 2 + pad_len {
            return Ok(PacketAction::Drop);
        }
        let payload_end = data.len() - pad_len;
        let decoded: Vec<u8> = data[2..payload_end].iter().map(|b| b ^ key).collect();
        Ok(PacketAction::Modified(decoded))
    }

    fn transport_dial(&mut self, req: &TransportDialRequest) -> Result<u32, PluginError> {
        let cfg = Self::resolve_config(&self.base, &req.config_json, req.secret("obfs_key"));
        let host = if cfg.upstream_host.is_empty() {
            req.target_host.as_str()
        } else {
            cfg.upstream_host.as_str()
        };
        let port = if cfg.upstream_host.is_empty() {
            req.target_port
        } else {
            cfg.upstream_port
        };
        let sock = Host::tcp_connect(host, port, req.timeout_ms)?;
        let id = self.alloc_id();
        self.transports
            .insert(id, TransportState { sock, key: cfg.key });
        Ok(id)
    }

    fn transport_send(&mut self, handle: u32, data: &[u8]) -> Result<usize, PluginError> {
        let state = self
            .transports
            .get(&handle)
            .ok_or_else(|| PluginError::NotFound(format!("transport {handle}")))?;
        let encoded: Vec<u8> = data.iter().map(|b| b ^ state.key).collect();
        state.sock.write(&encoded)
    }

    fn transport_recv(&mut self, handle: u32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let state = self
            .transports
            .get(&handle)
            .ok_or_else(|| PluginError::NotFound(format!("transport {handle}")))?;
        let raw = state.sock.read(max_len)?;
        Ok(raw.iter().map(|b| b ^ state.key).collect())
    }

    fn transport_close(&mut self, handle: u32) {
        self.transports.remove(&handle);
    }

    fn probe_transport(
        &mut self,
        req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        let cfg = Self::resolve_config(
            &self.base,
            &req.config_json,
            req.secrets.get("obfs_key").map(|s| s.expose()),
        );
        if cfg.upstream_host.is_empty() {
            return Ok(PluginProbeResponse {
                ok: false,
                tcp: true,
                ipv4: true,
                error: Some("upstream_host is empty".to_string()),
                ..PluginProbeResponse::default()
            });
        }
        let started_ms = Host::now_ms();
        let sock = Host::tcp_connect(&cfg.upstream_host, cfg.upstream_port, req.timeout_ms)?;
        let rtt_ms = u32::try_from(Host::now_ms().saturating_sub(started_ms)).unwrap_or(u32::MAX);
        drop(sock);
        Ok(PluginProbeResponse {
            ok: true,
            rtt_ms: Some(rtt_ms),
            tcp: true,
            udp: false,
            ipv4: true,
            ipv6: false,
            encrypted: false,
            remote_dns: false,
            detail: Some(format!(
                "connected {}:{}",
                cfg.upstream_host, cfg.upstream_port
            )),
            error: None,
        })
    }

    fn run_diagnostic(
        &mut self,
        _req: &PluginDiagRequest,
    ) -> Result<PluginDiagResponse, PluginError> {
        let sample = b"bootfi-xor-selftest";
        let encoded: Vec<u8> = sample.iter().map(|b| b ^ self.base.key).collect();
        let decoded: Vec<u8> = encoded.iter().map(|b| b ^ self.base.key).collect();
        Ok(PluginDiagResponse {
            checks: vec![PluginDiagCheckResult {
                id: "xor_roundtrip".to_string(),
                label: "XOR obfuscation roundtrip".to_string(),
                ok: decoded == sample,
                rtt_ms: Some(0),
                detail: Some(format!("key=0x{:02x}", self.base.key)),
            }],
        })
    }
}

export_bootfi_plugin!(XorObfsPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use bootfi_plugin_sdk::{BootfiPlugin, NativePluginAdapter, PluginSecretValue};

    #[test]
    fn xor_stream_and_packet_roundtrip_via_native_adapter() {
        let adapter = NativePluginAdapter::new(XorObfsPlugin::default());
        let mut secrets = BTreeMap::new();
        secrets.insert("obfs_key".to_string(), PluginSecretValue::new("secret42"));
        let init_res = adapter.init(&PluginInitPayload {
            plugin_id: adapter.manifest().id.clone(),
            config_json: r#"{"packet_pad_bytes":8}"#.to_string(),
            secrets,
        });
        assert!(init_res.is_ok());

        let mut stream = match adapter.open_stream(&StreamMeta::default()) {
            Ok(s) => s,
            Err(e) => panic!("open_stream failed: {e}"),
        };
        let encoded = match stream.transform_outbound(b"hello bootfi") {
            Ok(v) => v,
            Err(e) => panic!("outbound failed: {e}"),
        };
        assert_ne!(encoded, b"hello bootfi");
        let decoded = match stream.transform_inbound(&encoded) {
            Ok(v) => v,
            Err(e) => panic!("inbound failed: {e}"),
        };
        assert_eq!(decoded, b"hello bootfi");

        let pkt_out = match adapter.filter_packet_outbound(&PacketMeta::default(), b"payload") {
            Ok(PacketAction::Modified(v)) => v,
            other => panic!("unexpected packet action: {other:?}"),
        };
        assert_eq!(pkt_out.len(), 2 + 7 + 8);
        let pkt_in = match adapter.filter_packet_inbound(&PacketMeta::default(), &pkt_out) {
            Ok(PacketAction::Modified(v)) => v,
            other => panic!("unexpected inbound packet action: {other:?}"),
        };
        assert_eq!(pkt_in, b"payload");
    }
}
