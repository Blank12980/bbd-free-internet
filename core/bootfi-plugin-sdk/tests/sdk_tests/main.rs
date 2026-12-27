mod adapter_tests;
mod guest_tests;

use bootfi_plugin_api::{
    pack_ptr_len, BootfiPlugin, PacketAction, PacketMeta, PluginAutoTuneRequest,
    PluginAutoTuneResponse, PluginCapability, PluginDiagCheckResult, PluginDiagRequest,
    PluginDiagResponse, PluginDnsFilterRequest, PluginDnsFilterResponse, PluginDnsResolveRequest,
    PluginDnsResolveResponse, PluginError, PluginEventNotice, PluginHookKind, PluginHostServices,
    PluginInitPayload, PluginManifest, PluginPolicyRequest, PluginPolicyResponse,
    PluginProbeRequest, PluginProbeResponse, PluginStrategyRequest, PluginStrategyResponse,
    PluginSubscriptionParseRequest, PluginSubscriptionParseResponse, StreamMeta,
    TransportDialRequest, OP_AUTOTUNE_ADVISE, OP_DIAGNOSTIC_PROBE, OP_DNS_FILTER_RESPONSE,
    OP_DNS_RESOLVE, OP_EVENT_OBSERVE, OP_POLICY_EVALUATE, OP_STRATEGY_RECOMMEND,
    OP_SUBSCRIPTION_PARSE, OP_TRANSPORT_PROBE, PLUGIN_ABI_VERSION, PLUGIN_BUNDLE_FORMAT, RC_DROP,
    RC_ERR, RC_PASSTHROUGH, RC_UNSUPPORTED,
};
use bootfi_plugin_sdk::macros::{
    abi_alloc, abi_dealloc, borrow_guest_bytes, dispatch_invoke, handle_init, handle_packet,
    handle_stream_open, handle_transport_dial, leak_bytes_packed,
};
use bootfi_plugin_sdk::{with_native_host, GuestPlugin, Host, NativePluginAdapter};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub(crate) fn base_manifest(
    caps: Vec<PluginCapability>,
    hooks: Vec<PluginHookKind>,
) -> PluginManifest {
    PluginManifest {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: PLUGIN_ABI_VERSION,
        id: "org.bootfi.sdk.test".to_string(),
        name: "SDK Test".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Test".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: None,
        capabilities: caps,
        hooks,
        config_schema: Vec::new(),
        network_scope: Default::default(),
        limits: Default::default(),
        min_core_version: None,
        wasm_sha256_hex: String::new(),
    }
}

#[derive(Default)]
pub(crate) struct MinimalGuest;
impl GuestPlugin for MinimalGuest {
    fn manifest(&self) -> PluginManifest {
        base_manifest(Vec::new(), Vec::new())
    }
}

#[derive(Default)]
pub(crate) struct FullMockHost {
    pub(crate) logs: Mutex<Vec<(i32, String)>>,
    pub(crate) kv: Mutex<BTreeMap<String, Vec<u8>>>,
    closed_tcp: Mutex<Vec<i32>>,
    closed_udp: Mutex<Vec<i32>>,
    tls_fail: Mutex<bool>,
    tls_same_handle: Mutex<bool>,
    tcp_zero_write: Mutex<bool>,
}

impl PluginHostServices for FullMockHost {
    fn log(&self, level: i32, msg: &str) {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, msg.to_string()));
    }
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
    fn sleep_ms(&self, _ms: u32) -> Result<(), PluginError> {
        Ok(())
    }
    fn random_bytes(&self, len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(vec![0x42; len])
    }
    fn kv_get(&self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        Ok(self
            .kv
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned())
    }
    fn kv_set(&self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        self.kv
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }
    fn kv_del(&self, key: &str) -> Result<(), PluginError> {
        self.kv
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        Ok(())
    }
    fn dns_resolve(&self, host: &str, allow_ipv6: bool) -> Result<Vec<String>, PluginError> {
        if allow_ipv6 {
            Ok(vec![format!("2001:db8::1:{host}")])
        } else {
            Ok(vec!["93.184.216.34".to_string()])
        }
    }
    fn tcp_connect(&self, _host: &str, _port: u16, _timeout_ms: u32) -> Result<i32, PluginError> {
        Ok(10)
    }
    fn tls_connect(
        &self,
        tcp_handle: i32,
        _sni: &str,
        _timeout_ms: u32,
    ) -> Result<i32, PluginError> {
        if *self.tls_fail.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(PluginError::Io("tls failed".to_string()));
        }
        if *self
            .tls_same_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            Ok(tcp_handle)
        } else {
            Ok(tcp_handle + 100)
        }
    }
    fn tcp_read(&self, handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(format!("h={handle},max={max_len}").into_bytes())
    }
    fn tcp_write(&self, _handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        if *self
            .tcp_zero_write
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Ok(0);
        }
        Ok(data.len().min(3))
    }
    fn tcp_close(&self, handle: i32) {
        self.closed_tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(handle);
    }
    fn udp_open(&self, _host: &str, _port: u16) -> Result<i32, PluginError> {
        Ok(20)
    }
    fn udp_send(&self, _handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        Ok(data.len())
    }
    fn udp_recv(&self, handle: i32, _max_len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(vec![handle as u8, 0xaa])
    }
    fn udp_close(&self, handle: i32) {
        self.closed_udp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(handle);
    }
}

#[derive(Default)]
pub(crate) struct FullGuest {
    initialized: bool,
    events: Vec<String>,
    streams_closed: usize,
    transports_closed: usize,
    drop_packet: bool,
    fail_init: bool,
    fail_hook: bool,
}

impl GuestPlugin for FullGuest {
    fn manifest(&self) -> PluginManifest {
        base_manifest(
            vec![
                PluginCapability::TransportTcp,
                PluginCapability::TransportUdp,
                PluginCapability::StreamTransform,
                PluginCapability::PacketFilter,
                PluginCapability::StrategyProvider,
                PluginCapability::PolicyHook,
                PluginCapability::DnsHook,
                PluginCapability::DiagnosticProbe,
                PluginCapability::AutoTuneAdvisor,
                PluginCapability::SubscriptionParser,
                PluginCapability::EventObserver,
            ],
            vec![
                PluginHookKind::TransportTcp,
                PluginHookKind::TransportUdp,
                PluginHookKind::StreamTransform,
                PluginHookKind::PacketFilter,
                PluginHookKind::StrategyProvider,
                PluginHookKind::PolicyHook,
                PluginHookKind::DnsHook,
                PluginHookKind::DiagnosticProbe,
                PluginHookKind::AutoTuneAdvisor,
                PluginHookKind::SubscriptionParser,
                PluginHookKind::EventObserver,
            ],
        )
    }

    fn init(&mut self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        if self.fail_init || payload.config_json == "fail" {
            return Err(PluginError::Config("bad init".to_string()));
        }
        self.initialized = true;
        Host::log(2, &format!("init:{}", payload.plugin_id));
        Ok(())
    }

    fn open_stream(&mut self, meta: &StreamMeta) -> Result<u32, PluginError> {
        if meta.dst_port == 0 {
            return Err(PluginError::Unsupported("port 0".to_string()));
        }
        Ok(7)
    }
    fn stream_outbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        assert_eq!(handle, 7);
        Ok(data.iter().map(|b| b ^ 0x11).collect())
    }
    fn stream_inbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        assert_eq!(handle, 7);
        Ok(data.iter().map(|b| b ^ 0x11).collect())
    }
    fn stream_close(&mut self, _handle: u32) {
        self.streams_closed += 1;
    }

    fn filter_packet_outbound(
        &mut self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if self.fail_hook {
            return Err(PluginError::Protocol("boom".to_string()));
        }
        if self.drop_packet {
            return Ok(PacketAction::Drop);
        }
        Ok(PacketAction::Modified(
            data.iter().map(|b| b ^ 0x22).collect(),
        ))
    }

    fn filter_packet_inbound(
        &mut self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if self.drop_packet {
            return Ok(PacketAction::Drop);
        }
        Ok(PacketAction::Modified(
            data.iter().map(|b| b ^ 0x22).collect(),
        ))
    }

    fn transport_dial(&mut self, req: &TransportDialRequest) -> Result<u32, PluginError> {
        if req.target_port == 0 {
            return Err(PluginError::Unsupported("zero port".to_string()));
        }
        Ok(9)
    }
    fn transport_send(&mut self, _handle: u32, data: &[u8]) -> Result<usize, PluginError> {
        Ok(data.len())
    }
    fn transport_recv(&mut self, _handle: u32, _max_len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(b"tcp-reply".to_vec())
    }
    fn transport_send_dgram(&mut self, _handle: u32, data: &[u8]) -> Result<usize, PluginError> {
        Ok(data.len())
    }
    fn transport_recv_dgram(
        &mut self,
        _handle: u32,
        _max_len: usize,
    ) -> Result<Vec<u8>, PluginError> {
        Ok(b"udp-reply".to_vec())
    }
    fn transport_close(&mut self, _handle: u32) {
        self.transports_closed += 1;
    }

    fn probe_transport(
        &mut self,
        _req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        if self.fail_hook {
            return Err(PluginError::Unsupported("no probe".to_string()));
        }
        Ok(PluginProbeResponse {
            ok: true,
            rtt_ms: Some(12),
            tcp: true,
            udp: true,
            ipv4: true,
            ..Default::default()
        })
    }

    fn recommend_strategy(
        &mut self,
        _req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        Ok(PluginStrategyResponse {
            strategy_ir_hex: Some("v1:1000".to_string()),
            ..Default::default()
        })
    }

    fn evaluate_policy(
        &mut self,
        _req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        Ok(PluginPolicyResponse::PreferNode {
            node_id: "n1".to_string(),
            reason: Some("fast".to_string()),
        })
    }

    fn resolve_dns(
        &mut self,
        _req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        Ok(PluginDnsResolveResponse::BlockNxdomain)
    }

    fn filter_dns_response(
        &mut self,
        _req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        Ok(PluginDnsFilterResponse::BlockNxdomain)
    }

    fn run_diagnostic(
        &mut self,
        _req: &PluginDiagRequest,
    ) -> Result<PluginDiagResponse, PluginError> {
        Ok(PluginDiagResponse {
            checks: vec![PluginDiagCheckResult {
                id: "c1".to_string(),
                label: "Check".to_string(),
                ok: true,
                rtt_ms: Some(5),
                detail: None,
            }],
        })
    }

    fn advise_autotune(
        &mut self,
        _req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        Ok(PluginAutoTuneResponse {
            preferred_node_id: Some("n2".to_string()),
            ..Default::default()
        })
    }

    fn parse_subscription(
        &mut self,
        _req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        Ok(PluginSubscriptionParseResponse {
            uris: vec!["socks5://1.2.3.4:1080".to_string()],
            ..Default::default()
        })
    }

    fn observe_event(&mut self, event: &PluginEventNotice) {
        self.events.push(event.event_kind.clone());
    }
}
