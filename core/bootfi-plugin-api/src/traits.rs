use crate::error::PluginError;
use crate::hooks::{
    PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse, PluginDiagRequest,
    PluginDiagResponse, PluginDnsFilterRequest, PluginDnsFilterResponse, PluginDnsResolveRequest,
    PluginDnsResolveResponse, PluginEventNotice, PluginInitPayload, PluginPolicyRequest,
    PluginPolicyResponse, PluginProbeRequest, PluginProbeResponse, PluginStrategyRequest,
    PluginStrategyResponse, PluginSubscriptionParseRequest, PluginSubscriptionParseResponse,
    StreamMeta, TransportDialRequest,
};
use crate::manifest::PluginManifest;

/// Host services exposed uniformly to both native Rust plugins and WASM plugins (via hostcalls).
pub trait PluginHostServices: Send + Sync {
    fn log(&self, level: i32, msg: &str) {
        let _ = (level, msg);
    }

    fn now_ms(&self) -> u64 {
        0
    }

    fn sleep_ms(&self, ms: u32) -> Result<(), PluginError> {
        let _ = ms;
        Ok(())
    }

    fn random_bytes(&self, len: usize) -> Result<Vec<u8>, PluginError> {
        let _ = len;
        Err(PluginError::CapabilityDenied("crypto_random".to_string()))
    }

    fn kv_get(&self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        let _ = key;
        Err(PluginError::CapabilityDenied("kv_state".to_string()))
    }

    fn kv_set(&self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        let _ = (key, value);
        Err(PluginError::CapabilityDenied("kv_state".to_string()))
    }

    fn kv_del(&self, key: &str) -> Result<(), PluginError> {
        let _ = key;
        Err(PluginError::CapabilityDenied("kv_state".to_string()))
    }

    fn dns_resolve(&self, host: &str, allow_ipv6: bool) -> Result<Vec<String>, PluginError> {
        let _ = (host, allow_ipv6);
        Err(PluginError::CapabilityDenied("dns_resolve".to_string()))
    }

    fn tcp_connect(&self, host: &str, port: u16, timeout_ms: u32) -> Result<i32, PluginError> {
        let _ = (host, port, timeout_ms);
        Err(PluginError::CapabilityDenied("net_tcp".to_string()))
    }

    fn tls_connect(&self, tcp_handle: i32, sni: &str, timeout_ms: u32) -> Result<i32, PluginError> {
        let _ = (tcp_handle, sni, timeout_ms);
        Err(PluginError::CapabilityDenied("net_tls".to_string()))
    }

    fn tcp_read(&self, handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let _ = (handle, max_len);
        Err(PluginError::CapabilityDenied("net_tcp".to_string()))
    }

    fn tcp_write(&self, handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        let _ = (handle, data);
        Err(PluginError::CapabilityDenied("net_tcp".to_string()))
    }

    fn tcp_close(&self, handle: i32) {
        let _ = handle;
    }

    fn udp_open(&self, host: &str, port: u16) -> Result<i32, PluginError> {
        let _ = (host, port);
        Err(PluginError::CapabilityDenied("net_udp".to_string()))
    }

    fn udp_send(&self, handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        let _ = (handle, data);
        Err(PluginError::CapabilityDenied("net_udp".to_string()))
    }

    fn udp_recv(&self, handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let _ = (handle, max_len);
        Err(PluginError::CapabilityDenied("net_udp".to_string()))
    }

    fn udp_close(&self, handle: i32) {
        let _ = handle;
    }
}

/// Stateful per-flow stream transformer handle.
pub trait PluginStreamInstance: Send {
    fn transform_outbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError>;
    fn transform_inbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError>;
    fn close(&mut self) {}
}

/// Blocking bidirectional TCP transport connection provided by a plugin.
/// The host drives this asynchronously via epoll readiness when a readiness token is exposed.
pub trait PluginTransportStream: Send {
    fn send(&mut self, data: &[u8]) -> Result<usize, PluginError>;
    fn recv(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError>;
    fn close(&mut self) {}
    fn readiness_token(&self) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        None
    }
}

/// Blocking UDP datagram transport socket provided by a plugin.
pub trait PluginTransportDatagram: Send {
    fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError>;
    fn recv_dgram(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError>;
    fn close(&mut self) {}
    fn readiness_token(&self) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        None
    }
}

/// Unified Rust plugin interface implemented by both compile-time native plugins and the
/// host-side `wasmi` runtime wrapper (`WasmPluginRuntime`).
pub trait BootfiPlugin: Send + Sync {
    fn manifest(&self) -> &PluginManifest;

    fn init(&self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        let _ = payload;
        Ok(())
    }

    fn open_stream(&self, meta: &StreamMeta) -> Result<Box<dyn PluginStreamInstance>, PluginError> {
        let _ = meta;
        Err(PluginError::Unsupported("stream_transform".to_string()))
    }

    fn filter_packet_outbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        let _ = (meta, data);
        Ok(PacketAction::PassThrough)
    }

    fn filter_packet_inbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        let _ = (meta, data);
        Ok(PacketAction::PassThrough)
    }

    fn dial_tcp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportStream>, PluginError> {
        let _ = req;
        Err(PluginError::Unsupported("transport_tcp".to_string()))
    }

    fn dial_udp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportDatagram>, PluginError> {
        let _ = req;
        Err(PluginError::Unsupported("transport_udp".to_string()))
    }

    fn probe_transport(
        &self,
        req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        let _ = req;
        Err(PluginError::Unsupported("probe_transport".to_string()))
    }

    fn recommend_strategy(
        &self,
        req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        let _ = req;
        Ok(PluginStrategyResponse::default())
    }

    fn evaluate_policy(
        &self,
        req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        let _ = req;
        Ok(PluginPolicyResponse::Pass)
    }

    fn resolve_dns(
        &self,
        req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        let _ = req;
        Ok(PluginDnsResolveResponse::Pass)
    }

    fn filter_dns_response(
        &self,
        req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        let _ = req;
        Ok(PluginDnsFilterResponse::Pass)
    }

    fn run_diagnostic(&self, req: &PluginDiagRequest) -> Result<PluginDiagResponse, PluginError> {
        let _ = req;
        Ok(PluginDiagResponse::default())
    }

    fn advise_autotune(
        &self,
        req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        let _ = req;
        Ok(PluginAutoTuneResponse::default())
    }

    fn parse_subscription(
        &self,
        req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        let _ = req;
        Ok(PluginSubscriptionParseResponse::default())
    }

    fn observe_event(&self, event: &PluginEventNotice) {
        let _ = event;
    }
}
