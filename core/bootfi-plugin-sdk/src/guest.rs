use bootfi_plugin_api::{
    PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse, PluginDiagRequest,
    PluginDiagResponse, PluginDnsFilterRequest, PluginDnsFilterResponse, PluginDnsResolveRequest,
    PluginDnsResolveResponse, PluginError, PluginEventNotice, PluginInitPayload, PluginManifest,
    PluginPolicyRequest, PluginPolicyResponse, PluginProbeRequest, PluginProbeResponse,
    PluginStrategyRequest, PluginStrategyResponse, PluginSubscriptionParseRequest,
    PluginSubscriptionParseResponse, StreamMeta, TransportDialRequest,
};

/// Ergonomic Rust trait for authoring portable BootFI plugins.
///
/// The same implementation can be:
/// - compiled to `wasm32-unknown-unknown` using `export_bootfi_plugin!(MyPlugin)`, OR
/// - registered natively inside BootFI via `NativePluginAdapter::new(MyPlugin::default())`.
///
/// Implement only the hooks declared in `manifest().hooks`; all other methods have safe no-op
/// or `Unsupported` defaults.
///
/// For `transport_recv` / `transport_recv_dgram`, return `Ok(Vec::new())` when no bytes are
/// immediately available (or `Err(PluginError::Io(...))` on EOF/fatal error) so full-duplex
/// host bridge loops can interleave sends and receives without deadlocking.
pub trait GuestPlugin: Default + Send + Sync + 'static {
    fn manifest(&self) -> PluginManifest;

    fn init(&mut self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        let _ = payload;
        Ok(())
    }

    fn open_stream(&mut self, meta: &StreamMeta) -> Result<u32, PluginError> {
        let _ = meta;
        Err(PluginError::Unsupported("stream_transform".to_string()))
    }

    fn stream_outbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let _ = handle;
        Ok(data.to_vec())
    }

    fn stream_inbound(&mut self, handle: u32, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let _ = handle;
        Ok(data.to_vec())
    }

    fn stream_close(&mut self, handle: u32) {
        let _ = handle;
    }

    fn filter_packet_outbound(
        &mut self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        let _ = (meta, data);
        Ok(PacketAction::PassThrough)
    }

    fn filter_packet_inbound(
        &mut self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        let _ = (meta, data);
        Ok(PacketAction::PassThrough)
    }

    fn transport_dial(&mut self, req: &TransportDialRequest) -> Result<u32, PluginError> {
        let _ = req;
        Err(PluginError::Unsupported("transport".to_string()))
    }

    fn transport_send(&mut self, handle: u32, data: &[u8]) -> Result<usize, PluginError> {
        let _ = (handle, data);
        Err(PluginError::Unsupported("transport_tcp".to_string()))
    }

    fn transport_recv(&mut self, handle: u32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let _ = (handle, max_len);
        Err(PluginError::Unsupported("transport_tcp".to_string()))
    }

    fn transport_send_dgram(&mut self, handle: u32, data: &[u8]) -> Result<usize, PluginError> {
        let _ = (handle, data);
        Err(PluginError::Unsupported("transport_udp".to_string()))
    }

    fn transport_recv_dgram(
        &mut self,
        handle: u32,
        max_len: usize,
    ) -> Result<Vec<u8>, PluginError> {
        let _ = (handle, max_len);
        Err(PluginError::Unsupported("transport_udp".to_string()))
    }

    fn transport_close(&mut self, handle: u32) {
        let _ = handle;
    }

    fn probe_transport(
        &mut self,
        req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        let _ = req;
        Err(PluginError::Unsupported("probe_transport".to_string()))
    }

    fn recommend_strategy(
        &mut self,
        req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        let _ = req;
        Ok(PluginStrategyResponse::default())
    }

    fn evaluate_policy(
        &mut self,
        req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        let _ = req;
        Ok(PluginPolicyResponse::Pass)
    }

    fn resolve_dns(
        &mut self,
        req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        let _ = req;
        Ok(PluginDnsResolveResponse::Pass)
    }

    fn filter_dns_response(
        &mut self,
        req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        let _ = req;
        Ok(PluginDnsFilterResponse::Pass)
    }

    fn run_diagnostic(
        &mut self,
        req: &PluginDiagRequest,
    ) -> Result<PluginDiagResponse, PluginError> {
        let _ = req;
        Ok(PluginDiagResponse::default())
    }

    fn advise_autotune(
        &mut self,
        req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        let _ = req;
        Ok(PluginAutoTuneResponse::default())
    }

    fn parse_subscription(
        &mut self,
        req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        let _ = req;
        Ok(PluginSubscriptionParseResponse::default())
    }

    fn observe_event(&mut self, event: &PluginEventNotice) {
        let _ = event;
    }
}
