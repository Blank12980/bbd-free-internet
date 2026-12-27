use crate::guest::GuestPlugin;
use bootfi_plugin_api::{
    BootfiPlugin, PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse,
    PluginCapability, PluginDiagRequest, PluginDiagResponse, PluginDnsFilterRequest,
    PluginDnsFilterResponse, PluginDnsResolveRequest, PluginDnsResolveResponse, PluginError,
    PluginEventNotice, PluginHookKind, PluginHostServices, PluginInitPayload, PluginManifest,
    PluginPolicyRequest, PluginPolicyResponse, PluginProbeRequest, PluginProbeResponse,
    PluginStrategyRequest, PluginStrategyResponse, PluginStreamInstance,
    PluginSubscriptionParseRequest, PluginSubscriptionParseResponse, PluginTransportDatagram,
    PluginTransportStream, StreamMeta, TransportDialRequest,
};
use std::sync::{Arc, Mutex};

/// Adapts any [`GuestPlugin`] implementation into a compile-time native [`BootfiPlugin`]
/// so the exact same Rust plugin crate works both natively and as a portable `.wasm` bundle.
pub struct NativePluginAdapter<T: GuestPlugin> {
    manifest: PluginManifest,
    inner: Arc<Mutex<T>>,
    init_payload: Mutex<Option<PluginInitPayload>>,
    host: Option<Arc<dyn PluginHostServices>>,
}

impl<T: GuestPlugin> NativePluginAdapter<T> {
    pub fn new(plugin: T) -> Self {
        let manifest = plugin.manifest();
        Self {
            manifest,
            inner: Arc::new(Mutex::new(plugin)),
            init_payload: Mutex::new(None),
            host: None,
        }
    }

    pub fn with_host(plugin: T, host: Arc<dyn PluginHostServices>) -> Self {
        let manifest = plugin.manifest();
        Self {
            manifest,
            inner: Arc::new(Mutex::new(plugin)),
            init_payload: Mutex::new(None),
            host: Some(host),
        }
    }

    fn run<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let call = || {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard)
        };
        if let Some(ref host) = self.host {
            return crate::host::with_native_host(Arc::clone(host), call);
        }
        call()
    }

    fn instantiate_fresh(&self) -> Result<T, PluginError> {
        let init_snap = self
            .init_payload
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let build = || {
            let mut inst = T::default();
            if let Some(ref payload) = init_snap {
                inst.init(payload)?;
            }
            Ok(inst)
        };
        if let Some(ref host) = self.host {
            return crate::host::with_native_host(Arc::clone(host), build);
        }
        build()
    }
}

struct NativeStreamHandle<T: GuestPlugin> {
    plugin: T,
    host: Option<Arc<dyn PluginHostServices>>,
    handle: u32,
    closed: bool,
}

impl<T: GuestPlugin> NativeStreamHandle<T> {
    fn run<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        let plugin = &mut self.plugin;
        if let Some(ref host) = self.host {
            return crate::host::with_native_host(Arc::clone(host), || f(plugin));
        }
        f(plugin)
    }

    fn do_close(&mut self) {
        if !self.closed {
            self.closed = true;
            let h = self.handle;
            self.run(|p| p.stream_close(h));
        }
    }
}

impl<T: GuestPlugin> PluginStreamInstance for NativeStreamHandle<T> {
    fn transform_outbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let h = self.handle;
        self.run(|p| p.stream_outbound(h, data))
    }

    fn transform_inbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let h = self.handle;
        self.run(|p| p.stream_inbound(h, data))
    }

    fn close(&mut self) {
        self.do_close();
    }
}

impl<T: GuestPlugin> Drop for NativeStreamHandle<T> {
    fn drop(&mut self) {
        self.do_close();
    }
}

struct NativeTransportHandle<T: GuestPlugin> {
    plugin: T,
    host: Option<Arc<dyn PluginHostServices>>,
    handle: u32,
    closed: bool,
}

impl<T: GuestPlugin> NativeTransportHandle<T> {
    fn run<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        let plugin = &mut self.plugin;
        if let Some(ref host) = self.host {
            return crate::host::with_native_host(Arc::clone(host), || f(plugin));
        }
        f(plugin)
    }

    fn do_close(&mut self) {
        if !self.closed {
            self.closed = true;
            let h = self.handle;
            self.run(|p| p.transport_close(h));
        }
    }
}

impl<T: GuestPlugin> PluginTransportStream for NativeTransportHandle<T> {
    fn send(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        let h = self.handle;
        self.run(|p| p.transport_send(h, data))
    }

    fn recv(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let h = self.handle;
        self.run(|p| p.transport_recv(h, max_len))
    }

    fn close(&mut self) {
        self.do_close();
    }
}

impl<T: GuestPlugin> PluginTransportDatagram for NativeTransportHandle<T> {
    fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        let h = self.handle;
        self.run(|p| p.transport_send_dgram(h, data))
    }

    fn recv_dgram(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let h = self.handle;
        self.run(|p| p.transport_recv_dgram(h, max_len))
    }

    fn close(&mut self) {
        self.do_close();
    }
}

impl<T: GuestPlugin> Drop for NativeTransportHandle<T> {
    fn drop(&mut self) {
        self.do_close();
    }
}

impl<T: GuestPlugin> BootfiPlugin for NativePluginAdapter<T> {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn init(&self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        self.run(|p| p.init(payload))?;
        *self.init_payload.lock().unwrap_or_else(|e| e.into_inner()) = Some(payload.clone());
        Ok(())
    }

    fn open_stream(&self, meta: &StreamMeta) -> Result<Box<dyn PluginStreamInstance>, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::StreamTransform) {
            return Err(PluginError::CapabilityDenied(
                "plugin does not declare stream_transform hook".to_string(),
            ));
        }
        let mut plugin = self.instantiate_fresh()?;
        let handle = if let Some(ref host) = self.host {
            crate::host::with_native_host(Arc::clone(host), || plugin.open_stream(meta))?
        } else {
            plugin.open_stream(meta)?
        };
        Ok(Box::new(NativeStreamHandle {
            plugin,
            host: self.host.clone(),
            handle,
            closed: false,
        }))
    }

    fn filter_packet_outbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::PacketFilter) {
            return Ok(PacketAction::PassThrough);
        }
        self.run(|p| p.filter_packet_outbound(meta, data))
    }

    fn filter_packet_inbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::PacketFilter) {
            return Ok(PacketAction::PassThrough);
        }
        self.run(|p| p.filter_packet_inbound(meta, data))
    }

    fn dial_tcp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportStream>, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::TransportTcp)
            || !self.manifest.has_capability(PluginCapability::TransportTcp)
        {
            return Err(PluginError::CapabilityDenied(
                "plugin does not declare transport_tcp capability/hook".to_string(),
            ));
        }
        let mut plugin = self.instantiate_fresh()?;
        let handle = if let Some(ref host) = self.host {
            crate::host::with_native_host(Arc::clone(host), || plugin.transport_dial(req))?
        } else {
            plugin.transport_dial(req)?
        };
        Ok(Box::new(NativeTransportHandle {
            plugin,
            host: self.host.clone(),
            handle,
            closed: false,
        }))
    }

    fn dial_udp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportDatagram>, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::TransportUdp)
            || !self.manifest.has_capability(PluginCapability::TransportUdp)
        {
            return Err(PluginError::CapabilityDenied(
                "plugin does not declare transport_udp capability/hook".to_string(),
            ));
        }
        let mut plugin = self.instantiate_fresh()?;
        let handle = if let Some(ref host) = self.host {
            crate::host::with_native_host(Arc::clone(host), || plugin.transport_dial(req))?
        } else {
            plugin.transport_dial(req)?
        };
        Ok(Box::new(NativeTransportHandle {
            plugin,
            host: self.host.clone(),
            handle,
            closed: false,
        }))
    }

    fn probe_transport(
        &self,
        req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        if !self.manifest.has_capability(PluginCapability::TransportTcp)
            && !self.manifest.has_capability(PluginCapability::TransportUdp)
            && !self
                .manifest
                .has_capability(PluginCapability::DiagnosticProbe)
        {
            return Err(PluginError::CapabilityDenied(
                "probe_transport requires transport or diagnostic_probe capability".to_string(),
            ));
        }
        self.run(|p| p.probe_transport(req))
    }

    fn recommend_strategy(
        &self,
        req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::StrategyProvider) {
            return Ok(PluginStrategyResponse::default());
        }
        self.run(|p| p.recommend_strategy(req))
    }

    fn evaluate_policy(
        &self,
        req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::PolicyHook) {
            return Ok(PluginPolicyResponse::Pass);
        }
        self.run(|p| p.evaluate_policy(req))
    }

    fn resolve_dns(
        &self,
        req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::DnsHook) {
            return Ok(PluginDnsResolveResponse::Pass);
        }
        self.run(|p| p.resolve_dns(req))
    }

    fn filter_dns_response(
        &self,
        req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::DnsHook) {
            return Ok(PluginDnsFilterResponse::Pass);
        }
        self.run(|p| p.filter_dns_response(req))
    }

    fn run_diagnostic(&self, req: &PluginDiagRequest) -> Result<PluginDiagResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::DiagnosticProbe) {
            return Ok(PluginDiagResponse::default());
        }
        self.run(|p| p.run_diagnostic(req))
    }

    fn advise_autotune(
        &self,
        req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::AutoTuneAdvisor) {
            return Ok(PluginAutoTuneResponse::default());
        }
        self.run(|p| p.advise_autotune(req))
    }

    fn parse_subscription(
        &self,
        req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        if !self.manifest.has_hook(PluginHookKind::SubscriptionParser) {
            return Ok(PluginSubscriptionParseResponse::default());
        }
        self.run(|p| p.parse_subscription(req))
    }

    fn observe_event(&self, event: &PluginEventNotice) {
        if !self.manifest.has_hook(PluginHookKind::EventObserver) {
            return;
        }
        self.run(|p| p.observe_event(event));
    }
}
