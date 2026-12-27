use super::host_state::{MAX_HOST_IO_BYTES, MAX_HOST_UDP_BYTES};
use super::runtime::{WasmInstance, WasmPluginRuntime};
use bootfi_plugin_api::{
    BootfiPlugin, PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse,
    PluginCapability, PluginDiagRequest, PluginDiagResponse, PluginDnsFilterRequest,
    PluginDnsFilterResponse, PluginDnsResolveRequest, PluginDnsResolveResponse, PluginError,
    PluginEventNotice, PluginInitPayload, PluginManifest, PluginPolicyRequest,
    PluginPolicyResponse, PluginProbeRequest, PluginProbeResponse, PluginStrategyRequest,
    PluginStrategyResponse, PluginStreamInstance, PluginSubscriptionParseRequest,
    PluginSubscriptionParseResponse, PluginTransportDatagram, PluginTransportStream, StreamMeta,
    TransportDialRequest, EXPORT_STREAM_CLOSE, EXPORT_STREAM_INBOUND, EXPORT_STREAM_OPEN,
    EXPORT_STREAM_OUTBOUND, EXPORT_TRANSPORT_CLOSE, EXPORT_TRANSPORT_DIAL, EXPORT_TRANSPORT_RECV,
    EXPORT_TRANSPORT_RECV_DGRAM, EXPORT_TRANSPORT_SEND, EXPORT_TRANSPORT_SEND_DGRAM,
    OP_AUTOTUNE_ADVISE, OP_DIAGNOSTIC_PROBE, OP_DNS_FILTER_RESPONSE, OP_DNS_RESOLVE,
    OP_EVENT_OBSERVE, OP_POLICY_EVALUATE, OP_STRATEGY_RECOMMEND, OP_SUBSCRIPTION_PARSE,
    OP_TRANSPORT_PROBE, RC_CAPABILITY_DENIED, RC_UNSUPPORTED, RC_WOULD_BLOCK,
};
use wasmi::TypedFunc;

pub(super) struct WasmStreamHandle {
    inst: WasmInstance,
    handle: i32,
}

impl PluginStreamInstance for WasmStreamHandle {
    fn transform_outbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        self.run_transform(EXPORT_STREAM_OUTBOUND, data)
    }

    fn transform_inbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        self.run_transform(EXPORT_STREAM_INBOUND, data)
    }

    fn close(&mut self) {
        if let Ok(close_fn) = self
            .inst
            .instance
            .get_typed_func::<i32, ()>(&self.inst.store, EXPORT_STREAM_CLOSE)
        {
            let _ = self.inst.reset_budget(Some(500));
            let _ = close_fn.call(&mut self.inst.store, self.handle);
        }
    }
}

impl WasmStreamHandle {
    fn run_transform(&mut self, export: &str, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        let func: TypedFunc<(i32, i32, i32), i64> = self
            .inst
            .instance
            .get_typed_func(&self.inst.store, export)
            .map_err(|_| PluginError::Unsupported(format!("missing export '{export}'")))?;
        self.inst.reset_budget(None)?;
        let (ptr, len) = self.inst.alloc_and_write(data)?;
        let packed = func
            .call(&mut self.inst.store, (self.handle, ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("{export} trapped: {e}")));
        self.inst.dealloc(ptr, len);
        self.inst.read_and_free_packed(packed?, MAX_HOST_UDP_BYTES)
    }
}

impl Drop for WasmStreamHandle {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct WasmTransportHandle {
    inst: WasmInstance,
    handle: i32,
    closed: bool,
}

impl WasmTransportHandle {
    fn do_close(&mut self) {
        if !self.closed {
            self.closed = true;
            if let Ok(close_fn) = self
                .inst
                .instance
                .get_typed_func::<i32, ()>(&self.inst.store, EXPORT_TRANSPORT_CLOSE)
            {
                let _ = self.inst.reset_budget(Some(500));
                let _ = close_fn.call(&mut self.inst.store, self.handle);
            }
        }
    }
}

impl PluginTransportStream for WasmTransportHandle {
    fn send(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        let func: TypedFunc<(i32, i32, i32), i32> = self
            .inst
            .instance
            .get_typed_func(&self.inst.store, EXPORT_TRANSPORT_SEND)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_send'".to_string())
            })?;
        self.inst.reset_budget(None)?;
        let (ptr, len) = self.inst.alloc_and_write(data)?;
        let rc = func
            .call(&mut self.inst.store, (self.handle, ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_send trapped: {e}")));
        self.inst.dealloc(ptr, len);
        let written = rc?;
        if written < 0 {
            Err(match written {
                RC_WOULD_BLOCK => PluginError::WouldBlock,
                RC_UNSUPPORTED => {
                    PluginError::Unsupported("bf_transport_send unsupported".to_string())
                }
                RC_CAPABILITY_DENIED => {
                    PluginError::CapabilityDenied("bf_transport_send denied".to_string())
                }
                _ => PluginError::Io(format!("bf_transport_send failed with code {written}")),
            })
        } else {
            Ok(written as usize)
        }
    }

    fn recv(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let func: TypedFunc<(i32, i32), i64> = self
            .inst
            .instance
            .get_typed_func(&self.inst.store, EXPORT_TRANSPORT_RECV)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_recv'".to_string())
            })?;
        self.inst.reset_budget(None)?;
        let capped = max_len.clamp(1, MAX_HOST_IO_BYTES) as i32;
        let packed = func
            .call(&mut self.inst.store, (self.handle, capped))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_recv trapped: {e}")))?;
        self.inst.read_and_free_packed(packed, MAX_HOST_IO_BYTES)
    }

    fn close(&mut self) {
        self.do_close();
    }

    fn readiness_token(&self) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        let concrete = std::sync::Arc::clone(&self.inst.store.data().readiness);
        Some(concrete)
    }
}

impl PluginTransportDatagram for WasmTransportHandle {
    fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        let func: TypedFunc<(i32, i32, i32), i32> = self
            .inst
            .instance
            .get_typed_func(&self.inst.store, EXPORT_TRANSPORT_SEND_DGRAM)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_send_dgram'".to_string())
            })?;
        self.inst.reset_budget(None)?;
        let (ptr, len) = self.inst.alloc_and_write(data)?;
        let rc = func
            .call(&mut self.inst.store, (self.handle, ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_send_dgram trapped: {e}")));
        self.inst.dealloc(ptr, len);
        let written = rc?;
        if written < 0 {
            Err(match written {
                RC_WOULD_BLOCK => PluginError::WouldBlock,
                RC_UNSUPPORTED => {
                    PluginError::Unsupported("bf_transport_send_dgram unsupported".to_string())
                }
                RC_CAPABILITY_DENIED => {
                    PluginError::CapabilityDenied("bf_transport_send_dgram denied".to_string())
                }
                _ => PluginError::Io(format!(
                    "bf_transport_send_dgram failed with code {written}"
                )),
            })
        } else {
            Ok(written as usize)
        }
    }

    fn recv_dgram(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let func: TypedFunc<(i32, i32), i64> = self
            .inst
            .instance
            .get_typed_func(&self.inst.store, EXPORT_TRANSPORT_RECV_DGRAM)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_recv_dgram'".to_string())
            })?;
        self.inst.reset_budget(None)?;
        let capped = max_len.clamp(1, MAX_HOST_UDP_BYTES) as i32;
        let packed = func
            .call(&mut self.inst.store, (self.handle, capped))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_recv_dgram trapped: {e}")))?;
        self.inst.read_and_free_packed(packed, MAX_HOST_UDP_BYTES)
    }

    fn close(&mut self) {
        self.do_close();
    }

    fn readiness_token(&self) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        let concrete = std::sync::Arc::clone(&self.inst.store.data().readiness);
        Some(concrete)
    }
}

impl Drop for WasmTransportHandle {
    fn drop(&mut self) {
        self.do_close();
    }
}

impl BootfiPlugin for WasmPluginRuntime {
    fn manifest(&self) -> &PluginManifest {
        &self.compiled.manifest
    }

    fn init(&self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        *self.init_payload.lock() = Some(payload.clone());
        let res = {
            let mut guard = self.dataplane_instance.lock();
            if let Some(inst) = guard.as_mut() {
                inst.call_init(payload)
            } else {
                let mut inst = self.compiled.instantiate_store(None)?;
                inst.call_init(payload)?;
                *guard = Some(inst);
                Ok(())
            }
        };
        // Drop control/observer instances so they lazily re-init with the new payload
        // without blocking on an in-flight control-plane call.
        *self.control_instance.lock() = None;
        *self.observer_instance.lock() = None;
        res
    }

    fn open_stream(&self, meta: &StreamMeta) -> Result<Box<dyn PluginStreamInstance>, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::StreamTransform)
        {
            return Err(PluginError::CapabilityDenied(
                "stream_transform".to_string(),
            ));
        }
        let mut inst = self.compiled.instantiate_store(None)?;
        if let Some(ref payload) = *self.init_payload.lock() {
            inst.call_init(payload)?;
        }
        let open_fn: TypedFunc<(i32, i32), i32> = inst
            .instance
            .get_typed_func(&inst.store, EXPORT_STREAM_OPEN)
            .map_err(|_| PluginError::Unsupported("missing export 'bf_stream_open'".to_string()))?;
        let raw = serde_json::to_vec(meta)
            .map_err(|e| PluginError::Protocol(format!("serialize stream meta: {e}")))?;
        inst.reset_budget(None)?;
        let (ptr, len) = inst.alloc_and_write(&raw)?;
        let handle = open_fn
            .call(&mut inst.store, (ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_stream_open trapped: {e}")));
        inst.dealloc(ptr, len);
        let h = handle?;
        if h < 0 {
            return Err(PluginError::Protocol(format!(
                "bf_stream_open returned code {h}"
            )));
        }
        Ok(Box::new(WasmStreamHandle { inst, handle: h }))
    }

    fn filter_packet_outbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::PacketFilter)
        {
            return Ok(PacketAction::PassThrough);
        }
        self.call_packet(true, meta, data)
    }

    fn filter_packet_inbound(
        &self,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::PacketFilter)
        {
            return Ok(PacketAction::PassThrough);
        }
        self.call_packet(false, meta, data)
    }

    fn dial_tcp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportStream>, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::TransportTcp)
        {
            return Err(PluginError::CapabilityDenied("transport_tcp".to_string()));
        }
        let mut inst = self.compiled.instantiate_store(Some(req.timeout_ms))?;
        if let Some(ref payload) = *self.init_payload.lock() {
            inst.call_init(payload)?;
        }
        let dial_fn: TypedFunc<(i32, i32), i32> = inst
            .instance
            .get_typed_func(&inst.store, EXPORT_TRANSPORT_DIAL)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_dial'".to_string())
            })?;
        let raw = serde_json::to_vec(req)
            .map_err(|e| PluginError::Protocol(format!("serialize dial request: {e}")))?;
        inst.reset_budget(Some(req.timeout_ms))?;
        let (ptr, len) = inst.alloc_and_write(&raw)?;
        let handle = dial_fn
            .call(&mut inst.store, (ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_dial trapped: {e}")));
        inst.dealloc(ptr, len);
        let h = handle?;
        if h < 0 {
            return Err(PluginError::Io(format!(
                "bf_transport_dial returned code {h}"
            )));
        }
        Ok(Box::new(WasmTransportHandle {
            inst,
            handle: h,
            closed: false,
        }))
    }

    fn dial_udp(
        &self,
        req: &TransportDialRequest,
    ) -> Result<Box<dyn PluginTransportDatagram>, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::TransportUdp)
        {
            return Err(PluginError::CapabilityDenied("transport_udp".to_string()));
        }
        let mut inst = self.compiled.instantiate_store(Some(req.timeout_ms))?;
        if let Some(ref payload) = *self.init_payload.lock() {
            inst.call_init(payload)?;
        }
        let dial_fn: TypedFunc<(i32, i32), i32> = inst
            .instance
            .get_typed_func(&inst.store, EXPORT_TRANSPORT_DIAL)
            .map_err(|_| {
                PluginError::Unsupported("missing export 'bf_transport_dial'".to_string())
            })?;
        let raw = serde_json::to_vec(req)
            .map_err(|e| PluginError::Protocol(format!("serialize dial udp request: {e}")))?;
        inst.reset_budget(Some(req.timeout_ms))?;
        let (ptr, len) = inst.alloc_and_write(&raw)?;
        let handle = dial_fn
            .call(&mut inst.store, (ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_transport_dial trapped: {e}")));
        inst.dealloc(ptr, len);
        let h = handle?;
        if h < 0 {
            return Err(PluginError::Io(format!(
                "bf_transport_dial udp returned code {h}"
            )));
        }
        Ok(Box::new(WasmTransportHandle {
            inst,
            handle: h,
            closed: false,
        }))
    }

    fn probe_transport(
        &self,
        req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        let m = &self.compiled.manifest;
        if !m.has_capability(PluginCapability::TransportTcp)
            && !m.has_capability(PluginCapability::TransportUdp)
            && !m.has_capability(PluginCapability::DiagnosticProbe)
        {
            return Err(PluginError::CapabilityDenied(
                "probe_transport requires transport or diagnostic_probe capability".to_string(),
            ));
        }
        self.invoke_json_in(
            &self.control_instance,
            OP_TRANSPORT_PROBE,
            req,
            Some(req.timeout_ms),
        )
    }

    fn recommend_strategy(
        &self,
        req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::StrategyProvider)
        {
            return Ok(PluginStrategyResponse::default());
        }
        self.invoke_json_in(&self.dataplane_instance, OP_STRATEGY_RECOMMEND, req, None)
    }

    fn evaluate_policy(
        &self,
        req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::PolicyHook)
        {
            return Ok(PluginPolicyResponse::Pass);
        }
        self.invoke_json_in(&self.dataplane_instance, OP_POLICY_EVALUATE, req, None)
    }

    fn resolve_dns(
        &self,
        req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::DnsHook)
        {
            return Ok(PluginDnsResolveResponse::Pass);
        }
        self.invoke_json_in(&self.dataplane_instance, OP_DNS_RESOLVE, req, None)
    }

    fn filter_dns_response(
        &self,
        req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::DnsHook)
        {
            return Ok(PluginDnsFilterResponse::Pass);
        }
        self.invoke_json_in(&self.dataplane_instance, OP_DNS_FILTER_RESPONSE, req, None)
    }

    fn run_diagnostic(&self, req: &PluginDiagRequest) -> Result<PluginDiagResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::DiagnosticProbe)
        {
            return Ok(PluginDiagResponse::default());
        }
        self.invoke_json_in(&self.control_instance, OP_DIAGNOSTIC_PROBE, req, None)
    }

    fn advise_autotune(
        &self,
        req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::AutoTuneAdvisor)
        {
            return Ok(PluginAutoTuneResponse::default());
        }
        self.invoke_json_in(&self.control_instance, OP_AUTOTUNE_ADVISE, req, None)
    }

    fn parse_subscription(
        &self,
        req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::SubscriptionParser)
        {
            return Ok(PluginSubscriptionParseResponse::default());
        }
        self.invoke_json_in(&self.control_instance, OP_SUBSCRIPTION_PARSE, req, None)
    }

    fn observe_event(&self, event: &PluginEventNotice) {
        if !self
            .compiled
            .manifest
            .has_capability(PluginCapability::EventObserver)
        {
            return;
        }
        if let Ok(raw) = serde_json::to_vec(event) {
            let _ = self.with_instance_slot(&self.observer_instance, |inst| {
                inst.call_invoke(OP_EVENT_OBSERVE, &raw, Some(500))
            });
        }
    }
}
