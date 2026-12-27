use super::host_imports::{register_host_imports, validate_imports_against_manifest};
use super::host_state::{WasmHostState, MAX_HOST_UDP_BYTES};
use crate::crypto::{validate_module_abi_exports, VerifiedPluginBundle};
use crate::net_bridge::PluginNetBridge;
use bootfi_plugin_api::{
    unpack_ptr_len, PacketAction, PacketMeta, PluginError, PluginInitPayload, PluginManifest,
    EXPORT_ABI_VERSION, EXPORT_ALLOC, EXPORT_DEALLOC, EXPORT_INIT, EXPORT_INVOKE, EXPORT_MEMORY,
    EXPORT_PACKET_INBOUND, EXPORT_PACKET_OUTBOUND, MAX_PLUGIN_JSON_BYTES, PLUGIN_ABI_VERSION,
    RC_CAPABILITY_DENIED, RC_DROP, RC_OK, RC_PASSTHROUGH, RC_UNSUPPORTED, RC_WOULD_BLOCK,
};
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use wasmi::{
    Config as WasmConfig, Engine, Instance, Linker, Memory, Module, Store, StoreLimitsBuilder,
    TypedFunc,
};

/// Pre-compiled, signature-verified, capability-validated `wasmi` plugin artifact.
pub struct CompiledWasmPlugin {
    pub manifest: Arc<PluginManifest>,
    pub bundle_sha256_hex: String,
    pub(super) engine: Engine,
    pub(super) module: Module,
    pub(super) net_bridge: Arc<dyn PluginNetBridge>,
    tls_client_config: Arc<OnceLock<Result<Arc<ClientConfig>, String>>>,
    pub(super) kv: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl CompiledWasmPlugin {
    pub fn compile(
        verified: VerifiedPluginBundle,
        net_bridge: Arc<dyn PluginNetBridge>,
    ) -> Result<Self, PluginError> {
        let mut wasm_cfg = WasmConfig::default();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.wasm_multi_memory(false);
        let engine = Engine::new(&wasm_cfg);
        let module = Module::new(&engine, &verified.wasm_bytes)
            .map_err(|e| PluginError::WasmCompile(format!("wasmi compile failed: {e}")))?;
        validate_imports_against_manifest(&module, &verified.manifest)?;
        validate_module_abi_exports(&module, &verified.manifest)?;

        Ok(Self {
            manifest: Arc::new(verified.manifest),
            bundle_sha256_hex: verified.bundle_sha256_hex,
            engine,
            module,
            net_bridge,
            tls_client_config: Arc::new(OnceLock::new()),
            kv: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub(super) fn instantiate_store(
        &self,
        call_timeout_ms: Option<u32>,
    ) -> Result<WasmInstance, PluginError> {
        let clamped = self.manifest.limits.clamped();
        let timeout_ms = call_timeout_ms
            .unwrap_or(clamped.call_timeout_ms)
            .clamp(100, 15_000);
        let limits = StoreLimitsBuilder::new()
            .memory_size(clamped.max_memory_bytes as usize)
            .memories(1)
            .tables(2)
            .table_elements(4096)
            .instances(1)
            .build();
        let rt_handle = tokio::runtime::Handle::try_current().ok();
        let readiness = Arc::new(super::host_state::WasmHostReadiness::default());
        let state = WasmHostState {
            limits,
            manifest: Arc::clone(&self.manifest),
            net_bridge: Arc::clone(&self.net_bridge),
            tls_client_config: Arc::clone(&self.tls_client_config),
            kv: Arc::clone(&self.kv),
            rt_handle,
            readiness,
            tcp_sockets: BTreeMap::new(),
            udp_sockets: BTreeMap::new(),
            next_handle: 1,
            deadline: Instant::now() + Duration::from_millis(u64::from(timeout_ms)),
            fuel_per_call: clamped.fuel_per_call,
            rng: SystemRandom::new(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(clamped.fuel_per_call)
            .map_err(|e| PluginError::WasmTrap(format!("set_fuel failed: {e}")))?;

        let mut linker = Linker::new(&self.engine);
        register_host_imports(&mut linker, &self.manifest)?;
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| PluginError::WasmCompile(format!("instantiate failed: {e}")))?
            .start(&mut store)
            .map_err(|e| PluginError::WasmTrap(format!("start trapped: {e}")))?;

        let memory = instance
            .get_memory(&store, EXPORT_MEMORY)
            .ok_or_else(|| PluginError::AbiMismatch("missing exported 'memory'".to_string()))?;
        let abi_fn: TypedFunc<(), i32> = instance
            .get_typed_func(&store, EXPORT_ABI_VERSION)
            .map_err(|_| PluginError::AbiMismatch("missing export 'bf_abi_version'".to_string()))?;
        let abi_ver = abi_fn
            .call(&mut store, ())
            .map_err(|e| PluginError::WasmTrap(format!("bf_abi_version trapped: {e}")))?;
        if abi_ver != PLUGIN_ABI_VERSION as i32 {
            return Err(PluginError::AbiMismatch(format!(
                "guest reported abi_version {abi_ver}, host requires {PLUGIN_ABI_VERSION}"
            )));
        }
        let alloc_fn: TypedFunc<i32, i32> = instance
            .get_typed_func(&store, EXPORT_ALLOC)
            .map_err(|_| PluginError::AbiMismatch("missing export 'bf_alloc'".to_string()))?;
        let dealloc_fn: TypedFunc<(i32, i32), ()> = instance
            .get_typed_func(&store, EXPORT_DEALLOC)
            .map_err(|_| PluginError::AbiMismatch("missing export 'bf_dealloc'".to_string()))?;

        Ok(WasmInstance {
            store,
            instance,
            memory,
            alloc_fn,
            dealloc_fn,
            timeout_ms,
        })
    }
}

pub(super) struct WasmInstance {
    pub(super) store: Store<WasmHostState>,
    pub(super) instance: Instance,
    pub(super) memory: Memory,
    pub(super) alloc_fn: TypedFunc<i32, i32>,
    pub(super) dealloc_fn: TypedFunc<(i32, i32), ()>,
    pub(super) timeout_ms: u32,
}

impl WasmInstance {
    pub(super) fn reset_budget(
        &mut self,
        timeout_ms_override: Option<u32>,
    ) -> Result<(), PluginError> {
        let fuel = self.store.data().fuel_per_call;
        let t_ms = timeout_ms_override
            .unwrap_or(self.timeout_ms)
            .clamp(100, 15_000);
        self.store.data_mut().deadline = Instant::now() + Duration::from_millis(u64::from(t_ms));
        self.store
            .set_fuel(fuel)
            .map_err(|e| PluginError::WasmTrap(format!("set_fuel failed: {e}")))
    }

    pub(super) fn alloc_and_write(&mut self, bytes: &[u8]) -> Result<(i32, i32), PluginError> {
        if bytes.is_empty() {
            return Ok((0, 0));
        }
        let len_i32 = i32::try_from(bytes.len())
            .map_err(|_| PluginError::ResourceLimit("payload exceeds i32 length".to_string()))?;
        let ptr = self
            .alloc_fn
            .call(&mut self.store, len_i32)
            .map_err(|e| PluginError::WasmTrap(format!("bf_alloc trapped: {e}")))?;
        if ptr <= 0 {
            return Err(PluginError::ResourceLimit(format!(
                "bf_alloc returned invalid pointer {ptr}"
            )));
        }
        let Ok(offset) = usize::try_from(ptr) else {
            return Err(PluginError::ResourceLimit(
                "bf_alloc pointer out of range".to_string(),
            ));
        };
        let end = offset
            .checked_add(bytes.len())
            .ok_or_else(|| PluginError::WasmTrap("memory write offset overflow".to_string()))?;
        if end > self.memory.data_size(&self.store) {
            return Err(PluginError::WasmTrap(
                "bf_alloc returned out-of-bounds buffer".to_string(),
            ));
        }
        self.memory
            .write(&mut self.store, offset, bytes)
            .map_err(|e| PluginError::WasmTrap(format!("memory write failed: {e}")))?;
        Ok((ptr, len_i32))
    }

    pub(super) fn dealloc(&mut self, ptr: i32, len: i32) {
        if ptr > 0 && len > 0 {
            let _ = self.dealloc_fn.call(&mut self.store, (ptr, len));
        }
    }

    pub(super) fn read_and_free_packed(
        &mut self,
        packed: i64,
        max_len: usize,
    ) -> Result<Vec<u8>, PluginError> {
        let (ptr, len) = unpack_ptr_len(packed).map_err(|code| match code {
            RC_WOULD_BLOCK => PluginError::WouldBlock,
            RC_UNSUPPORTED => PluginError::Unsupported("guest returned unsupported".to_string()),
            RC_CAPABILITY_DENIED => {
                PluginError::CapabilityDenied("guest call denied capability".to_string())
            }
            _ => PluginError::Protocol(format!("guest returned error code {code}")),
        })?;
        let len_usize = usize::try_from(len).map_err(|_| {
            PluginError::ResourceLimit("guest response length overflow".to_string())
        })?;
        if len_usize > max_len {
            if let (Ok(p_i32), Ok(l_i32)) = (i32::try_from(ptr), i32::try_from(len)) {
                self.dealloc(p_i32, l_i32);
            }
            return Err(PluginError::ResourceLimit(format!(
                "guest response size {len} exceeds cap {max_len}"
            )));
        }
        if len_usize == 0 {
            return Ok(Vec::new());
        }
        let Ok(offset) = usize::try_from(ptr) else {
            return Err(PluginError::WasmTrap(
                "guest returned invalid pointer".to_string(),
            ));
        };
        let end = offset
            .checked_add(len_usize)
            .ok_or_else(|| PluginError::WasmTrap("memory read offset overflow".to_string()))?;
        if end > self.memory.data_size(&self.store) {
            return Err(PluginError::WasmTrap(
                "guest returned out-of-bounds buffer".to_string(),
            ));
        }
        let mut out = vec![0u8; len_usize];
        let read_res = self.memory.read(&self.store, offset, &mut out);
        if let (Ok(p_i32), Ok(l_i32)) = (i32::try_from(ptr), i32::try_from(len)) {
            self.dealloc(p_i32, l_i32);
        }
        read_res.map_err(|e| PluginError::WasmTrap(format!("memory read failed: {e}")))?;
        Ok(out)
    }

    pub(super) fn call_init(&mut self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        let Ok(init_fn) = self
            .instance
            .get_typed_func::<(i32, i32), i32>(&self.store, EXPORT_INIT)
        else {
            return Ok(());
        };
        self.reset_budget(None)?;
        let raw = serde_json::to_vec(payload)
            .map_err(|e| PluginError::Protocol(format!("encode init: {e}")))?;
        let (ptr, len) = self.alloc_and_write(&raw)?;
        let rc = init_fn
            .call(&mut self.store, (ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_init trapped: {e}")));
        self.dealloc(ptr, len);
        let code = rc?;
        if code != RC_OK {
            return Err(PluginError::Protocol(format!(
                "bf_init returned error code {code}"
            )));
        }
        Ok(())
    }

    pub(super) fn call_invoke(
        &mut self,
        op: i32,
        req_bytes: &[u8],
        timeout_ms: Option<u32>,
    ) -> Result<Vec<u8>, PluginError> {
        let invoke_fn: TypedFunc<(i32, i32, i32), i64> = self
            .instance
            .get_typed_func(&self.store, EXPORT_INVOKE)
            .map_err(|_| PluginError::Unsupported("missing export 'bf_invoke'".to_string()))?;
        self.reset_budget(timeout_ms)?;
        let (ptr, len) = self.alloc_and_write(req_bytes)?;
        let packed = invoke_fn
            .call(&mut self.store, (op, ptr, len))
            .map_err(|e| PluginError::WasmTrap(format!("bf_invoke({op}) trapped: {e}")));
        self.dealloc(ptr, len);
        self.read_and_free_packed(packed?, MAX_PLUGIN_JSON_BYTES)
    }
}

/// Host runtime implementing [`BootfiPlugin`] over a sandboxed `wasmi` module.
/// Separates guest instances by hook class so slow control-plane/observer calls never stall
/// data-plane packet filtering, policy, DNS, or strategy selection.
pub struct WasmPluginRuntime {
    pub(super) compiled: Arc<CompiledWasmPlugin>,
    pub(super) init_payload: Mutex<Option<PluginInitPayload>>,
    pub(super) dataplane_instance: Mutex<Option<WasmInstance>>,
    pub(super) control_instance: Mutex<Option<WasmInstance>>,
    pub(super) observer_instance: Mutex<Option<WasmInstance>>,
}

impl WasmPluginRuntime {
    pub fn new(compiled: Arc<CompiledWasmPlugin>) -> Self {
        Self {
            compiled,
            init_payload: Mutex::new(None),
            dataplane_instance: Mutex::new(None),
            control_instance: Mutex::new(None),
            observer_instance: Mutex::new(None),
        }
    }

    pub fn compiled(&self) -> &Arc<CompiledWasmPlugin> {
        &self.compiled
    }

    pub(super) fn with_instance_slot<R>(
        &self,
        slot: &Mutex<Option<WasmInstance>>,
        f: impl FnOnce(&mut WasmInstance) -> Result<R, PluginError>,
    ) -> Result<R, PluginError> {
        let mut guard = slot.lock();
        if guard.is_none() {
            let mut inst = self.compiled.instantiate_store(None)?;
            if let Some(ref payload) = *self.init_payload.lock() {
                inst.call_init(payload)?;
            }
            *guard = Some(inst);
        }
        let Some(inst) = guard.as_mut() else {
            return Err(PluginError::WasmTrap(
                "rpc instance unavailable".to_string(),
            ));
        };
        let res = f(inst);
        if matches!(res, Err(PluginError::WasmTrap(_))) {
            // Discard poisoned instance so subsequent invocations recover cleanly.
            *guard = None;
        }
        res
    }

    pub(super) fn invoke_json_in<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        slot: &Mutex<Option<WasmInstance>>,
        op: i32,
        req: &Req,
        timeout_ms: Option<u32>,
    ) -> Result<Resp, PluginError> {
        let raw = serde_json::to_vec(req)
            .map_err(|e| PluginError::Protocol(format!("serialize plugin request: {e}")))?;
        let resp_bytes =
            self.with_instance_slot(slot, |inst| inst.call_invoke(op, &raw, timeout_ms))?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| PluginError::Protocol(format!("decode plugin response: {e}")))
    }

    pub(super) fn call_packet(
        &self,
        outbound: bool,
        meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        let export = if outbound {
            EXPORT_PACKET_OUTBOUND
        } else {
            EXPORT_PACKET_INBOUND
        };
        let meta_raw = serde_json::to_vec(meta)
            .map_err(|e| PluginError::Protocol(format!("serialize packet meta: {e}")))?;
        self.with_instance_slot(&self.dataplane_instance, |inst| {
            let Ok(func) = inst
                .instance
                .get_typed_func::<(i32, i32, i32, i32), i64>(&inst.store, export)
            else {
                return Ok(PacketAction::PassThrough);
            };
            inst.reset_budget(None)?;
            let (m_ptr, m_len) = inst.alloc_and_write(&meta_raw)?;
            let (p_ptr, p_len) = match inst.alloc_and_write(data) {
                Ok(pair) => pair,
                Err(e) => {
                    inst.dealloc(m_ptr, m_len);
                    return Err(e);
                }
            };
            let packed = func
                .call(&mut inst.store, (m_ptr, m_len, p_ptr, p_len))
                .map_err(|e| PluginError::WasmTrap(format!("{export} trapped: {e}")));
            inst.dealloc(m_ptr, m_len);
            inst.dealloc(p_ptr, p_len);
            let raw_val = packed?;
            if raw_val == i64::from(RC_PASSTHROUGH) {
                Ok(PacketAction::PassThrough)
            } else if raw_val == i64::from(RC_DROP) {
                Ok(PacketAction::Drop)
            } else {
                let bytes = inst.read_and_free_packed(raw_val, MAX_HOST_UDP_BYTES)?;
                Ok(PacketAction::Modified(bytes))
            }
        })
    }
}
