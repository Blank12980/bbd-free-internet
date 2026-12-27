use super::verify::verify_signed_wasm_module;
use super::{
    MIN_LINEAR_MEMORY_BYTES, SCRATCH_IN_CAP, SCRATCH_IN_PTR, SCRATCH_OUT_CAP, SCRATCH_OUT_PTR,
};

use crate::error::TransportError;
use crate::socket::SocketProtector;
use bootfi_model::{is_private_or_lan_ip, WasmAbiMode, WasmTransportConfig};
use ring::rand::SystemRandom;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmi::{Config as WasmConfig, Engine, Linker, Module, Store, StoreLimitsBuilder};

use super::water_host::*;

/// Runs a signed capability-restricted `WaterV1` WASM exchange on `tokio::task::spawn_blocking`.
///
/// The guest module may call only `water.{dial_upstream, sock_read, sock_write, sleep_ms, random_bytes}`
/// locked to the SSRF-validated `cfg.upstream_url` (`protect(fd)` called strictly before `connect()`).
pub async fn execute_water_v1_exchange(
    cfg: &WasmTransportConfig,
    payload: Vec<u8>,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<Vec<u8>, TransportError> {
    execute_water_v1_exchange_inner(cfg, payload, timeout, protector, false).await
}

pub(super) async fn execute_water_v1_exchange_inner(
    cfg: &WasmTransportConfig,
    payload: Vec<u8>,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
    allow_loopback_for_test: bool,
) -> Result<Vec<u8>, TransportError> {
    if cfg.abi_mode != WasmAbiMode::WaterV1 {
        return Err(TransportError::InvalidConfig(
            "execute_water_v1_exchange requires abi_mode = water_v1".to_string(),
        ));
    }
    if payload.len() > SCRATCH_IN_CAP {
        return Err(TransportError::InvalidConfig(format!(
            "WaterV1 payload length {} exceeds SCRATCH_IN_CAP ({SCRATCH_IN_CAP})",
            payload.len()
        )));
    }
    let verified = verify_signed_wasm_module(cfg)?;
    let (use_tls, host, port) =
        parse_water_upstream_inner(&cfg.upstream_url, allow_loopback_for_test)?;
    let tls_config = if use_tls {
        Some(build_water_tls_config()?)
    } else {
        None
    };
    let max_mem = cfg.max_memory_bytes;
    let fuel_cap = cfg.fuel_per_call.clamp(10_000, 50_000_000);
    let allow_ipv6 = cfg.allow_ipv6;

    // Resolve upstream asynchronously via protected DoH before entering spawn_blocking.
    let upstream_addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !(allow_loopback_for_test && ip.is_loopback()) {
            return Err(TransportError::InvalidConfig(format!(
                "WaterV1 upstream IP {ip} is private/LAN and blocked"
            )));
        }
        if !allow_ipv6 && ip.is_ipv6() {
            return Err(TransportError::InvalidConfig(
                "WaterV1 IPv6 disabled".to_string(),
            ));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        crate::wss_relay::resolve_relay_addrs(&host, port, allow_ipv6, timeout, protector.as_ref())
            .await?
    };
    if upstream_addrs.is_empty() {
        return Err(TransportError::InvalidConfig(
            "WaterV1 upstream resolved to zero usable addresses".to_string(),
        ));
    }
    let deadline = Instant::now() + timeout;
    let rt_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, TransportError> {
        let mem_limit = (max_mem as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
        let mut wasm_cfg = WasmConfig::default();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.wasm_multi_memory(false);
        let engine = Engine::new(&wasm_cfg);
        let module = Module::new(&engine, &verified.wasm_bytes)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;
        // Enforce capability allowlist strictly BEFORE instantiating.
        validate_water_v1_imports(&module)?;

        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .memories(1)
            .tables(2)
            .table_elements(4096)
            .instances(1)
            .build();
        let state = WaterV1HostState {
            limits,
            upstream_addrs,
            upstream_use_tls: use_tls,
            upstream_sni: host,
            tls_config,
            protector,
            rt_handle,
            timeout,
            deadline,
            stream: None,
            block_on_io: true,
            rng: SystemRandom::new(),
        };
        let mut store = Store::new(&engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(fuel_cap)
            .map_err(|e| TransportError::Protocol(format!("WASM set_fuel failed: {e}")))?;

        let mut linker: Linker<WaterV1HostState> = Linker::new(&engine);
        register_water_v1_imports(&mut linker)?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM instantiate failed: {e}")))?
            .start(&mut store)
            .map_err(|e| TransportError::Protocol(format!("WASM start trapped: {e}")))?;

        let memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            TransportError::InvalidConfig("WASM module must export 'memory'".to_string())
        })?;
        if memory.data_size(&store) < MIN_LINEAR_MEMORY_BYTES {
            return Err(TransportError::InvalidConfig(format!(
                "WASM linear memory must be at least {MIN_LINEAR_MEMORY_BYTES} bytes (2 pages)"
            )));
        }

        let exchange_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_exchange")
            .map_err(|_| {
                TransportError::InvalidConfig(
                    "WaterV1 module must export 'water_exchange(i32,i32,i32,i32)->i32'".to_string(),
                )
            })?;
        let chunk = &payload[..payload.len().min(SCRATCH_IN_CAP)];
        memory
            .write(&mut store, SCRATCH_IN_PTR, chunk)
            .map_err(|e| TransportError::Protocol(format!("WASM memory write failed: {e}")))?;
        let written = exchange_fn
            .call(
                &mut store,
                (
                    SCRATCH_IN_PTR as i32,
                    chunk.len() as i32,
                    SCRATCH_OUT_PTR as i32,
                    SCRATCH_OUT_CAP as i32,
                ),
            )
            .map_err(|e| TransportError::Protocol(format!("WaterV1 trapped: {e}")))?;
        if written < 0 || (written as usize) > SCRATCH_OUT_CAP {
            return Err(TransportError::Protocol(format!(
                "WaterV1 returned invalid output length {written}"
            )));
        }
        let mut out = vec![0u8; written as usize];
        memory
            .read(&store, SCRATCH_OUT_PTR, &mut out)
            .map_err(|e| TransportError::Protocol(format!("WASM memory read failed: {e}")))?;
        Ok(out)
    })
    .await
    .map_err(|e| TransportError::Protocol(format!("WaterV1 task join failed: {e}")))?
}
