use super::host_imports_net::register_net_host_imports;
use super::host_state::{
    charge_fuel_and_deadline, read_guest_bytes, read_guest_utf8, write_guest_bytes, WasmHostState,
    MAX_HOST_RANDOM_BYTES, MAX_HOST_SLEEP_MS,
};
use bootfi_plugin_api::{
    required_capability_for_import, PluginCapability, PluginError, PluginManifest, HOST_KV_DEL,
    HOST_KV_GET, HOST_KV_SET, HOST_LOG, HOST_MODULE, HOST_NOW_MS, HOST_RANDOM_BYTES, HOST_SLEEP_MS,
    MAX_PLUGIN_KV_KEYS, MAX_PLUGIN_KV_TOTAL_BYTES, RC_ERR, RC_OK, RC_PASSTHROUGH,
};
use ring::rand::SecureRandom;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wasmi::{Caller, Linker, Module};

pub(super) fn validate_imports_against_manifest(
    module: &Module,
    manifest: &PluginManifest,
) -> Result<(), PluginError> {
    for imp in module.imports() {
        let Some(req_cap) = required_capability_for_import(imp.module(), imp.name()) else {
            return Err(PluginError::CapabilityDenied(format!(
                "unauthorized WASM import '{}.{}'",
                imp.module(),
                imp.name()
            )));
        };
        if !manifest.has_capability(req_cap) {
            return Err(PluginError::CapabilityDenied(format!(
                "import '{}.{}' requires undeclared capability '{req_cap:?}'",
                imp.module(),
                imp.name()
            )));
        }
    }
    Ok(())
}

pub(super) fn register_host_imports(
    linker: &mut Linker<WasmHostState>,
    manifest: &PluginManifest,
) -> Result<(), PluginError> {
    let has = |cap: PluginCapability| manifest.has_capability(cap);
    let bind_err = |name: &str, e: wasmi::errors::LinkerError| {
        PluginError::WasmCompile(format!("bind host import {name}: {e}"))
    };

    if has(PluginCapability::Log) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_LOG,
                |mut caller: Caller<'_, WasmHostState>, level: i32, ptr: i32, len: i32| -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 500) {
                        return RC_ERR;
                    }
                    let Some(msg) = read_guest_utf8(&caller, ptr, len, 4096) else {
                        return RC_ERR;
                    };
                    let id = &caller.data().manifest.id;
                    match level {
                        0 => tracing::debug!(plugin = %id, "{msg}"),
                        1 => tracing::info!(plugin = %id, "{msg}"),
                        2 => tracing::warn!(plugin = %id, "{msg}"),
                        _ => tracing::error!(plugin = %id, "{msg}"),
                    }
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_LOG, e))?;
    }

    if has(PluginCapability::Clock) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_NOW_MS,
                |mut caller: Caller<'_, WasmHostState>| -> i64 {
                    if !charge_fuel_and_deadline(&mut caller, 200) {
                        return 0;
                    }
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0)
                },
            )
            .map_err(|e| bind_err(HOST_NOW_MS, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_SLEEP_MS,
                |mut caller: Caller<'_, WasmHostState>, ms: i32| -> i32 {
                    let rem_ms = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64;
                    let clamped = (ms.clamp(0, MAX_HOST_SLEEP_MS) as u64).min(rem_ms);
                    let cost = 1_000 + clamped.saturating_mul(1_000);
                    if !charge_fuel_and_deadline(&mut caller, cost) {
                        return RC_ERR;
                    }
                    if clamped > 0 {
                        std::thread::sleep(Duration::from_millis(clamped));
                    }
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_SLEEP_MS, e))?;
    }

    if has(PluginCapability::CryptoRandom) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_RANDOM_BYTES,
                |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                    if ptr < 0 || len < 0 || (len as usize) > MAX_HOST_RANDOM_BYTES {
                        return RC_ERR;
                    }
                    let n = len as usize;
                    if !charge_fuel_and_deadline(&mut caller, 500 + n as u64) {
                        return RC_ERR;
                    }
                    let mut buf = vec![0u8; n];
                    if caller.data().rng.fill(&mut buf).is_err() {
                        return RC_ERR;
                    }
                    write_guest_bytes(&mut caller, ptr, len, &buf).unwrap_or(RC_ERR)
                },
            )
            .map_err(|e| bind_err(HOST_RANDOM_BYTES, e))?;
    }

    if has(PluginCapability::KvState) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_KV_GET,
                |mut caller: Caller<'_, WasmHostState>,
                 key_ptr: i32,
                 key_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 1_000) {
                        return RC_ERR;
                    }
                    let Some(key) = read_guest_utf8(&caller, key_ptr, key_len, 256) else {
                        return RC_ERR;
                    };
                    let val_opt = caller.data().kv.lock().get(&key).cloned();
                    match val_opt {
                        Some(val) => {
                            write_guest_bytes(&mut caller, out_ptr, out_cap, &val).unwrap_or(RC_ERR)
                        }
                        None => RC_PASSTHROUGH,
                    }
                },
            )
            .map_err(|e| bind_err(HOST_KV_GET, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_KV_SET,
                |mut caller: Caller<'_, WasmHostState>,
                 key_ptr: i32,
                 key_len: i32,
                 val_ptr: i32,
                 val_len: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 1_000 + val_len.max(0) as u64) {
                        return RC_ERR;
                    }
                    let Some(key) = read_guest_utf8(&caller, key_ptr, key_len, 256) else {
                        return RC_ERR;
                    };
                    let Some(val) = read_guest_bytes(&caller, val_ptr, val_len, 65_536) else {
                        return RC_ERR;
                    };
                    let mut map = caller.data().kv.lock();
                    if !map.contains_key(&key) && map.len() >= MAX_PLUGIN_KV_KEYS {
                        return RC_ERR;
                    }
                    let current_total: usize = map
                        .iter()
                        .filter(|(k, _)| k.as_str() != key)
                        .map(|(k, v)| k.len() + v.len())
                        .sum();
                    if current_total + key.len() + val.len() > MAX_PLUGIN_KV_TOTAL_BYTES {
                        return RC_ERR;
                    }
                    map.insert(key, val);
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_KV_SET, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_KV_DEL,
                |mut caller: Caller<'_, WasmHostState>, key_ptr: i32, key_len: i32| -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 500) {
                        return RC_ERR;
                    }
                    let Some(key) = read_guest_utf8(&caller, key_ptr, key_len, 256) else {
                        return RC_ERR;
                    };
                    caller.data().kv.lock().remove(&key);
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_KV_DEL, e))?;
    }

    register_net_host_imports(linker, manifest)?;
    Ok(())
}
