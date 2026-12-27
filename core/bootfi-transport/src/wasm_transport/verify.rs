use super::{
    WasmHostState, MIN_LINEAR_MEMORY_BYTES, SCRATCH_IN_CAP, SCRATCH_IN_PTR, SCRATCH_OUT_CAP,
    SCRATCH_OUT_PTR,
};

use crate::error::TransportError;
use base64::Engine as _;
use bootfi_model::{WasmTransportConfig, MAX_WASM_MODULE_BYTES};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use wasmi::{
    Config as WasmConfig, Engine, Extern, Linker, Memory, Module, Store, StoreLimitsBuilder,
    TypedFunc,
};

/// Verified Ed25519 signer fingerprint (SHA-256 hex of raw module bytes + matched public key hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWasmModule {
    pub wasm_bytes: Vec<u8>,
    pub module_sha256_hex: String,
    pub signer_pubkey_hex: String,
}

/// Decodes and cryptographically verifies a `.wasm` transport bundle against pinned Ed25519 keys.
/// Unsigned, malformed, oversized, or untrusted modules are rejected unconditionally.
pub fn verify_signed_wasm_module(
    cfg: &WasmTransportConfig,
) -> Result<VerifiedWasmModule, TransportError> {
    if cfg.trusted_signer_pubkeys_hex.is_empty() {
        return Err(TransportError::Auth(
            "WASM transport requires at least one pinned Ed25519 signer public key".to_string(),
        ));
    }
    let wasm_bytes = base64::engine::general_purpose::STANDARD
        .decode(cfg.module_base64.trim())
        .map_err(|e| TransportError::InvalidConfig(format!("invalid WASM base64: {e}")))?;
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(TransportError::InvalidConfig(format!(
            "WASM module size {} out of bounds (1..={MAX_WASM_MODULE_BYTES})",
            wasm_bytes.len()
        )));
    }
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(TransportError::InvalidConfig(
            "WASM binary missing magic header".to_string(),
        ));
    }
    let sig_bytes = hex::decode(cfg.signature_hex.trim())
        .map_err(|e| TransportError::Auth(format!("invalid WASM signature hex: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(TransportError::Auth(
            "WASM Ed25519 signature must be 64 bytes".to_string(),
        ));
    }

    let mut matched_key: Option<String> = None;
    for pk_hex in &cfg.trusted_signer_pubkeys_hex {
        let trimmed = pk_hex.trim();
        let Ok(pk_bytes) = hex::decode(trimmed) else {
            continue;
        };
        if pk_bytes.len() != 32 {
            continue;
        }
        let key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        if key.verify(&wasm_bytes, &sig_bytes).is_ok() {
            matched_key = Some(trimmed.to_ascii_lowercase());
            break;
        }
    }
    let Some(signer_pubkey_hex) = matched_key else {
        return Err(TransportError::Auth(
            "WASM Ed25519 signature did not match any pinned signer key".to_string(),
        ));
    };

    let digest = Sha256::digest(&wasm_bytes);
    Ok(VerifiedWasmModule {
        wasm_bytes,
        module_sha256_hex: hex::encode(digest),
        signer_pubkey_hex,
    })
}

/// Verifies raw `.wasm` bytes against a detached 64-byte Ed25519 signature and pinned signer keys.
/// Useful for standalone pluggable obfuscation filters (`WasmObfsFilter`) independent of a relay config.
pub fn verify_signed_wasm_bytes(
    wasm_bytes: &[u8],
    signature_hex: &str,
    trusted_signer_pubkeys_hex: &[String],
) -> Result<VerifiedWasmModule, TransportError> {
    if trusted_signer_pubkeys_hex.is_empty() {
        return Err(TransportError::Auth(
            "WASM filter requires at least one pinned Ed25519 signer public key".to_string(),
        ));
    }
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(TransportError::InvalidConfig(format!(
            "WASM module size {} out of bounds (1..={MAX_WASM_MODULE_BYTES})",
            wasm_bytes.len()
        )));
    }
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(TransportError::InvalidConfig(
            "WASM binary missing magic header".to_string(),
        ));
    }
    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|e| TransportError::Auth(format!("invalid WASM signature hex: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(TransportError::Auth(
            "WASM Ed25519 signature must be 64 bytes".to_string(),
        ));
    }
    let mut matched_key: Option<String> = None;
    for pk_hex in trusted_signer_pubkeys_hex {
        let trimmed = pk_hex.trim();
        let Ok(pk_bytes) = hex::decode(trimmed) else {
            continue;
        };
        if pk_bytes.len() != 32 {
            continue;
        }
        let key = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        if key.verify(wasm_bytes, &sig_bytes).is_ok() {
            matched_key = Some(trimmed.to_ascii_lowercase());
            break;
        }
    }
    let Some(signer_pubkey_hex) = matched_key else {
        return Err(TransportError::Auth(
            "WASM Ed25519 signature did not match any pinned signer key".to_string(),
        ));
    };
    let digest = Sha256::digest(wasm_bytes);
    Ok(VerifiedWasmModule {
        wasm_bytes: wasm_bytes.to_vec(),
        module_sha256_hex: hex::encode(digest),
        signer_pubkey_hex,
    })
}

/// Pluggable sandboxed packet/datagram obfuscation filter (`wasmi`, zero host imports,
/// Ed25519-signed) modeled on `zapret-obfs.lua` for hot-updatable UDP/WireGuard/TCP framing
/// obfuscators without shipping a new APK.
///
/// Filter ABI:
/// - `memory`: exported linear memory (`>= 128 KiB`)
/// - `obfs_init(seed_lo: i32, seed_hi: i32) -> i32` (optional; `0` = ok)
/// - `obfs_encode_packet(in_ptr: i32, in_len: i32, out_ptr: i32, out_cap: i32) -> i32`
/// - `obfs_decode_packet(in_ptr: i32, in_len: i32, out_ptr: i32, out_cap: i32) -> i32`
/// - `obfs_padding_hint(payload_len: i32) -> i32` (optional; returns extra padding bytes `>= 0`)
pub struct WasmObfsFilter {
    store: Store<WasmHostState>,
    memory: Memory,
    encode_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    decode_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    padding_hint_fn: Option<TypedFunc<i32, i32>>,
    fuel_per_call: u64,
    module_sha256_hex: String,
}

impl WasmObfsFilter {
    /// Instantiates a verified `.wasm` obfuscation filter in a zero-import `wasmi` sandbox.
    pub fn instantiate(
        verified: &VerifiedWasmModule,
        max_memory_bytes: u32,
        fuel_per_call: u64,
        seed: u64,
    ) -> Result<Self, TransportError> {
        let mem_limit =
            (max_memory_bytes as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
        let fuel = fuel_per_call.clamp(10_000, 50_000_000);

        let mut wasm_cfg = WasmConfig::default();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.wasm_multi_memory(false);
        let engine = Engine::new(&wasm_cfg);
        let module = Module::new(&engine, &verified.wasm_bytes)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM obfs compile error: {e}")))?;
        if module.imports().next().is_some() {
            return Err(TransportError::Auth(
                "WASM obfs filter must declare zero host imports".to_string(),
            ));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .memories(1)
            .tables(2)
            .table_elements(4096)
            .instances(1)
            .build();
        let mut store = Store::new(&engine, WasmHostState { limits });
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(fuel)
            .map_err(|e| TransportError::Protocol(format!("WASM obfs set_fuel failed: {e}")))?;

        let linker = Linker::<WasmHostState>::new(&engine);
        let pre = linker
            .instantiate(&mut store, &module)
            .map_err(|e| TransportError::Protocol(format!("WASM obfs instantiate failed: {e}")))?;
        let instance = pre
            .start(&mut store)
            .map_err(|e| TransportError::Protocol(format!("WASM obfs start failed: {e}")))?;

        let memory = match instance.get_export(&store, "memory") {
            Some(Extern::Memory(m)) => m,
            _ => {
                return Err(TransportError::InvalidConfig(
                    "WASM obfs filter must export linear `memory`".to_string(),
                ));
            }
        };
        if memory.data_size(&store) < MIN_LINEAR_MEMORY_BYTES {
            return Err(TransportError::InvalidConfig(format!(
                "WASM obfs linear memory ({} B) below minimum {MIN_LINEAR_MEMORY_BYTES} B",
                memory.data_size(&store)
            )));
        }

        if let Ok(init_fn) = instance.get_typed_func::<(i32, i32), i32>(&store, "obfs_init") {
            let seed_lo = (seed & 0xFFFF_FFFF) as u32 as i32;
            let seed_hi = (seed >> 32) as u32 as i32;
            store
                .set_fuel(fuel)
                .map_err(|e| TransportError::Protocol(format!("WASM obfs set_fuel failed: {e}")))?;
            let rc = init_fn
                .call(&mut store, (seed_lo, seed_hi))
                .map_err(|e| TransportError::Protocol(format!("WASM obfs_init trap: {e}")))?;
            if rc != 0 {
                return Err(TransportError::Protocol(format!(
                    "WASM obfs_init returned error code {rc}"
                )));
            }
        }

        let encode_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "obfs_encode_packet")
            .ok();
        let decode_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "obfs_decode_packet")
            .ok();
        let padding_hint_fn = instance
            .get_typed_func::<i32, i32>(&store, "obfs_padding_hint")
            .ok();

        if encode_fn.is_none() && decode_fn.is_none() {
            return Err(TransportError::InvalidConfig(
                "WASM obfs filter must export obfs_encode_packet and/or obfs_decode_packet"
                    .to_string(),
            ));
        }

        Ok(Self {
            store,
            memory,
            encode_fn,
            decode_fn,
            padding_hint_fn,
            fuel_per_call: fuel,
            module_sha256_hex: verified.module_sha256_hex.clone(),
        })
    }

    pub fn module_sha256_hex(&self) -> &str {
        &self.module_sha256_hex
    }

    pub fn encode_packet(&mut self, data: &[u8]) -> Result<Vec<u8>, TransportError> {
        let Some(func) = self.encode_fn else {
            return Ok(data.to_vec());
        };
        self.run_packet_fn(func, data, "obfs_encode_packet")
    }

    pub fn decode_packet(&mut self, data: &[u8]) -> Result<Vec<u8>, TransportError> {
        let Some(func) = self.decode_fn else {
            return Ok(data.to_vec());
        };
        self.run_packet_fn(func, data, "obfs_decode_packet")
    }

    pub fn padding_hint(&mut self, payload_len: usize) -> Option<usize> {
        let func = self.padding_hint_fn?;
        let arg = i32::try_from(payload_len.min(SCRATCH_IN_CAP)).ok()?;
        self.store.set_fuel(self.fuel_per_call).ok()?;
        let res = func.call(&mut self.store, arg).ok()?;
        if res < 0 {
            None
        } else {
            Some((res as usize).min(2048))
        }
    }

    pub(super) fn run_packet_fn(
        &mut self,
        func: TypedFunc<(i32, i32, i32, i32), i32>,
        data: &[u8],
        label: &str,
    ) -> Result<Vec<u8>, TransportError> {
        if data.len() > SCRATCH_IN_CAP {
            return Err(TransportError::Protocol(format!(
                "WASM {label} packet length {} exceeds cap {SCRATCH_IN_CAP}",
                data.len()
            )));
        }
        self.memory
            .write(&mut self.store, SCRATCH_IN_PTR, data)
            .map_err(|e| TransportError::Protocol(format!("WASM {label} memory write: {e}")))?;
        self.store
            .set_fuel(self.fuel_per_call)
            .map_err(|e| TransportError::Protocol(format!("WASM {label} set_fuel: {e}")))?;
        let written = func
            .call(
                &mut self.store,
                (
                    SCRATCH_IN_PTR as i32,
                    data.len() as i32,
                    SCRATCH_OUT_PTR as i32,
                    SCRATCH_OUT_CAP as i32,
                ),
            )
            .map_err(|e| TransportError::Protocol(format!("WASM {label} trap: {e}")))?;
        if written < 0 || (written as usize) > SCRATCH_OUT_CAP {
            return Err(TransportError::Protocol(format!(
                "WASM {label} returned invalid length {written}"
            )));
        }
        let mut out = vec![0u8; written as usize];
        self.memory
            .read(&self.store, SCRATCH_OUT_PTR, &mut out)
            .map_err(|e| TransportError::Protocol(format!("WASM {label} memory read: {e}")))?;
        Ok(out)
    }
}
