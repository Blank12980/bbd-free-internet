//! `W.A.T.E.R.`-style sandboxed WebAssembly transport executor (`wasmi` interpreter + Ed25519).
//!
//! Security model:
//! - Every `.wasm` module MUST pass detached 64-byte Ed25519 signature verification (`ring`)
//!   against one of the pinned `trusted_signer_pubkeys_hex` keys BEFORE compilation.
//! - Zero host imports are registered (no WASI, filesystem, sockets, env, or clock).
//! - Memory growth is capped by `StoreLimits` (`<= 16 MiB`) and every invocation is bounded by
//!   deterministic `wasmi` instruction fuel (`fuel_per_call`).
//! - Stream ABI (all optional except `memory`):
//!   - `memory`: exported linear memory
//!   - `water_init() -> i32` (optional; returns `0` on success)
//!   - `water_transform_outbound(in_ptr: i32, in_len: i32, out_ptr: i32, out_cap: i32) -> i32`
//!   - `water_transform_inbound(in_ptr: i32, in_len: i32, out_ptr: i32, out_cap: i32) -> i32`
//!
//!   If `out_len < 0`, the call fails closed with `TransportError::Protocol`.
//!   Scratch buffers live at fixed offsets (`IN_PTR = 0`, `OUT_PTR = 65536`) within linear memory,
//!   requiring at least 2 pages (128 KiB).

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{connect_wss_tcp_relay_with_options, BoxedAsyncStream, RelayConnectMeta};
use base64::Engine as _;
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, WasmAbiMode, WasmTransportConfig, WssRelayConfig,
    MAX_WASM_MODULE_BYTES,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::VecDeque;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use wasmi::{
    Caller, Config as WasmConfig, Engine, Extern, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc,
};

const SCRATCH_IN_PTR: usize = 0;
const SCRATCH_IN_CAP: usize = 32_768;
const SCRATCH_OUT_PTR: usize = 65_536;
const SCRATCH_OUT_CAP: usize = 65_536;
const MIN_LINEAR_MEMORY_BYTES: usize = SCRATCH_OUT_PTR + SCRATCH_OUT_CAP;
const WATER_MAX_IO_BYTES: usize = 32_768;
const WATER_MAX_RANDOM_BYTES: usize = 4_096;
const WATER_MAX_SLEEP_MS: i32 = 2_000;
const WATER_UPSTREAM_HANDLE: i32 = 1;

const ALLOWED_WATER_IMPORTS: [&str; 5] = [
    "dial_upstream",
    "sock_read",
    "sock_write",
    "sleep_ms",
    "random_bytes",
];

struct WasmHostState {
    limits: StoreLimits,
}

struct WaterV1HostState {
    limits: StoreLimits,
    upstream_addrs: Vec<SocketAddr>,
    protector: Arc<dyn SocketProtector>,
    timeout: Duration,
    deadline: Instant,
    stream: Option<StdTcpStream>,
    dialed: bool,
    rng: SystemRandom,
}

fn check_deadline_and_consume_fuel(caller: &mut Caller<'_, WaterV1HostState>, cost: u64) -> bool {
    if Instant::now() >= caller.data().deadline {
        return false;
    }
    let Ok(rem) = caller.get_fuel() else {
        return false;
    };
    if rem < cost {
        let _ = caller.set_fuel(0);
        return false;
    }
    caller.set_fuel(rem - cost).is_ok()
}

/// Parses and SSRF-validates a `WaterV1` upstream endpoint (`wss://`, `https://`, or `tcp://`).
/// Rejects private, LAN, multicast, and loopback addresses.
pub fn parse_and_validate_water_upstream(url: &str) -> Result<(String, u16), TransportError> {
    parse_water_upstream_inner(url, false)
}

fn parse_water_upstream_inner(
    url: &str,
    allow_loopback_for_test: bool,
) -> Result<(String, u16), TransportError> {
    let trimmed = url.trim();
    let (rest, default_port) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (r, 443u16)
    } else {
        return Err(TransportError::InvalidConfig(
            "WaterV1 upstream_url must use wss://, https://, or tcp://".to_string(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(TransportError::InvalidConfig(
            "WaterV1 upstream_url has empty or invalid authority".to_string(),
        ));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((h, tail)) = bracketed.split_once(']') else {
            return Err(TransportError::InvalidConfig(
                "WaterV1 upstream_url has malformed IPv6 literal".to_string(),
            ));
        };
        let p = if let Some(port_s) = tail.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| TransportError::InvalidConfig("invalid WaterV1 port".to_string()))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(TransportError::InvalidConfig(
                "invalid WaterV1 authority suffix".to_string(),
            ));
        };
        (h.to_string(), p)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let p = port_s
            .parse::<u16>()
            .map_err(|_| TransportError::InvalidConfig("invalid WaterV1 port".to_string()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(TransportError::InvalidConfig(
            "WaterV1 upstream_url host/port cannot be empty".to_string(),
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !(allow_loopback_for_test && ip.is_loopback()) {
            return Err(TransportError::InvalidConfig(format!(
                "WaterV1 upstream IP {ip} is private/LAN and blocked"
            )));
        }
    }
    Ok((host, port))
}

fn validate_water_v1_imports(module: &Module) -> Result<(), TransportError> {
    for imp in module.imports() {
        if imp.module() != "water" || !ALLOWED_WATER_IMPORTS.contains(&imp.name()) {
            return Err(TransportError::Auth(format!(
                "WaterV1 module requested unauthorized import '{}.{}'",
                imp.module(),
                imp.name()
            )));
        }
    }
    Ok(())
}

fn protect_std_socket(_sock: &Socket, protector: &dyn SocketProtector) -> io::Result<()> {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsRawFd;
        _sock.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd = -1;
    protector.protect(fd)
}

fn register_water_v1_imports(linker: &mut Linker<WaterV1HostState>) -> Result<(), TransportError> {
    linker
        .func_wrap(
            "water",
            "dial_upstream",
            |mut caller: Caller<'_, WaterV1HostState>| -> i32 {
                if !check_deadline_and_consume_fuel(&mut caller, 10_000) {
                    return -1;
                }
                let state = caller.data_mut();
                if state.dialed {
                    return -1;
                }
                state.dialed = true;
                let deadline = state.deadline;
                let timeout = state.timeout;
                let addrs = state.upstream_addrs.clone();
                let protector = Arc::clone(&state.protector);
                for addr in addrs {
                    let rem_timeout = deadline
                        .saturating_duration_since(Instant::now())
                        .min(timeout);
                    if rem_timeout.is_zero() {
                        return -1;
                    }
                    let domain = if addr.is_ipv4() {
                        Domain::IPV4
                    } else {
                        Domain::IPV6
                    };
                    let Ok(sock) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) else {
                        continue;
                    };
                    // Protect strictly BEFORE connect_timeout so traffic bypasses VPN TUN.
                    if protect_std_socket(&sock, protector.as_ref()).is_err() {
                        continue;
                    }
                    if sock.connect_timeout(&addr.into(), rem_timeout).is_ok() {
                        let stream: StdTcpStream = sock.into();
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(rem_timeout));
                        let _ = stream.set_write_timeout(Some(rem_timeout));
                        caller.data_mut().stream = Some(stream);
                        return WATER_UPSTREAM_HANDLE;
                    }
                }
                -1
            },
        )
        .map_err(|e| TransportError::Protocol(format!("bind dial_upstream failed: {e}")))?;

    linker
        .func_wrap(
            "water",
            "sock_write",
            |mut caller: Caller<'_, WaterV1HostState>, handle: i32, ptr: i32, len: i32| -> i32 {
                if handle != WATER_UPSTREAM_HANDLE || ptr < 0 || len < 0 {
                    return -1;
                }
                let n = len as usize;
                if n > WATER_MAX_IO_BYTES {
                    return -1;
                }
                if !check_deadline_and_consume_fuel(&mut caller, 1_000 + (n as u64)) {
                    return -1;
                }
                if n == 0 {
                    return 0;
                }
                let rem = caller
                    .data()
                    .deadline
                    .saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return -1;
                }
                let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                    return -1;
                };
                let mut buf = vec![0u8; n];
                if mem.read(&caller, ptr as usize, &mut buf).is_err() {
                    return -1;
                }
                let Some(stream) = caller.data_mut().stream.as_mut() else {
                    return -1;
                };
                let _ = stream.set_write_timeout(Some(rem));
                match stream.write(&buf) {
                    Ok(written) => written as i32,
                    Err(_) => -1,
                }
            },
        )
        .map_err(|e| TransportError::Protocol(format!("bind sock_write failed: {e}")))?;

    linker
        .func_wrap(
            "water",
            "sock_read",
            |mut caller: Caller<'_, WaterV1HostState>, handle: i32, ptr: i32, cap: i32| -> i32 {
                if handle != WATER_UPSTREAM_HANDLE || ptr < 0 || cap < 0 {
                    return -1;
                }
                let want = (cap as usize).min(WATER_MAX_IO_BYTES);
                if !check_deadline_and_consume_fuel(&mut caller, 1_000 + (want as u64)) {
                    return -1;
                }
                if want == 0 {
                    return 0;
                }
                let rem = caller
                    .data()
                    .deadline
                    .saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return -1;
                }
                let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                    return -1;
                };
                let mut buf = vec![0u8; want];
                let read_n = {
                    let Some(stream) = caller.data_mut().stream.as_mut() else {
                        return -1;
                    };
                    let _ = stream.set_read_timeout(Some(rem));
                    match stream.read(&mut buf) {
                        Ok(n) => n,
                        Err(_) => return -1,
                    }
                };
                if mem
                    .write(&mut caller, ptr as usize, &buf[..read_n])
                    .is_err()
                {
                    return -1;
                }
                read_n as i32
            },
        )
        .map_err(|e| TransportError::Protocol(format!("bind sock_read failed: {e}")))?;

    linker
        .func_wrap(
            "water",
            "sleep_ms",
            |mut caller: Caller<'_, WaterV1HostState>, ms: i32| -> i32 {
                let rem_ms = caller
                    .data()
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u64;
                let clamped = (ms.clamp(0, WATER_MAX_SLEEP_MS) as u64).min(rem_ms);
                let fuel_cost = 1_000 + clamped.saturating_mul(1_000);
                if !check_deadline_and_consume_fuel(&mut caller, fuel_cost) {
                    return -1;
                }
                if clamped > 0 {
                    std::thread::sleep(Duration::from_millis(clamped));
                }
                0
            },
        )
        .map_err(|e| TransportError::Protocol(format!("bind sleep_ms failed: {e}")))?;

    linker
        .func_wrap(
            "water",
            "random_bytes",
            |mut caller: Caller<'_, WaterV1HostState>, ptr: i32, len: i32| -> i32 {
                if ptr < 0 || len < 0 {
                    return -1;
                }
                let n = len as usize;
                if n > WATER_MAX_RANDOM_BYTES {
                    return -1;
                }
                if !check_deadline_and_consume_fuel(&mut caller, 1_000 + (n as u64)) {
                    return -1;
                }
                let Some(Extern::Memory(mem)) = caller.get_export("memory") else {
                    return -1;
                };
                let mut buf = vec![0u8; n];
                if caller.data().rng.fill(&mut buf).is_err() {
                    return -1;
                }
                if mem.write(&mut caller, ptr as usize, &buf).is_err() {
                    return -1;
                }
                n as i32
            },
        )
        .map_err(|e| TransportError::Protocol(format!("bind random_bytes failed: {e}")))?;

    Ok(())
}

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

async fn execute_water_v1_exchange_inner(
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
    let (host, port) = parse_water_upstream_inner(&cfg.upstream_url, allow_loopback_for_test)?;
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
            protector,
            timeout,
            deadline,
            stream: None,
            dialed: false,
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

/// Sandboxed `wasmi` transformer instance with zero host syscalls, fuel metering, and memory caps.
pub struct WasmStreamTransform {
    store: Store<WasmHostState>,
    memory: Memory,
    outbound_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    inbound_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    fuel_per_call: u64,
}

impl WasmStreamTransform {
    pub fn instantiate(
        verified: &VerifiedWasmModule,
        max_memory_bytes: u32,
        fuel_per_call: u64,
    ) -> Result<Self, TransportError> {
        let mem_limit =
            (max_memory_bytes as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
        let fuel = fuel_per_call.clamp(10_000, 50_000_000);

        let mut wasm_cfg = WasmConfig::default();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.wasm_multi_memory(false);
        let engine = Engine::new(&wasm_cfg);
        let module = Module::new(&engine, &verified.wasm_bytes)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;

        // Refuse any module requesting host imports (zero-syscall sandbox).
        if module.imports().next().is_some() {
            return Err(TransportError::Auth(
                "WASM transport modules must not declare host imports".to_string(),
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
            .map_err(|e| TransportError::Protocol(format!("WASM set_fuel failed: {e}")))?;

        let linker: Linker<WasmHostState> = Linker::new(&engine);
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

        if let Ok(init_fn) = instance.get_typed_func::<(), i32>(&store, "water_init") {
            let rc = init_fn
                .call(&mut store, ())
                .map_err(|e| TransportError::Protocol(format!("WASM water_init trapped: {e}")))?;
            if rc != 0 {
                return Err(TransportError::Protocol(format!(
                    "WASM water_init returned non-zero status {rc}"
                )));
            }
        }

        let outbound_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_transform_outbound")
            .ok();
        let inbound_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_transform_inbound")
            .ok();

        Ok(Self {
            store,
            memory,
            outbound_fn,
            inbound_fn,
            fuel_per_call: fuel,
        })
    }

    fn run_transform(
        &mut self,
        is_outbound: bool,
        input: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let Some(func) = (if is_outbound {
            self.outbound_fn
        } else {
            self.inbound_fn
        }) else {
            return Ok(input.to_vec());
        };

        let mut out = Vec::with_capacity(input.len());
        for chunk in input.chunks(SCRATCH_IN_CAP) {
            self.store
                .set_fuel(self.fuel_per_call)
                .map_err(|e| TransportError::Protocol(format!("WASM set_fuel failed: {e}")))?;
            self.memory
                .write(&mut self.store, SCRATCH_IN_PTR, chunk)
                .map_err(|e| TransportError::Protocol(format!("WASM memory write failed: {e}")))?;
            let written = func
                .call(
                    &mut self.store,
                    (
                        SCRATCH_IN_PTR as i32,
                        chunk.len() as i32,
                        SCRATCH_OUT_PTR as i32,
                        SCRATCH_OUT_CAP as i32,
                    ),
                )
                .map_err(|e| TransportError::Protocol(format!("WASM transform trapped: {e}")))?;
            if written < 0 || (written as usize) > SCRATCH_OUT_CAP {
                return Err(TransportError::Protocol(format!(
                    "WASM transform returned invalid length {written}"
                )));
            }
            let mut slice = vec![0u8; written as usize];
            self.memory
                .read(&self.store, SCRATCH_OUT_PTR, &mut slice)
                .map_err(|e| TransportError::Protocol(format!("WASM memory read failed: {e}")))?;
            out.extend_from_slice(&slice);
        }
        Ok(out)
    }

    pub fn transform_outbound(&mut self, input: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.run_transform(true, input)
    }

    pub fn transform_inbound(&mut self, input: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.run_transform(false, input)
    }
}

/// Async stream wrapper applying a sandboxed signed `.wasm` transform on both directions
/// (or acting as a passthrough wrapper when backed by a `WaterV1` exchange bridge).
pub struct WasmTransportStream<S> {
    inner: S,
    transform: Option<Arc<Mutex<WasmStreamTransform>>>,
    read_plain_buf: VecDeque<u8>,
    write_wire_buf: Vec<u8>,
    write_wire_pos: usize,
}

impl<S> WasmTransportStream<S> {
    pub fn new(inner: S, transform: WasmStreamTransform) -> Self {
        Self {
            inner,
            transform: Some(Arc::new(Mutex::new(transform))),
            read_plain_buf: VecDeque::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        }
    }

    pub fn passthrough(inner: S) -> Self {
        Self {
            inner,
            transform: None,
            read_plain_buf: VecDeque::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        }
    }

    fn flush_wire_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_wire_pos < self.write_wire_buf.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_wire_buf[self.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WASM transport closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_wire_pos += n;
                }
            }
        }
        self.write_wire_buf.clear();
        self.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for WasmTransportStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_wire_pos < self.write_wire_buf.len() {
            if let Poll::Ready(Err(e)) = self.flush_wire_buf(cx) {
                return Poll::Ready(Err(e));
            }
        }
        if !self.read_plain_buf.is_empty() {
            let take = buf.remaining().min(self.read_plain_buf.len());
            let (head, tail) = self.read_plain_buf.as_slices();
            let first = take.min(head.len());
            buf.put_slice(&head[..first]);
            if first < take {
                buf.put_slice(&tail[..take - first]);
            }
            self.read_plain_buf.drain(..take);
            return Poll::Ready(Ok(()));
        }

        let mut raw = [0u8; 8192];
        loop {
            let mut raw_buf = ReadBuf::new(&mut raw);
            match Pin::new(&mut self.inner).poll_read(cx, &mut raw_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = raw_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let decoded = if let Some(ref tr) = self.transform {
                        tr.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .transform_inbound(filled)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?
                    } else {
                        filled.to_vec()
                    };
                    if decoded.is_empty() {
                        continue;
                    }
                    let take = buf.remaining().min(decoded.len());
                    buf.put_slice(&decoded[..take]);
                    if take < decoded.len() {
                        self.read_plain_buf.extend(&decoded[take..]);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S> AsyncWrite for WasmTransportStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_wire_pos < self.write_wire_buf.len() {
            match self.flush_wire_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(SCRATCH_IN_CAP);
        let encoded = if let Some(ref tr) = self.transform {
            tr.lock()
                .unwrap_or_else(|e| e.into_inner())
                .transform_outbound(&buf[..take])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        } else {
            buf[..take].to_vec()
        };
        self.write_wire_buf = encoded;
        self.write_wire_pos = 0;
        match self.flush_wire_buf(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_wire_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_wire_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Same as `connect_wasm_transport_with_options`, accepting an `Arc<dyn SocketProtector>`
/// so `WasmAbiMode::WaterV1` can also run as a live streaming duplex bridge.
#[allow(clippy::too_many_arguments)]
pub async fn connect_wasm_transport_with_arc(
    cfg: &WasmTransportConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(WasmTransportStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    if cfg.abi_mode == WasmAbiMode::WaterV1 {
        let verified = verify_signed_wasm_module(cfg)?;
        let (host, port) = parse_and_validate_water_upstream(&cfg.upstream_url)?;
        let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_or_lan_ip(ip) {
                return Err(TransportError::InvalidConfig(format!(
                    "WaterV1 upstream IP {ip} is private/LAN and blocked"
                )));
            }
            if !cfg.allow_ipv6 && ip.is_ipv6() {
                return Err(TransportError::InvalidConfig(
                    "WaterV1 IPv6 upstream disallowed by allow_ipv6=false".to_string(),
                ));
            }
            vec![SocketAddr::new(ip, port)]
        } else {
            crate::wss_relay::resolve_public_host_protected(
                &host,
                port,
                cfg.allow_ipv6,
                timeout,
                protector.as_ref(),
            )
            .await?
        };
        let connected_addr = addrs.into_iter().next().ok_or_else(|| {
            TransportError::InvalidConfig("WaterV1 upstream resolved to no addresses".to_string())
        })?;
        tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
            let mut wasm_cfg = WasmConfig::default();
            wasm_cfg.consume_fuel(true);
            wasm_cfg.wasm_multi_memory(false);
            let engine = Engine::new(&wasm_cfg);
            let module = Module::new(&engine, &verified.wasm_bytes)
                .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;
            validate_water_v1_imports(&module)
        })
        .await
        .map_err(|e| TransportError::Protocol(format!("WaterV1 validate join failed: {e}")))??;

        let (client_io, mut bridge_io) = tokio::io::duplex(65_536);
        let cfg_c = cfg.clone();
        let prot_c = Arc::clone(&protector);
        tokio::spawn(async move {
            let mut buf = vec![0u8; SCRATCH_IN_CAP.min(16_384)];
            loop {
                match bridge_io.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        match execute_water_v1_exchange(
                            &cfg_c,
                            buf[..n].to_vec(),
                            timeout,
                            Arc::clone(&prot_c),
                        )
                        .await
                        {
                            Ok(reply) if !reply.is_empty() => {
                                if bridge_io.write_all(&reply).await.is_err() {
                                    break;
                                }
                                if bridge_io.flush().await.is_err() {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        let meta = RelayConnectMeta {
            connected_addr,
            used_outer_desync: None,
            used_edge_override: false,
            used_cf_clean_edge: false,
        };
        let boxed: BoxedAsyncStream = Box::new(client_io);
        return Ok((WasmTransportStream::passthrough(boxed), meta));
    }
    connect_wasm_transport_with_options(
        cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector.as_ref(),
    )
    .await
}

/// Verifies the Ed25519 signature, instantiates the sandboxed `.wasm` transform, and wraps a
/// `WssRelay` tunnel to `(target_host, target_port)` with Layer 1/2 bypass support.
#[allow(clippy::too_many_arguments)]
pub async fn connect_wasm_transport_with_options(
    cfg: &WasmTransportConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(WasmTransportStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let verified = verify_signed_wasm_module(cfg)?;
    if cfg.abi_mode == WasmAbiMode::WaterV1 {
        let _ = parse_and_validate_water_upstream(&cfg.upstream_url)?;
        return Err(TransportError::InvalidConfig(
            "WaterV1 ABI requires execute_water_v1_exchange".to_string(),
        ));
    }
    let max_mem = cfg.max_memory_bytes;
    let fuel = cfg.fuel_per_call;
    let transform = tokio::task::spawn_blocking(move || {
        WasmStreamTransform::instantiate(&verified, max_mem, fuel)
    })
    .await
    .map_err(|e| TransportError::Protocol(format!("WASM instantiate join failed: {e}")))??;
    let relay_cfg = WssRelayConfig {
        url: cfg.upstream_url.clone(),
        backup_urls: Vec::new(),
        sni_override: cfg.sni_override.clone(),
        auth_token_ref: cfg.auth_token_ref.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
    };
    let (stream, meta) = connect_wss_tcp_relay_with_options(
        &relay_cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
    )
    .await?;
    let boxed: BoxedAsyncStream = Box::new(stream);
    Ok((WasmTransportStream::new(boxed, transform), meta))
}

/// Probes a signed `.wasm` transport node (signature check + sandbox instantiation + relay RTT).
pub async fn probe_wasm_transport(
    cfg: &WasmTransportConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    if cfg.abi_mode == WasmAbiMode::WaterV1 {
        let verified = verify_signed_wasm_module(cfg)?;
        let (host, port) = parse_and_validate_water_upstream(&cfg.upstream_url)?;
        let addrs = crate::wss_relay::resolve_public_host_protected(
            &host,
            port,
            cfg.allow_ipv6,
            timeout,
            protector,
        )
        .await?;
        let wasm_bytes = verified.wasm_bytes;
        tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
            let mut wasm_cfg = WasmConfig::default();
            wasm_cfg.consume_fuel(true);
            wasm_cfg.wasm_multi_memory(false);
            let engine = Engine::new(&wasm_cfg);
            let module = Module::new(&engine, &wasm_bytes)
                .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;
            validate_water_v1_imports(&module)
        })
        .await
        .map_err(|e| TransportError::Protocol(format!("WASM compile join failed: {e}")))??;
        if let Some(&addr) = addrs.first() {
            let _ = crate::socket::connect_tcp_protected(addr, timeout, protector, true).await?;
        }
        return Ok(started.elapsed().as_millis() as u32);
    }
    let stream = connect_wasm_transport_with_options(
        cfg,
        "example.com",
        443,
        auth_token,
        tls_profile,
        &LocalCompatProfile::default(),
        None,
        None,
        true,
        false,
        timeout,
        protector,
    )
    .await
    .map(|(s, _)| s)?;
    let mut inner_tls =
        crate::tls::connect_tls_stream(stream, "example.com", tls_profile, timeout).await?;
    tokio::time::timeout(timeout, async {
        inner_tls
            .write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await?;
        inner_tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("WASM probe write timed out".to_string()))??;
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(timeout, inner_tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("WASM probe read timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "WASM transport did not receive a valid HTTP response".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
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

    fn run_packet_fn(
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

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tokio::net::TcpListener;

    /// Minimal valid WebAssembly binary (no imports, 2 memory pages = 128 KiB) exporting:
    /// - `memory`
    /// - `water_transform_outbound(in_ptr, in_len, out_ptr, out_cap) -> in_len` (XOR 0x5A)
    /// - `water_transform_inbound(in_ptr, in_len, out_ptr, out_cap) -> in_len` (XOR 0x5A)
    fn build_xor_wasm_module() -> Vec<u8> {
        fn push_uleb(out: &mut Vec<u8>, mut val: usize) {
            loop {
                let mut byte = (val & 0x7f) as u8;
                val >>= 7;
                if val != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if val == 0 {
                    break;
                }
            }
        }
        fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
            out.push(id);
            push_uleb(out, payload.len());
            out.extend_from_slice(payload);
        }
        fn push_name(out: &mut Vec<u8>, name: &str) {
            push_uleb(out, name.len());
            out.extend_from_slice(name.as_bytes());
        }

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

        // Type section (1): func (i32, i32, i32, i32) -> i32
        push_section(&mut wasm, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        // Function section (3): 1 func using type 0
        push_section(&mut wasm, 3, &[1, 0]);
        // Memory section (5): 1 memory, min=2 pages, max=4 pages
        push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
        // Export section (7): memory, water_transform_outbound, water_transform_inbound
        let mut exp = vec![3];
        push_name(&mut exp, "memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        push_name(&mut exp, "water_transform_outbound");
        exp.extend_from_slice(&[0x00, 0x00]);
        push_name(&mut exp, "water_transform_inbound");
        exp.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 7, &exp);

        // Code body: local 4 = i = 0; loop while i < in_len: out[i] = in[i] ^ 0x5A; return in_len;
        // Returns -1 if in_len > out_cap.
        let body: Vec<u8> = vec![
            1, 1, 0x7f, // 1 local group: i32 i (idx 4)
            // if in_len > out_cap { return -1; }
            0x20, 0x01, // local.get in_len
            0x20, 0x03, // local.get out_cap
            0x4b, // i32.gt_u
            0x04, 0x40, // if
            0x41, 0x7f, // i32.const -1
            0x0f, // return
            0x0b, // end
            // block $exit
            0x02, 0x40, // loop $top
            0x03, 0x40, 0x20, 0x04, // local.get i
            0x20, 0x01, // local.get in_len
            0x4f, // i32.ge_u
            0x0d, 0x01, // br_if $exit
            // store8(out_ptr + i, load8_u(in_ptr + i) ^ 0x5a)
            0x20, 0x02, 0x20, 0x04, 0x6a, // out_ptr + i
            0x20, 0x00, 0x20, 0x04, 0x6a, // in_ptr + i
            0x2d, 0x00, 0x00, // i32.load8_u
            0x41, 0xda, 0x00, // i32.const 0x5a (signed LEB128!)
            0x73, // i32.xor
            0x3a, 0x00, 0x00, // i32.store8
            // i = i + 1
            0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c, 0x00, // br $top
            0x0b, // end loop
            0x0b, // end block
            0x20, 0x01, // local.get in_len
            0x0b, // end func
        ];
        let mut code_sec = vec![1];
        push_uleb(&mut code_sec, body.len());
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);
        wasm
    }

    fn build_infinite_loop_wasm_module() -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        wasm.extend_from_slice(&[1, 9, 1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // type
        wasm.extend_from_slice(&[3, 2, 1, 0]); // func
        wasm.extend_from_slice(&[5, 4, 1, 0x01, 0x02, 0x04]); // mem 2..4 pages
        let mut exp = vec![2, 6];
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00, 24]);
        exp.extend_from_slice(b"water_transform_outbound");
        exp.extend_from_slice(&[0x00, 0x00]);
        wasm.push(7);
        wasm.push(exp.len() as u8);
        wasm.extend_from_slice(&exp);
        // loop { br 0 }
        let body = [0u8, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b];
        wasm.push(10);
        wasm.push((body.len() + 2) as u8);
        wasm.push(1);
        wasm.push(body.len() as u8);
        wasm.extend_from_slice(&body);
        wasm
    }

    fn sign_cfg(wasm: &[u8]) -> WasmTransportConfig {
        let rng = SystemRandom::new();
        let Ok(pkcs8) = Ed25519KeyPair::generate_pkcs8(&rng) else {
            panic!("keygen failed");
        };
        let Ok(kp) = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) else {
            panic!("from_pkcs8 failed");
        };
        let sig = kp.sign(wasm);
        WasmTransportConfig {
            upstream_url: "wss://relay.example.com/water".to_string(),
            module_base64: base64::engine::general_purpose::STANDARD.encode(wasm),
            signature_hex: hex::encode(sig.as_ref()),
            trusted_signer_pubkeys_hex: vec![hex::encode(kp.public_key().as_ref())],
            abi_mode: WasmAbiMode::ByteFilter,
            sni_override: None,
            auth_token_ref: None,
            desync_mode: bootfi_model::TcpDesyncMode::Auto,
            allow_ipv6: false,
            max_memory_bytes: 4 * 1024 * 1024,
            fuel_per_call: 50_000,
        }
    }

    #[test]
    fn wasm_signature_verification_and_fuel_sandbox() {
        let wasm = build_xor_wasm_module();
        let cfg = sign_cfg(&wasm);
        let verified = match verify_signed_wasm_module(&cfg) {
            Ok(v) => v,
            Err(e) => panic!("expected valid signature: {e}"),
        };
        let mut tr = match WasmStreamTransform::instantiate(
            &verified,
            cfg.max_memory_bytes,
            cfg.fuel_per_call,
        ) {
            Ok(t) => t,
            Err(e) => panic!("instantiate failed: {e}"),
        };
        let out = match tr.transform_outbound(b"hello") {
            Ok(v) => v,
            Err(e) => panic!("outbound failed: {e}"),
        };
        assert_eq!(out, b"hello".iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>());
        let back = match tr.transform_inbound(&out) {
            Ok(v) => v,
            Err(e) => panic!("inbound failed: {e}"),
        };
        assert_eq!(back, b"hello");

        // Tamper 1 byte -> MUST reject signature.
        let mut tampered_bytes = wasm.clone();
        tampered_bytes[wasm.len() - 2] ^= 0x01;
        let mut tampered = cfg.clone();
        tampered.module_base64 = base64::engine::general_purpose::STANDARD.encode(&tampered_bytes);
        assert!(matches!(
            verify_signed_wasm_module(&tampered),
            Err(TransportError::Auth(_))
        ));

        // Wrong pinned key -> MUST reject.
        let mut wrong_key = cfg.clone();
        wrong_key.trusted_signer_pubkeys_hex = vec!["00".repeat(32)];
        assert!(matches!(
            verify_signed_wasm_module(&wrong_key),
            Err(TransportError::Auth(_))
        ));

        // Infinite loop module -> MUST trap cleanly on fuel limit.
        let loop_wasm = build_infinite_loop_wasm_module();
        let loop_cfg = sign_cfg(&loop_wasm);
        let Ok(loop_ver) = verify_signed_wasm_module(&loop_cfg) else {
            panic!("verify loop failed");
        };
        let mut loop_tr = match WasmStreamTransform::instantiate(&loop_ver, 4 * 1024 * 1024, 10_000)
        {
            Ok(t) => t,
            Err(e) => panic!("instantiate loop failed: {e}"),
        };
        assert!(loop_tr.transform_outbound(b"x").is_err());
    }

    #[tokio::test]
    async fn wasm_stream_transforms_bytes_over_loopback_tcp() {
        let wasm = build_xor_wasm_module();
        let cfg = sign_cfg(&wasm);
        let Ok(verified) = verify_signed_wasm_module(&cfg) else {
            panic!("verify failed");
        };
        let Ok(tr) = WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, 200_000)
        else {
            panic!("instantiate failed");
        };

        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr failed");
        };
        let srv = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return Vec::new();
            };
            let mut buf = [0u8; 64];
            let Ok(n) = s.read(&mut buf).await else {
                return Vec::new();
            };
            let _ = s.write_all(&buf[..n]).await;
            buf[..n].to_vec()
        });

        let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
            panic!("connect failed");
        };
        let mut ws = WasmTransportStream::new(tcp, tr);
        if let Err(e) = ws.write_all(b"bootfi-water").await {
            panic!("write failed: {e}");
        }
        let _ = ws.flush().await;
        let mut got = [0u8; 12];
        if let Err(e) = ws.read_exact(&mut got).await {
            panic!("read failed: {e}");
        }
        assert_eq!(&got, b"bootfi-water");
        let wire = srv.await.unwrap_or_default();
        assert_eq!(
            wire,
            b"bootfi-water"
                .iter()
                .map(|b| b ^ 0x5a)
                .collect::<Vec<u8>>()
        );
    }

    fn build_water_v1_dialer_module() -> Vec<u8> {
        fn push_uleb(out: &mut Vec<u8>, mut val: usize) {
            loop {
                let mut byte = (val & 0x7f) as u8;
                val >>= 7;
                if val != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if val == 0 {
                    break;
                }
            }
        }
        fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
            out.push(id);
            push_uleb(out, payload.len());
            out.extend_from_slice(payload);
        }
        fn push_name(out: &mut Vec<u8>, name: &str) {
            push_uleb(out, name.len());
            out.extend_from_slice(name.as_bytes());
        }

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section (1):
        // 0: () -> i32
        // 1: (i32, i32, i32) -> i32
        // 2: (i32, i32) -> i32
        // 3: (i32, i32, i32, i32) -> i32
        push_section(
            &mut wasm,
            1,
            &[
                4, 0x60, 0, 1, 0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1,
                0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            ],
        );
        // Import section (2): water.{dial_upstream, sock_write, sock_read, random_bytes}
        let mut imp = vec![4];
        push_name(&mut imp, "water");
        push_name(&mut imp, "dial_upstream");
        imp.extend_from_slice(&[0x00, 0x00]); // func idx 0 -> type 0
        push_name(&mut imp, "water");
        push_name(&mut imp, "sock_write");
        imp.extend_from_slice(&[0x00, 0x01]); // func idx 1 -> type 1
        push_name(&mut imp, "water");
        push_name(&mut imp, "sock_read");
        imp.extend_from_slice(&[0x00, 0x01]); // func idx 2 -> type 1
        push_name(&mut imp, "water");
        push_name(&mut imp, "random_bytes");
        imp.extend_from_slice(&[0x00, 0x02]); // func idx 3 -> type 2
        push_section(&mut wasm, 2, &imp);
        // Function section (3): 1 defined func (idx 4) -> type 3
        push_section(&mut wasm, 3, &[1, 3]);
        // Memory section (5): min=2 pages, max=4 pages
        push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
        // Export section (7): memory, water_exchange
        let mut exp = vec![2];
        push_name(&mut exp, "memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        push_name(&mut exp, "water_exchange");
        exp.extend_from_slice(&[0x00, 0x04]);
        push_section(&mut wasm, 7, &exp);
        // Code body for water_exchange(in_ptr=0, in_len=1, out_ptr=2, out_cap=3) -> i32:
        // Calls random_bytes(40960, 4), dial_upstream() -> h(local 4),
        // sock_write(h, in_ptr, in_len), sock_read(h, out_ptr, out_cap) -> return read len.
        let body: Vec<u8> = vec![
            1, 1, 0x7f, // local 4: handle
            // _ = random_bytes(40960, 4)
            0x41, 0x80, 0xc0, 0x02, // i32.const 40960 (ULEB/SLEB: 0xa000 = 40960)
            0x41, 0x04, // i32.const 4
            0x10, 0x03, // call random_bytes
            0x1a, // drop
            // handle = dial_upstream()
            0x10, 0x00, // call dial_upstream
            0x21, 0x04, // local.set 4
            // _ = sock_write(handle, in_ptr, in_len)
            0x20, 0x04, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, // call sock_write
            0x1a, // drop
            // return sock_read(handle, out_ptr, out_cap)
            0x20, 0x04, 0x20, 0x02, 0x20, 0x03, 0x10, 0x02, // call sock_read
            0x0b,
        ];
        let mut code_sec = vec![1];
        push_uleb(&mut code_sec, body.len());
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);
        wasm
    }

    fn build_unauthorized_import_wasm_module() -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]); // type () -> i32
        let mut imp = vec![1, 21];
        imp.extend_from_slice(b"wasi_snapshot_preview1");
        imp[1] = 22;
        imp.push(8);
        imp.extend_from_slice(b"fd_write");
        imp.extend_from_slice(&[0x00, 0x00]);
        wasm.push(2);
        wasm.push(imp.len() as u8);
        wasm.extend_from_slice(&imp);
        wasm.extend_from_slice(&[5, 4, 1, 0x01, 0x02, 0x04]);
        let mut exp = vec![1, 6];
        exp.extend_from_slice(b"memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        wasm.push(7);
        wasm.push(exp.len() as u8);
        wasm.extend_from_slice(&exp);
        wasm
    }

    #[tokio::test]
    async fn water_v1_capability_sandbox_echoes_and_enforces_security_boundaries() {
        let wasm = build_water_v1_dialer_module();
        let mut cfg = sign_cfg(&wasm);
        cfg.abi_mode = WasmAbiMode::WaterV1;

        // Public API MUST reject private/loopback upstream URLs (SSRF guard).
        cfg.upstream_url = "tcp://127.0.0.1:443".to_string();
        assert!(matches!(
            parse_and_validate_water_upstream(&cfg.upstream_url),
            Err(TransportError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_and_validate_water_upstream("tcp://10.0.0.1:443"),
            Err(TransportError::InvalidConfig(_))
        ));
        assert!(matches!(
            execute_water_v1_exchange(
                &cfg,
                b"ping".to_vec(),
                Duration::from_secs(1),
                Arc::new(crate::NoopProtector)
            )
            .await,
            Err(TransportError::InvalidConfig(_))
        ));

        // Unauthorized import (e.g. WASI) MUST fail with Auth.
        let bad_imp_wasm = build_unauthorized_import_wasm_module();
        let mut bad_imp_cfg = sign_cfg(&bad_imp_wasm);
        bad_imp_cfg.abi_mode = WasmAbiMode::WaterV1;
        bad_imp_cfg.upstream_url = "tcp://203.0.113.10:443".to_string();
        assert!(matches!(
            execute_water_v1_exchange_inner(
                &bad_imp_cfg,
                b"ping".to_vec(),
                Duration::from_secs(1),
                Arc::new(crate::NoopProtector),
                true,
            )
            .await,
            Err(TransportError::Auth(_))
        ));

        // Signed WaterV1 module running on spawn_blocking over loopback TCP echoes payload.
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr failed");
        };
        let srv = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let mut reply = b"ack:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&reply).await;
            }
        });
        cfg.upstream_url = format!("tcp://{addr}");
        let res = execute_water_v1_exchange_inner(
            &cfg,
            b"water-v1-ok".to_vec(),
            Duration::from_secs(2),
            Arc::new(crate::NoopProtector),
            true,
        )
        .await;
        let _ = srv.await;
        match res {
            Ok(out) => assert_eq!(out, b"ack:water-v1-ok"),
            Err(e) => panic!("expected WaterV1 loopback echo, got: {e}"),
        }
    }

    /// Minimal hand-assembled valid WASM binary exporting:
    /// - `memory` (2 pages = 128 KiB)
    /// - `obfs_encode_packet(in_ptr, in_len, out_ptr, out_cap) -> i32` (XORs each byte with 0x5A)
    /// - `obfs_decode_packet(in_ptr, in_len, out_ptr, out_cap) -> i32` (XORs each byte with 0x5A)
    /// - `obfs_padding_hint(len) -> i32` (returns 16)
    fn build_xor_obfs_wasm_module() -> Vec<u8> {
        fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
            out.push(id);
            push_uleb(out, payload.len() as u32);
            out.extend_from_slice(payload);
        }
        fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
            loop {
                let mut byte = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if v == 0 {
                    break;
                }
            }
        }
        fn push_str(out: &mut Vec<u8>, s: &str) {
            push_uleb(out, s.len() as u32);
            out.extend_from_slice(s.as_bytes());
        }

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

        // Type section (id=1): 2 types
        // type 0: (i32, i32, i32, i32) -> i32
        // type 1: (i32) -> i32
        let mut type_sec = vec![2];
        type_sec.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        type_sec.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
        push_section(&mut wasm, 1, &type_sec);

        // Function section (id=3): 3 functions -> [type 0, type 0, type 1]
        push_section(&mut wasm, 3, &[3, 0, 0, 1]);

        // Memory section (id=5): 1 memory, min=2 pages
        push_section(&mut wasm, 5, &[1, 0x00, 2]);

        // Export section (id=7): memory, obfs_encode_packet (fn 0), obfs_decode_packet (fn 1), obfs_padding_hint (fn 2)
        let mut exp = vec![4];
        push_str(&mut exp, "memory");
        exp.extend_from_slice(&[0x02, 0]);
        push_str(&mut exp, "obfs_encode_packet");
        exp.extend_from_slice(&[0x00, 0]);
        push_str(&mut exp, "obfs_decode_packet");
        exp.extend_from_slice(&[0x00, 1]);
        push_str(&mut exp, "obfs_padding_hint");
        exp.extend_from_slice(&[0x00, 2]);
        push_section(&mut wasm, 7, &exp);

        // XOR loop body: params 0=in_ptr, 1=in_len, 2=out_ptr, 3=out_cap; local 4=i (i32)
        let mut xor_body = Vec::new();
        xor_body.extend_from_slice(&[1, 1, 0x7f]); // 1 local of type i32 (idx 4)
                                                   // block $done
        xor_body.extend_from_slice(&[0x02, 0x40]);
        // loop $lp
        xor_body.extend_from_slice(&[0x03, 0x40]);
        // br_if $done (i >= in_len)
        xor_body.extend_from_slice(&[0x20, 4, 0x20, 1, 0x4e, 0x0d, 1]);
        // store8(out_ptr + i, load8_u(in_ptr + i) ^ 0x5A)
        xor_body.extend_from_slice(&[0x20, 2, 0x20, 4, 0x6a]); // out_ptr + i
        xor_body.extend_from_slice(&[0x20, 0, 0x20, 4, 0x6a, 0x2d, 0x00, 0x00]); // i32.load8_u
        xor_body.extend_from_slice(&[0x41, 0xda, 0x00, 0x73]); // i32.const 0x5A (signed LEB128 = 0xda 0x00), i32.xor
        xor_body.extend_from_slice(&[0x3a, 0x00, 0x00]); // i32.store8
                                                         // i = i + 1
        xor_body.extend_from_slice(&[0x20, 4, 0x41, 1, 0x6a, 0x21, 4]);
        // br $lp
        xor_body.extend_from_slice(&[0x0c, 0]);
        // end loop, end block
        xor_body.extend_from_slice(&[0x0b, 0x0b]);
        // return in_len
        xor_body.extend_from_slice(&[0x20, 1, 0x0b]);

        // padding_hint body: return 16
        let pad_body = vec![0, 0x41, 16, 0x0b];

        // Code section (id=10): 3 function bodies
        let mut code_sec = vec![3];
        for body in [&xor_body, &xor_body, &pad_body] {
            push_uleb(&mut code_sec, body.len() as u32);
            code_sec.extend_from_slice(body);
        }
        push_section(&mut wasm, 10, &code_sec);
        wasm
    }

    #[test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    fn wasm_obfs_filter_verifies_ed25519_and_roundtrips_packets() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let wasm = build_xor_obfs_wasm_module();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
        let pub_hex = hex::encode(kp.public_key().as_ref());
        let sig_hex = hex::encode(kp.sign(&wasm).as_ref());

        // Unsigned / wrong signature must fail closed.
        assert!(
            verify_signed_wasm_bytes(&wasm, &"00".repeat(64), std::slice::from_ref(&pub_hex))
                .is_err()
        );

        let verified = verify_signed_wasm_bytes(&wasm, &sig_hex, &[pub_hex]).expect("verify");
        let mut filter = WasmObfsFilter::instantiate(&verified, 256 * 1024, 500_000, 0x1234_5678)
            .expect("instantiate obfs");

        let plain = b"WireGuardHandshakePacket-1234";
        let obfs = filter.encode_packet(plain).expect("encode");
        assert_ne!(obfs, plain);
        assert_eq!(obfs.len(), plain.len());
        let decoded = filter.decode_packet(&obfs).expect("decode");
        assert_eq!(decoded, plain);
        assert_eq!(filter.padding_hint(plain.len()), Some(16));
    }

    #[tokio::test]
    async fn iter3_wasm_transport_stream_flushes_pending_write_during_poll_read() {
        let wasm = build_xor_wasm_module();
        let cfg = sign_cfg(&wasm);
        let Ok(verified) = verify_signed_wasm_module(&cfg) else {
            panic!("verify failed");
        };
        let Ok(tr) =
            WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, cfg.fuel_per_call)
        else {
            panic!("instantiate failed");
        };
        let (client, mut server) = tokio::io::duplex(4);
        let mut ws = WasmTransportStream::new(client, tr);
        let payload = b"0123456789abcdef";
        let expected_wire: Vec<u8> = payload.iter().map(|b| b ^ 0x5a).collect();

        let peer = tokio::spawn(async move {
            let mut buf = vec![0u8; payload.len()];
            let _ = server.read_exact(&mut buf).await;
            assert_eq!(buf, expected_wire);
            let _ = server.write_all(&buf).await;
        });

        // Deliberately do NOT call flush() before read_exact().
        if let Err(e) = ws.write_all(payload).await {
            panic!("write_all failed: {e}");
        }
        let mut reply = vec![0u8; payload.len()];
        let read_res =
            tokio::time::timeout(Duration::from_secs(2), ws.read_exact(&mut reply)).await;
        assert!(matches!(read_res, Ok(Ok(_))));
        assert_eq!(reply, payload);
        let _ = peer.await;
    }
}
