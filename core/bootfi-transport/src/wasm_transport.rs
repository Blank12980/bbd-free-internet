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
    LocalCompatProfile, WasmTransportConfig, WssRelayConfig, MAX_WASM_MODULE_BYTES,
};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use wasmi::{
    Config as WasmConfig, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedFunc,
};

const SCRATCH_IN_PTR: usize = 0;
const SCRATCH_IN_CAP: usize = 32_768;
const SCRATCH_OUT_PTR: usize = 65_536;
const SCRATCH_OUT_CAP: usize = 65_536;
const MIN_LINEAR_MEMORY_BYTES: usize = SCRATCH_OUT_PTR + SCRATCH_OUT_CAP;

struct WasmHostState {
    limits: StoreLimits,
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
            .tables(2)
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

/// Async stream wrapper applying a sandboxed signed `.wasm` transform on both directions.
pub struct WasmTransportStream<S> {
    inner: S,
    transform: Arc<Mutex<WasmStreamTransform>>,
    read_plain_buf: VecDeque<u8>,
    write_wire_buf: Vec<u8>,
    write_wire_pos: usize,
    pending_app_bytes: usize,
}

impl<S> WasmTransportStream<S> {
    pub fn new(inner: S, transform: WasmStreamTransform) -> Self {
        Self {
            inner,
            transform: Arc::new(Mutex::new(transform)),
            read_plain_buf: VecDeque::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
            pending_app_bytes: 0,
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
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
        let mut raw_buf = ReadBuf::new(&mut raw);
        match Pin::new(&mut self.inner).poll_read(cx, &mut raw_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let filled = raw_buf.filled();
                if filled.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let decoded = self
                    .transform
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .transform_inbound(filled)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let take = buf.remaining().min(decoded.len());
                buf.put_slice(&decoded[..take]);
                if take < decoded.len() {
                    self.read_plain_buf.extend(&decoded[take..]);
                }
                Poll::Ready(Ok(()))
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
        let encoded = self
            .transform
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transform_outbound(&buf[..take])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.write_wire_buf = encoded;
        self.write_wire_pos = 0;
        self.pending_app_bytes = take;
        match self.flush_wire_buf(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => {
                self.pending_app_bytes = 0;
                Poll::Ready(Ok(take))
            }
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
    let transform =
        WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, cfg.fuel_per_call)?;
    let relay_cfg = WssRelayConfig {
        url: cfg.upstream_url.clone(),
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
    tokio::time::timeout(
        timeout,
        inner_tls.write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),
    )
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
}
