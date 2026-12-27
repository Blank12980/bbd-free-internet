use super::{
    MIN_LINEAR_MEMORY_BYTES, SCRATCH_IN_CAP, SCRATCH_IN_PTR, SCRATCH_OUT_CAP, SCRATCH_OUT_PTR,
};

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{connect_wss_tcp_relay_with_options, BoxedAsyncStream, RelayConnectMeta};
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, WasmAbiMode, WasmTransportConfig, WssRelayConfig,
};
use ring::rand::SystemRandom;
use std::io::{self};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmi::{Config as WasmConfig, Engine, Linker, Module, Store, StoreLimitsBuilder};

use super::stream::*;
use super::verify::*;
use super::water_host::*;

/// Input bundle for `connect_wasm_transport_with_arc` and `connect_wasm_transport_with_options`.
pub struct WasmTransportConnectReq<'a> {
    pub cfg: &'a WasmTransportConfig,
    pub target_host: &'a str,
    pub target_port: u16,
    pub auth_token: Option<&'a str>,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub edge_override: Option<SocketAddr>,
    pub outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    pub allow_cf_edge_discovery: bool,
    pub allow_outer_desync_cascade: bool,
    pub timeout: Duration,
}

/// Same as `connect_wasm_transport_with_options`, accepting an `Arc<dyn SocketProtector>`
/// so `WasmAbiMode::WaterV1` runs as a persistent streaming duplex session (compiling WASM,
/// verifying Ed25519, and resolving DNS once per connection instead of per chunk).
pub async fn connect_wasm_transport_with_arc(
    req: WasmTransportConnectReq<'_>,
    protector: Arc<dyn SocketProtector>,
) -> Result<(WasmTransportStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let WasmTransportConnectReq {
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
    } = req;
    if cfg.abi_mode == WasmAbiMode::WaterV1 {
        let verified = verify_signed_wasm_module(cfg)?;
        let (use_tls, host, port) = parse_water_upstream_inner(&cfg.upstream_url, false)?;
        let tls_config = if use_tls {
            Some(build_water_tls_config()?)
        } else {
            None
        };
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
        let connected_addr = addrs.first().copied().ok_or_else(|| {
            TransportError::InvalidConfig("WaterV1 upstream resolved to no addresses".to_string())
        })?;
        let max_mem = cfg.max_memory_bytes;
        let fuel_cap = cfg.fuel_per_call.clamp(10_000, 50_000_000);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<io::Result<Vec<u8>>>(32);
        let prot_c = Arc::clone(&protector);
        let sni_c = host.clone();
        let rt_handle = tokio::runtime::Handle::current();

        let (mut store, memory, send_fn, recv_fn, exchange_fn) =
            tokio::task::spawn_blocking(move || -> Result<_, TransportError> {
                let mem_limit = (max_mem as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
                let mut wasm_cfg = WasmConfig::default();
                wasm_cfg.consume_fuel(true);
                wasm_cfg.wasm_multi_memory(false);
                let engine = Engine::new(&wasm_cfg);
                let module = Module::new(&engine, &verified.wasm_bytes)
                    .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;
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
                    upstream_addrs: addrs,
                    upstream_use_tls: use_tls,
                    upstream_sni: sni_c,
                    tls_config,
                    protector: prot_c,
                    rt_handle,
                    timeout,
                    deadline: Instant::now() + timeout,
                    stream: None,
                    block_on_io: false,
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
                    .and_then(|p| p.start(&mut store))
                    .map_err(|e| {
                        TransportError::InvalidConfig(format!("WaterV1 instantiate/start failed: {e}"))
                    })?;
                let memory = instance.get_memory(&store, "memory").ok_or_else(|| {
                    TransportError::InvalidConfig("WASM module must export 'memory'".to_string())
                })?;
                if memory.data_size(&store) < MIN_LINEAR_MEMORY_BYTES {
                    return Err(TransportError::InvalidConfig(format!(
                        "WASM linear memory must be at least {MIN_LINEAR_MEMORY_BYTES} bytes (2 pages)"
                    )));
                }
                if let Ok(init_fn) = instance.get_typed_func::<(), i32>(&store, "water_init") {
                    match init_fn.call(&mut store, ()) {
                        Ok(0) => {}
                        Ok(rc) => {
                            return Err(TransportError::Protocol(format!(
                                "water_init returned {rc}"
                            )));
                        }
                        Err(e) => {
                            return Err(TransportError::Protocol(format!(
                                "water_init trapped: {e}"
                            )));
                        }
                    }
                }
                let send_fn = instance
                    .get_typed_func::<(i32, i32), i32>(&store, "water_send")
                    .ok();
                let recv_fn = instance
                    .get_typed_func::<(i32, i32), i32>(&store, "water_recv")
                    .ok();
                let exchange_fn = instance
                    .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_exchange")
                    .ok();
                if !(send_fn.is_some() && recv_fn.is_some()) && exchange_fn.is_none() {
                    return Err(TransportError::InvalidConfig(
                        "WaterV1 module must export 'water_exchange' or ('water_send'+'water_recv')"
                            .to_string(),
                    ));
                }
                Ok((store, memory, send_fn, recv_fn, exchange_fn))
            })
            .await
            .map_err(|_| {
                TransportError::Protocol("WaterV1 worker exited during init".to_string())
            })??;

        tokio::spawn(async move {
            let mut tx_closed = false;
            let mut queued_out: Option<Vec<u8>> = None;
            let mut idle_backoff_ms = 5u64;
            loop {
                let mut did_work = false;
                while !tx_closed {
                    let next = if let Some(c) = queued_out.take() {
                        Ok(c)
                    } else {
                        out_rx.try_recv().map_err(|e| match e {
                            tokio::sync::mpsc::error::TryRecvError::Empty => true,
                            tokio::sync::mpsc::error::TryRecvError::Disconnected => false,
                        })
                    };
                    match next {
                        Ok(chunk) => {
                            did_work = true;
                            idle_backoff_ms = 5;
                            let send_slice = &chunk[..chunk.len().min(SCRATCH_IN_CAP)];
                            store.data_mut().deadline = Instant::now() + timeout;
                            if store.set_fuel(fuel_cap).is_err() {
                                let _ = in_tx.try_send(Err(io::Error::other("fuel reset failed")));
                                return;
                            }
                            if memory
                                .write(&mut store, SCRATCH_IN_PTR, send_slice)
                                .is_err()
                            {
                                let _ =
                                    in_tx.try_send(Err(io::Error::other("memory write failed")));
                                return;
                            }
                            if let Some(ref sfn) = send_fn {
                                match sfn.call(
                                    &mut store,
                                    (SCRATCH_IN_PTR as i32, send_slice.len() as i32),
                                ) {
                                    Ok(n) if n >= 0 => {}
                                    _ => {
                                        let _ = in_tx
                                            .try_send(Err(io::Error::other("water_send failed")));
                                        return;
                                    }
                                }
                            } else if let Some(ref ex) = exchange_fn {
                                match ex.call(
                                    &mut store,
                                    (
                                        SCRATCH_IN_PTR as i32,
                                        send_slice.len() as i32,
                                        SCRATCH_OUT_PTR as i32,
                                        SCRATCH_OUT_CAP as i32,
                                    ),
                                ) {
                                    Ok(written)
                                        if written >= 0
                                            && (written as usize) <= SCRATCH_OUT_CAP =>
                                    {
                                        if written > 0 {
                                            let mut reply = vec![0u8; written as usize];
                                            if memory
                                                .read(&store, SCRATCH_OUT_PTR, &mut reply)
                                                .is_ok()
                                            {
                                                let _ = in_tx.try_send(Ok(reply));
                                            }
                                        }
                                    }
                                    _ => {
                                        let _ = in_tx.try_send(Err(io::Error::other(
                                            "water_exchange failed",
                                        )));
                                        return;
                                    }
                                }
                            }
                        }
                        Err(true) => break,
                        Err(false) => {
                            tx_closed = true;
                            break;
                        }
                    }
                }
                if let Some(ref rfn) = recv_fn {
                    store.data_mut().deadline = Instant::now() + timeout;
                    let _ = store.set_fuel(fuel_cap);
                    if let Ok(n) =
                        rfn.call(&mut store, (SCRATCH_OUT_PTR as i32, SCRATCH_OUT_CAP as i32))
                    {
                        if n > 0 && (n as usize) <= SCRATCH_OUT_CAP {
                            did_work = true;
                            idle_backoff_ms = 5;
                            let mut reply = vec![0u8; n as usize];
                            if memory.read(&store, SCRATCH_OUT_PTR, &mut reply).is_ok()
                                && in_tx.try_send(Ok(reply)).is_err()
                            {
                                return;
                            }
                        } else if n == 0 {
                            let _ = in_tx.try_send(Ok(Vec::new()));
                            return;
                        }
                    }
                }
                if tx_closed && (recv_fn.is_none() || in_tx.is_closed()) {
                    return;
                }
                if !did_work {
                    let tcp_arc = store.data().stream.as_ref().map(|s| s.tcp_arc());
                    if let Some(tcp) = tcp_arc {
                        tokio::select! {
                            maybe_out = out_rx.recv(), if !tx_closed => {
                                match maybe_out {
                                    Some(c) => queued_out = Some(c),
                                    None => tx_closed = true,
                                }
                            }
                            _ = tcp.readable() => {}
                        }
                    } else {
                        let delay = Duration::from_millis(idle_backoff_ms);
                        idle_backoff_ms = (idle_backoff_ms * 4).min(250);
                        tokio::select! {
                            maybe_out = out_rx.recv(), if !tx_closed => {
                                match maybe_out {
                                    Some(c) => {
                                        idle_backoff_ms = 5;
                                        queued_out = Some(c);
                                    }
                                    None => tx_closed = true,
                                }
                            }
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        });

        let (client_io, bridge_io) = tokio::io::duplex(65_536);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        tokio::spawn(async move {
            let mut buf = vec![0u8; SCRATCH_IN_CAP.min(16_384)];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            while let Some(item) = in_rx.recv().await {
                match item {
                    Ok(reply) if reply.is_empty() => break,
                    Ok(reply) => {
                        if bridge_wr.write_all(&reply).await.is_err()
                            || bridge_wr.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = bridge_wr.shutdown().await;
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
        WasmTransportConnectReq {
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
        },
        protector.as_ref(),
    )
    .await
}

/// Verifies the Ed25519 signature, instantiates the sandboxed `.wasm` transform, and wraps a
/// `WssRelay` tunnel to `(target_host, target_port)` with Layer 1/2 bypass support.
pub async fn connect_wasm_transport_with_options(
    req: WasmTransportConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<(WasmTransportStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let WasmTransportConnectReq {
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
    } = req;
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
        crate::wss_relay::WssRelayConnectReq {
            cfg: &relay_cfg,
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
        },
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
    let compat = LocalCompatProfile::default();
    let stream = connect_wasm_transport_with_options(
        WasmTransportConnectReq {
            cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token,
            tls_profile,
            compat: &compat,
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout,
        },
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
