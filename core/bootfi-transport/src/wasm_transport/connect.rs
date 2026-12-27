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

/// Same as `connect_wasm_transport_with_options`, accepting an `Arc<dyn SocketProtector>`
/// so `WasmAbiMode::WaterV1` runs as a persistent streaming duplex session (compiling WASM,
/// verifying Ed25519, and resolving DNS once per connection instead of per chunk).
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
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), TransportError>>();
        let prot_c = Arc::clone(&protector);
        let sni_c = host.clone();

        tokio::task::spawn_blocking(move || {
            let mem_limit = (max_mem as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
            let mut wasm_cfg = WasmConfig::default();
            wasm_cfg.consume_fuel(true);
            wasm_cfg.wasm_multi_memory(false);
            let engine = Engine::new(&wasm_cfg);
            let module = match Module::new(&engine, &verified.wasm_bytes) {
                Ok(m) => m,
                Err(e) => {
                    let _ = ready_tx.send(Err(TransportError::InvalidConfig(format!(
                        "WASM compile failed: {e}"
                    ))));
                    return;
                }
            };
            if let Err(e) = validate_water_v1_imports(&module) {
                let _ = ready_tx.send(Err(e));
                return;
            }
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
                timeout,
                deadline: Instant::now() + timeout,
                stream: None,
                rng: SystemRandom::new(),
            };
            let mut store = Store::new(&engine, state);
            store.limiter(|s| &mut s.limits);
            if let Err(e) = store.set_fuel(fuel_cap) {
                let _ = ready_tx.send(Err(TransportError::Protocol(format!(
                    "WASM set_fuel failed: {e}"
                ))));
                return;
            }
            let mut linker: Linker<WaterV1HostState> = Linker::new(&engine);
            if let Err(e) = register_water_v1_imports(&mut linker) {
                let _ = ready_tx.send(Err(e));
                return;
            }
            let instance = match linker
                .instantiate(&mut store, &module)
                .and_then(|p| p.start(&mut store))
            {
                Ok(i) => i,
                Err(e) => {
                    let _ = ready_tx.send(Err(TransportError::InvalidConfig(format!(
                        "WaterV1 instantiate/start failed: {e}"
                    ))));
                    return;
                }
            };
            let Some(memory) = instance.get_memory(&store, "memory") else {
                let _ = ready_tx.send(Err(TransportError::InvalidConfig(
                    "WASM module must export 'memory'".to_string(),
                )));
                return;
            };
            if memory.data_size(&store) < MIN_LINEAR_MEMORY_BYTES {
                let _ = ready_tx.send(Err(TransportError::InvalidConfig(format!(
                    "WASM linear memory must be at least {MIN_LINEAR_MEMORY_BYTES} bytes (2 pages)"
                ))));
                return;
            }
            if let Ok(init_fn) = instance.get_typed_func::<(), i32>(&store, "water_init") {
                match init_fn.call(&mut store, ()) {
                    Ok(0) => {}
                    Ok(rc) => {
                        let _ = ready_tx.send(Err(TransportError::Protocol(format!(
                            "water_init returned {rc}"
                        ))));
                        return;
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(TransportError::Protocol(format!(
                            "water_init trapped: {e}"
                        ))));
                        return;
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
                let _ = ready_tx.send(Err(TransportError::InvalidConfig(
                    "WaterV1 module must export 'water_exchange' or ('water_send'+'water_recv')"
                        .to_string(),
                )));
                return;
            }
            let _ = ready_tx.send(Ok(()));

            let mut tx_closed = false;
            loop {
                let mut did_work = false;
                while !tx_closed {
                    match out_rx.try_recv() {
                        Ok(chunk) => {
                            did_work = true;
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
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            tx_closed = true;
                            break;
                        }
                    }
                }
                if let Some(ref rfn) = recv_fn {
                    store.data_mut().deadline = Instant::now() + Duration::from_millis(80);
                    let _ = store.set_fuel(fuel_cap);
                    if let Ok(n) =
                        rfn.call(&mut store, (SCRATCH_OUT_PTR as i32, SCRATCH_OUT_CAP as i32))
                    {
                        if n > 0 && (n as usize) <= SCRATCH_OUT_CAP {
                            did_work = true;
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
                if tx_closed && recv_fn.is_none() {
                    return;
                }
                if tx_closed && in_tx.is_closed() {
                    return;
                }
                if !did_work {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        ready_rx.await.map_err(|_| {
            TransportError::Protocol("WaterV1 worker exited during init".to_string())
        })??;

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
