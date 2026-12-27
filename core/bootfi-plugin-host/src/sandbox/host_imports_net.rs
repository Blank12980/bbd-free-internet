use super::host_state::{
    charge_fuel_and_deadline, protect_std_socket, read_guest_bytes, read_guest_utf8,
    write_guest_bytes, HostStream, WasmHostState, HOST_SOCKET_POLL_READ_TIMEOUT, MAX_HOST_IO_BYTES,
    MAX_HOST_UDP_BYTES,
};
use crate::net_bridge::{validate_host_against_scope, validate_host_port_against_scope};
use bootfi_model::is_private_or_lan_ip;
use bootfi_plugin_api::{
    PluginCapability, PluginError, PluginManifest, HOST_DNS_RESOLVE, HOST_MODULE, HOST_TCP_CLOSE,
    HOST_TCP_CONNECT, HOST_TCP_READ, HOST_TCP_WRITE, HOST_TLS_CONNECT, HOST_UDP_CLOSE,
    HOST_UDP_OPEN, HOST_UDP_RECV, HOST_UDP_SEND, RC_CAPABILITY_DENIED, RC_ERR, RC_OK,
    RC_WOULD_BLOCK,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read as _, Write as _};
use std::net::{TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmi::{Caller, Linker};

pub(super) fn register_net_host_imports(
    linker: &mut Linker<WasmHostState>,
    manifest: &PluginManifest,
) -> Result<(), PluginError> {
    let has = |cap: PluginCapability| manifest.has_capability(cap);
    let bind_err = |name: &str, e: wasmi::errors::LinkerError| {
        PluginError::WasmCompile(format!("bind host import {name}: {e}"))
    };

    if has(PluginCapability::DnsResolve) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_DNS_RESOLVE,
                |mut caller: Caller<'_, WasmHostState>,
                 host_ptr: i32,
                 host_len: i32,
                 allow_ipv6: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 5_000) {
                        return RC_ERR;
                    }
                    let Some(host) = read_guest_utf8(&caller, host_ptr, host_len, 255) else {
                        return RC_ERR;
                    };
                    let scope = caller.data().manifest.network_scope.clone();
                    let bridge = Arc::clone(&caller.data().net_bridge);
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return RC_ERR;
                    }
                    let validated_host = match validate_host_against_scope(
                        &scope,
                        &host,
                        bridge.allow_loopback_for_test(),
                    ) {
                        Ok(h) => h,
                        Err(_) => return RC_CAPABILITY_DENIED,
                    };
                    let allow_v6 = allow_ipv6 != 0 && scope.allow_ipv6;
                    let lookup_port = scope.allowed_ports.first().copied().unwrap_or(443);
                    let Ok(addrs) =
                        bridge.resolve_public_addrs(&validated_host, lookup_port, allow_v6, rem)
                    else {
                        return RC_ERR;
                    };
                    let ips: Vec<String> = addrs
                        .into_iter()
                        .filter(|sa| {
                            (allow_v6 || sa.is_ipv4())
                                && (!is_private_or_lan_ip(sa.ip())
                                    || (bridge.allow_loopback_for_test() && sa.ip().is_loopback()))
                        })
                        .map(|sa| sa.ip().to_string())
                        .collect();
                    let Ok(encoded) = serde_json::to_vec(&ips) else {
                        return RC_ERR;
                    };
                    write_guest_bytes(&mut caller, out_ptr, out_cap, &encoded).unwrap_or(RC_ERR)
                },
            )
            .map_err(|e| bind_err(HOST_DNS_RESOLVE, e))?;
    }

    if has(PluginCapability::NetTcp) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_TCP_CONNECT,
                |mut caller: Caller<'_, WasmHostState>,
                 host_ptr: i32,
                 host_len: i32,
                 port: i32,
                 timeout_ms: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 10_000) {
                        return RC_ERR;
                    }
                    if caller.data().active_socket_count() >= caller.data().max_sockets() {
                        return RC_ERR;
                    }
                    let Ok(port_u16) = u16::try_from(port) else {
                        return RC_ERR;
                    };
                    let Some(host) = read_guest_utf8(&caller, host_ptr, host_len, 255) else {
                        return RC_ERR;
                    };
                    let scope = caller.data().manifest.network_scope.clone();
                    let bridge = Arc::clone(&caller.data().net_bridge);
                    let validated_host = match validate_host_port_against_scope(
                        &scope,
                        &host,
                        port_u16,
                        bridge.allow_loopback_for_test(),
                    ) {
                        Ok(h) => h,
                        Err(_) => return RC_CAPABILITY_DENIED,
                    };
                    let req_timeout = Duration::from_millis(timeout_ms.clamp(100, 15_000) as u64);
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .min(req_timeout);
                    if rem.is_zero() {
                        return RC_ERR;
                    }
                    let Ok(addrs) = bridge.resolve_public_addrs(
                        &validated_host,
                        port_u16,
                        scope.allow_ipv6,
                        rem,
                    ) else {
                        return RC_ERR;
                    };
                    for sa in addrs {
                        if is_private_or_lan_ip(sa.ip())
                            && !(bridge.allow_loopback_for_test() && sa.ip().is_loopback())
                        {
                            continue;
                        }
                        let attempt_rem = caller
                            .data()
                            .deadline
                            .saturating_duration_since(Instant::now())
                            .min(req_timeout);
                        if attempt_rem.is_zero() {
                            return RC_ERR;
                        }
                        let domain = if sa.is_ipv4() {
                            Domain::IPV4
                        } else {
                            Domain::IPV6
                        };
                        let Ok(sock) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
                        else {
                            continue;
                        };
                        // Protect strictly BEFORE connect_timeout so plugin traffic bypasses TUN.
                        if protect_std_socket(&sock, bridge.as_ref()).is_err() {
                            continue;
                        }
                        if sock.connect_timeout(&sa.into(), attempt_rem).is_ok() {
                            let stream: StdTcpStream = sock.into();
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_read_timeout(Some(HOST_SOCKET_POLL_READ_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(attempt_rem));
                            let handle = caller.data_mut().alloc_handle();
                            caller
                                .data_mut()
                                .tcp_sockets
                                .insert(handle, HostStream::Tcp(stream));
                            return handle;
                        }
                    }
                    RC_ERR
                },
            )
            .map_err(|e| bind_err(HOST_TCP_CONNECT, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_TCP_READ,
                |mut caller: Caller<'_, WasmHostState>,
                 handle: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    if out_ptr < 0 || out_cap < 0 {
                        return RC_ERR;
                    }
                    let want = (out_cap as usize).min(MAX_HOST_IO_BYTES);
                    if !charge_fuel_and_deadline(&mut caller, 1_000 + want as u64) {
                        return RC_ERR;
                    }
                    if want == 0 {
                        return 0;
                    }
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return RC_ERR;
                    }
                    let mut buf = vec![0u8; want];
                    let poll_timeout = rem.min(HOST_SOCKET_POLL_READ_TIMEOUT);
                    let res = match caller.data_mut().tcp_sockets.get_mut(&handle) {
                        Some(stream) => {
                            stream.set_read_timeout(Some(poll_timeout));
                            stream.read(&mut buf)
                        }
                        None => return RC_ERR,
                    };
                    match res {
                        Ok(n) => write_guest_bytes(&mut caller, out_ptr, out_cap, &buf[..n])
                            .unwrap_or(RC_ERR),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            RC_WOULD_BLOCK
                        }
                        Err(_) => RC_ERR,
                    }
                },
            )
            .map_err(|e| bind_err(HOST_TCP_READ, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_TCP_WRITE,
                |mut caller: Caller<'_, WasmHostState>, handle: i32, ptr: i32, len: i32| -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 1_000 + len.max(0) as u64) {
                        return RC_ERR;
                    }
                    let Some(data) = read_guest_bytes(&caller, ptr, len, MAX_HOST_IO_BYTES) else {
                        return RC_ERR;
                    };
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return RC_ERR;
                    }
                    let Some(stream) = caller.data_mut().tcp_sockets.get_mut(&handle) else {
                        return RC_ERR;
                    };
                    stream.set_write_timeout(Some(rem));
                    match stream.write(&data) {
                        Ok(n) => {
                            let _ = stream.flush();
                            i32::try_from(n).unwrap_or(RC_ERR)
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            RC_WOULD_BLOCK
                        }
                        Err(_) => RC_ERR,
                    }
                },
            )
            .map_err(|e| bind_err(HOST_TCP_WRITE, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_TCP_CLOSE,
                |mut caller: Caller<'_, WasmHostState>, handle: i32| -> i32 {
                    let _ = caller.data_mut().tcp_sockets.remove(&handle);
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_TCP_CLOSE, e))?;
    }

    if has(PluginCapability::NetTls) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_TLS_CONNECT,
                |mut caller: Caller<'_, WasmHostState>,
                 tcp_handle: i32,
                 sni_ptr: i32,
                 sni_len: i32,
                 timeout_ms: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 15_000) {
                        return RC_ERR;
                    }
                    let Some(sni) = read_guest_utf8(&caller, sni_ptr, sni_len, 255) else {
                        return RC_ERR;
                    };
                    let Ok(server_name) = ServerName::try_from(sni.clone()) else {
                        return RC_ERR;
                    };
                    let req_timeout = Duration::from_millis(timeout_ms.clamp(100, 15_000) as u64);
                    let handshake_deadline =
                        caller.data().deadline.min(Instant::now() + req_timeout);
                    if handshake_deadline <= Instant::now() {
                        return RC_ERR;
                    }
                    if !matches!(
                        caller.data().tcp_sockets.get(&tcp_handle),
                        Some(HostStream::Tcp(_))
                    ) {
                        return RC_ERR;
                    }
                    let tls_cfg = match caller.data().get_or_build_tls_config() {
                        Ok(cfg) => cfg,
                        Err(_) => return RC_ERR,
                    };
                    let Some(HostStream::Tcp(mut tcp)) =
                        caller.data_mut().tcp_sockets.remove(&tcp_handle)
                    else {
                        return RC_ERR;
                    };
                    let Ok(mut conn) = ClientConnection::new(tls_cfg, server_name) else {
                        return RC_ERR;
                    };
                    while conn.is_handshaking() || conn.wants_write() {
                        let now = Instant::now();
                        if now >= handshake_deadline {
                            return RC_ERR;
                        }
                        let rem = handshake_deadline.saturating_duration_since(now);
                        let _ = tcp.set_read_timeout(Some(rem));
                        let _ = tcp.set_write_timeout(Some(rem));
                        if conn.wants_write() {
                            match conn.write_tls(&mut tcp) {
                                Ok(0) | Err(_) => return RC_ERR,
                                Ok(_) => {}
                            }
                        }
                        if conn.wants_read() {
                            match conn.read_tls(&mut tcp) {
                                Ok(0) | Err(_) => return RC_ERR,
                                Ok(_) => {
                                    if conn.process_new_packets().is_err() {
                                        return RC_ERR;
                                    }
                                }
                            }
                        }
                    }
                    let _ = tcp.set_read_timeout(Some(HOST_SOCKET_POLL_READ_TIMEOUT));
                    let new_handle = caller.data_mut().alloc_handle();
                    caller.data_mut().tcp_sockets.insert(
                        new_handle,
                        HostStream::Tls(Box::new(StreamOwned::new(conn, tcp))),
                    );
                    new_handle
                },
            )
            .map_err(|e| bind_err(HOST_TLS_CONNECT, e))?;
    }

    if has(PluginCapability::NetUdp) {
        linker
            .func_wrap(
                HOST_MODULE,
                HOST_UDP_OPEN,
                |mut caller: Caller<'_, WasmHostState>,
                 host_ptr: i32,
                 host_len: i32,
                 port: i32|
                 -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 5_000) {
                        return RC_ERR;
                    }
                    if caller.data().active_socket_count() >= caller.data().max_sockets() {
                        return RC_ERR;
                    }
                    let Ok(port_u16) = u16::try_from(port) else {
                        return RC_ERR;
                    };
                    let Some(host) = read_guest_utf8(&caller, host_ptr, host_len, 255) else {
                        return RC_ERR;
                    };
                    let scope = caller.data().manifest.network_scope.clone();
                    let bridge = Arc::clone(&caller.data().net_bridge);
                    let validated_host = match validate_host_port_against_scope(
                        &scope,
                        &host,
                        port_u16,
                        bridge.allow_loopback_for_test(),
                    ) {
                        Ok(h) => h,
                        Err(_) => return RC_CAPABILITY_DENIED,
                    };
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now());
                    let Ok(addrs) = bridge.resolve_public_addrs(
                        &validated_host,
                        port_u16,
                        scope.allow_ipv6,
                        rem,
                    ) else {
                        return RC_ERR;
                    };
                    let Some(sa) = addrs.into_iter().find(|sa| {
                        (scope.allow_ipv6 || sa.is_ipv4())
                            && (!is_private_or_lan_ip(sa.ip())
                                || (bridge.allow_loopback_for_test() && sa.ip().is_loopback()))
                    }) else {
                        return RC_ERR;
                    };
                    let domain = if sa.is_ipv4() {
                        Domain::IPV4
                    } else {
                        Domain::IPV6
                    };
                    let Ok(sock) = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) else {
                        return RC_ERR;
                    };
                    // Protect strictly BEFORE bind/connect.
                    if protect_std_socket(&sock, bridge.as_ref()).is_err() {
                        return RC_ERR;
                    }
                    let bind_addr: std::net::SocketAddr = if sa.is_ipv4() {
                        std::net::SocketAddr::from(([0, 0, 0, 0], 0))
                    } else {
                        std::net::SocketAddr::from(([0u16; 8], 0))
                    };
                    if sock.bind(&bind_addr.into()).is_err() {
                        return RC_ERR;
                    }
                    if sock.connect(&sa.into()).is_err() {
                        return RC_ERR;
                    }
                    let udp: StdUdpSocket = sock.into();
                    let _ = udp.set_read_timeout(Some(HOST_SOCKET_POLL_READ_TIMEOUT));
                    let _ = udp.set_write_timeout(Some(rem));
                    let handle = caller.data_mut().alloc_handle();
                    caller.data_mut().udp_sockets.insert(handle, udp);
                    handle
                },
            )
            .map_err(|e| bind_err(HOST_UDP_OPEN, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_UDP_SEND,
                |mut caller: Caller<'_, WasmHostState>, handle: i32, ptr: i32, len: i32| -> i32 {
                    if !charge_fuel_and_deadline(&mut caller, 1_000 + len.max(0) as u64) {
                        return RC_ERR;
                    }
                    let Some(data) = read_guest_bytes(&caller, ptr, len, MAX_HOST_UDP_BYTES) else {
                        return RC_ERR;
                    };
                    let Some(udp) = caller.data().udp_sockets.get(&handle) else {
                        return RC_ERR;
                    };
                    match udp.send(&data) {
                        Ok(n) => i32::try_from(n).unwrap_or(RC_ERR),
                        Err(_) => RC_ERR,
                    }
                },
            )
            .map_err(|e| bind_err(HOST_UDP_SEND, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_UDP_RECV,
                |mut caller: Caller<'_, WasmHostState>,
                 handle: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    if out_ptr < 0 || out_cap < 0 {
                        return RC_ERR;
                    }
                    let want = (out_cap as usize).min(MAX_HOST_UDP_BYTES);
                    if !charge_fuel_and_deadline(&mut caller, 1_000 + want as u64) {
                        return RC_ERR;
                    }
                    let rem = caller
                        .data()
                        .deadline
                        .saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return RC_ERR;
                    }
                    let mut buf = vec![0u8; want];
                    let res = match caller.data().udp_sockets.get(&handle) {
                        Some(udp) => {
                            let _ =
                                udp.set_read_timeout(Some(rem.min(HOST_SOCKET_POLL_READ_TIMEOUT)));
                            udp.recv(&mut buf)
                        }
                        None => return RC_ERR,
                    };
                    match res {
                        Ok(n) => write_guest_bytes(&mut caller, out_ptr, out_cap, &buf[..n])
                            .unwrap_or(RC_ERR),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            RC_WOULD_BLOCK
                        }
                        Err(_) => RC_ERR,
                    }
                },
            )
            .map_err(|e| bind_err(HOST_UDP_RECV, e))?;

        linker
            .func_wrap(
                HOST_MODULE,
                HOST_UDP_CLOSE,
                |mut caller: Caller<'_, WasmHostState>, handle: i32| -> i32 {
                    let _ = caller.data_mut().udp_sockets.remove(&handle);
                    RC_OK
                },
            )
            .map_err(|e| bind_err(HOST_UDP_CLOSE, e))?;
    }

    Ok(())
}
