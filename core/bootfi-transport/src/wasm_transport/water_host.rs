use crate::error::TransportError;
use crate::socket::SocketProtector;
use bootfi_model::is_private_or_lan_ip;
use ring::rand::{SecureRandom, SystemRandom};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmi::{Caller, Extern, Linker, Module, StoreLimits};

pub(super) const WATER_MAX_IO_BYTES: usize = 32_768;
pub(super) const WATER_MAX_RANDOM_BYTES: usize = 4_096;
pub(super) const WATER_MAX_SLEEP_MS: i32 = 2_000;
pub(super) const WATER_UPSTREAM_HANDLE: i32 = 1;

pub(super) const ALLOWED_WATER_IMPORTS: [&str; 5] = [
    "dial_upstream",
    "sock_read",
    "sock_write",
    "sleep_ms",
    "random_bytes",
];

pub(super) struct NonBlockingWaterShim<'a>(&'a tokio::net::TcpStream);

impl std::io::Read for NonBlockingWaterShim<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl std::io::Write for NonBlockingWaterShim<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) enum WaterUpstreamStream {
    Plain(Arc<tokio::net::TcpStream>),
    Tls(Box<(rustls::ClientConnection, Arc<tokio::net::TcpStream>)>),
}

impl WaterUpstreamStream {
    pub(super) fn tcp_arc(&self) -> Arc<tokio::net::TcpStream> {
        match self {
            Self::Plain(s) => Arc::clone(s),
            Self::Tls(inner) => Arc::clone(&inner.1),
        }
    }
}

impl std::io::Read for WaterUpstreamStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_read(buf),
            Self::Tls(inner) => {
                let mut shim = NonBlockingWaterShim(&inner.1);
                let mut stream = rustls::Stream::new(&mut inner.0, &mut shim);
                stream.read(buf)
            }
        }
    }
}

impl std::io::Write for WaterUpstreamStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_write(buf),
            Self::Tls(inner) => {
                let mut shim = NonBlockingWaterShim(&inner.1);
                let mut stream = rustls::Stream::new(&mut inner.0, &mut shim);
                stream.write(buf)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(_) => Ok(()),
            Self::Tls(inner) => {
                let mut shim = NonBlockingWaterShim(&inner.1);
                let mut stream = rustls::Stream::new(&mut inner.0, &mut shim);
                stream.flush()
            }
        }
    }
}

pub(super) fn build_water_tls_config() -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Protocol(format!("WaterV1 TLS protocol setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(super) struct WaterV1HostState {
    pub(super) limits: StoreLimits,
    pub(super) upstream_addrs: Vec<SocketAddr>,
    pub(super) upstream_use_tls: bool,
    pub(super) upstream_sni: String,
    pub(super) tls_config: Option<Arc<rustls::ClientConfig>>,
    pub(super) protector: Arc<dyn SocketProtector>,
    pub(super) rt_handle: tokio::runtime::Handle,
    pub(super) timeout: Duration,
    pub(super) deadline: Instant,
    pub(super) stream: Option<WaterUpstreamStream>,
    pub(super) block_on_io: bool,
    pub(super) rng: SystemRandom,
}

pub(super) fn check_deadline_and_consume_fuel(
    caller: &mut Caller<'_, WaterV1HostState>,
    cost: u64,
) -> bool {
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
    let (_use_tls, host, port) = parse_water_upstream_inner(url, false)?;
    Ok((host, port))
}

pub(super) fn parse_water_upstream_inner(
    url: &str,
    allow_loopback_for_test: bool,
) -> Result<(bool, String, u16), TransportError> {
    let trimmed = url.trim();
    let (use_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (false, r, 443u16)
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
    Ok((use_tls, host, port))
}

pub(super) fn validate_water_v1_imports(module: &Module) -> Result<(), TransportError> {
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

pub(super) fn protect_std_socket(
    _sock: &Socket,
    protector: &dyn SocketProtector,
) -> io::Result<()> {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsRawFd;
        _sock.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd = -1;
    protector.protect(fd)
}

pub(super) fn register_water_v1_imports(
    linker: &mut Linker<WaterV1HostState>,
) -> Result<(), TransportError> {
    linker
        .func_wrap(
            "water",
            "dial_upstream",
            |mut caller: Caller<'_, WaterV1HostState>| -> i32 {
                if !check_deadline_and_consume_fuel(&mut caller, 10_000) {
                    return -1;
                }
                let state = caller.data_mut();
                if state.stream.is_some() {
                    return WATER_UPSTREAM_HANDLE;
                }
                let deadline = state.deadline;
                let timeout = state.timeout;
                let addrs = state.upstream_addrs.clone();
                let use_tls = state.upstream_use_tls;
                let sni = state.upstream_sni.clone();
                let tls_cfg = state.tls_config.clone();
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
                        let tcp: StdTcpStream = sock.into();
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(rem_timeout));
                        let _ = tcp.set_write_timeout(Some(rem_timeout));
                        if use_tls {
                            let Some(cfg) = tls_cfg.clone() else {
                                return -1;
                            };
                            let Ok(server_name) =
                                rustls_pki_types::ServerName::try_from(sni.clone())
                            else {
                                return -1;
                            };
                            let Ok(mut conn) = rustls::ClientConnection::new(cfg, server_name)
                            else {
                                return -1;
                            };
                            let mut tcp = tcp;
                            while conn.is_handshaking() || conn.wants_write() {
                                let now = Instant::now();
                                if now >= deadline {
                                    return -1;
                                }
                                let rem = deadline.saturating_duration_since(now);
                                let _ = tcp.set_read_timeout(Some(rem));
                                let _ = tcp.set_write_timeout(Some(rem));
                                if conn.wants_write() {
                                    match conn.write_tls(&mut tcp) {
                                        Ok(0) | Err(_) => return -1,
                                        Ok(_) => {}
                                    }
                                }
                                if conn.wants_read() {
                                    match conn.read_tls(&mut tcp) {
                                        Ok(0) | Err(_) => return -1,
                                        Ok(_) => {
                                            if conn.process_new_packets().is_err() {
                                                return -1;
                                            }
                                        }
                                    }
                                }
                            }
                            let _ = tcp.set_nonblocking(true);
                            let _guard = caller.data().rt_handle.enter();
                            let Ok(ts) = tokio::net::TcpStream::from_std(tcp) else {
                                return -1;
                            };
                            caller.data_mut().stream =
                                Some(WaterUpstreamStream::Tls(Box::new((conn, Arc::new(ts)))));
                        } else {
                            let _ = tcp.set_nonblocking(true);
                            let _guard = caller.data().rt_handle.enter();
                            let Ok(ts) = tokio::net::TcpStream::from_std(tcp) else {
                                return -1;
                            };
                            caller.data_mut().stream =
                                Some(WaterUpstreamStream::Plain(Arc::new(ts)));
                        }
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
                let block_on_io = caller.data().block_on_io;
                let rt_handle = caller.data().rt_handle.clone();
                let deadline = caller.data().deadline;
                let write_res = loop {
                    let Some(stream) = caller.data_mut().stream.as_mut() else {
                        return -1;
                    };
                    match stream.write(&buf) {
                        Ok(written) => break Ok(written),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock && block_on_io => {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break Err(e);
                            }
                            let tcp = stream.tcp_arc();
                            let waited =
                                rt_handle.block_on(tokio::time::timeout(rem, tcp.writable()));
                            if !matches!(waited, Ok(Ok(()))) {
                                break Err(e);
                            }
                        }
                        Err(e) => break Err(e),
                    }
                };
                match write_res {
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
                let block_on_io = caller.data().block_on_io;
                let rt_handle = caller.data().rt_handle.clone();
                let deadline = caller.data().deadline;
                let read_n = loop {
                    let Some(stream) = caller.data_mut().stream.as_mut() else {
                        return -1;
                    };
                    match stream.read(&mut buf) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock && block_on_io => {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                return -1;
                            }
                            let tcp = stream.tcp_arc();
                            let waited =
                                rt_handle.block_on(tokio::time::timeout(rem, tcp.readable()));
                            if !matches!(waited, Ok(Ok(()))) {
                                return -1;
                            }
                        }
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
