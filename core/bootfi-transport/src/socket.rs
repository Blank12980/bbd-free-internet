use crate::error::TransportError;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

/// Abstracts `VpnService.protect(fd)` so core sockets never loop back into Android's TUN.
pub trait SocketProtector: Send + Sync {
    fn protect(&self, raw_fd: i32) -> io::Result<()>;
}

/// No-op protector for desktop builds and local isolated test benches.
#[derive(Debug, Default)]
pub struct NoopProtector;

impl SocketProtector for NoopProtector {
    fn protect(&self, _raw_fd: i32) -> io::Result<()> {
        Ok(())
    }
}

pub type SharedProtector = Arc<dyn SocketProtector>;

fn protect_socket(_sock: &Socket, protector: &dyn SocketProtector) -> Result<(), TransportError> {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsRawFd;
        _sock.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd = -1;

    protector
        .protect(fd)
        .map_err(|e| TransportError::ProtectFailed(e.to_string()))
}

/// Opens an outbound TCP stream with `protect(fd)` called strictly BEFORE `connect()`.
pub async fn connect_tcp_protected(
    addr: SocketAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
    nodelay: bool,
) -> Result<TcpStream, TransportError> {
    connect_tcp_protected_with_opts(addr, timeout, protector, nodelay, None, None).await
}

#[cfg(unix)]
fn apply_tcp_mss(sock: &Socket, mss: u16) {
    use std::os::fd::AsRawFd;
    let clamped: libc::c_int = i32::from(mss.clamp(88, 1460));
    let fd = sock.as_raw_fd();
    // SAFETY: `fd` is an open TCP socket descriptor owned by `sock`, `clamped` points to a valid c_int.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&raw const clamped).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_tcp_window_clamp_fd(fd: i32, clamp_bytes: u32) {
    let clamped: libc::c_int = clamp_bytes.clamp(1024, 16_384) as libc::c_int;
    // SAFETY: `fd` is an open TCP socket descriptor and `clamped` is a valid c_int.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            (&raw const clamped).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

/// Restores normal receive window scaling after initial handshake-phase clamping.
pub fn restore_tcp_window_clamp(stream: &TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let reset: libc::c_int = 0;
        // SAFETY: `fd` is an active TCP socket owned by `stream`; setting 0 un-clamps window.
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_WINDOW_CLAMP,
                (&raw const reset).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        let sock = socket2::SockRef::from(stream);
        let _ = sock.set_recv_buffer_size(131_072);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
}

/// Opens an outbound TCP stream with `protect(fd)` called strictly BEFORE `connect()`,
/// optionally clamping TCP MSS (`TCP_MAXSEG`) before SYN handshake (Unix/Android).
pub async fn connect_tcp_protected_with_mss(
    addr: SocketAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
    nodelay: bool,
    tcp_mss: Option<u16>,
) -> Result<TcpStream, TransportError> {
    connect_tcp_protected_with_opts(addr, timeout, protector, nodelay, tcp_mss, None).await
}

/// Opens an outbound TCP stream with `protect(fd)` called BEFORE `connect()`,
/// optionally configuring pre-handshake `TCP_MAXSEG` MSS and `TCP_WINDOW_CLAMP`.
pub async fn connect_tcp_protected_with_opts(
    addr: SocketAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
    nodelay: bool,
    tcp_mss: Option<u16>,
    tcp_window_clamp: Option<u32>,
) -> Result<TcpStream, TransportError> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    if nodelay {
        let _ = sock.set_nodelay(true);
    }

    // Protect before connect so even the SYN packet bypasses the VPN TUN.
    protect_socket(&sock, protector)?;

    #[cfg(unix)]
    if let Some(mss) = tcp_mss {
        apply_tcp_mss(&sock, mss);
    }
    #[cfg(not(unix))]
    let _ = tcp_mss;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(win_clamp) = tcp_window_clamp {
        use std::os::fd::AsRawFd;
        apply_tcp_window_clamp_fd(sock.as_raw_fd(), win_clamp);
        let _ = sock.set_recv_buffer_size((win_clamp.clamp(1024, 16_384) * 2) as usize);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = tcp_window_clamp;

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(115) // Linux EINPROGRESS
                || err.raw_os_error() == Some(10035) => {} // Windows WSAEWOULDBLOCK
        Err(err) => return Err(TransportError::Io(err)),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let tokio_stream = TcpStream::from_std(std_stream)?;

    tokio::time::timeout(timeout, tokio_stream.writable())
        .await
        .map_err(|_| TransportError::Timeout(format!("TCP connect to {addr} timed out")))??;

    if let Some(err) = tokio_stream.take_error()? {
        return Err(TransportError::Io(err));
    }
    Ok(tokio_stream)
}

/// Binds a local UDP socket and protects it before sending any datagrams.
pub fn bind_udp_protected(
    bind_addr: SocketAddr,
    protector: &dyn SocketProtector,
) -> Result<UdpSocket, TransportError> {
    let std_udp = bind_std_udp_protected(bind_addr, protector)?;
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Binds a non-blocking `std::net::UdpSocket` with `protect(fd)` called strictly BEFORE `bind()`.
pub fn bind_std_udp_protected(
    bind_addr: SocketAddr,
    protector: &dyn SocketProtector,
) -> Result<std::net::UdpSocket, TransportError> {
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    protect_socket(&sock, protector)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

/// Creates a Quinn client endpoint over a `VpnService`-protected UDP socket.
/// Never calls `quinn::Endpoint::client()` (which skips `protect(fd)`).
pub fn create_protected_quinn_endpoint(
    bind_addr: SocketAddr,
    client_config: quinn::ClientConfig,
    protector: &dyn SocketProtector,
) -> Result<quinn::Endpoint, TransportError> {
    let std_udp = bind_std_udp_protected(bind_addr, protector)?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_udp,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| TransportError::Protocol(format!("failed to create QUIC endpoint: {e}")))?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// Creates a Quinn client endpoint wrapping a custom protected `AsyncUdpSocket` (e.g. Salamander).
pub fn create_protected_quinn_endpoint_with_socket(
    client_config: quinn::ClientConfig,
    socket: Arc<dyn quinn::AsyncUdpSocket>,
) -> Result<quinn::Endpoint, TransportError> {
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| {
        TransportError::Protocol(format!("failed to create abstract QUIC endpoint: {e}"))
    })?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}
