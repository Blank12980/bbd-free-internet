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
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    protect_socket(&sock, protector)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}
