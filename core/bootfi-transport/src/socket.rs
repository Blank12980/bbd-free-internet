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
            if err.kind() == io::ErrorKind::WouldBlock || {
                #[cfg(unix)]
                {
                    err.raw_os_error() == Some(libc::EINPROGRESS)
                }
                #[cfg(not(unix))]
                {
                    err.raw_os_error() == Some(10035) // Windows WSAEWOULDBLOCK
                }
            } => {}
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

/// Kernel TCP socket telemetry snapshot read via non-root `getsockopt(TCP_INFO)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketTcpInfoSnapshot {
    pub total_retrans: u32,
    pub snd_mss: u16,
    pub rtt_us: u32,
}

/// Honest non-root peer TTL observation paired with its measurement source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerTtlObservation {
    pub peer_ttl: Option<u8>,
    pub ttl_source: bootfi_model::TelemetryTtlSource,
}

/// Stable Linux/Android UAPI `<linux/tcp.h>` `struct tcp_info` prefix (104 bytes).
/// Defined explicitly because `libc` omits `libc::tcp_info` on `target_os = "android"`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
#[derive(Default)]
struct LinuxTcpInfoPrefix {
    tcpi_state: u8,
    tcpi_ca_state: u8,
    tcpi_retransmits: u8,
    tcpi_probes: u8,
    tcpi_backoff: u8,
    tcpi_options: u8,
    tcpi_snd_wscale_rcv_wscale: u8,
    tcpi_delivery_rate_app_limited: u8,
    tcpi_rto: u32,
    tcpi_ato: u32,
    tcpi_snd_mss: u32,
    tcpi_rcv_mss: u32,
    tcpi_unacked: u32,
    tcpi_sacked: u32,
    tcpi_lost: u32,
    tcpi_retrans: u32,
    tcpi_fackets: u32,
    tcpi_last_data_sent: u32,
    tcpi_last_ack_sent: u32,
    tcpi_last_data_recv: u32,
    tcpi_last_ack_recv: u32,
    tcpi_pmtu: u32,
    tcpi_rcv_ssthresh: u32,
    tcpi_rtt: u32,
    tcpi_rttvar: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_advmss: u32,
    tcpi_reordering: u32,
    tcpi_rcv_rtt: u32,
    tcpi_rcv_space: u32,
    tcpi_total_retrans: u32,
}

/// Reads a non-root `TCP_INFO` snapshot from an active TCP socket on Linux/Android.
pub fn read_tcp_info(stream: &TcpStream) -> Option<SocketTcpInfoSnapshot> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let mut info = LinuxTcpInfoPrefix::default();
        let mut len = std::mem::size_of::<LinuxTcpInfoPrefix>() as libc::socklen_t;
        // SAFETY: `fd` is an open TCP socket owned by `stream`, and `info` has size `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        let valid_len = usize::try_from(len).ok();
        if rc != 0 || valid_len.is_none_or(|n| n < std::mem::size_of::<LinuxTcpInfoPrefix>()) {
            return None;
        }
        Some(SocketTcpInfoSnapshot {
            total_retrans: info.tcpi_total_retrans,
            snd_mss: u16::try_from(info.tcpi_snd_mss).unwrap_or(u16::MAX),
            rtt_us: info.tcpi_rtt,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
        None
    }
}

/// Enables `IP_RECVTTL` / `IPV6_RECVHOPLIMIT` ancillary metadata on a non-root UDP socket.
pub fn enable_udp_recv_ttl(sock: &UdpSocket, is_v4: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let enable: libc::c_int = 1;
        let (level, optname) = if is_v4 {
            (libc::IPPROTO_IP, libc::IP_RECVTTL)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT)
        };
        // SAFETY: `fd` is an open UDP socket owned by `sock`, and `enable` is a valid c_int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                optname,
                (&raw const enable).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if !is_v4 {
            // Best-effort for dual-stack IPv6 sockets receiving IPv4-mapped datagrams.
            // SAFETY: `fd` is an open UDP socket owned by `sock`, and `enable` is a valid c_int.
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_RECVTTL,
                    (&raw const enable).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (sock, is_v4);
        Ok(())
    }
}

/// Receives a UDP datagram and extracts the incoming IP TTL / Hop Limit from ancillary `cmsg` data
/// when supported (`IP_RECVTTL` / `IPV6_RECVHOPLIMIT`).
pub async fn recv_udp_with_peer_ttl(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, PeerTtlObservation)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        loop {
            sock.readable().await?;
            let fd = sock.as_raw_fd();
            let res = sock.try_io(tokio::io::Interest::READABLE, || {
                // SAFETY: `sockaddr_storage` and `msghdr` are POD C structs zero-initialized before recvmsg.
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                    iov_len: buf.len(),
                };
                #[repr(C)]
                struct AlignedCmsgBuf {
                    _align: [libc::cmsghdr; 0],
                    buf: [u8; 128],
                }
                let mut cmsg_buf = AlignedCmsgBuf {
                    _align: [],
                    buf: [0u8; 128],
                };
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_name = (&raw mut storage).cast::<libc::c_void>();
                msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1 as _;
                msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>();
                msg.msg_controllen = cmsg_buf.buf.len() as _;

                // SAFETY: `fd` is a valid non-blocking UDP socket and all buffers inside `msg` live for this call.
                let rc = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }

                let peer = sockaddr_storage_to_std(&storage, msg.msg_namelen)?;
                let mut peer_ttl: Option<u8> = None;

                // SAFETY: Iterates kernel-populated control messages strictly within aligned `cmsg_buf`.
                if (msg.msg_flags & libc::MSG_CTRUNC) == 0 && !msg.msg_control.is_null() {
                    let ctrl_end =
                        (msg.msg_control as usize).saturating_add(msg.msg_controllen as usize);
                    let hdr_sz = std::mem::size_of::<libc::cmsghdr>();
                    let int_sz = std::mem::size_of::<libc::c_int>();
                    unsafe {
                        let min_int_cmsg = libc::CMSG_LEN(int_sz as _) as usize;
                        let min_byte_cmsg = libc::CMSG_LEN(1) as usize;
                        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                        while !cmsg.is_null() {
                            let cmsg_addr = cmsg as usize;
                            if cmsg_addr.saturating_add(hdr_sz) > ctrl_end {
                                break;
                            }
                            let clen = (*cmsg).cmsg_len as usize;
                            if clen < hdr_sz || cmsg_addr.saturating_add(clen) > ctrl_end {
                                break;
                            }
                            let level = (*cmsg).cmsg_level;
                            let ctype = (*cmsg).cmsg_type;
                            if (level == libc::IPPROTO_IP
                                && (ctype == libc::IP_TTL || ctype == libc::IP_RECVTTL))
                                || (level == libc::IPPROTO_IPV6 && ctype == libc::IPV6_HOPLIMIT)
                            {
                                let data_ptr = libc::CMSG_DATA(cmsg);
                                let data_addr = data_ptr as usize;
                                let ttl_opt = if clen >= min_int_cmsg
                                    && data_addr.saturating_add(int_sz) <= ctrl_end
                                {
                                    let mut ttl_val: libc::c_int = 0;
                                    std::ptr::copy_nonoverlapping(
                                        data_ptr,
                                        (&raw mut ttl_val).cast::<u8>(),
                                        int_sz,
                                    );
                                    (1..=255).contains(&ttl_val).then_some(ttl_val as u8)
                                } else if clen >= min_byte_cmsg
                                    && data_addr.saturating_add(1) <= ctrl_end
                                {
                                    let ttl_byte = *data_ptr;
                                    (ttl_byte >= 1).then_some(ttl_byte)
                                } else {
                                    None
                                };
                                if let Some(ttl) = ttl_opt {
                                    peer_ttl = Some(ttl);
                                    break;
                                }
                            }
                            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                        }
                    }
                }

                let obs = if peer_ttl.is_some() {
                    PeerTtlObservation {
                        peer_ttl,
                        ttl_source: bootfi_model::TelemetryTtlSource::UdpCmsg,
                    }
                } else {
                    PeerTtlObservation::default()
                };
                Ok((rc as usize, peer, obs))
            });

            match res {
                Ok(v) => return Ok(v),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let (n, peer) = sock.recv_from(buf).await?;
        Ok((n, peer, PeerTtlObservation::default()))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_storage_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    let len_usize = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "negative sockaddr len in recvmsg",
        )
    })?;
    match i32::from(storage.ss_family) {
        libc::AF_INET if len_usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: `ss_family == AF_INET` and `len` covers `sockaddr_in`.
            let sin: libc::sockaddr_in = unsafe {
                std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if len_usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: `ss_family == AF_INET6` and `len` covers `sockaddr_in6`.
            let sin6: libc::sockaddr_in6 = unsafe {
                std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sockaddr family in recvmsg",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_info_and_udp_recv_ttl_work_on_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let client = TcpStream::connect(addr).await.unwrap();
        let _ = &client;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let info = read_tcp_info(&client).expect("TCP_INFO must succeed on Linux/Android");
            assert!(info.snd_mss >= 88);
        }
        let _ = srv.await;

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        enable_udp_recv_ttl(&rx, true).unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.send_to(b"ttl-probe", rx_addr).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, _peer, obs) = recv_udp_with_peer_ttl(&rx, &mut buf).await.unwrap();
        let _ = &obs;
        assert_eq!(&buf[..n], b"ttl-probe");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(obs.peer_ttl.is_some());
            assert_eq!(obs.ttl_source, bootfi_model::TelemetryTtlSource::UdpCmsg);
        }
    }

    #[tokio::test]
    async fn protected_tcp_udp_and_quinn_endpoint_work_on_loopback() {
        let protector = NoopProtector;
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind: {e}"),
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr");
        };
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let client = connect_tcp_protected_with_opts(
            addr,
            Duration::from_secs(2),
            &protector,
            true,
            Some(1200),
            None,
        )
        .await;
        assert!(client.is_ok());
        if let Ok(stream) = client {
            let _ = read_tcp_info(&stream);
        }
        let _ = srv.await;

        let Ok(bind_addr) = "127.0.0.1:0".parse::<SocketAddr>() else {
            panic!("parse");
        };
        let Ok(tokio_udp) = bind_udp_protected(bind_addr, &protector) else {
            panic!("bind_udp_protected");
        };
        assert!(tokio_udp.local_addr().is_ok());
        let Ok(std_udp) = bind_std_udp_protected(bind_addr, &protector) else {
            panic!("bind_std_udp_protected");
        };
        assert!(std_udp.local_addr().is_ok());
        let Ok(q_cfg) = crate::build_quic_client_config(
            &[b"h3"],
            None,
            false,
            &crate::tls::TlsClientProfile::default(),
        ) else {
            panic!("quic cfg");
        };
        let Ok(ep) = create_protected_quinn_endpoint(bind_addr, q_cfg, &protector) else {
            panic!("create_protected_quinn_endpoint");
        };
        assert!(ep.local_addr().is_ok());
        ep.close(0u32.into(), b"done");
    }
}
