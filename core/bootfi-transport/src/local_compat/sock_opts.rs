use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub(super) fn is_v4_socket(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

pub(crate) fn set_tcp_ttl(stream: &TcpStream, ttl: u32) -> Option<u32> {
    let peer = stream.peer_addr().ok()?;
    if is_loopback_ip(peer.ip()) {
        return None;
    }
    let sock = socket2::SockRef::from(stream);
    if is_v4_socket(peer.ip()) {
        let orig = sock.ttl().ok()?;
        sock.set_ttl(ttl.max(1)).ok()?;
        Some(orig)
    } else {
        let orig = sock.unicast_hops_v6().ok()?;
        sock.set_unicast_hops_v6(ttl.max(1)).ok()?;
        Some(orig)
    }
}

pub(crate) fn restore_tcp_ttl(stream: &TcpStream, orig: Option<u32>) {
    let Some(ttl) = orig else {
        return;
    };
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    let sock = socket2::SockRef::from(stream);
    if is_v4_socket(peer.ip()) {
        let _ = sock.set_ttl(ttl.max(1));
    } else {
        let _ = sock.set_unicast_hops_v6(ttl.max(1));
    }
}

pub(crate) fn set_udp_ttl(sock: &UdpSocket, target: SocketAddr, ttl: u32) -> Option<u32> {
    if is_loopback_ip(target.ip()) {
        return None;
    }
    let sref = socket2::SockRef::from(sock);
    if is_v4_socket(target.ip()) {
        let orig = sref.ttl().ok()?;
        sref.set_ttl(ttl.clamp(1, 255)).ok()?;
        Some(orig)
    } else {
        let orig = sref.unicast_hops_v6().ok()?;
        sref.set_unicast_hops_v6(ttl.clamp(1, 255)).ok()?;
        Some(orig)
    }
}

pub(crate) fn restore_udp_ttl(sock: &UdpSocket, target: SocketAddr, orig: Option<u32>) {
    let Some(ttl) = orig else {
        return;
    };
    let sref = socket2::SockRef::from(sock);
    if is_v4_socket(target.ip()) {
        let _ = sref.set_ttl(ttl.max(1));
    } else {
        let _ = sref.set_unicast_hops_v6(ttl.max(1));
    }
}

/// Sends `data_with_oob` with the trailing byte marked urgent (`MSG_OOB`) on Unix/Android.
/// Falls back cleanly to standard TCP write without the OOB marker if unsupported by the host/OS.
pub async fn send_tcp_oob(stream: &mut TcpStream, data_with_oob: &[u8]) -> io::Result<()> {
    if data_with_oob.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if data_with_oob.is_empty() {
            return Ok(());
        }
        // Send payload bytes normally first, then send ONLY the final 1-byte decoy with MSG_OOB
        // so partial TCP writes can never mark a real payload byte as urgent/OOB.
        if data_with_oob.len() > 1 {
            stream
                .write_all(&data_with_oob[..data_with_oob.len() - 1])
                .await?;
        }
        let oob_tail = &data_with_oob[data_with_oob.len() - 1..];
        loop {
            stream.writable().await?;
            let fd = stream.as_raw_fd();
            let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
                // SAFETY: `fd` is an open, valid TCP stream descriptor owned by `stream`,
                // and `oob_tail` is a valid 1-byte slice for this synchronous call.
                let rc = unsafe {
                    libc::send(
                        fd,
                        oob_tail.as_ptr().cast::<libc::c_void>(),
                        oob_tail.len(),
                        libc::MSG_OOB,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            });
            match res {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "MSG_OOB send wrote 0 bytes",
                    ));
                }
                Ok(_) => return stream.flush().await,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.raw_os_error() == Some(libc::EOPNOTSUPP)
                        || e.raw_os_error() == Some(libc::EINVAL) =>
                {
                    return stream.flush().await;
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let fallback_end = data_with_oob.len().saturating_sub(1);
        if fallback_end > 0 {
            stream.write_all(&data_with_oob[..fallback_end]).await?;
        }
        stream.flush().await
    }
}
