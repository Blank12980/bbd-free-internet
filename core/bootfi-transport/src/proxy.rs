use crate::error::TransportError;
use crate::local_compat::{
    strategy_tcp_mss, strategy_tcp_window_clamp, write_tcp_initial_with_strategy,
    DesyncFirstWriteStream, DesyncStrategy,
};
use crate::socket::{
    bind_udp_protected, connect_tcp_protected, connect_tcp_protected_with_opts, SocketProtector,
};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use base64::Engine as _;
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;

/// Destination target for a SOCKS5 or HTTP(S) CONNECT tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyTarget {
    SocketAddr(SocketAddr),
    Domain { host: String, port: u16 },
}

impl ProxyTarget {
    pub fn host_port_string(&self) -> String {
        match self {
            Self::SocketAddr(addr) => addr.to_string(),
            Self::Domain { host, port } => format!("{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyAuth<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub allow_plaintext_auth: bool,
}

/// Opens a SOCKS5 TCP CONNECT stream (`RFC 1928` / `RFC 1929`).
pub async fn socks5_connect(
    proxy_addr: SocketAddr,
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TcpStream, TransportError> {
    if let Some(a) = &auth {
        if !a.allow_plaintext_auth {
            return Err(TransportError::InvalidConfig(
                "plaintext SOCKS5 password auth blocked unless explicitly opted in".to_string(),
            ));
        }
    }

    let mut stream = connect_tcp_protected(proxy_addr, timeout, protector, true).await?;
    socks5_handshake(&mut stream, auth, timeout).await?;

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    encode_socks5_addr(&mut req, target)?;

    tokio::time::timeout(timeout, stream.write_all(&req))
        .await
        .map_err(|_| TransportError::Timeout("SOCKS5 CONNECT write timed out".to_string()))??;

    let _bound = read_socks5_reply(&mut stream, timeout).await?;
    Ok(stream)
}

/// Active SOCKS5 UDP ASSOCIATE relay session holding both TCP control channel and protected UDP socket.
pub struct Socks5UdpSession {
    _control_stream: TcpStream,
    udp_socket: UdpSocket,
    relay_addr: SocketAddr,
    rx_buf: tokio::sync::Mutex<Vec<u8>>,
}

impl Socks5UdpSession {
    pub fn is_control_alive(&self) -> bool {
        let mut b = [0u8; 1];
        match self._control_stream.try_read(&mut b) {
            Ok(0) => false,
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        }
    }

    pub async fn send_to(
        &self,
        target: &ProxyTarget,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let mut pkt = Vec::with_capacity(32 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG=0
        encode_socks5_addr(&mut pkt, target)?;
        pkt.extend_from_slice(payload);
        self.udp_socket.send(&pkt).await?;
        Ok(())
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> Result<(SocketAddr, usize), TransportError> {
        let mut buf = self.rx_buf.lock().await;
        let n = self.udp_socket.recv(&mut buf).await?;
        let (addr, offset) = decode_socks5_udp_packet(&buf[..n])?;
        let payload = &buf[offset..n];
        if payload.len() > out.len() {
            return Err(TransportError::Protocol(format!(
                "SOCKS5 UDP datagram truncated: {} > {}",
                payload.len(),
                out.len()
            )));
        }
        out[..payload.len()].copy_from_slice(payload);
        Ok((addr, payload.len()))
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }
}

/// Establishes a SOCKS5 UDP ASSOCIATE relay (`RFC 1928 §7`).
pub async fn socks5_udp_associate(
    proxy_addr: SocketAddr,
    auth: Option<ProxyAuth<'_>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Socks5UdpSession, TransportError> {
    if let Some(a) = &auth {
        if !a.allow_plaintext_auth {
            return Err(TransportError::InvalidConfig(
                "plaintext SOCKS5 password auth blocked unless explicitly opted in".to_string(),
            ));
        }
    }

    let mut control_stream = connect_tcp_protected(proxy_addr, timeout, protector, true).await?;
    socks5_handshake(&mut control_stream, auth, timeout).await?;

    let bind_ip = if proxy_addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };

    // Request UDP ASSOCIATE with 0.0.0.0:0 / [::]:0.
    let mut req = Vec::with_capacity(24);
    req.extend_from_slice(&[0x05, 0x03, 0x00]); // CMD=UDP ASSOCIATE
    encode_socks5_addr(
        &mut req,
        &ProxyTarget::SocketAddr(SocketAddr::new(bind_ip, 0)),
    )?;
    tokio::time::timeout(timeout, control_stream.write_all(&req))
        .await
        .map_err(|_| {
            TransportError::Timeout("SOCKS5 UDP ASSOCIATE write timed out".to_string())
        })??;

    let mut relay_addr = read_socks5_reply(&mut control_stream, timeout).await?;
    if relay_addr.port() == 0 {
        return Err(TransportError::Protocol(
            "SOCKS5 UDP ASSOCIATE returned port 0".to_string(),
        ));
    }
    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(proxy_addr.ip());
    }
    if !is_private_or_lan_ip(proxy_addr.ip()) && is_private_or_lan_ip(relay_addr.ip()) {
        return Err(TransportError::Protocol(
            "SOCKS5 UDP ASSOCIATE redirected to private/LAN address".to_string(),
        ));
    }
    let udp_bind_ip = if relay_addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let udp_socket = bind_udp_protected(SocketAddr::new(udp_bind_ip, 0), protector)?;
    udp_socket.connect(relay_addr).await?;

    Ok(Socks5UdpSession {
        _control_stream: control_stream,
        udp_socket,
        relay_addr,
        rx_buf: tokio::sync::Mutex::new(vec![0u8; 65_535]),
    })
}

/// Opens a plain HTTP CONNECT tunnel (`RFC 9110 §9.3.6`).
pub async fn http_connect(
    proxy_addr: SocketAddr,
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TcpStream, TransportError> {
    if let Some(a) = &auth {
        if !a.allow_plaintext_auth {
            return Err(TransportError::InvalidConfig(
                "plaintext HTTP Proxy-Authorization blocked unless explicitly opted in".to_string(),
            ));
        }
    }

    let mut stream = connect_tcp_protected(proxy_addr, timeout, protector, true).await?;
    perform_http_connect(&mut stream, target, auth, timeout).await?;
    Ok(stream)
}

/// Opens a plain HTTP CONNECT tunnel (`RFC 9110 §9.3.6`) with optional DPI framing on the
/// outer `CONNECT` request (`http_host_mix` + `strategy`).
pub async fn http_connect_with_compat(
    proxy_addr: SocketAddr,
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
    compat: &LocalCompatProfile,
    strategy: Option<DesyncStrategy>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TcpStream, TransportError> {
    if let Some(a) = &auth {
        if !a.allow_plaintext_auth {
            return Err(TransportError::InvalidConfig(
                "plaintext HTTP Proxy-Authorization blocked unless explicitly opted in".to_string(),
            ));
        }
    }

    let mut stream = connect_tcp_protected(proxy_addr, timeout, protector, true).await?;
    perform_http_connect_with_compat(&mut stream, target, auth, compat, strategy, timeout).await?;
    Ok(stream)
}

/// Opens a TLS-authenticated HTTPS CONNECT tunnel (verifying proxy cert + SNI).
pub async fn https_connect(
    proxy_addr: SocketAddr,
    sni_host: &str,
    target: &ProxyTarget,
    auth: Option<(&str, &str)>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TlsStream<TcpStream>, TransportError> {
    let tcp = connect_tcp_protected(proxy_addr, timeout, protector, true).await?;
    let mut tls_stream = connect_tls_stream(tcp, sni_host, tls_profile, timeout).await?;
    let auth_ref = auth.map(|(u, p)| ProxyAuth {
        username: u,
        password: p,
        allow_plaintext_auth: true, // Protected by outer TLS channel to the HTTPS proxy.
    });
    perform_http_connect(&mut tls_stream, target, auth_ref, timeout).await?;
    Ok(tls_stream)
}

/// Options for `https_connect_with_desync`.
pub struct HttpsDesyncConnectReq<'a> {
    pub proxy_addr: SocketAddr,
    pub sni_host: &'a str,
    pub target: &'a ProxyTarget,
    pub auth: Option<(&'a str, &'a str)>,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub strategy: DesyncStrategy,
    pub timeout: Duration,
}

/// Opens a TLS-authenticated HTTPS CONNECT tunnel while applying non-root DPI desync framing
/// to the **outer** TLS ClientHello toward the proxy server itself (Layer 2 under Layer 3).
pub async fn https_connect_with_desync(
    req: HttpsDesyncConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<TlsStream<DesyncFirstWriteStream>, TransportError> {
    let HttpsDesyncConnectReq {
        proxy_addr,
        sni_host,
        target,
        auth,
        tls_profile,
        compat,
        strategy,
        timeout,
    } = req;
    let mss = strategy_tcp_mss(strategy, compat);
    let win_clamp = strategy_tcp_window_clamp(strategy);
    let tcp = connect_tcp_protected_with_opts(proxy_addr, timeout, protector, true, mss, win_clamp)
        .await?;
    let desync = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strategy);
    let mut tls_stream = connect_tls_stream(desync, sni_host, tls_profile, timeout).await?;
    let auth_ref = auth.map(|(u, p)| ProxyAuth {
        username: u,
        password: p,
        allow_plaintext_auth: true,
    });
    perform_http_connect(&mut tls_stream, target, auth_ref, timeout).await?;
    Ok(tls_stream)
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    auth: Option<ProxyAuth<'_>>,
    timeout: Duration,
) -> Result<(), TransportError> {
    let methods: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    tokio::time::timeout(timeout, stream.write_all(methods))
        .await
        .map_err(|_| TransportError::Timeout("SOCKS5 greeting write timed out".to_string()))??;

    let mut resp = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| TransportError::Timeout("SOCKS5 greeting read timed out".to_string()))??;

    if resp[0] != 0x05 {
        return Err(TransportError::Protocol(format!(
            "unexpected SOCKS version {}",
            resp[0]
        )));
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let Some(a) = auth else {
                return Err(TransportError::Auth(
                    "SOCKS5 proxy requires username/password".to_string(),
                ));
            };
            let u = a.username.as_bytes();
            let p = a.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(TransportError::InvalidConfig(
                    "SOCKS5 username/password exceeds 255 bytes".to_string(),
                ));
            }
            let mut buf = Vec::with_capacity(3 + u.len() + p.len());
            buf.push(0x01);
            buf.push(u.len() as u8);
            buf.extend_from_slice(u);
            buf.push(p.len() as u8);
            buf.extend_from_slice(p);
            tokio::time::timeout(timeout, stream.write_all(&buf))
                .await
                .map_err(|_| {
                    TransportError::Timeout("SOCKS5 auth write timed out".to_string())
                })??;

            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(timeout, stream.read_exact(&mut auth_resp))
                .await
                .map_err(|_| TransportError::Timeout("SOCKS5 auth read timed out".to_string()))??;

            if auth_resp[1] != 0x00 {
                return Err(TransportError::Auth(
                    "SOCKS5 username/password rejected".to_string(),
                ));
            }
            Ok(())
        }
        0xFF => Err(TransportError::Auth(
            "SOCKS5 proxy offered no acceptable authentication method".to_string(),
        )),
        other => Err(TransportError::Protocol(format!(
            "unsupported SOCKS5 method {other}"
        ))),
    }
}

fn encode_socks5_addr(out: &mut Vec<u8>, target: &ProxyTarget) -> Result<(), TransportError> {
    match target {
        ProxyTarget::SocketAddr(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTarget::SocketAddr(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTarget::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(TransportError::InvalidConfig(
                    "SOCKS5 domain name length invalid".to_string(),
                ));
            }
            out.push(0x03);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_socks5_reply(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<SocketAddr, TransportError> {
    let mut head = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut head))
        .await
        .map_err(|_| TransportError::Timeout("SOCKS5 reply head timed out".to_string()))??;

    if head[0] != 0x05 {
        return Err(TransportError::Protocol(
            "invalid SOCKS5 reply version".to_string(),
        ));
    }
    if head[1] != 0x00 {
        let err = match head[1] {
            0x02 => TransportError::Auth("SOCKS5 connection not allowed by ruleset".to_string()),
            0x07 => TransportError::UdpUnsupported,
            code => TransportError::Protocol(format!("SOCKS5 reply error code 0x{code:02x}")),
        };
        return Err(err);
    }

    let ip = match head[3] {
        0x01 => {
            let mut b = [0u8; 4];
            tokio::time::timeout(timeout, stream.read_exact(&mut b))
                .await
                .map_err(|_| TransportError::Timeout("SOCKS5 IPv4 read timed out".to_string()))??;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            tokio::time::timeout(timeout, stream.read_exact(&mut b))
                .await
                .map_err(|_| TransportError::Timeout("SOCKS5 IPv6 read timed out".to_string()))??;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            tokio::time::timeout(timeout, stream.read_exact(&mut len))
                .await
                .map_err(|_| {
                    TransportError::Timeout("SOCKS5 domain len timed out".to_string())
                })??;
            let mut dom = vec![0u8; len[0] as usize];
            tokio::time::timeout(timeout, stream.read_exact(&mut dom))
                .await
                .map_err(|_| {
                    TransportError::Timeout("SOCKS5 domain read timed out".to_string())
                })??;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        atyp => {
            return Err(TransportError::Protocol(format!(
                "invalid SOCKS5 ATYP 0x{atyp:02x}"
            )));
        }
    };

    let mut port_b = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut port_b))
        .await
        .map_err(|_| TransportError::Timeout("SOCKS5 port read timed out".to_string()))??;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port_b)))
}

fn decode_socks5_udp_packet(pkt: &[u8]) -> Result<(SocketAddr, usize), TransportError> {
    if pkt.len() < 10 || pkt[2] != 0x00 {
        return Err(TransportError::Protocol(
            "invalid or fragmented SOCKS5 UDP packet".to_string(),
        ));
    }
    let (ip, pos) = match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return Err(TransportError::Protocol(
                    "short IPv4 UDP relay header".to_string(),
                ));
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            (IpAddr::V4(ip), 8)
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err(TransportError::Protocol(
                    "short IPv6 UDP relay header".to_string(),
                ));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&pkt[4..20]);
            (IpAddr::V6(Ipv6Addr::from(arr)), 20)
        }
        0x03 => {
            if pkt.len() < 7 {
                return Err(TransportError::Protocol(
                    "short domain UDP relay header".to_string(),
                ));
            }
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return Err(TransportError::Protocol(
                    "truncated domain UDP relay header".to_string(),
                ));
            }
            let domain = std::str::from_utf8(&pkt[5..5 + dlen]).map_err(|_| {
                TransportError::Protocol("invalid UTF-8 domain in SOCKS5 UDP reply".to_string())
            })?;
            return Err(TransportError::Protocol(format!(
                "SOCKS5 UDP reply used unrepresentable domain ATYP=0x03 ({domain})"
            )));
        }
        _ => {
            return Err(TransportError::Protocol(
                "unsupported ATYP in SOCKS5 UDP reply".to_string(),
            ));
        }
    };
    let port = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Ok((SocketAddr::new(ip, port), pos + 2))
}

async fn perform_http_connect_with_compat(
    stream: &mut TcpStream,
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
    compat: &LocalCompatProfile,
    strategy: Option<DesyncStrategy>,
    timeout: Duration,
) -> Result<(), TransportError> {
    let req = format_http_connect_request(target, auth)?;
    match strategy {
        Some(strat) => {
            let mut mixed = compat.clone();
            mixed.http_host_mix = true;
            tokio::time::timeout(
                timeout,
                write_tcp_initial_with_strategy(stream, req.as_bytes(), &mixed, Some(strat)),
            )
            .await
            .map_err(|_| TransportError::Timeout("HTTP CONNECT write timed out".to_string()))??;
        }
        None => {
            tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
                .await
                .map_err(|_| {
                    TransportError::Timeout("HTTP CONNECT write timed out".to_string())
                })??;
        }
    }
    read_http_connect_response(stream, timeout).await
}

fn format_http_connect_request(
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
) -> Result<String, TransportError> {
    if let ProxyTarget::Domain { host, .. } = target {
        if host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "HTTP CONNECT domain contains whitespace or control characters".to_string(),
            ));
        }
    }
    let host_port = target.host_port_string();
    let mut req = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n");
    if let Some(a) = auth {
        if a.username.bytes().any(|b| b < 0x20 || b == 0x7f)
            || a.password.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "HTTP CONNECT credentials contain control characters".to_string(),
            ));
        }
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", a.username, a.password));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    Ok(req)
}

async fn perform_http_connect<S>(
    stream: &mut S,
    target: &ProxyTarget,
    auth: Option<ProxyAuth<'_>>,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format_http_connect_request(target, auth)?;

    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("HTTP CONNECT write timed out".to_string()))??;

    read_http_connect_response(stream, timeout).await
}

async fn read_http_connect_response<S>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let header_read = tokio::time::timeout(timeout, async {
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before HTTP CONNECT response",
                ));
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
            if buf.len() > 8192 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP CONNECT response header exceeded 8 KiB",
                ));
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout("HTTP CONNECT response timed out".to_string()))?;

    header_read?;
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    match code {
        200..=299 => Ok(()),
        407 | 401 => Err(TransportError::Auth(format!(
            "HTTP proxy auth error: {status_line}"
        ))),
        _ => Err(TransportError::Protocol(format!(
            "HTTP CONNECT rejected: {status_line}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxy_target_http_connect_responses_and_socks5_address_encoding() {
        let sa_v4: SocketAddr = "192.0.2.1:443"
            .parse()
            .unwrap_or_else(|e| panic!("sa: {e}"));
        let sa_v6: SocketAddr = "[2001:db8::1]:8443"
            .parse()
            .unwrap_or_else(|e| panic!("sa: {e}"));
        assert_eq!(
            ProxyTarget::SocketAddr(sa_v4).host_port_string(),
            "192.0.2.1:443"
        );
        assert_eq!(
            ProxyTarget::Domain {
                host: "example.org".to_string(),
                port: 80
            }
            .host_port_string(),
            "example.org:80"
        );

        let mut buf = Vec::new();
        assert!(encode_socks5_addr(&mut buf, &ProxyTarget::SocketAddr(sa_v4)).is_ok());
        assert_eq!(buf[0], 0x01);
        buf.clear();
        assert!(encode_socks5_addr(&mut buf, &ProxyTarget::SocketAddr(sa_v6)).is_ok());
        assert_eq!(buf[0], 0x04);
        buf.clear();
        assert!(encode_socks5_addr(
            &mut buf,
            &ProxyTarget::Domain {
                host: "example.org".to_string(),
                port: 443
            }
        )
        .is_ok());
        assert_eq!(buf[0], 0x03);
        assert!(encode_socks5_addr(
            &mut buf,
            &ProxyTarget::Domain {
                host: "a".repeat(256),
                port: 443
            }
        )
        .is_err());

        // HTTP CONNECT formatting & header injection rejection
        assert!(format_http_connect_request(
            &ProxyTarget::Domain {
                host: "evil\r\nX-Bad: 1".to_string(),
                port: 443
            },
            None
        )
        .is_err());
        let ok_req = format_http_connect_request(
            &ProxyTarget::SocketAddr(sa_v6),
            Some(ProxyAuth {
                username: "u",
                password: "p",
                allow_plaintext_auth: true,
            }),
        );
        assert!(ok_req.is_ok_and(|s| s.contains("Proxy-Authorization: Basic dTpw\r\n")));

        // HTTP CONNECT response statuses: 200, 407, 401, 502, EOF
        for (raw, expect_ok, expect_auth) in [
            (
                &b"HTTP/1.1 200 Connection Established\r\n\r\n"[..],
                true,
                false,
            ),
            (b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n", false, true),
            (b"HTTP/1.1 401 Unauthorized\r\n\r\n", false, true),
            (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", false, false),
            (b"", false, false),
        ] {
            let (mut c, mut s) = tokio::io::duplex(256);
            let _ = s.write_all(raw).await;
            drop(s);
            let res = read_http_connect_response(&mut c, Duration::from_millis(500)).await;
            if expect_ok {
                assert!(res.is_ok());
            } else if expect_auth {
                assert!(matches!(res, Err(TransportError::Auth(_))));
            } else {
                assert!(res.is_err());
            }
        }
    }
}
