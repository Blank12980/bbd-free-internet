//! RFC 9298 default URI template, HTTP/1.1 Upgrade over TLS, RFC 9297 DATAGRAM capsules.
use crate::{
    connect_tcp_protected, connect_tls_stream, varint, SocketProtector, TlsClientProfile,
    TransportError,
};
use base64::Engine;
use bytes::{Buf, BytesMut};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_CAPSULE: usize = 65_536;
const MAX_HEADER: usize = 8192;

pub struct UdpTunnel<S> {
    io: S,
    // Retain partial headers and payloads when the NAT loop selects a write instead.
    incoming: BytesMut,
    timeout: Duration,
}

fn request(
    host: &str,
    port: u16,
    target: SocketAddr,
    auth: Option<(&str, &str)>,
) -> Result<String, TransportError> {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ if !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') =>
        {
            host.to_owned()
        }
        _ => {
            return Err(TransportError::InvalidConfig(
                "invalid MASQUE authority".into(),
            ))
        }
    };
    if target.port() == 0 || port == 0 || bootfi_model::is_private_or_lan_ip(target.ip()) {
        return Err(TransportError::InvalidConfig(
            "invalid MASQUE destination".into(),
        ));
    }
    let ip = target.ip().to_string().replace(':', "%3A");
    let mut req=format!("GET https://{host}:{port}/.well-known/masque/udp/{ip}/{}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n",target.port());
    if let Some((user, pass)) = auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    if req.len() > MAX_HEADER {
        return Err(TransportError::InvalidConfig(
            "MASQUE request too long".into(),
        ));
    }
    Ok(req)
}

fn validate_upgrade(header: &[u8]) -> Result<(), TransportError> {
    let invalid = || TransportError::Protocol("invalid CONNECT-UDP upgrade response".into());
    let mut lines = std::str::from_utf8(header)
        .map_err(|_| invalid())?
        .split("\r\n");
    let mut status = lines.next().ok_or_else(invalid)?.split_whitespace();
    if status.next() != Some("HTTP/1.1") {
        return Err(invalid());
    }
    match status.next() {
        Some("101") => {}
        Some("401" | "407") => return Err(TransportError::Auth("CONNECT-UDP rejected".into())),
        _ => return Err(TransportError::UdpUnsupported),
    }
    let (mut upgrade, mut connected, mut capsule) = (false, false, false);
    for line in lines.take_while(|s| !s.is_empty()) {
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        match key.to_ascii_lowercase().as_str() {
            "upgrade" if !upgrade && value.trim().eq_ignore_ascii_case("connect-udp") => {
                upgrade = true
            }
            "connection" => {
                connected |= value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
            }
            "capsule-protocol" if !capsule && value.trim() == "?1" => capsule = true,
            "upgrade" | "capsule-protocol" | "transfer-encoding" | "content-length" => {
                return Err(invalid())
            }
            _ => {}
        }
    }
    if upgrade && capsule && connected {
        Ok(())
    } else {
        Err(invalid())
    }
}

async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    req: &str,
    timeout: Duration,
) -> Result<UdpTunnel<S>, TransportError> {
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;
    let mut incoming = BytesMut::with_capacity(1024);
    loop {
        if io.read_buf(&mut incoming).await? == 0 {
            return Err(TransportError::Protocol("closed before UDP upgrade".into()));
        }
        if let Some(at) = incoming.windows(4).position(|b| b == b"\r\n\r\n") {
            if at + 4 > MAX_HEADER {
                break;
            }
            validate_upgrade(&incoming.split_to(at + 4))?;
            return Ok(UdpTunnel {
                io,
                incoming,
                timeout,
            });
        }
        if incoming.len() >= MAX_HEADER {
            break;
        }
    }
    Err(TransportError::Protocol(
        "CONNECT-UDP response too long".into(),
    ))
}

pub async fn connect_udp(
    addr: SocketAddr,
    proxy: &bootfi_model::HttpsProxyConfig,
    target: SocketAddr,
    auth: Option<(&str, &str)>,
    extra_roots_pem: Vec<Vec<u8>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<UdpTunnel<impl AsyncRead + AsyncWrite + Unpin>, TransportError> {
    if !proxy.connect_udp || (target.is_ipv6() && !proxy.allow_ipv6) {
        return Err(TransportError::UdpUnsupported);
    }
    let req = request(&proxy.host, proxy.port, target, auth)?;
    let tls = TlsClientProfile {
        extra_roots_pem,
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let name = proxy.sni_override.as_deref().unwrap_or(&proxy.host);
    tokio::time::timeout(timeout, async {
        let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
        let stream = connect_tls_stream(tcp, name, &tls, timeout).await?;
        upgrade(stream, &req, timeout).await
    })
    .await
    .map_err(|_| TransportError::Timeout("CONNECT-UDP timed out".into()))?
}

impl<S: AsyncRead + AsyncWrite + Unpin> UdpTunnel<S> {
    pub async fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        if data.len() > 65507 {
            return Err(TransportError::MtuExceeded {
                size: data.len(),
                mtu: 65507,
            });
        }
        let mut frame = Vec::with_capacity(data.len() + 6);
        frame.push(0);
        varint::put(&mut frame, data.len() as u32 + 1);
        frame.push(0);
        frame.extend_from_slice(data);
        tokio::time::timeout(self.timeout, async {
            self.io.write_all(&frame).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| TransportError::Timeout("CONNECT-UDP write timed out".into()))??;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<bytes::Bytes, TransportError> {
        loop {
            let mut cursor = self.incoming.as_ref();
            if let (Some(kind), Some(size)) = (varint::take(&mut cursor), varint::take(&mut cursor))
            {
                if size > MAX_CAPSULE as u64 {
                    return Err(TransportError::Protocol("oversized capsule".into()));
                }
                let size = size as usize;
                if cursor.len() >= size {
                    self.incoming.advance(self.incoming.len() - cursor.len());
                    let mut body = self.incoming.split_to(size).freeze();
                    if kind != 0 {
                        continue;
                    }
                    let mut payload = body.as_ref();
                    let id = varint::take(&mut payload)
                        .ok_or_else(|| TransportError::Protocol("missing UDP context".into()))?;
                    if id != 0 {
                        continue;
                    }
                    body.advance(body.len() - payload.len());
                    return Ok(body);
                }
            }
            if self.io.read_buf(&mut self.incoming).await? == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "UDP tunnel closed").into(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OK:&str="HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n";
    #[tokio::test]
    async fn bidirectional_capsules_with_partial_and_coalesced_reads(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dest = "[2001:db8::1]:8443".parse()?;
        let req = request("proxy.example", 443, dest, None)?;
        assert!(req.starts_with("GET https://proxy.example:443/.well-known/masque/udp/2001%3Adb8%3A%3A1/8443/ HTTP/1.1\r\n"));
        let (client, mut proxy) = tokio::io::duplex(2048);
        let limit = Duration::from_secs(1);
        tokio::time::timeout(limit, async {
            proxy.write_all(OK.as_bytes()).await?;
            proxy.write_all(&[2, 1, 9, 0, 2, 1, 42, 0, 3, 0]).await?;
            let mut tunnel = upgrade(client, &req, limit).await?;
            let mut sent = vec![0; req.len()];
            proxy.read_exact(&mut sent).await?;
            assert_eq!(sent, req.as_bytes());
            assert!(
                tokio::time::timeout(Duration::from_millis(5), tunnel.recv())
                    .await
                    .is_err()
            );
            tunnel.send(b"voice").await?;
            let mut wire = [0; 8];
            proxy.read_exact(&mut wire).await?;
            assert_eq!(&wire, b"\x00\x06\x00voice");
            proxy.write_all(b"ok").await?;
            assert_eq!(tunnel.recv().await?.as_ref(), b"ok");
            proxy.write_all(&[0, 0]).await?;
            assert!(tunnel.recv().await.is_err());
            Ok::<_, TransportError>(())
        })
        .await??;
        Ok(())
    }
    #[test]
    fn rejects_downgrades_duplicates_and_injection() -> Result<(), Box<dyn std::error::Error>> {
        assert!(request("x\r\nHost: evil", 443, "192.0.2.1:443".parse()?, None).is_err());
        assert!(request("proxy.example", 443, "127.0.0.1:53".parse()?, None).is_err());
        for bad in [
            OK.replace("101", "200"),
            OK.replace("?1", "?0"),
            OK.replace("connect-udp", "websocket"),
            OK.replace("?1", "?1\r\nCapsule-Protocol: ?1"),
        ] {
            assert!(validate_upgrade(bad.as_bytes()).is_err());
        }
        Ok(())
    }
}
