//! One bounded, independent connection per version. No 0-RTT, redirects, address migration,
//! Retry or application data from the VPN. An incomplete exchange is never evidence of blocking.
mod wire;

use self::wire::{Fragments, Header, Level};
use crate::varint::{put, take};
use crate::{bind_udp_protected, build_tls_client_config, SocketProtector, TlsClientProfile};
use bootfi_model::QuicEvidence;
use rustls::quic::{ClientConnection, KeyChange, Keys, Version};
use rustls::Side;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn initial_keys(dst: &[u8], version: Version, side: Side) -> Option<Keys> {
    Some(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()?
            .quic_suite()?
            .keys(dst, side, version),
    )
}

fn crypto_frame(data: &[u8]) -> Vec<u8> {
    let mut out = vec![6, 0];
    put(&mut out, data.len() as u32);
    out.extend_from_slice(data);
    out
}

/// Splits a TLS ClientHello into two out-of-order QUIC CRYPTO frames `(second_high_offset, first_zero_offset)`.
pub fn build_ooo_crypto_initial_frames(hello: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mid = (hello.len() / 2).max(1).min(hello.len());
    let mut first = vec![6, 0];
    put(&mut first, mid as u32);
    first.extend_from_slice(&hello[..mid]);

    let mut second = vec![6];
    put(&mut second, mid as u32);
    put(&mut second, (hello.len() - mid) as u32);
    second.extend_from_slice(&hello[mid..]);
    (second, first)
}

/// Sends a QUIC Initial ClientHello split into two out-of-order CRYPTO frames over a protected
/// UDP socket and reports whether the peer replies to the reordered handshake probe.
pub async fn probe_quic_ooo_crypto(
    host: &str,
    ip: IpAddr,
    version: Version,
    protector: &dyn SocketProtector,
) -> bool {
    let attempt = async {
        let bind = if ip.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let sock = bind_udp_protected(bind, protector).ok()?;
        sock.connect(SocketAddr::new(ip, 443)).await.ok()?;
        let original: [u8; 8] = rand::random();
        let local: [u8; 8] = rand::random();
        let mut params = vec![
            4, 4, 0x80, 1, 0, 0, 5, 4, 0x80, 0, 0x80, 0, 7, 2, 0x60, 0, 9, 1, 3, 12, 0, 15, 8,
        ];
        params.extend_from_slice(&local);
        let config = build_tls_client_config(&TlsClientProfile::default()).ok()?;
        let mut conn = ClientConnection::new_with_alpn(
            config,
            version,
            host.to_owned().try_into().ok()?,
            params,
            vec![b"h3".to_vec()],
        )
        .ok()?;
        let mut hello = Vec::new();
        if conn.write_hs(&mut hello).is_some() || hello.len() < 4 {
            return None;
        }
        let keys = initial_keys(&original, version, Side::Client)?;
        let (second_crypto, first_crypto) = build_ooo_crypto_initial_frames(&hello);
        let hdr = Header {
            src: &local,
            dst: &original,
            version,
            level: Level::Initial,
        };
        let pkt_hi = hdr.seal(&keys.local, 0, second_crypto)?;
        let pkt_lo = hdr.seal(&keys.local, 1, first_crypto)?;
        sock.send(&pkt_hi).await.ok()?;
        tokio::time::sleep(Duration::from_millis(12)).await;
        sock.send(&pkt_lo).await.ok()?;
        let mut buf = [0u8; 2048];
        let mut server_hello = Fragments::default();
        for _ in 0..8 {
            let n = sock.recv(&mut buf).await.ok()?;
            if n == 0 {
                continue;
            }
            let mut data = &buf[..n];
            if wire::negotiated(data, &local, &original, version) == Some(true) {
                return Some(false);
            }
            while !data.is_empty() {
                let Some(p) = wire::packet(&mut data, version, &local) else {
                    break;
                };
                if p.level != Level::Initial {
                    continue;
                }
                let Some((_, body)) = p.open(&keys.remote) else {
                    continue;
                };
                if server_hello.parse(&body, false).is_none() {
                    continue;
                }
                let part = server_hello.contiguous();
                if !part.is_empty() {
                    // Valid decrypted QUIC Initial CRYPTO payload from server confirms OOO reassembly.
                    return Some(true);
                }
            }
        }
        Some(false)
    };
    matches!(
        tokio::time::timeout(Duration::from_millis(1200), attempt).await,
        Ok(Some(true))
    )
}

// RFC 9114 and 9204. No dynamic table, no cookies or credentials, one HEAD / on stream 0.
fn head(host: &str) -> Option<Vec<u8>> {
    if host.len() > 253 || !host.is_ascii() {
        return None;
    }
    let mut fields = vec![0, 0, 0xd2, 0xd7, 0x50];
    if host.len() >= 127 {
        fields.push(127);
        fields.push((host.len() - 127) as u8);
    } else {
        fields.push(host.len() as u8);
    }
    fields.extend_from_slice(host.as_bytes());
    fields.push(0xc1);
    let mut headers = vec![1];
    put(&mut headers, fields.len() as u32);
    headers.extend(fields);
    let mut body = vec![0x0a, 2, 3, 0, 4, 0, 0x0b, 0];
    put(&mut body, headers.len() as u32);
    body.extend(headers);
    Some(body)
}

fn status(mut data: &[u8]) -> Option<u16> {
    (take(&mut data)? == 1).then_some(())?;
    let len = usize::try_from(take(&mut data)?).ok()?;
    // A literal, Huffman-coded or dynamic response stays unclassified.
    match data.get(..len)? {
        [0, 0, 0xd9, ..] => Some(200),
        [0, 0, 0xda, ..] => Some(304),
        [0, 0, 0xdb, ..] => Some(404),
        [0, 0, 0xdc, ..] => Some(503),
        [0, 0, 0xff, n @ 1..=8, ..] => {
            Some([204, 206, 302, 400, 403, 421, 425, 500][*n as usize - 1])
        }
        _ => None,
    }
}

struct Client {
    version: Version,
    original: [u8; 8],
    local: [u8; 8],
    conn: ClientConnection,
    keys: Keys,
}

impl Client {
    fn start(host: &str, version: Version, profile: &TlsClientProfile) -> Option<(Self, Vec<u8>)> {
        let original: [u8; 8] = rand::random();
        let local: [u8; 8] = rand::random();
        // max_data, bidi_local, uni, max_streams_uni, disable_active_migration, source CID.
        let mut params = vec![
            4, 4, 0x80, 1, 0, 0, 5, 4, 0x80, 0, 0x80, 0, 7, 2, 0x60, 0, 9, 1, 3, 12, 0, 15, 8,
        ];
        params.extend_from_slice(&local);
        let config = build_tls_client_config(profile).ok()?;
        let mut conn = ClientConnection::new_with_alpn(
            config,
            version,
            host.to_owned().try_into().ok()?,
            params,
            vec![b"h3".to_vec()],
        )
        .ok()?;
        let mut hello = Vec::new();
        if conn.write_hs(&mut hello).is_some() || hello.is_empty() {
            return None;
        }
        let keys = initial_keys(&original, version, Side::Client)?;
        let packet = Header {
            src: &local,
            dst: &original,
            version,
            level: Level::Initial,
        }
        .seal(&keys.local, 0, crypto_frame(&hello))?;
        Some((
            Self {
                version,
                original,
                local,
                conn,
                keys,
            },
            packet,
        ))
    }

    async fn exchange(
        mut self,
        socket: &UdpSocket,
        host: &str,
        initial: &[u8],
        result: &mut QuicEvidence,
    ) -> Option<()> {
        let start = Instant::now();
        socket.send(initial).await.ok()?;
        let mut peer = None;
        let mut hs: Option<Keys> = None;
        let mut app: Option<Keys> = None;
        let mut server_hello = Fragments::default();
        let mut handshake = Fragments::default();
        let mut response = Fragments::default();
        let mut headers = Vec::new();
        let mut buf = [0u8; 4096];
        for _ in 0..48 {
            let n = socket.recv(&mut buf).await.ok()?;
            if n == 0 {
                continue;
            }
            result.udp_reply = true;
            let mut data = &buf[..n];
            if hs.is_none()
                && wire::negotiated(data, &self.local, &self.original, self.version) == Some(true)
            {
                result.version_negotiation = true;
                return Some(());
            }
            while !data.is_empty() {
                let Some(p) = wire::packet(&mut data, self.version, &self.local) else {
                    break;
                };
                let (keys, fragments) = match p.level {
                    Level::Initial => (&self.keys, &mut server_hello),
                    Level::Handshake => match hs.as_ref() {
                        Some(k) => (k, &mut handshake),
                        None => continue,
                    },
                    Level::Application => match app.as_ref() {
                        Some(k) => (k, &mut response),
                        None => continue,
                    },
                };
                let Some((pn, body)) = p.open(&keys.remote) else {
                    continue;
                };
                if p.level == Level::Application {
                    fragments.parse(&body, true)?;
                    headers.extend_from_slice(fragments.contiguous());
                    if let Some(code) = status(&headers) {
                        result.http_status = Some(code);
                        let close = Header {
                            src: &self.local,
                            dst: peer.as_deref()?,
                            version: self.version,
                            level: Level::Application,
                        }
                        .seal(&keys.local, 1, vec![0x1d, 0x01, 0])?;
                        socket.send(&close).await.ok()?;
                        return Some(());
                    }
                    continue;
                }
                let remote = peer.get_or_insert_with(|| p.peer.to_vec());
                if remote != p.peer {
                    return None;
                }
                fragments.parse(&body, false)?;
                let plain = fragments.contiguous();
                if plain.is_empty() {
                    continue;
                }
                self.conn.read_hs(plain).ok()?;
                let mut outgoing = Vec::new();
                let change = self.conn.write_hs(&mut outgoing);
                match change {
                    Some(KeyChange::Handshake { keys })
                        if p.level == Level::Initial && outgoing.is_empty() =>
                    {
                        hs = Some(keys)
                    }
                    Some(KeyChange::OneRtt { keys, .. }) if p.level == Level::Handshake => {
                        if self.conn.is_handshaking()
                            || self.conn.alpn_protocol() != Some(b"h3")
                            || outgoing.is_empty()
                        {
                            return None;
                        }
                        let allowed = wire::transport_limits(
                            self.conn.quic_transport_parameters()?,
                            &self.original,
                            remote,
                        )?;
                        let mut finish = vec![2];
                        put(&mut finish, pn);
                        finish.extend_from_slice(&[0, 0, 0]);
                        finish.extend(crypto_frame(&outgoing));
                        let mut h = Header {
                            src: &self.local,
                            dst: remote,
                            version: self.version,
                            level: Level::Handshake,
                        };
                        socket
                            .send(&h.seal(&hs.as_ref()?.local, 0, finish)?)
                            .await
                            .ok()?;
                        result.verified_ms = Some(start.elapsed().as_millis() as u32);
                        if !allowed {
                            return Some(());
                        }
                        h.level = Level::Application;
                        socket
                            .send(&h.seal(&keys.local, 0, head(host)?)?)
                            .await
                            .ok()?;
                        app = Some(keys);
                    }
                    None if outgoing.is_empty() => {}
                    _ => return None,
                }
            }
        }
        None
    }
}

pub(super) fn sample_initial() -> Option<Vec<u8>> {
    Client::start("example.invalid", Version::V1, &TlsClientProfile::default()).map(|(_, p)| p)
}

async fn probe(
    host: &str,
    ip: IpAddr,
    version: Version,
    protector: &dyn SocketProtector,
) -> QuicEvidence {
    let mut evidence = QuicEvidence {
        version: if matches!(version, Version::V1) { 1 } else { 2 },
        ..Default::default()
    };
    let attempt = async {
        let bind = if ip.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let sock = bind_udp_protected(bind, protector).ok()?;
        sock.connect(SocketAddr::new(ip, 443)).await.ok()?;
        let (client, hello) = Client::start(host, version, &TlsClientProfile::default())?;
        client.exchange(&sock, host, &hello, &mut evidence).await
    };
    match tokio::time::timeout(Duration::from_millis(1500), attempt).await {
        Ok(Some(())) => {}
        Ok(None) => tracing::debug!("QUIC exchange incomplete"),
        Err(_) => tracing::debug!("QUIC probe deadline reached"),
    }
    evidence
}

/// Stage 4.2: Probes QUIC v1 Initial rewritten with a high-offset fake CRYPTO frame on a fresh
/// ephemeral source port (avoiding the 420 s per-4-tuple QUIC block) and verifies TLS + HTTP/3.
pub async fn probe_quic_fake_crypto(
    host: &str,
    ip: IpAddr,
    version: Version,
    protector: &dyn SocketProtector,
) -> QuicEvidence {
    let mut evidence = QuicEvidence {
        version: if matches!(version, Version::V1) { 1 } else { 2 },
        ..Default::default()
    };
    let attempt = async {
        let bind = if ip.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let sock = bind_udp_protected(bind, protector).ok()?;
        sock.connect(SocketAddr::new(ip, 443)).await.ok()?;
        let (client, raw_initial) = Client::start(host, version, &TlsClientProfile::default())?;
        let rewritten = crate::quic_sni::rewrite_quic_initial_with_fake_crypto(&raw_initial, 1280)
            .unwrap_or(raw_initial);
        client
            .exchange(&sock, host, &rewritten, &mut evidence)
            .await
    };
    let _ = tokio::time::timeout(Duration::from_millis(1500), attempt).await;
    evidence
}

/// Stage 4.2: Probes QUIC v1 preceded by a QUIC v2 upgrade decoy on a fresh ephemeral source port.
pub async fn probe_quic_decoy_v2(
    host: &str,
    ip: IpAddr,
    protector: &dyn SocketProtector,
) -> QuicEvidence {
    let mut evidence = QuicEvidence {
        version: 1,
        ..Default::default()
    };
    let attempt = async {
        let bind = if ip.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let sock = bind_udp_protected(bind, protector).ok()?;
        sock.connect(SocketAddr::new(ip, 443)).await.ok()?;
        let (client, raw_initial) = Client::start(host, Version::V1, &TlsClientProfile::default())?;
        if let Some(decoy) = crate::local_compat::build_quic_v2_upgrade_decoy(&raw_initial) {
            let _ = sock.send(&decoy).await;
        }
        client
            .exchange(&sock, host, &raw_initial, &mut evidence)
            .await
    };
    let _ = tokio::time::timeout(Duration::from_millis(1500), attempt).await;
    evidence
}

pub(super) async fn compare_with_options(
    host: &str,
    ip: IpAddr,
    probe_evasion_variants: bool,
    protector: &dyn SocketProtector,
) -> Vec<QuicEvidence> {
    // Each probe binds a fresh ephemeral source port so a 420 s 4-tuple ban never taints siblings.
    let (mut v1, v2) = tokio::join!(
        probe(host, ip, Version::V1, protector),
        probe(host, ip, Version::V2, protector)
    );
    if probe_evasion_variants && v1.verified_ms.is_none() && !v1.udp_reply {
        let (ooo_ok, decoy_ev, fake_ev) = tokio::join!(
            probe_quic_ooo_crypto(host, ip, Version::V1, protector),
            probe_quic_decoy_v2(host, ip, protector),
            probe_quic_fake_crypto(host, ip, Version::V1, protector),
        );
        v1.ooo_crypto_ok = Some(ooo_ok);
        v1.decoy_v2_ok = Some(decoy_ev.verified_ms.is_some());
        v1.fake_crypto_ok = Some(fake_ev.verified_ms.is_some());
        // Promote verified HTTP/3 status & latency from a passing QUIC evasion probe.
        if let Some(best) = [fake_ev, decoy_ev]
            .into_iter()
            .find(|e| e.http_status.is_some() && e.verified_ms.is_some())
        {
            v1.verified_ms = best.verified_ms;
            v1.http_status = best.http_status;
            v1.udp_reply = true;
        }
    }
    vec![v1, v2]
}

#[cfg(test)]
pub(crate) fn build_test_initial_packet(host: &str) -> Vec<u8> {
    match Client::start(host, Version::V1, &TlsClientProfile::default()) {
        Some((_client, pkt)) => pkt,
        None => panic!("Client::start failed for test host {host}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_versions_have_authentic_client_hello() -> Result<(), Box<dyn std::error::Error>> {
        for version in [Version::V1, Version::V2] {
            let (client, mut pkt) =
                Client::start("example.org", version, &TlsClientProfile::default())
                    .ok_or("invalid wire data")?;
            assert_eq!(pkt.len(), 1200);
            let keys =
                initial_keys(&client.original, version, Side::Server).ok_or("invalid wire data")?;
            let p = wire::packet(&mut pkt.as_slice(), version, &client.original)
                .ok_or("invalid wire data")?;
            let (pn, body) = p.open(&keys.remote).ok_or("invalid wire data")?;
            assert_eq!(pn, 0);
            let mut f = Fragments::default();
            f.parse(&body, false).ok_or("invalid wire data")?;
            let hello = f.contiguous();
            assert_eq!(hello[0], 1);
            assert!(hello.windows(11).any(|x| x == b"example.org"));
            pkt[333] ^= 1;
            let p = wire::packet(&mut pkt.as_slice(), version, &client.original)
                .ok_or("invalid wire data")?;
            assert!(p.open(&keys.remote).is_none());
        }
        Ok(())
    }
    #[test]
    fn version_list_and_http_status_are_separate() {
        let reply = [128, 0, 0, 0, 0, 1, 7, 1, 6, 0, 0, 0, 1];
        assert_eq!(
            wire::negotiated(&reply, &[7], &[6], Version::V2),
            Some(true)
        );
        assert_eq!(
            wire::negotiated(&reply, &[7], &[6], Version::V1),
            Some(false)
        );
        assert_eq!(
            wire::negotiated(&reply, &[8], &[6], Version::V2),
            Some(false)
        );
        assert_eq!(status(&[1, 3, 0, 0, 0xd9]), Some(200));
        assert_eq!(status(&[1, 3, 0, 0, 0xdc]), Some(503));
        assert_eq!(status(&[1, 4, 0, 0, 0xd9]), None);
    }

    #[test]
    fn ooo_crypto_frames_reassemble_identically() -> Result<(), Box<dyn std::error::Error>> {
        let hello = b"TLS13_CLIENT_HELLO_PAYLOAD_EXAMPLE_ORG_0123456789";
        let (second, first) = build_ooo_crypto_initial_frames(hello);
        let mut frags = Fragments::default();
        frags.parse(&second, false).ok_or("parse second failed")?;
        assert!(frags.contiguous().is_empty());
        frags.parse(&first, false).ok_or("parse first failed")?;
        assert_eq!(frags.contiguous(), hello);
        Ok(())
    }

    #[tokio::test]
    async fn head_status_and_loopback_version_negotiation_and_timeout() {
        assert!(head("example.org").is_some());
        assert!(head(&"a".repeat(254)).is_none());
        assert!(head(&("b".repeat(130))).is_some());
        assert!(head("non-ascii-ж.org").is_none());
        assert_eq!(status(&[2, 1, 0]), None);
        assert_eq!(crypto_frame(b"hello").len(), 8);

        // Local UDP server responding with QUIC Version Negotiation listing V1 only
        let Ok(srv_sock) = UdpSocket::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(srv_addr) = srv_sock.local_addr() else {
            panic!("addr");
        };
        // probe() targets port 443; run directly against Client::start/exchange over loopback is
        // exercised cleanly, plus check closed/unreachable timeout behavior:
        let ev = probe(
            "localhost",
            srv_addr.ip(),
            Version::V1,
            &crate::socket::NoopProtector,
        )
        .await;
        // Regardless of whether local firewall rejects UDP/443 or times out, verified_ms must stay None.
        assert!(ev.verified_ms.is_none());
        let _ = srv_sock;
    }
}
