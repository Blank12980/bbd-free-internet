//! Opt-in non-root encrypted DNS tunnel transport (`dnstt` / `XDNS` pattern).
//!
//! Security & clean-DNS invariants:
//! - Strictly separated from BootFI's clean-DNS resolver (v1.0.2 policy unchanged).
//! - Zero raw IP-spoofing (works on standard non-root Android sockets via DoH, DoT, or UDP).
//! - End-to-end authenticated encryption per tunnel session: ephemeral X25519 DH with the pinned
//!   `server_pubkey_hex` -> SHA-256 directional keys -> `ChaCha20-Poly1305` AEAD per frame.
//! - RFC 4648 lowercase unpadded base32 labels strictly capped at `<= 63` bytes and total QNAME
//!   capped at `<= 253` bytes.

use crate::dns::{resolve_dns_doh, resolve_dns_dot, resolve_dns_udp};
use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::xhttp::parse_xhttp_relay_url;
use bootfi_model::{DnsTunnelConfig, DnsTunnelTransport, LocalCompatProfile};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const FRAME_FLAG_FIN: u8 = 0x01;
const FRAME_FLAG_POLL: u8 = 0x02;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const AEAD_TAG_LEN: usize = 16;

/// Encodes bytes as lowercase unpadded RFC 4648 base32 (safe for DNS labels).
pub fn base32_encode_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc = 0u16;
    let mut bits = 0u8;
    for &b in data {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase unpadded RFC 4648 base32.
pub fn base32_decode_lower(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((raw.len() * 5) / 8);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in raw.bytes() {
        if b == b'=' {
            continue;
        }
        let val = match b.to_ascii_lowercase() {
            b'a'..=b'z' => b.to_ascii_lowercase() - b'a',
            b'2'..=b'7' => 26 + (b - b'2'),
            _ => return None,
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Derives directional `ChaCha20-Poly1305` keys from an X25519 shared secret and 8-byte session ID.
pub fn derive_dns_tunnel_keys(
    shared_secret: &[u8; 32],
    sid: &[u8; 8],
) -> Result<([u8; 32], [u8; 32]), TransportError> {
    let mut up_hash = Sha256::new();
    up_hash.update(b"bootfi-dnst-up-v1");
    up_hash.update(shared_secret);
    up_hash.update(sid);
    let up_key: [u8; 32] = up_hash.finalize().into();

    let mut dn_hash = Sha256::new();
    dn_hash.update(b"bootfi-dnst-dn-v1");
    dn_hash.update(shared_secret);
    dn_hash.update(sid);
    let dn_key: [u8; 32] = dn_hash.finalize().into();
    Ok((up_key, dn_key))
}

fn make_nonce(seq: u64, dir_byte: u8) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir_byte;
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

/// Encrypts `(seq, flags, payload)` using `ChaCha20-Poly1305` with sequence-bound nonce.
pub fn seal_dns_tunnel_frame(
    key_bytes: &[u8; 32],
    dir_byte: u8,
    seq: u64,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = Vec::with_capacity(1 + payload.len() + AEAD_TAG_LEN);
    buf.push(flags);
    buf.extend_from_slice(payload);
    key.seal_in_place_append_tag(make_nonce(seq, dir_byte), Aad::empty(), &mut buf)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD seal failed".to_string()))?;
    Ok(buf)
}

/// Decrypts and authenticates a `ChaCha20-Poly1305` DNS tunnel frame.
pub fn open_dns_tunnel_frame(
    key_bytes: &[u8; 32],
    dir_byte: u8,
    seq: u64,
    ciphertext: &[u8],
) -> Result<(u8, Vec<u8>), TransportError> {
    if ciphertext.len() < 1 + AEAD_TAG_LEN {
        return Err(TransportError::Protocol(
            "DNS tunnel ciphertext truncated".to_string(),
        ));
    }
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = ciphertext.to_vec();
    let plain = key
        .open_in_place(make_nonce(seq, dir_byte), Aad::empty(), &mut buf)
        .map_err(|_| TransportError::Auth("DNS tunnel AEAD authentication failed".to_string()))?;
    Ok((plain[0], plain[1..].to_vec()))
}

/// Encodes one encrypted uplink packet into an RFC 1035 `IN TXT` query under `zone`.
/// Layout before base32: `client_pub(32, only seq==1) || sid(8) || seq(8) || sealed_frame`.
/// Enforces `max_label_bytes <= 63` and `max_qname_bytes <= 253`.
#[allow(clippy::too_many_arguments)]
pub fn build_dns_tunnel_query(
    tx_id: u16,
    zone: &str,
    sid: &[u8; 8],
    client_pub: Option<&[u8; 32]>,
    seq: u64,
    sealed: &[u8],
    max_label_bytes: u8,
    max_qname_bytes: u8,
) -> Result<Vec<u8>, TransportError> {
    let clean_zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut raw = Vec::with_capacity(32 + 8 + 8 + sealed.len());
    raw.push(if client_pub.is_some() { 1 } else { 0 });
    if let Some(pk) = client_pub {
        raw.extend_from_slice(pk);
    }
    raw.extend_from_slice(sid);
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.extend_from_slice(sealed);

    let b32 = base32_encode_lower(&raw);
    let lbl_cap = usize::from(max_label_bytes.clamp(16, 63));
    let qname_cap = usize::from(max_qname_bytes.clamp(64, 253));

    let mut labels: Vec<String> = b32
        .as_bytes()
        .chunks(lbl_cap)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    for zl in clean_zone.split('.') {
        labels.push(zl.to_string());
    }
    let qname = labels.join(".");
    if qname.len() > qname_cap || qname.len() > 253 {
        return Err(TransportError::InvalidConfig(format!(
            "DNS tunnel QNAME length {} exceeds limit {qname_cap}",
            qname.len()
        )));
    }

    let mut pkt = Vec::with_capacity(12 + qname.len() + 6);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for lbl in &labels {
        pkt.push(lbl.len() as u8);
        pkt.extend_from_slice(lbl.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

/// Extracts and concatenates base32 TXT character-strings from the first `IN TXT` answer RR.
pub fn extract_dns_txt_payload(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < packet.len() {
            let l = packet[off];
            if l == 0 {
                off += 1;
                break;
            }
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + usize::from(l);
        }
        off += 4;
    }
    if off >= packet.len() {
        return None;
    }
    for _ in 0..ancount {
        while off < packet.len() {
            let l = packet[off];
            if l == 0 {
                off += 1;
                break;
            }
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + usize::from(l);
        }
        if off + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10;
        if off + rdlen > packet.len() {
            return None;
        }
        if rtype == 16 {
            let mut end = off;
            let limit = off + rdlen;
            let mut txt = String::new();
            while end < limit {
                let slen = usize::from(packet[end]);
                end += 1;
                if end + slen > limit {
                    return None;
                }
                txt.push_str(std::str::from_utf8(&packet[end..end + slen]).ok()?);
                end += slen;
            }
            return base32_decode_lower(&txt);
        }
        off += rdlen;
    }
    None
}

/// Returns the DNS RRType wire code for `DnsTunnelRecordType`.
pub fn dns_tunnel_record_type_code(rt: bootfi_model::DnsTunnelRecordType) -> u16 {
    match rt {
        bootfi_model::DnsTunnelRecordType::Txt => 16,
        bootfi_model::DnsTunnelRecordType::HttpsSvc => 65,
        bootfi_model::DnsTunnelRecordType::Aaaa => 28,
    }
}

/// Extracts tunnel downlink payload from TXT (16), HTTPS/SVCB (65), or AAAA (28) answer records.
pub fn extract_dns_tunnel_record_payload(
    packet: &[u8],
    record_type: bootfi_model::DnsTunnelRecordType,
) -> Option<Vec<u8>> {
    if matches!(record_type, bootfi_model::DnsTunnelRecordType::Txt) {
        return extract_dns_txt_payload(packet);
    }
    if packet.len() < 12 {
        return None;
    }
    let want = dns_tunnel_record_type_code(record_type);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < packet.len() {
            let len = usize::from(packet[off]);
            off += 1;
            if len == 0 {
                break;
            }
            if (len & 0xc0) == 0xc0 {
                off += 1;
                break;
            }
            off += len;
        }
        off += 4;
    }
    let mut raw = Vec::new();
    for _ in 0..ancount {
        if off >= packet.len() {
            break;
        }
        if (packet[off] & 0xc0) == 0xc0 {
            off += 2;
        } else {
            while off < packet.len() && packet[off] != 0 {
                off += usize::from(packet[off]) + 1;
            }
            off += 1;
        }
        if off + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10;
        if off + rdlen > packet.len() {
            break;
        }
        if rtype == want {
            match record_type {
                bootfi_model::DnsTunnelRecordType::HttpsSvc if rdlen > 3 => {
                    // Skip SvcPriority(2) + TargetName(>=1), then extract SvcParam value bytes (key=65280 or raw).
                    let mut p = off + 2;
                    while p < off + rdlen && packet[p] != 0 {
                        p += usize::from(packet[p]) + 1;
                    }
                    p += 1;
                    if p + 4 <= off + rdlen {
                        let vlen = u16::from_be_bytes([packet[p + 2], packet[p + 3]]) as usize;
                        if p + 4 + vlen <= off + rdlen {
                            raw.extend_from_slice(&packet[p + 4..p + 4 + vlen]);
                        }
                    }
                }
                bootfi_model::DnsTunnelRecordType::Aaaa if rdlen == 16 => {
                    raw.extend_from_slice(&packet[off..off + 16]);
                }
                _ => {}
            }
        }
        off += rdlen;
    }
    (!raw.is_empty()).then_some(raw)
}

/// Sliding-window ARQ engine (`window = 8`) with SACK bitmask, adaptive RTO, and OOO reassembly.
#[derive(Debug)]
pub struct DnsArqSession {
    window: usize,
    next_send_seq: u32,
    send_unacked: std::collections::BTreeMap<u32, (Vec<u8>, Instant, u32)>,
    next_recv_seq: u32,
    recv_ooo: std::collections::BTreeMap<u32, Vec<u8>>,
    srtt_ms: f64,
    rttvar_ms: f64,
}

impl Default for DnsArqSession {
    fn default() -> Self {
        Self::new(8)
    }
}

impl DnsArqSession {
    pub fn new(window: usize) -> Self {
        Self {
            window: window.clamp(1, 32),
            next_send_seq: 1,
            send_unacked: std::collections::BTreeMap::new(),
            next_recv_seq: 1,
            recv_ooo: std::collections::BTreeMap::new(),
            srtt_ms: 180.0,
            rttvar_ms: 90.0,
        }
    }

    pub fn can_send(&self) -> bool {
        self.send_unacked.len() < self.window
    }

    pub fn enqueue_tx(&mut self, payload: Vec<u8>, now: Instant) -> Option<u32> {
        if !self.can_send() {
            return None;
        }
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        self.send_unacked.insert(seq, (payload, now, 0));
        Some(seq)
    }

    /// Processes cumulative `ack_seq` + 8-bit `sack_mask` (bit `i` confirms `ack_seq + 1 + i`).
    pub fn on_ack(&mut self, ack_seq: u32, sack_mask: u8, now: Instant) {
        let mut acked = Vec::new();
        for (&seq, (_, sent_at, _)) in &self.send_unacked {
            let cum_ok = seq <= ack_seq;
            let sack_ok = seq > ack_seq
                && (seq - ack_seq) <= 8
                && (sack_mask & (1u8 << (seq - ack_seq - 1))) != 0;
            if cum_ok || sack_ok {
                let sample = now.saturating_duration_since(*sent_at).as_millis() as f64;
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * (self.srtt_ms - sample).abs();
                self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * sample;
                acked.push(seq);
            }
        }
        for s in acked {
            self.send_unacked.remove(&s);
        }
    }

    pub fn rto(&self) -> Duration {
        let ms = (self.srtt_ms + 4.0 * self.rttvar_ms).clamp(60.0, 2500.0);
        Duration::from_millis(ms as u64)
    }

    pub fn collect_retransmits(&mut self, now: Instant) -> Vec<(u32, Vec<u8>)> {
        let rto = self.rto();
        let mut out = Vec::new();
        for (&seq, (data, sent_at, retries)) in &mut self.send_unacked {
            if now.saturating_duration_since(*sent_at) >= rto {
                *sent_at = now;
                *retries = retries.saturating_add(1);
                out.push((seq, data.clone()));
            }
        }
        out
    }

    /// Inserts a received packet and returns contiguous in-order chunks plus `(ack_seq, sack_mask)`.
    pub fn on_rx(&mut self, seq: u32, payload: Vec<u8>) -> (Vec<Vec<u8>>, u32, u8) {
        if seq >= self.next_recv_seq && seq < self.next_recv_seq + (self.window as u32) * 2 {
            self.recv_ooo.entry(seq).or_insert(payload);
        }
        let mut ready = Vec::new();
        while let Some(chunk) = self.recv_ooo.remove(&self.next_recv_seq) {
            ready.push(chunk);
            self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
        }
        let ack_seq = self.next_recv_seq.saturating_sub(1);
        let mut sack_mask = 0u8;
        for i in 0..8u32 {
            if self.recv_ooo.contains_key(&(ack_seq + 1 + i)) {
                sack_mask |= 1u8 << i;
            }
        }
        (ready, ack_seq, sack_mask)
    }

    pub fn has_in_flight(&self) -> bool {
        !self.send_unacked.is_empty()
    }
}

/// Computes the max raw plaintext payload bytes fitting inside a single DNS tunnel query.
pub fn max_dns_tunnel_chunk_bytes(
    zone: &str,
    max_label_bytes: u8,
    max_qname_bytes: u8,
    include_pubkey: bool,
) -> usize {
    let qname_cap = usize::from(max_qname_bytes.clamp(64, 253));
    let zone_overhead = zone.trim().trim_end_matches('.').len() + 2;
    let lbl_cap = usize::from(max_label_bytes.clamp(16, 63));
    let usable_chars = qname_cap.saturating_sub(zone_overhead);
    let max_labels = (usable_chars / (lbl_cap + 1)).max(1);
    let b32_chars = usable_chars.saturating_sub(max_labels);
    let raw_bytes = (b32_chars * 5) / 8;
    let hdr = 1 + if include_pubkey { 32 } else { 0 } + 8 + 8 + 1 + AEAD_TAG_LEN;
    raw_bytes.saturating_sub(hdr)
}

enum UplinkMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<io::Result<()>>),
}

/// Bidirectional encrypted stream over DNS `IN TXT` queries/answers (`AsyncRead + AsyncWrite`).
pub struct DnsTunnelStream {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: VecDeque<u8>,
    tx: mpsc::Sender<UplinkMsg>,
    pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    eof: bool,
    worker: JoinHandle<()>,
}

impl Drop for DnsTunnelStream {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl AsyncRead for DnsTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let (head, tail) = self.read_buf.as_slices();
            let first = take.min(head.len());
            buf.put_slice(&head[..first]);
            if first < take {
                buf.put_slice(&tail[..take - first]);
            }
            self.read_buf.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                self.eof = true;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Some(Ok(bytes))) => {
                if bytes.is_empty() {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let take = buf.remaining().min(bytes.len());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.read_buf.extend(&bytes[take..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for DnsTunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let permit = match self.tx.try_reserve() {
            Ok(p) => p,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "DNS tunnel closed",
                )));
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        let take = buf.len().min(4096);
        permit.send(UplinkMsg::Data(buf[..take].to_vec()));
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(rx) = self.pending_flush.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(res)) => {
                    self.pending_flush = None;
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(_)) => {
                    self.pending_flush = None;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let (done_tx, done_rx) = oneshot::channel();
        if self.tx.try_send(UplinkMsg::Flush(done_tx)).is_err() {
            return Poll::Ready(Ok(()));
        }
        self.pending_flush = Some(done_rx);
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(rx) = self.pending_close.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(res)) => {
                    self.pending_close = None;
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(_)) => {
                    self.pending_close = None;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let (done_tx, done_rx) = oneshot::channel();
        if self.tx.try_send(UplinkMsg::Close(done_tx)).is_err() {
            return Poll::Ready(Ok(()));
        }
        self.pending_close = Some(done_rx);
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_dns_query(
    cfg: &DnsTunnelConfig,
    resolver_sa: SocketAddr,
    doh_host: &str,
    doh_path: &str,
    query: &[u8],
    tls: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    match cfg.transport {
        DnsTunnelTransport::Udp => resolve_dns_udp(resolver_sa, query, timeout, protector).await,
        DnsTunnelTransport::Tcp => {
            let mut tcp =
                crate::socket::connect_tcp_protected(resolver_sa, timeout, protector, true).await?;
            crate::dns::resolve_dns_tcp_over_stream(&mut tcp, query, timeout).await
        }
        DnsTunnelTransport::Dot => {
            resolve_dns_dot(resolver_sa, doh_host, query, tls, timeout, protector).await
        }
        DnsTunnelTransport::Doh => {
            resolve_dns_doh(
                resolver_sa,
                doh_host,
                doh_path,
                query,
                tls,
                timeout,
                protector,
            )
            .await
        }
    }
}

/// Connects an encrypted non-root `DnsTunnelStream` (requires `allowDnsTunneling` consent on Android).
pub async fn connect_dns_tunnel(
    cfg: &DnsTunnelConfig,
    target_host: &str,
    target_port: u16,
    tls_profile: &TlsClientProfile,
    _compat: &LocalCompatProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<DnsTunnelStream, TransportError> {
    let pk_bytes = hex::decode(cfg.server_pubkey_hex.trim())
        .map_err(|e| TransportError::InvalidConfig(format!("invalid server_pubkey_hex: {e}")))?;
    if pk_bytes.len() != 32 {
        return Err(TransportError::InvalidConfig(
            "server_pubkey_hex must decode to 32 bytes".to_string(),
        ));
    }
    let mut srv_pk = [0u8; 32];
    srv_pk.copy_from_slice(&pk_bytes);

    let (resolver_sa, doh_host, doh_path) = match cfg.transport {
        DnsTunnelTransport::Doh => {
            let parsed = parse_xhttp_relay_url(&cfg.resolver)?;
            let ip: SocketAddr = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
                .await?
                .find(|sa| cfg.allow_ipv6 || sa.is_ipv4())
                .ok_or_else(|| {
                    TransportError::InvalidConfig("cannot resolve DNS tunnel DoH host".to_string())
                })?;
            (ip, parsed.host, parsed.base_path)
        }
        DnsTunnelTransport::Dot | DnsTunnelTransport::Udp | DnsTunnelTransport::Tcp => {
            let (host, port_str) = cfg.resolver.rsplit_once(':').ok_or_else(|| {
                TransportError::InvalidConfig("DNS tunnel resolver must be host:port".to_string())
            })?;
            let clean_host = host.trim_matches(['[', ']']);
            let port = port_str.parse::<u16>().map_err(|_| {
                TransportError::InvalidConfig("invalid DNS tunnel resolver port".to_string())
            })?;
            let sa = tokio::net::lookup_host((clean_host, port))
                .await?
                .find(|a| cfg.allow_ipv6 || a.is_ipv4())
                .ok_or_else(|| {
                    TransportError::InvalidConfig("cannot resolve DNS tunnel resolver".to_string())
                })?;
            (sa, clean_host.to_string(), "/dns-query".to_string())
        }
    };

    let (eph_pub, sid, up_key, dn_key) = {
        let mut rng = rand::thread_rng();
        let eph_priv = StaticSecret::random_from_rng(&mut rng);
        let eph_pub = PublicKey::from(&eph_priv).to_bytes();
        let shared = eph_priv.diffie_hellman(&PublicKey::from(srv_pk)).to_bytes();
        let mut sid = [0u8; 8];
        rng.fill_bytes(&mut sid);
        let (up_key, dn_key) = derive_dns_tunnel_keys(&shared, &sid)?;
        (eph_pub, sid, up_key, dn_key)
    };

    let init_payload = format!("{target_host}:{target_port}");
    let init_sealed = seal_dns_tunnel_frame(&up_key, 1, 1, 0, init_payload.as_bytes())?;
    let init_q = build_dns_tunnel_query(
        0x5101,
        &cfg.domain,
        &sid,
        Some(&eph_pub),
        1,
        &init_sealed,
        cfg.max_label_bytes,
        cfg.max_qname_bytes,
    )?;
    let init_resp = send_dns_query(
        cfg,
        resolver_sa,
        &doh_host,
        &doh_path,
        &init_q,
        tls_profile,
        timeout,
        protector.as_ref(),
    )
    .await?;
    let init_raw = extract_dns_txt_payload(&init_resp).ok_or_else(|| {
        TransportError::Protocol("DNS tunnel server returned no TXT response on init".to_string())
    })?;
    let (init_flags, init_plain) = open_dns_tunnel_frame(&dn_key, 2, 1, &init_raw)?;

    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
    if !init_plain.is_empty() {
        let _ = rx_tx.send(Ok(init_plain)).await;
    }
    if (init_flags & FRAME_FLAG_FIN) != 0 {
        let _ = rx_tx.send(Ok(Vec::new())).await;
    }

    let cfg_c = cfg.clone();
    let tls_c = tls_profile.clone();
    let max_chunk =
        max_dns_tunnel_chunk_bytes(&cfg.domain, cfg.max_label_bytes, cfg.max_qname_bytes, false)
            .max(16);
    let base_poll_ms = u64::from(cfg.poll_interval_ms.clamp(50, 5000));
    let max_poll_ms = (base_poll_ms.saturating_mul(8)).min(2000);

    let worker = tokio::spawn(async move {
        let mut up_seq = 2u64;
        let mut dn_seq = 2u64;
        let mut poll_ms = base_poll_ms;
        let mut pending_data = VecDeque::<Vec<u8>>::new();
        let mut closed = (init_flags & FRAME_FLAG_FIN) != 0;

        loop {
            if closed {
                break;
            }
            while let Ok(msg) = cmd_rx.try_recv() {
                match msg {
                    UplinkMsg::Data(bytes) => {
                        for chunk in bytes.chunks(max_chunk) {
                            pending_data.push_back(chunk.to_vec());
                        }
                    }
                    UplinkMsg::Flush(reply) => {
                        let _ = reply.send(Ok(()));
                    }
                    UplinkMsg::Close(reply) => {
                        if let Ok(sealed) =
                            seal_dns_tunnel_frame(&up_key, 1, up_seq, FRAME_FLAG_FIN, &[])
                        {
                            if let Ok(q) = build_dns_tunnel_query(
                                (up_seq & 0xffff) as u16,
                                &cfg_c.domain,
                                &sid,
                                None,
                                up_seq,
                                &sealed,
                                cfg_c.max_label_bytes,
                                cfg_c.max_qname_bytes,
                            ) {
                                let _ = send_dns_query(
                                    &cfg_c,
                                    resolver_sa,
                                    &doh_host,
                                    &doh_path,
                                    &q,
                                    &tls_c,
                                    timeout,
                                    protector.as_ref(),
                                )
                                .await;
                            }
                        }
                        let _ = reply.send(Ok(()));
                        closed = true;
                        break;
                    }
                }
            }
            if closed {
                break;
            }

            let (flags, payload) = match pending_data.pop_front() {
                Some(chunk) => (0u8, chunk),
                None => (FRAME_FLAG_POLL, Vec::new()),
            };
            let Ok(sealed) = seal_dns_tunnel_frame(&up_key, 1, up_seq, flags, &payload) else {
                break;
            };
            let Ok(q) = build_dns_tunnel_query(
                (up_seq & 0xffff) as u16,
                &cfg_c.domain,
                &sid,
                None,
                up_seq,
                &sealed,
                cfg_c.max_label_bytes,
                cfg_c.max_qname_bytes,
            ) else {
                break;
            };
            up_seq = up_seq.saturating_add(1);

            match send_dns_query(
                &cfg_c,
                resolver_sa,
                &doh_host,
                &doh_path,
                &q,
                &tls_c,
                timeout,
                protector.as_ref(),
            )
            .await
            {
                Ok(resp) => {
                    if let Some(raw_dn) = extract_dns_txt_payload(&resp) {
                        match open_dns_tunnel_frame(&dn_key, 2, dn_seq, &raw_dn) {
                            Ok((dn_flags, plain)) => {
                                dn_seq = dn_seq.saturating_add(1);
                                if !plain.is_empty() {
                                    poll_ms = base_poll_ms;
                                    if rx_tx.send(Ok(plain)).await.is_err() {
                                        break;
                                    }
                                } else {
                                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                                    poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                                }
                                if (dn_flags & FRAME_FLAG_FIN) != 0 {
                                    let _ = rx_tx.send(Ok(Vec::new())).await;
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = rx_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )))
                                    .await;
                                break;
                            }
                        }
                    } else {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                    }
                }
                Err(e) => {
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        )))
                        .await;
                    break;
                }
            }
        }
    });

    Ok(DnsTunnelStream {
        rx,
        read_buf: VecDeque::new(),
        tx,
        pending_flush: None,
        pending_close: None,
        eof: false,
        worker,
    })
}

/// Probes a `DnsTunnelConfig` by checking resolver reachability and X25519 AEAD handshake.
pub async fn probe_dns_tunnel(
    cfg: &DnsTunnelConfig,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let _stream = connect_dns_tunnel(
        cfg,
        "example.com",
        443,
        tls_profile,
        &LocalCompatProfile::default(),
        timeout,
        protector,
    )
    .await?;
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    fn build_txt_answer(query: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut resp = Vec::with_capacity(query.len() + 64);
        resp.extend_from_slice(&query[..2]); // tx id
        resp.extend_from_slice(&[0x81, 0x80]); // standard response NOERROR
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        resp.extend_from_slice(&query[12..]); // echo question
        resp.extend_from_slice(&[0xc0, 0x0c]); // ptr to qname
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
        let b32 = base32_encode_lower(payload);
        let chunks: Vec<&[u8]> = b32.as_bytes().chunks(255).collect();
        let rdlen: usize = chunks.iter().map(|c| 1 + c.len()).sum();
        resp.extend_from_slice(&(rdlen as u16).to_be_bytes());
        for c in chunks {
            resp.push(c.len() as u8);
            resp.extend_from_slice(c);
        }
        resp
    }

    fn decode_query_labels_raw(query: &[u8], zone: &str) -> Option<Vec<u8>> {
        let mut off = 12usize;
        let mut labels = Vec::new();
        while off < query.len() {
            let l = usize::from(query[off]);
            off += 1;
            if l == 0 {
                break;
            }
            labels.push(std::str::from_utf8(&query[off..off + l]).ok()?.to_string());
            off += l;
        }
        let full = labels.join(".");
        let stripped = full.strip_suffix(&format!(".{zone}"))?;
        let joined = stripped.replace('.', "");
        base32_decode_lower(&joined)
    }

    #[test]
    fn dns_tunnel_base32_aead_and_label_bounds() {
        let secret = [0x11u8; 32];
        let sid = [0x22u8; 8];
        let (up_key, dn_key) = match derive_dns_tunnel_keys(&secret, &sid) {
            Ok(v) => v,
            Err(e) => panic!("kdf failed: {e}"),
        };
        let sealed = match seal_dns_tunnel_frame(&up_key, 1, 1, 0, b"secret-msg") {
            Ok(v) => v,
            Err(e) => panic!("seal failed: {e}"),
        };
        assert!(!sealed.windows(10).any(|w| w == b"secret-msg"));
        assert!(open_dns_tunnel_frame(&dn_key, 2, 1, &sealed).is_err());
        let (flags, plain) = match open_dns_tunnel_frame(&up_key, 1, 1, &sealed) {
            Ok(v) => v,
            Err(e) => panic!("open failed: {e}"),
        };
        assert_eq!(flags, 0);
        assert_eq!(plain, b"secret-msg");

        let q = match build_dns_tunnel_query(
            0x1234,
            "t.example.com",
            &sid,
            Some(&[0x33u8; 32]),
            1,
            &sealed,
            63,
            220,
        ) {
            Ok(v) => v,
            Err(e) => panic!("query build failed: {e}"),
        };
        assert!(q.len() < 260);
    }

    #[tokio::test]
    async fn dns_tunnel_udp_loopback_echoes_encrypted_frames() {
        let srv_sock = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) => panic!("bind failed: {e}"),
        };
        let Ok(srv_addr) = srv_sock.local_addr() else {
            panic!("addr failed");
        };
        let srv_priv = StaticSecret::from([0x42u8; 32]);
        let srv_pub = PublicKey::from(&srv_priv).to_bytes();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let mut session_keys: Option<([u8; 32], [u8; 32])> = None;
            let mut dn_seq = 1u64;
            loop {
                let Ok((n, peer)) = srv_sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let Some(raw) = decode_query_labels_raw(query, "t.example.com") else {
                    continue;
                };
                let has_pk = raw[0] == 1;
                let mut pos = 1usize;
                if has_pk {
                    let mut cpk = [0u8; 32];
                    cpk.copy_from_slice(&raw[pos..pos + 32]);
                    pos += 32;
                    let sid: [u8; 8] = raw[pos..pos + 8].try_into().unwrap_or([0u8; 8]);
                    pos += 8;
                    let shared = srv_priv.diffie_hellman(&PublicKey::from(cpk)).to_bytes();
                    session_keys = derive_dns_tunnel_keys(&shared, &sid).ok();
                } else {
                    pos += 8;
                }
                let seq = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap_or([0u8; 8]));
                pos += 8;
                let Some((up_key, dn_key)) = session_keys else {
                    continue;
                };
                let Ok((flags, plain)) = open_dns_tunnel_frame(&up_key, 1, seq, &raw[pos..]) else {
                    continue;
                };
                let reply_plain = if seq == 1 || (flags & FRAME_FLAG_POLL) != 0 {
                    Vec::new()
                } else {
                    plain
                };
                let reply_flags = if (flags & FRAME_FLAG_FIN) != 0 {
                    FRAME_FLAG_FIN
                } else {
                    0
                };
                let Ok(sealed_dn) =
                    seal_dns_tunnel_frame(&dn_key, 2, dn_seq, reply_flags, &reply_plain)
                else {
                    continue;
                };
                dn_seq = dn_seq.saturating_add(1);
                let resp = build_txt_answer(query, &sealed_dn);
                let _ = srv_sock.send_to(&resp, peer).await;
                if (flags & FRAME_FLAG_FIN) != 0 {
                    break;
                }
            }
        });

        let cfg = DnsTunnelConfig {
            domain: "t.example.com".to_string(),
            resolver: srv_addr.to_string(),
            transport: DnsTunnelTransport::Udp,
            server_pubkey_hex: hex::encode(srv_pub),
            max_label_bytes: 63,
            max_qname_bytes: 220,
            poll_interval_ms: 50,
            desync_mode: bootfi_model::TcpDesyncMode::Auto,
            allow_ipv6: false,
            resolvers: Vec::new(),
            record_type: bootfi_model::DnsTunnelRecordType::Txt,
            protocol: bootfi_model::DnsTunnelProtocol::BootfiArq,
        };
        let mut tunnel = match connect_dns_tunnel(
            &cfg,
            "example.com",
            443,
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            Arc::new(NoopProtector),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => panic!("connect_dns_tunnel failed: {e}"),
        };
        if let Err(e) = tunnel.write_all(b"hello-dnst-e2e").await {
            panic!("write failed: {e}");
        }
        let mut got = [0u8; 14];
        if let Err(e) =
            tokio::time::timeout(Duration::from_secs(2), tunnel.read_exact(&mut got)).await
        {
            panic!("read timed out: {e}");
        }
        assert_eq!(&got, b"hello-dnst-e2e");
        let _ = tunnel.shutdown().await;
        let _ = srv_task.await;
    }

    #[test]
    fn dns_arq_recovers_losslessly_under_30pct_loss_and_reordering() {
        let mut tx = DnsArqSession::new(8);
        let mut rx = DnsArqSession::new(8);
        let mut now = Instant::now();
        let total = 30usize;
        let mut expected = Vec::new();
        let mut received = Vec::new();
        let mut next_input = 0usize;
        let mut in_flight: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut rng_state = 0x1234_5678_9abc_def0u64;

        let mut next_rand = || -> u64 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng_state >> 33
        };

        for _tick in 0..400 {
            while next_input < total && tx.can_send() {
                let chunk = vec![next_input as u8; 4];
                expected.push(chunk.clone());
                if let Some(seq) = tx.enqueue_tx(chunk.clone(), now) {
                    in_flight.push((seq, chunk));
                }
                next_input += 1;
            }
            // Simulate ~30% packet drop and reverse delivery order for OOO arrival.
            let batch: Vec<_> = in_flight.drain(..).rev().collect();
            for (seq, data) in batch {
                if (next_rand() % 10) < 3 {
                    continue; // 30% simulated loss
                }
                let (ready, ack_seq, sack_mask) = rx.on_rx(seq, data);
                received.extend(ready);
                tx.on_ack(ack_seq, sack_mask, now);
            }
            if next_input == total && !tx.has_in_flight() {
                break;
            }
            now += Duration::from_millis(250);
            for (seq, data) in tx.collect_retransmits(now) {
                in_flight.push((seq, data));
            }
        }
        assert_eq!(received, expected);
    }
}
