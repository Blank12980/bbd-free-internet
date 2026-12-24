//! Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
//!
//! Maps a bidirectional TCP tunnel onto HTTP `PUT` / `GET` / optional `DELETE` object slots
//! rotating modulo `slot_count`, using compact `BXD1` sequence-numbered envelopes to prevent
//! stale or duplicate slot replays.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    dial_relay_stream, encode_query_component, resolve_relay_candidates, BoxedAsyncStream,
    RelayConnectMeta,
};
use crate::xhttp::{
    parse_xhttp_relay_url, random_session_id, read_http_body_bounded, read_http_response_head,
    ParsedHttpRelayUrl,
};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, XdriveRelayConfig};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const XDRIVE_MAGIC: [u8; 4] = *b"BXD1";
const XDRIVE_HEADER_LEN: usize = 4 + 8 + 1 + 4;
const XDRIVE_FLAG_FIN: u8 = 0x01;
const STREAM_CHANNEL_CAPACITY: usize = 32;

/// Encodes one ring-buffer slot frame (`BXD1` magic, sequence number, flags, length, payload).
pub fn encode_xdrive_frame(seq: u64, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(XDRIVE_HEADER_LEN + payload.len());
    out.extend_from_slice(&XDRIVE_MAGIC);
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(if fin { XDRIVE_FLAG_FIN } else { 0 });
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decoded `BXD1` ring-buffer slot frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdriveFrame {
    pub seq: u64,
    pub fin: bool,
    pub payload: Vec<u8>,
}

/// Pure-Rust AWS Signature Version 4 (SigV4) signer using `ring::hmac::HMAC_SHA256` + `sha2::Sha256`.
/// Returns `(x-amz-content-sha256, x-amz-date, authorization)`.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_sigv4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    amz_date: &str,
) -> (String, String, String) {
    use ring::hmac;
    use sha2::{Digest, Sha256};

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    if amz_date.len() < 16
        || !amz_date.is_ascii()
        || !amz_date[..8].bytes().all(|b| b.is_ascii_digit())
    {
        return (String::new(), amz_date.to_string(), String::new());
    }
    let date_stamp = &amz_date[..8];
    let payload_hash = hex::encode(Sha256::digest(payload));
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    (payload_hash, amz_date.to_string(), authorization)
}

/// Optional inner E2E AEAD seal (`X25519` shared secret -> `SHA-256` key -> `ChaCha20-Poly1305`).
pub fn seal_xdrive_e2e_payload(
    peer_pubkey: &[u8; 32],
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    let (eph_pub, shared) = {
        let mut rng = rand::thread_rng();
        let sk = StaticSecret::random_from_rng(&mut rng);
        let pk = PublicKey::from(&sk).to_bytes();
        let sh = sk.diffie_hellman(&PublicKey::from(*peer_pubkey)).to_bytes();
        (pk, sh)
    };
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order peer public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v1");
    h.update(shared);
    h.update(seq.to_be_bytes());
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_b),
        Aad::empty(),
        &mut buf,
    )
    .map_err(|_| TransportError::Protocol("XDRIVE E2E seal failed".to_string()))?;
    let mut out = Vec::with_capacity(32 + buf.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Decodes an inner E2E AEAD payload produced by `seal_xdrive_e2e_payload`.
pub fn open_xdrive_e2e_payload(
    server_privkey: &[u8; 32],
    seq: u64,
    wire: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    if wire.len() < 32 + 16 {
        return Err(TransportError::Protocol(
            "XDRIVE E2E payload truncated".to_string(),
        ));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let sk = StaticSecret::from(*server_privkey);
    let shared = sk.diffie_hellman(&PublicKey::from(eph_pub)).to_bytes();
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order ephemeral public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v1");
    h.update(shared);
    h.update(seq.to_be_bytes());
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = wire[32..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_b),
            Aad::empty(),
            &mut buf,
        )
        .map_err(|_| TransportError::Protocol("XDRIVE E2E decrypt failed".to_string()))?;
    Ok(plain.to_vec())
}

/// Seals an inner E2E AEAD payload binding `sid`, direction (`dir`), `seq`, and `fin` into KDF and AAD.
pub fn seal_xdrive_e2e_payload_ctx(
    peer_pubkey: &[u8; 32],
    sid: &str,
    dir: &str,
    seq: u64,
    fin: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    let (eph_pub, shared) = {
        let mut rng = rand::thread_rng();
        let sk = StaticSecret::random_from_rng(&mut rng);
        let pk = PublicKey::from(&sk).to_bytes();
        let sh = sk.diffie_hellman(&PublicKey::from(*peer_pubkey)).to_bytes();
        (pk, sh)
    };
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order peer public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v2");
    h.update(shared);
    h.update(sid.as_bytes());
    h.update([0]);
    h.update(dir.as_bytes());
    h.update([0]);
    h.update(seq.to_be_bytes());
    h.update([u8::from(fin)]);
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let aad_str = format!("bxd2:{sid}:{dir}:{seq}:{}", u8::from(fin));
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_b),
        Aad::from(aad_str.as_bytes()),
        &mut buf,
    )
    .map_err(|_| TransportError::Protocol("XDRIVE E2E seal failed".to_string()))?;
    let mut out = Vec::with_capacity(32 + buf.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Opens an inner E2E AEAD payload produced by `seal_xdrive_e2e_payload_ctx`.
pub fn open_xdrive_e2e_payload_ctx(
    server_privkey: &[u8; 32],
    sid: &str,
    dir: &str,
    seq: u64,
    fin: bool,
    wire: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    if wire.len() < 32 + 16 {
        return Err(TransportError::Protocol(
            "XDRIVE E2E payload truncated".to_string(),
        ));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let sk = StaticSecret::from(*server_privkey);
    let shared = sk.diffie_hellman(&PublicKey::from(eph_pub)).to_bytes();
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order ephemeral public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v2");
    h.update(shared);
    h.update(sid.as_bytes());
    h.update([0]);
    h.update(dir.as_bytes());
    h.update([0]);
    h.update(seq.to_be_bytes());
    h.update([u8::from(fin)]);
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let aad_str = format!("bxd2:{sid}:{dir}:{seq}:{}", u8::from(fin));
    let mut buf = wire[32..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_b),
            Aad::from(aad_str.as_bytes()),
            &mut buf,
        )
        .map_err(|_| TransportError::Protocol("XDRIVE E2E decrypt failed".to_string()))?;
    Ok(plain.to_vec())
}

/// Decodes and bounds-checks a `BXD1` slot frame.
pub fn decode_xdrive_frame(
    raw: &[u8],
    max_payload_bytes: usize,
) -> Result<XdriveFrame, TransportError> {
    if raw.len() < XDRIVE_HEADER_LEN {
        return Err(TransportError::Protocol(
            "XDRIVE frame shorter than header".to_string(),
        ));
    }
    if raw[..4] != XDRIVE_MAGIC {
        return Err(TransportError::Protocol(
            "XDRIVE frame has invalid magic".to_string(),
        ));
    }
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&raw[4..12]);
    let seq = u64::from_be_bytes(seq_bytes);
    let fin = (raw[12] & XDRIVE_FLAG_FIN) != 0;
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&raw[13..17]);
    let payload_len = u32::from_be_bytes(len_bytes) as usize;
    let total_len = XDRIVE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| TransportError::Protocol("XDRIVE frame length overflow".to_string()))?;
    if payload_len > max_payload_bytes || total_len > raw.len() {
        return Err(TransportError::Protocol(
            "XDRIVE frame payload length out of bounds".to_string(),
        ));
    }
    Ok(XdriveFrame {
        seq,
        fin,
        payload: raw[XDRIVE_HEADER_LEN..total_len].to_vec(),
    })
}

/// Expands `{slot}`, `{dir}`, `{seq}`, and optional `{sid}` in an `XDRIVE` URL template and parses the result.
pub fn expand_xdrive_url_template(
    template: &str,
    dir: &str,
    slot: u64,
    seq: u64,
) -> Result<(ParsedHttpRelayUrl, String), TransportError> {
    expand_xdrive_url_template_with_sid(template, dir, slot, seq, "0")
}

/// Same as `expand_xdrive_url_template`, also substituting `{sid}` for multi-session S3 path keys.
pub fn expand_xdrive_url_template_with_sid(
    template: &str,
    dir: &str,
    slot: u64,
    seq: u64,
    sid: &str,
) -> Result<(ParsedHttpRelayUrl, String), TransportError> {
    let trimmed = template.trim();
    if !trimmed.contains("{slot}") {
        return Err(TransportError::InvalidConfig(
            "XDRIVE URL template must contain {slot}".to_string(),
        ));
    }
    let expanded = trimmed
        .replace("{slot}", &slot.to_string())
        .replace("{dir}", dir)
        .replace("{seq}", &seq.to_string())
        .replace("{sid}", sid);
    if expanded.contains('{') || expanded.contains('}') {
        return Err(TransportError::InvalidConfig(
            "XDRIVE URL template contains unsupported placeholder".to_string(),
        ));
    }
    let parsed = parse_xhttp_relay_url(&expanded)?;
    let query = expanded
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(""))
        .filter(|q| !q.is_empty());
    let req_target = match query {
        Some(q) => format!("{}?{q}", parsed.base_path),
        None => parsed.base_path.clone(),
    };
    Ok((parsed, req_target))
}

#[derive(Clone)]
struct XdriveDialContext {
    sni_override: Option<String>,
    tls_profile: TlsClientProfile,
    compat: LocalCompatProfile,
    desync_mode: TcpDesyncMode,
    allow_ipv6: bool,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
    preferred_addr: Arc<Mutex<Option<(String, u16, SocketAddr)>>>,
}

impl XdriveDialContext {
    async fn dial(
        &self,
        parsed: &ParsedHttpRelayUrl,
    ) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
        let sni = self
            .sni_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&parsed.host);
        let preferred = self
            .preferred_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(h, p, _)| h == &parsed.host && *p == parsed.port)
            .map(|(_, _, sa)| *sa);
        let (mut addrs, saw_cf_origin, blocked_cf_ip) = resolve_relay_candidates(
            &parsed.host,
            parsed.port,
            self.allow_ipv6,
            preferred.or(self.edge_override),
            self.timeout,
            self.protector.as_ref(),
        )
        .await?;

        let mut last_err = TransportError::Protocol("XDRIVE storage unreachable".to_string());
        let mut idx = 0usize;
        let mut cf_discovery_done = false;
        while idx < addrs.len() && idx < 6 {
            let (addr, is_edge_override, is_cf_discovered) = addrs[idx];
            idx += 1;
            match dial_relay_stream(
                addr,
                parsed.use_tls,
                sni,
                &self.tls_profile,
                &self.compat,
                self.desync_mode,
                self.outer_desync_override,
                self.allow_outer_desync_cascade,
                self.timeout,
                self.protector.as_ref(),
            )
            .await
            {
                Ok((stream, used_outer_desync)) => {
                    *self
                        .preferred_addr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some((parsed.host.clone(), parsed.port, addr));
                    return Ok((
                        stream,
                        RelayConnectMeta {
                            connected_addr: addr,
                            used_edge_override: is_edge_override || is_cf_discovered,
                            used_cf_clean_edge: is_cf_discovered,
                            used_outer_desync,
                        },
                    ));
                }
                Err(e @ TransportError::TlsCert(_)) => return Err(e),
                Err(e) => {
                    last_err = e;
                    if idx == addrs.len()
                        && self.allow_cf_edge_discovery
                        && saw_cf_origin
                        && !cf_discovery_done
                    {
                        cf_discovery_done = true;
                        let discovered = discover_reachable_cloudflare_edge_with_ref(
                            blocked_cf_ip,
                            &CLOUDFLARE_ALT_HTTPS_PORTS,
                            self.timeout.min(Duration::from_millis(1200)),
                            self.protector.as_ref(),
                        )
                        .await;
                        for edge in discovered.into_iter().take(3) {
                            if addrs.iter().all(|(existing, _, _)| *existing != edge) {
                                addrs.push((edge, true, true));
                            }
                        }
                    }
                }
            }
        }
        Err(last_err)
    }
}

enum UplinkMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<io::Result<()>>),
}

type ReserveUplinkFut = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<UplinkMsg>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Bidirectional `AsyncRead + AsyncWrite` tunnel over an `XDRIVE` ring-buffer object store.
pub struct XdriveTunnelStream {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: VecDeque<u8>,
    tx: mpsc::Sender<UplinkMsg>,
    pending_reserve: Option<ReserveUplinkFut>,
    pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    eof: bool,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl Drop for XdriveTunnelStream {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl AsyncRead for XdriveTunnelStream {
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

impl AsyncWrite for XdriveTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let take = buf.len().min(32_768);
                        permit.send(UplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            match self.tx.clone().try_reserve_owned() {
                Ok(p) => {
                    let take = buf.len().min(32_768);
                    p.send(UplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XDRIVE uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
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
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = oneshot::channel();
                        permit.send(UplinkMsg::Flush(dtx));
                        self.pending_flush = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_flush = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = oneshot::channel();
                        permit.send(UplinkMsg::Flush(dtx));
                        self.pending_flush = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            let (done_tx, done_rx) = oneshot::channel();
            match self.tx.try_send(UplinkMsg::Flush(done_tx)) {
                Ok(()) => {
                    self.pending_flush = Some(done_rx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XDRIVE uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(rx) = self.pending_close.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        self.pending_close = None;
                        return Poll::Ready(res);
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_close = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = oneshot::channel();
                        permit.send(UplinkMsg::Close(dtx));
                        self.pending_close = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            let (done_tx, done_rx) = oneshot::channel();
            match self.tx.try_send(UplinkMsg::Close(done_tx)) {
                Ok(()) => {
                    self.pending_close = Some(done_rx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XDRIVE uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }
}

fn transport_to_io(err: TransportError) -> io::Error {
    let kind = match err {
        TransportError::Auth(_) => io::ErrorKind::PermissionDenied,
        TransportError::Timeout(_) => io::ErrorKind::TimedOut,
        TransportError::Io(ref e) => e.kind(),
        _ => io::ErrorKind::ConnectionAborted,
    };
    io::Error::new(kind, err.to_string())
}

fn format_auth_header(auth_token: Option<&str>) -> Result<String, TransportError> {
    match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "XDRIVE auth token contains control characters".to_string(),
                ));
            }
            Ok(format!("Authorization: Bearer {t}\r\n"))
        }
        None => Ok(String::new()),
    }
}

fn unix_secs_to_amz_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

#[derive(Clone)]
struct S3SigV4Ctx {
    region: String,
    access_key_id: String,
    secret_key: String,
}

#[allow(clippy::too_many_arguments)]
async fn xdrive_http_request(
    dial: &XdriveDialContext,
    conn_cache: &mut Option<(String, u16, BoxedAsyncStream)>,
    method: &str,
    parsed: &ParsedHttpRelayUrl,
    req_target: &str,
    sid: &str,
    target_hdr: &str,
    auth_hdr: &str,
    s3_ctx: Option<&S3SigV4Ctx>,
    body: &[u8],
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>), TransportError> {
    let eff_auth_headers = if let Some(s3) = s3_ctx {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let amz_date = unix_secs_to_amz_date(secs);
        let (canonical_uri, canonical_query) = match req_target.split_once('?') {
            Some((u, q)) => (u, q),
            None => (req_target, ""),
        };
        let (payload_hash, date_hdr, auth_val) = sign_s3_sigv4_headers(
            method,
            &parsed.host_header(),
            canonical_uri,
            canonical_query,
            body,
            &s3.region,
            &s3.access_key_id,
            &s3.secret_key,
            &amz_date,
        );
        format!(
            "x-amz-content-sha256: {payload_hash}\r\nx-amz-date: {date_hdr}\r\nAuthorization: {auth_val}\r\n"
        )
    } else {
        auth_hdr.to_string()
    };
    let head_bytes = if body.is_empty() {
        format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nX-Session-Id: {sid}\r\nX-Target: {target_hdr}\r\n{eff_auth_headers}\r\n",
            parsed.host_header()
        )
    } else {
        format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Session-Id: {sid}\r\nX-Target: {target_hdr}\r\n{eff_auth_headers}\r\n",
            parsed.host_header(),
            body.len()
        )
    };

    let mut last_err = TransportError::Protocol(format!("XDRIVE {method} failed"));
    for attempt in 0..2 {
        let needs_dial = attempt > 0
            || conn_cache
                .as_ref()
                .is_none_or(|(h, p, _)| h != &parsed.host || *p != parsed.port);
        if needs_dial {
            let (s, _) = dial.dial(parsed).await?;
            *conn_cache = Some((parsed.host.clone(), parsed.port, s));
        }
        let Some((_, _, stream)) = conn_cache.as_mut() else {
            continue;
        };
        let wr = tokio::time::timeout(dial.timeout, async {
            stream.write_all(head_bytes.as_bytes()).await?;
            if !body.is_empty() {
                stream.write_all(body).await?;
            }
            stream.flush().await
        })
        .await;
        match wr {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                *conn_cache = None;
                last_err = TransportError::Io(e);
                continue;
            }
            Err(_) => {
                *conn_cache = None;
                last_err = TransportError::Timeout(format!("XDRIVE {method} write timed out"));
                continue;
            }
        }
        let resp_head = match read_http_response_head(stream, dial.timeout, "XDRIVE").await {
            Ok(h) => h,
            Err(e) => {
                *conn_cache = None;
                last_err = e;
                continue;
            }
        };
        if resp_head.status == 401 || resp_head.status == 403 {
            *conn_cache = None;
            return Err(TransportError::Auth(format!(
                "XDRIVE {method} rejected credentials (HTTP {})",
                resp_head.status
            )));
        }
        let resp_body = match read_http_body_bounded(
            stream,
            &resp_head,
            max_resp_bytes,
            dial.timeout,
            "XDRIVE",
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                *conn_cache = None;
                return Err(e);
            }
        };
        if resp_head.connection_close
            || (!resp_head.chunked && resp_head.content_length.is_none() && resp_head.status != 204)
        {
            *conn_cache = None;
        }
        return Ok((resp_head.status, resp_body));
    }
    Err(last_err)
}

/// Connects to an `XDRIVE` ring-buffer object-store relay with optional S3 SigV4 secret key.
#[allow(clippy::too_many_arguments)]
pub async fn connect_xdrive_relay_with_secrets(
    cfg: &XdriveRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    s3_secret_key: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XdriveTunnelStream, RelayConnectMeta), TransportError> {
    let slot_count = u64::from(cfg.slot_count.clamp(2, 32));
    let max_chunk = (cfg.max_chunk_bytes as usize).clamp(1024, 32_768);
    let base_poll_ms = u64::from(cfg.poll_interval_ms.clamp(50, 5000));
    let max_poll_ms = (base_poll_ms.saturating_mul(8)).min(2000);

    let s3_ctx = if cfg.storage_mode == bootfi_model::XdriveStorageMode::S3SigV4 {
        let region = cfg
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing region".into()))?
            .to_string();
        if region
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 region contains whitespace or control characters".into(),
            ));
        }
        let access_key_id = cfg
            .s3_access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing access_key_id".into()))?
            .to_string();
        if access_key_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 access_key_id contains whitespace or control characters".into(),
            ));
        }
        let secret_key = s3_secret_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::Auth("XDRIVE S3 secret key missing".into()))?
            .to_string();
        Some(S3SigV4Ctx {
            region,
            access_key_id,
            secret_key,
        })
    } else {
        None
    };

    let e2e_pubkey: Option<[u8; 32]> = if let Some(hex_pk) = cfg
        .server_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw = hex::decode(hex_pk).map_err(|e| {
            TransportError::InvalidConfig(format!("invalid XDRIVE server_pubkey_hex: {e}"))
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            TransportError::InvalidConfig("XDRIVE server_pubkey_hex must be 32 bytes".into())
        })?;
        if arr == [0u8; 32] {
            return Err(TransportError::Auth(
                "XDRIVE zero server_pubkey_hex rejected".into(),
            ));
        }
        Some(arr)
    } else {
        None
    };

    let sid = random_session_id();
    // Validate templates up front before dialing.
    let (probe_get_parsed, _) =
        expand_xdrive_url_template_with_sid(&cfg.get_url_template, "dn", 0, 1, &sid)?;
    let _ = expand_xdrive_url_template_with_sid(&cfg.put_url_template, "up", 0, 1, &sid)?;
    if let Some(del_tmpl) = cfg
        .delete_url_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = expand_xdrive_url_template_with_sid(del_tmpl, "dn", 0, 1, &sid)?;
    }

    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;

    let dial = XdriveDialContext {
        sni_override: cfg.sni_override.clone(),
        tls_profile: h1_tls,
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };

    // Perform initial TLS/TCP dial up front so Layer 1/2 metadata and reachability errors surface immediately.
    let (initial_stream, meta) = dial.dial(&probe_get_parsed).await?;
    let target_hdr = format!("{}:{target_port}", encode_query_component(target_host));
    let auth_hdr = format_auth_header(auth_token)?;

    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let dl_dial = dial.clone();
    let dl_tmpl = cfg.get_url_template.clone();
    let del_tmpl = cfg
        .delete_url_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let dl_sid = sid.clone();
    let dl_target_hdr = target_hdr.clone();
    let dl_auth_hdr = auth_hdr.clone();
    let dl_s3 = s3_ctx.clone();

    let reader_task = tokio::spawn(async move {
        let mut conn_cache = Some((
            probe_get_parsed.host.clone(),
            probe_get_parsed.port,
            initial_stream,
        ));
        let mut next_seq = 1u64;
        let mut poll_ms = base_poll_ms;
        loop {
            let slot = (next_seq - 1) % slot_count;
            let Ok((parsed, req_target)) =
                expand_xdrive_url_template_with_sid(&dl_tmpl, "dn", slot, next_seq, &dl_sid)
            else {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid XDRIVE get_url_template",
                    )))
                    .await;
                return;
            };
            match xdrive_http_request(
                &dl_dial,
                &mut conn_cache,
                "GET",
                &parsed,
                &req_target,
                &dl_sid,
                &dl_target_hdr,
                &dl_auth_hdr,
                dl_s3.as_ref(),
                &[],
                max_chunk + XDRIVE_HEADER_LEN + 48,
            )
            .await
            {
                Ok((404 | 204, _)) => {
                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                    poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                }
                Ok((200, body)) => {
                    if body.is_empty() {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        continue;
                    }
                    let frame = match decode_xdrive_frame(&body, max_chunk + 48) {
                        Ok(f) => f,
                        Err(e) => {
                            let _ = rx_tx.send(Err(transport_to_io(e))).await;
                            return;
                        }
                    };
                    if frame.seq < next_seq {
                        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                        poll_ms = (poll_ms.saturating_mul(2)).min(max_poll_ms);
                        continue;
                    }
                    if frame.seq > next_seq {
                        let _ = rx_tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "XDRIVE ring overrun: expected seq {next_seq}, got {}",
                                    frame.seq
                                ),
                            )))
                            .await;
                        return;
                    }
                    poll_ms = base_poll_ms;
                    if let Some(ref dtmpl) = del_tmpl {
                        if let Ok((dparsed, dtarget)) = expand_xdrive_url_template_with_sid(
                            dtmpl, "dn", slot, next_seq, &dl_sid,
                        ) {
                            let _ = xdrive_http_request(
                                &dl_dial,
                                &mut conn_cache,
                                "DELETE",
                                &dparsed,
                                &dtarget,
                                &dl_sid,
                                &dl_target_hdr,
                                &dl_auth_hdr,
                                dl_s3.as_ref(),
                                &[],
                                4096,
                            )
                            .await;
                        }
                    }
                    next_seq = next_seq.saturating_add(1);
                    if !frame.payload.is_empty() && rx_tx.send(Ok(frame.payload)).await.is_err() {
                        return;
                    }
                    if frame.fin {
                        let _ = rx_tx.send(Ok(Vec::new())).await;
                        return;
                    }
                }
                Ok((status, _)) => {
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("XDRIVE GET unexpected HTTP status {status}"),
                        )))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = rx_tx.send(Err(transport_to_io(e))).await;
                    return;
                }
            }
        }
    });

    let put_tmpl = cfg.put_url_template.clone();
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
    let ul_s3 = s3_ctx;
    let writer_task = tokio::spawn(async move {
        let mut conn_cache: Option<(String, u16, BoxedAsyncStream)> = None;
        let mut seq = 1u64;
        let mut last_err: Option<io::Error> = None;

        while let Some(msg) = cmd_rx.recv().await {
            match msg {
                UplinkMsg::Data(bytes) => {
                    if last_err.is_some() {
                        continue;
                    }
                    for chunk in bytes.chunks(max_chunk) {
                        let slot = (seq - 1) % slot_count;
                        let Ok((parsed, req_target)) =
                            expand_xdrive_url_template_with_sid(&put_tmpl, "up", slot, seq, &sid)
                        else {
                            last_err = Some(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid XDRIVE put_url_template",
                            ));
                            break;
                        };
                        let payload_wire = if let Some(ref pk) = e2e_pubkey {
                            match seal_xdrive_e2e_payload_ctx(pk, &sid, "up", seq, false, chunk) {
                                Ok(sealed) => sealed,
                                Err(e) => {
                                    last_err = Some(transport_to_io(e));
                                    break;
                                }
                            }
                        } else {
                            chunk.to_vec()
                        };
                        let frame = encode_xdrive_frame(seq, false, &payload_wire);
                        match xdrive_http_request(
                            &dial,
                            &mut conn_cache,
                            "PUT",
                            &parsed,
                            &req_target,
                            &sid,
                            &target_hdr,
                            &auth_hdr,
                            ul_s3.as_ref(),
                            &frame,
                            4096,
                        )
                        .await
                        {
                            Ok((200 | 201 | 204, _)) => {
                                seq = seq.saturating_add(1);
                            }
                            Ok((status, _)) => {
                                last_err = Some(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    format!("XDRIVE PUT unexpected HTTP status {status}"),
                                ));
                                break;
                            }
                            Err(e) => {
                                last_err = Some(transport_to_io(e));
                                break;
                            }
                        }
                    }
                }
                UplinkMsg::Flush(reply) => {
                    let res = match &last_err {
                        Some(e) => Err(io::Error::new(e.kind(), e.to_string())),
                        None => Ok(()),
                    };
                    let _ = reply.send(res);
                }
                UplinkMsg::Close(reply) => {
                    let res = if let Some(e) = &last_err {
                        Err(io::Error::new(e.kind(), e.to_string()))
                    } else {
                        let slot = (seq - 1) % slot_count;
                        match expand_xdrive_url_template_with_sid(&put_tmpl, "up", slot, seq, &sid)
                        {
                            Ok((parsed, req_target)) => {
                                let fin_payload = if let Some(ref pk) = e2e_pubkey {
                                    match seal_xdrive_e2e_payload_ctx(
                                        pk,
                                        &sid,
                                        "up",
                                        seq,
                                        true,
                                        &[],
                                    ) {
                                        Ok(sealed) => sealed,
                                        Err(e) => {
                                            let _ = reply.send(Err(transport_to_io(e)));
                                            break;
                                        }
                                    }
                                } else {
                                    Vec::new()
                                };
                                let fin_frame = encode_xdrive_frame(seq, true, &fin_payload);
                                xdrive_http_request(
                                    &dial,
                                    &mut conn_cache,
                                    "PUT",
                                    &parsed,
                                    &req_target,
                                    &sid,
                                    &target_hdr,
                                    &auth_hdr,
                                    ul_s3.as_ref(),
                                    &fin_frame,
                                    4096,
                                )
                                .await
                                .and_then(|(status, _)| {
                                    if matches!(status, 200 | 201 | 204) {
                                        Ok(())
                                    } else {
                                        Err(TransportError::Protocol(format!(
                                            "XDRIVE FIN PUT unexpected HTTP status {status}"
                                        )))
                                    }
                                })
                                .map_err(transport_to_io)
                            }
                            Err(e) => Err(transport_to_io(e)),
                        }
                    };
                    let _ = reply.send(res);
                    break;
                }
            }
        }
    });

    Ok((
        XdriveTunnelStream {
            rx,
            read_buf: VecDeque::new(),
            tx,
            pending_reserve: None,
            pending_flush: None,
            pending_close: None,
            eof: false,
            reader_task,
            writer_task,
        },
        meta,
    ))
}

/// Connects to an `XDRIVE` ring-buffer object-store relay and validates initial reachability
/// against slot `0` with optional Layer 1 clean-edge override and Layer 2 outer desync.
#[allow(clippy::too_many_arguments)]
pub async fn connect_xdrive_relay_with_options(
    cfg: &XdriveRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XdriveTunnelStream, RelayConnectMeta), TransportError> {
    connect_xdrive_relay_with_secrets(
        cfg,
        target_host,
        target_port,
        auth_token,
        None,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_xdrive_relay(
    cfg: &XdriveRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<XdriveTunnelStream, TransportError> {
    connect_xdrive_relay_with_options(
        cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        None,
        None,
        true,
        false,
        timeout,
        protector,
    )
    .await
    .map(|(s, _)| s)
}

/// Probes an `XDRIVE` relay by validating template dial reachability and auth on slot `0`.
pub async fn probe_xdrive_relay(
    cfg: &XdriveRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    probe_xdrive_relay_with_secrets(cfg, auth_token, None, tls_profile, timeout, protector).await
}

/// Probes an `XDRIVE` relay with optional S3 SigV4 secret key.
pub async fn probe_xdrive_relay_with_secrets(
    cfg: &XdriveRelayConfig,
    auth_token: Option<&str>,
    s3_secret_key: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let s3_ctx = if cfg.storage_mode == bootfi_model::XdriveStorageMode::S3SigV4 {
        let region = cfg
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing region".into()))?
            .to_string();
        if region
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 region contains whitespace or control characters".into(),
            ));
        }
        let access_key_id = cfg
            .s3_access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::InvalidConfig("XDRIVE S3 missing access_key_id".into()))?
            .to_string();
        if access_key_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        {
            return Err(TransportError::InvalidConfig(
                "XDRIVE S3 access_key_id contains whitespace or control characters".into(),
            ));
        }
        let secret_key = s3_secret_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TransportError::Auth("XDRIVE S3 secret key missing".into()))?
            .to_string();
        Some(S3SigV4Ctx {
            region,
            access_key_id,
            secret_key,
        })
    } else {
        None
    };
    let sid = random_session_id();
    let (parsed, req_target) =
        expand_xdrive_url_template_with_sid(&cfg.get_url_template, "dn", 0, 1, &sid)?;
    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;
    let dial = XdriveDialContext {
        sni_override: cfg.sni_override.clone(),
        tls_profile: h1_tls,
        compat: LocalCompatProfile::default(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override: None,
        outer_desync_override: None,
        allow_cf_edge_discovery: true,
        allow_outer_desync_cascade: false,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };
    let mut conn = None;
    let (status, _) = xdrive_http_request(
        &dial,
        &mut conn,
        "GET",
        &parsed,
        &req_target,
        &sid,
        "example.com:443",
        &format_auth_header(auth_token)?,
        s3_ctx.as_ref(),
        &[],
        4096,
    )
    .await?;
    if !matches!(status, 200 | 204 | 404) {
        return Err(TransportError::Protocol(format!(
            "XDRIVE probe unexpected HTTP status {status}"
        )));
    }
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn xdrive_frame_and_template_validation() {
        let encoded = encode_xdrive_frame(7, true, b"hello");
        let decoded = match decode_xdrive_frame(&encoded, 1024) {
            Ok(d) => d,
            Err(e) => panic!("decode failed: {e}"),
        };
        assert_eq!(decoded.seq, 7);
        assert!(decoded.fin);
        assert_eq!(decoded.payload, b"hello");
        assert!(decode_xdrive_frame(&encoded, 2).is_err());

        assert!(expand_xdrive_url_template("https://bucket.example/no-slot", "up", 0, 1).is_err());
        assert!(
            expand_xdrive_url_template("https://bucket.example/{bad}/{slot}", "up", 0, 1).is_err()
        );
        assert!(expand_xdrive_url_template("http://bucket.example/{slot}", "up", 0, 1).is_err());
        let ok = expand_xdrive_url_template(
            "https://bucket.example/{dir}/slot-{slot}.bin?seq={seq}",
            "up",
            3,
            9,
        );
        assert!(ok.is_ok());
        if let Ok((parsed, target)) = ok {
            assert_eq!(parsed.host, "bucket.example");
            assert_eq!(target, "/up/slot-3.bin?seq=9");
        }
    }

    #[tokio::test]
    async fn xdrive_ring_buffer_echo_wraps_slots_and_deletes_consumed() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind failed: {e}"),
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr");
        };
        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let delete_hits = Arc::new(AtomicUsize::new(0));
        let store_srv = Arc::clone(&store);
        let del_srv = Arc::clone(&delete_hits);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let store_c = Arc::clone(&store_srv);
                let del_c = Arc::clone(&del_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let end = loop {
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(p);
                            }
                            let Ok(n) = s.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let Some(hdr_end) = end else {
                            return;
                        };
                        let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                        let mut parts = head.lines().next().unwrap_or("").split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = hdr_end + 4;
                        while buf.len() < body_start + cl {
                            let Ok(n) = s.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = buf[body_start..body_start + cl].to_vec();
                        buf.drain(..body_start + cl);

                        match method {
                            "PUT" => {
                                // Loopback echo object store: mirror /up/{slot} directly to /dn/{slot}.
                                let dn_key = path.replacen("/up/", "/dn/", 1);
                                store_c
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(dn_key, body);
                                let _ = s
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                    .await;
                            }
                            "GET" => {
                                let maybe = store_c
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .get(path)
                                    .cloned();
                                match maybe {
                                    Some(data) => {
                                        let hdr = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                            data.len()
                                        );
                                        let _ = s.write_all(hdr.as_bytes()).await;
                                        let _ = s.write_all(&data).await;
                                    }
                                    None => {
                                        let _ = s
                                            .write_all(
                                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                                            )
                                            .await;
                                    }
                                }
                            }
                            "DELETE" => {
                                del_c.fetch_add(1, Ordering::Relaxed);
                                store_c
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(path);
                                let _ = s
                                    .write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                    )
                                    .await;
                            }
                            _ => {
                                let _ = s
                                    .write_all(
                                        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                    }
                });
            }
        });

        let cfg = XdriveRelayConfig {
            put_url_template: format!("http://{addr}/up/{{slot}}"),
            get_url_template: format!("http://{addr}/dn/{{slot}}"),
            delete_url_template: Some(format!("http://{addr}/dn/{{slot}}")),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            slot_count: 3,
            max_chunk_bytes: 1024,
            poll_interval_ms: 50,
            storage_mode: bootfi_model::XdriveStorageMode::RawTemplate,
            s3_region: None,
            s3_access_key_id: None,
            s3_secret_key_ref: None,
            server_pubkey_hex: None,
        };
        let mut tunnel = match connect_xdrive_relay(
            &cfg,
            "example.com",
            443,
            None,
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(3),
            Arc::new(NoopProtector),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => panic!("connect_xdrive_relay failed: {e}"),
        };

        // 5 chunks wrap around slot_count=3 while sequential DELETE keeps slots clean.
        let payload: Vec<u8> = (0..4500usize).map(|i| ((i * 7) % 251) as u8).collect();
        for chunk in payload.chunks(1024) {
            if let Err(e) = tunnel.write_all(chunk).await {
                panic!("write chunk failed: {e}");
            }
            if let Err(e) = tunnel.flush().await {
                panic!("flush failed: {e}");
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        if let Err(e) = tunnel.shutdown().await {
            panic!("shutdown failed: {e}");
        }

        let mut received = Vec::new();
        if let Err(e) = tunnel.read_to_end(&mut received).await {
            panic!("read_to_end failed: {e}");
        }
        assert_eq!(received, payload);
        assert!(delete_hits.load(Ordering::Relaxed) >= 5);
        srv.abort();
    }

    #[test]
    fn xdrive_s3_sigv4_is_deterministic_and_e2e_aead_roundtrips() {
        let (ph1, d1, auth1) = sign_s3_sigv4_headers(
            "PUT",
            "bucket.s3.us-east-1.amazonaws.com",
            "/slot/0",
            "",
            b"hello-s3",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20261219T120000Z",
        );
        let (ph2, d2, auth2) = sign_s3_sigv4_headers(
            "PUT",
            "bucket.s3.us-east-1.amazonaws.com",
            "/slot/0",
            "",
            b"hello-s3",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20261219T120000Z",
        );
        assert_eq!(ph1, ph2);
        assert_eq!(d1, d2);
        assert_eq!(auth1, auth2);
        assert!(auth1.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261219/us-east-1/s3/aws4_request"
        ));

        let srv_sk = [0x42u8; 32];
        let srv_pk =
            boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(srv_sk))
                .to_bytes();
        let Ok(sealed) = seal_xdrive_e2e_payload(&srv_pk, 7, b"secret-xdrive-chunk") else {
            panic!("seal failed");
        };
        assert_ne!(&sealed[32..], b"secret-xdrive-chunk");
        match open_xdrive_e2e_payload(&srv_sk, 7, &sealed) {
            Ok(plain) => assert_eq!(&plain, b"secret-xdrive-chunk"),
            Err(e) => panic!("open failed: {e}"),
        }
        assert!(open_xdrive_e2e_payload(&srv_sk, 8, &sealed).is_err());

        // v2 context-bound E2E rejects cross-sid/dir/fin tampering and zero peer key.
        let Ok(sealed_v2) =
            seal_xdrive_e2e_payload_ctx(&srv_pk, "sid-a", "up", 5, false, b"ctx-chunk")
        else {
            panic!("seal_v2 failed");
        };
        assert_eq!(
            open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "up", 5, false, &sealed_v2).ok(),
            Some(b"ctx-chunk".to_vec())
        );
        assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-b", "up", 5, false, &sealed_v2).is_err());
        assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "dn", 5, false, &sealed_v2).is_err());
        assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "up", 5, true, &sealed_v2).is_err());
        assert!(matches!(
            seal_xdrive_e2e_payload_ctx(&[0u8; 32], "sid-a", "up", 1, false, b"x"),
            Err(TransportError::Auth(_))
        ));

        let Ok((_, target)) = expand_xdrive_url_template_with_sid(
            "https://s3.example.com/{sid}/{dir}/{slot}?s={seq}",
            "up",
            3,
            9,
            "abc123",
        ) else {
            panic!("sid template failed");
        };
        assert_eq!(target, "/abc123/up/3?s=9");
    }
}
