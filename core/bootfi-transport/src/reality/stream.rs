//! Pure-Rust TLS 1.3 ClientHello fingerprint impersonation (`Firefox`/`OkHttp`/`Chrome`),
//! RFC 7685 SNI Push-Out (past 1460-byte TCP MSS), and XTLS REALITY authenticated client stream.
//!
//! Security model:
//! - Ephemeral X25519 ECDH with the pinned server `reality_public_key` derives `auth_key` via
//!   HKDF-SHA256 (`info = "REALITY"`).
//! - ClientHello `legacy_session_id[0..32]` carries `[ver(3), 0, ts_be4, short_id(8)]` encrypted
//!   with AES-256-GCM under `auth_key` using `client_random[20..32]` as nonce and the ClientHello
//!   (with zeroed `session_id`) as AAD.
//! - After TLS 1.3 EncryptedExtensions/Certificate, the server's temporary Ed25519 certificate
//!   signature MUST equal `HMAC-SHA512(auth_key, ed25519_pubkey)`. Any genuine cover-site cert
//!   fails closed with `TransportError::TlsCert`.

use crate::error::TransportError;
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::RngCore;
use ring::digest::{self, Context as DigestContext};
use ring::hkdf::{self};
use ring::hmac;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::client_hello::*;
use super::tls_crypto::*;

/// Authenticated TLS 1.3 REALITY stream implementing `AsyncRead + AsyncWrite`.
pub struct RealityTlsStream<S> {
    io: S,
    read_keys: TrafficKeys,
    write_keys: TrafficKeys,
    read_plain: VecDeque<u8>,
    read_wire: Vec<u8>,
    write_wire: Vec<u8>,
    write_pos: usize,
    shutdown_sent: bool,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_plain.is_empty() {
            let take = buf.remaining().min(self.read_plain.len());
            let (h, t) = self.read_plain.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
            }
            self.read_plain.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_wire.len() >= 5 {
                let hdr = [
                    self.read_wire[0],
                    self.read_wire[1],
                    self.read_wire[2],
                    self.read_wire[3],
                    self.read_wire[4],
                ];
                let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if rec_len > MAX_TLS_RECORD_WIRE {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "REALITY TLS record too large",
                    )));
                }
                if self.read_wire.len() >= 5 + rec_len {
                    let body: Vec<u8> = self.read_wire.drain(..5 + rec_len).skip(5).collect();
                    if hdr[0] == TLS_REC_CHANGE_CIPHER_SPEC {
                        continue;
                    }
                    if hdr[0] != TLS_REC_APP_DATA {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("REALITY unexpected record type {}", hdr[0]),
                        )));
                    }
                    let (inner_type, plain) = match self.read_keys.decrypt_record(hdr, &body) {
                        Ok(v) => v,
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    match inner_type {
                        TLS_REC_APP_DATA => {
                            if !plain.is_empty() {
                                let take = buf.remaining().min(plain.len());
                                buf.put_slice(&plain[..take]);
                                if take < plain.len() {
                                    self.read_plain.extend(&plain[take..]);
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                        TLS_REC_HANDSHAKE => {
                            // Ignore post-handshake NewSessionTicket messages; fail closed on KeyUpdate (24).
                            match plain.first().copied() {
                                Some(HS_NEW_SESSION_TICKET) => continue,
                                Some(24) => {
                                    self.eof = true;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "REALITY TLS 1.3 KeyUpdate not supported",
                                    )));
                                }
                                _ => {}
                            }
                        }
                        TLS_REC_ALERT => {
                            self.eof = true;
                            let desc = plain.get(1).copied().unwrap_or(0);
                            if plain.len() >= 2 && desc == 0 {
                                // RFC 8446 close_notify
                                return Poll::Ready(Ok(()));
                            }
                            let level = plain.first().copied().unwrap_or(2);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!("REALITY TLS alert level={level} desc={desc}"),
                            )));
                        }
                        _ => {}
                    }
                    continue;
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_wire.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> RealityTlsStream<S> {
    pub(super) fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_wire.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_wire[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_wire.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_wire.len() {
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_TLS_RECORD_PAYLOAD);
        let rec = match self
            .write_keys
            .encrypt_record(TLS_REC_APP_DATA, &buf[..take])
        {
            Ok(r) => r,
            Err(e) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    e.to_string(),
                )));
            }
        };
        self.write_wire = rec;
        self.write_pos = 0;
        match self.flush_pending(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let alert = self
                .write_keys
                .encrypt_record(TLS_REC_ALERT, &[1, 0])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.write_wire = alert;
            self.write_pos = 0;
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Performs an XTLS REALITY TLS 1.3 handshake over `io`, failing closed if the peer does not
/// prove possession of the pinned REALITY private key via its temporary Ed25519 certificate HMAC.
pub async fn connect_reality_stream<S>(
    mut io: S,
    params: &RealityParams,
    alpn: &[&[u8]],
    timeout: Duration,
) -> Result<RealityTlsStream<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        let (client_priv, client_pub, client_random) = {
            let mut rng = rand::thread_rng();
            let client_priv = StaticSecret::random_from_rng(&mut rng);
            let client_pub = PublicKey::from(&client_priv).to_bytes();
            let mut client_random = [0u8; 32];
            rng.fill_bytes(&mut client_random);
            (client_priv, client_pub, client_random)
        };

        let ecdh_auth = client_priv
            .diffie_hellman(&PublicKey::from(params.public_key))
            .to_bytes();
        if ecdh_auth == [0u8; 32] {
            return Err(TransportError::TlsCert(
                "REALITY low-order static public key rejected".to_string(),
            ));
        }
        let mut salt = [0u8; 20];
        salt.copy_from_slice(&client_random[..20]);
        let auth_key = derive_reality_auth_key(&ecdh_auth, &salt)?;

        let zero_sid = [0u8; 32];
        let (mut ch_hs, sid_off) = build_impersonated_client_hello(
            &params.server_name,
            &client_random,
            &zero_sid,
            &client_pub,
            alpn,
            params.fingerprint,
            params.sni_push_out,
        );
        let sealed_sid =
            seal_reality_session_id(&auth_key, &client_random[20..32], &ch_hs, &params.short_id)?;
        ch_hs[sid_off..sid_off + 32].copy_from_slice(&sealed_sid);

        // Emit ClientHello (split into 2 records when sni_push_out is enabled to guarantee first-record < MSS).
        if params.sni_push_out && ch_hs.len() > 1400 {
            let r1 = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs[..1000]);
            let r2 = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs[1000..]);
            io.write_all(&r1).await?;
            io.write_all(&r2).await?;
        } else {
            let rec = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs);
            io.write_all(&rec).await?;
        }
        io.flush().await?;

        // Read ServerHello.
        let (sh_type, _, sh_hs) = read_tls_record(&mut io).await?;
        if sh_type == TLS_REC_ALERT {
            return Err(TransportError::Protocol(
                "REALITY peer sent TLS alert on ClientHello".to_string(),
            ));
        }
        if sh_type != TLS_REC_HANDSHAKE {
            return Err(TransportError::Protocol(
                "REALITY expected TLS ServerHello handshake record".to_string(),
            ));
        }
        let (cipher_id, server_pub) = parse_server_hello(&sh_hs, &sealed_sid)?;
        let cipher = Tls13Cipher::from_id(cipher_id)?;

        // TLS 1.3 handshake key schedule.
        let mut transcript = DigestContext::new(cipher.digest_alg());
        transcript.update(&ch_hs);
        transcript.update(&sh_hs);
        let ch_sh_hash = transcript.clone().finish();

        let zeros = vec![0u8; cipher.hash_len()];
        let early_secret = hkdf_extract(cipher, &zeros, &zeros);
        let empty_hash = digest::digest(cipher.digest_alg(), &[]);
        let derived_early = derive_secret(cipher, &early_secret, b"derived", empty_hash.as_ref())?;
        let hs_shared = client_priv
            .diffie_hellman(&PublicKey::from(server_pub))
            .to_bytes();
        if hs_shared == [0u8; 32] {
            return Err(TransportError::TlsCert(
                "REALITY low-order server ephemeral key_share rejected".to_string(),
            ));
        }
        let handshake_secret = hkdf_extract(cipher, &derived_early, &hs_shared);

        let c_hs_secret = derive_secret(
            cipher,
            &handshake_secret,
            b"c hs traffic",
            ch_sh_hash.as_ref(),
        )?;
        let s_hs_secret = derive_secret(
            cipher,
            &handshake_secret,
            b"s hs traffic",
            ch_sh_hash.as_ref(),
        )?;
        let mut s_hs_keys = TrafficKeys::from_secret(cipher, &s_hs_secret)?;
        let mut c_hs_keys = TrafficKeys::from_secret(cipher, &c_hs_secret)?;

        // Consume encrypted handshake flight: EE, Certificate, CertificateVerify, Finished.
        let mut hs_buf = Vec::new();
        let mut hs_records = 0usize;
        let mut cert_verified = false;
        let mut cert_verify_ok = false;
        let mut server_ed_pub: Option<[u8; 32]> = None;
        let mut server_finished_ok = false;

        while !server_finished_ok {
            hs_records += 1;
            if hs_records > 32 {
                return Err(TransportError::Protocol(
                    "REALITY exceeded max handshake record count".to_string(),
                ));
            }
            let (rtype, hdr, body) = read_tls_record(&mut io).await?;
            if rtype == TLS_REC_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype == TLS_REC_ALERT {
                return Err(TransportError::Protocol(
                    "REALITY peer sent alert during handshake".to_string(),
                ));
            }
            if rtype != TLS_REC_APP_DATA {
                return Err(TransportError::Protocol(
                    "REALITY expected encrypted handshake record".to_string(),
                ));
            }
            let (inner_type, plain) = s_hs_keys.decrypt_record(hdr, &body)?;
            if inner_type == TLS_REC_ALERT {
                return Err(TransportError::Protocol(
                    "REALITY peer sent encrypted alert".to_string(),
                ));
            }
            if inner_type != TLS_REC_HANDSHAKE {
                continue;
            }
            if hs_buf.len().saturating_add(plain.len()) > 64 * 1024 {
                return Err(TransportError::Protocol(
                    "REALITY handshake buffer exceeded 64 KiB".to_string(),
                ));
            }
            hs_buf.extend_from_slice(&plain);

            while hs_buf.len() >= 4 {
                let msg_type = hs_buf[0];
                let msg_len = (usize::from(hs_buf[1]) << 16)
                    | (usize::from(hs_buf[2]) << 8)
                    | usize::from(hs_buf[3]);
                if hs_buf.len() < 4 + msg_len {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                let msg_body = &msg[4..];
                match msg_type {
                    HS_ENCRYPTED_EXTENSIONS => {
                        transcript.update(&msg);
                    }
                    HS_CERT_VERIFY => {
                        let Some(ed_pub) = server_ed_pub else {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify received before Certificate".to_string(),
                            ));
                        };
                        if msg_body.len() != 4 + 64 {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify has invalid length".to_string(),
                            ));
                        }
                        let scheme = u16::from_be_bytes([msg_body[0], msg_body[1]]);
                        let sig_len = u16::from_be_bytes([msg_body[2], msg_body[3]]) as usize;
                        if scheme != 0x0807 || sig_len != 64 {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify must use Ed25519 (0x0807)".to_string(),
                            ));
                        }
                        let pre_cv_hash = transcript.clone().finish();
                        let mut cv_content =
                            Vec::with_capacity(64 + 34 + pre_cv_hash.as_ref().len());
                        cv_content.extend_from_slice(&[0x20u8; 64]);
                        cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                        cv_content.extend_from_slice(pre_cv_hash.as_ref());
                        let verifier = ring::signature::UnparsedPublicKey::new(
                            &ring::signature::ED25519,
                            &ed_pub,
                        );
                        if verifier.verify(&cv_content, &msg_body[4..]).is_err() {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify Ed25519 signature invalid".to_string(),
                            ));
                        }
                        cert_verify_ok = true;
                        transcript.update(&msg);
                    }
                    HS_CERTIFICATE => {
                        let Some(cert_der) = parse_first_cert_der(msg_body) else {
                            return Err(TransportError::TlsCert(
                                "REALITY server returned malformed Certificate".to_string(),
                            ));
                        };
                        let Some((ed_pub, cert_sig)) = extract_ed25519_cert_key_and_sig(&cert_der)
                        else {
                            // Genuine cover-site cert (non-Ed25519 or wrong format) -> fail closed!
                            return Err(TransportError::TlsCert(
                                "REALITY rejected non-REALITY cover-site certificate".to_string(),
                            ));
                        };
                        if !verify_reality_cert_hmac(&auth_key, &ed_pub, &cert_sig) {
                            return Err(TransportError::TlsCert(
                                "REALITY temporary certificate HMAC mismatch".to_string(),
                            ));
                        }
                        server_ed_pub = Some(ed_pub);
                        cert_verified = true;
                        transcript.update(&msg);
                    }
                    HS_FINISHED => {
                        let pre_fin_hash = transcript.clone().finish();
                        let s_fin_prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), &s_hs_secret);
                        let fin_key_bytes =
                            hkdf_expand_label(&s_fin_prk, b"finished", &[], cipher.hash_len())?;
                        let fin_key = hmac::Key::new(cipher.hmac_alg(), &fin_key_bytes);
                        if hmac::verify(&fin_key, pre_fin_hash.as_ref(), msg_body).is_err() {
                            return Err(TransportError::TlsCert(
                                "REALITY server Finished MAC invalid".to_string(),
                            ));
                        }
                        transcript.update(&msg);
                        server_finished_ok = true;
                    }
                    other => {
                        return Err(TransportError::Protocol(format!(
                            "REALITY unexpected handshake message {other}"
                        )));
                    }
                }
            }
        }

        if !cert_verified || !cert_verify_ok {
            return Err(TransportError::TlsCert(
                "REALITY handshake completed without verified certificate and CertificateVerify"
                    .to_string(),
            ));
        }

        let hs_done_hash = transcript.finish();

        // Derive master & application traffic secrets.
        let derived_hs = derive_secret(cipher, &handshake_secret, b"derived", empty_hash.as_ref())?;
        let master_secret = hkdf_extract(cipher, &derived_hs, &zeros);
        let c_app_secret = derive_secret(
            cipher,
            &master_secret,
            b"c ap traffic",
            hs_done_hash.as_ref(),
        )?;
        let s_app_secret = derive_secret(
            cipher,
            &master_secret,
            b"s ap traffic",
            hs_done_hash.as_ref(),
        )?;

        // Send Client Finished.
        let c_fin_prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), &c_hs_secret);
        let c_fin_key_bytes = hkdf_expand_label(&c_fin_prk, b"finished", &[], cipher.hash_len())?;
        let c_fin_key = hmac::Key::new(cipher.hmac_alg(), &c_fin_key_bytes);
        let c_fin_tag = hmac::sign(&c_fin_key, hs_done_hash.as_ref());
        let mut c_fin_hs = Vec::with_capacity(4 + c_fin_tag.as_ref().len());
        c_fin_hs.push(HS_FINISHED);
        let flen = c_fin_tag.as_ref().len();
        c_fin_hs.push(0);
        c_fin_hs.push(0);
        c_fin_hs.push(flen as u8);
        c_fin_hs.extend_from_slice(c_fin_tag.as_ref());

        // Send TLS 1.3 middlebox-compatibility ChangeCipherSpec before Client Finished.
        io.write_all(&[TLS_REC_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await?;
        let c_fin_rec = c_hs_keys.encrypt_record(TLS_REC_HANDSHAKE, &c_fin_hs)?;
        io.write_all(&c_fin_rec).await?;
        io.flush().await?;

        Ok(RealityTlsStream {
            io,
            read_keys: TrafficKeys::from_secret(cipher, &s_app_secret)?,
            write_keys: TrafficKeys::from_secret(cipher, &c_app_secret)?,
            read_plain: VecDeque::new(),
            read_wire: Vec::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            shutdown_sent: false,
            eof: false,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout("REALITY TLS 1.3 handshake timed out".to_string()))?
}
