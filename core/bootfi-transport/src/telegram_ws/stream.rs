use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use bootfi_model::LocalCompatProfile;
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

use super::gateway_cache::*;
use super::ws_protocol::*;

/// Verified RFC 6455 WebSocket binary tunnel over TLS or relay to `kws{dc}/zws{dc}.web.telegram.org/apiws`.
pub struct TelegramWsStream {
    pub(super) transport: WsTransportStream,
    pub(super) read_buf: Vec<u8>,
    pub(super) frag_buf: Vec<u8>,
    pub(super) expecting_cont: bool,
}

/// Input bundle for `TelegramWsStream::connect` and `TelegramWsStream::connect_with_winner`.
pub struct TelegramWsConnectReq<'a> {
    pub dst_ip: IpAddr,
    pub dc_id: u8,
    pub is_media: bool,
    pub compat: &'a LocalCompatProfile,
    pub tls_profile: &'a TlsClientProfile,
    pub timeout: Duration,
    pub use_desync: bool,
    pub skip_direct: bool,
    pub preferred: Option<WsRouteWinner>,
}

impl TelegramWsStream {
    pub fn candidate_domains(dc_id: u8, is_media: bool) -> Vec<String> {
        let planet = match dc_id {
            1 => "pluto.web.telegram.org",
            2 => "venus.web.telegram.org",
            3 => "aurora.web.telegram.org",
            4 => "vesta.web.telegram.org",
            _ => "flora.web.telegram.org",
        };
        if is_media {
            vec![
                format!("kws{dc_id}-1.web.telegram.org"),
                format!("zws{dc_id}-1.web.telegram.org"),
                format!("kws{dc_id}.web.telegram.org"),
                format!("zws{dc_id}.web.telegram.org"),
                planet.to_string(),
                "web.telegram.org".to_string(),
            ]
        } else {
            vec![
                format!("kws{dc_id}.web.telegram.org"),
                format!("zws{dc_id}.web.telegram.org"),
                format!("kws{dc_id}-1.web.telegram.org"),
                format!("zws{dc_id}-1.web.telegram.org"),
                planet.to_string(),
                "web.telegram.org".to_string(),
            ]
        }
    }

    pub async fn connect(
        mut req: TelegramWsConnectReq<'_>,
        protector: &dyn SocketProtector,
    ) -> Result<Self, TransportError> {
        req.skip_direct = false;
        req.preferred = None;
        Self::connect_with_winner(req, protector)
            .await
            .map(|(ws, _, _)| ws)
    }

    pub async fn perform_upgrade(
        mut tls: crate::TlsStream<MaybeDesyncStream>,
        domain: &str,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        match send_ws_upgrade_handshake(&mut tls, domain, timeout).await? {
            WsUpgradeOutcome::Upgraded(leftover) => Ok(Self {
                transport: WsTransportStream::Tls(Box::new(tls)),
                read_buf: leftover,
                frag_buf: Vec::new(),
                expecting_cont: false,
            }),
            WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
                "Telegram WS redirected to {host}"
            ))),
        }
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x02, data).await
    }

    pub async fn send_pong(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x0a, data).await
    }

    pub async fn send_close(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x08, data).await
    }

    pub(super) async fn send_frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let frame = build_ws_frame(opcode, data);
        self.transport.write_all(&frame).await?;
        self.transport.flush().await
    }

    /// Reads the next WebSocket event cancel-safely (without writing Pong/Close frames).
    pub async fn recv_event(&mut self) -> io::Result<TelegramWsEvent> {
        read_ws_event_from(
            &mut self.transport,
            &mut self.read_buf,
            &mut self.frag_buf,
            &mut self.expecting_cont,
        )
        .await
    }

    /// Reads the next complete application binary payload (`None` on clean Close/EOF).
    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.recv_event().await? {
                TelegramWsEvent::Binary(data) => return Ok(Some(data)),
                TelegramWsEvent::Ping(payload) => self.send_pong(&payload).await?,
                TelegramWsEvent::Close(payload) => {
                    let _ = self.send_close(&payload).await;
                    return Ok(None);
                }
                TelegramWsEvent::Eof => return Ok(None),
            }
        }
    }
}
