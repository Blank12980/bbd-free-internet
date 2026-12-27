use crate::local_compat::{DesyncFirstWriteStream, DesyncStrategy};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Verified Telegram DC2/DC4 WebSocket relay IP (matching `tg-ws-proxy`).
pub const TELEGRAM_WS_PRIMARY_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 220);

pub(super) fn builtin_ipv6_gateway(dc_id: u8) -> Option<IpAddr> {
    match dc_id {
        1 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
        ))),
        2 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        ))),
        3 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
        ))),
        4 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        ))),
        5 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
        ))),
        _ => None,
    }
}

/// Returns ordered target IPs to dial for a Telegram WebSocket relay session,
/// honoring optional user `dc -> ip` overrides first, then verified DC1–DC5 edge relays
/// (plus DC IPv6 relay only when `dst_ip` is IPv6), then `dst_ip`.
pub fn candidate_gateway_ips_with_overrides(
    dc_id: u8,
    dst_ip: IpAddr,
    overrides: &BTreeMap<u8, String>,
) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(6);
    if let Some(custom_ip) = overrides
        .get(&dc_id)
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .filter(|ip| {
            !bootfi_model::is_private_or_lan_ip(*ip) || crate::wss_relay::allow_test_loopback(*ip)
        })
    {
        ips.push(custom_ip);
    }
    let builtins: &[IpAddr] = match dc_id {
        2 | 4 => &[
            IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 8, 5)),
            IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
        ],
        1 | 3 => &[
            IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
        ],
        5 => &[
            IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 171, 5)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100)),
        ],
        _ => &[],
    };
    for &ip in builtins {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if dst_ip.is_ipv6() {
        if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
            if !ips.contains(&v6_gw) {
                ips.push(v6_gw);
            }
        }
    }
    if !ips.contains(&dst_ip) {
        ips.push(dst_ip);
    }
    ips
}

/// Returns ordered target IPs to dial for a Telegram WebSocket relay session,
/// prioritizing the reachable `149.154.167.220` gateway for DC2 and DC4 before `dst_ip`.
pub fn candidate_gateway_ips(dc_id: u8, dst_ip: IpAddr) -> Vec<IpAddr> {
    candidate_gateway_ips_with_overrides(dc_id, dst_ip, &BTreeMap::new())
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct WsFailState {
    pub(super) failures: u8,
    pub(super) cooldown_until: Option<Instant>,
}

pub(super) type WsWinnerKey = (u64, u8, bool);

/// Cached winning transport route for `(net_gen, dc_id)` Telegram WS relay connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsRouteWinner {
    Direct {
        gw_ip: IpAddr,
        strategy: Option<DesyncStrategy>,
    },
    CustomRelay {
        relay_ip: IpAddr,
        strategy: Option<DesyncStrategy>,
    },
    CfProxy {
        domain: String,
        edge_ip: IpAddr,
        port: u16,
        use_tls: bool,
        strategy: Option<DesyncStrategy>,
    },
}

/// Cooldown, direct-reachability, and winning-route cache for Telegram WebSocket handshakes per `(net_gen, dc_id)`.
/// Requires 2 consecutive failures before activating a short 20s cooldown.
#[derive(Debug, Default)]
pub struct TelegramWsFailCache {
    entries: Mutex<HashMap<(u64, u8, bool), WsFailState>>,
    winners: Mutex<HashMap<WsWinnerKey, WsRouteWinner>>,
    direct_blocked: Mutex<HashMap<u64, Instant>>,
}

impl TelegramWsFailCache {
    pub fn preferred_winner(&self, net_gen: u64, dc_id: u8, media: bool) -> Option<WsRouteWinner> {
        self.winners.lock().get(&(net_gen, dc_id, media)).cloned()
    }

    pub fn record_winner(&self, net_gen: u64, dc_id: u8, media: bool, winner: WsRouteWinner) {
        let mut guard = self.winners.lock();
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert((net_gen, dc_id, media), winner);
    }

    pub fn clear_winner(&self, net_gen: u64, dc_id: u8, media: bool) {
        self.winners.lock().remove(&(net_gen, dc_id, media));
    }

    pub fn is_direct_blocked(&self, net_gen: u64) -> bool {
        let now = Instant::now();
        let mut guard = self.direct_blocked.lock();
        if let Some(&until) = guard.get(&net_gen) {
            if now < until {
                return true;
            }
            guard.remove(&net_gen);
        }
        false
    }

    pub fn mark_direct_blocked(&self, net_gen: u64, ttl: Duration) {
        let mut guard = self.direct_blocked.lock();
        if guard.len() >= 32 {
            let now = Instant::now();
            guard.retain(|_, &mut u| now < u);
        }
        guard.insert(net_gen, Instant::now() + ttl);
    }

    pub fn clear_direct_blocked(&self, net_gen: u64) {
        self.direct_blocked.lock().remove(&net_gen);
    }

    pub fn is_cooling_down(&self, net_gen: u64, dc_id: u8, is_media: bool) -> bool {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        let key = (net_gen, dc_id, is_media);
        if let Some(state) = guard.get(&key) {
            if let Some(until) = state.cooldown_until {
                if now < until {
                    return true;
                }
                guard.remove(&key);
            }
        }
        false
    }

    pub fn record_failure(&self, net_gen: u64, dc_id: u8, is_media: bool) {
        let mut guard = self.entries.lock();
        if guard.len() > 128 {
            let now = Instant::now();
            guard.retain(|_, st| st.failures > 0 && st.cooldown_until.is_none_or(|u| now < u));
        }
        let entry = guard.entry((net_gen, dc_id, is_media)).or_default();
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 2 {
            entry.cooldown_until = Some(Instant::now() + Duration::from_secs(20));
        }
    }

    pub fn record_success(&self, net_gen: u64, dc_id: u8, is_media: bool) {
        self.entries.lock().remove(&(net_gen, dc_id, is_media));
    }

    pub fn clear(&self) {
        self.entries.lock().clear();
        self.winners.lock().clear();
        self.direct_blocked.lock().clear();
    }
}

pub enum MaybeDesyncStream {
    Plain(TcpStream),
    Desync(Box<DesyncFirstWriteStream>),
}

impl AsyncRead for MaybeDesyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeDesyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub enum WsTransportStream {
    Tls(Box<crate::TlsStream<MaybeDesyncStream>>),
    Plain(MaybeDesyncStream),
}

impl AsyncRead for WsTransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramWsRelayEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

/// Parses an optional Telegram WebSocket Relay URL (`wss://`, `https://`, `ws://`, `http://`, or `host[:port]`).
pub fn parse_telegram_ws_relay_url(raw: &str) -> Option<TelegramWsRelayEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return None;
    }
    let (use_tls, rest) = if let Some(idx) = trimmed.find("://") {
        let scheme = trimmed[..idx].to_ascii_lowercase();
        let tls = match scheme.as_str() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            _ => return None,
        };
        (tls, &trimmed[idx + 3..])
    } else {
        (true, trimmed)
    };

    let (authority, path_raw) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let after = &rest[idx..];
            let without_frag = after.split('#').next().unwrap_or(after);
            (&rest[..idx], without_frag)
        }
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(v6_tail) = authority.strip_prefix('[') {
        let end = v6_tail.find(']')?;
        let ip_part = &v6_tail[..end];
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port_tail = &v6_tail[end + 1..];
        let port = if let Some(p_str) = port_tail.strip_prefix(':') {
            p_str.parse::<u16>().ok().filter(|&p| p > 0)?
        } else if port_tail.is_empty() {
            default_port
        } else {
            return None;
        };
        (ip_part.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        (h.to_ascii_lowercase(), port)
    } else {
        if authority.contains(':') {
            return None;
        }
        (authority.to_ascii_lowercase(), default_port)
    };

    if !(host.contains('.') || host.parse::<IpAddr>().is_ok()) {
        return None;
    }

    let base_path = if path_raw.is_empty() {
        "/apiws".to_string()
    } else if path_raw.starts_with('?') {
        format!("/apiws{path_raw}")
    } else {
        let cleaned = if let Some((p, q)) = path_raw.split_once('?') {
            format!("{}?{q}", p.trim_end_matches('/'))
        } else {
            path_raw.trim_end_matches('/').to_string()
        };
        if cleaned.is_empty() {
            "/apiws".to_string()
        } else if cleaned.starts_with('/') {
            cleaned
        } else {
            format!("/{cleaned}")
        }
    };

    Some(TelegramWsRelayEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

pub(super) fn encode_tg_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Builds a Cloudflare Worker / relay HTTP request target carrying `?dst=<kws_domain>`.
pub fn build_ws_relay_request_path(base_path: &str, target_domain: &str) -> String {
    let sep = if base_path.contains('?') { '&' } else { '?' };
    format!(
        "{base_path}{sep}dst={}",
        encode_tg_query_component(target_domain)
    )
}
