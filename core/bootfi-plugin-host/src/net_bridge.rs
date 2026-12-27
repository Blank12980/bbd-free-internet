use bootfi_model::is_private_or_lan_ip;
use bootfi_plugin_api::{PluginError, PluginNetworkScope};
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

const MAX_IN_FLIGHT_DEFAULT_DNS: usize = 16;
static IN_FLIGHT_DEFAULT_DNS: AtomicUsize = AtomicUsize::new(0);

struct DnsSlotGuard;

impl DnsSlotGuard {
    fn acquire() -> Result<Self, PluginError> {
        loop {
            let cur = IN_FLIGHT_DEFAULT_DNS.load(Ordering::Acquire);
            if cur >= MAX_IN_FLIGHT_DEFAULT_DNS {
                return Err(PluginError::ResourceLimit(
                    "default DNS resolver concurrency limit reached".to_string(),
                ));
            }
            if IN_FLIGHT_DEFAULT_DNS
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(Self);
            }
        }
    }
}

impl Drop for DnsSlotGuard {
    fn drop(&mut self) {
        IN_FLIGHT_DEFAULT_DNS.fetch_sub(1, Ordering::Release);
    }
}

/// Host-supplied network protection and DNS resolution bridge injected into plugin sandboxes.
pub trait PluginNetBridge: Send + Sync {
    /// Protects a raw OS socket FD via `VpnService.protect(fd)` strictly before `connect`/`bind`.
    fn protect_fd(&self, raw_fd: i32) -> io::Result<()>;

    /// Resolves `host:port` to public (non-private/LAN) addresses respecting `allow_ipv6`.
    fn resolve_public_addrs(
        &self,
        host: &str,
        port: u16,
        allow_ipv6: bool,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, PluginError>;

    /// Optional extra PEM CA root certificates (used by test benches).
    fn extra_roots_pem(&self) -> &[Vec<u8>] {
        &[]
    }

    /// Explicitly permits loopback targets in isolated local unit/integration tests only.
    fn allow_loopback_for_test(&self) -> bool {
        false
    }
}

/// Default bridge for CLI tools and standalone host tests (no Android VPN protection).
#[derive(Debug, Default)]
pub struct DefaultPluginNetBridge {
    pub allow_loopback_for_test: bool,
    pub extra_roots_pem: Vec<Vec<u8>>,
}

impl PluginNetBridge for DefaultPluginNetBridge {
    fn protect_fd(&self, _raw_fd: i32) -> io::Result<()> {
        Ok(())
    }

    fn resolve_public_addrs(
        &self,
        host: &str,
        port: u16,
        allow_ipv6: bool,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, PluginError> {
        if timeout.is_zero() {
            return Err(PluginError::Timeout(
                "DNS resolve timeout expired".to_string(),
            ));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_or_lan_ip(ip) && !(self.allow_loopback_for_test && ip.is_loopback()) {
                return Err(PluginError::SsrfBlocked(format!(
                    "private/LAN IP {ip} blocked"
                )));
            }
            if !allow_ipv6 && ip.is_ipv6() {
                return Err(PluginError::ScopeDenied("IPv6 disabled".to_string()));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let _guard = DnsSlotGuard::acquire()?;
        let host_owned = host.to_string();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("bootfi-plugin-dns".to_string())
            .spawn(move || {
                let res = (host_owned.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.collect::<Vec<_>>());
                let _ = tx.send(res);
            })
            .map_err(|e| PluginError::Io(format!("spawn DNS resolver: {e}")))?;
        let addrs = rx
            .recv_timeout(timeout)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    PluginError::Timeout(format!("DNS resolve {host}:{port} timed out"))
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    PluginError::Io(format!("DNS resolve {host}:{port} worker disconnected"))
                }
            })?
            .map_err(|e| PluginError::Io(format!("resolve {host}:{port}: {e}")))?;
        let mut out = Vec::new();
        for sa in addrs {
            if !allow_ipv6 && sa.is_ipv6() {
                continue;
            }
            if is_private_or_lan_ip(sa.ip())
                && !(self.allow_loopback_for_test && sa.ip().is_loopback())
            {
                return Err(PluginError::SsrfBlocked(format!(
                    "resolved private/LAN IP {} blocked",
                    sa.ip()
                )));
            }
            out.push(sa);
        }
        if out.is_empty() {
            return Err(PluginError::Io(format!(
                "host {host}:{port} resolved to zero usable addresses"
            )));
        }
        Ok(out)
    }

    fn extra_roots_pem(&self) -> &[Vec<u8>] {
        &self.extra_roots_pem
    }

    fn allow_loopback_for_test(&self) -> bool {
        self.allow_loopback_for_test
    }
}

/// Validates a plugin host request (such as DNS resolution) against its manifest
/// `network_scope` and SSRF guardrails without enforcing a synthetic port filter.
pub fn validate_host_against_scope(
    scope: &PluginNetworkScope,
    host: &str,
    allow_loopback_for_test: bool,
) -> Result<String, PluginError> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(PluginError::ScopeDenied(
            "empty or malformed target host".to_string(),
        ));
    }
    let host_lower = trimmed.to_ascii_lowercase();
    let host_allowed = scope.allowed_hosts.iter().any(|pat| {
        let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if p == "*" {
            true
        } else if let Some(suffix) = p.strip_prefix("*.") {
            host_lower == suffix || host_lower.ends_with(&format!(".{suffix}"))
        } else {
            host_lower == p
        }
    });
    if !host_allowed {
        return Err(PluginError::ScopeDenied(format!(
            "host '{trimmed}' is outside manifest network_scope.allowed_hosts"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !(allow_loopback_for_test && ip.is_loopback()) {
            return Err(PluginError::SsrfBlocked(format!(
                "private/LAN IP {ip} blocked by host SSRF policy"
            )));
        }
        if !scope.allow_ipv6 && ip.is_ipv6() {
            return Err(PluginError::ScopeDenied(
                "IPv6 disallowed by manifest network_scope.allow_ipv6".to_string(),
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Validates a plugin egress request against its manifest `network_scope` and SSRF guardrails.
pub fn validate_host_port_against_scope(
    scope: &PluginNetworkScope,
    host: &str,
    port: u16,
    allow_loopback_for_test: bool,
) -> Result<String, PluginError> {
    if port == 0 {
        return Err(PluginError::ScopeDenied("port 0 is forbidden".to_string()));
    }
    if !scope.allowed_ports.is_empty() && !scope.allowed_ports.contains(&port) {
        return Err(PluginError::ScopeDenied(format!(
            "port {port} is outside manifest network_scope.allowed_ports"
        )));
    }
    validate_host_against_scope(scope, host, allow_loopback_for_test)
}
