//! Bridge connecting `bootfi-plugin-host` sandboxes with BootFI's protected sockets,
//! DoH resolver, async streaming traits, and subscription parser.

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::socket::SocketProtector;
use crate::wss_relay::resolve_public_host_protected;
use bootfi_model::{is_private_or_lan_ip, PluginNodeConfig, SecretBundle};
use bootfi_plugin_api::{
    PacketProto, PluginError, PluginProbeRequest, PluginProbeResponse, TransportDialRequest,
};
use bootfi_plugin_host::{
    PluginAsyncTcpStream, PluginAsyncUdpSocket, PluginNetBridge, PluginRegistry,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

pub(super) fn shared_dns_runtime() -> Result<&'static tokio::runtime::Runtime, PluginError> {
    static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    match RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(4)
            .thread_name("bootfi-plug-dns")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(PluginError::Io(format!("plugin dns runtime: {msg}"))),
    }
}

pub(super) fn shared_dns_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(8)))
}

/// `PluginNetBridge` backed by BootFI's `SocketProtector` (`VpnService.protect`) and protected DoH.
pub struct TransportPluginNetBridge {
    protector: Arc<dyn SocketProtector>,
    extra_roots_pem: Vec<Vec<u8>>,
    allow_loopback_for_test: bool,
    rt_handle: Option<tokio::runtime::Handle>,
}

impl TransportPluginNetBridge {
    pub fn new(protector: Arc<dyn SocketProtector>, extra_roots_pem: Vec<Vec<u8>>) -> Self {
        Self {
            protector,
            extra_roots_pem,
            allow_loopback_for_test: false,
            rt_handle: tokio::runtime::Handle::try_current().ok(),
        }
    }

    pub fn with_loopback_for_test(mut self, allow: bool) -> Self {
        self.allow_loopback_for_test = allow;
        self
    }
}

impl PluginNetBridge for TransportPluginNetBridge {
    fn protect_fd(&self, raw_fd: i32) -> io::Result<()> {
        self.protector.protect(raw_fd)
    }

    fn resolve_public_addrs(
        &self,
        host: &str,
        port: u16,
        allow_ipv6: bool,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, PluginError> {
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
        let host_owned = host.to_string();
        let protector = Arc::clone(&self.protector);
        let allow_loopback = self.allow_loopback_for_test;
        let sem = Arc::clone(shared_dns_semaphore());
        let fut = async move {
            let _permit = tokio::time::timeout(timeout, sem.acquire_owned())
                .await
                .map_err(|_| {
                    PluginError::Timeout("plugin dns concurrency wait timed out".to_string())
                })?
                .map_err(|_| PluginError::Io("plugin dns semaphore closed".to_string()))?;
            let res = resolve_public_host_protected(
                &host_owned,
                port,
                allow_ipv6,
                timeout,
                protector.as_ref(),
            )
            .await;
            match res {
                Ok(addrs) => Ok(addrs
                    .into_iter()
                    .filter(|sa| {
                        !is_private_or_lan_ip(sa.ip()) || (allow_loopback && sa.ip().is_loopback())
                    })
                    .collect::<Vec<SocketAddr>>()),
                Err(e) => Err(PluginError::Io(e.to_string())),
            }
        };
        let addrs = if let Some(ref handle) = self.rt_handle {
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::task::block_in_place(|| handle.block_on(fut))?
            } else {
                handle.block_on(fut)?
            }
        } else {
            let rt = shared_dns_runtime()?;
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::task::block_in_place(|| rt.block_on(fut))?
            } else {
                rt.block_on(fut)?
            }
        };
        if addrs.is_empty() {
            return Err(PluginError::Io(format!(
                "host '{host}' resolved to zero public addresses"
            )));
        }
        Ok(addrs)
    }

    fn extra_roots_pem(&self) -> &[Vec<u8>] {
        &self.extra_roots_pem
    }

    fn allow_loopback_for_test(&self) -> bool {
        self.allow_loopback_for_test
    }
}

pub(super) fn map_plugin_err(err: PluginError) -> TransportError {
    match err {
        PluginError::Timeout(m) => TransportError::Timeout(m),
        PluginError::CapabilityDenied(m)
        | PluginError::ScopeDenied(m)
        | PluginError::SsrfBlocked(m) => TransportError::ProtectFailed(m),
        PluginError::Untrusted(m) | PluginError::SignatureInvalid(m) => TransportError::Auth(m),
        PluginError::InvalidManifest(m)
        | PluginError::InvalidId(m)
        | PluginError::InvalidBundle(m)
        | PluginError::Config(m)
        | PluginError::NotFound(m)
        | PluginError::Unsupported(m) => TransportError::InvalidConfig(m),
        PluginError::Io(m) => TransportError::Io(io::Error::other(m)),
        PluginError::WouldBlock => TransportError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            "plugin operation would block",
        )),
        PluginError::AbiMismatch(m)
        | PluginError::Protocol(m)
        | PluginError::WasmCompile(m)
        | PluginError::WasmTrap(m)
        | PluginError::ResourceLimit(m) => TransportError::Protocol(m),
    }
}

/// Dials a TCP outbound stream through a registered `TransportTcp` plugin.
pub async fn connect_plugin_transport_tcp(
    registry: Arc<PluginRegistry>,
    cfg: &PluginNodeConfig,
    target: &ProxyTarget,
    secrets: &SecretBundle,
    timeout: Duration,
) -> Result<PluginAsyncTcpStream, TransportError> {
    if !cfg.supports_tcp {
        return Err(TransportError::InvalidConfig(
            "plugin node does not enable TCP transport".to_string(),
        ));
    }
    let Some(plugin) = registry.get(&cfg.plugin_id) else {
        return Err(TransportError::InvalidConfig(format!(
            "plugin '{}' is not loaded or disabled",
            cfg.plugin_id
        )));
    };
    let (target_host, target_port) = match target {
        ProxyTarget::Domain { host, port } => (host.clone(), *port),
        ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
    };
    let dial_req = TransportDialRequest {
        target_host,
        target_port,
        proto: PacketProto::Tcp,
        config_json: cfg.config_json.clone(),
        secrets: PluginRegistry::resolve_secrets(&cfg.secret_refs, secrets),
        timeout_ms: timeout.as_millis().clamp(100, 15_000) as u32,
        allow_ipv6: cfg.allow_ipv6,
    };
    let stream = tokio::task::spawn_blocking(move || plugin.dial_tcp(&dial_req))
        .await
        .map_err(|e| TransportError::Protocol(format!("plugin dial_tcp join: {e}")))?
        .map_err(map_plugin_err)?;
    Ok(PluginAsyncTcpStream::spawn(stream))
}

/// Opens a UDP datagram socket through a registered `TransportUdp` plugin.
pub async fn connect_plugin_transport_udp(
    registry: Arc<PluginRegistry>,
    cfg: &PluginNodeConfig,
    target: &ProxyTarget,
    secrets: &SecretBundle,
    timeout: Duration,
) -> Result<PluginAsyncUdpSocket, TransportError> {
    if !cfg.supports_udp {
        return Err(TransportError::UdpUnsupported);
    }
    let Some(plugin) = registry.get(&cfg.plugin_id) else {
        return Err(TransportError::InvalidConfig(format!(
            "plugin '{}' is not loaded or disabled",
            cfg.plugin_id
        )));
    };
    let (target_host, target_port) = match target {
        ProxyTarget::Domain { host, port } => (host.clone(), *port),
        ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
    };
    let dial_req = TransportDialRequest {
        target_host,
        target_port,
        proto: PacketProto::Udp,
        config_json: cfg.config_json.clone(),
        secrets: PluginRegistry::resolve_secrets(&cfg.secret_refs, secrets),
        timeout_ms: timeout.as_millis().clamp(100, 15_000) as u32,
        allow_ipv6: cfg.allow_ipv6,
    };
    let dgram = tokio::task::spawn_blocking(move || plugin.dial_udp(&dial_req))
        .await
        .map_err(|e| TransportError::Protocol(format!("plugin dial_udp join: {e}")))?
        .map_err(map_plugin_err)?;
    Ok(PluginAsyncUdpSocket::new(dgram))
}

/// Probes a `PluginNodeConfig` via its `probe_transport` hook.
pub async fn probe_plugin_transport(
    registry: Arc<PluginRegistry>,
    cfg: &PluginNodeConfig,
    secrets: &SecretBundle,
    timeout: Duration,
) -> Result<PluginProbeResponse, TransportError> {
    let Some(plugin) = registry.get(&cfg.plugin_id) else {
        return Err(TransportError::InvalidConfig(format!(
            "plugin '{}' is not loaded or disabled",
            cfg.plugin_id
        )));
    };
    let req = PluginProbeRequest {
        config_json: cfg.config_json.clone(),
        secrets: PluginRegistry::resolve_secrets(&cfg.secret_refs, secrets),
        timeout_ms: timeout.as_millis().clamp(100, 15_000) as u32,
        allow_ipv6: cfg.allow_ipv6,
    };
    tokio::task::spawn_blocking(move || plugin.probe_transport(&req))
        .await
        .map_err(|e| TransportError::Protocol(format!("plugin probe join: {e}")))?
        .map_err(map_plugin_err)
}
