use crate::net_bridge::PluginNetBridge;
use bootfi_plugin_api::{PluginError, PluginManifest, EXPORT_MEMORY};
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use socket2::Socket;
use std::collections::BTreeMap;
use std::io;
use std::net::{TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Instant;
use wasmi::{Caller, Extern, StoreLimits};

pub(super) const MAX_HOST_IO_BYTES: usize = 32_768;
pub(super) const MAX_HOST_UDP_BYTES: usize = 65_535;
pub(super) const MAX_HOST_RANDOM_BYTES: usize = 4_096;
pub(super) const MAX_HOST_SLEEP_MS: i32 = 2_000;

/// Tracks non-blocking Tokio host sockets opened by a WASM instance so the async bridge
/// can park on kernel epoll readiness instead of dedicating an OS thread or polling every 5 ms.
#[derive(Default)]
pub(crate) struct WasmHostReadiness {
    tcp: Mutex<Vec<Weak<tokio::net::TcpStream>>>,
    udp: Mutex<Vec<Weak<tokio::net::UdpSocket>>>,
    wants_read: AtomicBool,
    wants_write: AtomicBool,
    changed: tokio::sync::Notify,
}

impl WasmHostReadiness {
    pub(super) fn register_tcp(&self, s: &Arc<tokio::net::TcpStream>) {
        let mut guard = self.tcp.lock();
        guard.retain(|w| w.strong_count() > 0);
        guard.push(Arc::downgrade(s));
        self.changed.notify_waiters();
    }

    pub(super) fn register_udp(&self, s: &Arc<tokio::net::UdpSocket>) {
        let mut guard = self.udp.lock();
        guard.retain(|w| w.strong_count() > 0);
        guard.push(Arc::downgrade(s));
        self.changed.notify_waiters();
    }

    pub(super) fn mark_would_block_read(&self) {
        self.wants_read.store(true, Ordering::Release);
    }

    pub(super) fn mark_would_block_write(&self) {
        self.wants_write.store(true, Ordering::Release);
    }

    pub(crate) fn has_live_sockets(&self) -> bool {
        let tcp_live = self.tcp.lock().iter().any(|w| w.strong_count() > 0);
        let udp_live = self.udp.lock().iter().any(|w| w.strong_count() > 0);
        tcp_live || udp_live
    }

    pub(crate) async fn wait_io(&self, also_wait_write: bool) -> bool {
        let tcp_list: Vec<Arc<tokio::net::TcpStream>> = {
            let mut g = self.tcp.lock();
            g.retain(|w| w.strong_count() > 0);
            g.iter().filter_map(Weak::upgrade).collect()
        };
        let udp_list: Vec<Arc<tokio::net::UdpSocket>> = {
            let mut g = self.udp.lock();
            g.retain(|w| w.strong_count() > 0);
            g.iter().filter_map(Weak::upgrade).collect()
        };
        if tcp_list.is_empty() && udp_list.is_empty() {
            return false;
        }
        let check_read = self.wants_read.swap(false, Ordering::AcqRel) || !also_wait_write;
        let check_write = self.wants_write.swap(false, Ordering::AcqRel) || also_wait_write;
        let changed = self.changed.notified();
        tokio::pin!(changed);
        std::future::poll_fn(|cx: &mut Context<'_>| {
            if std::future::Future::poll(changed.as_mut(), cx).is_ready() {
                return Poll::Ready(true);
            }
            for s in &tcp_list {
                if check_read && s.poll_read_ready(cx).is_ready() {
                    return Poll::Ready(true);
                }
                if check_write && s.poll_write_ready(cx).is_ready() {
                    return Poll::Ready(true);
                }
            }
            for u in &udp_list {
                if check_read && u.poll_recv_ready(cx).is_ready() {
                    return Poll::Ready(true);
                }
                if check_write && u.poll_send_ready(cx).is_ready() {
                    return Poll::Ready(true);
                }
            }
            Poll::Pending
        })
        .await
    }
}

struct NonBlockingTcpShim<'a>(&'a tokio::net::TcpStream);

impl io::Read for NonBlockingTcpShim<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl io::Write for NonBlockingTcpShim<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) struct AsyncTlsHostStream {
    pub(super) conn: ClientConnection,
    pub(super) stream: Arc<tokio::net::TcpStream>,
}

pub(super) enum HostUdpSocket {
    Async(Arc<tokio::net::UdpSocket>),
    Sync(StdUdpSocket),
}

impl HostUdpSocket {
    pub(super) fn try_send(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Async(u) => u.try_send(data),
            Self::Sync(u) => u.send(data),
        }
    }

    pub(super) fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Async(u) => u.try_recv(buf),
            Self::Sync(u) => u.recv(buf),
        }
    }
}

pub(super) enum HostStream {
    TcpAsync(Arc<tokio::net::TcpStream>),
    TcpSync(StdTcpStream),
    TlsAsync(Box<AsyncTlsHostStream>),
    TlsSync(Box<StreamOwned<ClientConnection, StdTcpStream>>),
}

impl io::Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::TcpAsync(s) => s.try_read(buf),
            Self::TcpSync(s) => s.read(buf),
            Self::TlsAsync(tls) => {
                let mut shim = NonBlockingTcpShim(&tls.stream);
                let mut stream = rustls::Stream::new(&mut tls.conn, &mut shim);
                stream.read(buf)
            }
            Self::TlsSync(s) => s.read(buf),
        }
    }
}

impl io::Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::TcpAsync(s) => s.try_write(buf),
            Self::TcpSync(s) => s.write(buf),
            Self::TlsAsync(tls) => {
                let mut shim = NonBlockingTcpShim(&tls.stream);
                let mut stream = rustls::Stream::new(&mut tls.conn, &mut shim);
                stream.write(buf)
            }
            Self::TlsSync(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::TcpAsync(_) => Ok(()),
            Self::TcpSync(s) => s.flush(),
            Self::TlsAsync(tls) => {
                let mut shim = NonBlockingTcpShim(&tls.stream);
                let mut stream = rustls::Stream::new(&mut tls.conn, &mut shim);
                stream.flush()
            }
            Self::TlsSync(s) => s.flush(),
        }
    }
}

pub(super) struct WasmHostState {
    pub(super) limits: StoreLimits,
    pub(super) manifest: Arc<PluginManifest>,
    pub(super) net_bridge: Arc<dyn PluginNetBridge>,
    pub(super) tls_client_config: Arc<OnceLock<Result<Arc<ClientConfig>, String>>>,
    pub(super) kv: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub(super) rt_handle: Option<tokio::runtime::Handle>,
    pub(super) readiness: Arc<WasmHostReadiness>,
    pub(super) tcp_sockets: BTreeMap<i32, HostStream>,
    pub(super) udp_sockets: BTreeMap<i32, HostUdpSocket>,
    pub(super) next_handle: i32,
    pub(super) deadline: Instant,
    pub(super) fuel_per_call: u64,
    pub(super) rng: SystemRandom,
}

impl WasmHostState {
    pub(super) fn get_or_build_tls_config(&self) -> Result<Arc<ClientConfig>, PluginError> {
        let res = self.tls_client_config.get_or_init(|| {
            build_tls_client_config(self.net_bridge.extra_roots_pem()).map_err(|e| e.to_string())
        });
        match res {
            Ok(cfg) => Ok(Arc::clone(cfg)),
            Err(msg) => Err(PluginError::Config(msg.clone())),
        }
    }

    pub(super) fn active_socket_count(&self) -> usize {
        self.tcp_sockets.len() + self.udp_sockets.len()
    }

    pub(super) fn max_sockets(&self) -> usize {
        usize::from(self.manifest.limits.clamped().max_concurrent_sockets)
    }

    pub(super) fn alloc_handle(&mut self) -> i32 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1).max(1);
        h
    }
}

pub(super) fn protect_std_socket(_sock: &Socket, bridge: &dyn PluginNetBridge) -> io::Result<()> {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsRawFd;
        _sock.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd = -1;
    bridge.protect_fd(fd)
}

pub(super) fn charge_fuel_and_deadline(caller: &mut Caller<'_, WasmHostState>, cost: u64) -> bool {
    if Instant::now() >= caller.data().deadline {
        return false;
    }
    let Ok(rem) = caller.get_fuel() else {
        return false;
    };
    if rem < cost {
        let _ = caller.set_fuel(0);
        return false;
    }
    caller.set_fuel(rem - cost).is_ok()
}

pub(super) fn read_guest_bytes(
    caller: &Caller<'_, WasmHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 || (len as usize) > max_len {
        return None;
    }
    let n = len as usize;
    if n == 0 {
        return Some(Vec::new());
    }
    let Some(Extern::Memory(mem)) = caller.get_export(EXPORT_MEMORY) else {
        return None;
    };
    let offset = usize::try_from(ptr).ok()?;
    let end = offset.checked_add(n)?;
    if end > mem.data_size(caller) {
        return None;
    }
    let mut buf = vec![0u8; n];
    mem.read(caller, offset, &mut buf).ok()?;
    Some(buf)
}

pub(super) fn read_guest_utf8(
    caller: &Caller<'_, WasmHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<String> {
    let bytes = read_guest_bytes(caller, ptr, len, max_len)?;
    String::from_utf8(bytes).ok()
}

pub(super) fn write_guest_bytes(
    caller: &mut Caller<'_, WasmHostState>,
    ptr: i32,
    cap: i32,
    data: &[u8],
) -> Option<i32> {
    if ptr < 0 || cap < 0 || data.len() > (cap as usize) {
        return None;
    }
    let Some(Extern::Memory(mem)) = caller.get_export(EXPORT_MEMORY) else {
        return None;
    };
    let offset = usize::try_from(ptr).ok()?;
    let end = offset.checked_add(data.len())?;
    if end > mem.data_size(&*caller) {
        return None;
    }
    mem.write(caller, offset, data).ok()?;
    i32::try_from(data.len()).ok()
}

pub(super) fn build_tls_client_config(
    extra_roots_pem: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, PluginError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for pem in extra_roots_pem {
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem).flatten() {
            let _ = roots.add(cert);
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| PluginError::Config(format!("TLS protocol version setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}
