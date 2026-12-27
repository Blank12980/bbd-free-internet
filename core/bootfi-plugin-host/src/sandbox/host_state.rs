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
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use wasmi::{Caller, Extern, StoreLimits};

pub(super) const MAX_HOST_IO_BYTES: usize = 32_768;
pub(super) const MAX_HOST_UDP_BYTES: usize = 65_535;
pub(super) const MAX_HOST_RANDOM_BYTES: usize = 4_096;
pub(super) const MAX_HOST_SLEEP_MS: i32 = 2_000;
pub(super) const HOST_SOCKET_POLL_READ_TIMEOUT: Duration = Duration::from_millis(80);

pub(super) enum HostStream {
    Tcp(StdTcpStream),
    Tls(Box<StreamOwned<ClientConnection, StdTcpStream>>),
}

impl HostStream {
    pub(super) fn set_read_timeout(&mut self, dur: Option<Duration>) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_read_timeout(dur);
            }
            Self::Tls(s) => {
                let _ = s.sock.set_read_timeout(dur);
            }
        }
    }

    pub(super) fn set_write_timeout(&mut self, dur: Option<Duration>) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_write_timeout(dur);
            }
            Self::Tls(s) => {
                let _ = s.sock.set_write_timeout(dur);
            }
        }
    }
}

impl io::Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl io::Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

pub(super) struct WasmHostState {
    pub(super) limits: StoreLimits,
    pub(super) manifest: Arc<PluginManifest>,
    pub(super) net_bridge: Arc<dyn PluginNetBridge>,
    pub(super) tls_client_config: Arc<OnceLock<Result<Arc<ClientConfig>, String>>>,
    pub(super) kv: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub(super) tcp_sockets: BTreeMap<i32, HostStream>,
    pub(super) udp_sockets: BTreeMap<i32, StdUdpSocket>,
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
