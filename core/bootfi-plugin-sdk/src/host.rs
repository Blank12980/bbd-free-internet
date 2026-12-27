use bootfi_plugin_api::{PluginError, RC_CAPABILITY_DENIED, RC_WOULD_BLOCK};

/// Safe RAII wrapper around a host-managed protected TCP or TLS socket handle.
#[derive(Debug)]
pub struct HostStreamSocket {
    handle: i32,
}

impl HostStreamSocket {
    pub fn handle(&self) -> i32 {
        self.handle
    }

    pub fn upgrade_tls(self, sni: &str, timeout_ms: u32) -> Result<Self, PluginError> {
        let raw_handle = self.handle;
        // Prevent Drop from closing before upgrade transfers/replaces handle.
        let this = std::mem::ManuallyDrop::new(self);
        let res = Host::tls_connect(raw_handle, sni, timeout_ms);
        match res {
            Ok(tls_handle) => {
                if tls_handle != raw_handle {
                    Host::tcp_close(raw_handle);
                }
                Ok(Self { handle: tls_handle })
            }
            Err(e) => {
                drop(std::mem::ManuallyDrop::into_inner(this));
                Err(e)
            }
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, PluginError> {
        Host::tcp_write(self.handle, data)
    }

    pub fn write_all(&self, mut data: &[u8]) -> Result<(), PluginError> {
        while !data.is_empty() {
            let n = self.write(data)?;
            if n == 0 {
                return Err(PluginError::Io("host tcp write returned 0".to_string()));
            }
            data = &data[n..];
        }
        Ok(())
    }

    pub fn read(&self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        Host::tcp_read(self.handle, max_len)
    }
}

impl Drop for HostStreamSocket {
    fn drop(&mut self) {
        if self.handle >= 0 {
            Host::tcp_close(self.handle);
            self.handle = -1;
        }
    }
}

/// Safe RAII wrapper around a host-managed protected UDP socket handle.
#[derive(Debug)]
pub struct HostUdpSocket {
    handle: i32,
}

impl HostUdpSocket {
    pub fn handle(&self) -> i32 {
        self.handle
    }

    pub fn send(&self, data: &[u8]) -> Result<usize, PluginError> {
        Host::udp_send(self.handle, data)
    }

    pub fn recv(&self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        Host::udp_recv(self.handle, max_len)
    }
}

impl Drop for HostUdpSocket {
    fn drop(&mut self) {
        if self.handle >= 0 {
            Host::udp_close(self.handle);
            self.handle = -1;
        }
    }
}

/// Safe facade over BootFI host capabilities.
///
/// On `wasm32-unknown-unknown`, calls `bootfi_host.*` WASM imports directly.
/// On native targets, delegates to the thread-local host service installed via
/// [`with_native_host`] (or a minimal in-memory stub during unit tests).
pub struct Host;

#[cfg(target_arch = "wasm32")]
mod imp {
    use super::*;
    use bootfi_plugin_api::{unpack_ptr_len, RC_OK};

    #[link(wasm_import_module = "bootfi_host")]
    extern "C" {
        fn host_log(level: i32, ptr: i32, len: i32) -> i32;
        fn host_now_ms() -> i64;
        fn host_sleep_ms(ms: i32) -> i32;
        fn host_random_bytes(ptr: i32, len: i32) -> i32;
        fn host_kv_get(key_ptr: i32, key_len: i32, out_ptr: i32, out_cap: i32) -> i32;
        fn host_kv_set(key_ptr: i32, key_len: i32, val_ptr: i32, val_len: i32) -> i32;
        fn host_kv_del(key_ptr: i32, key_len: i32) -> i32;
        fn host_dns_resolve(
            host_ptr: i32,
            host_len: i32,
            allow_ipv6: i32,
            out_ptr: i32,
            out_cap: i32,
        ) -> i32;
        fn host_net_tcp_connect(host_ptr: i32, host_len: i32, port: i32, timeout_ms: i32) -> i32;
        fn host_net_tls_connect(handle: i32, sni_ptr: i32, sni_len: i32, timeout_ms: i32) -> i32;
        fn host_net_tcp_read(handle: i32, out_ptr: i32, out_cap: i32) -> i32;
        fn host_net_tcp_write(handle: i32, ptr: i32, len: i32) -> i32;
        fn host_net_tcp_close(handle: i32) -> i32;
        fn host_net_udp_open(host_ptr: i32, host_len: i32, port: i32) -> i32;
        fn host_net_udp_send(handle: i32, ptr: i32, len: i32) -> i32;
        fn host_net_udp_recv(handle: i32, out_ptr: i32, out_cap: i32) -> i32;
        fn host_net_udp_close(handle: i32) -> i32;
    }

    fn map_rc(rc: i32, ctx: &str) -> PluginError {
        if rc == RC_WOULD_BLOCK {
            PluginError::WouldBlock
        } else if rc == RC_CAPABILITY_DENIED {
            PluginError::CapabilityDenied(ctx.to_string())
        } else if rc == bootfi_plugin_api::RC_UNSUPPORTED {
            PluginError::Unsupported(ctx.to_string())
        } else {
            PluginError::Io(format!("{ctx} failed with code {rc}"))
        }
    }

    pub fn log(level: i32, msg: &str) {
        let bytes = msg.as_bytes();
        // SAFETY: linear memory pointer and length remain valid for the duration of the hostcall.
        let _ = unsafe { host_log(level, bytes.as_ptr() as i32, bytes.len() as i32) };
    }

    pub fn now_ms() -> u64 {
        // SAFETY: no pointers exchanged.
        let v = unsafe { host_now_ms() };
        v.max(0) as u64
    }

    pub fn sleep_ms(ms: u32) -> Result<(), PluginError> {
        // SAFETY: no pointers exchanged.
        let rc = unsafe { host_sleep_ms(ms.min(2000) as i32) };
        if rc == RC_OK {
            Ok(())
        } else {
            Err(map_rc(rc, "sleep_ms"))
        }
    }

    pub fn random_bytes(len: usize) -> Result<Vec<u8>, PluginError> {
        let capped = len.min(4096);
        let mut buf = vec![0u8; capped];
        // SAFETY: mutable buffer of `capped` bytes is owned exclusively during the call.
        let rc = unsafe { host_random_bytes(buf.as_mut_ptr() as i32, capped as i32) };
        if rc < 0 {
            return Err(map_rc(rc, "random_bytes"));
        }
        buf.truncate(rc as usize);
        Ok(buf)
    }

    pub fn kv_get(key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        let k = key.as_bytes();
        let mut buf = vec![0u8; 65_536];
        // SAFETY: key and output buffers are valid for the call duration.
        let rc = unsafe {
            host_kv_get(
                k.as_ptr() as i32,
                k.len() as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        if rc == bootfi_plugin_api::RC_PASSTHROUGH {
            return Ok(None);
        }
        if rc < 0 {
            return Err(map_rc(rc, "kv_get"));
        }
        buf.truncate(rc as usize);
        Ok(Some(buf))
    }

    pub fn kv_set(key: &str, value: &[u8]) -> Result<(), PluginError> {
        let k = key.as_bytes();
        // SAFETY: key and value slices are valid for the call duration.
        let rc = unsafe {
            host_kv_set(
                k.as_ptr() as i32,
                k.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
            )
        };
        if rc < 0 {
            Err(map_rc(rc, "kv_set"))
        } else {
            Ok(())
        }
    }

    pub fn kv_del(key: &str) -> Result<(), PluginError> {
        let k = key.as_bytes();
        // SAFETY: key slice is valid for the call duration.
        let rc = unsafe { host_kv_del(k.as_ptr() as i32, k.len() as i32) };
        if rc < 0 {
            Err(map_rc(rc, "kv_del"))
        } else {
            Ok(())
        }
    }

    pub fn dns_resolve(host: &str, allow_ipv6: bool) -> Result<Vec<String>, PluginError> {
        let h = host.as_bytes();
        let mut buf = vec![0u8; 4096];
        // SAFETY: host and out buffers are valid for the call duration.
        let rc = unsafe {
            host_dns_resolve(
                h.as_ptr() as i32,
                h.len() as i32,
                i32::from(allow_ipv6),
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        if rc < 0 {
            return Err(map_rc(rc, "dns_resolve"));
        }
        buf.truncate(rc as usize);
        serde_json::from_slice(&buf)
            .map_err(|e| PluginError::Protocol(format!("decode dns_resolve output: {e}")))
    }

    pub fn tcp_connect(host: &str, port: u16, timeout_ms: u32) -> Result<i32, PluginError> {
        let h = host.as_bytes();
        // SAFETY: host slice is valid for the call duration.
        let rc = unsafe {
            host_net_tcp_connect(
                h.as_ptr() as i32,
                h.len() as i32,
                i32::from(port),
                timeout_ms.min(15_000) as i32,
            )
        };
        if rc < 0 {
            Err(map_rc(rc, "tcp_connect"))
        } else {
            Ok(rc)
        }
    }

    pub fn tls_connect(handle: i32, sni: &str, timeout_ms: u32) -> Result<i32, PluginError> {
        let s = sni.as_bytes();
        // SAFETY: sni slice is valid for the call duration.
        let rc = unsafe {
            host_net_tls_connect(
                handle,
                s.as_ptr() as i32,
                s.len() as i32,
                timeout_ms.min(15_000) as i32,
            )
        };
        if rc < 0 {
            Err(map_rc(rc, "tls_connect"))
        } else {
            Ok(rc)
        }
    }

    pub fn tcp_read(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let cap = max_len.clamp(1, 32_768);
        let mut buf = vec![0u8; cap];
        // SAFETY: output buffer is valid for the call duration.
        let rc = unsafe { host_net_tcp_read(handle, buf.as_mut_ptr() as i32, cap as i32) };
        if rc < 0 {
            return Err(map_rc(rc, "tcp_read"));
        }
        buf.truncate(rc as usize);
        Ok(buf)
    }

    pub fn tcp_write(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        // SAFETY: slice is valid for the call duration.
        let rc = unsafe { host_net_tcp_write(handle, data.as_ptr() as i32, data.len() as i32) };
        if rc < 0 {
            Err(map_rc(rc, "tcp_write"))
        } else {
            Ok(rc as usize)
        }
    }

    pub fn tcp_close(handle: i32) {
        // SAFETY: integer handle only.
        let _ = unsafe { host_net_tcp_close(handle) };
    }

    pub fn udp_open(host: &str, port: u16) -> Result<i32, PluginError> {
        let h = host.as_bytes();
        // SAFETY: host slice is valid for the call duration.
        let rc = unsafe { host_net_udp_open(h.as_ptr() as i32, h.len() as i32, i32::from(port)) };
        if rc < 0 {
            Err(map_rc(rc, "udp_open"))
        } else {
            Ok(rc)
        }
    }

    pub fn udp_send(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        // SAFETY: slice is valid for the call duration.
        let rc = unsafe { host_net_udp_send(handle, data.as_ptr() as i32, data.len() as i32) };
        if rc < 0 {
            Err(map_rc(rc, "udp_send"))
        } else {
            Ok(rc as usize)
        }
    }

    pub fn udp_recv(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let cap = max_len.clamp(1, 65_535);
        let mut buf = vec![0u8; cap];
        // SAFETY: output buffer is valid for the call duration.
        let rc = unsafe { host_net_udp_recv(handle, buf.as_mut_ptr() as i32, cap as i32) };
        if rc < 0 {
            return Err(map_rc(rc, "udp_recv"));
        }
        buf.truncate(rc as usize);
        Ok(buf)
    }

    pub fn udp_close(handle: i32) {
        // SAFETY: integer handle only.
        let _ = unsafe { host_net_udp_close(handle) };
    }

    // Re-export check to keep import used cleanly.
    #[allow(dead_code)]
    fn _check_unpack(v: i64) -> Result<(u32, u32), i32> {
        unpack_ptr_len(v)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use super::*;
    use bootfi_plugin_api::PluginHostServices;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    const MAX_KV_KEY_BYTES: usize = 256;
    const MAX_KV_VALUE_BYTES: usize = 65_536;
    const MAX_KV_KEYS: usize = 128;
    const MAX_KV_TOTAL_BYTES: usize = 256 * 1024;

    #[derive(Default)]
    struct DefaultNativeHostStub {
        kv: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl PluginHostServices for DefaultNativeHostStub {
        fn now_ms(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        }

        fn sleep_ms(&self, ms: u32) -> Result<(), PluginError> {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(ms.min(2000))));
            Ok(())
        }

        fn random_bytes(&self, len: usize) -> Result<Vec<u8>, PluginError> {
            use rand::RngCore;
            let capped = len.min(4096);
            let mut out = vec![0u8; capped];
            rand::rngs::OsRng
                .try_fill_bytes(&mut out)
                .map_err(|e| PluginError::Io(format!("os csprng failed: {e}")))?;
            Ok(out)
        }

        fn kv_get(&self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
            Ok(self
                .kv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(key)
                .cloned())
        }

        fn kv_set(&self, key: &str, value: &[u8]) -> Result<(), PluginError> {
            if key.is_empty() || key.len() > MAX_KV_KEY_BYTES {
                return Err(PluginError::ResourceLimit(format!(
                    "kv key length must be 1..={MAX_KV_KEY_BYTES}"
                )));
            }
            if value.len() > MAX_KV_VALUE_BYTES {
                return Err(PluginError::ResourceLimit(format!(
                    "kv value length exceeds {MAX_KV_VALUE_BYTES}"
                )));
            }
            let mut map = self.kv.lock().unwrap_or_else(|e| e.into_inner());
            let is_new = !map.contains_key(key);
            if is_new && map.len() >= MAX_KV_KEYS {
                return Err(PluginError::ResourceLimit(format!(
                    "kv key count limit ({MAX_KV_KEYS}) exceeded"
                )));
            }
            let existing_bytes: usize = map
                .iter()
                .filter(|(k, _)| k.as_str() != key)
                .map(|(k, v)| k.len() + v.len())
                .sum();
            if existing_bytes
                .saturating_add(key.len())
                .saturating_add(value.len())
                > MAX_KV_TOTAL_BYTES
            {
                return Err(PluginError::ResourceLimit(format!(
                    "kv total storage limit ({MAX_KV_TOTAL_BYTES} bytes) exceeded"
                )));
            }
            map.insert(key.to_string(), value.to_vec());
            Ok(())
        }

        fn kv_del(&self, key: &str) -> Result<(), PluginError> {
            self.kv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(key);
            Ok(())
        }
    }

    thread_local! {
        static ACTIVE_HOST: RefCell<Option<Arc<dyn PluginHostServices>>> = const { RefCell::new(None) };
    }

    fn default_stub() -> Arc<dyn PluginHostServices> {
        static STUB: std::sync::OnceLock<Arc<dyn PluginHostServices>> = std::sync::OnceLock::new();
        Arc::clone(STUB.get_or_init(|| {
            Arc::new(DefaultNativeHostStub::default()) as Arc<dyn PluginHostServices>
        }))
    }

    fn current_host() -> Arc<dyn PluginHostServices> {
        ACTIVE_HOST.with(|slot| slot.borrow().clone().unwrap_or_else(default_stub))
    }

    pub fn with_host<R>(host: Arc<dyn PluginHostServices>, f: impl FnOnce() -> R) -> R {
        let prev = ACTIVE_HOST.with(|slot| slot.borrow_mut().replace(host));
        let guard = RestoreHostGuard { prev };
        let res = f();
        drop(guard);
        res
    }

    struct RestoreHostGuard {
        prev: Option<Arc<dyn PluginHostServices>>,
    }

    impl Drop for RestoreHostGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            ACTIVE_HOST.with(|slot| {
                *slot.borrow_mut() = prev;
            });
        }
    }

    pub fn log(level: i32, msg: &str) {
        current_host().log(level, msg);
    }

    pub fn now_ms() -> u64 {
        current_host().now_ms()
    }

    pub fn sleep_ms(ms: u32) -> Result<(), PluginError> {
        current_host().sleep_ms(ms)
    }

    pub fn random_bytes(len: usize) -> Result<Vec<u8>, PluginError> {
        current_host().random_bytes(len)
    }

    pub fn kv_get(key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        current_host().kv_get(key)
    }

    pub fn kv_set(key: &str, value: &[u8]) -> Result<(), PluginError> {
        current_host().kv_set(key, value)
    }

    pub fn kv_del(key: &str) -> Result<(), PluginError> {
        current_host().kv_del(key)
    }

    pub fn dns_resolve(host: &str, allow_ipv6: bool) -> Result<Vec<String>, PluginError> {
        current_host().dns_resolve(host, allow_ipv6)
    }

    pub fn tcp_connect(host: &str, port: u16, timeout_ms: u32) -> Result<i32, PluginError> {
        current_host().tcp_connect(host, port, timeout_ms)
    }

    pub fn tls_connect(handle: i32, sni: &str, timeout_ms: u32) -> Result<i32, PluginError> {
        current_host().tls_connect(handle, sni, timeout_ms)
    }

    pub fn tcp_read(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        current_host().tcp_read(handle, max_len)
    }

    pub fn tcp_write(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        current_host().tcp_write(handle, data)
    }

    pub fn tcp_close(handle: i32) {
        current_host().tcp_close(handle);
    }

    pub fn udp_open(host: &str, port: u16) -> Result<i32, PluginError> {
        current_host().udp_open(host, port)
    }

    pub fn udp_send(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        current_host().udp_send(handle, data)
    }

    pub fn udp_recv(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        current_host().udp_recv(handle, max_len)
    }

    pub fn udp_close(handle: i32) {
        current_host().udp_close(handle);
    }

    // Keep unused constants referenced cleanly.
    #[allow(dead_code)]
    const _KEEP_RCS: (i32, i32) = (RC_CAPABILITY_DENIED, RC_WOULD_BLOCK);
}

/// Runs `f` with `host` installed as the thread-local host service for native plugins and tests.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_native_host<R>(
    host: std::sync::Arc<dyn bootfi_plugin_api::PluginHostServices>,
    f: impl FnOnce() -> R,
) -> R {
    imp::with_host(host, f)
}

impl Host {
    pub fn log(level: i32, msg: &str) {
        imp::log(level, msg);
    }

    pub fn now_ms() -> u64 {
        imp::now_ms()
    }

    pub fn sleep_ms(ms: u32) -> Result<(), PluginError> {
        imp::sleep_ms(ms)
    }

    pub fn random_bytes(len: usize) -> Result<Vec<u8>, PluginError> {
        imp::random_bytes(len)
    }

    pub fn kv_get(key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        imp::kv_get(key)
    }

    pub fn kv_set(key: &str, value: &[u8]) -> Result<(), PluginError> {
        imp::kv_set(key, value)
    }

    pub fn kv_del(key: &str) -> Result<(), PluginError> {
        imp::kv_del(key)
    }

    pub fn dns_resolve(host: &str, allow_ipv6: bool) -> Result<Vec<String>, PluginError> {
        imp::dns_resolve(host, allow_ipv6)
    }

    pub fn tcp_connect(
        host: &str,
        port: u16,
        timeout_ms: u32,
    ) -> Result<HostStreamSocket, PluginError> {
        let handle = imp::tcp_connect(host, port, timeout_ms)?;
        Ok(HostStreamSocket { handle })
    }

    pub fn tls_connect(handle: i32, sni: &str, timeout_ms: u32) -> Result<i32, PluginError> {
        imp::tls_connect(handle, sni, timeout_ms)
    }

    pub fn tcp_read(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        imp::tcp_read(handle, max_len)
    }

    pub fn tcp_write(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        imp::tcp_write(handle, data)
    }

    pub fn tcp_close(handle: i32) {
        imp::tcp_close(handle);
    }

    pub fn udp_open(host: &str, port: u16) -> Result<HostUdpSocket, PluginError> {
        let handle = imp::udp_open(host, port)?;
        Ok(HostUdpSocket { handle })
    }

    pub fn udp_send(handle: i32, data: &[u8]) -> Result<usize, PluginError> {
        imp::udp_send(handle, data)
    }

    pub fn udp_recv(handle: i32, max_len: usize) -> Result<Vec<u8>, PluginError> {
        imp::udp_recv(handle, max_len)
    }

    pub fn udp_close(handle: i32) {
        imp::udp_close(handle);
    }
}
