//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_engine::BootfiSessionHandle;
use bootfi_model::{DiagnosticSnapshot, FailureClass, NodeServiceCheck, SessionId};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::runtime::Runtime;

pub(super) static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static REGISTRY: OnceLock<Mutex<HashMap<SessionId, Arc<RunningSession>>>> =
    OnceLock::new();
pub(super) static ACTIVE_DIAG_CANCEL: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

pub(super) fn registry() -> &'static Mutex<HashMap<SessionId, Arc<RunningSession>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn diag_cancel_slot() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    ACTIVE_DIAG_CANCEL.get_or_init(|| Mutex::new(None))
}

pub(super) fn pending_diag_cancel() -> &'static Mutex<Option<std::time::Instant>> {
    static SLOT: std::sync::OnceLock<Mutex<Option<std::time::Instant>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

pub(super) fn clear_diag_cancel_if_same(flag: &Arc<AtomicBool>) {
    let mut slot = diag_cancel_slot().lock();
    if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, flag)) {
        *slot = None;
    }
}

pub(super) struct DiagCancelGuard(pub(crate) Arc<AtomicBool>);

impl Drop for DiagCancelGuard {
    fn drop(&mut self) {
        clear_diag_cancel_if_same(&self.0);
    }
}

pub(super) struct BoundedRuntime(Option<Runtime>);

impl BoundedRuntime {
    pub(super) fn new(rt: Runtime) -> Self {
        Self(Some(rt))
    }

    pub(super) fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        match &self.0 {
            Some(rt) => rt.block_on(fut),
            None => unreachable!("BoundedRuntime already shut down"),
        }
    }

    pub(super) fn shutdown_timeout(&mut self, timeout: Duration) {
        if let Some(rt) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(timeout);
            }
        }
    }
}

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        self.shutdown_timeout(Duration::from_secs(1));
    }
}

pub(super) struct RunningSession {
    pub(super) runtime: BoundedRuntime,
    pub(super) handle: BootfiSessionHandle,
    pub(super) last_snapshot: Mutex<Option<DiagnosticSnapshot>>,
}

#[cfg(unix)]
pub(super) struct OwnedRawFd(Option<i32>);

#[cfg(unix)]
impl OwnedRawFd {
    pub(super) fn new(fd: i32) -> Self {
        Self(Some(fd))
    }

    pub(super) fn take(&mut self) -> Option<i32> {
        self.0.take()
    }
}

#[cfg(unix)]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            if fd >= 0 {
                // SAFETY: closes a dup'd TUN FD if startup failed before UnixFdTun took ownership.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct StartSessionResponse {
    pub(super) ok: bool,
    pub(super) session_id: Option<SessionId>,
    pub(super) error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct UpdatePolicyResponse {
    pub(super) ok: bool,
    pub(super) policy_version: Option<u64>,
    pub(super) error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ProbeNodeResponse {
    pub(super) ok: bool,
    pub(super) rtt_ms: Option<u32>,
    pub(super) tcp: bool,
    pub(super) udp: bool,
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
    pub(super) encrypted: bool,
    pub(super) remote_dns: bool,
    pub(super) failure_class: Option<FailureClass>,
    pub(super) error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) service_checks: Vec<NodeServiceCheck>,
}

impl ProbeNodeResponse {
    pub(super) fn err(
        encrypted: bool,
        failure_class: Option<FailureClass>,
        msg: impl Into<String>,
    ) -> Self {
        Self {
            ok: false,
            rtt_ms: None,
            tcp: false,
            udp: false,
            ipv4: false,
            ipv6: false,
            encrypted,
            remote_dns: false,
            failure_class,
            error: Some(msg.into()),
            service_checks: Vec::new(),
        }
    }
}

pub(super) fn lookup_session(sid: SessionId) -> Result<Arc<RunningSession>, String> {
    registry()
        .lock()
        .get(&sid)
        .cloned()
        .ok_or_else(|| format!("Session {sid} not active"))
}
