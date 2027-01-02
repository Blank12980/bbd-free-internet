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

type ActiveDiagRun = (u64, Arc<AtomicBool>);

pub(super) static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static REGISTRY: OnceLock<Mutex<HashMap<SessionId, Arc<RunningSession>>>> =
    OnceLock::new();
pub(super) static ACTIVE_DIAG_RUN: OnceLock<Mutex<Option<ActiveDiagRun>>> = OnceLock::new();
pub(super) static NEXT_DIAG_RUN_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static DIAG_RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();

pub(super) fn registry() -> &'static Mutex<HashMap<SessionId, Arc<RunningSession>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn diag_runtime() -> Result<&'static Runtime, String> {
    let res = DIAG_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("bootfi-diag")
            .enable_all()
            .build()
            .map_err(|e| format!("Diagnostics runtime init failed: {e}"))
    });
    match res {
        Ok(rt) => Ok(rt),
        Err(msg) => Err(msg.clone()),
    }
}

pub(super) fn active_diag_run_slot() -> &'static Mutex<Option<(u64, Arc<AtomicBool>)>> {
    ACTIVE_DIAG_RUN.get_or_init(|| Mutex::new(None))
}

pub(super) fn register_diag_run(flag: Arc<AtomicBool>) -> u64 {
    let run_id = NEXT_DIAG_RUN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut slot = active_diag_run_slot().lock();
    if let Some((_, prev)) = slot.replace((run_id, flag)) {
        prev.store(true, std::sync::atomic::Ordering::Release);
    }
    run_id
}

pub(super) fn clear_diag_run_if_same(run_id: u64) {
    let mut slot = active_diag_run_slot().lock();
    if slot.as_ref().is_some_and(|(cur_id, _)| *cur_id == run_id) {
        *slot = None;
    }
}

pub(super) struct DiagCancelGuard(pub(crate) u64);

impl Drop for DiagCancelGuard {
    fn drop(&mut self) {
        clear_diag_run_if_same(self.0);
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
