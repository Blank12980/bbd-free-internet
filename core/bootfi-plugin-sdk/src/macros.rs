use crate::guest::GuestPlugin;
use bootfi_plugin_api::{
    pack_ptr_len, PacketAction, PacketMeta, PluginAutoTuneRequest, PluginDiagRequest,
    PluginDnsFilterRequest, PluginDnsResolveRequest, PluginError, PluginEventNotice,
    PluginInitPayload, PluginPolicyRequest, PluginProbeRequest, PluginStrategyRequest,
    PluginSubscriptionParseRequest, StreamMeta, TransportDialRequest, OP_AUTOTUNE_ADVISE,
    OP_DIAGNOSTIC_PROBE, OP_DNS_FILTER_RESPONSE, OP_DNS_RESOLVE, OP_EVENT_OBSERVE,
    OP_POLICY_EVALUATE, OP_STRATEGY_RECOMMEND, OP_SUBSCRIPTION_PARSE, OP_TRANSPORT_PROBE, RC_DROP,
    RC_ERR, RC_PASSTHROUGH, RC_UNSUPPORTED,
};

/// Dispatches an ABI v1 `bf_invoke` opcode to a [`GuestPlugin`], returning serialized JSON bytes.
pub fn dispatch_invoke<T: GuestPlugin>(
    plugin: &mut T,
    op: i32,
    req_bytes: &[u8],
) -> Result<Vec<u8>, i32> {
    fn decode<D: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<D, i32> {
        serde_json::from_slice(bytes).map_err(|_| RC_ERR)
    }
    fn encode<S: serde::Serialize>(val: &S) -> Result<Vec<u8>, i32> {
        serde_json::to_vec(val).map_err(|_| RC_ERR)
    }

    match op {
        OP_TRANSPORT_PROBE => {
            let req: PluginProbeRequest = decode(req_bytes)?;
            let resp = plugin.probe_transport(&req).map_err(|e| match e {
                PluginError::Unsupported(_) => RC_UNSUPPORTED,
                _ => RC_ERR,
            })?;
            encode(&resp)
        }
        OP_STRATEGY_RECOMMEND => {
            let req: PluginStrategyRequest = decode(req_bytes)?;
            let resp = plugin.recommend_strategy(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_POLICY_EVALUATE => {
            let req: PluginPolicyRequest = decode(req_bytes)?;
            let resp = plugin.evaluate_policy(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_DNS_RESOLVE => {
            let req: PluginDnsResolveRequest = decode(req_bytes)?;
            let resp = plugin.resolve_dns(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_DNS_FILTER_RESPONSE => {
            let req: PluginDnsFilterRequest = decode(req_bytes)?;
            let resp = plugin.filter_dns_response(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_DIAGNOSTIC_PROBE => {
            let req: PluginDiagRequest = decode(req_bytes)?;
            let resp = plugin.run_diagnostic(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_AUTOTUNE_ADVISE => {
            let req: PluginAutoTuneRequest = decode(req_bytes)?;
            let resp = plugin.advise_autotune(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_SUBSCRIPTION_PARSE => {
            let req: PluginSubscriptionParseRequest = decode(req_bytes)?;
            let resp = plugin.parse_subscription(&req).map_err(|_| RC_ERR)?;
            encode(&resp)
        }
        OP_EVENT_OBSERVE => {
            let ev: PluginEventNotice = decode(req_bytes)?;
            plugin.observe_event(&ev);
            Ok(b"{}".to_vec())
        }
        _ => Err(RC_UNSUPPORTED),
    }
}

/// Allocates a buffer of `len` bytes inside guest linear memory and leaks its pointer to the host.
/// The host MUST later free it via `bf_dealloc(ptr, len)`.
#[doc(hidden)]
pub fn abi_alloc(len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    let boxed: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    let ptr = Box::into_raw(boxed) as *mut u8;
    ptr as usize as i32
}

/// Frees a buffer previously allocated by [`abi_alloc`].
///
/// # Safety
/// `ptr` and `len` must match an earlier call to `abi_alloc(len)` that has not been freed yet.
#[doc(hidden)]
pub unsafe fn abi_dealloc(ptr: i32, len: usize) {
    if ptr == 0 || len == 0 {
        return;
    }
    let slice = std::ptr::slice_from_raw_parts_mut(ptr as usize as *mut u8, len);
    drop(Box::from_raw(slice));
}

/// Transfers ownership of `bytes` into an ABI-packed `(ptr, len)` result that the host must free
/// with `bf_dealloc(ptr, len)`.
#[doc(hidden)]
pub fn leak_bytes_packed(bytes: Vec<u8>) -> i64 {
    if bytes.is_empty() {
        return pack_ptr_len(0, 0);
    }
    // `Box<[u8]>` guarantees an exact `Layout::array::<u8>(len)` allocation matching `abi_dealloc`.
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len() as u32;
    let ptr = (Box::into_raw(boxed) as *mut u8) as u32;
    pack_ptr_len(ptr, len)
}

/// Copies a slice from guest linear memory without taking ownership.
///
/// # Safety
/// Host must pass a valid readable region `(ptr, len)`.
#[doc(hidden)]
pub unsafe fn borrow_guest_bytes<'a>(ptr: i32, len: i32) -> &'a [u8] {
    if ptr == 0 || len <= 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr as usize as *const u8, len as usize)
    }
}

#[doc(hidden)]
pub fn handle_manifest<T: GuestPlugin>(plugin: &T) -> i64 {
    match serde_json::to_vec(&plugin.manifest()) {
        Ok(bytes) => leak_bytes_packed(bytes),
        Err(_) => i64::from(RC_ERR),
    }
}

#[doc(hidden)]
pub fn handle_init<T: GuestPlugin>(plugin: &mut T, raw: &[u8]) -> i32 {
    let Ok(payload) = serde_json::from_slice::<PluginInitPayload>(raw) else {
        return RC_ERR;
    };
    match plugin.init(&payload) {
        Ok(()) => 0,
        Err(_) => RC_ERR,
    }
}

#[doc(hidden)]
pub fn handle_stream_open<T: GuestPlugin>(plugin: &mut T, raw: &[u8]) -> i32 {
    let Ok(meta) = serde_json::from_slice::<StreamMeta>(raw) else {
        return RC_ERR;
    };
    match plugin.open_stream(&meta) {
        Ok(h) => i32::try_from(h).unwrap_or(RC_ERR),
        Err(PluginError::Unsupported(_)) => RC_UNSUPPORTED,
        Err(_) => RC_ERR,
    }
}

#[doc(hidden)]
pub fn handle_packet<T: GuestPlugin>(
    plugin: &mut T,
    outbound: bool,
    meta_raw: &[u8],
    pkt_raw: &[u8],
) -> i64 {
    let Ok(meta) = serde_json::from_slice::<PacketMeta>(meta_raw) else {
        return i64::from(RC_ERR);
    };
    let res = if outbound {
        plugin.filter_packet_outbound(&meta, pkt_raw)
    } else {
        plugin.filter_packet_inbound(&meta, pkt_raw)
    };
    match res {
        Ok(PacketAction::PassThrough) => i64::from(RC_PASSTHROUGH),
        Ok(PacketAction::Drop) => i64::from(RC_DROP),
        Ok(PacketAction::Modified(bytes)) => leak_bytes_packed(bytes),
        Err(_) => i64::from(RC_ERR),
    }
}

#[doc(hidden)]
pub fn handle_transport_dial<T: GuestPlugin>(plugin: &mut T, raw: &[u8]) -> i32 {
    let Ok(req) = serde_json::from_slice::<TransportDialRequest>(raw) else {
        return RC_ERR;
    };
    match plugin.transport_dial(&req) {
        Ok(h) => i32::try_from(h).unwrap_or(RC_ERR),
        Err(PluginError::Unsupported(_)) => RC_UNSUPPORTED,
        Err(_) => RC_ERR,
    }
}

/// Generates all WebAssembly ABI v1 C exports for a [`GuestPlugin`] type on `wasm32`.
///
/// On non-`wasm32` targets this macro is a safe no-op (use [`crate::NativePluginAdapter`]
/// to register the plugin natively in Rust).
#[macro_export]
macro_rules! export_bootfi_plugin {
    ($plugin_ty:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod __bootfi_plugin_wasm_exports {
            use super::*;
            use std::sync::{Mutex, OnceLock};

            fn __bf_plugin() -> &'static Mutex<$plugin_ty> {
                static INSTANCE: OnceLock<Mutex<$plugin_ty>> = OnceLock::new();
                INSTANCE.get_or_init(|| Mutex::new(<$plugin_ty as Default>::default()))
            }

            #[no_mangle]
            pub extern "C" fn bf_abi_version() -> i32 {
                $crate::api::PLUGIN_ABI_VERSION as i32
            }

            #[no_mangle]
            pub extern "C" fn bf_alloc(len: i32) -> i32 {
                if len <= 0 {
                    0
                } else {
                    $crate::macros::abi_alloc(len as usize)
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_dealloc(ptr: i32, len: i32) {
                if ptr != 0 && len > 0 {
                    // SAFETY: host frees exact buffers allocated via `bf_alloc` or `leak_bytes_packed`.
                    unsafe {
                        $crate::macros::abi_dealloc(ptr, len as usize);
                    }
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_manifest() -> i64 {
                let guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                $crate::macros::handle_manifest(&*guard)
            }

            #[no_mangle]
            pub extern "C" fn bf_init(ptr: i32, len: i32) -> i32 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                $crate::macros::handle_init(&mut *guard, raw)
            }

            #[no_mangle]
            pub extern "C" fn bf_invoke(op: i32, ptr: i32, len: i32) -> i64 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                match $crate::macros::dispatch_invoke(&mut *guard, op, raw) {
                    Ok(out) => $crate::macros::leak_bytes_packed(out),
                    Err(code) => i64::from(code),
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_stream_open(ptr: i32, len: i32) -> i32 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                $crate::macros::handle_stream_open(&mut *guard, raw)
            }

            #[no_mangle]
            pub extern "C" fn bf_stream_outbound(handle: i32, ptr: i32, len: i32) -> i64 {
                if handle < 0 {
                    return i64::from($crate::api::RC_ERR);
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                match $crate::GuestPlugin::stream_outbound(&mut *guard, handle as u32, raw) {
                    Ok(out) => $crate::macros::leak_bytes_packed(out),
                    Err(_) => i64::from($crate::api::RC_ERR),
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_stream_inbound(handle: i32, ptr: i32, len: i32) -> i64 {
                if handle < 0 {
                    return i64::from($crate::api::RC_ERR);
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                match $crate::GuestPlugin::stream_inbound(&mut *guard, handle as u32, raw) {
                    Ok(out) => $crate::macros::leak_bytes_packed(out),
                    Err(_) => i64::from($crate::api::RC_ERR),
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_stream_close(handle: i32) {
                if handle >= 0 {
                    let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                    $crate::GuestPlugin::stream_close(&mut *guard, handle as u32);
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_packet_outbound(
                meta_ptr: i32,
                meta_len: i32,
                pkt_ptr: i32,
                pkt_len: i32,
            ) -> i64 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slices in linear memory.
                let meta_raw = unsafe { $crate::macros::borrow_guest_bytes(meta_ptr, meta_len) };
                let pkt_raw = unsafe { $crate::macros::borrow_guest_bytes(pkt_ptr, pkt_len) };
                $crate::macros::handle_packet(&mut *guard, true, meta_raw, pkt_raw)
            }

            #[no_mangle]
            pub extern "C" fn bf_packet_inbound(
                meta_ptr: i32,
                meta_len: i32,
                pkt_ptr: i32,
                pkt_len: i32,
            ) -> i64 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slices in linear memory.
                let meta_raw = unsafe { $crate::macros::borrow_guest_bytes(meta_ptr, meta_len) };
                let pkt_raw = unsafe { $crate::macros::borrow_guest_bytes(pkt_ptr, pkt_len) };
                $crate::macros::handle_packet(&mut *guard, false, meta_raw, pkt_raw)
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_dial(ptr: i32, len: i32) -> i32 {
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                $crate::macros::handle_transport_dial(&mut *guard, raw)
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_send(handle: i32, ptr: i32, len: i32) -> i32 {
                if handle < 0 {
                    return $crate::api::RC_ERR;
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                match $crate::GuestPlugin::transport_send(&mut *guard, handle as u32, raw) {
                    Ok(n) => i32::try_from(n).unwrap_or($crate::api::RC_ERR),
                    Err($crate::api::PluginError::WouldBlock) => $crate::api::RC_WOULD_BLOCK,
                    Err($crate::api::PluginError::Unsupported(_)) => $crate::api::RC_UNSUPPORTED,
                    Err($crate::api::PluginError::CapabilityDenied(_)) => {
                        $crate::api::RC_CAPABILITY_DENIED
                    }
                    Err(_) => $crate::api::RC_ERR,
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_recv(handle: i32, max_len: i32) -> i64 {
                if handle < 0 || max_len <= 0 {
                    return i64::from($crate::api::RC_ERR);
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                match $crate::GuestPlugin::transport_recv(
                    &mut *guard,
                    handle as u32,
                    max_len as usize,
                ) {
                    Ok(out) => $crate::macros::leak_bytes_packed(out),
                    Err($crate::api::PluginError::WouldBlock) => {
                        i64::from($crate::api::RC_WOULD_BLOCK)
                    }
                    Err($crate::api::PluginError::Unsupported(_)) => {
                        i64::from($crate::api::RC_UNSUPPORTED)
                    }
                    Err($crate::api::PluginError::CapabilityDenied(_)) => {
                        i64::from($crate::api::RC_CAPABILITY_DENIED)
                    }
                    Err(_) => i64::from($crate::api::RC_ERR),
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_send_dgram(handle: i32, ptr: i32, len: i32) -> i32 {
                if handle < 0 {
                    return $crate::api::RC_ERR;
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: host provides valid readable slice in linear memory.
                let raw = unsafe { $crate::macros::borrow_guest_bytes(ptr, len) };
                match $crate::GuestPlugin::transport_send_dgram(&mut *guard, handle as u32, raw) {
                    Ok(n) => i32::try_from(n).unwrap_or($crate::api::RC_ERR),
                    Err($crate::api::PluginError::WouldBlock) => $crate::api::RC_WOULD_BLOCK,
                    Err($crate::api::PluginError::Unsupported(_)) => $crate::api::RC_UNSUPPORTED,
                    Err($crate::api::PluginError::CapabilityDenied(_)) => {
                        $crate::api::RC_CAPABILITY_DENIED
                    }
                    Err(_) => $crate::api::RC_ERR,
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_recv_dgram(handle: i32, max_len: i32) -> i64 {
                if handle < 0 || max_len <= 0 {
                    return i64::from($crate::api::RC_ERR);
                }
                let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                match $crate::GuestPlugin::transport_recv_dgram(
                    &mut *guard,
                    handle as u32,
                    max_len as usize,
                ) {
                    Ok(out) => $crate::macros::leak_bytes_packed(out),
                    Err($crate::api::PluginError::WouldBlock) => {
                        i64::from($crate::api::RC_WOULD_BLOCK)
                    }
                    Err($crate::api::PluginError::Unsupported(_)) => {
                        i64::from($crate::api::RC_UNSUPPORTED)
                    }
                    Err($crate::api::PluginError::CapabilityDenied(_)) => {
                        i64::from($crate::api::RC_CAPABILITY_DENIED)
                    }
                    Err(_) => i64::from($crate::api::RC_ERR),
                }
            }

            #[no_mangle]
            pub extern "C" fn bf_transport_close(handle: i32) {
                if handle >= 0 {
                    let mut guard = __bf_plugin().lock().unwrap_or_else(|e| e.into_inner());
                    $crate::GuestPlugin::transport_close(&mut *guard, handle as u32);
                }
            }
        }
    };
}
