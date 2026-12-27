use crate::manifest::PluginCapability;

/// WebAssembly host import module name for BootFI ABI v1.
pub const HOST_MODULE: &str = "bootfi_host";

/// `bf_invoke` operation opcodes.
pub const OP_TRANSPORT_PROBE: i32 = 1;
pub const OP_STRATEGY_RECOMMEND: i32 = 2;
pub const OP_POLICY_EVALUATE: i32 = 3;
pub const OP_DNS_RESOLVE: i32 = 4;
pub const OP_DNS_FILTER_RESPONSE: i32 = 5;
pub const OP_DIAGNOSTIC_PROBE: i32 = 6;
pub const OP_AUTOTUNE_ADVISE: i32 = 7;
pub const OP_SUBSCRIPTION_PARSE: i32 = 8;
pub const OP_EVENT_OBSERVE: i32 = 9;

/// Sentinel return codes shared across guest exports and host imports.
pub const RC_OK: i32 = 0;
pub const RC_ERR: i32 = -1;
pub const RC_PASSTHROUGH: i32 = -2;
pub const RC_DROP: i32 = -3;
pub const RC_WOULD_BLOCK: i32 = -4;
pub const RC_UNSUPPORTED: i32 = -5;
pub const RC_CAPABILITY_DENIED: i32 = -6;

/// Standard guest export names for ABI v1.
pub const EXPORT_MEMORY: &str = "memory";
pub const EXPORT_ABI_VERSION: &str = "bf_abi_version";
pub const EXPORT_ALLOC: &str = "bf_alloc";
pub const EXPORT_DEALLOC: &str = "bf_dealloc";
pub const EXPORT_MANIFEST: &str = "bf_manifest";
pub const EXPORT_INIT: &str = "bf_init";
pub const EXPORT_INVOKE: &str = "bf_invoke";
pub const EXPORT_STREAM_OPEN: &str = "bf_stream_open";
pub const EXPORT_STREAM_OUTBOUND: &str = "bf_stream_outbound";
pub const EXPORT_STREAM_INBOUND: &str = "bf_stream_inbound";
pub const EXPORT_STREAM_CLOSE: &str = "bf_stream_close";
pub const EXPORT_PACKET_OUTBOUND: &str = "bf_packet_outbound";
pub const EXPORT_PACKET_INBOUND: &str = "bf_packet_inbound";
pub const EXPORT_TRANSPORT_DIAL: &str = "bf_transport_dial";
pub const EXPORT_TRANSPORT_SEND: &str = "bf_transport_send";
pub const EXPORT_TRANSPORT_RECV: &str = "bf_transport_recv";
pub const EXPORT_TRANSPORT_SEND_DGRAM: &str = "bf_transport_send_dgram";
pub const EXPORT_TRANSPORT_RECV_DGRAM: &str = "bf_transport_recv_dgram";
pub const EXPORT_TRANSPORT_CLOSE: &str = "bf_transport_close";

/// Standard hostcall import names under `HOST_MODULE`.
pub const HOST_LOG: &str = "host_log";
pub const HOST_NOW_MS: &str = "host_now_ms";
pub const HOST_SLEEP_MS: &str = "host_sleep_ms";
pub const HOST_RANDOM_BYTES: &str = "host_random_bytes";
pub const HOST_KV_GET: &str = "host_kv_get";
pub const HOST_KV_SET: &str = "host_kv_set";
pub const HOST_KV_DEL: &str = "host_kv_del";
pub const HOST_DNS_RESOLVE: &str = "host_dns_resolve";
pub const HOST_TCP_CONNECT: &str = "host_net_tcp_connect";
pub const HOST_TLS_CONNECT: &str = "host_net_tls_connect";
pub const HOST_TCP_READ: &str = "host_net_tcp_read";
pub const HOST_TCP_WRITE: &str = "host_net_tcp_write";
pub const HOST_TCP_CLOSE: &str = "host_net_tcp_close";
pub const HOST_UDP_OPEN: &str = "host_net_udp_open";
pub const HOST_UDP_SEND: &str = "host_net_udp_send";
pub const HOST_UDP_RECV: &str = "host_net_udp_recv";
pub const HOST_UDP_CLOSE: &str = "host_net_udp_close";

/// Packs a `(ptr, len)` pair into a non-negative `i64` return value for WASM ABI v1.
/// High 32 bits store `ptr`; low 32 bits store `len`.
#[inline]
pub const fn pack_ptr_len(ptr: u32, len: u32) -> i64 {
    ((ptr as u64) << 32 | (len as u64)) as i64
}

/// Unpacks a packed `i64` return value. Negative values represent `RC_*` error sentinels.
#[inline]
pub const fn unpack_ptr_len(raw: i64) -> Result<(u32, u32), i32> {
    if raw < 0 {
        Err(raw as i32)
    } else {
        let bits = raw as u64;
        let ptr = (bits >> 32) as u32;
        let len = (bits & 0xFFFF_FFFF) as u32;
        Ok((ptr, len))
    }
}

/// Maps a declared WASM import to the required `PluginCapability`.
/// Returns `None` for any unknown module or import name (fail-closed rejection).
pub fn required_capability_for_import(module: &str, name: &str) -> Option<PluginCapability> {
    if module != HOST_MODULE {
        return None;
    }
    match name {
        HOST_LOG => Some(PluginCapability::Log),
        HOST_NOW_MS | HOST_SLEEP_MS => Some(PluginCapability::Clock),
        HOST_RANDOM_BYTES => Some(PluginCapability::CryptoRandom),
        HOST_KV_GET | HOST_KV_SET | HOST_KV_DEL => Some(PluginCapability::KvState),
        HOST_DNS_RESOLVE => Some(PluginCapability::DnsResolve),
        HOST_TCP_CONNECT | HOST_TCP_READ | HOST_TCP_WRITE | HOST_TCP_CLOSE => {
            Some(PluginCapability::NetTcp)
        }
        HOST_TLS_CONNECT => Some(PluginCapability::NetTls),
        HOST_UDP_OPEN | HOST_UDP_SEND | HOST_UDP_RECV | HOST_UDP_CLOSE => {
            Some(PluginCapability::NetUdp)
        }
        _ => None,
    }
}

/// Validates whether a TLS import also needs TCP permission in capability checks.
pub const fn is_valid_tls_import_caps(has_tls: bool, has_tcp: bool) -> bool {
    has_tls || has_tcp
}
