pub(crate) mod bindings;
mod cache;
mod pool;
mod resolvers;
mod wire;

pub use cache::{DnsCacheKey, IsolatedDnsCache, DEFAULT_DNS_STALE_TTL_MS};
pub use pool::{exchange_keepalive_doh_over_stream, DohConnectionPool, DohPoolKey};
pub use resolvers::{
    decode_http_chunked_body, resolve_dns_doh, resolve_dns_doh_desync, resolve_dns_doh_over_stream,
    resolve_dns_doh_with_desync_fallback, resolve_dns_dot, resolve_dns_dot_desync,
    resolve_dns_dot_over_stream, resolve_dns_tcp_over_stream, resolve_dns_udp,
    resolve_dns_via_smart_provider, resolve_smart_dns_addrs, resolve_smart_dns_addrs_with_policy,
    DohDesyncQuery,
};
pub(crate) use wire::decode_dns_name;
pub use wire::{
    build_dns_error_response, build_dns_nodata_response, build_dns_query, dns_response_rcode,
    extract_dns_answers, extract_dns_min_ttl, has_dns_rebinding_answer, order_verified_answers,
    parse_dns_question,
};

#[cfg(test)]
mod tests;
