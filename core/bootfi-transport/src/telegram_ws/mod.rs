mod cf_pool;
mod cf_probe;
mod crypto_dc;
mod gateway_cache;
mod mtproto;
mod stream;
mod stream_cf;
mod stream_connect;
mod ws_probe;
mod ws_protocol;

pub use cf_pool::{
    builtin_cf_proxy_domains, cf_proxy_host, classify_cf_failure, decode_shifted_cf_domain,
    global_cf_proxy_pool, normalize_cf_proxy_domain, CfFailureKind, CfProxyPool,
    CLOUDFLARE_ANYCAST_EDGE_IPS,
};
pub use cf_probe::{
    cloudflare_relay_edge_fallbacks, probe_cf_proxy_for_dc, probe_cf_proxy_for_dc_filtered,
    telegram_dc_mtproto_fallback_addrs, CfProxyProbeHit,
};
pub use crypto_dc::{extract_nat64_ipv4, is_telegram_dc_ip, telegram_ip_to_dc, Aes256Ctr};
pub use gateway_cache::{
    build_ws_relay_request_path, candidate_gateway_ips, candidate_gateway_ips_with_overrides,
    parse_telegram_ws_relay_url, MaybeDesyncStream, TelegramWsFailCache, TelegramWsRelayEndpoint,
    WsRouteWinner, WsTransportStream, TELEGRAM_WS_PRIMARY_GATEWAY_IP,
};
pub use mtproto::{
    build_mtproto_req_pq_multi_probe, parse_and_patch_mtproto_init, parse_mtproto_abridged_res_pq,
    verify_mtproto_over_tcp, verify_mtproto_over_ws, MtprotoAbridgedSplitter, MtprotoInitInfo,
    MtprotoProbePayload,
};
pub use stream::{TelegramWsConnectReq, TelegramWsStream};
pub use ws_probe::{
    probe_telegram_ws_e2e_over_stream, probe_telegram_ws_upgrade,
    probe_telegram_ws_upgrade_with_path, ws_desync_candidates,
};
pub use ws_protocol::{
    compute_ws_accept_key, probe_telegram_ws_upgrade_minimal, verify_ws_upgrade_headers,
    TelegramWsEvent,
};

#[cfg(test)]
mod tests;
