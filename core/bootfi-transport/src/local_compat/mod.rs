mod cache_pacer;
mod chunks_advanced;
mod chunks_classic;
mod fake_send;
mod sni_inspect;
mod sock_opts;
mod strategy;
mod stream;
mod tls_split;
mod udp_decoy;

pub use cache_pacer::{
    DesyncStrategyCache, HandshakePacer, LocalDesyncMutator, MutatedDesyncParams,
};
pub(crate) use fake_send::{send_fake_chunk_async, FakeMemfdState};
pub use fake_send::{write_tcp_initial_with_compat, write_tcp_initial_with_strategy};
pub use sni_inspect::{
    classify_sni_category, client_hello_incomplete, extract_tls_sni_host,
    is_connectivity_204_http_request, is_os_connectivity_check_host, is_quic_443_datagram,
    is_voice_discovery_udp, is_whatsapp_noise_handshake, is_whatsapp_noise_prefix,
    resolve_sni_override_mode, split_http_host_request, standalone_client_hello,
    tls_client_hello_expected_len, whatsapp_noise_handshake_expected_len,
    whatsapp_noise_handshake_incomplete,
};
pub use sock_opts::send_tcp_oob;
pub(crate) use sock_opts::{
    is_loopback_ip, restore_tcp_ttl, restore_udp_ttl, set_tcp_ttl, set_udp_ttl,
};
pub use strategy::{
    resolve_strategy, strategy_family, strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp,
    strategy_to_desync_mode, strategy_uses_tls_record_split, DesyncStrategy, StrategyFamily,
    AUTO_CHAIN, WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
pub(crate) use stream::FakePayloadKind;
pub use stream::{DesyncFirstWriteStream, WIN_CLAMP_RESTORE_BYTES};
pub(crate) use tls_split::split_tls_client_hello_record_at;
pub use tls_split::{
    build_fake_sni_slice, build_fake_tls_client_hello, build_http_host_micro_chunks,
    build_raw_multi_split_sni_chunks, build_sni_micro_ladder_chunks, build_tls_micro_sni_records,
    find_tls_sni_bounds, split_tls_client_hello_jitter_records,
    split_tls_client_hello_micro_records, split_tls_client_hello_multi_record,
    split_tls_client_hello_record, split_tls_client_hello_sni_mid_records,
};
pub use udp_decoy::{build_quic_v2_upgrade_decoy, send_udp_with_compat};

#[cfg(test)]
mod tests;
