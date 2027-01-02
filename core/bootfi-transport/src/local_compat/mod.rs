mod cache_pacer;
mod chunks_advanced;
mod chunks_classic;
mod fake_send;
pub mod scoring;
mod sni_inspect;
mod sock_opts;
mod strategy;
mod stream;
mod tls_split;
pub mod ttl_probe;
mod udp_decoy;

pub use cache_pacer::{
    ConfirmHostWinnerReq, DesyncStrategyCache, HandshakePacer, HostClaimReq, LocalDesyncMutator,
    MutatedDesyncParams, SearchBudgetSnapshot, StrategyClaimGuard,
};
pub(crate) use fake_send::{send_fake_chunk_async, FakeMemfdState};
pub use fake_send::{write_tcp_initial_with_compat, write_tcp_initial_with_strategy};
pub use scoring::{
    bundled_default_priors, decide_failure_action, family_allowed_for_failure, FailureAction,
    ObservedFailureKind, StrategyScoreTable, MAX_PROVIDER_PRIOR_WEIGHT, STATS_HALF_LIFE_SECS,
};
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
    build_fake_sni_slice, build_fake_tls_client_hello, build_fake_tls_client_hello_for_host,
    build_http_host_micro_chunks, build_raw_multi_split_sni_chunks, build_sni_micro_ladder_chunks,
    build_tls_micro_sni_records, find_tls_sni_bounds, split_tls_client_hello_jitter_records,
    split_tls_client_hello_micro_records, split_tls_client_hello_multi_record,
    split_tls_client_hello_record, split_tls_client_hello_sni_mid_records,
};
pub use ttl_probe::{
    build_quic_vn_ttl_probe, clone_client_hello_with_whitelisted_sni, compute_safe_fake_ttl,
    effective_whitelisted_snis, infer_hops_from_peer_ttl, match_sni_length_with_subdomain,
    measure_and_verify_fake_ttl, measure_hops_via_quic_vn, measure_hops_via_tcp_ttl,
    verify_fake_ttl_dies_before_server, BUNDLED_WHITELISTED_SNIS, MIN_SAFE_FAKE_TTL_HOPS,
};
pub use udp_decoy::{build_quic_v2_upgrade_decoy, send_udp_with_compat};

/// Stage 0 test hooks (compiled only under `test` or `feature = "test-hooks"`, never in production).
#[cfg(any(test, feature = "test-hooks"))]
pub mod test_hooks {
    use super::DesyncStrategy;
    use parking_lot::Mutex;

    /// Recorded `(local_port, strategy, client_hello_len)` tuples for loopback DPI test assertions.
    static TEST_ATTEMPTS: Mutex<Vec<(u16, DesyncStrategy, usize)>> = Mutex::new(Vec::new());

    pub(crate) fn record(addr: Option<std::net::SocketAddr>, strategy: DesyncStrategy, len: usize) {
        if let Some(a) = addr {
            let mut g = TEST_ATTEMPTS.lock();
            if g.len() >= 16_384 {
                g.drain(..8_192);
            }
            g.push((a.port(), strategy, len));
        }
    }

    pub fn clear_attempts() {
        TEST_ATTEMPTS.lock().clear();
    }

    pub fn snapshot_attempts() -> Vec<(u16, DesyncStrategy, usize)> {
        TEST_ATTEMPTS.lock().clone()
    }

    pub fn attempts_len() -> usize {
        TEST_ATTEMPTS.lock().len()
    }

    pub fn attempts_since(start_idx: usize) -> Vec<(u16, DesyncStrategy, usize)> {
        let g = TEST_ATTEMPTS.lock();
        if start_idx >= g.len() {
            Vec::new()
        } else {
            g[start_idx..].to_vec()
        }
    }

    pub fn last_strategy_for_port(local_port: u16) -> Option<DesyncStrategy> {
        TEST_ATTEMPTS
            .lock()
            .iter()
            .rev()
            .find(|a| a.0 == local_port)
            .map(|a| a.1)
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn record_test_attempt(
    addr: Option<std::net::SocketAddr>,
    strategy: DesyncStrategy,
    hello_len: usize,
) {
    test_hooks::record(addr, strategy, hello_len);
}

#[cfg(not(any(test, feature = "test-hooks")))]
#[inline]
pub(crate) fn record_test_attempt(
    _addr: Option<std::net::SocketAddr>,
    _strategy: DesyncStrategy,
    _hello_len: usize,
) {
}

#[cfg(test)]
mod tests;
