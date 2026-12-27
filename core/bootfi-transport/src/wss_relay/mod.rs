mod connect;
mod stream;
mod url_frame;

#[cfg(test)]
mod tests;

pub use connect::{
    connect_wss_tcp_relay, connect_wss_tcp_relay_with_options, probe_wss_relay,
    resolve_public_host_protected, resolve_relay_addrs_with_policy, RelayConnectMeta,
    WssRelayConnectReq,
};
pub(crate) use connect::{
    dial_relay_stream, resolve_relay_addrs, resolve_relay_candidates, DialRelayStreamReq,
};
pub use stream::{AsyncIoStream, BoxedAsyncStream, WssTcpTunnelStream};
pub use url_frame::{
    allow_test_loopback, build_wss_tunnel_request_path, build_wss_tunnel_request_path_with_query,
    parse_wss_relay_url, ParsedWssRelayUrl,
};
pub(crate) use url_frame::{encode_query_component, parse_authority};
