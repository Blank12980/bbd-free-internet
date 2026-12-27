mod connect;
mod stream;
mod url_http;

#[cfg(test)]
mod tests;

pub use connect::{
    connect_xhttp_relay, connect_xhttp_relay_with_options, is_valid_xhttp_edge_ip,
    probe_xhttp_relay, XhttpRelayConnectReq,
};
pub use stream::XhttpTunnelStream;
pub use url_http::{
    parse_xhttp_relay_url, validate_migrate_url, validate_migrate_url_same_origin,
    ParsedHttpRelayUrl, RelayUrlRotator,
};
pub(crate) use url_http::{random_session_id, read_http_body_bounded, read_http_response_head};
