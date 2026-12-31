use crate::http_handler::handle_native_http_request;
use bootfi_transport::{NoopProtector, SocketProtector};
use std::sync::Arc;

#[test]
fn native_http_request_rejects_malformed_json_and_invalid_url() {
    let protector: Arc<dyn SocketProtector> = Arc::new(NoopProtector);
    let bad_json = handle_native_http_request("{not-json", "", "", Arc::clone(&protector));
    let v1: serde_json::Value = serde_json::from_str(&bad_json).unwrap_or_default();
    assert_eq!(v1.get("ok").and_then(|x| x.as_bool()), Some(false));
    assert!(v1
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .contains("invalid HTTP request JSON"));

    let bad_url = handle_native_http_request(
        r#"{"method":"GET","url":"http://api.cloudflare.com/client/v4/user"}"#,
        "",
        "",
        Arc::clone(&protector),
    );
    let v2: serde_json::Value = serde_json::from_str(&bad_url).unwrap_or_default();
    assert_eq!(v2.get("ok").and_then(|x| x.as_bool()), Some(false));
    assert!(v2
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .contains("loopback"));

    let bad_profile = handle_native_http_request(
        r#"{"method":"GET","url":"https://api.cloudflare.com/client/v4/user"}"#,
        "{bad-profile",
        "",
        protector,
    );
    let v3: serde_json::Value = serde_json::from_str(&bad_profile).unwrap_or_default();
    assert_eq!(v3.get("ok").and_then(|x| x.as_bool()), Some(false));
    assert!(v3
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .contains("invalid profile JSON"));
}
