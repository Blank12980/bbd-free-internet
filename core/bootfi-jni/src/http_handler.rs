use bootfi_model::{ProfileConfig, SecretBundle};
use bootfi_transport::{execute_resilient_http_request, ResilientHttpRequest, SocketProtector};
use std::sync::Arc;
use std::time::Duration;

fn error_response_json(msg: &str) -> String {
    serde_json::json!({
        "ok": false,
        "status_code": 0,
        "headers": {},
        "body_b64": "",
        "via": null,
        "error": msg,
    })
    .to_string()
}

pub(super) fn handle_native_http_request(
    request_json: &str,
    profile_json: &str,
    secrets_json: &str,
    protector: Arc<dyn SocketProtector>,
) -> String {
    let req: ResilientHttpRequest = match serde_json::from_str(request_json) {
        Ok(r) => r,
        Err(e) => return error_response_json(&format!("invalid HTTP request JSON: {e}")),
    };
    let profile: Option<ProfileConfig> = if profile_json.trim().is_empty() {
        None
    } else {
        match serde_json::from_str(profile_json) {
            Ok(p) => Some(p),
            Err(e) => return error_response_json(&format!("invalid profile JSON: {e}")),
        }
    };
    let secrets: Option<SecretBundle> = if secrets_json.trim().is_empty() {
        None
    } else {
        match serde_json::from_str(secrets_json) {
            Ok(s) => Some(s),
            Err(e) => return error_response_json(&format!("invalid secrets JSON: {e}")),
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return error_response_json(&format!("failed to create Tokio runtime: {e}")),
    };
    let resp = rt.block_on(execute_resilient_http_request(
        req,
        profile.as_ref(),
        secrets.as_ref(),
        protector,
    ));
    rt.shutdown_timeout(Duration::from_millis(250));
    serde_json::to_string(&resp).unwrap_or_else(|e| error_response_json(&e.to_string()))
}
