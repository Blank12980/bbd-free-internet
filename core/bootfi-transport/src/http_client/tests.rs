use super::*;
use crate::socket::NoopProtector;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[test]
fn url_validation_blocks_insecure_userinfo_and_private_ips() {
    assert!(parse_resilient_http_url("https://api.cloudflare.com/client/v4/user").is_ok());
    let ok = parse_resilient_http_url("https://api.cloudflare.com").ok();
    assert_eq!(ok.as_ref().map(|p| p.request_target.as_str()), Some("/"));
    assert!(parse_resilient_http_url("http://api.cloudflare.com/x").is_err());
    assert!(parse_resilient_http_url("https://user:pass@api.cloudflare.com/x").is_err());
    assert!(parse_resilient_http_url("https://10.0.0.1/x").is_err());
    assert!(parse_resilient_http_url("https://192.168.1.5/x").is_err());
    assert!(parse_resilient_http_url("https://localhost/x").is_err());
    assert!(parse_resilient_http_url("http://127.0.0.1:8080/test?a=1").is_ok());
}

#[test]
fn attempt_plan_orders_plain_and_desync_strategies() {
    let compat = LocalCompatProfile::default();
    let small = build_resilient_attempt_plan(false, 1024, None, &compat);
    assert_eq!(small.first(), Some(&None));
    assert!(small.contains(&Some(DesyncStrategy::FakeTtlTlsRec)));

    let large = build_resilient_attempt_plan(false, 20_000, None, &compat);
    assert_eq!(large.first(), Some(&Some(DesyncStrategy::FakeTtlTlsRec)));
    assert_eq!(large.last(), Some(&None));

    let pref = build_resilient_attempt_plan(true, 100, Some("stms_tiny_split"), &compat);
    assert_eq!(pref.first(), Some(&Some(DesyncStrategy::StmsTinySplit)));
}

#[tokio::test]
async fn loopback_get_put_and_chunked_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.ok();
    let Some(listener) = listener else {
        return;
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let server = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            if idx == 0 {
                assert!(text.starts_with("GET /hello HTTP/1.1\r\n"));
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: ok\r\nConnection: close\r\n\r\n5\r\nworld\r\n0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            } else {
                assert!(text.starts_with("PUT /upload HTTP/1.1\r\n"));
                assert!(text.ends_with("payload123"));
                let resp =
                    "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let protector: SharedProtector = Arc::new(NoopProtector);
    let get_resp = execute_resilient_http_request(
        ResilientHttpRequest {
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port}/hello"),
            headers: BTreeMap::new(),
            body_b64: None,
            timeout_ms: 5_000,
            prefer_desync: false,
            preferred_strategy: None,
            allow_external_nodes: false,
        },
        None,
        None,
        Arc::clone(&protector),
    )
    .await;
    assert!(get_resp.ok);
    assert_eq!(get_resp.status_code, 200);
    assert_eq!(
        get_resp.headers.get("x-test").map(String::as_str),
        Some("ok")
    );
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&get_resp.body_b64)
        .unwrap_or_default();
    assert_eq!(decoded, b"world");

    let put_resp = execute_resilient_http_request(
        ResilientHttpRequest {
            method: "PUT".to_string(),
            url: format!("http://127.0.0.1:{port}/upload"),
            headers: BTreeMap::new(),
            body_b64: Some(base64::engine::general_purpose::STANDARD.encode(b"payload123")),
            timeout_ms: 5_000,
            prefer_desync: false,
            preferred_strategy: None,
            allow_external_nodes: false,
        },
        None,
        None,
        protector,
    )
    .await;
    assert!(put_resp.ok);
    assert_eq!(put_resp.status_code, 201);
    let decoded_put = base64::engine::general_purpose::STANDARD
        .decode(&put_resp.body_b64)
        .unwrap_or_default();
    assert_eq!(decoded_put, b"ok");
    let _ = server.await;
}

#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let huge = vec![b'A'; MAX_RESILIENT_HTTP_BODY_BYTES + 1];
    let resp = execute_resilient_http_request(
        ResilientHttpRequest {
            method: "PUT".to_string(),
            url: "https://api.cloudflare.com/client/v4/test".to_string(),
            headers: BTreeMap::new(),
            body_b64: Some(base64::engine::general_purpose::STANDARD.encode(&huge)),
            timeout_ms: 5_000,
            prefer_desync: true,
            preferred_strategy: None,
            allow_external_nodes: false,
        },
        None,
        None,
        Arc::new(NoopProtector),
    )
    .await;
    assert!(!resp.ok);
    assert!(resp.error.unwrap_or_default().contains("exceeds"));
}
