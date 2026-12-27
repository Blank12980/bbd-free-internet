use super::*;
use super::external_node::*;
use super::http_l7::*;
use super::smart_dns::*;

use super::*;

#[test]
fn l7_classifier_distinguishes_openai_401_ok_from_403_geoblock_and_waf() {
    let openai_spec = L7ProbeSpec {
        http_path: "/v1/models".to_string(),
        ok_http_statuses: vec![401, 200],
        geo_block_markers: vec!["unsupported_country_region_territory".to_string()],
        check_geo_block: true,
        check_body_20kb: false,
    };

    let ok_401 = b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":\"invalid_request_error\"}}";
    let res_ok = classify_l7_http_response(ok_401, "api.openai.com", &openai_spec, true);
    assert!(res_ok.ok);
    assert_eq!(res_ok.root_cause, BlockRootCause::None);
    let other_spec = L7ProbeSpec {
        ok_http_statuses: vec![200],
        ..openai_spec.clone()
    };
    for code in [401, 407, 429] {
        let raw = format!("HTTP/1.1 {code} denied\r\n\r\n");
        let denied =
            classify_l7_http_response(raw.as_bytes(), "api.example", &other_spec, true);
        assert!(!denied.ok);
        assert_eq!(
            denied.root_cause,
            if code == 429 {
                BlockRootCause::ServiceRateLimited
            } else {
                BlockRootCause::ServiceAccessDenied
            }
        );
    }

    let geo_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":\"unsupported_country_region_territory\"}}";
    let res_geo = classify_l7_http_response(geo_403, "api.openai.com", &openai_spec, true);
    assert!(!res_geo.ok);
    assert_eq!(res_geo.root_cause, BlockRootCause::ServiceGeoBlocked);

    let waf_403 = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n\r\nJust a moment...";
    let res_waf = classify_l7_http_response(waf_403, "chatgpt.com", &openai_spec, true);
    assert!(!res_waf.ok);
    assert_eq!(res_waf.root_cause, BlockRootCause::ServiceWafChallenge);
}

#[test]
fn l7_classifier_handles_google_ai_403_api_key_vs_location_geoblock() {
    let gemini_spec = L7ProbeSpec {
        http_path: "/v1beta/models".to_string(),
        ok_http_statuses: vec![200, 400, 403],
        geo_block_markers: vec!["user location is not supported".to_string()],
        check_geo_block: true,
        check_body_20kb: false,
    };

    let key_err = b"HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":{\"message\":\"Method doesn't allow unregistered callers.\"}}";
    let ok_res = classify_l7_http_response(
        key_err,
        "generativelanguage.googleapis.com",
        &gemini_spec,
        true,
    );
    assert!(ok_res.ok);
    assert_eq!(ok_res.root_cause, BlockRootCause::None);

    let geo_err = b"HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":{\"message\":\"User location is not supported for the API use.\"}}";
    let bad_res = classify_l7_http_response(
        geo_err,
        "generativelanguage.googleapis.com",
        &gemini_spec,
        true,
    );
    assert!(!bad_res.ok);
    assert_eq!(bad_res.root_cause, BlockRootCause::ServiceGeoBlocked);
}

#[test]
fn l7_classifier_detects_meta_ai_geoblock_and_16kb_throttle() {
    let meta_spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: vec![200, 301, 302],
        geo_block_markers: vec!["isn't available yet in your country".to_string()],
        check_geo_block: true,
        check_body_20kb: false,
    };
    let meta_geo =
        b"HTTP/1.1 200 OK\r\n\r\n<html>Meta AI isn't available yet in your country</html>";
    let r1 = classify_l7_http_response(meta_geo, "www.meta.ai", &meta_spec, true);
    assert!(!r1.ok);
    assert_eq!(r1.root_cause, BlockRootCause::ServiceGeoBlocked);

    let yt_spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: Vec::new(),
        geo_block_markers: Vec::new(),
        check_geo_block: false,
        check_body_20kb: true,
    };
    let mut partial = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n".to_vec();
    partial.resize(partial.len() + 16_384, b'x');
    let r2 = classify_l7_http_response(&partial, "i.ytimg.com", &yt_spec, true);
    assert!(!r2.ok);
    assert_eq!(r2.root_cause, BlockRootCause::PathDpi16kThrottle);
    assert!(r2.stalled_16k);
}

#[test]
fn l7_classifier_marks_5xx_as_service_outage_but_cf_challenge_503_as_waf() {
    let spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: vec![200],
        geo_block_markers: Vec::new(),
        check_geo_block: true,
        check_body_20kb: false,
    };
    let outage = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\n\r\nBad Gateway";
    let out_res = classify_l7_http_response(outage, "chatgpt.com", &spec, true);
    assert!(!out_res.ok);
    assert_eq!(out_res.root_cause, BlockRootCause::ServiceOutage);

    let cf_waf_503 =
        b"HTTP/1.1 503 Service Temporarily Unavailable\r\ncf-mitigated: challenge\r\n\r\nJust a moment...";
    let waf_res = classify_l7_http_response(cf_waf_503, "chatgpt.com", &spec, true);
    assert!(!waf_res.ok);
    assert_eq!(waf_res.root_cause, BlockRootCause::ServiceWafChallenge);
}

#[test]
fn l7_http_request_includes_fetch_metadata_and_accepts_whatsapp_statuses() {
    let req = build_l7_http_get_request("www.whatsapp.com", "/");
    assert!(req.starts_with("GET / HTTP/1.1\r\nHost: www.whatsapp.com\r\n"));
    assert!(req.contains("Accept-Language: en-US,en;q=0.9\r\n"));
    assert!(req.contains("Sec-Fetch-Dest: document\r\n"));
    assert!(req.contains("Sec-Fetch-Mode: navigate\r\n"));
    assert!(req.contains("Sec-Fetch-Site: none\r\n"));
    assert!(req.contains("Accept-Encoding: identity\r\n"));
    assert!(req.contains("Connection: close\r\n"));
    assert_eq!(
        build_l7_http_get_request("www.whatsapp.com", "   ")
            .lines()
            .next(),
        Some("GET / HTTP/1.1")
    );

    let mmg_spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: vec![200, 301, 302, 400, 401, 403, 404, 405, 410],
        geo_block_markers: Vec::new(),
        check_geo_block: false,
        check_body_20kb: false,
    };
    for raw in [
        b"HTTP/1.1 404 default_vip_404\r\nContent-Length: 10\r\n\r\n0123456789".as_slice(),
        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n".as_slice(),
    ] {
        let out = classify_l7_http_response(raw, "mmg.whatsapp.net", &mmg_spec, true);
        assert!(out.ok);
        assert_eq!(out.root_cause, BlockRootCause::None);
    }

    let wa_web_spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: vec![200, 301, 302],
        geo_block_markers: Vec::new(),
        check_geo_block: false,
        check_body_20kb: true,
    };
    let mut wa_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 24576\r\n\r\n".to_vec();
    wa_ok.resize(wa_ok.len() + 24_576, b'a');
    let ok_out = classify_l7_http_response(&wa_ok, "www.whatsapp.com", &wa_web_spec, true);
    assert!(ok_out.ok);
    assert_eq!(ok_out.root_cause, BlockRootCause::None);

    let mut wa_stall = b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n".to_vec();
    wa_stall.resize(wa_stall.len() + 16_384, b'a');
    let stall_out =
        classify_l7_http_response(&wa_stall, "www.whatsapp.com", &wa_web_spec, true);
    assert!(!stall_out.ok);
    assert_eq!(stall_out.root_cause, BlockRootCause::PathDpi16kThrottle);

    let unexpected_418 = b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n";
    let err_out =
        classify_l7_http_response(unexpected_418, "mmg.whatsapp.net", &mmg_spec, true);
    assert!(!err_out.ok);
    assert_eq!(err_out.root_cause, BlockRootCause::ServiceAccessDenied);
}

#[test]
fn weak_evidence_cannot_prove_interference() {
    let mut spec = L7ProbeSpec {
        http_path: "/".into(),
        ok_http_statuses: vec![200, 302],
        geo_block_markers: vec![],
        check_geo_block: true,
        check_body_20kb: false,
    };
    for path in ["/geology", "/unblock", "/faq?q=blocked"] {
        let raw = format!("HTTP/1.1 302 Found\r\nLocation: {path}\r\n\r\n");
        assert!(classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true).ok);
    }
    let denied = classify_l7_http_response(
        b"HTTP/1.1 403 Forbidden\r\n\r\n",
        "test.example",
        &spec,
        true,
    );
    assert!(!denied.ok);
    assert_ne!(denied.root_cause, BlockRootCause::ServiceGeoBlocked);
    spec.check_body_20kb = true;
    for code in [429, 503] {
        let raw = format!(
            "HTTP/1.1 {code} Busy\r\nReTrY-AfTeR: 120\r\nContent-Length: 30000\r\n\r\nabc"
        );
        let out = classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true);
        assert!(!out.ok && !out.stalled_16k);
        assert_eq!(out.retry_after.as_deref(), Some("120"));
        assert_eq!(
            out.root_cause,
            if code == 429 {
                BlockRootCause::ServiceRateLimited
            } else {
                BlockRootCause::ServiceOutage
            }
        );
    }
    for raw in [
        "HTTP/1.1 20",
        "HTTP/1.1 200 OK\r\nContent-Length: 30000\r\n\r\nabc",
    ] {
        let out = classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true);
        assert!(!out.ok && !out.stalled_16k);
        assert_ne!(out.root_cause, BlockRootCause::PathDpi16kThrottle);
    }
}

#[test]
fn redirects_and_external_errors_preserve_auth_and_server_limits() {
    let spec = L7ProbeSpec {
        http_path: "/".into(),
        ok_http_statuses: vec![200, 302],
        geo_block_markers: vec![],
        check_geo_block: true,
        check_body_20kb: false,
    };
    let nested_geo =
        b"HTTP/1.1 302 Found\r\nLocation: https://service.example/ru/unavailable\r\n\r\n";
    assert_eq!(
        classify_l7_http_response(nested_geo, "service.example", &spec, true).root_cause,
        BlockRootCause::ServiceGeoBlocked
    );
    let isp_host = b"HTTP/1.1 302 Found\r\nLocation: http://warning.isp.example/\r\n\r\n";
    let isp_out = classify_l7_http_response(isp_host, "service.example", &spec, true);
    assert!(isp_out.http_dpi_redirect);
    assert_eq!(isp_out.root_cause, BlockRootCause::PathDpiTls);

    let same_host_login =
        b"HTTP/1.1 302 Found\r\nLocation: https://service.example/accounts/login\r\n\r\n";
    assert!(classify_l7_http_response(same_host_login, "service.example", &spec, true).ok);

    assert_eq!(
        classify_outer_transport_err(TransportError::Auth("HTTP proxy auth error: 407".into())),
        ExternalProbeError::OuterAuth("HTTP proxy auth error: 407".into())
    );

    let rate_out = classify_l7_http_response(
        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\n\r\n",
        "api.example",
        &spec,
        true,
    );
    assert_eq!(
        classify_inner_l7_err(&rate_out),
        ExternalProbeError::InnerServiceResponse {
            http_status: Some(429),
            retry_after: Some("120".into()),
            root_cause: BlockRootCause::ServiceRateLimited,
            detail: "HTTP 429".into(),
        }
    );
    let auth_out = classify_l7_http_response(
        b"HTTP/1.1 401 Unauthorized\r\n\r\n",
        "api.example",
        &L7ProbeSpec {
            ok_http_statuses: vec![200],
            ..spec.clone()
        },
        true,
    );
    assert!(matches!(
        classify_inner_l7_err(&auth_out),
        ExternalProbeError::InnerServiceResponse {
            http_status: Some(401),
            root_cause: BlockRootCause::ServiceAccessDenied,
            ..
        }
    ));
    let outage_out = classify_l7_http_response(
        b"HTTP/1.1 503 Service Unavailable\r\n\r\n",
        "api.example",
        &spec,
        true,
    );
    assert!(matches!(
        classify_inner_l7_err(&outage_out),
        ExternalProbeError::InnerServiceResponse {
            http_status: Some(503),
            root_cause: BlockRootCause::ServiceOutage,
            ..
        }
    ));
}

#[test]
fn regression_parse_desync_strategy_name_accepts_aliases() {
    assert_eq!(
        parse_desync_strategy_name("raw_multi_split"),
        Some(DesyncStrategy::RawMultiSplitSni)
    );
    assert_eq!(
        parse_desync_strategy_name("raw_multisplit"),
        Some(DesyncStrategy::RawMultiSplitSni)
    );
    assert_eq!(
        parse_desync_strategy_name("disoob"),
        Some(DesyncStrategy::DisOobTlsRec)
    );
    assert_eq!(
        parse_desync_strategy_name("dis_oob"),
        Some(DesyncStrategy::DisOobTlsRec)
    );
}

#[tokio::test]
async fn diag_l7_request_helpers_error_classification_and_loopback_tls_probe() {
    let req = build_l7_http_get_request("example.org", "/health");
    assert!(req.starts_with("GET /health HTTP/1.1\r\n"));
    assert!(req.contains("Host: example.org\r\n"));

    assert_eq!(desync_mode_from_strategy_opt(None), None);
    assert!(desync_mode_from_strategy_opt(Some(DesyncStrategy::RawSplitSni)).is_some());
    assert_eq!(strategy_label_opt(None), None);
    assert!(strategy_label_opt(Some(DesyncStrategy::RawSplitSni)).is_some());

    for err in [
        TransportError::Auth("bad creds".into()),
        TransportError::TlsCert("expired".into()),
        TransportError::Timeout("timeout".into()),
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )),
        TransportError::Protocol("bad frame".into()),
    ] {
        assert!(!classify_outer_transport_err(err).into_message().is_empty());
    }

    // Loopback TLS L7 probe returning HTTP 200 OK
    let Ok((cert_pem, server_config)) =
        crate::hysteria2::tests::build_loopback_tls_fixture(false)
    else {
        panic!("cert");
    };
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let srv = tokio::spawn(async move {
        if let Ok((sock, _)) = listener.accept().await {
            if let Ok(mut tls_sock) = acceptor.accept(sock).await {
                let mut buf = [0u8; 512];
                let _ = tls_sock.read(&mut buf).await;
                let _ = tls_sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls_sock.shutdown().await;
            }
        }
    });
    let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
        panic!("connect");
    };
    let mut tls_prof = TlsClientProfile::default();
    tls_prof.extra_roots_pem.push(cert_pem);
    let Ok(mut tls_stream) =
        connect_tls_stream(tcp, "localhost", &tls_prof, Duration::from_secs(2)).await
    else {
        panic!("connect_tls_stream failed");
    };
    let spec = L7ProbeSpec {
        http_path: "/".to_string(),
        ok_http_statuses: vec![200],
        geo_block_markers: Vec::new(),
        check_geo_block: true,
        check_body_20kb: false,
    };
    let outcome =
        probe_tls_http_l7(&mut tls_stream, "localhost", &spec, Duration::from_secs(2)).await;
    assert!(outcome.ok);
    assert_eq!(outcome.http_status, Some(200));
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}
