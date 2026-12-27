use crate::error::TransportError;
use base64::Engine as _;
use bootfi_model::{WasmAbiMode, WasmTransportConfig};
use ring::rand::SystemRandom;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::stream::*;
use super::verify::*;
use super::water_exec::*;
use super::water_host::*;

use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::net::TcpListener;

/// Minimal valid WebAssembly binary (no imports, 2 memory pages = 128 KiB) exporting:
/// - `memory`
/// - `water_transform_outbound(in_ptr, in_len, out_ptr, out_cap) -> in_len` (XOR 0x5A)
/// - `water_transform_inbound(in_ptr, in_len, out_ptr, out_cap) -> in_len` (XOR 0x5A)
fn build_xor_wasm_module() -> Vec<u8> {
    fn push_uleb(out: &mut Vec<u8>, mut val: usize) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }
    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb(out, payload.len());
        out.extend_from_slice(payload);
    }
    fn push_name(out: &mut Vec<u8>, name: &str) {
        push_uleb(out, name.len());
        out.extend_from_slice(name.as_bytes());
    }

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section (1): func (i32, i32, i32, i32) -> i32
    push_section(&mut wasm, 1, &[1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    // Function section (3): 1 func using type 0
    push_section(&mut wasm, 3, &[1, 0]);
    // Memory section (5): 1 memory, min=2 pages, max=4 pages
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    // Export section (7): memory, water_transform_outbound, water_transform_inbound
    let mut exp = vec![3];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "water_transform_outbound");
    exp.extend_from_slice(&[0x00, 0x00]);
    push_name(&mut exp, "water_transform_inbound");
    exp.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut wasm, 7, &exp);

    // Code body: local 4 = i = 0; loop while i < in_len: out[i] = in[i] ^ 0x5A; return in_len;
    // Returns -1 if in_len > out_cap.
    let body: Vec<u8> = vec![
        1, 1, 0x7f, // 1 local group: i32 i (idx 4)
        // if in_len > out_cap { return -1; }
        0x20, 0x01, // local.get in_len
        0x20, 0x03, // local.get out_cap
        0x4b, // i32.gt_u
        0x04, 0x40, // if
        0x41, 0x7f, // i32.const -1
        0x0f, // return
        0x0b, // end
        // block $exit
        0x02, 0x40, // loop $top
        0x03, 0x40, 0x20, 0x04, // local.get i
        0x20, 0x01, // local.get in_len
        0x4f, // i32.ge_u
        0x0d, 0x01, // br_if $exit
        // store8(out_ptr + i, load8_u(in_ptr + i) ^ 0x5a)
        0x20, 0x02, 0x20, 0x04, 0x6a, // out_ptr + i
        0x20, 0x00, 0x20, 0x04, 0x6a, // in_ptr + i
        0x2d, 0x00, 0x00, // i32.load8_u
        0x41, 0xda, 0x00, // i32.const 0x5a (signed LEB128!)
        0x73, // i32.xor
        0x3a, 0x00, 0x00, // i32.store8
        // i = i + 1
        0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c, 0x00, // br $top
        0x0b, // end loop
        0x0b, // end block
        0x20, 0x01, // local.get in_len
        0x0b, // end func
    ];
    let mut code_sec = vec![1];
    push_uleb(&mut code_sec, body.len());
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);
    wasm
}

fn build_infinite_loop_wasm_module() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    wasm.extend_from_slice(&[1, 9, 1, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // type
    wasm.extend_from_slice(&[3, 2, 1, 0]); // func
    wasm.extend_from_slice(&[5, 4, 1, 0x01, 0x02, 0x04]); // mem 2..4 pages
    let mut exp = vec![2, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00, 24]);
    exp.extend_from_slice(b"water_transform_outbound");
    exp.extend_from_slice(&[0x00, 0x00]);
    wasm.push(7);
    wasm.push(exp.len() as u8);
    wasm.extend_from_slice(&exp);
    // loop { br 0 }
    let body = [0u8, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b];
    wasm.push(10);
    wasm.push((body.len() + 2) as u8);
    wasm.push(1);
    wasm.push(body.len() as u8);
    wasm.extend_from_slice(&body);
    wasm
}

fn sign_cfg(wasm: &[u8]) -> WasmTransportConfig {
    let rng = SystemRandom::new();
    let Ok(pkcs8) = Ed25519KeyPair::generate_pkcs8(&rng) else {
        panic!("keygen failed");
    };
    let Ok(kp) = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) else {
        panic!("from_pkcs8 failed");
    };
    let sig = kp.sign(wasm);
    WasmTransportConfig {
        upstream_url: "wss://relay.example.com/water".to_string(),
        module_base64: base64::engine::general_purpose::STANDARD.encode(wasm),
        signature_hex: hex::encode(sig.as_ref()),
        trusted_signer_pubkeys_hex: vec![hex::encode(kp.public_key().as_ref())],
        abi_mode: WasmAbiMode::ByteFilter,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: bootfi_model::TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_memory_bytes: 4 * 1024 * 1024,
        fuel_per_call: 50_000,
    }
}

#[test]
fn wasm_signature_verification_and_fuel_sandbox() {
    let wasm = build_xor_wasm_module();
    let cfg = sign_cfg(&wasm);
    let verified = match verify_signed_wasm_module(&cfg) {
        Ok(v) => v,
        Err(e) => panic!("expected valid signature: {e}"),
    };
    let mut tr = match WasmStreamTransform::instantiate(
        &verified,
        cfg.max_memory_bytes,
        cfg.fuel_per_call,
    ) {
        Ok(t) => t,
        Err(e) => panic!("instantiate failed: {e}"),
    };
    let out = match tr.transform_outbound(b"hello") {
        Ok(v) => v,
        Err(e) => panic!("outbound failed: {e}"),
    };
    assert_eq!(out, b"hello".iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>());
    let back = match tr.transform_inbound(&out) {
        Ok(v) => v,
        Err(e) => panic!("inbound failed: {e}"),
    };
    assert_eq!(back, b"hello");

    // Tamper 1 byte -> MUST reject signature.
    let mut tampered_bytes = wasm.clone();
    tampered_bytes[wasm.len() - 2] ^= 0x01;
    let mut tampered = cfg.clone();
    tampered.module_base64 = base64::engine::general_purpose::STANDARD.encode(&tampered_bytes);
    assert!(matches!(
        verify_signed_wasm_module(&tampered),
        Err(TransportError::Auth(_))
    ));

    // Wrong pinned key -> MUST reject.
    let mut wrong_key = cfg.clone();
    wrong_key.trusted_signer_pubkeys_hex = vec!["00".repeat(32)];
    assert!(matches!(
        verify_signed_wasm_module(&wrong_key),
        Err(TransportError::Auth(_))
    ));

    // Infinite loop module -> MUST trap cleanly on fuel limit.
    let loop_wasm = build_infinite_loop_wasm_module();
    let loop_cfg = sign_cfg(&loop_wasm);
    let Ok(loop_ver) = verify_signed_wasm_module(&loop_cfg) else {
        panic!("verify loop failed");
    };
    let mut loop_tr = match WasmStreamTransform::instantiate(&loop_ver, 4 * 1024 * 1024, 10_000) {
        Ok(t) => t,
        Err(e) => panic!("instantiate loop failed: {e}"),
    };
    assert!(loop_tr.transform_outbound(b"x").is_err());
}

#[tokio::test]
async fn wasm_stream_transforms_bytes_over_loopback_tcp() {
    let wasm = build_xor_wasm_module();
    let cfg = sign_cfg(&wasm);
    let Ok(verified) = verify_signed_wasm_module(&cfg) else {
        panic!("verify failed");
    };
    let Ok(tr) = WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, 200_000) else {
        panic!("instantiate failed");
    };

    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr failed");
    };
    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return Vec::new();
        };
        let mut buf = [0u8; 64];
        let Ok(n) = s.read(&mut buf).await else {
            return Vec::new();
        };
        let _ = s.write_all(&buf[..n]).await;
        buf[..n].to_vec()
    });

    let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
        panic!("connect failed");
    };
    let mut ws = WasmTransportStream::new(tcp, tr);
    if let Err(e) = ws.write_all(b"bootfi-water").await {
        panic!("write failed: {e}");
    }
    let _ = ws.flush().await;
    let mut got = [0u8; 12];
    if let Err(e) = ws.read_exact(&mut got).await {
        panic!("read failed: {e}");
    }
    assert_eq!(&got, b"bootfi-water");
    let wire = srv.await.unwrap_or_default();
    assert_eq!(
        wire,
        b"bootfi-water"
            .iter()
            .map(|b| b ^ 0x5a)
            .collect::<Vec<u8>>()
    );
}

fn build_water_v1_dialer_module() -> Vec<u8> {
    fn push_uleb(out: &mut Vec<u8>, mut val: usize) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }
    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb(out, payload.len());
        out.extend_from_slice(payload);
    }
    fn push_name(out: &mut Vec<u8>, name: &str) {
        push_uleb(out, name.len());
        out.extend_from_slice(name.as_bytes());
    }

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section (1):
    // 0: () -> i32
    // 1: (i32, i32, i32) -> i32
    // 2: (i32, i32) -> i32
    // 3: (i32, i32, i32, i32) -> i32
    push_section(
        &mut wasm,
        1,
        &[
            4, 0x60, 0, 1, 0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
        ],
    );
    // Import section (2): water.{dial_upstream, sock_write, sock_read, random_bytes}
    let mut imp = vec![4];
    push_name(&mut imp, "water");
    push_name(&mut imp, "dial_upstream");
    imp.extend_from_slice(&[0x00, 0x00]); // func idx 0 -> type 0
    push_name(&mut imp, "water");
    push_name(&mut imp, "sock_write");
    imp.extend_from_slice(&[0x00, 0x01]); // func idx 1 -> type 1
    push_name(&mut imp, "water");
    push_name(&mut imp, "sock_read");
    imp.extend_from_slice(&[0x00, 0x01]); // func idx 2 -> type 1
    push_name(&mut imp, "water");
    push_name(&mut imp, "random_bytes");
    imp.extend_from_slice(&[0x00, 0x02]); // func idx 3 -> type 2
    push_section(&mut wasm, 2, &imp);
    // Function section (3): 1 defined func (idx 4) -> type 3
    push_section(&mut wasm, 3, &[1, 3]);
    // Memory section (5): min=2 pages, max=4 pages
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    // Export section (7): memory, water_exchange
    let mut exp = vec![2];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "water_exchange");
    exp.extend_from_slice(&[0x00, 0x04]);
    push_section(&mut wasm, 7, &exp);
    // Code body for water_exchange(in_ptr=0, in_len=1, out_ptr=2, out_cap=3) -> i32:
    // Calls random_bytes(40960, 4), dial_upstream() -> h(local 4),
    // sock_write(h, in_ptr, in_len), sock_read(h, out_ptr, out_cap) -> return read len.
    let body: Vec<u8> = vec![
        1, 1, 0x7f, // local 4: handle
        // _ = random_bytes(40960, 4)
        0x41, 0x80, 0xc0, 0x02, // i32.const 40960 (ULEB/SLEB: 0xa000 = 40960)
        0x41, 0x04, // i32.const 4
        0x10, 0x03, // call random_bytes
        0x1a, // drop
        // handle = dial_upstream()
        0x10, 0x00, // call dial_upstream
        0x21, 0x04, // local.set 4
        // _ = sock_write(handle, in_ptr, in_len)
        0x20, 0x04, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, // call sock_write
        0x1a, // drop
        // return sock_read(handle, out_ptr, out_cap)
        0x20, 0x04, 0x20, 0x02, 0x20, 0x03, 0x10, 0x02, // call sock_read
        0x0b,
    ];
    let mut code_sec = vec![1];
    push_uleb(&mut code_sec, body.len());
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);
    wasm
}

fn build_unauthorized_import_wasm_module() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]); // type () -> i32
    let mut imp = vec![1, 21];
    imp.extend_from_slice(b"wasi_snapshot_preview1");
    imp[1] = 22;
    imp.push(8);
    imp.extend_from_slice(b"fd_write");
    imp.extend_from_slice(&[0x00, 0x00]);
    wasm.push(2);
    wasm.push(imp.len() as u8);
    wasm.extend_from_slice(&imp);
    wasm.extend_from_slice(&[5, 4, 1, 0x01, 0x02, 0x04]);
    let mut exp = vec![1, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    wasm.push(7);
    wasm.push(exp.len() as u8);
    wasm.extend_from_slice(&exp);
    wasm
}

#[tokio::test]
async fn water_v1_capability_sandbox_echoes_and_enforces_security_boundaries() {
    let wasm = build_water_v1_dialer_module();
    let mut cfg = sign_cfg(&wasm);
    cfg.abi_mode = WasmAbiMode::WaterV1;

    // Public API MUST reject private/loopback upstream URLs (SSRF guard).
    cfg.upstream_url = "tcp://127.0.0.1:443".to_string();
    assert!(matches!(
        parse_and_validate_water_upstream(&cfg.upstream_url),
        Err(TransportError::InvalidConfig(_))
    ));
    assert!(matches!(
        parse_and_validate_water_upstream("tcp://10.0.0.1:443"),
        Err(TransportError::InvalidConfig(_))
    ));
    assert!(matches!(
        execute_water_v1_exchange(
            &cfg,
            b"ping".to_vec(),
            Duration::from_secs(1),
            Arc::new(crate::NoopProtector)
        )
        .await,
        Err(TransportError::InvalidConfig(_))
    ));

    // Unauthorized import (e.g. WASI) MUST fail with Auth.
    let bad_imp_wasm = build_unauthorized_import_wasm_module();
    let mut bad_imp_cfg = sign_cfg(&bad_imp_wasm);
    bad_imp_cfg.abi_mode = WasmAbiMode::WaterV1;
    bad_imp_cfg.upstream_url = "tcp://203.0.113.10:443".to_string();
    assert!(matches!(
        execute_water_v1_exchange_inner(
            &bad_imp_cfg,
            b"ping".to_vec(),
            Duration::from_secs(1),
            Arc::new(crate::NoopProtector),
            true,
        )
        .await,
        Err(TransportError::Auth(_))
    ));

    // Signed WaterV1 module running on spawn_blocking over loopback TCP echoes payload.
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("local_addr failed");
    };
    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        if let Ok(n) = s.read(&mut buf).await {
            let mut reply = b"ack:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = s.write_all(&reply).await;
        }
    });
    cfg.upstream_url = format!("tcp://{addr}");
    let res = execute_water_v1_exchange_inner(
        &cfg,
        b"water-v1-ok".to_vec(),
        Duration::from_secs(2),
        Arc::new(crate::NoopProtector),
        true,
    )
    .await;
    let _ = srv.await;
    match res {
        Ok(out) => assert_eq!(out, b"ack:water-v1-ok"),
        Err(e) => panic!("expected WaterV1 loopback echo, got: {e}"),
    }
}

/// Minimal hand-assembled valid WASM binary exporting:
/// - `memory` (2 pages = 128 KiB)
/// - `obfs_encode_packet(in_ptr, in_len, out_ptr, out_cap) -> i32` (XORs each byte with 0x5A)
/// - `obfs_decode_packet(in_ptr, in_len, out_ptr, out_cap) -> i32` (XORs each byte with 0x5A)
/// - `obfs_padding_hint(len) -> i32` (returns 16)
fn build_xor_obfs_wasm_module() -> Vec<u8> {
    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }
    fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }
    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section (id=1): 2 types
    // type 0: (i32, i32, i32, i32) -> i32
    // type 1: (i32) -> i32
    let mut type_sec = vec![2];
    type_sec.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    type_sec.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    push_section(&mut wasm, 1, &type_sec);

    // Function section (id=3): 3 functions -> [type 0, type 0, type 1]
    push_section(&mut wasm, 3, &[3, 0, 0, 1]);

    // Memory section (id=5): 1 memory, min=2 pages
    push_section(&mut wasm, 5, &[1, 0x00, 2]);

    // Export section (id=7): memory, obfs_encode_packet (fn 0), obfs_decode_packet (fn 1), obfs_padding_hint (fn 2)
    let mut exp = vec![4];
    push_str(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0]);
    push_str(&mut exp, "obfs_encode_packet");
    exp.extend_from_slice(&[0x00, 0]);
    push_str(&mut exp, "obfs_decode_packet");
    exp.extend_from_slice(&[0x00, 1]);
    push_str(&mut exp, "obfs_padding_hint");
    exp.extend_from_slice(&[0x00, 2]);
    push_section(&mut wasm, 7, &exp);

    // XOR loop body: params 0=in_ptr, 1=in_len, 2=out_ptr, 3=out_cap; local 4=i (i32)
    let mut xor_body = Vec::new();
    xor_body.extend_from_slice(&[1, 1, 0x7f]); // 1 local of type i32 (idx 4)
                                               // block $done
    xor_body.extend_from_slice(&[0x02, 0x40]);
    // loop $lp
    xor_body.extend_from_slice(&[0x03, 0x40]);
    // br_if $done (i >= in_len)
    xor_body.extend_from_slice(&[0x20, 4, 0x20, 1, 0x4e, 0x0d, 1]);
    // store8(out_ptr + i, load8_u(in_ptr + i) ^ 0x5A)
    xor_body.extend_from_slice(&[0x20, 2, 0x20, 4, 0x6a]); // out_ptr + i
    xor_body.extend_from_slice(&[0x20, 0, 0x20, 4, 0x6a, 0x2d, 0x00, 0x00]); // i32.load8_u
    xor_body.extend_from_slice(&[0x41, 0xda, 0x00, 0x73]); // i32.const 0x5A (signed LEB128 = 0xda 0x00), i32.xor
    xor_body.extend_from_slice(&[0x3a, 0x00, 0x00]); // i32.store8
                                                     // i = i + 1
    xor_body.extend_from_slice(&[0x20, 4, 0x41, 1, 0x6a, 0x21, 4]);
    // br $lp
    xor_body.extend_from_slice(&[0x0c, 0]);
    // end loop, end block
    xor_body.extend_from_slice(&[0x0b, 0x0b]);
    // return in_len
    xor_body.extend_from_slice(&[0x20, 1, 0x0b]);

    // padding_hint body: return 16
    let pad_body = vec![0, 0x41, 16, 0x0b];

    // Code section (id=10): 3 function bodies
    let mut code_sec = vec![3];
    for body in [&xor_body, &xor_body, &pad_body] {
        push_uleb(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(body);
    }
    push_section(&mut wasm, 10, &code_sec);
    wasm
}

#[test]
#[allow(clippy::expect_used, clippy::unwrap_used)]
fn wasm_obfs_filter_verifies_ed25519_and_roundtrips_packets() {
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let wasm = build_xor_obfs_wasm_module();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
    let pub_hex = hex::encode(kp.public_key().as_ref());
    let sig_hex = hex::encode(kp.sign(&wasm).as_ref());

    // Unsigned / wrong signature must fail closed.
    assert!(
        verify_signed_wasm_bytes(&wasm, &"00".repeat(64), std::slice::from_ref(&pub_hex)).is_err()
    );

    let verified = verify_signed_wasm_bytes(&wasm, &sig_hex, &[pub_hex]).expect("verify");
    let mut filter = WasmObfsFilter::instantiate(&verified, 256 * 1024, 500_000, 0x1234_5678)
        .expect("instantiate obfs");

    let plain = b"WireGuardHandshakePacket-1234";
    let obfs = filter.encode_packet(plain).expect("encode");
    assert_ne!(obfs, plain);
    assert_eq!(obfs.len(), plain.len());
    let decoded = filter.decode_packet(&obfs).expect("decode");
    assert_eq!(decoded, plain);
    assert_eq!(filter.padding_hint(plain.len()), Some(16));
}

#[tokio::test]
async fn iter3_wasm_transport_stream_flushes_pending_write_during_poll_read() {
    let wasm = build_xor_wasm_module();
    let cfg = sign_cfg(&wasm);
    let Ok(verified) = verify_signed_wasm_module(&cfg) else {
        panic!("verify failed");
    };
    let Ok(tr) =
        WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, cfg.fuel_per_call)
    else {
        panic!("instantiate failed");
    };
    let (client, mut server) = tokio::io::duplex(4);
    let mut ws = WasmTransportStream::new(client, tr);
    let payload = b"0123456789abcdef";
    let expected_wire: Vec<u8> = payload.iter().map(|b| b ^ 0x5a).collect();

    let peer = tokio::spawn(async move {
        let mut buf = vec![0u8; payload.len()];
        let _ = server.read_exact(&mut buf).await;
        assert_eq!(buf, expected_wire);
        let _ = server.write_all(&buf).await;
    });

    // Deliberately do NOT call flush() before read_exact().
    if let Err(e) = ws.write_all(payload).await {
        panic!("write_all failed: {e}");
    }
    let mut reply = vec![0u8; payload.len()];
    let read_res = tokio::time::timeout(Duration::from_secs(2), ws.read_exact(&mut reply)).await;
    assert!(matches!(read_res, Ok(Ok(_))));
    assert_eq!(reply, payload);
    let _ = peer.await;
}

#[tokio::test]
async fn wasm_transport_stream_roundtrips_multi_chunk_payload_without_double_encode() {
    let wasm = build_xor_wasm_module();
    let mut cfg = sign_cfg(&wasm);
    cfg.fuel_per_call = 5_000_000;
    let Ok(verified) = verify_signed_wasm_module(&cfg) else {
        panic!("verify failed");
    };
    let Ok(tr) =
        WasmStreamTransform::instantiate(&verified, cfg.max_memory_bytes, cfg.fuel_per_call)
    else {
        panic!("instantiate failed");
    };
    let (client, mut server) = tokio::io::duplex(256);
    let mut ws = WasmTransportStream::new(client, tr);
    let payload: Vec<u8> = (0..8_192usize).map(|i| (i % 251) as u8).collect();
    let expected_wire: Vec<u8> = payload.iter().map(|b| b ^ 0x5a).collect();

    let peer = tokio::spawn(async move {
        let mut buf = vec![0u8; expected_wire.len()];
        if let Err(e) = server.read_exact(&mut buf).await {
            panic!("server read failed: {e}");
        }
        assert_eq!(buf, expected_wire);
        if let Err(e) = server.write_all(&buf).await {
            panic!("server write failed: {e}");
        }
        let _ = server.shutdown().await;
    });

    if let Err(e) = ws.write_all(&payload).await {
        panic!("write failed: {e}");
    }
    if let Err(e) = ws.flush().await {
        panic!("flush failed: {e}");
    }
    let mut reply = vec![0u8; payload.len()];
    if let Err(e) = ws.read_exact(&mut reply).await {
        panic!("read failed: {e}");
    }
    assert_eq!(reply, payload);
    if let Err(e) = peer.await {
        panic!("peer failed: {e}");
    }
}

#[tokio::test]
async fn water_url_validation_and_passthrough_stream_work() {
    assert_eq!(
        parse_and_validate_water_upstream("https://edge.example.com/w").ok(),
        Some(("edge.example.com".to_string(), 443))
    );
    assert_eq!(
        parse_and_validate_water_upstream("wss://[2001:db8::1]:8443/w").ok(),
        Some(("2001:db8::1".to_string(), 8443))
    );
    assert_eq!(
        parse_and_validate_water_upstream("tcp://relay.example.com:9000").ok(),
        Some(("relay.example.com".to_string(), 9000))
    );
    assert!(parse_and_validate_water_upstream("http://edge.example.com").is_err());
    assert!(parse_and_validate_water_upstream("https://user:pw@edge.example.com").is_err());
    assert!(parse_and_validate_water_upstream("https://127.0.0.1:443").is_err());
    assert!(parse_and_validate_water_upstream("https://edge.example.com:0").is_err());
    assert!(parse_and_validate_water_upstream("https://[2001:db8::1").is_err());
    assert!(parse_and_validate_water_upstream("https://[2001:db8::1]bad").is_err());

    let (client, mut server) = tokio::io::duplex(256);
    let mut passthrough = WasmTransportStream::passthrough(client);
    let peer = tokio::spawn(async move {
        let mut buf = [0u8; 5];
        let _ = server.read_exact(&mut buf).await;
        let _ = server.write_all(&buf).await;
        let _ = server.shutdown().await;
    });
    assert!(passthrough.write_all(b"plain").await.is_ok());
    assert!(passthrough.flush().await.is_ok());
    let mut out = [0u8; 5];
    assert!(passthrough.read_exact(&mut out).await.is_ok());
    assert_eq!(&out, b"plain");
    assert!(passthrough.shutdown().await.is_ok());
    let _ = peer.await;
}
