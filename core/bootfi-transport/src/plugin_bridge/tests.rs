//! Bridge connecting `bootfi-plugin-host` sandboxes with BootFI's protected sockets,
//! DoH resolver, async streaming traits, and subscription parser.

use crate::proxy::ProxyTarget;
use bootfi_model::{PluginAttachmentConfig, PluginNodeConfig, SecretBundle};
use bootfi_plugin_api::{
    PluginError, PluginParsedNode, PluginProbeRequest, PluginProbeResponse,
    PluginSubscriptionParseRequest, StreamMeta, TransportDialRequest,
};
use bootfi_plugin_host::{PluginNetBridge, PluginRegistry};
use std::sync::Arc;
use std::time::Duration;

use super::net_bridge::*;
use super::stream::*;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct XorStreamTransform(u8);

impl bootfi_plugin_api::PluginStreamInstance for XorStreamTransform {
    fn transform_outbound(&mut self, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        Ok(input.iter().map(|b| b ^ self.0).collect())
    }

    fn transform_inbound(&mut self, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        Ok(input.iter().map(|b| b ^ self.0).collect())
    }
}

#[tokio::test]
async fn plugin_obfs_stream_roundtrips_multi_chunk_payload_without_double_encode() {
    let (client, mut server) = tokio::io::duplex(256);
    let mut obfs = PluginObfsStream::new(client, Box::new(XorStreamTransform(0x3c)));
    let payload: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
    let expected_wire: Vec<u8> = payload.iter().map(|b| b ^ 0x3c).collect();

    let peer = tokio::spawn(async move {
        let mut recv = vec![0u8; expected_wire.len()];
        server
            .read_exact(&mut recv)
            .await
            .unwrap_or_else(|e| panic!("server read: {e}"));
        assert_eq!(recv, expected_wire);
        server
            .write_all(&recv)
            .await
            .unwrap_or_else(|e| panic!("server write: {e}"));
        server
            .shutdown()
            .await
            .unwrap_or_else(|e| panic!("server shutdown: {e}"));
    });

    obfs.write_all(&payload)
        .await
        .unwrap_or_else(|e| panic!("client write: {e}"));
    obfs.flush()
        .await
        .unwrap_or_else(|e| panic!("client flush: {e}"));
    let mut echoed = vec![0u8; payload.len()];
    obfs.read_exact(&mut echoed)
        .await
        .unwrap_or_else(|e| panic!("client read: {e}"));
    assert_eq!(echoed, payload);
    peer.await.unwrap_or_else(|e| panic!("peer join: {e}"));
}

struct EchoNativePlugin(bootfi_plugin_api::PluginManifest);

impl bootfi_plugin_api::BootfiPlugin for EchoNativePlugin {
    fn manifest(&self) -> &bootfi_plugin_api::PluginManifest {
        &self.0
    }
    fn open_stream(
        &self,
        _meta: &StreamMeta,
    ) -> Result<Box<dyn bootfi_plugin_api::PluginStreamInstance>, PluginError> {
        Ok(Box::new(XorStreamTransform(0x11)))
    }
    fn dial_tcp(
        &self,
        _req: &TransportDialRequest,
    ) -> Result<Box<dyn bootfi_plugin_api::PluginTransportStream>, PluginError> {
        struct LoopTcp(Vec<u8>);
        impl bootfi_plugin_api::PluginTransportStream for LoopTcp {
            fn send(&mut self, data: &[u8]) -> Result<usize, PluginError> {
                self.0.extend_from_slice(data);
                Ok(data.len())
            }
            fn recv(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
                if self.0.is_empty() {
                    return Err(PluginError::WouldBlock);
                }
                let n = max_len.min(self.0.len());
                Ok(self.0.drain(..n).collect())
            }
        }
        Ok(Box::new(LoopTcp(Vec::new())))
    }
    fn dial_udp(
        &self,
        _req: &TransportDialRequest,
    ) -> Result<Box<dyn bootfi_plugin_api::PluginTransportDatagram>, PluginError> {
        struct LoopUdp(Option<Vec<u8>>);
        impl bootfi_plugin_api::PluginTransportDatagram for LoopUdp {
            fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError> {
                self.0 = Some(data.to_vec());
                Ok(data.len())
            }
            fn recv_dgram(&mut self, _max_len: usize) -> Result<Vec<u8>, PluginError> {
                Ok(self.0.take().unwrap_or_default())
            }
        }
        Ok(Box::new(LoopUdp(None)))
    }
    fn probe_transport(
        &self,
        _req: &PluginProbeRequest,
    ) -> Result<PluginProbeResponse, PluginError> {
        Ok(PluginProbeResponse {
            ok: true,
            rtt_ms: Some(4),
            tcp: true,
            udp: true,
            ipv4: true,
            ..Default::default()
        })
    }
    fn parse_subscription(
        &self,
        _req: &PluginSubscriptionParseRequest,
    ) -> Result<bootfi_plugin_api::PluginSubscriptionParseResponse, PluginError> {
        Ok(bootfi_plugin_api::PluginSubscriptionParseResponse {
            uris: vec!["socks5://1.1.1.1:1080".to_string()],
            nodes: vec![PluginParsedNode {
                name: "n1".to_string(),
                protocol: "socks5".to_string(),
                ..Default::default()
            }],
            warnings: vec!["warn".to_string()],
        })
    }
}

fn echo_manifest() -> bootfi_plugin_api::PluginManifest {
    use bootfi_plugin_api::{PluginCapability, PluginHookKind};
    bootfi_plugin_api::PluginManifest {
        format: bootfi_plugin_api::PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: bootfi_plugin_api::PLUGIN_ABI_VERSION,
        id: "org.bootfi.bridge.echo".to_string(),
        name: "Echo".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Echo".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: None,
        capabilities: vec![
            PluginCapability::TransportTcp,
            PluginCapability::TransportUdp,
            PluginCapability::StreamTransform,
            PluginCapability::SubscriptionParser,
        ],
        hooks: vec![
            PluginHookKind::TransportTcp,
            PluginHookKind::TransportUdp,
            PluginHookKind::StreamTransform,
            PluginHookKind::SubscriptionParser,
        ],
        config_schema: Vec::new(),
        network_scope: Default::default(),
        limits: Default::default(),
        min_core_version: None,
        wasm_sha256_hex: String::new(),
    }
}

#[test]
fn transport_plugin_net_bridge_and_error_mapping() {
    let bridge = TransportPluginNetBridge::new(
        Arc::new(crate::socket::NoopProtector),
        vec![b"pem".to_vec()],
    );
    assert!(bridge.protect_fd(1).is_ok());
    assert_eq!(bridge.extra_roots_pem().len(), 1);
    assert!(!bridge.allow_loopback_for_test());
    assert!(matches!(
        bridge.resolve_public_addrs("93.184.216.34", 443, false, Duration::from_secs(1)),
        Ok(v) if v.len() == 1
    ));
    assert!(matches!(
        bridge.resolve_public_addrs("192.168.1.1", 443, false, Duration::from_secs(1)),
        Err(PluginError::SsrfBlocked(_))
    ));
    assert!(matches!(
        bridge.resolve_public_addrs(
            "2606:2800:220:1:248:1893:25c8:1946",
            443,
            false,
            Duration::from_secs(1)
        ),
        Err(PluginError::ScopeDenied(_))
    ));
    let loop_bridge = bridge.with_loopback_for_test(true);
    assert!(loop_bridge.allow_loopback_for_test());
    assert!(loop_bridge
        .resolve_public_addrs("127.0.0.1", 8080, false, Duration::from_secs(1))
        .is_ok());

    for err in [
        PluginError::Timeout("t".into()),
        PluginError::CapabilityDenied("c".into()),
        PluginError::ScopeDenied("s".into()),
        PluginError::SsrfBlocked("ssrf".into()),
        PluginError::Untrusted("u".into()),
        PluginError::SignatureInvalid("sig".into()),
        PluginError::InvalidManifest("m".into()),
        PluginError::InvalidId("id".into()),
        PluginError::InvalidBundle("b".into()),
        PluginError::Config("cfg".into()),
        PluginError::NotFound("nf".into()),
        PluginError::Unsupported("un".into()),
        PluginError::Io("io".into()),
        PluginError::WouldBlock,
        PluginError::AbiMismatch("abi".into()),
        PluginError::Protocol("p".into()),
        PluginError::WasmCompile("wc".into()),
        PluginError::WasmTrap("wt".into()),
        PluginError::ResourceLimit("rl".into()),
    ] {
        assert!(!map_plugin_err(err).to_string().is_empty());
    }
}

#[tokio::test]
async fn plugin_transport_tcp_udp_probe_open_and_subscription_roundtrip() {
    let reg = Arc::new(PluginRegistry::new());
    reg.register_native(Arc::new(EchoNativePlugin(echo_manifest())));
    let cfg = PluginNodeConfig {
        plugin_id: "org.bootfi.bridge.echo".to_string(),
        config_json: String::new(),
        secret_refs: std::collections::BTreeMap::new(),
        supports_tcp: true,
        supports_udp: true,
        is_encrypted_tunnel: false,
        allow_ipv6: false,
        remote_dns: false,
        desync_mode: Default::default(),
    };
    let secrets = SecretBundle::default();
    let target = ProxyTarget::Domain {
        host: "example.org".to_string(),
        port: 443,
    };

    let mut tcp = connect_plugin_transport_tcp(
        Arc::clone(&reg),
        &cfg,
        &target,
        &secrets,
        Duration::from_secs(1),
    )
    .await
    .unwrap_or_else(|e| panic!("tcp dial: {e}"));
    tcp.write_all(b"ping")
        .await
        .unwrap_or_else(|e| panic!("tcp write: {e}"));
    tcp.flush()
        .await
        .unwrap_or_else(|e| panic!("tcp flush: {e}"));
    let mut buf = [0u8; 4];
    tcp.read_exact(&mut buf)
        .await
        .unwrap_or_else(|e| panic!("tcp read: {e}"));
    assert_eq!(&buf, b"ping");
    tcp.shutdown()
        .await
        .unwrap_or_else(|e| panic!("tcp shutdown: {e}"));

    let udp = connect_plugin_transport_udp(
        Arc::clone(&reg),
        &cfg,
        &target,
        &secrets,
        Duration::from_secs(1),
    )
    .await
    .unwrap_or_else(|e| panic!("udp dial: {e}"));
    udp.send(b"dgram".to_vec())
        .await
        .unwrap_or_else(|e| panic!("udp send: {e}"));
    let got = udp
        .recv(16)
        .await
        .unwrap_or_else(|e| panic!("udp recv: {e}"));
    assert_eq!(got, b"dgram");

    let probe = probe_plugin_transport(Arc::clone(&reg), &cfg, &secrets, Duration::from_secs(1))
        .await
        .unwrap_or_else(|e| panic!("probe: {e}"));
    assert!(probe.ok);

    // Disabled/missing error branches
    let mut no_tcp = cfg.clone();
    no_tcp.supports_tcp = false;
    assert!(connect_plugin_transport_tcp(
        Arc::clone(&reg),
        &no_tcp,
        &target,
        &secrets,
        Duration::from_secs(1)
    )
    .await
    .is_err());
    let mut no_udp = cfg.clone();
    no_udp.supports_udp = false;
    assert!(connect_plugin_transport_udp(
        Arc::clone(&reg),
        &no_udp,
        &target,
        &secrets,
        Duration::from_secs(1)
    )
    .await
    .is_err());
    let missing = PluginNodeConfig {
        plugin_id: "org.bootfi.missing".to_string(),
        config_json: String::new(),
        secret_refs: std::collections::BTreeMap::new(),
        supports_tcp: true,
        supports_udp: true,
        is_encrypted_tunnel: false,
        allow_ipv6: false,
        remote_dns: false,
        desync_mode: Default::default(),
    };
    assert!(connect_plugin_transport_tcp(
        Arc::clone(&reg),
        &missing,
        &target,
        &secrets,
        Duration::from_secs(1)
    )
    .await
    .is_err());
    assert!(connect_plugin_transport_udp(
        Arc::clone(&reg),
        &missing,
        &target,
        &secrets,
        Duration::from_secs(1)
    )
    .await
    .is_err());
    assert!(
        probe_plugin_transport(Arc::clone(&reg), &missing, &secrets, Duration::from_secs(1))
            .await
            .is_err()
    );

    let (c, _s) = tokio::io::duplex(64);
    let atts = vec![PluginAttachmentConfig {
        plugin_id: "org.bootfi.bridge.echo".to_string(),
        enabled: true,
        priority: 1,
        enabled_hooks: vec![
            bootfi_plugin_api::PluginHookKind::StreamTransform,
            bootfi_plugin_api::PluginHookKind::SubscriptionParser,
        ],
        config_json: String::new(),
        secret_refs: std::collections::BTreeMap::new(),
        target_domains: Vec::new(),
        target_node_ids: Vec::new(),
    }];
    let opened = PluginObfsStream::open_with_registry(c, &reg, &atts, &StreamMeta::default())
        .unwrap_or_else(|e| panic!("open_with_registry: {e}"));
    assert!(opened.is_some());

    let (uris, nodes, warns) = parse_subscription_with_plugins(
        Arc::clone(&reg),
        atts,
        "raw".to_string(),
        Some("https://example.org/sub".to_string()),
        10,
    )
    .await;
    assert_eq!(uris.len(), 1);
    assert_eq!(nodes.len(), 1);
    assert_eq!(warns.len(), 1);
}
