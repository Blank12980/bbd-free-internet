//! Engine-side helpers integrating `PluginRegistry` hooks safely into `BootfiSession`
//! while preserving fail-closed Kill Switch, RFC 1035 DNS, rebinding, and non-blocking invariants.

use bootfi_model::{
    validate_strategy_ir, AppOwner, EngineEvent, IrProtocolContext, NetworkState,
    PluginAttachmentConfig, ProfileConfig, RuntimeCaps, StrategyIr, TransportProto,
};
use bootfi_plugin_api::{
    PacketAction, PacketDirection, PacketLayer, PacketMeta, PacketProto, PluginDnsFilterRequest,
    PluginDnsFilterResponse, PluginDnsResolveRequest, PluginDnsResolveResponse, PluginEventNotice,
    PluginPolicyRequest, PluginStrategyRequest, StreamMeta,
};
use bootfi_plugin_host::PluginRegistry;
use bootfi_policy::{apply_plugin_policy_advisory, PolicyDecision};
use bootfi_transport::{has_dns_rebinding_answer, parse_dns_question, PluginObfsStream};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Outcome of running `DnsHook::resolve_dns` before upstream query execution.
pub enum PluginDnsPreResult {
    Pass,
    ReplyBytes(Vec<u8>),
    RewriteDohUrl(String),
}

pub(super) fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(super) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { val(chunk[2])? };
        let d = if d_pad { 0 } else { val(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !d_pad {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

pub(super) fn validate_plugin_dns_wire(
    query_qid: u16,
    qname: &str,
    qtype: u16,
    wire: &[u8],
    block_rebinding: bool,
) -> bool {
    if wire.len() < 12 || wire.len() > 4096 {
        return false;
    }
    let resp_qid = u16::from_be_bytes([wire[0], wire[1]]);
    if resp_qid != query_qid || (wire[2] & 0x80) == 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    if qdcount != 1 {
        return false;
    }
    match parse_dns_question(wire) {
        Some((_, rname, rtype)) if rtype == qtype && rname.eq_ignore_ascii_case(qname) => {}
        _ => return false,
    }
    !(block_rebinding && has_dns_rebinding_answer(wire, qname))
}

/// Input bundle for `evaluate_plugin_policy_hooks`.
pub struct PluginPolicyHookInput<'a> {
    pub profile: &'a ProfileConfig,
    pub owner: &'a AppOwner,
    pub domain: Option<&'a str>,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub proto: TransportProto,
    pub network: &'a NetworkState,
    pub decision: PolicyDecision,
}

/// Evaluates `PolicyHook` attachments strictly subordinate to `evaluate_policy` with a 150ms bound.
pub async fn evaluate_plugin_policy_hooks(
    registry: &Arc<PluginRegistry>,
    input: PluginPolicyHookInput<'_>,
) -> (PolicyDecision, Option<String>) {
    let PluginPolicyHookInput {
        profile,
        owner,
        domain,
        dst_ip,
        dst_port,
        proto,
        network,
        mut decision,
    } = input;
    if registry.is_empty() || profile.plugins.is_empty() {
        return (decision, None);
    }
    if matches!(decision, PolicyDecision::Block { .. }) {
        return (decision, None);
    }
    let candidates = match &decision {
        PolicyDecision::AllowCandidates { candidates, .. } => candidates.clone(),
        PolicyDecision::Block { .. } => return (decision, None),
    };
    let app_package = match owner {
        AppOwner::Known { package_name, .. } => Some(package_name.clone()),
        _ => None,
    };
    let req = PluginPolicyRequest {
        app_package,
        domain: domain.map(str::to_string),
        dst_ip: dst_ip.to_string(),
        dst_port,
        proto: match proto {
            TransportProto::Tcp => PacketProto::Tcp,
            TransportProto::Udp => PacketProto::Udp,
        },
        candidates,
        kill_switch: format!("{:?}", profile.kill_switch),
        network_transport: Some(format!("{:?}", network.transport)),
        config_json: String::new(),
    };
    let advisories = match tokio::time::timeout(
        std::time::Duration::from_millis(150),
        registry.invoke_policy(profile.plugins.clone(), req),
    )
    .await
    {
        Ok(list) => list,
        Err(_) => {
            tracing::warn!(dst = %dst_ip, port = dst_port, "policy hook plugin timed out after 150ms");
            return (decision, None);
        }
    };
    let mut strategy_hint = None;
    for adv in advisories {
        let (next, hint) = apply_plugin_policy_advisory(decision, &adv);
        decision = next;
        if strategy_hint.is_none() && hint.is_some() {
            strategy_hint = hint;
        }
        if matches!(decision, PolicyDecision::Block { .. }) {
            break;
        }
    }
    (decision, strategy_hint)
}

/// Input bundle for `run_plugin_dns_resolve`.
pub struct PluginDnsResolveInput<'a> {
    pub attachments: &'a [PluginAttachmentConfig],
    pub query: &'a [u8],
    pub qname: &'a str,
    pub qtype: u16,
    pub app_package: Option<String>,
    pub network_transport: Option<String>,
    pub block_rebinding: bool,
    pub is_strict_dns: bool,
}

/// Runs `DnsHook::resolve_dns` plugins before querying upstream DNS.
pub async fn run_plugin_dns_resolve(
    registry: &Arc<PluginRegistry>,
    input: PluginDnsResolveInput<'_>,
) -> PluginDnsPreResult {
    let PluginDnsResolveInput {
        attachments,
        query,
        qname,
        qtype,
        app_package,
        network_transport,
        block_rebinding,
        is_strict_dns,
    } = input;
    if registry.is_empty() || attachments.is_empty() {
        return PluginDnsPreResult::Pass;
    }
    let Some((qid, _, _)) = parse_dns_question(query) else {
        return PluginDnsPreResult::Pass;
    };
    let req = PluginDnsResolveRequest {
        qname: qname.to_string(),
        qtype,
        wire_query_b64: encode_base64(query),
        app_package,
        network_transport,
        config_json: String::new(),
    };
    match registry.invoke_dns_resolve(attachments.to_vec(), req).await {
        PluginDnsResolveResponse::Pass => PluginDnsPreResult::Pass,
        PluginDnsResolveResponse::BlockNxdomain => {
            if let Some(pkt) = bootfi_transport::build_dns_error_response(query, 3) {
                PluginDnsPreResult::ReplyBytes(pkt)
            } else {
                PluginDnsPreResult::Pass
            }
        }
        PluginDnsResolveResponse::Respond { wire_packet_b64 } => {
            if let Some(bytes) = decode_base64(&wire_packet_b64) {
                if validate_plugin_dns_wire(qid, qname, qtype, &bytes, block_rebinding) {
                    return PluginDnsPreResult::ReplyBytes(bytes);
                }
                tracing::warn!(qname = %qname, "rejected invalid/rebinding DNS plugin response");
            }
            PluginDnsPreResult::Pass
        }
        PluginDnsResolveResponse::RewriteUpstream { doh_url } => {
            if is_strict_dns {
                tracing::warn!(qname = %qname, "rejected DNS plugin RewriteUpstream in Strict mode");
                return PluginDnsPreResult::Pass;
            }
            let trimmed = doh_url.trim();
            if bootfi_model::is_valid_public_https_url(trimmed) {
                PluginDnsPreResult::RewriteDohUrl(trimmed.to_string())
            } else {
                tracing::warn!(qname = %qname, "rejected unsafe DNS plugin RewriteUpstream URL");
                PluginDnsPreResult::Pass
            }
        }
    }
}

/// Runs `DnsHook::filter_dns_response` plugins after receiving an upstream DNS response.
pub async fn run_plugin_dns_filter(
    registry: &Arc<PluginRegistry>,
    attachments: &[PluginAttachmentConfig],
    query: &[u8],
    qname: &str,
    qtype: u16,
    wire_response: Vec<u8>,
    block_rebinding: bool,
) -> Vec<u8> {
    if registry.is_empty() || attachments.is_empty() || wire_response.is_empty() {
        return wire_response;
    }
    let Some((qid, _, _)) = parse_dns_question(query) else {
        return wire_response;
    };
    let req = PluginDnsFilterRequest {
        qname: qname.to_string(),
        qtype,
        wire_response_b64: encode_base64(&wire_response),
        config_json: String::new(),
    };
    match registry.invoke_dns_filter(attachments.to_vec(), req).await {
        PluginDnsFilterResponse::Pass => wire_response,
        PluginDnsFilterResponse::BlockNxdomain => {
            bootfi_transport::build_dns_error_response(query, 3).unwrap_or(wire_response)
        }
        PluginDnsFilterResponse::Replace { wire_packet_b64 } => {
            if let Some(bytes) = decode_base64(&wire_packet_b64) {
                if validate_plugin_dns_wire(qid, qname, qtype, &bytes, block_rebinding) {
                    return bytes;
                }
                tracing::warn!(qname = %qname, "rejected invalid/rebinding filtered DNS plugin response");
            }
            wire_response
        }
    }
}

/// Validated strategy decision returned by `StrategyProvider` plugins (IR or fallback fields).
#[derive(Debug, Clone, Default)]
pub struct PluginStrategyDecision {
    pub strategy_ir: Option<StrategyIr>,
    pub desync_mode: Option<String>,
    pub tcp_mss: Option<u16>,
    pub custom_splits: Vec<u16>,
    pub fake_ttl: Option<u8>,
}

/// Input bundle for `request_plugin_strategy_ir`.
pub struct PluginStrategyInput<'a> {
    pub attachments: &'a [PluginAttachmentConfig],
    pub host: Option<&'a str>,
    pub dst_sa: SocketAddr,
    pub proto: TransportProto,
    pub ir_proto: IrProtocolContext,
    pub attempt_index: u32,
    pub app_package: Option<&'a str>,
    pub network_transport: Option<&'a str>,
    pub last_failure: Option<&'a str>,
}

/// Requests and strictly validates a Strategy IR v1 program (or fallback tuning) from `StrategyProvider` plugins.
pub async fn request_plugin_strategy_ir(
    registry: &Arc<PluginRegistry>,
    input: PluginStrategyInput<'_>,
) -> Option<PluginStrategyDecision> {
    let PluginStrategyInput {
        attachments,
        host,
        dst_sa,
        proto,
        ir_proto,
        attempt_index,
        app_package,
        network_transport,
        last_failure,
    } = input;
    if registry.is_empty() || attachments.is_empty() {
        return None;
    }
    let req = PluginStrategyRequest {
        host: host.map(str::to_string),
        dst_ip: dst_sa.ip().to_string(),
        dst_port: dst_sa.port(),
        proto: match proto {
            TransportProto::Tcp => PacketProto::Tcp,
            TransportProto::Udp => PacketProto::Udp,
        },
        attempt_index,
        app_package: app_package.map(str::to_string),
        network_transport: network_transport.map(str::to_string),
        last_failure: last_failure.map(str::to_string),
        config_json: String::new(),
    };
    let resp = registry.invoke_strategy(attachments.to_vec(), req).await?;
    let strategy_ir = resp.strategy_ir_hex.as_deref().and_then(|raw| {
        let ir = StrategyIr::from_canonical_str(raw.trim()).ok()?;
        validate_strategy_ir(&ir, RuntimeCaps::ANDROID_NON_ROOT, ir_proto).ok()?;
        Some(ir)
    });
    let has_fallback = resp.desync_mode.is_some()
        || resp.tcp_mss.is_some()
        || !resp.custom_splits.is_empty()
        || resp.fake_ttl.is_some();
    if strategy_ir.is_none() && !has_fallback {
        return None;
    }
    Some(PluginStrategyDecision {
        strategy_ir,
        desync_mode: resp.desync_mode,
        tcp_mss: resp.tcp_mss,
        custom_splits: resp.custom_splits,
        fake_ttl: resp.fake_ttl,
    })
}

/// Applies `PacketFilter` plugins to an outbound UDP datagram payload.
pub async fn apply_plugin_packet_filter_udp(
    registry: &Arc<PluginRegistry>,
    attachments: &[PluginAttachmentConfig],
    outbound: bool,
    layer: PacketLayer,
    dst_sa: SocketAddr,
    node_id: &str,
    data: Vec<u8>,
) -> Option<Vec<u8>> {
    if registry.is_empty() || attachments.is_empty() {
        return Some(data);
    }
    let meta = PacketMeta {
        direction: if outbound {
            PacketDirection::Outbound
        } else {
            PacketDirection::Inbound
        },
        proto: PacketProto::Udp,
        layer,
        host: None,
        dst_ip: dst_sa.ip().to_string(),
        dst_port: dst_sa.port(),
        node_id: Some(node_id.to_string()),
        app_package: None,
        packet_index: 0,
    };
    let res = if outbound {
        registry
            .invoke_packet_outbound(attachments.to_vec(), meta, data.clone())
            .await
    } else {
        registry
            .invoke_packet_inbound(attachments.to_vec(), meta, data.clone())
            .await
    };
    match res {
        Ok(PacketAction::PassThrough) => Some(data),
        Ok(PacketAction::Drop) => None,
        Ok(PacketAction::Modified(next)) => Some(next),
        Err(e) => {
            tracing::warn!(error = %e, "packet filter plugin error; passing original payload");
            Some(data)
        }
    }
}

/// Input bundle for `maybe_wrap_plugin_stream`.
pub struct PluginStreamWrapInput<'a> {
    pub attachments: &'a [PluginAttachmentConfig],
    pub flow_id: u64,
    pub host: Option<&'a str>,
    pub dst_sa: SocketAddr,
    pub node_id: &'a str,
    pub app_package: Option<&'a str>,
}

/// Wraps a stream with the highest-priority matching `StreamTransform` plugin, if any.
pub fn maybe_wrap_plugin_stream<S>(
    stream: S,
    registry: &PluginRegistry,
    input: PluginStreamWrapInput<'_>,
) -> Option<PluginObfsStream<S>> {
    let PluginStreamWrapInput {
        attachments,
        flow_id,
        host,
        dst_sa,
        node_id,
        app_package,
    } = input;
    if registry.is_empty() || attachments.is_empty() {
        return None;
    }
    let meta = StreamMeta {
        flow_id,
        host: host.map(str::to_string),
        dst_ip: dst_sa.ip().to_string(),
        dst_port: dst_sa.port(),
        node_id: Some(node_id.to_string()),
        app_package: app_package.map(str::to_string),
    };
    match PluginObfsStream::open_with_registry(stream, registry, attachments, &meta) {
        Ok(opt) => opt,
        Err(e) => {
            tracing::warn!(error = %e, "failed to open StreamTransform plugin");
            None
        }
    }
}

/// Sends a sanitized read-only `EngineEvent` to observer plugins without ever blocking the loop.
pub fn try_emit_plugin_event(tx: &mpsc::Sender<PluginEventNotice>, ev: &EngineEvent) {
    if let Ok(summary_json) = serde_json::to_string(&ev.kind) {
        let notice = PluginEventNotice {
            timestamp_ms: ev.timestamp_ms,
            session_id: ev.session_id,
            network_generation: ev.network_generation,
            policy_version: ev.policy_version,
            event_kind: format!("{:?}", ev.kind)
                .split([' ', '{', '('])
                .next()
                .unwrap_or("event")
                .to_string(),
            summary_json,
        };
        let _ = tx.try_send(notice);
    }
}
