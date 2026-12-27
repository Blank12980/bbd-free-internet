const MAX_BODY_BYTES_V1 = 65536;
const MAX_BODY_BYTES_V2 = 98304; // 96 KiB compressed cap for Telemetry v2
const MAX_EVENTS_PER_BATCH = 100;
const STRATEGY_IR_REGEX = /^v1:(?:[0-9a-f]{2}){2,28}$/;

const BOOLEAN_FIELDS = new Set([
  "metered",
  "dns_hijacked",
  "tcp_ok",
  "tls_ok",
  "http_dpi_redirect",
  "body_ok",
  "quic_ok",
  "ok",
  "is_exploration",
  "has_ipv6",
  "captive_portal",
  "private_dns_active",
  "has_pq_keyshare",
  "has_ech",
  "is_cdn_edge",
  "is_direct_baseline",
]);

const INT_RANGES = {
  ts_ms: [1577836800000, 4102444800000],
  ts_bucket_s: [1577836800, 4102444800],
  probe_seq: [0, 100000],
  attempt_idx: [0, 1000],
  port: [1, 65535],
  http_status: [100, 599],
  mtu: [576, 9000],
  net_gen: [0, 1_000_000_000],
  ch_bytes: [0, 65535],
  tls_alert_code: [0, 255],
  body_probe_kb: [0, 1_000_000],
  tcp_retrans: [0, 100000],
  snd_mss: [0, 65535],
  peer_ttl: [1, 255],
  dpi_hop_est: [0, 64],
  bytes_sent: [0, 10_000_000_000],
  bytes_recv: [0, 10_000_000_000],
  goodput_kbps: [0, 10_000_000_000],
};

const FLOAT_RANGES = {
  rst_latency_ratio: [0, 1000],
  label_confidence: [0, 1],
};

const ALLOWED_FIELDS_V1 = [
  "ts_ms",
  "diag_mode",
  "service_class",
  "port",
  "network_type",
  "ip_family",
  "metered",
  "strategy",
  "best_desync",
  "winning_method",
  "status",
  "root_cause",
  "dns_ms",
  "dns_hijacked",
  "tcp_ok",
  "tcp_rtt_ms",
  "tls_ok",
  "tls_rtt_ms",
  "http_status",
  "http_dpi_redirect",
  "body_probe_kb",
  "body_ok",
  "quic_ok",
  "quic_rtt_ms",
  "ok",
  "error_code",
];

const ALLOWED_V2_TOP = [
  "ts_bucket_s",
  "probe_seq",
  "episode_id",
  "run_mode",
  "is_exploration",
];

const ALLOWED_V2_GROUPS = {
  net: [
    "transport",
    "ip_family",
    "mtu",
    "has_ipv6",
    "captive_portal",
    "private_dns_active",
    "net_gen",
    "metered",
  ],
  target: [
    "service_class",
    "protocol",
    "port_class",
    "port",
    "ch_bytes",
    "has_pq_keyshare",
    "has_ech",
    "is_cdn_edge",
  ],
  action: [
    "method",
    "strategy_ir",
    "legacy_name",
    "attempt_idx",
    "is_direct_baseline",
  ],
  outcome: [
    "ok",
    "status",
    "fail_kind",
    "fail_stage",
    "tls_alert_code",
    "http_status_class",
    "dns_hijacked",
  ],
  metrics: [
    "dns_ms",
    "syn_rtt_ms",
    "fail_or_ttfb_ms",
    "rst_latency_ratio",
    "bytes_sent",
    "bytes_recv",
    "tcp_retrans",
    "snd_mss",
    "goodput_kbps",
    "peer_ttl",
    "ttl_source",
    "dpi_hop_est",
  ],
  diag: [
    "diff_outcome",
    "root_cause",
    "label_source",
    "label_confidence",
    "active_layers",
  ],
};

const ALLOWED_BUILD_CHANNELS = new Set(["release", "beta", "research"]);
const ALLOWED_TRANSPORTS = new Set(["wifi", "cellular", "ethernet", "other"]);
const ALLOWED_IP_FAMILIES = new Set(["v4", "v6"]);
const ALLOWED_PROTOCOLS = new Set(["tls", "tls13", "http11", "quic", "wa_noise", "dns", "binary_noise", "other"]);
const ALLOWED_PORT_CLASSES = new Set(["https_443", "http_80", "noise_5222", "dns", "other"]);
const ALLOWED_METHODS = new Set(["direct", "local_ir", "desync_ir", "dpi_lab", "smart_dns", "proxy", "wss_relay", "other"]);
const ALLOWED_STATUSES = new Set([
  "ok_direct", "ok_with_desync", "ok_via_smart_dns", "ok_via_wss_relay", "ok_via_proxy",
  "blocked", "dpi_tls_block", "dpi_throttle_16k", "ip_tcp_blocked", "dns_hijacked",
  "geo_blocked", "waf_blocked", "cert_mitm", "rate_limited", "service_unavailable",
  "network_offline", "inconclusive", "unknown",
]);
const ALLOWED_FAIL_KINDS = new Set([
  "none", "conn_reset", "timeout", "conn_refused", "unexpected_eof", "broken_pipe",
  "tls_error", "cert_error", "dns_error", "rate_limited", "http_403", "http_5xx", "other_error",
]);
const ALLOWED_FAIL_STAGES = new Set(["none", "dns", "tcp", "tls", "http", "body", "quic", "other"]);
const ALLOWED_TTL_SOURCES = new Set(["udp_cmsg", "tcp_info", "icmp", "none", "unknown"]);
const ALLOWED_DIFF_OUTCOMES = new Set([
  "neutral_ok_target_rst", "neutral_ok_target_drop", "domestic_ok_foreign_blocked",
  "both_ok", "both_blocked", "inconclusive", "none", "unknown",
]);
const ALLOWED_ROOT_CAUSES = new Set([
  "none", "tspu_sni_rst", "tspu_sni_drop", "tspu_midstream_16k", "tspu_quic_drop",
  "tspu_http_block", "ip_blackhole", "whitelist_foreign_drop", "dns_poisoned",
  "origin_geo_block", "origin_rate_limit", "local_offline", "path_dpi_tls",
  "path_dpi_16k_throttle", "path_ip_blocked", "service_geo_blocked", "service_rate_limited",
  "network_offline", "dns_hijacked", "inconclusive", "unknown",
]);
const ALLOWED_LABEL_SOURCES = new Set([
  "desync_counterfactual", "signature_rst_ratio", "simulator_ground_truth",
  "heuristic", "inferred", "manual",
]);
const SERVICE_CLASS_REGEX = /^(?:[a-z0-9_]{1,24})$/;
const HTTP_STATUS_CLASS_REGEX = /^[1-5]xx$/;
const SAFE_TOKEN_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
const LAYER_TOKEN_REGEX = /^[a-z0-9_]{1,24}$/;

const STRING_ALLOWLISTS = {
  transport: ALLOWED_TRANSPORTS,
  network_type: ALLOWED_TRANSPORTS,
  ip_family: ALLOWED_IP_FAMILIES,
  protocol: ALLOWED_PROTOCOLS,
  port_class: ALLOWED_PORT_CLASSES,
  method: ALLOWED_METHODS,
  winning_method: ALLOWED_METHODS,
  status: ALLOWED_STATUSES,
  fail_kind: ALLOWED_FAIL_KINDS,
  error_code: ALLOWED_FAIL_KINDS,
  fail_stage: ALLOWED_FAIL_STAGES,
  ttl_source: ALLOWED_TTL_SOURCES,
  diff_outcome: ALLOWED_DIFF_OUTCOMES,
  root_cause: ALLOWED_ROOT_CAUSES,
  label_source: ALLOWED_LABEL_SOURCES,
};


function sanitizeScalar(key, val) {
  if (val === null || val === undefined) return undefined;
  if (key === "active_layers") {
    if (!Array.isArray(val)) return undefined;
    const cleaned = val
      .filter((x) => typeof x === "string")
      .map((x) => x.trim().toLowerCase())
      .filter((x) => LAYER_TOKEN_REGEX.test(x))
      .slice(0, 8);
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (BOOLEAN_FIELDS.has(key)) {
    return typeof val === "boolean" ? val : undefined;
  }
  if (key === "ts_ms") {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = INT_RANGES.ts_ms;
    return val >= min && val <= max ? Math.floor(val) : undefined;
  }
  if (Object.prototype.hasOwnProperty.call(INT_RANGES, key)) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = INT_RANGES[key];
    if (val < min || val > max) return undefined;
    if (key === "ts_bucket_s") {
      // Enforce 15-minute (900s) quantization on edge as defense-in-depth
      return Math.floor(val / 900) * 900;
    }
    return Math.trunc(val);
  }
  if (Object.prototype.hasOwnProperty.call(FLOAT_RANGES, key)) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = FLOAT_RANGES[key];
    return val >= min && val <= max ? val : undefined;
  }
  if (key.endsWith("_ms")) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    return val >= 0 && val <= 600000 ? Math.trunc(val) : undefined;
  }
  if (key === "strategy_ir") {
    if (typeof val !== "string") return undefined;
    const trimmed = val.trim();
    return STRATEGY_IR_REGEX.test(trimmed) ? trimmed : undefined;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    if (Object.prototype.hasOwnProperty.call(STRING_ALLOWLISTS, key)) {
      const low = trimmed.toLowerCase();
      return STRING_ALLOWLISTS[key].has(low) ? low : undefined;
    }
    if (key === "service_class") {
      const low = trimmed.toLowerCase();
      return SERVICE_CLASS_REGEX.test(low) ? low : undefined;
    }
    if (key === "http_status_class") {
      const low = trimmed.toLowerCase();
      return HTTP_STATUS_CLASS_REGEX.test(low) ? low : undefined;
    }
    if (
      key === "episode_id" ||
      key === "run_mode" ||
      key === "diag_mode" ||
      key === "legacy_name" ||
      key === "strategy" ||
      key === "best_desync"
    ) {
      return SAFE_TOKEN_REGEX.test(trimmed) ? trimmed.slice(0, 64) : undefined;
    }
    return undefined;
  }
  return undefined;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function sanitizeEventV2(ev, edgeMeta) {
  if (!isPlainObject(ev)) return null;
  const clean = { ...edgeMeta };

  for (const k of ALLOWED_V2_TOP) {
    const s = sanitizeScalar(k, ev[k]);
    if (s !== undefined) clean[k] = s;
  }

  const groupNames = Object.keys(ALLOWED_V2_GROUPS);
  const hasAnyNestedGroup = groupNames.some((g) =>
    Object.prototype.hasOwnProperty.call(ev, g),
  );

  for (const [group, keys] of Object.entries(ALLOWED_V2_GROUPS)) {
    let src = null;
    if (isPlainObject(ev[group])) {
      src = ev[group];
    } else if (!hasAnyNestedGroup) {
      src = ev;
    }
    if (!src) continue;
    const grpObj = {};
    for (const k of keys) {
      const s = sanitizeScalar(k, src[k]);
      if (s !== undefined) grpObj[k] = s;
    }
    if (Object.keys(grpObj).length > 0) {
      clean[group] = grpObj;
    }
  }

  if (!clean.outcome && !clean.action) return null;
  return clean;
}


export {
  MAX_BODY_BYTES_V1,
  MAX_BODY_BYTES_V2,
  MAX_EVENTS_PER_BATCH,
  STRATEGY_IR_REGEX,
  ALLOWED_FIELDS_V1,
  ALLOWED_BUILD_CHANNELS,
  isPlainObject,
  sanitizeScalar,
  sanitizeEventV2,
};
