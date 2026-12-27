use super::SecretRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Backup DoH / fallback policy for encrypted DNS (`B06`, `D5`).
pub enum DnsFallbackMode {
    /// Strict privacy: query ONLY the chosen primary resolver.
    Strict,
    /// Balanced (default): primary resolver first, then configured encrypted `backup_doh` list.
    #[default]
    Balanced,
    /// Max availability: primary -> encrypted `backup_doh` -> `allow_plain_udp_fallback` if explicitly opted in.
    MaxAvailability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBackupEndpoint {
    pub url: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
}

/// Built-in encrypted backup DoH resolvers used when `fallback_mode != Strict` (Quad9, Cloudflare, Google).
pub fn default_backup_doh_endpoints() -> Vec<DnsBackupEndpoint> {
    vec![
        DnsBackupEndpoint {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string(), "149.112.112.112".to_string()],
        },
        DnsBackupEndpoint {
            url: "https://one.one.one.one/dns-query".to_string(),
            bootstrap_ips: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
        },
        DnsBackupEndpoint {
            url: "https://dns.google/dns-query".to_string(),
            bootstrap_ips: vec!["8.8.8.8".to_string(), "8.8.4.4".to_string()],
        },
    ]
}

/// DNS routing mode for protected and local traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsConfig {
    SystemTunnel,
    #[serde(rename = "doh")]
    DoH {
        url: String,
        bootstrap_ips: Vec<String>,
        #[serde(default)]
        fallback_mode: DnsFallbackMode,
        #[serde(default = "default_backup_doh_endpoints")]
        backup_doh: Vec<DnsBackupEndpoint>,
        #[serde(default)]
        allow_plain_udp_fallback: bool,
    },
    #[serde(rename = "dot")]
    DoT {
        host: String,
        port: u16,
        bootstrap_ips: Vec<String>,
        #[serde(default)]
        fallback_mode: DnsFallbackMode,
        #[serde(default = "default_backup_doh_endpoints")]
        backup_doh: Vec<DnsBackupEndpoint>,
        #[serde(default)]
        allow_plain_udp_fallback: bool,
    },
    PlainUdp {
        servers: Vec<String>,
    },
}

impl DnsConfig {
    /// Stable hash of the DNS provider and fallback settings used to partition caches cleanly.
    pub fn config_fingerprint(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        };
        match self {
            DnsConfig::SystemTunnel => mix(b"system_tunnel"),
            DnsConfig::DoH {
                url,
                bootstrap_ips,
                fallback_mode,
                backup_doh,
                allow_plain_udp_fallback,
            } => {
                mix(b"doh");
                mix(url.as_bytes());
                for ip in bootstrap_ips {
                    mix(ip.as_bytes());
                }
                mix(match fallback_mode {
                    DnsFallbackMode::Strict => b"strict",
                    DnsFallbackMode::Balanced => b"balanced",
                    DnsFallbackMode::MaxAvailability => b"max",
                });
                mix(if *allow_plain_udp_fallback {
                    b"udp1"
                } else {
                    b"udp0"
                });
                for b in backup_doh {
                    mix(b.url.as_bytes());
                    for bip in &b.bootstrap_ips {
                        mix(bip.as_bytes());
                    }
                }
            }
            DnsConfig::DoT {
                host,
                port,
                bootstrap_ips,
                fallback_mode,
                backup_doh,
                allow_plain_udp_fallback,
            } => {
                mix(b"dot");
                mix(host.as_bytes());
                mix(&port.to_le_bytes());
                for ip in bootstrap_ips {
                    mix(ip.as_bytes());
                }
                mix(match fallback_mode {
                    DnsFallbackMode::Strict => b"strict",
                    DnsFallbackMode::Balanced => b"balanced",
                    DnsFallbackMode::MaxAvailability => b"max",
                });
                mix(if *allow_plain_udp_fallback {
                    b"udp1"
                } else {
                    b"udp0"
                });
                for b in backup_doh {
                    mix(b.url.as_bytes());
                    for bip in &b.bootstrap_ips {
                        mix(bip.as_bytes());
                    }
                }
            }
            DnsConfig::PlainUdp { servers } => {
                mix(b"plain_udp");
                for s in servers {
                    mix(s.as_bytes());
                }
            }
        }
        h
    }
}

/// Policy for RFC1918/link-local/ULA private subnet traffic.
/// Sensitive secret string zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Out-of-band secrets store transferred separately from profile configs.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SecretBundle {
    pub secrets: BTreeMap<SecretRef, SecretValue>,
}

impl SecretBundle {
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.secrets.insert(key.into(), SecretValue::new(value));
    }

    pub fn get(&self, key: &str) -> Option<&SecretValue> {
        self.secrets.get(key)
    }

    /// Returns secret reference keys that were added, removed, or whose value changed.
    pub fn diff_keys(&self, other: &Self) -> std::collections::HashSet<String> {
        let mut changed = std::collections::HashSet::new();
        for (k, v) in &self.secrets {
            if other.secrets.get(k).map(SecretValue::expose) != Some(v.expose()) {
                changed.insert(k.clone());
            }
        }
        for k in other.secrets.keys() {
            if !self.secrets.contains_key(k) {
                changed.insert(k.clone());
            }
        }
        changed
    }
}

impl fmt::Debug for SecretBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBundle")
            .field("count", &self.secrets.len())
            .finish()
    }
}
