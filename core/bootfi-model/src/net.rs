use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr};

/// IP address family for a flow or endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    /// Returns the family of a standard IP address.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Transport protocol for a network flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProto {
    Tcp,
    Udp,
}

/// Canonical 5-tuple identifier of a flow inside BootFI.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub proto: TransportProto,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    /// Returns the IP family of the destination address.
    pub fn ip_family(&self) -> IpFamily {
        IpFamily::from_ip(self.dst_ip)
    }

    /// Returns true if this flow targets standard plaintext DNS port 53.
    pub fn is_dns_port(&self) -> bool {
        self.dst_port == 53
    }
}

/// Resolved owner of a flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppOwner {
    Known { uid: u32, package_name: String },
    Unknown,
    LocalProxy { client_id: String },
}

/// Android system Private DNS mode observed on the active physical link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemPrivateDnsMode {
    #[default]
    Off,
    Opportunistic,
    Strict,
}

/// Physical network transport category without raw identifiers such as SSID or BSSID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTransportKind {
    Wifi,
    Cellular,
    Ethernet,
    #[default]
    Other,
    None,
}

/// Privacy-preserving network identity derived by SHA-256 truncation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkIdentity(pub String);

impl NetworkIdentity {
    /// Computes an opaque 16-hex-char identity from transient OS network attributes.
    pub fn from_transient_parts(
        kind: NetworkTransportKind,
        net_handle: &str,
        operator_hint: &str,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(format!("{kind:?}:{net_handle}:{operator_hint}").as_bytes());
        let digest = hasher.finalize();
        Self(hex::encode(&digest[..8]))
    }
}

/// Observed state of the underlying physical network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkState {
    pub generation: u64,
    pub identity: NetworkIdentity,
    pub transport: NetworkTransportKind,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_nat64: bool,
    pub is_metered: bool,
    pub captive_portal: bool,
    pub private_dns_mode: SystemPrivateDnsMode,
    /// Configured system Private DNS server hostname when Strict mode is active.
    pub private_dns_server: Option<String>,
    /// Physical link DNS servers reported by Android `LinkProperties`.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            generation: 1,
            identity: NetworkIdentity("default".to_string()),
            transport: NetworkTransportKind::Other,
            has_ipv4: true,
            has_ipv6: false,
            has_nat64: false,
            is_metered: false,
            captive_portal: false,
            private_dns_mode: SystemPrivateDnsMode::Off,
            private_dns_server: None,
            dns_servers: Vec::new(),
        }
    }
}

fn is_private_or_lan_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 ("this network") reaches localhost on many stacks and must never bypass LAN blocking.
    octets[0] == 0
        || v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        // RFC 6598 CGNAT 100.64.0.0/10
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // RFC 2544 benchmarking 198.18.0.0/15 (also used as BootFI's virtual TUN subnet)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        // RFC 1112 reserved 240.0.0.0/4 (includes broadcast)
        || octets[0] >= 240
        || v4.is_multicast()
        || v4.is_broadcast()
}

/// Returns true if an IP address belongs to private, loopback, link-local, or CGNAT LAN ranges.
pub fn is_private_or_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_lan_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_private_or_lan_v4(mapped_v4);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible ::/96 (excluding :: and ::1 handled below).
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let embedded_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_lan_v4(embedded_v4);
            }
            // RFC 2765 IPv4-translated ::ffff:0:0:0/96.
            if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
                let embedded_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_lan_v4(embedded_v4);
            }
            // RFC 3056 6to4 2002::/16 wrapping embedded IPv4 in bits 16..48.
            if segs[0] == 0x2002 {
                let embedded_v4 = Ipv4Addr::new(
                    (segs[1] >> 8) as u8,
                    (segs[1] & 0xff) as u8,
                    (segs[2] >> 8) as u8,
                    (segs[2] & 0xff) as u8,
                );
                return is_private_or_lan_v4(embedded_v4);
            }
            // RFC 6052 well-known NAT64 prefix 64:ff9b::/96 wrapping embedded IPv4.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                let embedded_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_lan_v4(embedded_v4);
            }
            // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                return true;
            }
            let seg0 = segs[0];
            v6.is_unspecified()
                || v6.is_loopback()
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg0 & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || v6.is_multicast()
        }
    }
}
