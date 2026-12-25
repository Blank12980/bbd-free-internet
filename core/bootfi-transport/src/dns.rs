pub(crate) mod bindings;
use crate::error::TransportError;
use crate::local_compat::DesyncFirstWriteStream;
use crate::socket::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, NetworkGeneration, PolicyVersion, SmartDnsProtocol,
    SmartDnsProvider,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_DOH_RESPONSE_BYTES: u64 = 65_536;

/// Parses the primary question `(qname, qtype)` from a raw RFC 1035 DNS query packet.
pub fn parse_dns_question(packet: &[u8]) -> Option<(u16, String, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, next) = decode_dns_name(packet, 12)?;
    if next + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    Some((id, qname, qtype))
}

fn decode_dns_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = offset;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > 128 || offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if (len & 0b1100_0000) == 0b1100_0000 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        // RFC 1035 / RFC 6891: reserved label types 01xxxxxx / 10xxxxxx (0x40..=0xbf) are invalid.
        if len > 63 {
            return None;
        }
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        let l = len as usize;
        if offset + 1 + l > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset + 1..offset + 1 + l]).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset += 1 + l;
    }

    Some((labels.join("."), end_offset))
}

/// Move previously verified addresses to the front of an existing IN A/AAAA RRset.
/// Never synthesize RDATA or change DNSSEC, TTL, CNAME, address family or answer count.
pub fn order_verified_answers(resp: &mut [u8], host: &str, verified: &[IpAddr]) -> Option<()> {
    let (_, name, qtype) = parse_dns_question(resp)?;
    if verified.is_empty()
        || !name.eq_ignore_ascii_case(host)
        || resp[2] & 0xfa != 0x80
        || resp[3] & 15 != 0
        || resp[4..6] != [0, 1]
    {
        return None;
    }
    let size = match qtype {
        1 => 4,
        28 => 16,
        _ => return None,
    };
    let count = u16::from_be_bytes([resp[6], resp[7]]);
    if count > 128 {
        return None;
    }
    let (_, next) = decode_dns_name(resp, 12)?;
    if resp.get(next + 2..next + 4)? != [0, 1] {
        return None;
    }
    let mut pos = next + 4;
    let mut rrset = None;
    let mut addresses = Vec::new();
    for _ in 0..count {
        let (owner, start) = decode_dns_name(resp, pos)?;
        let rr = resp.get(start..start + 10)?;
        let len = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        pos = start + 10 + len;
        let data = resp.get(start + 10..pos)?;
        if rr[..2] != qtype.to_be_bytes() || rr[2..4] != [0, 1] {
            continue;
        }
        let group = (owner, rr[4..8].to_vec());
        if len != size || rrset.as_ref().is_some_and(|other| other != &group) {
            return None;
        }
        rrset = Some(group);
        let ip = if size == 4 {
            IpAddr::from(<[u8; 4]>::try_from(data).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(data).ok()?)
        };
        addresses.push((ip, start + 10));
    }
    let mut first = 0;
    for ip in verified.iter().take(2) {
        if is_private_or_lan_ip(*ip) {
            continue;
        }
        if let Some(index) = addresses
            .iter()
            .enumerate()
            .skip(first)
            .find(|(_, entry)| entry.0 == *ip)
            .map(|(i, _)| i)
        {
            let offset = addresses[first].1;
            let other = addresses[index].1;
            for i in 0..size {
                resp.swap(offset + i, other + i);
            }
            addresses[index].0 = addresses[first].0;
            first += 1;
        }
    }
    Some(())
}

/// Builds a minimal RFC 1035 DNS query packet.
pub fn build_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, TransportError> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid DNS label in '{host}'"
            )));
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    Ok(pkt)
}

/// Builds a minimal RFC 1035 error response (e.g. SERVFAIL=2, REFUSED=5) preserving transaction ID & question.
pub fn build_dns_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, next) = decode_dns_name(query, 12)?;
    if next + 4 > query.len() {
        return None;
    }
    let mut resp = Vec::with_capacity(next + 4);
    resp.extend_from_slice(&query[..next + 4]);
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80 | (rcode & 0x0f); // RA=1, RCODE
    resp[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    Some(resp)
}

/// Builds an empty `NOERROR` (NODATA) DNS response preserving transaction ID and question,
/// used when `prefer_ipv4` suppresses AAAA (`qtype=28`) queries on IPv4-capable links.
pub fn build_dns_nodata_response(query: &[u8]) -> Option<Vec<u8>> {
    build_dns_error_response(query, 0)
}

/// Returns the DNS RCODE (`0` = NOERROR) from a wire response packet.
pub fn dns_response_rcode(resp: &[u8]) -> Option<u8> {
    (resp.len() >= 4).then(|| resp[3] & 0x0f)
}

/// Extracts raw minimum DNS RR TTL in seconds without clamping (preserving `0` for B06/T06).
pub fn extract_dns_min_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(resp, offset)?;
        offset = next + 4;
        if offset > resp.len() {
            return None;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(resp, offset)?;
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > resp.len() {
            break;
        }
        if (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
            min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        }
        offset = rdata_start + rdlen;
    }
    min_ttl
}

/// Extracts A/AAAA IP answers and minimum TTL (`5..=300 s`) from a raw DNS response packet.
pub fn extract_dns_answers(resp: &[u8]) -> Option<(Vec<IpAddr>, u32)> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(resp, offset)?;
        offset = next + 4;
        if offset > resp.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(resp, offset)?;
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            ips.push(IpAddr::V4(ip));
            min_ttl = min_ttl.min(ttl);
        } else if rtype == 28 && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&resp[rdata_start..rdata_start + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            min_ttl = min_ttl.min(ttl);
        }
        offset = rdata_start + rdlen;
    }
    let effective_ttl = if ips.is_empty() { 60 } else { min_ttl.min(300) };
    Some((ips, effective_ttl))
}

/// Parses RFC 9460 SVCB/HTTPS `ipv4hint` (key 4) and `ipv6hint` (key 6) SvcParams.
fn extract_svcb_ip_hints(rdata: &[u8]) -> Option<Vec<IpAddr>> {
    // SvcPriority (2 bytes) + TargetName (wire format, uncompressed per RFC 9460).
    if rdata.len() < 3 {
        return None;
    }
    let (_, mut pos) = decode_dns_name(rdata, 2)?;
    let mut hints = Vec::new();
    while pos < rdata.len() {
        if pos + 4 > rdata.len() {
            return None;
        }
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + val_len > rdata.len() {
            return None;
        }
        let val = &rdata[pos..pos + val_len];
        if key == 4 && val_len % 4 == 0 {
            for chunk in val.chunks_exact(4) {
                hints.push(IpAddr::V4(Ipv4Addr::new(
                    chunk[0], chunk[1], chunk[2], chunk[3],
                )));
            }
        } else if key == 6 && val_len % 16 == 0 {
            for chunk in val.chunks_exact(16) {
                if let Ok(arr) = <[u8; 16]>::try_from(chunk) {
                    hints.push(IpAddr::V6(Ipv6Addr::from(arr)));
                }
            }
        }
        pos += val_len;
    }
    Some(hints)
}

/// Returns true if a public domain name resolved to private/loopback/link-local LAN addresses (rebinding risk).
/// Also inspects SVCB/HTTPS `ipv4hint`/`ipv6hint` parameters and fails closed if `ancount > 0`
/// and answer parsing fails mid-response.
pub fn has_dns_rebinding_answer(resp: &[u8], qname: &str) -> bool {
    let lower = qname.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    if resp.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return false;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = decode_dns_name(resp, offset) else {
            return true;
        };
        offset = next + 4;
        if offset > resp.len() {
            return true;
        }
    }
    for _ in 0..ancount {
        let Some((_, next)) = decode_dns_name(resp, offset) else {
            return true;
        };
        if next + 10 > resp.len() {
            return true;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return true;
        };
        if rdata_end > resp.len() {
            return true;
        }
        let rdata = &resp[rdata_start..rdata_end];
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            if is_private_or_lan_ip(ip) {
                return true;
            }
        } else if rtype == 28 && rdlen == 16 {
            let Ok(arr) = <[u8; 16]>::try_from(rdata) else {
                return true;
            };
            if is_private_or_lan_ip(IpAddr::V6(Ipv6Addr::from(arr))) {
                return true;
            }
        } else if rtype == 64 || rtype == 65 {
            let Some(hints) = extract_svcb_ip_hints(rdata) else {
                return true;
            };
            if hints.into_iter().any(is_private_or_lan_ip) {
                return true;
            }
        }
        offset = rdata_end;
    }
    false
}

const DEFAULT_MAX_DNS_CACHE_ENTRIES: usize = 2048;
const DEFAULT_MAX_DNS_CACHE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    expires_at_ms: u64,
    approx_bytes: usize,
    inserted_seq: u64,
}

/// Partition key isolating cached DNS records by network generation, policy version, node ID, and DNS config.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub node_id: String,
    pub dns_fingerprint: u64,
    pub qname: String,
    pub qtype: u16,
}

impl DnsCacheKey {
    pub fn new(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self::for_node(net_gen, policy_ver, "", qname, qtype)
    }

    pub fn for_node(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self::for_node_and_dns(net_gen, policy_ver, node_id, 0, qname, qtype)
    }

    pub fn for_node_and_dns(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self {
            net_gen,
            policy_ver,
            node_id: node_id.to_string(),
            dns_fingerprint,
            qname: qname.to_ascii_lowercase(),
            qtype,
        }
    }
}

#[derive(Debug)]
struct DnsCacheState {
    entries: HashMap<DnsCacheKey, CacheEntry>,
    total_bytes: usize,
    next_seq: u64,
}

impl Default for DnsCacheState {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            next_seq: 1,
        }
    }
}

/// Hard-bounded network-, policy-, and DNS-config-partitioned response cache (`B06`, `B15`).
#[derive(Debug)]
pub struct IsolatedDnsCache {
    max_entries: usize,
    max_bytes: usize,
    state: Mutex<DnsCacheState>,
}

impl Default for IsolatedDnsCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_DNS_CACHE_ENTRIES, DEFAULT_MAX_DNS_CACHE_BYTES)
    }
}

impl IsolatedDnsCache {
    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(128),
            state: Mutex::new(DnsCacheState::default()),
        }
    }

    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.lock().entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.state.lock().total_bytes
    }

    pub fn get(&self, key: &DnsCacheKey, now_ms: u64, query_id: u16) -> Option<Vec<u8>> {
        let mut guard = self.state.lock();
        let expired = guard
            .entries
            .get(key)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            if let Some(removed) = guard.entries.remove(key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
            }
            return None;
        }
        let entry = guard.entries.get(key)?;
        let mut out = entry.response.clone();
        if out.len() >= 2 {
            out[0..2].copy_from_slice(&query_id.to_be_bytes());
        }
        Some(out)
    }

    pub fn insert(&self, key: DnsCacheKey, response: Vec<u8>, ttl_secs: u32, now_ms: u64) {
        // B06: Never cache zero-TTL records, and never extend expiration via reads.
        if ttl_secs == 0 {
            return;
        }
        let entry_bytes = response
            .len()
            .saturating_add(key.qname.len())
            .saturating_add(key.node_id.len())
            .saturating_add(64);
        if entry_bytes > self.max_bytes {
            return;
        }

        let mut guard = self.state.lock();
        if let Some(prev) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.approx_bytes);
        }

        // Purge expired entries first.
        let mut removed_bytes = 0usize;
        guard.entries.retain(|_, v| {
            if now_ms < v.expires_at_ms {
                true
            } else {
                removed_bytes = removed_bytes.saturating_add(v.approx_bytes);
                false
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed_bytes);

        // Enforce hard entry and byte bounds even if all remaining entries are still fresh.
        while guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let oldest_key = guard
                .entries
                .iter()
                .min_by_key(|(_, v)| v.inserted_seq)
                .map(|(k, _)| k.clone());
            let Some(k_evict) = oldest_key else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&k_evict) {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }

        let ttl_ms = u64::from(ttl_secs.min(3600)) * 1000;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.total_bytes = guard.total_bytes.saturating_add(entry_bytes);
        guard.entries.insert(
            key,
            CacheEntry {
                response,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                approx_bytes: entry_bytes,
                inserted_seq: seq,
            },
        );
    }

    pub fn clear(&self) {
        let mut guard = self.state.lock();
        guard.entries.clear();
        guard.total_bytes = 0;
    }
}

/// Resolves a raw DNS wire query over protected UDP.
pub async fn resolve_dns_udp(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let bind_ip = if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let sock = bind_udp_protected(SocketAddr::new(bind_ip, 0), protector)?;
    sock.connect(server).await?;
    sock.send(query).await?;
    let expected_id = if query.len() >= 2 {
        Some([query[0], query[1]])
    } else {
        None
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "UDP DNS query timed out".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout("UDP DNS query timed out".to_string()))??;
        if n < 12 {
            continue;
        }
        if (buf[2] & 0x80) == 0 {
            continue;
        }
        if let Some(id) = expected_id {
            if buf[0..2] != id {
                continue;
            }
        }
        buf.truncate(n);
        return Ok(buf);
    }
}

fn validate_dns_wire_response(query: &[u8], resp: &[u8]) -> Result<(), TransportError> {
    if resp.len() < 12 {
        return Err(TransportError::Protocol(
            "DNS response shorter than 12-byte header".to_string(),
        ));
    }
    if (resp[2] & 0x80) == 0 {
        return Err(TransportError::Protocol(
            "DNS payload missing QR response flag".to_string(),
        ));
    }
    if query.len() >= 2 && resp[0..2] != query[0..2] {
        return Err(TransportError::Protocol(
            "DNS response transaction ID mismatch".to_string(),
        ));
    }
    Ok(())
}

fn parse_doh_http_response(raw: &[u8], query: &[u8]) -> Result<Vec<u8>, TransportError> {
    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(TransportError::Protocol(
            "malformed DoH HTTP response".to_string(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..=299).contains(&status) {
        return Err(TransportError::Protocol(format!(
            "DoH HTTP status {status}"
        )));
    }
    let body = &raw[split_pos + 4..];
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let wire = if is_chunked {
        decode_http_chunked_body(body)?
    } else if let Some(content_len) = head.lines().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            val.trim().parse::<usize>().ok()
        } else {
            None
        }
    }) {
        if body.len() < content_len {
            return Err(TransportError::Protocol(format!(
                "truncated DoH HTTP body ({} < {content_len})",
                body.len()
            )));
        }
        body[..content_len].to_vec()
    } else {
        body.to_vec()
    };
    validate_dns_wire_response(query, &wire)?;
    Ok(wire)
}

/// Resolves a length-prefixed RFC 1035 TCP DNS query over any connected stream.
pub async fn resolve_dns_tcp_over_stream<S>(
    stream: &mut S,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if query.len() > usize::from(u16::MAX) {
        return Err(TransportError::InvalidConfig(
            "TCP/DoT DNS query exceeds 65535 bytes".to_string(),
        ));
    }
    let len_prefix = (query.len() as u16).to_be_bytes();
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len_prefix);
    framed.extend_from_slice(query);

    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("TCP/DoT DNS write timed out".to_string()))??;

    let mut resp_len_b = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp_len_b))
        .await
        .map_err(|_| TransportError::Timeout("TCP/DoT DNS length read timed out".to_string()))??;

    let resp_len = u16::from_be_bytes(resp_len_b) as usize;
    if resp_len > 16_384 {
        return Err(TransportError::Protocol(
            "TCP/DoT DNS response exceeded 16 KiB".to_string(),
        ));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| TransportError::Timeout("TCP/DoT DNS body read timed out".to_string()))??;
    validate_dns_wire_response(query, &resp)?;
    Ok(resp)
}

/// Resolves a raw DNS wire query over verified DNS-over-TLS (`RFC 7858`) on top of an existing stream (e.g. proxy tunnel).
pub async fn resolve_dns_dot_over_stream<S>(
    stream: S,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tls = connect_tls_stream(stream, sni_host, tls_profile, timeout).await?;
    resolve_dns_tcp_over_stream(&mut tls, query, timeout).await
}

/// Resolves a raw DNS wire query over verified DNS-over-TLS (`RFC 7858`).
pub async fn resolve_dns_dot(
    server: SocketAddr,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    resolve_dns_dot_over_stream(tcp, sni_host, query, tls_profile, timeout).await
}

/// Decodes a `Transfer-Encoding: chunked` HTTP body safely.
pub fn decode_http_chunked_body(body: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(TransportError::Protocol(
                "truncated chunked HTTP size line".to_string(),
            ));
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf])
            .map_err(|_| TransportError::Protocol("invalid UTF-8 chunk size".to_string()))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| TransportError::Protocol("invalid hex chunk size".to_string()))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| TransportError::Protocol("HTTP chunk size overflow".to_string()))?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| TransportError::Protocol("HTTP chunk size overflow".to_string()))?;
        if next_pos > body.len() || &body[chunk_end..next_pos] != b"\r\n" {
            return Err(TransportError::Protocol(
                "malformed HTTP chunked payload".to_string(),
            ));
        }
        out.extend_from_slice(&body[pos..chunk_end]);
        pos = next_pos;
    }
    Err(TransportError::Protocol(
        "missing terminating zero chunk in HTTP response".to_string(),
    ))
}

/// Resolves a raw DNS wire query over verified DNS-over-HTTPS POST (`RFC 8484`) on top of an existing stream.
pub async fn resolve_dns_doh_over_stream<S>(
    stream: S,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if host_header
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidConfig(
            "DoH host_header or path contains invalid whitespace/control characters".to_string(),
        ));
    }
    let sni = if let Some(rest) = host_header.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_header)
    } else {
        host_header.split(':').next().unwrap_or(host_header)
    };
    let mut tls = connect_tls_stream(stream, sni, tls_profile, timeout).await?;

    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    let mut full = Vec::with_capacity(req_head.len() + query.len());
    full.extend_from_slice(req_head.as_bytes());
    full.extend_from_slice(query);

    tokio::time::timeout(timeout, async {
        tls.write_all(&full).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("DoH write timed out".to_string()))??;

    let mut raw = Vec::with_capacity(4096);
    tokio::time::timeout(
        timeout,
        tls.take(MAX_DOH_RESPONSE_BYTES).read_to_end(&mut raw),
    )
    .await
    .map_err(|_| TransportError::Timeout("DoH response timed out".to_string()))??;

    parse_doh_http_response(&raw, query)
}

/// Resolves a raw DNS wire query over verified DNS-over-HTTPS POST (`RFC 8484`).
pub async fn resolve_dns_doh(
    server: SocketAddr,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    resolve_dns_doh_over_stream(tcp, host_header, path, query, tls_profile, timeout).await
}

/// Resolves a raw DNS wire query over DoH while applying local TLS ClientHello desync on connect.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_dns_doh_desync(
    server: SocketAddr,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    let desync = DesyncFirstWriteStream::new(tcp, compat.clone());
    resolve_dns_doh_over_stream(desync, host_header, path, query, tls_profile, timeout).await
}

/// Resolves a raw DNS wire query via DoH, automatically retrying with TLS ClientHello split desync if plain DoH fails.
pub async fn resolve_dns_doh_with_desync_fallback(
    server: SocketAddr,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    match resolve_dns_doh(
        server,
        host_header,
        path,
        query,
        tls_profile,
        timeout,
        protector,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(e @ TransportError::TlsCert(_)) => Err(e),
        Err(_) => {
            let compat = LocalCompatProfile {
                tcp_split_pos: Some(2),
                tls_record_split: true,
                ..Default::default()
            };
            resolve_dns_doh_desync(
                server,
                host_header,
                path,
                query,
                tls_profile,
                &compat,
                timeout,
                protector,
            )
            .await
        }
    }
}

/// Resolves a raw DNS wire query over DoT while applying local TLS ClientHello desync on connect.
pub async fn resolve_dns_dot_desync(
    server: SocketAddr,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    let desync = DesyncFirstWriteStream::new(tcp, compat.clone());
    resolve_dns_dot_over_stream(desync, sni_host, query, tls_profile, timeout).await
}

/// Resolves `provider.host` using preconfigured bootstrap IPs, clean DoH bootstrap servers, or OS fallback.
pub async fn resolve_smart_dns_addrs(
    provider: &SmartDnsProvider,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Vec<SocketAddr> {
    let mut addrs = Vec::with_capacity(4);
    for raw_ip in &provider.bootstrap_ips {
        if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
            if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4()) {
                let sa = SocketAddr::new(ip, provider.port);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
    }
    if let Ok(ip) = provider.host.trim().parse::<IpAddr>() {
        if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4()) {
            let sa = SocketAddr::new(ip, provider.port);
            if !addrs.contains(&sa) {
                addrs.push(sa);
            }
        }
        return addrs;
    }
    if addrs.is_empty() {
        for &(doh_addr, doh_host, doh_path) in bootstrap_doh {
            if let Ok(q) = build_dns_query(0x7109, &provider.host, 1) {
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    doh_addr,
                    doh_host,
                    doh_path,
                    &q,
                    tls_profile,
                    timeout.min(Duration::from_millis(1200)),
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4())
                            {
                                let sa = SocketAddr::new(ip, provider.port);
                                if !addrs.contains(&sa) {
                                    addrs.push(sa);
                                }
                            }
                        }
                    }
                }
            }
            if !addrs.is_empty() {
                break;
            }
        }
    }
    if addrs.is_empty() {
        if let Ok(Ok(sys)) = tokio::time::timeout(
            timeout.min(Duration::from_millis(1200)),
            tokio::net::lookup_host((provider.host.as_str(), provider.port)),
        )
        .await
        {
            for sa in sys {
                if !is_private_or_lan_ip(sa.ip())
                    && (!provider.prefer_ipv4 || sa.is_ipv4())
                    && !addrs.contains(&sa)
                {
                    addrs.push(sa);
                }
            }
        }
    }
    addrs
}

/// Queries a `SmartDnsProvider` (DoH or DoT), retrying with local TLS desync if ISP DPI interferes,
/// while strictly aborting on `TlsCert` MITM errors.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_dns_via_smart_provider(
    provider: &SmartDnsProvider,
    query: &[u8],
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(Vec<u8>, SocketAddr), TransportError> {
    let addrs =
        resolve_smart_dns_addrs(provider, bootstrap_doh, tls_profile, timeout, protector).await;
    if addrs.is_empty() {
        return Err(TransportError::InvalidConfig(format!(
            "Smart DNS '{}' resolved no usable IP",
            provider.host
        )));
    }
    let mut last_err = TransportError::Protocol("Smart DNS unreachable".to_string());
    let path = if provider.path.trim().is_empty() {
        "/dns-query"
    } else {
        provider.path.as_str()
    };

    for addr in addrs.into_iter().take(2) {
        match provider.protocol {
            SmartDnsProtocol::Doh => {
                let mut paths_to_try = vec![path];
                if path != "/" {
                    paths_to_try.push("/");
                }
                for try_path in paths_to_try {
                    match resolve_dns_doh(
                        addr,
                        &provider.host,
                        try_path,
                        query,
                        tls_profile,
                        timeout,
                        protector,
                    )
                    .await
                    {
                        Ok(resp) => return Ok((resp, addr)),
                        Err(e @ TransportError::TlsCert(_)) => return Err(e),
                        Err(e) => {
                            let is_404_405 = matches!(
                                &e,
                                TransportError::Protocol(msg)
                                    if msg.contains("404") || msg.contains("405")
                            );
                            last_err = e;
                            if is_404_405 && try_path != "/" {
                                continue;
                            }
                            match resolve_dns_doh_desync(
                                addr,
                                &provider.host,
                                try_path,
                                query,
                                tls_profile,
                                compat,
                                timeout,
                                protector,
                            )
                            .await
                            {
                                Ok(resp) => return Ok((resp, addr)),
                                Err(e2 @ TransportError::TlsCert(_)) => return Err(e2),
                                Err(e2) => last_err = e2,
                            }
                        }
                    }
                }
            }
            SmartDnsProtocol::Dot => {
                match resolve_dns_dot(addr, &provider.host, query, tls_profile, timeout, protector)
                    .await
                {
                    Ok(resp) => return Ok((resp, addr)),
                    Err(e @ TransportError::TlsCert(_)) => return Err(e),
                    Err(_e) => {
                        match resolve_dns_dot_desync(
                            addr,
                            &provider.host,
                            query,
                            tls_profile,
                            compat,
                            timeout,
                            protector,
                        )
                        .await
                        {
                            Ok(resp) => return Ok((resp, addr)),
                            Err(e2 @ TransportError::TlsCert(_)) => return Err(e2),
                            Err(e2) => last_err = e2,
                        }
                    }
                }
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iter3_doh_rejects_captive_portal_html_and_truncated_content_length() {
        let Ok(query) = build_dns_query(0x1234, "example.com", 1) else {
            panic!("build_dns_query failed");
        };
        let Some(valid_resp) = build_dns_error_response(&query, 0) else {
            panic!("build_dns_error_response failed");
        };

        let html_portal =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Login</body></html>";
        assert!(matches!(
            parse_doh_http_response(html_portal, &query),
            Err(TransportError::Protocol(_))
        ));

        let mut truncated = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            valid_resp.len() + 8
        )
        .into_bytes();
        truncated.extend_from_slice(&valid_resp);
        assert!(matches!(
            parse_doh_http_response(&truncated, &query),
            Err(TransportError::Protocol(msg)) if msg.contains("truncated")
        ));

        let mut wrong_id_resp = valid_resp.clone();
        wrong_id_resp[0] ^= 0xFF;
        let mut wrong_id_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            wrong_id_resp.len()
        )
        .into_bytes();
        wrong_id_http.extend_from_slice(&wrong_id_resp);
        assert!(matches!(
            parse_doh_http_response(&wrong_id_http, &query),
            Err(TransportError::Protocol(msg)) if msg.contains("transaction ID")
        ));

        let mut ok_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            valid_resp.len()
        )
        .into_bytes();
        ok_http.extend_from_slice(&valid_resp);
        assert_eq!(
            parse_doh_http_response(&ok_http, &query).ok(),
            Some(valid_resp.clone())
        );

        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            valid_resp.len()
        );
        let mut chunked_bytes = chunked.into_bytes();
        chunked_bytes.extend_from_slice(&valid_resp);
        chunked_bytes.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(
            parse_doh_http_response(&chunked_bytes, &query).ok(),
            Some(valid_resp)
        );
    }

    #[tokio::test]
    async fn iter3_tcp_dns_rejects_mismatched_and_non_qr_wire_responses() {
        let Ok(query) = build_dns_query(0x4321, "example.org", 1) else {
            panic!("build_dns_query failed");
        };
        let Some(mut valid_resp) = build_dns_error_response(&query, 0) else {
            panic!("build_dns_error_response failed");
        };

        let (mut client, mut server) = tokio::io::duplex(512);
        let bad_payload = b"<html>login!</html>".to_vec();
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 256];
            let _ = server.read(&mut req_buf).await;
            let len = (bad_payload.len() as u16).to_be_bytes();
            let _ = server.write_all(&len).await;
            let _ = server.write_all(&bad_payload).await;
        });
        assert!(matches!(
            resolve_dns_tcp_over_stream(&mut client, &query, Duration::from_secs(2)).await,
            Err(TransportError::Protocol(_))
        ));
        let _ = server_task.await;

        valid_resp[0] = 0x43;
        valid_resp[1] = 0x21;
        let expected = valid_resp.clone();
        let (mut client2, mut server2) = tokio::io::duplex(512);
        let server_task2 = tokio::spawn(async move {
            let mut req_buf = [0u8; 256];
            let _ = server2.read(&mut req_buf).await;
            let len = (valid_resp.len() as u16).to_be_bytes();
            let _ = server2.write_all(&len).await;
            let _ = server2.write_all(&valid_resp).await;
        });
        assert_eq!(
            resolve_dns_tcp_over_stream(&mut client2, &query, Duration::from_secs(2))
                .await
                .ok(),
            Some(expected)
        );
        let _ = server_task2.await;
    }
}
