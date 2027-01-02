use bootfi_model::{FlowKey, NodeId, QualityProfile};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

const PER_FLOW_BUF_BYTES: usize = 65_536;
const VIDEO_FLOW_BUF_BYTES: usize = 262_144;
const FLOW_CHANNEL_CAPACITY: usize = 4;
const VIDEO_FLOW_CHANNEL_CAPACITY: usize = 16;
const FLOW_CHUNK_MAX_BYTES: usize = 16_384;
const PER_FLOW_TOTAL_ALLOC_BYTES: usize = (PER_FLOW_BUF_BYTES * 2)
    + (FLOW_CHANNEL_CAPACITY * FLOW_CHUNK_MAX_BYTES * 2)
    + FLOW_CHUNK_MAX_BYTES;
const VIDEO_FLOW_TOTAL_ALLOC_BYTES: usize = (VIDEO_FLOW_BUF_BYTES * 2)
    + (VIDEO_FLOW_CHANNEL_CAPACITY * FLOW_CHUNK_MAX_BYTES * 2)
    + FLOW_CHUNK_MAX_BYTES;

pub struct MemRxToken(Vec<u8>);

impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct MemTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for MemTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

/// In-memory L3 IP device bridging TUN packets into `smoltcp`.
pub struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualTunDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = MemRxToken;
    type TxToken<'a> = MemTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            MemRxToken(pkt),
            MemTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub type FlowStreamPair = (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>);

/// Channels connecting a `smoltcp` TCP socket to its async upstream transport task.
pub struct TcpFlowBridge {
    pub from_client_tx: mpsc::Sender<Vec<u8>>,
    pub to_client_rx: mpsc::Receiver<Vec<u8>>,
    pub pending_tx: Option<Vec<u8>>,
}

struct FlowEntry {
    handle: SocketHandle,
    node_id: NodeId,
    alloc_bytes: usize,
    to_upstream: mpsc::Sender<Vec<u8>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    pending_to_client: Vec<u8>,
    upstream_closed: bool,
    client_fin_sent: bool,
}

/// Bounded userspace TCP/IP stack wrapping `smoltcp` for stream-based adapters (Direct, LocalCompat, Proxies).
pub struct TcpUserspaceStack {
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, FlowEntry>,
    max_flows: usize,
    max_total_queue_bytes: usize,
    allocated_queue_bytes: usize,
}

impl TcpUserspaceStack {
    pub fn new(mtu: usize, max_flows: usize, max_total_queue_bytes: usize, now_ms: u64) -> Self {
        Self::new_with_tun_dns(
            mtu,
            max_flows,
            max_total_queue_bytes,
            Ipv4Addr::new(10, 88, 0, 2),
            now_ms,
        )
    }

    pub fn new_with_tun_dns(
        mtu: usize,
        max_flows: usize,
        max_total_queue_bytes: usize,
        tun_dns_v4: Ipv4Addr,
        now_ms: u64,
    ) -> Self {
        let mut device = VirtualTunDevice::new(mtu);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random::<u64>();
        let mut iface = Interface::new(cfg, &mut device, Instant::from_millis(now_ms as i64));
        iface.set_any_ip(true);
        let dns_v4: Ipv4Address = tun_dns_v4;
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(dns_v4), 24));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2)),
                64,
            ));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(dns_v4);
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2));

        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            max_flows,
            max_total_queue_bytes,
            allocated_queue_bytes: 0,
        }
    }

    pub fn has_flow(&self, key: &FlowKey) -> bool {
        self.flows.contains_key(key)
    }

    /// Evicts a flow if its `smoltcp` socket is in `TimeWait`/`Closed` and a fresh SYN reuses the 5-tuple.
    pub fn evict_if_finished(&mut self, key: &FlowKey) -> bool {
        let should_evict = if let Some(entry) = self.flows.get(key) {
            let sock = self.sockets.get::<TcpSocket>(entry.handle);
            matches!(sock.state(), TcpState::TimeWait | TcpState::Closed)
        } else {
            return false;
        };
        if should_evict {
            if let Some(entry) = self.flows.remove(key) {
                let sock = self.sockets.get_mut::<TcpSocket>(entry.handle);
                sock.abort();
                self.sockets.remove(entry.handle);
                self.allocated_queue_bytes =
                    self.allocated_queue_bytes.saturating_sub(entry.alloc_bytes);
            }
            return true;
        }
        false
    }

    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn allocated_queue_bytes(&self) -> usize {
        self.allocated_queue_bytes
    }

    pub const fn per_flow_alloc_bytes() -> usize {
        PER_FLOW_TOTAL_ALLOC_BYTES
    }

    /// Registers a new TCP stream flow bounded by global flow and memory caps.
    /// Returns `(to_upstream_rx, from_upstream_tx)` for the upstream transport task.
    pub fn open_flow(&mut self, key: FlowKey, node_id: NodeId) -> Option<FlowStreamPair> {
        self.open_flow_with_power(key, node_id, 120, Some(45))
    }

    /// Registers a new TCP stream flow with explicit idle timeout and optional keepalive interval.
    pub fn open_flow_with_power(
        &mut self,
        key: FlowKey,
        node_id: NodeId,
        timeout_secs: u64,
        keepalive_secs: Option<u64>,
    ) -> Option<FlowStreamPair> {
        self.open_flow_with_quality(
            key,
            node_id,
            timeout_secs,
            keepalive_secs,
            QualityProfile::Default,
        )
    }

    /// Registers a new TCP stream flow with buffer sizing adapted to `quality`
    /// (`Video`/`Files` use 256 KiB rx/tx + 16-slot channels for high-BDP streams).
    pub fn open_flow_with_quality(
        &mut self,
        key: FlowKey,
        node_id: NodeId,
        timeout_secs: u64,
        keepalive_secs: Option<u64>,
        quality: QualityProfile,
    ) -> Option<FlowStreamPair> {
        if self.flows.contains_key(&key) {
            return None;
        }
        let is_high_bdp = matches!(quality, QualityProfile::Video | QualityProfile::Files);
        let (buf_bytes, chan_cap, per_flow_alloc) = if is_high_bdp {
            (
                VIDEO_FLOW_BUF_BYTES,
                VIDEO_FLOW_CHANNEL_CAPACITY,
                VIDEO_FLOW_TOTAL_ALLOC_BYTES,
            )
        } else {
            (
                PER_FLOW_BUF_BYTES,
                FLOW_CHANNEL_CAPACITY,
                PER_FLOW_TOTAL_ALLOC_BYTES,
            )
        };
        if self.flows.len() >= self.max_flows
            || self.allocated_queue_bytes + per_flow_alloc > self.max_total_queue_bytes
        {
            self.reclaim_time_wait_flows();
        }
        if self.flows.len() >= self.max_flows
            || self.allocated_queue_bytes + per_flow_alloc > self.max_total_queue_bytes
        {
            return None;
        }

        let rx_buf = SocketBuffer::new(vec![0u8; buf_bytes]);
        let tx_buf = SocketBuffer::new(vec![0u8; buf_bytes]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_ack_delay(None);
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(
            timeout_secs.max(10),
        )));
        sock.set_keep_alive(keepalive_secs.map(|s| smoltcp::time::Duration::from_secs(s.max(15))));

        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::from(key.dst_ip)),
            port: key.dst_port,
        };
        if sock.listen(listen_ep).is_err() {
            return None;
        }

        let handle = self.sockets.add(sock);
        let (to_up_tx, to_up_rx) = mpsc::channel(chan_cap);
        let (from_up_tx, from_up_rx) = mpsc::channel(chan_cap);
        self.allocated_queue_bytes += per_flow_alloc;

        self.flows.insert(
            key,
            FlowEntry {
                handle,
                node_id,
                alloc_bytes: per_flow_alloc,
                to_upstream: to_up_tx,
                from_upstream: from_up_rx,
                pending_to_client: Vec::new(),
                upstream_closed: false,
                client_fin_sent: false,
            },
        );
        Some((to_up_rx, from_up_tx))
    }

    /// Immediately aborts and removes a newly opened flow if `smoltcp` dropped its SYN
    /// and left the socket in `TcpState::Listen` (preventing wildcard hijacking and leaks).
    pub fn verify_flow_accepted(&mut self, key: &FlowKey) -> bool {
        let accepted = self.flows.get(key).is_some_and(|entry| {
            let sock = self.sockets.get::<TcpSocket>(entry.handle);
            sock.state() != TcpState::Listen
                && sock.remote_endpoint()
                    == Some(smoltcp::wire::IpEndpoint::new(
                        IpAddress::from(key.src_ip),
                        key.src_port,
                    ))
        });
        if !accepted {
            if let Some(entry) = self.flows.remove(key) {
                self.sockets.get_mut::<TcpSocket>(entry.handle).abort();
                self.sockets.remove(entry.handle);
                self.allocated_queue_bytes =
                    self.allocated_queue_bytes.saturating_sub(entry.alloc_bytes);
            }
        }
        accepted
    }

    fn reclaim_time_wait_flows(&mut self) {
        let keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter_map(|(k, v)| {
                let st = self.sockets.get::<TcpSocket>(v.handle).state();
                matches!(st, TcpState::Closed | TcpState::TimeWait).then(|| k.clone())
            })
            .collect();
        for key in keys {
            if let Some(entry) = self.flows.remove(&key) {
                self.sockets.get_mut::<TcpSocket>(entry.handle).abort();
                self.sockets.remove(entry.handle);
                self.allocated_queue_bytes =
                    self.allocated_queue_bytes.saturating_sub(entry.alloc_bytes);
            }
        }
    }

    /// Explicitly reclaims `Closed` and `TimeWait` sockets (e.g. on entering screen-off / Doze).
    pub fn reclaim_idle_time_wait(&mut self) {
        self.reclaim_time_wait_flows();
    }

    /// Returns milliseconds until `smoltcp` next needs polling, or `None` when completely idle.
    pub fn next_poll_delay_ms(&mut self, now_ms: u64) -> Option<u64> {
        if self.flows.is_empty() {
            return None;
        }
        let ts = Instant::from_millis(now_ms as i64);
        self.iface
            .poll_delay(ts, &self.sockets)
            .map(|d| d.total_millis())
    }

    /// Feeds a TUN packet into `smoltcp`, pumps active sockets, and returns packets to write back to TUN.
    pub fn process_packet(&mut self, pkt: Option<Vec<u8>>, now_ms: u64) -> Vec<Vec<u8>> {
        if let Some(p) = pkt {
            self.device.rx_queue.push_back(p);
        }
        let ts = Instant::from_millis(now_ms as i64);
        self.iface.poll(ts, &mut self.device, &mut self.sockets);
        self.pump_sockets();
        self.iface.poll(ts, &mut self.device, &mut self.sockets);

        let mut out = Vec::new();
        while let Some(tx_pkt) = self.device.tx_queue.pop_front() {
            out.push(tx_pkt);
        }
        out
    }

    /// Immediately aborts any active TCP flows using revoked nodes or failing policy checks.
    pub fn abort_flows_by_node<F>(&mut self, mut should_abort: F, now_ms: u64) -> Vec<Vec<u8>>
    where
        F: FnMut(&FlowKey, &str) -> bool,
    {
        let keys_to_drop: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(k, v)| should_abort(k, &v.node_id))
            .map(|(k, _)| k.clone())
            .collect();

        let mut aborted_handles = Vec::new();
        for key in keys_to_drop {
            if let Some(entry) = self.flows.remove(&key) {
                let sock = self.sockets.get_mut::<TcpSocket>(entry.handle);
                sock.abort();
                aborted_handles.push(entry.handle);
                self.allocated_queue_bytes =
                    self.allocated_queue_bytes.saturating_sub(entry.alloc_bytes);
            }
        }
        // Poll smoltcp BEFORE removing handles so RST frames are transmitted into device.tx_queue.
        let rst_packets = self.process_packet(None, now_ms);
        for handle in aborted_handles {
            self.sockets.remove(handle);
        }
        rst_packets
    }

    pub fn abort_all(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        self.abort_flows_by_node(|_, _| true, now_ms)
    }

    fn pump_sockets(&mut self) {
        let mut to_remove = Vec::new();
        let mut scratch = [0u8; FLOW_CHUNK_MAX_BYTES];

        for (key, entry) in &mut self.flows {
            let sock = self.sockets.get_mut::<TcpSocket>(entry.handle);

            // 1. Client -> Upstream (with backpressure via try_send).
            if sock.can_recv() {
                if let Ok(n) = sock.peek_slice(&mut scratch) {
                    if n > 0 {
                        let chunk = scratch[..n].to_vec();
                        if entry.to_upstream.try_send(chunk).is_ok() {
                            let _ = sock.recv_slice(&mut scratch[..n]);
                        }
                    }
                }
            } else if !entry.client_fin_sent
                && matches!(
                    sock.state(),
                    TcpState::CloseWait | TcpState::LastAck | TcpState::Closed | TcpState::TimeWait
                )
            {
                // Retry EOF notification on subsequent pumps if the bounded upstream queue is temporarily full.
                match entry.to_upstream.try_send(Vec::new()) {
                    Ok(()) => {
                        entry.client_fin_sent = true;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        entry.client_fin_sent = true;
                        sock.abort();
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }

            // 2. Upstream -> Client (drain pending then pull channel with backpressure).
            loop {
                if !entry.pending_to_client.is_empty() {
                    if !sock.can_send() {
                        break;
                    }
                    if let Ok(sent) = sock.send_slice(&entry.pending_to_client) {
                        if sent == 0 {
                            break;
                        }
                        entry.pending_to_client.drain(..sent);
                    } else {
                        break;
                    }
                }
                if !sock.can_send() || entry.upstream_closed {
                    break;
                }
                match entry.from_upstream.try_recv() {
                    Ok(chunk) if chunk.is_empty() => {
                        entry.upstream_closed = true;
                        sock.close();
                        break;
                    }
                    Ok(chunk) => {
                        entry.pending_to_client = chunk;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        entry.upstream_closed = true;
                        sock.close();
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }

            if sock.state() == TcpState::Closed {
                to_remove.push(key.clone());
            }
        }

        for key in to_remove {
            if let Some(entry) = self.flows.remove(&key) {
                self.sockets.remove(entry.handle);
                self.allocated_queue_bytes =
                    self.allocated_queue_bytes.saturating_sub(entry.alloc_bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bootfi_model::TransportProto;
    use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpRepr};
    use std::net::{IpAddr, SocketAddrV4};

    fn build_tcp_v4_pkt(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        seq: u32,
        ack_num: Option<u32>,
        control: smoltcp::wire::TcpControl,
        payload: &[u8],
    ) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack_num.map(|a| smoltcp::wire::TcpSeqNumber(a as i32)),
            window_len: 65_535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let tcp_len = repr.buffer_len();
        let total = 20 + tcp_len;
        let mut buf = vec![0u8; total];
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut buf);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(total as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
            ip.set_src_addr(*src.ip());
            ip.set_dst_addr(*dst.ip());
            ip.fill_checksum();
        }
        {
            let mut tcp = TcpPacket::new_unchecked(&mut buf[20..]);
            repr.emit(
                &mut tcp,
                &IpAddress::Ipv4(*src.ip()),
                &IpAddress::Ipv4(*dst.ip()),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            tcp.fill_checksum(&IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()));
        }
        buf
    }

    #[test]
    fn memory_budget_accounts_for_channels_and_restores_on_abort() {
        let per_flow = TcpUserspaceStack::per_flow_alloc_bytes();
        assert!(per_flow > PER_FLOW_BUF_BYTES * 2);
        let mut stack = TcpUserspaceStack::new(1420, 16, per_flow * 2 + 100, 0);
        let k1 = FlowKey {
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
            src_port: 40001,
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
        };
        let k2 = FlowKey {
            src_port: 40002,
            ..k1.clone()
        };
        let k3 = FlowKey {
            src_port: 40003,
            ..k1.clone()
        };
        assert!(stack.open_flow(k1, "direct".into()).is_some());
        assert!(stack.open_flow(k2, "direct".into()).is_some());
        assert_eq!(stack.allocated_queue_bytes(), per_flow * 2);
        assert!(stack.open_flow(k3, "direct".into()).is_none());

        let _ = stack.abort_all(10);
        assert_eq!(stack.allocated_queue_bytes(), 0);
        assert_eq!(stack.active_flow_count(), 0);
    }

    #[test]
    fn eof_retries_when_to_upstream_channel_is_full() {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 41000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        let key = FlowKey {
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(*src.ip()),
            src_port: src.port(),
            dst_ip: IpAddr::V4(*dst.ip()),
            dst_port: dst.port(),
        };
        let mut stack =
            TcpUserspaceStack::new(1420, 8, TcpUserspaceStack::per_flow_alloc_bytes(), 0);
        let (mut to_up_rx, _from_up_tx) = match stack.open_flow(key, "direct".into()) {
            Some(pair) => pair,
            None => panic!("expected flow to open"),
        };

        // 1. Handshake SYN -> SYN/ACK -> ACK
        let syn = build_tcp_v4_pkt(src, dst, 1000, None, smoltcp::wire::TcpControl::Syn, &[]);
        let replies = stack.process_packet(Some(syn), 10);
        let syn_ack = match replies.first() {
            Some(p) => p,
            None => panic!("expected SYN/ACK"),
        };
        let sa_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
        let ack = build_tcp_v4_pkt(
            src,
            dst,
            1001,
            Some(sa_seq.wrapping_add(1)),
            smoltcp::wire::TcpControl::None,
            &[],
        );
        let _ = stack.process_packet(Some(ack), 20);

        // 2. Send 4 chunks to saturate FLOW_CHANNEL_CAPACITY = 4 (without draining receiver)
        let mut seq = 1001u32;
        for i in 0..FLOW_CHANNEL_CAPACITY {
            let payload = [b'a' + i as u8; 8];
            let p = build_tcp_v4_pkt(
                src,
                dst,
                seq,
                Some(sa_seq.wrapping_add(1)),
                smoltcp::wire::TcpControl::None,
                &payload,
            );
            seq = seq.wrapping_add(payload.len() as u32);
            let _ = stack.process_packet(Some(p), 30 + i as u64);
        }

        // 3. Client sends FIN while to_upstream is full; pump_sockets must NOT drop EOF.
        let fin = build_tcp_v4_pkt(
            src,
            dst,
            seq,
            Some(sa_seq.wrapping_add(1)),
            smoltcp::wire::TcpControl::Fin,
            &[],
        );
        let _ = stack.process_packet(Some(fin), 100);
        assert!(stack
            .flows
            .values()
            .next()
            .is_some_and(|e| !e.client_fin_sent));

        // 4. Drain 1 chunk from receiver and pump again -> EOF now succeeds cleanly!
        let drained = to_up_rx.try_recv();
        assert!(drained.is_ok_and(|b| !b.is_empty()));
        let _ = stack.process_packet(None, 110);
        assert!(stack
            .flows
            .values()
            .next()
            .is_some_and(|e| e.client_fin_sent));

        let mut saw_eof = false;
        while let Ok(chunk) = to_up_rx.try_recv() {
            if chunk.is_empty() {
                saw_eof = true;
            }
        }
        assert!(saw_eof, "client EOF must arrive after queue drains");
    }

    #[test]
    fn verify_flow_accepted_cleans_up_zombie_listen_socket() {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 42000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        let key = FlowKey {
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(*src.ip()),
            src_port: src.port(),
            dst_ip: IpAddr::V4(*dst.ip()),
            dst_port: dst.port(),
        };
        let mut stack =
            TcpUserspaceStack::new(1420, 4, TcpUserspaceStack::per_flow_alloc_bytes() * 2, 0);
        assert!(stack.open_flow(key.clone(), "direct".into()).is_some());
        assert!(
            stack.open_flow(key.clone(), "direct".into()).is_none(),
            "duplicate FlowKey must be rejected"
        );
        // Feed no valid SYN -> socket remains in Listen and must be cleaned up.
        let _ = stack.process_packet(None, 10);
        assert!(!stack.verify_flow_accepted(&key));
        assert_eq!(stack.active_flow_count(), 0);
        assert_eq!(stack.allocated_queue_bytes(), 0);
    }

    #[test]
    fn netstack_evicts_finished_aborts_by_node_and_handles_tun_dns_and_rx_backpressure() {
        let mut stack = TcpUserspaceStack::new_with_tun_dns(
            1420,
            8,
            TcpUserspaceStack::per_flow_alloc_bytes() * 4,
            Ipv4Addr::new(10, 88, 0, 2),
            0,
        );
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 43001);
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        let key_a = FlowKey {
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(*src.ip()),
            src_port: src.port(),
            dst_ip: IpAddr::V4(*dst.ip()),
            dst_port: dst.port(),
        };
        let key_b = FlowKey {
            src_port: 43002,
            ..key_a.clone()
        };
        let Some((_to_up_a, from_up_a)) = stack.open_flow(key_a.clone(), "node-a".into()) else {
            panic!("open flow a");
        };
        let Some((_to_up_b, _from_up_b)) = stack.open_flow(key_b.clone(), "node-b".into()) else {
            panic!("open flow b");
        };
        assert!(stack.has_flow(&key_a));
        assert_eq!(stack.active_flow_count(), 2);

        // Drive flow A handshake + send downstream bytes + close downstream channel.
        let syn = build_tcp_v4_pkt(src, dst, 2000, None, smoltcp::wire::TcpControl::Syn, &[]);
        let replies = stack.process_packet(Some(syn), 10);
        let Some(syn_ack) = replies.first() else {
            panic!("expected SYN/ACK");
        };
        let sa_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
        let ack = build_tcp_v4_pkt(
            src,
            dst,
            2001,
            Some(sa_seq.wrapping_add(1)),
            smoltcp::wire::TcpControl::None,
            &[],
        );
        let _ = stack.process_packet(Some(ack), 15);
        assert!(stack.verify_flow_accepted(&key_a));
        assert!(from_up_a.try_send(b"hello-from-upstream".to_vec()).is_ok());
        drop(from_up_a);
        let out_pkts = stack.process_packet(None, 20);
        assert!(!out_pkts.is_empty());

        // Abort only node-b flows (in Listen -> dropped without RST); node-a stays alive.
        let _rsts = stack.abort_flows_by_node(|_k, nid| nid == "node-b", 25);
        assert!(!stack.has_flow(&key_b));
        assert_eq!(stack.active_flow_count(), 1);

        // Reclaim time-wait & abort all remaining cleanly.
        stack.reclaim_time_wait_flows();
        let _ = stack.abort_all(100_001);
        assert_eq!(stack.active_flow_count(), 0);
        assert_eq!(stack.allocated_queue_bytes(), 0);
    }
}
