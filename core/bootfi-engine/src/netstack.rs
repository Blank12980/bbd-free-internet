use bootfi_model::{FlowKey, NodeId};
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
                self.allocated_queue_bytes = self
                    .allocated_queue_bytes
                    .saturating_sub(PER_FLOW_BUF_BYTES * 2);
            }
            return true;
        }
        false
    }

    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Registers a new TCP stream flow bounded by global flow and memory caps.
    /// Returns `(to_upstream_rx, from_upstream_tx)` for the upstream transport task.
    pub fn open_flow(&mut self, key: FlowKey, node_id: NodeId) -> Option<FlowStreamPair> {
        let per_flow_alloc = PER_FLOW_BUF_BYTES * 2;
        if self.flows.len() >= self.max_flows
            || self.allocated_queue_bytes + per_flow_alloc > self.max_total_queue_bytes
        {
            return None;
        }

        let rx_buf = SocketBuffer::new(vec![0u8; PER_FLOW_BUF_BYTES]);
        let tx_buf = SocketBuffer::new(vec![0u8; PER_FLOW_BUF_BYTES]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_ack_delay(None);
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));

        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::from(key.dst_ip)),
            port: key.dst_port,
        };
        if sock.listen(listen_ep).is_err() {
            return None;
        }

        let handle = self.sockets.add(sock);
        let (to_up_tx, to_up_rx) = mpsc::channel(64);
        let (from_up_tx, from_up_rx) = mpsc::channel(64);
        self.allocated_queue_bytes += per_flow_alloc;

        self.flows.insert(
            key,
            FlowEntry {
                handle,
                node_id,
                to_upstream: to_up_tx,
                from_upstream: from_up_rx,
                pending_to_client: Vec::new(),
                upstream_closed: false,
                client_fin_sent: false,
            },
        );
        Some((to_up_rx, from_up_tx))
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
                self.allocated_queue_bytes = self
                    .allocated_queue_bytes
                    .saturating_sub(PER_FLOW_BUF_BYTES * 2);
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
        let mut scratch = [0u8; 16_384];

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
                // Empty byte chunk signals client EOF / half-close to upstream.
                let _ = entry.to_upstream.try_send(Vec::new());
                entry.client_fin_sent = true;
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
                self.allocated_queue_bytes = self
                    .allocated_queue_bytes
                    .saturating_sub(PER_FLOW_BUF_BYTES * 2);
            }
        }
    }
}
