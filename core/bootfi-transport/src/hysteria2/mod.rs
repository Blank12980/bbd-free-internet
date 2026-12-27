mod salamander_tls;
mod tunnel;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) use salamander_tls::{build_quic_client_config, classify_quinn_connect_error};
pub use salamander_tls::{
    parse_port_hopping, salamander_deobfuscate, salamander_obfuscate, SalamanderUdpSocket,
};
pub use tunnel::{
    connect_hysteria2_tcp, connect_hysteria2_udp, probe_hysteria2, Hysteria2Stream,
    Hysteria2UdpTunnel,
};
