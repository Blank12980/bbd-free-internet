mod awg_obfs;
mod tunnel;

#[cfg(test)]
mod tests;

pub use awg_obfs::{
    build_awg_cps_packet, build_outbound_wire_packets, deobfuscate_wg_packet,
    deobfuscate_wg_packet_with_hint, obfuscate_wg_packet,
};
pub use tunnel::{DecapsulateOutcome, WireGuardTunnel};
