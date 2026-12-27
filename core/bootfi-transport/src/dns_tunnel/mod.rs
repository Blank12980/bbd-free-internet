mod arq;
mod codec_wire;
mod connect;
mod stream;

#[cfg(test)]
mod tests;

pub use arq::DnsArqSession;
pub use codec_wire::{
    base32_decode_lower, base32_encode_lower, build_dns_tunnel_query,
    build_dns_tunnel_query_for_type, derive_dns_tunnel_keys, dns_tunnel_record_type_code,
    extract_dns_tunnel_record_payload, extract_dns_txt_payload, max_dns_tunnel_chunk_bytes,
    open_dns_tunnel_frame, seal_dns_tunnel_frame, DnsTunnelQuerySpec,
};
pub use connect::{connect_dns_tunnel, probe_dns_tunnel};
pub use stream::DnsTunnelStream;
