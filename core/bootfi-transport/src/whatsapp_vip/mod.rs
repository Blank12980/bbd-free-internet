mod cache;
mod prefix;

#[cfg(test)]
mod tests;

pub use cache::WhatsappVipFallbackCache;
pub use prefix::{
    build_whatsapp_noise_client_hello, discover_reachable_whatsapp_vip_ip,
    is_same_whatsapp_blocked_prefix, is_valid_whatsapp_noise_server_hello, is_whatsapp_chat_host,
    is_whatsapp_mmx_eligible_host, prioritize_distinct_prefix_ips, verify_whatsapp_noise_over_tcp,
    whatsapp_chat_fallback_addrs, whatsapp_chat_fallback_addrs_with_family,
    STATIC_WA_MMX_FALLBACK_IPS,
};
