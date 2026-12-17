//! Finite role labels keep diagnostic counters independent without storing URLs or SNI.
use crate::telegram_ip_to_dc;
use std::net::IpAddr;

pub fn telegram_role(dc: u8, media: bool) -> &'static str {
    let labels = if media {
        [
            "telegram.media",
            "telegram.dc1.media",
            "telegram.dc2.media",
            "telegram.dc3.media",
            "telegram.dc4.media",
            "telegram.dc5.media",
        ]
    } else {
        [
            "telegram.chat",
            "telegram.dc1.chat",
            "telegram.dc2.chat",
            "telegram.dc3.chat",
            "telegram.dc4.chat",
            "telegram.dc5.chat",
        ]
    };
    labels.get(usize::from(dc)).copied().unwrap_or(labels[0])
}

pub fn service_role<'a>(category: &'a str, host: &str, ip: Option<IpAddr>) -> &'a str {
    let under = |domain: &str| {
        host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    match category {
        "youtube" if under("googlevideo.com") => "youtube.video",
        "youtube" if under("ytimg.com") => "youtube.thumbnail",
        "youtube" if under("googleapis.com") => "youtube.api",
        "whatsapp"
            if host == "mmg.whatsapp.net"
                || (under("whatsapp.net")
                    && (host.starts_with("mmg-")
                        || host.starts_with("media.")
                        || host.starts_with("media-"))) =>
        {
            "whatsapp.media"
        }
        "whatsapp" if host == "web.whatsapp.com" || under("whatsapp.net") => "whatsapp.chat",
        "discord" if host == "gateway.discord.gg" => "discord.gateway",
        "discord" if under("discord.media") || host == "cdn.discordapp.com" => "discord.media",
        "discord" if host == "discord.com" => "discord.api",
        "telegram" => ip
            .and_then(telegram_ip_to_dc)
            .map(|(dc, media)| telegram_role(dc, media))
            .unwrap_or(category),
        _ => category,
    }
}

#[test]
fn roles_do_not_cross_service_boundaries() {
    assert_eq!(
        service_role("youtube", "rr.googlevideo.com", None),
        "youtube.video"
    );
    assert_eq!(
        service_role("youtube", "i.ytimg.com", None),
        "youtube.thumbnail"
    );
    assert_eq!(
        service_role("youtube", "evilgooglevideo.com", None),
        "youtube"
    );
    assert_eq!(
        service_role("whatsapp", "mmg.whatsapp.net", None),
        "whatsapp.media"
    );
    assert_eq!(
        service_role("whatsapp", "web.whatsapp.com", None),
        "whatsapp.chat"
    );
    assert_ne!(telegram_role(2, true), telegram_role(2, false));
    assert_ne!(telegram_role(2, true), telegram_role(4, true));
}
