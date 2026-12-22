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

fn telegram_ws_host_role(host_norm: &str) -> Option<&'static str> {
    let sub = host_norm.strip_suffix(".web.telegram.org")?;
    let (media, rest) = if let Some(r) = sub.strip_prefix("kws") {
        (false, r)
    } else if let Some(r) = sub.strip_prefix("zws") {
        (true, r)
    } else {
        return None;
    };
    let dc_str = rest.split('-').next()?;
    let dc = dc_str.parse::<u8>().ok()?;
    (1..=5).contains(&dc).then(|| telegram_role(dc, media))
}

pub fn service_role<'a>(category: &'a str, host: &str, ip: Option<IpAddr>) -> &'a str {
    let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host_norm.as_str();
    let under = |domain: &str| {
        h == domain
            || h.strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    match category {
        "youtube" if under("googlevideo.com") => "youtube.video",
        "youtube" if under("ytimg.com") => "youtube.thumbnail",
        "youtube" if under("googleapis.com") => "youtube.api",
        "whatsapp"
            if h == "mmg.whatsapp.net"
                || h == "mmx-ds.cdn.whatsapp.net"
                || h == "pps.whatsapp.net"
                || h == "static.whatsapp.net"
                || (under("whatsapp.net")
                    && (h.starts_with("mmg-")
                        || h.starts_with("media.")
                        || h.starts_with("media-"))) =>
        {
            "whatsapp.media"
        }
        "whatsapp" if h == "web.whatsapp.com" || under("whatsapp.net") => "whatsapp.chat",
        "discord" if h == "gateway.discord.gg" => "discord.gateway",
        "discord"
            if under("discord.media")
                || h == "cdn.discordapp.com"
                || h == "media.discordapp.net" =>
        {
            "discord.media"
        }
        "discord" if h == "discord.com" => "discord.api",
        "telegram" => telegram_ws_host_role(h)
            .or_else(|| {
                ip.and_then(telegram_ip_to_dc)
                    .map(|(dc, media)| telegram_role(dc, media))
            })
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
    assert_eq!(
        service_role("telegram", "KWS4-1.web.telegram.org.", None),
        "telegram.dc4.chat"
    );
    assert_eq!(
        service_role("telegram", "zws2.web.telegram.org.", None),
        "telegram.dc2.media"
    );
    assert_eq!(
        service_role("whatsapp", "mmx-ds.cdn.whatsapp.net.", None),
        "whatsapp.media"
    );
    assert_eq!(
        service_role("discord", "media.discordapp.net.", None),
        "discord.media"
    );
}
