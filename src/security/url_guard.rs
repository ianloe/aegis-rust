use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::lookup_host;
use url::Url;

fn is_private_or_reserved_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, ..] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 169 && b == 254
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_cloud_metadata_ip(IpAddr::V4(v4));
            }
            v6 == "fd00:ec2::254".parse::<Ipv6Addr>().unwrap()
        }
    }
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ipv4(v4);
            }
            let segs = v6.segments();
            // ::/96 IPv4-compatible IPv6 addresses
            if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_private_or_reserved_ipv4(embedded) {
                    return true;
                }
            }
            // 64:ff9b::/96 NAT64
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                return true;
            }
            // 2002::/16 6to4
            if segs[0] == 0x2002 {
                let embedded = Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
                if is_private_or_reserved_ipv4(embedded) {
                    return true;
                }
            }
            let seg0 = segs[0];
            // fe80::/10 link-local, fc00::/7 unique local, ff00::/8 multicast
            (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xff00) == 0xff00
        }
    }
}

pub fn validate_safe_http_url(raw_url: &str, allow_private_network: bool) -> Result<Url, String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| "Invalid URL format.".to_string())?;

    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err("Only http:// and https:// URLs are permitted.".to_string());
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URLs with embedded credentials are not permitted.".to_string());
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "Invalid URL host.".to_string())?
        .to_lowercase();
    let bare = host.trim_start_matches('[').trim_end_matches(']');

    if bare == "metadata.google.internal" || bare == "metadata" {
        return Err("Cloud metadata addresses are blocked.".to_string());
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_cloud_metadata_ip(ip) {
            return Err("Cloud metadata addresses are blocked.".to_string());
        }
        if !allow_private_network && is_private_or_reserved_ip(ip) {
            return Err("Private or loopback network URLs are blocked.".to_string());
        }
    } else if !allow_private_network
        && (bare == "localhost"
            || bare.ends_with(".localhost")
            || bare.ends_with(".local")
            || bare.ends_with(".internal"))
    {
        return Err("Private or loopback network URLs are blocked.".to_string());
    }

    Ok(parsed)
}

pub async fn validate_safe_outbound_url(
    raw_url: &str,
    allow_private_network: bool,
) -> Result<(Url, Vec<SocketAddr>), String> {
    let parsed = validate_safe_http_url(raw_url, allow_private_network)?;
    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = parsed.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((parsed, vec![SocketAddr::new(ip, port)]));
    }

    let addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|_| "Unable to resolve outbound host.".to_string())?
        .collect();

    if addrs.is_empty() {
        return Err("Unable to resolve outbound host.".to_string());
    }

    for addr in &addrs {
        let ip = addr.ip();
        if is_cloud_metadata_ip(ip) {
            return Err("Cloud metadata addresses are blocked.".to_string());
        }
        if !allow_private_network && is_private_or_reserved_ip(ip) {
            return Err("Private or loopback network URLs are blocked.".to_string());
        }
    }

    Ok((parsed, addrs))
}

pub fn build_pinned_http_client(
    timeout: Duration,
    parsed_url: &Url,
    vetted_addrs: &[SocketAddr],
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());

    if let Some(host) = parsed_url.host_str() {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if bare.parse::<IpAddr>().is_err() && !vetted_addrs.is_empty() {
            builder = builder.resolve_to_addrs(bare, vetted_addrs);
        }
    }

    builder.build().map_err(|e| e.to_string())
}

pub fn mask_secret_value(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= 10 {
        return Some("****".to_string());
    }
    Some(format!(
        "{}...{}",
        &trimmed[..6],
        &trimmed[trimmed.len() - 4..]
    ))
}
