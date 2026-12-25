use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};
use url::Url;

use crate::error::{PrismError, Result};

pub const MAX_REDIRECT_HOPS: usize = 3;
pub const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_AVATAR_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DOC_BYTES: u64 = 25 * 1024 * 1024;

// Strict ZIP-bomb caps for OOXML (.pptx / .docx) parsing
pub const MAX_ZIP_ENTRIES: usize = 512;
pub const MAX_ZIP_ENTRY_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_ZIP_TOTAL_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_ZIP_COMPRESSION_RATIO: u64 = 100;

fn is_forbidden_v4(v4: std::net::Ipv4Addr) -> Option<String> {
    let oct = v4.octets();
    if oct == [169, 254, 169, 254] || oct == [169, 254, 170, 2] || oct == [100, 100, 100, 200] {
        return Some(format!("cloud metadata endpoint ({v4})"));
    }
    if v4.is_loopback() {
        return Some(format!("loopback address ({v4})"));
    }
    if v4.is_link_local() {
        return Some(format!("link-local address ({v4})"));
    }
    if v4.is_private() {
        return Some(format!("private RFC1918 address ({v4})"));
    }
    if v4.is_multicast() {
        return Some(format!("multicast address ({v4})"));
    }
    if v4.is_unspecified() || v4.is_broadcast() {
        return Some(format!("unspecified/broadcast address ({v4})"));
    }
    if oct[0] == 100 && (64..=127).contains(&oct[1]) {
        return Some(format!("CGNAT shared address space ({v4})"));
    }
    None
}

pub fn is_forbidden_ip(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            let normalized = v6.to_string().to_lowercase();
            if normalized == "fd00:ec2::254" {
                return Some(format!("cloud metadata endpoint ({v6})"));
            }
            if v6.is_loopback() {
                return Some(format!("loopback IPv6 ({v6})"));
            }
            if v6.is_unspecified() {
                return Some(format!("unspecified IPv6 ({v6})"));
            }
            if v6.is_multicast() {
                return Some(format!("multicast IPv6 ({v6})"));
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return Some(format!("unique-local IPv6 ({v6})"));
            }
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some(format!("link-local IPv6 ({v6})"));
            }
            if v6 == Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0) {
                return Some(format!("unspecified IPv6 ({v6})"));
            }
            None
        }
    }
}

pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub fn validate_url_egress_with_resolver<F>(raw: &str, resolver: F) -> Result<Vec<IpAddr>>
where
    F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
{
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PrismError::SsrfBlocked {
            url: raw.to_string(),
            reason: "empty URL".to_string(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|e| PrismError::SsrfBlocked {
        url: raw.to_string(),
        reason: format!("invalid URL: {e}"),
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(PrismError::SsrfBlocked {
            url: raw.to_string(),
            reason: format!("scheme '{scheme}' is forbidden (http/https only)"),
        });
    }
    let host = parsed.host_str().ok_or_else(|| PrismError::SsrfBlocked {
        url: raw.to_string(),
        reason: "missing hostname".to_string(),
    })?;
    let clean_host = host.trim_matches(['[', ']']).trim_end_matches('.');

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if let Some(reason) = is_forbidden_ip(ip) {
            return Err(PrismError::SsrfBlocked {
                url: raw.to_string(),
                reason,
            });
        }
        return Ok(vec![ip]);
    }

    let lowered = clean_host.to_ascii_lowercase();
    if matches!(
        lowered.as_str(),
        "localhost" | "metadata.google.internal" | "metadata.internal"
    ) || lowered.ends_with(".localhost")
        || lowered.ends_with(".local")
        || lowered.ends_with(".internal")
    {
        return Err(PrismError::SsrfBlocked {
            url: raw.to_string(),
            reason: format!("forbidden internal hostname '{lowered}'"),
        });
    }

    let ips = resolver(&lowered).map_err(|e| PrismError::DnsUnresolved {
        url: raw.to_string(),
        reason: format!("DNS resolution failed for '{lowered}': {e}"),
    })?;
    if ips.is_empty() {
        return Err(PrismError::DnsUnresolved {
            url: raw.to_string(),
            reason: format!("DNS returned no IP addresses for '{lowered}'"),
        });
    }
    for ip in &ips {
        if let Some(reason) = is_forbidden_ip(*ip) {
            return Err(PrismError::SsrfBlocked {
                url: raw.to_string(),
                reason: format!("resolved IP blocked: {reason}"),
            });
        }
    }
    Ok(ips)
}

pub fn default_resolve_host(host: &str) -> std::io::Result<Vec<IpAddr>> {
    let addrs = (host, 80).to_socket_addrs()?;
    Ok(addrs.map(|a| a.ip()).collect())
}

pub async fn validate_url_egress(raw: &str) -> Result<Vec<IpAddr>> {
    let owned = raw.to_string();
    tokio::task::spawn_blocking(move || {
        validate_url_egress_with_resolver(&owned, default_resolve_host)
    })
    .await
    .map_err(|e| PrismError::SsrfBlocked {
        url: raw.to_string(),
        reason: format!("DNS task join error: {e}"),
    })?
}

pub fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn sanitize_display_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Replaces temp paths like `/tmp/.tmpXXXXXX/team_brief.pptx` with just the basename.
pub fn sanitize_display_path(raw: &str) -> String {
    if raw.contains("/tmp/") || raw.starts_with("/tmp") {
        std::path::Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| raw.to_string())
    } else {
        raw.to_string()
    }
}
