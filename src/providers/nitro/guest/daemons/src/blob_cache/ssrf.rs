use crate::blob_cache::auth::{sha256_hex, verify_sig};
use crate::blob_cache::config::{BlobCacheConfig, MAX_WARM_BODY};
use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

#[derive(Debug, Clone)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    pub host_header: String,
}

impl ParsedOrigin {
    pub fn netloc(&self) -> String {
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 {
        return false; // 0.0.0.0/8 unspecified / this network
    }
    if o[0] == 10 {
        return false; // 10.0.0.0/8 RFC 1918
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false; // 100.64.0.0/10 CGNAT
    }
    if o[0] == 127 {
        return false; // 127.0.0.0/8 loopback
    }
    if o[0] == 169 && o[1] == 254 {
        return false; // 169.254.0.0/16 link-local / IMDS
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false; // 172.16.0.0/12 RFC 1918
    }
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false; // 192.0.0.0/24 & TEST-NET-1
    }
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return false; // 192.88.99.0/24 6to4 relay
    }
    if o[0] == 192 && o[1] == 168 {
        return false; // 192.168.0.0/16 RFC 1918
    }
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return false; // 198.18.0.0/15 benchmarking
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false; // 198.51.100.0/24 TEST-NET-2
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false; // 203.0.113.0/24 TEST-NET-3
    }
    if o[0] >= 224 {
        return false; // multicast, reserved, broadcast
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let s = ip.segments();
    // IPv4-compatible ::/96
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // Discard 100::/64
    if s[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }
    // Teredo 2001::/32, NAT64 64:ff9b::/96, benchmarking 2001:2::/48, doc 2001:db8::/32
    if (s[0] == 0x2001 && s[1] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x0064 && s[1] == 0xff9b)
    {
        return false;
    }
    // ULA fc00::/7
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10 & site-local fec0::/10
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Global unicast 2000::/3
    (s[0] & 0xe000) == 0x2000
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn raw_authority_has_userinfo(raw_url: &str) -> bool {
    if let Some(pos) = raw_url.find("://") {
        let rest = &raw_url[pos + 3..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        return rest[..auth_end].contains('@');
    }
    false
}

fn extract_raw_explicit_port(raw_url: &str) -> Result<Option<u16>, &'static str> {
    let Some(pos) = raw_url.find("://") else {
        return Ok(None);
    };
    let rest = &raw_url[pos + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    let hostport = auth.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(auth);
    let port_part = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((_, tail)) = after_bracket.split_once(']') else {
            return Err("invalid host");
        };
        tail.strip_prefix(':')
    } else if let Some((_, p)) = hostport.rsplit_once(':') {
        Some(p)
    } else {
        None
    };
    let Some(p_str) = port_part else {
        return Ok(None);
    };
    if p_str.is_empty() {
        return Ok(None);
    }
    if !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let p_num: u32 = p_str.parse().map_err(|_| "invalid port")?;
    if !(1..=65535).contains(&p_num) {
        return Err("invalid port");
    }
    Ok(Some(p_num as u16))
}

fn parse_origin_common(raw_url: &str) -> Result<(Url, ParsedOrigin), &'static str> {
    if raw_authority_has_userinfo(raw_url) {
        return Err("url must not contain credentials");
    }
    let explicit_port = extract_raw_explicit_port(raw_url)?;
    let parsed = Url::parse(raw_url).map_err(|e| match e {
        url::ParseError::InvalidPort => "invalid port",
        _ => "invalid url",
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("url must not contain credentials");
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return Err("unsupported scheme"),
    };
    let port = match explicit_port {
        Some(p) => p,
        None => parsed.port().unwrap_or(default_port),
    };
    if port == 0 {
        return Err("invalid port");
    }
    let host = match parsed.host() {
        Some(Host::Domain(d)) => d.trim().to_ascii_lowercase().trim_end_matches('.').to_string(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => return Err("missing hostname"),
    };
    if host.is_empty() {
        return Err("missing hostname");
    }
    let mut target = parsed.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(q) = parsed.query() {
        target.push('?');
        target.push_str(q);
    }
    let host_disp = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_disp
    } else {
        format!("{host_disp}:{port}")
    };
    let origin = ParsedOrigin {
        scheme,
        host,
        port,
        target,
        host_header,
    };
    Ok((parsed, origin))
}

pub fn parse_origin_url_for_connect(raw_url: &str) -> Result<ParsedOrigin, String> {
    parse_origin_common(raw_url)
        .map(|(_, o)| o)
        .map_err(|e| e.to_string())
}

pub fn validate_origin_url(
    raw_url: &str,
    allow_insecure: bool,
    allow_private: bool,
) -> Result<ParsedOrigin, String> {
    if raw_url.is_empty() || raw_url.len() > MAX_WARM_BODY {
        return Err("invalid origin url length".to_string());
    }
    let (_url, origin) = parse_origin_common(raw_url).map_err(|e| match e {
        "invalid port" => "invalid origin port".to_string(),
        "url must not contain credentials" => "origin url must not contain credentials".to_string(),
        "missing hostname" => "origin url missing hostname".to_string(),
        "unsupported scheme" => "origin url must use https".to_string(),
        other => other.to_string(),
    })?;
    let scheme_ok = if allow_insecure {
        origin.scheme == "https" || origin.scheme == "http"
    } else {
        origin.scheme == "https"
    };
    if !scheme_ok {
        return Err("origin url must use https".to_string());
    }
    if !allow_private {
        let h = origin.host.as_str();
        if h == "localhost"
            || h == "metadata.google.internal"
            || h.ends_with(".localhost")
            || h.ends_with(".local")
            || h.ends_with(".internal")
            || h.ends_with(".cluster.local")
        {
            return Err("origin host is not allowed".to_string());
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err("origin ip is not public".to_string());
            }
        }
    }
    Ok(origin)
}

pub async fn resolve_origin_url(
    raw_url: &str,
    allow_insecure: bool,
    allow_private: bool,
) -> Result<(ParsedOrigin, IpAddr), String> {
    let origin = validate_origin_url(raw_url, allow_insecure, allow_private)?;
    if let Ok(ip) = origin.host.parse::<IpAddr>() {
        if !allow_private && !is_public_ip(ip) {
            return Err("origin resolved to non-public ip".to_string());
        }
        return Ok((origin, ip));
    }
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((origin.host.as_str(), origin.port))
        .await
        .map_err(|_| "origin hostname did not resolve".to_string())?
        .map(|sa| sa.ip())
        .collect();
    let Some(&first_ip) = addrs.first() else {
        return Err("origin hostname did not resolve".to_string());
    };
    if !allow_private {
        for ip in &addrs {
            if !is_public_ip(*ip) {
                return Err("origin resolved to non-public ip".to_string());
            }
        }
    }
    Ok((origin, first_ip))
}

pub fn validate_peer_url(
    cfg: &BlobCacheConfig,
    peer_url: &str,
    expected_key: &str,
    peer_auth_exp: &str,
    peer_auth_sig: &str,
) -> Result<ParsedOrigin, (u16, String)> {
    if peer_url.is_empty() || peer_url.len() > MAX_WARM_BODY {
        return Err((400, "invalid peer url length".to_string()));
    }
    let peer_hash = sha256_hex(peer_url.as_bytes());
    if !verify_sig(
        &cfg.hmac_key,
        "PEER",
        expected_key,
        &peer_hash,
        peer_auth_exp,
        peer_auth_sig,
    ) {
        return Err((403, "invalid peer binding signature".to_string()));
    }

    let (parsed, origin) = parse_origin_common(peer_url).map_err(|e| match e {
        "invalid port" => (400, "invalid peer port".to_string()),
        "url must not contain credentials" => {
            (400, "peer url must not contain credentials".to_string())
        }
        "missing hostname" => (400, "peer url missing host".to_string()),
        "unsupported scheme" => (400, "peer url scheme not allowed".to_string()),
        other => (400, other.to_string()),
    })?;

    let scheme_ok = if cfg.allow_https_peer {
        origin.scheme == "http" || origin.scheme == "https"
    } else {
        origin.scheme == "http"
    };
    if !scheme_ok {
        return Err((400, "peer url scheme not allowed".to_string()));
    }
    if origin.port != cfg.peer_port {
        return Err((400, format!("peer port must be {}", cfg.peer_port)));
    }
    let decoded_path = percent_decode_str(parsed.path())
        .decode_utf8()
        .map_err(|_| (400, "invalid peer path".to_string()))?;
    if decoded_path != format!("/blobs/{expected_key}") {
        return Err((400, "peer path must match requested blob key".to_string()));
    }
    let ip: Ipv4Addr = origin
        .host
        .parse()
        .map_err(|_| (400, "peer host must be a literal IPv4 address".to_string()))?;
    let oct = ip.octets();
    let is_link_local = oct[0] == 169 && oct[1] == 254;
    let is_multicast = (224..=239).contains(&oct[0]);
    let is_unspecified = ip.is_unspecified();
    let is_reserved = oct[0] >= 240;
    if is_link_local || is_multicast || is_unspecified || is_reserved {
        return Err((400, "peer ip is not allowed".to_string()));
    }
    if ip.is_loopback() {
        if !cfg.allow_loopback_peer {
            return Err((400, "peer loopback ip is not allowed".to_string()));
        }
    } else if !is_rfc1918_ipv4(ip) {
        return Err((400, "peer ip must be RFC1918 private IPv4".to_string()));
    }

    let mut inner_exp: Option<String> = None;
    let mut inner_sig: Option<String> = None;
    if let Some(q) = parsed.query() {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            if k == "origin" || k == "peer" {
                return Err((400, "peer url must not include nested origin or peer".to_string()));
            }
            if k == "exp" && inner_exp.is_none() {
                inner_exp = Some(v.into_owned());
            } else if k == "sig" && inner_sig.is_none() {
                inner_sig = Some(v.into_owned());
            }
        }
    }
    if !verify_sig(
        &cfg.hmac_key,
        "GET",
        expected_key,
        "",
        inner_exp.as_deref().unwrap_or(""),
        inner_sig.as_deref().unwrap_or(""),
    ) {
        return Err((403, "invalid peer signature".to_string()));
    }
    Ok(origin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn public_ip_filters_private_and_cgnat() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(52, 92, 10, 1))));
    }

    #[test]
    fn invalid_ports_map_to_error() {
        assert!(validate_origin_url("http://127.0.0.1:99999/a", true, true).is_err());
        assert!(validate_origin_url("http://127.0.0.1:abc/a", true, true).is_err());
        assert!(validate_origin_url("https://100.64.0.1/secret", false, false).is_err());
        assert!(validate_origin_url("https://localhost/blob", false, false).is_err());
    }
}
