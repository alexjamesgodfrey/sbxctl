use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

use crate::blob_cache::auth::verify_sig;
use crate::blob_cache::config::BlobCacheConfig;
use crate::common::{is_rfc1918_ipv4, sha256_hex};

#[derive(Debug, Clone)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    pub host_header: String,
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] & 0xf0) == 0xf0)
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_ipv4(v4),
            None => {
                let s = v6.segments();
                let is_nat64_priv = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0
                    && !is_public_ipv4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
                !(v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || (s[0] & 0xffc0) == 0xfec0
                    || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
                    || is_nat64_priv
                    || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                    || (s[0] == 0x2001 && s[1] == 0)
                    || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)
                    || (s[0] == 0x2001 && (0x0010..=0x002f).contains(&s[1]))
                    || (s[0] == 0x2001 && s[1] == 0x0db8)
                    || (s[0] == 0x2002 && !is_public_ipv4(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8))))
            }
        },
    }
}

pub fn parse_origin_url_for_connect(raw_url: &str) -> Result<ParsedOrigin, String> {
    let u = url::Url::parse(raw_url).map_err(|_| "invalid origin URL".to_string())?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("origin URL must not include credentials".into());
    }
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported origin scheme: {scheme}"));
    }
    let host = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        Some(url::Host::Domain(d)) => d.to_string(),
        None => return Err("origin URL missing host".into()),
    };
    let def_port = if scheme == "https" { 443 } else { 80 };
    let port = u.port().unwrap_or(def_port);
    let mut target = if u.path().is_empty() { "/" } else { u.path() }.to_string();
    if let Some(q) = u.query() {
        target.push('?');
        target.push_str(q);
    }
    let host_header = if port == def_port { host.clone() } else { format!("{host}:{port}") };
    Ok(ParsedOrigin { scheme, host, port, target, host_header })
}

pub fn validate_origin_url(raw_url: &str, allow_insecure: bool, allow_private: bool) -> Result<ParsedOrigin, String> {
    let parsed = parse_origin_url_for_connect(raw_url)?;
    if parsed.scheme != "https" && !allow_insecure {
        return Err("non-HTTPS origin URL rejected".into());
    }
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if !allow_private && !is_public_ip(ip) {
            return Err(format!("origin resolves to non-public IP: {ip}"));
        }
    }
    Ok(parsed)
}

pub async fn resolve_origin_url(raw_url: &str, allow_insecure: bool, allow_private: bool) -> Result<(ParsedOrigin, IpAddr), String> {
    let parsed = validate_origin_url(raw_url, allow_insecure, allow_private)?;
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        return Ok((parsed, ip));
    }
    let target = format!("{}:{}", parsed.host, parsed.port);
    let addrs = tokio::task::spawn_blocking(move || target.to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()))
        .await
        .map_err(|e| format!("DNS join failed: {e}"))?
        .map_err(|e| format!("origin DNS resolve failed: {e}"))?;
    if addrs.is_empty() {
        return Err("origin DNS returned no addresses".into());
    }
    if !allow_private {
        if let Some(bad) = addrs.iter().find(|ip| !is_public_ip(**ip)) {
            return Err(format!("origin resolves to non-public IP: {bad}"));
        }
    }
    let chosen = addrs.iter().find(|ip| ip.is_ipv4()).copied().unwrap_or(addrs[0]);
    Ok((parsed, chosen))
}

pub fn validate_peer_url(cfg: &BlobCacheConfig, raw_peer: &str, blob_key: &str, peer_exp: &str, peer_sig: &str) -> Result<(), (u16, String)> {
    if !verify_sig(&cfg.hmac_key, "PEER", blob_key, &sha256_hex(raw_peer.as_bytes()), peer_exp, peer_sig) {
        return Err((403, "forbidden peer binding signature".into()));
    }
    let u = url::Url::parse(raw_peer).map_err(|_| (400, "invalid peer URL".to_string()))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err((400, "peer URL must not include credentials".into()));
    }
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && !(cfg.allow_https_peer && scheme == "https") {
        return Err((400, format!("unsupported peer URL scheme: {scheme}")));
    }
    let port = u.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    if port != cfg.peer_port {
        return Err((400, format!("peer port {port} != {}", cfg.peer_port)));
    }
    let decoded_path = percent_decode_str(u.path()).decode_utf8().map_err(|_| (400, "invalid peer URL path".to_string()))?;
    if decoded_path != format!("/blobs/{blob_key}") {
        return Err((400, "peer URL path must match /blobs/<key>".into()));
    }
    let v4 = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip,
        Some(url::Host::Ipv6(_)) => return Err((400, "peer URL host must be IPv4".into())),
        _ => return Err((400, "peer URL host must be an IP literal".into())),
    };
    let oct = v4.octets();
    if (oct[0] == 169 && oct[1] == 254) || (224..=239).contains(&oct[0]) || v4.is_unspecified() || oct[0] >= 240 {
        return Err((400, format!("peer IP not allowed: {v4}")));
    }
    if v4.is_loopback() && !cfg.allow_loopback_peer {
        return Err((400, "peer loopback address forbidden".into()));
    } else if !v4.is_loopback() && !is_rfc1918_ipv4(v4) {
        return Err((400, format!("peer IP not RFC1918: {v4}")));
    }
    let (mut inner_exp, mut inner_sig) = (String::new(), String::new());
    if let Some(q) = u.query() {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            if k == "origin" || k == "peer" {
                return Err((400, "peer URL must not include nested origin or peer".into()));
            }
            if k == "exp" && inner_exp.is_empty() { inner_exp = v.into_owned(); }
            else if k == "sig" && inner_sig.is_empty() { inner_sig = v.into_owned(); }
        }
    }
    if !verify_sig(&cfg.hmac_key, "GET", blob_key, "", &inner_exp, &inner_sig) {
        return Err((403, "invalid inner peer GET signature".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_and_origin_validation() {
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        for priv_ip in [
            "127.0.0.1", "10.0.1.5", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1",
            "64:ff9b::10.0.0.1", "64:ff9b:1::1", "100::1", "2001::1", "2001:2::1", "2001:20::1", "fec0::1",
        ] {
            assert!(!is_public_ip(priv_ip.parse().unwrap()));
        }
        assert!(validate_origin_url("http://s3.amazonaws.com/k", false, false).is_err());
        assert!(validate_origin_url("https://169.254.169.254/latest", false, false).is_err());
        assert!(validate_origin_url("https://example.com/a?b=1", false, false).is_ok());
    }
}
