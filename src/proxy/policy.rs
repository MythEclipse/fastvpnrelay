//! Destination parsing and policy enforcement (SSRF protection).
//!
//! A public relay must never be usable to reach the host's loopback services,
//! the VPN watchdog, Docker networks, Tailscale peers or cloud metadata. We
//! resolve the destination here and dial the validated IP through the upstream
//! proxy, so DNS rebinding cannot redirect the tunnel inward.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Result, bail};

use crate::proxy::config::Config;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Parse a CONNECT authority (`host:port`, `[::1]:443`) or an absolute URI
    /// (`http://host/path`, `https://host:8443/path`).
    pub fn parse(raw: &str, connect: bool) -> Result<Self> {
        if connect {
            let (host, port) = raw
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("CONNECT target must be host:port"))?;
            let port: u16 = port
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port in CONNECT target"))?;
            if port == 0 {
                bail!("port 0 is not allowed");
            }
            let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
            if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
                bail!("invalid host in CONNECT target");
            }
            return Ok(Self {
                host: host.to_string(),
                port,
            });
        }

        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| anyhow::anyhow!("absolute-form URI required"))?;
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            bail!("unsupported URI scheme");
        }
        let authority = rest.split('/').next().unwrap_or("").split('?').next().unwrap_or("");
        let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
        let (host, port) = if let Some(bracket_end) = authority.find(']') {
            let host = &authority[1..bracket_end];
            let after = &authority[bracket_end + 1..];
            let port = after
                .strip_prefix(':')
                .map(|p| p.parse::<u16>())
                .transpose()
                .map_err(|_| anyhow::anyhow!("invalid port"))?
                .unwrap_or(default_port);
            (host, port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p.parse::<u16>().map_err(|_| anyhow::anyhow!("invalid port"))?;
            (h, port)
        } else {
            (authority, default_port)
        };
        if host.is_empty() || port == 0 {
            bail!("invalid authority in URI");
        }
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    BlockedPort,
    BlockedAddress,
    ResolveFailed,
}

/// Check whether an IP is globally routable. Conservative: anything not
/// clearly public is refused.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8 // doc
                || (v6.segments()[0] & 0xff00) == 0xff00
            // ff00::/8 (is_multicast covers)
            {
                return false;
            }
            // 64:ff9b::/96 NAT64 — validate the embedded IPv4 address.
            let s = v6.segments();
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return is_public_v4(v4);
            }
            true
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 100.64/10
    // (Tailscale/CGNAT), 192.0.0/24, 192.0.2/24, 198.18/15, 198.51.100/24,
    // 203.0.113/24, 224/4 multicast, 240/4 reserved.
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19 || o[1] == 51))
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224)
}

impl Config {
    pub fn port_allowed(&self, port: u16) -> bool {
        if let Some(allowed) = &self.allowed_ports {
            return allowed.contains(&port);
        }
        !self.blocked_ports.contains(&port)
    }

    /// Resolve the target with a timeout and validate all resulting addresses.
    /// Returns concrete IPs with IPv4 preferred and deduplicated.
    pub async fn resolve_targets(&self, target: &Target) -> Result<Vec<IpAddr>, PolicyError> {
        if !self.port_allowed(target.port) {
            return Err(PolicyError::BlockedPort);
        }
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            if !self.allow_private_targets && !is_public_ip(ip) {
                return Err(PolicyError::BlockedAddress);
            }
            return Ok(vec![ip]);
        }
        let addrs: Vec<IpAddr> = match tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tokio::net::lookup_host(target.authority()),
        )
        .await
        {
            Ok(Ok(iter)) => iter.map(|s| s.ip()).collect(),
            _ => return Err(PolicyError::ResolveFailed),
        };
        if addrs.is_empty() {
            return Err(PolicyError::ResolveFailed);
        }
        if !self.allow_private_targets && addrs.iter().any(|ip| !is_public_ip(*ip)) {
            return Err(PolicyError::BlockedAddress);
        }
        // Prefer IPv4 for the IPv4-only upstream VPN egress, keeping alternates for retries.
        let mut ordered = Vec::with_capacity(addrs.len());
        for ip in addrs.iter().copied().filter(IpAddr::is_ipv4) {
            if !ordered.contains(&ip) {
                ordered.push(ip);
            }
        }
        for ip in addrs.iter().copied().filter(IpAddr::is_ipv6) {
            if !ordered.contains(&ip) {
                ordered.push(ip);
            }
        }
        Ok(ordered)
    }

    /// Resolve the target and validate all resulting addresses.
    /// Returns the concrete IP to connect to (first resolved public address).
    pub async fn resolve_target(&self, target: &Target) -> Result<IpAddr, PolicyError> {
        self.resolve_targets(target).await.map(|ips| ips[0])
    }
}

/// Format an IP for use in an upstream CONNECT authority line.
pub fn ip_authority(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(_) => format!("{ip}:{port}"),
        IpAddr::V6(_) => format!("[{ip}]:{port}"),
    }
}

/// Prefer IPv4: the upstream VPN egress (OpenVPN/Gluetun) is IPv4-only,
/// so sending an IPv6 literal in CONNECT fails with 503.
#[cfg(test)]
fn select_target_ip(addrs: &[IpAddr]) -> IpAddr {
    addrs.iter().find(|ip| ip.is_ipv4()).copied().unwrap_or(addrs[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_ipv4_when_dns_returns_ipv6_first() {
        let addrs = [
            "2606:4700::6810:7b60".parse::<IpAddr>().unwrap(),
            "104.16.123.96".parse().unwrap(),
        ];
        assert_eq!(select_target_ip(&addrs), addrs[1]);
        let v6only = [addrs[0]];
        assert_eq!(select_target_ip(&v6only), addrs[0]);
    }

    #[test]
    fn parse_connect_authorities() {
        assert_eq!(
            Target::parse("example.com:443", true).unwrap(),
            Target {
                host: "example.com".into(),
                port: 443
            }
        );
        assert_eq!(
            Target::parse("[2001:db8::1]:8443", true).unwrap(),
            Target {
                host: "2001:db8::1".into(),
                port: 8443
            }
        );
        assert!(Target::parse("example.com", true).is_err());
        assert!(Target::parse("example.com:0", true).is_err());
    }

    #[test]
    fn parse_absolute_uris() {
        assert_eq!(
            Target::parse("http://example.com/path?q=1", false).unwrap(),
            Target {
                host: "example.com".into(),
                port: 80
            }
        );
        assert_eq!(
            Target::parse("https://example.com:8443/x", false).unwrap(),
            Target {
                host: "example.com".into(),
                port: 8443
            }
        );
        assert!(Target::parse("ftp://example.com/", false).is_err());
    }

    #[test]
    fn private_ranges_are_blocked() {
        for s in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.79.111.61",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_public_ip(ip), "{s} should be blocked");
        }
        for s in ["1.1.1.1", "8.8.8.8", "45.127.35.244", "2606:4700:4700::1111"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_public_ip(ip), "{s} should be allowed");
        }
    }
}
