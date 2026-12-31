//! Pure-Rust RFC 1035 DNS-over-TCP resolver routed strictly through the VPN tunnel
//! so target lookups never leak to the host OS resolver.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::config::Config;
use crate::proxy::policy::{PolicyError, Target, is_public_ip};
use crate::proxy::vpn::EgressDialer;

const DNS_UPSTREAMS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];
const MAX_CACHE_ENTRIES: usize = 1024;
const MIN_TTL_SECS: u64 = 30;
const MAX_TTL_SECS: u64 = 300;
const DNS_TIMEOUT: Duration = Duration::from_secs(4);

type DnsCache = HashMap<String, (Vec<IpAddr>, Instant)>;

fn cache() -> &'static Mutex<DnsCache> {
    static CACHE: OnceLock<Mutex<DnsCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_get(domain: &str) -> Option<Vec<IpAddr>> {
    let mut map = cache().lock().unwrap_or_else(|e| e.into_inner());
    let (ips, expires_at) = map.get(domain)?;
    if Instant::now() < *expires_at {
        return Some(ips.clone());
    }
    map.remove(domain);
    None
}

fn cache_put(domain: String, ips: Vec<IpAddr>, ttl_secs: u32) {
    let ttl = u64::from(ttl_secs).clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    let mut map = cache().lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_CACHE_ENTRIES {
        let now = Instant::now();
        map.retain(|_, (_, exp)| *exp > now);
        if map.len() >= MAX_CACHE_ENTRIES {
            map.clear();
        }
    }
    map.insert(domain, (ips, Instant::now() + Duration::from_secs(ttl)));
}

/// Encode an RFC 1035 DNS-over-TCP A-record query with a 2-byte big-endian length prefix.
pub fn encode_a_query(domain: &str, tx_id: u16) -> Result<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        bail!("invalid domain name length");
    }

    let mut msg = Vec::with_capacity(32 + trimmed.len());
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in '{domain}'");
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0); // end of QNAME
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

    let len = u16::try_from(msg.len()).context("DNS query exceeds u16 length")?;
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&msg);
    Ok(framed)
}

/// Decode an RFC 1035 DNS response (without the 2-byte TCP length prefix),
/// returning all IPv4 `A` records and the minimum TTL.
pub fn decode_a_response(packet: &[u8], expected_tx_id: u16) -> Result<(Vec<Ipv4Addr>, u32)> {
    if packet.len() < 12 {
        bail!("DNS response too short");
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        bail!("DNS transaction ID mismatch");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        bail!("DNS packet is not a response");
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        bail!("DNS lookup failed with RCODE {rcode}");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_name(packet, off)?;
        if off + 4 > packet.len() {
            bail!("truncated DNS question section");
        }
        off += 4; // QTYPE + QCLASS
    }

    let mut addrs = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount {
        off = skip_name(packet, off)?;
        if off + 10 > packet.len() {
            bail!("truncated DNS answer record");
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rclass = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
        let ttl = u32::from_be_bytes([packet[off + 4], packet[off + 5], packet[off + 6], packet[off + 7]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10;
        if off + rdlen > packet.len() {
            bail!("truncated DNS answer rdata");
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(packet[off], packet[off + 1], packet[off + 2], packet[off + 3]);
            if !addrs.contains(&ip) {
                addrs.push(ip);
            }
            min_ttl = Some(min_ttl.map_or(ttl, |prev| prev.min(ttl)));
        }
        off += rdlen;
    }

    if addrs.is_empty() {
        bail!("DNS response contained no A records");
    }
    Ok((addrs, min_ttl.unwrap_or(MIN_TTL_SECS as u32)))
}

fn skip_name(packet: &[u8], mut off: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        if off >= packet.len() {
            bail!("truncated DNS name");
        }
        let b = packet[off];
        if b == 0 {
            return Ok(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if off + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(off + 2);
        }
        if (b & 0xC0) != 0 {
            bail!("invalid DNS label prefix");
        }
        off += 1 + usize::from(b);
        steps += 1;
        if steps > 128 {
            bail!("DNS name exceeds label limit");
        }
    }
}

/// Perform a DNS-over-TCP A-record lookup over an already-opened VPN stream.
pub async fn resolve_via_stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    domain: &str,
) -> Result<(Vec<Ipv4Addr>, u32)> {
    let tx_id: u16 = rand::random();
    let query = encode_a_query(domain, tx_id)?;
    stream.write_all(&query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=4096).contains(&resp_len) {
        bail!("invalid DNS-over-TCP response length ({resp_len})");
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    decode_a_response(&resp, tx_id)
}

/// Resolve `target` without leaking DNS queries to the host OS resolver when
/// `cfg.vpn_dns_over_tunnel` is enabled and `cfg.allow_private_targets` is false.
pub async fn resolve_targets_no_leak(
    vpn: &dyn EgressDialer,
    cfg: &Config,
    target: &Target,
    region: Option<&str>,
) -> Result<Vec<IpAddr>, PolicyError> {
    if !cfg.port_allowed(target.port) {
        return Err(PolicyError::BlockedPort);
    }
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        if !cfg.allow_private_targets && !is_public_ip(ip) {
            return Err(PolicyError::BlockedAddress);
        }
        return Ok(vec![ip]);
    }
    if cfg.allow_private_targets || !cfg.vpn_dns_over_tunnel {
        return cfg.resolve_targets(target).await;
    }

    let key = target.host.trim().to_ascii_lowercase();
    if let Some(cached) = cache_get(&key) {
        return Ok(cached);
    }

    for dns_addr in DNS_UPSTREAMS {
        match region {
            Some(cc) => vpn.wait_if_region_rotating(cc).await,
            None => vpn.wait_if_rotating().await,
        }
        let dial_fut = async {
            let mut stream = match region {
                Some(cc) => vpn.dial_region(cc, dns_addr).await?,
                None => vpn.dial(dns_addr).await?,
            };
            resolve_via_stream(&mut stream, &key).await
        };
        if let Ok(Ok((v4_addrs, ttl))) = tokio::time::timeout(DNS_TIMEOUT, dial_fut).await {
            let ips: Vec<IpAddr> = v4_addrs.into_iter().map(IpAddr::V4).collect();
            if ips.iter().any(|ip| !is_public_ip(*ip)) {
                return Err(PolicyError::BlockedAddress);
            }
            cache_put(key, ips.clone(), ttl);
            return Ok(ips);
        }
    }

    // Fail closed: never fall back to host OS DNS.
    Err(PolicyError::ResolveFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_a_response_with_pointer_compression() {
        let framed = encode_a_query("api.ipify.org", 0x1234).unwrap();
        let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        assert_eq!(len, framed.len() - 2);

        // Build a synthetic DNS response echoing the question section and one
        // compressed A record pointing at offset 12 (0xC00C).
        let mut resp = framed[2..].to_vec();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // name pointer to offset 12
            0x00, 0x01, // TYPE=A
            0x00, 0x01, // CLASS=IN
            0x00, 0x00, 0x00, 0x3C, // TTL=60
            0x00, 0x04, // RDLENGTH=4
            104, 26, 13, 205, // IP
        ]);

        let (ips, ttl) = decode_a_response(&resp, 0x1234).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(104, 26, 13, 205)]);
        assert_eq!(ttl, 60);
        assert!(decode_a_response(&resp, 0x9999).is_err());

        let mut err_resp = resp.clone();
        err_resp[3] = 0x83; // NXDOMAIN
        assert!(decode_a_response(&err_resp, 0x1234).is_err());
    }
}
