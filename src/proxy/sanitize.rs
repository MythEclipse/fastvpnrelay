//! Shared anti-leak header sanitizer and TLS cipher profile matching
//! 9router's Vercel `wreq-js` relay.

/// Colon-separated cipher suite list matching 9router's Vercel `wreq-js` relay.
pub const RELAY_WREQ_CIPHER_LIST: &str = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const DROP_REQUEST_HEADERS: &[&str] = &[
    "x-relay-target",
    "x-relay-path",
    "x-relay-secret",
    "x-vpn-region",
    "x-invocation-id",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "forwarded",
    "via",
    "true-client-ip",
    "client-ip",
    "x-client-ip",
    "x-real-ip",
    "x-cluster-client-ip",
    "x-originating-ip",
    "fastly-client-ip",
    "akamai-origin-hop",
    "x-proxy-id",
];

const DROP_REQUEST_PREFIXES: &[&str] = &[
    "x-vercel-",
    "x-forwarded-",
    "x-real-ip",
    "x-nf-",
    "cf-",
    "proxy-",
    "x-relay-",
    "x-amzn-",
    "x-amz-cf-",
    "fly-",
    "x-envoy-",
];

const DROP_RESPONSE_HEADERS: &[&str] = &[
    "content-encoding",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// Returns true if an outgoing relay request header must be stripped (including `Host`).
pub fn should_drop_relay_request_header(name: &str, connection_hop: &[&str]) -> bool {
    let lower = name.to_ascii_lowercase();
    DROP_REQUEST_HEADERS.iter().any(|h| *h == lower)
        || DROP_REQUEST_PREFIXES.iter().any(|p| lower.starts_with(p))
        || connection_hop.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// Returns true if an outgoing HTTP proxy request header must be stripped (preserves `Host`).
pub fn should_drop_proxy_request_header(name: &str, connection_hop: &[&str]) -> bool {
    if name.eq_ignore_ascii_case("host") {
        return false;
    }
    should_drop_relay_request_header(name, connection_hop)
}

/// Returns true if an upstream response header must be stripped before returning to the caller.
pub fn should_drop_response_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    DROP_RESPONSE_HEADERS.iter().any(|h| *h == lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_all_leak_and_relay_headers_but_preserves_upstream_headers() {
        for leaked in [
            "x-forwarded-for",
            "X-Forwarded-Proto",
            "forwarded",
            "via",
            "x-real-ip",
            "cf-connecting-ip",
            "x-vercel-id",
            "x-nf-client-connection-ip",
            "x-relay-target",
            "x-relay-path",
            "x-relay-secret",
            "x-vpn-region",
            "proxy-authorization",
            "x-invocation-id",
            "true-client-ip",
            "host",
        ] {
            assert!(
                should_drop_relay_request_header(leaked, &[]),
                "{leaked} must be dropped on relay"
            );
        }

        assert!(!should_drop_proxy_request_header("Host", &[]));
        assert!(should_drop_proxy_request_header("X-Forwarded-For", &[]));

        for kept in [
            "authorization",
            "content-type",
            "accept",
            "anthropic-version",
            "x-api-key",
            "user-agent",
        ] {
            assert!(!should_drop_relay_request_header(kept, &[]), "{kept} must be preserved");
        }

        for resp_drop in [
            "content-encoding",
            "content-length",
            "transfer-encoding",
            "connection",
            "keep-alive",
        ] {
            assert!(
                should_drop_response_header(resp_drop),
                "{resp_drop} must be dropped on response"
            );
        }
        assert!(!should_drop_response_header("content-type"));
    }
}
