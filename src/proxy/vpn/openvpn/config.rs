//! `.ovpn` profile parser (compatible with Namecheap FastVPN `NCVPN-*.ovpn`).

use std::path::Path;

use anyhow::{Context, Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OvpnProto {
    Udp,
    Tcp,
}

#[derive(Clone, Debug)]
pub struct OvpnRemote {
    pub host: String,
    pub port: u16,
    pub proto: Option<OvpnProto>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthDigest {
    Sha1,
    Sha256,
    Sha512,
}

impl AuthDigest {
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_uppercase().as_str() {
            "SHA256" => Self::Sha256,
            "SHA512" => Self::Sha512,
            _ => Self::Sha1,
        }
    }

    pub fn tag_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherKind {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
    Aes256Cbc,
    Aes128Cbc,
}

impl CipherKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "AES-128-GCM" => Some(Self::Aes128Gcm),
            "CHACHA20-POLY1305" => Some(Self::ChaCha20Poly1305),
            "AES-256-CBC" => Some(Self::Aes256Cbc),
            "AES-128-CBC" => Some(Self::Aes128Cbc),
            _ => None,
        }
    }

    pub fn is_aead(self) -> bool {
        matches!(self, Self::Aes256Gcm | Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }
}

#[derive(Clone, Debug)]
pub struct OvpnProfile {
    pub name: String,
    pub proto: OvpnProto,
    pub remotes: Vec<OvpnRemote>,
    pub cipher: CipherKind,
    pub data_ciphers: Vec<CipherKind>,
    pub auth: AuthDigest,
    pub key_direction: Option<u8>,
    pub auth_user_pass: bool,
    pub tun_mtu: usize,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub tls_auth_key: Option<[u8; 256]>,
    pub tls_crypt_key: Option<[u8; 256]>,
}

impl OvpnProfile {
    pub fn from_file(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.ovpn")
            .to_owned();
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading OpenVPN profile {}", path.display()))?;
        Self::parse(&text, name)
    }

    pub fn parse(text: &str, name: String) -> Result<Self> {
        let mut proto = OvpnProto::Udp;
        let mut remotes = Vec::new();
        let mut cipher = CipherKind::Aes256Cbc;
        let mut data_ciphers = Vec::new();
        let mut auth = AuthDigest::Sha1;
        let mut key_direction: Option<u8> = None;
        let mut auth_user_pass = false;
        let mut tun_mtu: usize = 1500;
        let mut ca_pem: Option<Vec<u8>> = None;
        let mut client_cert_pem: Option<Vec<u8>> = None;
        let mut client_key_pem: Option<Vec<u8>> = None;
        let mut tls_auth_key: Option<[u8; 256]> = None;
        let mut tls_crypt_key: Option<[u8; 256]> = None;

        let mut current_tag: Option<String> = None;
        let mut block = String::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if let Some(tag) = current_tag.clone() {
                if line == format!("</{tag}>") {
                    match tag.as_str() {
                        "ca" => ca_pem = Some(block.as_bytes().to_vec()),
                        "cert" => client_cert_pem = Some(block.as_bytes().to_vec()),
                        "key" => client_key_pem = Some(block.as_bytes().to_vec()),
                        "tls-auth" => tls_auth_key = Some(parse_static_key_v1(&block)?),
                        "tls-crypt" => tls_crypt_key = Some(parse_static_key_v1(&block)?),
                        _ => {}
                    }
                    current_tag = None;
                    block.clear();
                } else {
                    block.push_str(raw_line);
                    block.push('\n');
                }
                continue;
            }

            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
                let tag = line[1..line.len() - 1].trim().to_ascii_lowercase();
                current_tag = Some(tag);
                block.clear();
                continue;
            }

            let mut parts = line.split_whitespace();
            let Some(directive) = parts.next() else {
                continue;
            };
            match directive {
                "proto" => {
                    if let Some(p) = parts.next() {
                        proto = parse_proto(p);
                    }
                }
                "remote" => {
                    let Some(host) = parts.next() else {
                        continue;
                    };
                    let port = parts.next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(1194);
                    let rproto = parts.next().map(parse_proto);
                    remotes.push(OvpnRemote {
                        host: host.to_owned(),
                        port,
                        proto: rproto,
                    });
                }
                "cipher" => {
                    if let Some(c) = parts.next().and_then(CipherKind::from_name) {
                        cipher = c;
                    }
                }
                "data-ciphers" => {
                    if let Some(list) = parts.next() {
                        for item in list.split(':') {
                            if let Some(c) = CipherKind::from_name(item) {
                                data_ciphers.push(c);
                            }
                        }
                    }
                }
                "auth" => {
                    if let Some(a) = parts.next() {
                        auth = AuthDigest::from_name(a);
                    }
                }
                "key-direction" => {
                    if let Some(d) = parts.next() {
                        key_direction = d.parse::<u8>().ok();
                    }
                }
                "auth-user-pass" => {
                    auth_user_pass = true;
                }
                "tun-mtu" => {
                    if let Some(m) = parts.next().and_then(|v| v.parse::<usize>().ok()) {
                        tun_mtu = m;
                    }
                }
                "tls-auth" => {
                    // Optional direction arg may follow filename; inline block handled above.
                    let _ = parts.next();
                    if let Some(d) = parts.next()
                        && let Ok(dir) = d.parse::<u8>()
                    {
                        key_direction = Some(dir);
                    }
                }
                _ => {}
            }
        }

        if remotes.is_empty() {
            bail!("OpenVPN profile {name} contains no remote directive");
        }
        let ca_pem = ca_pem.context("OpenVPN profile missing inline <ca> certificate")?;
        if data_ciphers.is_empty() {
            data_ciphers.push(cipher);
        }

        Ok(Self {
            name,
            proto,
            remotes,
            cipher,
            data_ciphers,
            auth,
            key_direction,
            auth_user_pass,
            tun_mtu,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            tls_auth_key,
            tls_crypt_key,
        })
    }

    pub fn effective_proto(&self, remote: &OvpnRemote) -> OvpnProto {
        remote.proto.unwrap_or(self.proto)
    }
}

fn parse_proto(s: &str) -> OvpnProto {
    if s.to_ascii_lowercase().starts_with("tcp") {
        OvpnProto::Tcp
    } else {
        OvpnProto::Udp
    }
}

/// Parse an OpenVPN `Static key V1` hex block into 256 raw key bytes.
pub fn parse_static_key_v1(text: &str) -> Result<[u8; 256]> {
    let mut hex_str = String::with_capacity(512);
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("BEGIN OpenVPN Static key") {
            inside = true;
            continue;
        }
        if trimmed.contains("END OpenVPN Static key") {
            break;
        }
        if !inside && trimmed.starts_with('#') {
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            hex_str.push_str(trimmed);
        }
    }
    let bytes = hex::decode(&hex_str).context("invalid hex in OpenVPN static key")?;
    let arr: [u8; 256] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("OpenVPN static key must be exactly 256 bytes"))?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ovpn_with_inline_blocks() {
        let key_hex = "ab".repeat(256);
        let ovpn = format!(
            r#"
client
dev tun
proto tcp-client
remote vpn.example.com 443
cipher AES-256-CBC
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
auth SHA256
key-direction 1
auth-user-pass
tun-mtu 1450
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
{key_hex}
-----END OpenVPN Static key V1-----
</tls-auth>
"#
        );
        let profile = OvpnProfile::parse(&ovpn, "ncvpn.ovpn".into()).unwrap();
        assert_eq!(profile.proto, OvpnProto::Tcp);
        assert_eq!(profile.remotes.len(), 1);
        assert_eq!(profile.remotes[0].host, "vpn.example.com");
        assert_eq!(profile.remotes[0].port, 443);
        assert_eq!(profile.auth, AuthDigest::Sha256);
        assert_eq!(profile.key_direction, Some(1));
        assert!(profile.auth_user_pass);
        assert_eq!(profile.tun_mtu, 1450);
        assert!(profile.tls_auth_key.is_some());
        assert_eq!(profile.data_ciphers[0], CipherKind::Aes256Gcm);
    }
}
