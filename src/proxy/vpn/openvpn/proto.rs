//! OpenVPN control-channel framing, transport (TCP/UDP), TLS verifier, and `PUSH_REPLY` parser.

use std::borrow::Cow;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::proxy::vpn::openvpn::config::{CipherKind, OvpnProto};

pub const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
pub const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
pub const P_CONTROL_SOFT_RESET_V1: u8 = 3;
pub const P_CONTROL_V1: u8 = 4;
pub const P_ACK_V1: u8 = 5;
pub const P_DATA_V1: u8 = 6;
pub const P_DATA_V2: u8 = 9;

/// Transport abstraction for OpenVPN packets (2-byte BE length prefix on TCP, raw datagram on UDP).
pub enum OvpnTransport {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

pub enum OvpnReader {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    Udp(std::sync::Arc<UdpSocket>),
}

pub enum OvpnWriter {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    Udp(std::sync::Arc<UdpSocket>),
}

impl OvpnReader {
    pub async fn recv_packet(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Tcp(stream) => {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let len = u16::from_be_bytes(len_buf) as usize;
                if len > buf.len() {
                    bail!("incoming OpenVPN TCP packet too large ({len} bytes)");
                }
                stream.read_exact(&mut buf[..len]).await?;
                Ok(len)
            }
            Self::Udp(sock) => {
                let n = sock.recv(buf).await?;
                Ok(n)
            }
        }
    }
}

impl OvpnWriter {
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    pub async fn write_raw(&mut self, buf: &[u8]) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                stream.write_all(buf).await?;
                Ok(())
            }
            Self::Udp(sock) => {
                sock.send(buf).await?;
                Ok(())
            }
        }
    }

    pub async fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                let len = u16::try_from(pkt.len()).context("OpenVPN packet exceeds u16 length")?;
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(pkt).await?;
                Ok(())
            }
            Self::Udp(sock) => {
                sock.send(pkt).await?;
                Ok(())
            }
        }
    }
}

impl OvpnTransport {
    pub fn into_split(self) -> (OvpnReader, OvpnWriter) {
        match self {
            Self::Tcp(stream) => {
                let (r, w) = stream.into_split();
                (OvpnReader::Tcp(r), OvpnWriter::Tcp(w))
            }
            Self::Udp(sock) => {
                let s = std::sync::Arc::new(sock);
                (OvpnReader::Udp(std::sync::Arc::clone(&s)), OvpnWriter::Udp(s))
            }
        }
    }

    pub async fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                let len = u16::try_from(pkt.len()).context("OpenVPN packet exceeds u16 length")?;
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(pkt).await?;
                stream.flush().await?;
                Ok(())
            }
            Self::Udp(sock) => {
                sock.send(pkt).await?;
                Ok(())
            }
        }
    }

    pub async fn recv_packet(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Tcp(stream) => {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let len = u16::from_be_bytes(len_buf) as usize;
                if len > buf.len() {
                    bail!("incoming OpenVPN TCP packet too large ({len} bytes)");
                }
                stream.read_exact(&mut buf[..len]).await?;
                Ok(len)
            }
            Self::Udp(sock) => {
                let n = sock.recv(buf).await?;
                Ok(n)
            }
        }
    }
}

/// Server certificate verifier that validates the chain against the `<ca>` PEM
/// embedded in the `.ovpn` file without failing when the server cert CN does not
/// match the remote IP address (standard OpenVPN behavior).
#[derive(Debug)]
pub struct OvpnCaVerifier {
    roots: RootCertStore,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl OvpnCaVerifier {
    #[allow(deprecated)]
    pub fn from_pem(ca_pem: &[u8]) -> Result<Arc<Self>> {
        let mut reader = BufReader::new(ca_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parsing OpenVPN <ca> PEM")?;
        if certs.is_empty() {
            bail!("OpenVPN <ca> block contains no certificates");
        }
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots
                .add(cert)
                .context("adding OpenVPN CA certificate to trust store")?;
        }
        Ok(Arc::new(Self {
            roots,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }))
    }
}

impl ServerCertVerifier for OvpnCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(self.roots.clone()),
            Arc::clone(&self.provider),
        )
        .build()
        .map_err(|e| rustls::Error::General(format!("building WebPkiServerVerifier: {e}")))?;
        match inner.verify_server_cert(end_entity, intermediates, _server_name, _ocsp_response, now) {
            Ok(v) => Ok(v),
            Err(
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
                | rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForNameContext { .. }),
            ) => {
                // OpenVPN servers commonly use certs issued by the profile's <ca>
                // without a SAN matching the remote hostname or IP.
                Ok(ServerCertVerified::assertion())
            }
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// OpenVPN data-channel compression stub mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompressionMode {
    #[default]
    None,
    /// `comp-lzo no` / `compress stub`: prepend `0xfa` on TX, strip `0xfa` on RX.
    StubV1,
    /// `compress stub-v2`: prepend `[0x50, 0xfa]` on TX when first byte is `0x50`, strip on RX.
    StubV2,
}

impl CompressionMode {
    pub fn wrap<'a>(self, payload: &'a [u8]) -> Cow<'a, [u8]> {
        match self {
            Self::None => Cow::Borrowed(payload),
            Self::StubV1 => {
                let mut out = Vec::with_capacity(1 + payload.len());
                out.push(0xfa);
                out.extend_from_slice(payload);
                Cow::Owned(out)
            }
            Self::StubV2 => {
                if payload.first() == Some(&0x50) {
                    let mut out = Vec::with_capacity(2 + payload.len());
                    out.extend_from_slice(&[0x50, 0xfa]);
                    out.extend_from_slice(payload);
                    Cow::Owned(out)
                } else {
                    Cow::Borrowed(payload)
                }
            }
        }
    }

    pub fn unwrap(self, payload: &[u8]) -> &[u8] {
        match self {
            Self::None => payload,
            Self::StubV1 => payload.strip_prefix(&[0xfa]).unwrap_or(payload),
            Self::StubV2 => payload.strip_prefix(&[0x50, 0xfa]).unwrap_or(payload),
        }
    }
}

/// Parsed options from an OpenVPN `PUSH_REPLY` message.
#[derive(Clone, Debug, Default)]
pub struct PushOptions {
    pub local_ip: Option<IpAddr>,
    pub prefix_len: u8,
    pub cipher: Option<CipherKind>,
    pub peer_id: Option<u32>,
    pub tun_mtu: Option<usize>,
    pub ping_secs: Option<u64>,
    pub compression: CompressionMode,
}

impl PushOptions {
    pub fn parse_reply(reply: &str) -> Result<Self> {
        if reply.starts_with("AUTH_FAILED") {
            bail!("OpenVPN server rejected credentials: {reply}");
        }
        let mut opts = PushOptions {
            prefix_len: 24,
            ..Default::default()
        };
        for raw in reply.trim_end_matches('\0').split(',') {
            let item = raw.trim();
            let mut parts = item.split_whitespace();
            let Some(key) = parts.next() else {
                continue;
            };
            match key {
                "ifconfig" => {
                    if let Some(ip_str) = parts.next()
                        && let Ok(ip) = ip_str.parse::<IpAddr>()
                    {
                        opts.local_ip = Some(ip);
                        if let Some(second) = parts.next() {
                            opts.prefix_len = netmask_to_prefix(second).unwrap_or(24);
                        }
                    }
                }
                "cipher" => {
                    if let Some(name) = parts.next() {
                        opts.cipher = CipherKind::from_name(name);
                    }
                }
                "peer-id" => {
                    if let Some(id) = parts.next().and_then(|v| v.parse::<u32>().ok()) {
                        opts.peer_id = Some(id);
                    }
                }
                "tun-mtu" => {
                    if let Some(mtu) = parts.next().and_then(|v| v.parse::<usize>().ok()) {
                        opts.tun_mtu = Some(mtu);
                    }
                }
                "ping" => {
                    if let Some(secs) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                        opts.ping_secs = Some(secs);
                    }
                }
                "compress" => {
                    let arg = parts.next().unwrap_or("");
                    if arg.eq_ignore_ascii_case("stub-v2") {
                        opts.compression = CompressionMode::StubV2;
                    } else if arg.eq_ignore_ascii_case("stub") || arg.eq_ignore_ascii_case("lzo") {
                        opts.compression = CompressionMode::StubV1;
                    }
                }
                "comp-lzo" => {
                    let arg = parts.next().unwrap_or("no");
                    if arg.eq_ignore_ascii_case("no") || arg.eq_ignore_ascii_case("adaptive") {
                        opts.compression = CompressionMode::StubV1;
                    }
                }
                _ => {}
            }
        }
        Ok(opts)
    }
}

fn netmask_to_prefix(s: &str) -> Option<u8> {
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        let bits = u32::from(v4);
        if bits.leading_ones() + bits.trailing_zeros() == 32 {
            return Some(bits.leading_ones() as u8);
        }
        // Peer-to-peer subnet (e.g., ifconfig 10.8.0.6 10.8.0.5) uses /30 or /24.
        return Some(24);
    }
    None
}

/// Build the OpenVPN `key_method=2` client payload sent over the TLS control channel.
pub fn build_key_method_2_payload(
    pre_master: &[u8; 48],
    client_r1: &[u8; 32],
    client_r2: &[u8; 32],
    username: &str,
    password: &str,
    cipher_name: &str,
    proto: OvpnProto,
) -> Vec<u8> {
    let proto_str = match proto {
        OvpnProto::Tcp => "TCPv4_CLIENT",
        OvpnProto::Udp => "UDPv4",
    };
    let options = format!(
        "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto {proto_str},cipher {cipher_name},auth SHA256,keysize 256,key-method 2,tls-client"
    );
    let peer_info = "IV_VER=2.6.0\nIV_PLAT=linux\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\nIV_PROTO=2\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n";

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&0u32.to_be_bytes()); // literal 0
    out.push(2u8); // key_method = 2
    out.extend_from_slice(pre_master);
    out.extend_from_slice(client_r1);
    out.extend_from_slice(client_r2);
    push_lp_string(&mut out, &options);
    push_lp_string(&mut out, username);
    push_lp_string(&mut out, password);
    push_lp_string(&mut out, peer_info);
    out
}

fn push_lp_string(out: &mut Vec<u8>, s: &str) {
    let len = (s.len() + 1) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_push_reply() {
        let reply = "PUSH_REPLY,redirect-gateway def1,ifconfig 10.15.0.10 255.255.255.0,cipher AES-256-GCM,peer-id 42,ping 10,tun-mtu 1480\0";
        let opts = PushOptions::parse_reply(reply).unwrap();
        assert_eq!(opts.local_ip, Some("10.15.0.10".parse().unwrap()));
        assert_eq!(opts.prefix_len, 24);
        assert_eq!(opts.cipher, Some(CipherKind::Aes256Gcm));
        assert_eq!(opts.peer_id, Some(42));
        assert_eq!(opts.ping_secs, Some(10));
        assert_eq!(opts.tun_mtu, Some(1480));
    }

    #[test]
    fn detects_auth_failed_push_reply() {
        let err = PushOptions::parse_reply("AUTH_FAILED,invalid credentials").unwrap_err();
        assert!(err.to_string().contains("rejected credentials"));
    }
}
