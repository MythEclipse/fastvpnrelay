//! OpenVPN cryptography: TLS1-PRF key derivation, `tls-auth` HMAC,
//! `tls-crypt` AES-256-CTR+HMAC-SHA256, and data-channel AEAD/CBC ciphers.

use std::sync::atomic::{AtomicU32, Ordering};

use aes::Aes128;
use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as GcmNonce, Tag as GcmTag};
use anyhow::{Result, bail};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::proxy::vpn::openvpn::config::{AuthDigest, CipherKind};

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Standard OpenVPN 16-byte keepalive ping payload.
pub const OVPN_PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

fn p_hash_md5(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = seed.to_vec();
    while out.len() < out_len {
        let mut mac_a = <HmacMd5 as Mac>::new_from_slice(secret).expect("HMAC key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac = <HmacMd5 as Mac>::new_from_slice(secret).expect("HMAC key");
        mac.update(&a);
        mac.update(seed);
        out.extend_from_slice(&mac.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

fn p_hash_sha1(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = seed.to_vec();
    while out.len() < out_len {
        let mut mac_a = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC key");
        mac.update(&a);
        mac.update(seed);
        out.extend_from_slice(&mac.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

/// OpenVPN TLS 1.0 PRF (`P_MD5(S1, label+seed) XOR P_SHA1(S2, label+seed)`).
pub fn tls1_prf(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut combined_seed = Vec::with_capacity(label.len() + seed.len());
    combined_seed.extend_from_slice(label);
    combined_seed.extend_from_slice(seed);

    let p_md5 = p_hash_md5(s1, &combined_seed, out_len);
    let p_sha1 = p_hash_sha1(s2, &combined_seed, out_len);
    p_md5.into_iter().zip(p_sha1).map(|(a, b)| a ^ b).collect()
}

pub fn derive_master_secret(pre_master: &[u8; 48], client_r1: &[u8; 32], server_r1: &[u8; 32]) -> [u8; 48] {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(client_r1);
    seed[32..].copy_from_slice(server_r1);
    let out = tls1_prf(pre_master, b"OpenVPN master secret", &seed, 48);
    let mut master = [0u8; 48];
    master.copy_from_slice(&out);
    master
}

pub fn derive_key_expansion(
    master: &[u8; 48],
    client_r2: &[u8; 32],
    server_r2: &[u8; 32],
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
) -> [u8; 256] {
    let mut seed = Vec::with_capacity(32 + 32 + 8 + 8);
    seed.extend_from_slice(client_r2);
    seed.extend_from_slice(server_r2);
    seed.extend_from_slice(client_sid);
    seed.extend_from_slice(server_sid);
    let out = tls1_prf(master, b"OpenVPN key expansion", &seed, 256);
    let mut keys = [0u8; 256];
    keys.copy_from_slice(&out);
    keys
}

pub fn compute_hmac(digest: AuthDigest, key: &[u8], data: &[u8]) -> Vec<u8> {
    match digest {
        AuthDigest::Sha1 => {
            let mut m = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        AuthDigest::Sha256 => {
            let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        AuthDigest::Sha512 => {
            let mut m = <HmacSha512 as Mac>::new_from_slice(key).expect("HMAC key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// Control-channel `tls-auth` HMAC state.
#[derive(Clone)]
pub struct TlsAuthState {
    digest: AuthDigest,
    enc_key: [u8; 64],
    dec_key: [u8; 64],
}

impl TlsAuthState {
    pub fn new(static_key: &[u8; 256], digest: AuthDigest, key_direction: Option<u8>) -> Self {
        // OpenVPN static key layout:
        // [0..64]: cipher key 0, [64..128]: hmac key 0, [128..192]: cipher key 1, [192..256]: hmac key 1
        let (enc_slice, dec_slice) = match key_direction {
            Some(1) => (&static_key[192..256], &static_key[64..128]),
            Some(0) => (&static_key[64..128], &static_key[192..256]),
            _ => (&static_key[64..128], &static_key[64..128]),
        };
        let mut enc_key = [0u8; 64];
        let mut dec_key = [0u8; 64];
        enc_key.copy_from_slice(enc_slice);
        dec_key.copy_from_slice(dec_slice);
        Self {
            digest,
            enc_key,
            dec_key,
        }
    }

    pub fn tag_len(&self) -> usize {
        self.digest.tag_len()
    }

    pub fn sign(&self, key_part: &[u8], body: &[u8]) -> Vec<u8> {
        let len = self.digest.tag_len();
        let mut data = Vec::with_capacity(key_part.len() + body.len());
        data.extend_from_slice(key_part);
        data.extend_from_slice(body);
        compute_hmac(self.digest, &self.enc_key[..len], &data)
    }

    pub fn verify(&self, tag: &[u8], key_part: &[u8], body: &[u8]) -> bool {
        let len = self.digest.tag_len();
        if tag.len() != len {
            return false;
        }
        let mut data = Vec::with_capacity(key_part.len() + body.len());
        data.extend_from_slice(key_part);
        data.extend_from_slice(body);
        let expected = compute_hmac(self.digest, &self.dec_key[..len], &data);
        bool::from(expected.as_slice().ct_eq(tag))
    }
}

/// Control-channel `tls-crypt` state (`AES-256-CTR` + `HMAC-SHA256`).
#[derive(Clone)]
pub struct TlsCryptState {
    enc_cipher: [u8; 32],
    enc_hmac: [u8; 32],
    dec_cipher: [u8; 32],
    dec_hmac: [u8; 32],
}

impl TlsCryptState {
    pub fn new(static_key: &[u8; 256]) -> Self {
        let mut enc_cipher = [0u8; 32];
        let mut enc_hmac = [0u8; 32];
        let mut dec_cipher = [0u8; 32];
        let mut dec_hmac = [0u8; 32];
        enc_cipher.copy_from_slice(&static_key[0..32]);
        enc_hmac.copy_from_slice(&static_key[64..96]);
        dec_cipher.copy_from_slice(&static_key[128..160]);
        dec_hmac.copy_from_slice(&static_key[192..224]);
        Self {
            enc_cipher,
            enc_hmac,
            dec_cipher,
            dec_hmac,
        }
    }

    /// Wrap `[header (9B) || replay_id (8B) || body]` -> `[header (9B) || replay_id (8B) || tag (32B) || ct]`.
    pub fn wrap(&self, header_and_replay: &[u8], body: &[u8]) -> Vec<u8> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.enc_hmac).expect("HMAC key");
        mac.update(header_and_replay);
        mac.update(body);
        let tag: [u8; 32] = mac.finalize().into_bytes().into();

        let iv = &tag[..16];
        let mut ct = body.to_vec();
        let mut cipher = Aes256Ctr::new(&self.enc_cipher.into(), iv.into());
        cipher.apply_keystream(&mut ct);

        let mut out = Vec::with_capacity(header_and_replay.len() + 32 + ct.len());
        out.extend_from_slice(header_and_replay);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        out
    }

    /// Unwrap `[header_and_replay || tag (32B) || ct]` -> plaintext `body`.
    pub fn unwrap(&self, header_and_replay: &[u8], tag_and_ct: &[u8]) -> Result<Vec<u8>> {
        if tag_and_ct.len() < 32 {
            bail!("tls-crypt packet too short");
        }
        let tag = &tag_and_ct[..32];
        let mut pt = tag_and_ct[32..].to_vec();
        let iv = &tag[..16];
        let mut cipher = Aes256Ctr::new(&self.dec_cipher.into(), iv.into());
        cipher.apply_keystream(&mut pt);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.dec_hmac).expect("HMAC key");
        mac.update(header_and_replay);
        mac.update(&pt);
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(tag)) {
            bail!("tls-crypt HMAC verification failed");
        }
        Ok(pt)
    }
}

enum AeadPair {
    Aes256Gcm {
        enc: Box<Aes256Gcm>,
        dec: Box<Aes256Gcm>,
    },
    Aes128Gcm {
        enc: Box<Aes128Gcm>,
        dec: Box<Aes128Gcm>,
    },
    ChaCha20Poly1305 {
        enc: Box<ChaCha20Poly1305>,
        dec: Box<ChaCha20Poly1305>,
    },
    None,
}

/// Data-channel encryption/decryption engine supporting AEAD (tag-before-ciphertext) and CBC+HMAC.
pub struct DataChannelCipher {
    kind: CipherKind,
    digest: AuthDigest,
    aead: AeadPair,
    enc_key: [u8; 32],
    dec_key: [u8; 32],
    enc_hmac: [u8; 64],
    dec_hmac: [u8; 64],
    enc_implicit_iv: [u8; 8],
    dec_implicit_iv: [u8; 8],
    next_pkt_id: AtomicU32,
}

impl DataChannelCipher {
    /// Construct from the 256-byte OpenVPN key expansion (client direction).
    /// Layout: `[0..64] client cipher, [64..128] client hmac/iv, [128..192] server cipher, [192..256] server hmac/iv`.
    pub fn new(kind: CipherKind, digest: AuthDigest, key_material: &[u8; 256]) -> Self {
        let mut enc_key = [0u8; 32];
        let mut dec_key = [0u8; 32];
        let mut enc_hmac = [0u8; 64];
        let mut dec_hmac = [0u8; 64];
        let mut enc_implicit_iv = [0u8; 8];
        let mut dec_implicit_iv = [0u8; 8];

        enc_key.copy_from_slice(&key_material[0..32]);
        enc_hmac.copy_from_slice(&key_material[64..128]);
        enc_implicit_iv.copy_from_slice(&key_material[64..72]);

        dec_key.copy_from_slice(&key_material[128..160]);
        dec_hmac.copy_from_slice(&key_material[192..256]);
        dec_implicit_iv.copy_from_slice(&key_material[192..200]);

        let aead = match kind {
            CipherKind::Aes256Gcm => AeadPair::Aes256Gcm {
                enc: Box::new(Aes256Gcm::new(&enc_key.into())),
                dec: Box::new(Aes256Gcm::new(&dec_key.into())),
            },
            CipherKind::Aes128Gcm => {
                let ek: &[u8; 16] = enc_key[..16].try_into().unwrap();
                let dk: &[u8; 16] = dec_key[..16].try_into().unwrap();
                AeadPair::Aes128Gcm {
                    enc: Box::new(Aes128Gcm::new(ek.into())),
                    dec: Box::new(Aes128Gcm::new(dk.into())),
                }
            }
            CipherKind::ChaCha20Poly1305 => AeadPair::ChaCha20Poly1305 {
                enc: Box::new(ChaCha20Poly1305::new(&enc_key.into())),
                dec: Box::new(ChaCha20Poly1305::new(&dec_key.into())),
            },
            _ => AeadPair::None,
        };

        Self {
            kind,
            digest,
            aead,
            enc_key,
            dec_key,
            enc_hmac,
            dec_hmac,
            enc_implicit_iv,
            dec_implicit_iv,
            next_pkt_id: AtomicU32::new(1),
        }
    }

    pub fn kind(&self) -> CipherKind {
        self.kind
    }

    /// Encrypt an L3 IP packet (or ping payload) using pre-initialized AEAD state
    /// and a stack-allocated AAD buffer.
    /// `data_header` is `[opcode_keyid]` for `P_DATA_V1` or `[opcode_keyid, p0, p1, p2]` for `P_DATA_V2`.
    pub fn encrypt(&self, data_header: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(data_header.len() + 20 + payload.len());
        self.encrypt_into(data_header, payload, &mut out)?;
        Ok(out)
    }

    /// Append the encrypted OpenVPN data packet directly into `out`.
    pub fn encrypt_into(&self, data_header: &[u8], payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mut pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        if pkt_id == 0 {
            pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        }
        let pkt_id_be = pkt_id.to_be_bytes();

        if self.kind.is_aead() {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&pkt_id_be);
            nonce[4..].copy_from_slice(&self.enc_implicit_iv);

            // Stack-allocated AAD: P_DATA_V2 is [opcode_keyid || peer_id(3B) || packet_id(4B)];
            // P_DATA_V1 is [packet_id(4B)].
            let mut aad_buf = [0u8; 8];
            let aad_len = if data_header.len() == 4 {
                aad_buf[..4].copy_from_slice(data_header);
                aad_buf[4..8].copy_from_slice(&pkt_id_be);
                8
            } else {
                aad_buf[..4].copy_from_slice(&pkt_id_be);
                4
            };
            let aad = &aad_buf[..aad_len];

            // OpenVPN AEAD wire layout: [header || packet_id (4B) || tag (16B) || ciphertext]
            let start = out.len();
            out.reserve(data_header.len() + 4 + 16 + payload.len());
            out.extend_from_slice(data_header);
            out.extend_from_slice(&pkt_id_be);
            let tag_offset = out.len();
            out.resize(tag_offset + 16, 0);
            let ct_offset = out.len();
            out.extend_from_slice(payload);

            let tag_bytes: [u8; 16] = match &self.aead {
                AeadPair::Aes256Gcm { enc, .. } => enc
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce), aad, &mut out[ct_offset..])
                    .map_err(|_| anyhow::anyhow!("AES-256-GCM encrypt failed"))?
                    .into(),
                AeadPair::Aes128Gcm { enc, .. } => enc
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce), aad, &mut out[ct_offset..])
                    .map_err(|_| anyhow::anyhow!("AES-128-GCM encrypt failed"))?
                    .into(),
                AeadPair::ChaCha20Poly1305 { enc, .. } => enc
                    .encrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), aad, &mut out[ct_offset..])
                    .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 encrypt failed"))?
                    .into(),
                AeadPair::None => {
                    out.truncate(start);
                    unreachable!()
                }
            };
            out[tag_offset..ct_offset].copy_from_slice(&tag_bytes);
            Ok(())
        } else {
            let mut plain = Vec::with_capacity(4 + payload.len() + 16);
            plain.extend_from_slice(&pkt_id_be);
            plain.extend_from_slice(payload);
            pkcs7_pad(&mut plain, 16);

            let iv: [u8; 16] = rand::random();
            let ct = cbc_encrypt(self.kind, &self.enc_key, &iv, &plain)?;

            let mut iv_and_ct = Vec::with_capacity(16 + ct.len());
            iv_and_ct.extend_from_slice(&iv);
            iv_and_ct.extend_from_slice(&ct);

            let hmac_len = self.digest.tag_len();
            let tag = compute_hmac(self.digest, &self.enc_hmac[..hmac_len], &iv_and_ct);

            out.reserve(data_header.len() + tag.len() + iv_and_ct.len());
            out.extend_from_slice(data_header);
            out.extend_from_slice(&tag);
            out.extend_from_slice(&iv_and_ct);
            Ok(())
        }
    }

    /// Decrypt an OpenVPN data packet body (starting immediately after `data_header`).
    pub fn decrypt(&self, data_header: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        if self.kind.is_aead() {
            if body.len() < 20 {
                bail!("AEAD data packet too short");
            }
            let pkt_id_be = &body[..4];
            let tag_bytes = &body[4..20];
            let mut buf = body[20..].to_vec();

            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(pkt_id_be);
            nonce[4..].copy_from_slice(&self.dec_implicit_iv);

            let mut aad_buf = [0u8; 8];
            let aad_len = if data_header.len() == 4 {
                aad_buf[..4].copy_from_slice(data_header);
                aad_buf[4..8].copy_from_slice(pkt_id_be);
                8
            } else {
                aad_buf[..4].copy_from_slice(pkt_id_be);
                4
            };
            let aad = &aad_buf[..aad_len];

            match &self.aead {
                AeadPair::Aes256Gcm { dec, .. } => dec
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce),
                        aad,
                        &mut buf,
                        GcmTag::from_slice(tag_bytes),
                    )
                    .map_err(|_| anyhow::anyhow!("AES-256-GCM decrypt failed"))?,
                AeadPair::Aes128Gcm { dec, .. } => dec
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce),
                        aad,
                        &mut buf,
                        GcmTag::from_slice(tag_bytes),
                    )
                    .map_err(|_| anyhow::anyhow!("AES-128-GCM decrypt failed"))?,
                AeadPair::ChaCha20Poly1305 { dec, .. } => dec
                    .decrypt_in_place_detached(
                        ChaChaNonce::from_slice(&nonce),
                        aad,
                        &mut buf,
                        ChaChaTag::from_slice(tag_bytes),
                    )
                    .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 decrypt failed"))?,
                AeadPair::None => unreachable!(),
            }
            Ok(buf)
        } else {
            let hmac_len = self.digest.tag_len();
            if body.len() < hmac_len + 16 + 16 {
                bail!("CBC data packet too short");
            }
            let tag = &body[..hmac_len];
            let iv_and_ct = &body[hmac_len..];
            let expected = compute_hmac(self.digest, &self.dec_hmac[..hmac_len], iv_and_ct);
            if !bool::from(expected.as_slice().ct_eq(tag)) {
                bail!("CBC data packet HMAC mismatch");
            }
            let iv: [u8; 16] = iv_and_ct[..16].try_into().unwrap();
            let mut plain = cbc_decrypt(self.kind, &self.dec_key, &iv, &iv_and_ct[16..])?;
            pkcs7_unpad(&mut plain, 16)?;
            if plain.len() < 4 {
                bail!("CBC plaintext missing packet_id");
            }
            Ok(plain[4..].to_vec())
        }
    }
}

fn pkcs7_pad(buf: &mut Vec<u8>, block_size: usize) {
    let pad_len = block_size - (buf.len() % block_size);
    buf.resize(buf.len() + pad_len, pad_len as u8);
}

fn pkcs7_unpad(buf: &mut Vec<u8>, block_size: usize) -> Result<()> {
    if buf.is_empty() || !buf.len().is_multiple_of(block_size) {
        bail!("invalid PKCS7 padded length");
    }
    let pad_len = *buf.last().unwrap() as usize;
    if pad_len == 0 || pad_len > block_size || pad_len > buf.len() {
        bail!("invalid PKCS7 padding byte");
    }
    if !buf[buf.len() - pad_len..].iter().all(|&b| b as usize == pad_len) {
        bail!("corrupted PKCS7 padding");
    }
    buf.truncate(buf.len() - pad_len);
    Ok(())
}

fn cbc_encrypt(kind: CipherKind, key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = plain.to_vec();
    match kind {
        CipherKind::Aes256Cbc => {
            let mut enc = Aes256CbcEnc::new(key.into(), iv.into());
            for chunk in out.as_chunks_mut::<16>().0 {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        CipherKind::Aes128Cbc => {
            let k: &[u8; 16] = key[..16].try_into().unwrap();
            let mut enc = Aes128CbcEnc::new(k.into(), iv.into());
            for chunk in out.as_chunks_mut::<16>().0 {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        _ => bail!("not a CBC cipher"),
    }
    Ok(out)
}

fn cbc_decrypt(kind: CipherKind, key: &[u8; 32], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>> {
    if !ct.len().is_multiple_of(16) {
        bail!("CBC ciphertext not block-aligned");
    }
    let mut out = ct.to_vec();
    match kind {
        CipherKind::Aes256Cbc => {
            let mut dec = Aes256CbcDec::new(key.into(), iv.into());
            for chunk in out.as_chunks_mut::<16>().0 {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        CipherKind::Aes128Cbc => {
            let k: &[u8; 16] = key[..16].try_into().unwrap();
            let mut dec = Aes128CbcDec::new(k.into(), iv.into());
            for chunk in out.as_chunks_mut::<16>().0 {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
        }
        _ => bail!("not a CBC cipher"),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pair(kind: CipherKind, digest: AuthDigest) -> (DataChannelCipher, DataChannelCipher) {
        let mut keys = [0u8; 256];
        for (i, b) in keys.iter_mut().enumerate() {
            *b = i as u8;
        }
        // Swap client/server halves for the peer cipher so encrypt -> decrypt matches.
        let mut peer_keys = [0u8; 256];
        peer_keys[0..128].copy_from_slice(&keys[128..256]);
        peer_keys[128..256].copy_from_slice(&keys[0..128]);
        (
            DataChannelCipher::new(kind, digest, &keys),
            DataChannelCipher::new(kind, digest, &peer_keys),
        )
    }

    #[test]
    fn openvpn_prf_is_deterministic_and_non_zero() {
        let pre = [0x11u8; 48];
        let r1 = [0x22u8; 32];
        let r2 = [0x33u8; 32];
        let m = derive_master_secret(&pre, &r1, &r2);
        assert_eq!(m, derive_master_secret(&pre, &r1, &r2));
        assert!(m.iter().any(|&b| b != 0));
        let k = derive_key_expansion(&m, &r1, &r2, &[1; 8], &[2; 8]);
        assert_eq!(k.len(), 256);
    }

    #[test]
    fn aead_data_v2_round_trip_tag_before_ciphertext() {
        for kind in [
            CipherKind::Aes256Gcm,
            CipherKind::Aes128Gcm,
            CipherKind::ChaCha20Poly1305,
        ] {
            let (enc, dec) = test_pair(kind, AuthDigest::Sha256);
            let hdr = [0x48u8, 0x00, 0x00, 0x07];
            let payload = b"hello openvpn aead";
            let packet = enc.encrypt(&hdr, payload).unwrap();
            assert_eq!(&packet[..4], &hdr);
            let decrypted = dec.decrypt(&hdr, &packet[4..]).unwrap();
            assert_eq!(decrypted, payload);
        }
    }

    #[test]
    fn cbc_hmac_data_v1_round_trip() {
        let (enc, dec) = test_pair(CipherKind::Aes256Cbc, AuthDigest::Sha256);
        let hdr = [0x30u8];
        let payload = b"hello openvpn cbc";
        let packet = enc.encrypt(&hdr, payload).unwrap();
        let decrypted = dec.decrypt(&hdr, &packet[1..]).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn tls_auth_sign_and_verify() {
        let key = [0x5au8; 256];
        let client = TlsAuthState::new(&key, AuthDigest::Sha256, Some(1));
        let server = TlsAuthState::new(&key, AuthDigest::Sha256, Some(0));
        let tag = client.sign(&[0x38, 1, 2, 3, 4, 5, 6, 7, 8], b"payload");
        assert!(server.verify(&tag, &[0x38, 1, 2, 3, 4, 5, 6, 7, 8], b"payload"));
    }

    #[test]
    fn tls_crypt_wrap_and_unwrap() {
        let mut key = [0u8; 256];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3);
        }
        let client = TlsCryptState::new(&key);
        let mut server_key = [0u8; 256];
        server_key[0..128].copy_from_slice(&key[128..256]);
        server_key[128..256].copy_from_slice(&key[0..128]);
        let server = TlsCryptState::new(&server_key);
        let hdr = [0x38u8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1, 0, 0, 0, 2];
        let wrapped = client.wrap(&hdr, b"secret control");
        let unwrapped = server.unwrap(&hdr, &wrapped[hdr.len()..]).unwrap();
        assert_eq!(unwrapped, b"secret control");
    }
}
