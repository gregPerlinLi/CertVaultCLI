//! Certificates and private keys from files of any common format. Everything here happens on this computer.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p12_keystore::Pkcs12Archive;
use pkcs8::EncryptedPrivateKeyInfoRef;
use ring::signature::KeyPair;
use x509_parser::prelude::*;

use crate::der::{self, BIT_STRING, INTEGER, OCTET_STRING, SEQUENCE};
use crate::error::{Error, Result};

/// The algorithm identifiers without the outer sequence
const RSA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
const EC: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
const ED25519: &[u8] = b"\x06\x03\x2b\x65\x70";
const SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";

const CURVES: [(&[u8], u32); 3] =
    [(b"\x2a\x86\x48\xce\x3d\x03\x01\x07", 256), (b"\x2b\x81\x04\x00\x22", 384), (b"\x2b\x81\x04\x00\x23", 521)];

#[derive(Clone)]
pub struct Key {
    /// Unencrypted PKCS#8
    pub der: Vec<u8>,
    pub algorithm: String,
    pub size: Option<u32>,
    /// DER of the public key as in a certificate; unknown for EC keys that do not contain it
    pub public: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Bundle {
    /// DER, the leaf first
    pub certs: Vec<Vec<u8>>,
    pub key: Option<Key>,
    /// PEM, DER, PFX or P7B
    pub format: &'static str,
}

impl Key {
    /// PKCS#8, PKCS#1 (RSA) or SEC1 (EC)
    pub fn from_der(data: &[u8]) -> Option<Self> {
        let (outer, _) = der::read(data)?;
        let parts = der::items(outer.value)?;
        if outer.tag != SEQUENCE || parts.first()?.tag != INTEGER {
            return None;
        }
        match parts.get(1)?.tag {
            SEQUENCE => Self::pkcs8(outer.raw, &parts),
            INTEGER => Self::from_der(&wrap(&der::write(SEQUENCE, &[RSA]), outer.raw)),
            OCTET_STRING => {
                let curve = parts.iter().find(|p| p.tag == 0xa0)?.value;
                Self::from_der(&wrap(&der::write(SEQUENCE, &[EC, curve]), outer.raw))
            }
            _ => None,
        }
    }

    fn pkcs8(raw: &[u8], parts: &[der::Item<'_>]) -> Option<Self> {
        let (algorithm, inner) = (parts[1], parts.get(2)?.value);
        let spki = |bits: &[u8]| der::write(SEQUENCE, &[algorithm.raw, &der::write(BIT_STRING, &[&[0], bits])]);
        let (name, size, public) = if algorithm.value.starts_with(&RSA[..11]) {
            let (key, _) = der::read(inner)?;
            let numbers = der::items(key.value)?;
            let (n, e) = (numbers.get(1)?, numbers.get(2)?);
            let digits: &[u8] = n.value.strip_prefix(&[0]).unwrap_or(n.value);
            let bits = digits.len() as u32 * 8 - digits.first()?.leading_zeros();
            ("RSA", Some(bits), Some(spki(&der::write(SEQUENCE, &[n.raw, e.raw]))))
        } else if algorithm.value.starts_with(EC) {
            let curve = der::items(algorithm.value)?.get(1)?.value;
            let size = CURVES.iter().find(|c| c.0 == curve).map(|c| c.1);
            let (key, _) = der::read(inner)?;
            let embedded = der::items(key.value)?.into_iter().find(|p| p.tag == 0xa1);
            let public =
                embedded.and_then(|p| der::read(p.value)).map(|(bits, _)| spki(bits.value.get(1..).unwrap_or(&[])));
            ("EC", size, public)
        } else if algorithm.value == ED25519 {
            let (seed, _) = der::read(inner)?;
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed.value).ok()?;
            ("Ed25519", None, Some(spki(pair.public_key().as_ref())))
        } else {
            // Only the outer structure tells that it is a key, and a PFX file has the same one
            let (oid, _) = der::read(algorithm.value)?;
            if oid.tag != der::OID || oid.value.starts_with(&SIGNED_DATA[..7]) {
                return None;
            }
            ("?", None, None)
        };
        Some(Self { der: raw.to_vec(), algorithm: name.into(), size, public })
    }

    pub fn from_pem(text: &str) -> Option<Self> {
        blocks(text).iter().filter(|b| b.0.ends_with("PRIVATE KEY")).find_map(|b| Self::from_der(&b.1))
    }

    pub fn pem(&self) -> String {
        pem("PRIVATE KEY", &self.der)
    }

    /// `None` when the key does not tell
    pub fn fits(&self, cert: &[u8]) -> Option<bool> {
        Some(self.public.as_ref()? == &public_key(cert)?)
    }
}

/// PKCS#8 around a key of an older structure
fn wrap(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    der::write(SEQUENCE, &[&[INTEGER, 1, 0], algorithm, &der::write(OCTET_STRING, &[key])])
}

pub fn public_key(cert: &[u8]) -> Option<Vec<u8>> {
    parse_x509_certificate(cert).ok().map(|(_, c)| c.public_key().raw.to_vec())
}

pub fn pem(label: &str, data: &[u8]) -> String {
    let text = STANDARD.encode(data);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap_or_default()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Label and content of the PEM blocks of a text. The line breaks do not matter, they get lost when text is copied.
pub fn blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let text = text.replace("\\r", "").replace("\\n", "\n");
    let mut out = Vec::new();
    for part in text.split("-----BEGIN ").skip(1) {
        let Some((label, rest)) = part.split_once("-----") else { continue };
        let Some((body, _)) = rest.split_once("-----END ") else { continue };
        // Headers, as old encrypted keys have them: known, but not readable
        let content = if body.contains(':') {
            Some(Vec::new())
        } else {
            STANDARD.decode(body.split_whitespace().collect::<String>()).ok()
        };
        out.extend(content.map(|c| (label.to_string(), c)));
    }
    out
}

/// The content of a PEM file without its first and last line, when it is complete
pub fn from_base64(text: &str) -> Option<Vec<u8>> {
    let data = STANDARD.decode(text.split_whitespace().collect::<String>()).ok()?;
    let whole = der::read(&data).is_some_and(|(item, rest)| item.tag == SEQUENCE && rest.is_empty());
    whole.then_some(data)
}

/// Certificates in a PEM text
pub fn certs(text: &str) -> Vec<Vec<u8>> {
    blocks(text).into_iter().filter(|b| b.0.ends_with("CERTIFICATE")).map(|b| b.1).collect()
}

fn unreadable() -> Error {
    Error::failed(tr!("No certificate or private key found in this file", "这个文件中没有找到证书或私钥"))
        .hint(tr!("PEM, DER, PFX and P7B files can be read", "可以读取 PEM、DER、PFX 和 P7B 文件"))
}

fn wrong_password() -> Error {
    Error::failed(tr!("The password of the file is wrong", "文件密码不正确"))
}

/// `password` is only asked for when the file is protected
pub fn read(data: &[u8], password: &mut dyn FnMut() -> Result<String>) -> Result<Bundle> {
    let mut found = Bundle { format: "PEM", ..Default::default() };
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        for (label, content) in blocks(&String::from_utf8_lossy(data)) {
            match label.as_str() {
                "PKCS7" | "CMS" => found.certs.extend(pkcs7(&content).ok_or_else(unreadable)?),
                "ENCRYPTED PRIVATE KEY" => found.key = Some(decrypt(&content, &password()?)?),
                l if l.ends_with("PRIVATE KEY") => {
                    let encrypted = || {
                        Error::failed(tr!(
                            "The private key is encrypted in an old format",
                            "私钥使用了旧的加密格式，无法读取"
                        ))
                        .hint(tr!(
                            "Convert it first: `openssl pkcs8 -topk8 -in key.pem -out new.pem`",
                            "请先转换：`openssl pkcs8 -topk8 -in key.pem -out new.pem`"
                        ))
                    };
                    found.key = Some(Key::from_der(&content).ok_or_else(encrypted)?);
                }
                l if l.ends_with("CERTIFICATE") => {
                    parse_x509_certificate(&content).map_err(|_| unreadable())?;
                    found.certs.push(content);
                }
                _ => {}
            }
        }
    } else if let Some(certs) = pkcs7(data) {
        found = Bundle { certs, key: None, format: "P7B" };
    } else if parse_x509_certificate(data).is_ok() {
        found = Bundle { certs: vec![data.to_vec()], key: None, format: "DER" };
    } else if let Some(key) = Key::from_der(data) {
        found = Bundle { certs: Vec::new(), key: Some(key), format: "DER" };
    } else if der::read(data).is_some_and(|(i, _)| i.value.starts_with(&[INTEGER, 1, 3])) {
        found = pkcs12(data, password)?;
    } else if EncryptedPrivateKeyInfoRef::try_from(data).is_ok() {
        found = Bundle { certs: Vec::new(), key: Some(decrypt(data, &password()?)?), format: "DER" };
    }
    if found.certs.is_empty() && found.key.is_none() {
        // Only the Base64 part of a PEM file
        let inner = std::str::from_utf8(data).ok().and_then(from_base64);
        return inner.map_or_else(|| Err(unreadable()), |i| read(&i, password));
    }
    let public = found.key.as_ref().and_then(|k| k.public.clone());
    found.certs = order(found.certs, public.as_deref());
    Ok(found)
}

fn decrypt(data: &[u8], password: &str) -> Result<Key> {
    let info = EncryptedPrivateKeyInfoRef::try_from(data).map_err(|_| unreadable())?;
    let key = info.decrypt(password).map_err(|_| wrong_password())?;
    Key::from_der(key.as_bytes()).ok_or_else(unreadable)
}

fn pkcs12(data: &[u8], password: &mut dyn FnMut() -> Result<String>) -> Result<Bundle> {
    let store = match Pkcs12Archive::from_pkcs12(data, "") {
        Ok(store) => store,
        Err(_) => Pkcs12Archive::from_pkcs12(data, &password()?).map_err(|_| wrong_password())?,
    };
    let mut found = Bundle { format: "PFX", ..Default::default() };
    found.key = store.keys.first().and_then(|k| Key::from_der(k.key.as_der()));
    found.certs = store.certs.iter().map(|c| c.cert.as_der().to_vec()).collect();
    Ok(found)
}

/// The certificates of a PKCS#7 file
fn pkcs7(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let outer = der::items(der::read(data)?.0.value)?;
    if outer.first()?.value != SIGNED_DATA {
        return None;
    }
    let (signed, _) = der::read(outer.get(1)?.value)?;
    let certs = der::items(signed.value)?.into_iter().find(|p| p.tag == 0xa0)?;
    Some(der::items(certs.value)?.iter().map(|c| c.raw.to_vec()).collect())
}

/// The content of several files as one
pub fn merge(all: Vec<Bundle>) -> Bundle {
    let mut out = Bundle::default();
    for one in all {
        out.certs.extend(one.certs);
        out.key = one.key.or(out.key);
    }
    let public = out.key.as_ref().and_then(|k| k.public.clone());
    out.certs = order(out.certs, public.as_deref());
    out
}

/// Leaf first and each issuer after what it signed; what does not belong to the chain comes last
pub fn order(certs: Vec<Vec<u8>>, key: Option<&[u8]>) -> Vec<Vec<u8>> {
    let names = |c: &[u8]| {
        parse_x509_certificate(c).ok().map(|(_, c)| (c.subject().as_raw().to_vec(), c.issuer().as_raw().to_vec()))
    };
    let mut left: Vec<Vec<u8>> = Vec::new();
    for cert in certs {
        if names(&cert).is_some() && !left.contains(&cert) {
            left.push(cert);
        }
    }
    let of_key = left.iter().position(|c| key.is_some() && public_key(c).as_deref() == key);
    let leaf = of_key.or_else(|| {
        left.iter().position(|c| {
            let subject = names(c).map(|n| n.0);
            !left.iter().any(|o| o != c && names(o).map(|n| n.1) == subject)
        })
    });
    let mut out = Vec::new();
    let mut next = leaf;
    while let Some(i) = next {
        let cert = left.remove(i);
        let issuer = names(&cert).map(|n| n.1);
        next = left.iter().position(|c| names(c).map(|n| n.0) == issuer);
        out.push(cert);
    }
    out.extend(left);
    out
}

pub fn self_signed(cert: &[u8]) -> bool {
    parse_x509_certificate(cert).is_ok_and(|(_, c)| c.subject().as_raw() == c.issuer().as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_survives_a_round_trip() {
        let data: Vec<u8> = (0..200).collect();
        assert_eq!(blocks(&format!("x\n{}\r\n", pem("THING", &data))), vec![("THING".to_string(), data)]);
    }

    #[test]
    fn line_breaks_do_not_matter() {
        let data: Vec<u8> = (0..200).collect();
        let text = pem("THING", &data) + &pem("THING", &data);
        for changed in
            [text.replace('\n', " "), text.replace('\n', "\\n"), text.replace('\n', "\r"), text.replace('\n', "")]
        {
            assert_eq!(blocks(&changed), vec![("THING".to_string(), data.clone()); 2], "{changed}");
        }
        assert!(blocks("-----BEGIN THING-----\nAAAA").is_empty(), "no end");
    }

    #[test]
    fn rejects_other_files() {
        for data in [
            &b""[..],
            b"hello",
            b"\x30\x03\x02\x01\x03",
            b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
        ] {
            assert!(read(data, &mut || Err(wrong_password())).is_err());
        }
    }

    #[test]
    fn derives_the_public_key_of_ed25519() {
        // RFC 8032, test 1
        let hex = |s: &str| {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>()
        };
        let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let raw = wrap(&der::write(SEQUENCE, &[ED25519]), &der::write(OCTET_STRING, &[&seed]));
        let key = Key::from_der(&raw).unwrap();
        assert_eq!(key.algorithm, "Ed25519");
        assert!(
            key.public.unwrap().ends_with(&hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
        );
    }
}
