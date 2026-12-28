//! The files a certificate is exported to.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::ValueEnum;
use p12_keystore::{
    Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
};
use pkcs8::PrivateKeyInfoRef;
use pkcs8::pkcs5::pbes2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bundle::{self, Key};
use crate::der::{self, INTEGER, SEQUENCE, SET};
use crate::error::{Error, Result};
use crate::files::{PUBLIC, SECRET};
use crate::x509;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Pem,
    Nginx,
    Apache,
    Haproxy,
    Tomcat,
    Der,
    Pfx,
    P7b,
    Apple,
}

impl Format {
    pub fn has_key(self) -> bool {
        self != Format::P7b
    }

    /// Formats that cannot protect a key without a password
    pub fn needs_password(self) -> bool {
        matches!(self, Format::Tomcat | Format::Pfx | Format::Apple)
    }

    pub fn needs_root(self) -> bool {
        matches!(self, Format::P7b | Format::Apple)
    }

    /// How to use the files, for the programs that have a format of their own
    pub fn usage(self, dir: &Path) -> Option<String> {
        let at = |name: &str| dir.join(name).display().to_string();
        Some(match self {
            Format::Nginx => {
                format!("ssl_certificate     {};\nssl_certificate_key {};", at("fullchain.pem"), at("privkey.pem"))
            }
            Format::Apache => format!(
                "SSLCertificateFile      {}\nSSLCertificateKeyFile   {}\nSSLCertificateChainFile {}",
                at("cert.pem"),
                at("privkey.pem"),
                at("chain.pem")
            ),
            Format::Haproxy => format!("bind :443 ssl crt {}", at("haproxy.pem")),
            Format::Tomcat => format!(
                "<Certificate certificateKeystoreFile=\"{}\" certificateKeystoreType=\"PKCS12\"\n             certificateKeystorePassword=\"…\" />",
                at("keystore.p12")
            ),
            _ => return None,
        })
    }
}

pub struct Content<'a> {
    /// DER, leaf first, without the root
    pub chain: &'a [Vec<u8>],
    pub root: Option<&'a [u8]>,
    pub key: Option<&'a Key>,
    /// For the private key
    pub password: Option<&'a str>,
    /// 3DES and SHA-1 for old Windows versions
    pub legacy: bool,
    /// Of an Apple profile; the same one replaces it on the device
    pub identifier: &'a str,
}

pub struct File {
    pub name: &'static str,
    pub content: Vec<u8>,
    pub mode: u32,
}

fn file(name: &'static str, content: impl Into<Vec<u8>>, mode: u32) -> File {
    File { name, content: content.into(), mode }
}

pub fn pem_chain(certs: &[Vec<u8>]) -> String {
    certs.iter().map(|c| bundle::pem("CERTIFICATE", c)).collect()
}

/// The private key comes first: a certificate without its key would stop a server
pub fn files(format: Format, c: &Content) -> Result<Vec<File>> {
    let leaf = c.chain.first().ok_or_else(|| Error::failed(tr!("There is no certificate", "没有证书")))?;
    let key = |name| -> Result<Option<File>> { Ok(key_pem(c)?.map(|pem| file(name, pem, SECRET))) };
    let mut out = Vec::new();
    match format {
        Format::Pem | Format::Nginx | Format::Apache => {
            out.extend(key("privkey.pem")?);
            if format != Format::Nginx {
                out.push(file("cert.pem", pem_chain(&c.chain[..1]), PUBLIC));
                out.push(file("chain.pem", pem_chain(&c.chain[1..]), PUBLIC));
            }
            if format != Format::Apache {
                out.push(file("fullchain.pem", pem_chain(c.chain), PUBLIC));
            }
        }
        Format::Haproxy => {
            let both = pem_chain(c.chain) + &key_pem(c)?.unwrap_or_default();
            out.push(file("haproxy.pem", both, SECRET));
        }
        Format::Der => {
            out.extend(c.key.map(|k| file("privkey.der", k.der.clone(), SECRET)));
            out.push(file("cert.der", leaf.clone(), PUBLIC));
        }
        Format::Tomcat => out.push(file("keystore.p12", pfx(c, c.legacy)?, SECRET)),
        Format::Pfx => out.push(file("certificate.pfx", pfx(c, c.legacy)?, SECRET)),
        Format::P7b => {
            let all: Vec<Vec<u8>> = c.chain.iter().cloned().chain(c.root.map(<[u8]>::to_vec)).collect();
            out.push(file("certificates.p7b", p7b(&all), PUBLIC));
        }
        Format::Apple => out.push(file("certificate.mobileconfig", apple(c)?, SECRET)),
    }
    Ok(out)
}

/// Encrypted when there is a password
pub fn key_pem(c: &Content) -> Result<Option<String>> {
    let Some(key) = c.key else { return Ok(None) };
    let Some(password) = c.password else { return Ok(Some(key.pem())) };
    let failed = |_| Error::failed(tr!("The private key could not be encrypted", "私钥加密失败"));
    let params =
        pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(100_000, &rand::random::<[u8; 16]>(), rand::random())
            .map_err(|_| failed(()))?;
    let info = PrivateKeyInfoRef::try_from(&key.der[..]).map_err(|_| failed(()))?;
    let der = info.encrypt_with_params(params, password).map_err(|_| failed(()))?;
    Ok(Some(bundle::pem("ENCRYPTED PRIVATE KEY", der.as_bytes())))
}

fn pfx(c: &Content, legacy: bool) -> Result<Vec<u8>> {
    let failed = |e: p12_keystore::error::Error| {
        Error::failed(tr!("The PFX file could not be created", "PFX 文件创建失败") + &format!("\n{e}"))
    };
    let certs =
        c.chain.iter().map(|d| Certificate::from_der(d)).collect::<std::result::Result<Vec<_>, _>>().map_err(failed)?;
    let mut store = KeyStore::new();
    let name = x509::read_der(&c.chain[0])?.common_name;
    let name = if name.is_empty() { "certificate" } else { &name };
    if let Some(key) = c.key {
        let id = Sha256::digest(&key.der)[..20].to_vec();
        let key = PrivateKey::from_der(&key.der).map_err(failed)?;
        store.add_entry(name, KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(id, key, certs)));
    } else {
        for (i, cert) in certs.into_iter().enumerate() {
            store.add_entry(&format!("{name}-{i}"), KeyStoreEntry::Certificate(cert));
        }
    }
    let writer = store.writer(c.password.unwrap_or_default());
    let writer = if legacy {
        writer
            .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
            .mac_algorithm(MacAlgorithm::HmacSha1)
            .encryption_iterations(2048)
            .mac_iterations(2048)
    } else {
        writer
    };
    writer.write().map_err(failed)
}

/// Certificates only: signed data without a signature
pub fn p7b(certs: &[Vec<u8>]) -> String {
    const DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    const SIGNED_DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
    let parts: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let empty = der::write(SET, &[]);
    let signed = der::write(
        SEQUENCE,
        &[&[INTEGER, 1, 1], &empty, &der::write(SEQUENCE, &[DATA]), &der::write(0xa0, &parts), &empty],
    );
    bundle::pem("PKCS7", &der::write(SEQUENCE, &[SIGNED_DATA, &der::write(0xa0, &[&signed])]))
}

fn escape(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).fold(String::new(), |mut s, c| {
        match c {
            '&' => s.push_str("&amp;"),
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            c => s.push(c),
        }
        s
    })
}

/// Stable for the same identifier
fn uuid(text: &str) -> String {
    let h: String = Sha256::digest(text)[..16].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-8{}-A{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..])
}

/// A configuration profile with the certificate, its key and the CAs above it, like the one of the web UI
fn apple(c: &Content) -> Result<Vec<u8>> {
    let mut all: Vec<&[u8]> = c.chain.iter().map(Vec::as_slice).collect();
    all.extend(c.root);
    for cert in &all {
        if x509::read_der(cert)?.algorithm.starts_with("Ed25519") {
            return Err(Error::failed(tr!(
                "Apple devices do not support Ed25519 certificates",
                "Apple 设备不支持 Ed25519 证书"
            ))
            .hint(tr!("Use a certificate of an RSA or EC CA", "请使用 RSA 或 EC 的 CA 签发的证书")));
        }
    }
    let name = x509::read_der(all[0])?.common_name;
    let mut payloads = String::new();
    let mut payload = |kind: &str, name: &str, id: &str, extension: &str, data: &[u8]| {
        let (name, id) = (escape(name), escape(id));
        payloads.push_str(&format!(
            "<dict>\n<key>PayloadCertificateFileName</key><string>{name}.{extension}</string>\n\
             <key>PayloadContent</key><data>{}</data>\n\
             <key>PayloadDisplayName</key><string>{name}</string>\n\
             <key>PayloadIdentifier</key><string>{id}</string>\n\
             <key>PayloadType</key><string>com.apple.security.{kind}</string>\n\
             <key>PayloadUUID</key><string>{}</string>\n\
             <key>PayloadVersion</key><integer>1</integer>\n</dict>\n",
            STANDARD.encode(data),
            uuid(&id)
        ));
    };
    for (i, cert) in all.iter().enumerate().skip(1).rev() {
        let kind = if bundle::self_signed(cert) { "root" } else { "pkcs1" };
        payload(kind, &x509::read_der(cert)?.common_name, &format!("{}.cert{i}", c.identifier), "cer", cert);
    }
    // The keychain of macOS only imports the old encryption
    payload("pkcs12", &name, &format!("{}.identity", c.identifier), "p12", &pfx(c, true)?);
    let organization = x509::read_der(all[0])?.subject.organization;
    let organization = if organization.is_empty() { "CertVault".into() } else { escape(&organization) };
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n<key>PayloadContent</key>\n<array>\n{payloads}</array>\n\
         <key>PayloadDisplayName</key><string>{}</string>\n\
         <key>PayloadIdentifier</key><string>{id}</string>\n\
         <key>PayloadOrganization</key><string>{organization}</string>\n\
         <key>PayloadRemovalDisallowed</key><false/>\n\
         <key>PayloadType</key><string>Configuration</string>\n\
         <key>PayloadUUID</key><string>{}</string>\n\
         <key>PayloadVersion</key><integer>1</integer>\n</dict>\n</plist>\n",
        escape(&name),
        uuid(c.identifier),
        id = escape(c.identifier),
    )
    .into_bytes())
}

/// The identifier the server uses too: `com.example.vault.ssl.<uuid>`
pub fn apple_identifier(url: &str, uuid: &str) -> String {
    let host = url.split("://").last().unwrap_or(url).split([':', '/']).next().unwrap_or_default().to_lowercase();
    let named = host.contains('.') && !host.chars().all(|c| c.is_ascii_digit() || c == '.');
    let prefix = if named { host.split('.').rev().collect::<Vec<_>>().join(".") } else { "com.certvault".into() };
    format!("{prefix}.ssl.{uuid}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_follow_the_server() {
        assert_eq!(apple_identifier("https://vault.example.com:8443", "u"), "com.example.vault.ssl.u");
        assert_eq!(apple_identifier("http://127.0.0.1:1888", "u"), "com.certvault.ssl.u");
        assert_eq!(uuid("a").len(), 36);
        assert_eq!(escape("a<b>&\n"), "a&lt;b&gt;&amp;");
    }
}
