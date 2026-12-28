//! What the CLI reads from certificates itself.

use ::time::OffsetDateTime;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::bundle;
use crate::cli::DIRECTORY_NAME;
use crate::error::{Error, Result};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subject {
    pub country: String,
    pub province: String,
    pub city: String,
    pub organization: String,
    pub unit: String,
}

pub struct Info {
    pub common_name: String,
    pub subject: Subject,
    /// The whole subject and issuer as text
    pub subject_text: String,
    pub issuer_text: String,
    /// DNS names, IP addresses, URIs and emails
    pub names: Vec<String>,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub serial: String,
    pub ca: bool,
    /// `EC P-256`, `RSA 2048`, `Ed25519`
    pub algorithm: String,
    pub sha256: String,
    /// DER of the public key: stays the same when a certificate is renewed
    pub public_key: Vec<u8>,
}

fn invalid() -> Error {
    Error::failed(tr!("Not a valid certificate", "不是有效的证书"))
}

/// The first certificate of a PEM text
pub fn read(pem: &str) -> Result<Info> {
    read_der(bundle::certs(pem).first().ok_or_else(invalid)?)
}

pub fn read_der(der: &[u8]) -> Result<Info> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| invalid())?;
    let first = |it: &mut dyn Iterator<Item = &AttributeTypeAndValue<'_>>| {
        it.next().and_then(|a| a.as_str().ok()).unwrap_or_default().to_string()
    };
    let s = cert.subject();
    let subject = Subject {
        country: first(&mut s.iter_country()),
        province: first(&mut s.iter_state_or_province()),
        city: first(&mut s.iter_locality()),
        organization: first(&mut s.iter_organization()),
        unit: first(&mut s.iter_organizational_unit()),
    };
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(n) | GeneralName::URI(n) | GeneralName::RFC822Name(n) => names.push(n.to_string()),
                GeneralName::IPAddress(b) => names.extend(ip(b)),
                GeneralName::DirectoryName(n) => names.push(format!("{DIRECTORY_NAME}{n}")),
                _ => {}
            }
        }
    }
    let key = cert.public_key();
    let algorithm = match key.parsed() {
        Ok(PublicKey::RSA(k)) => format!("RSA {}", k.key_size()),
        // 521 bits are stored in 66 bytes
        Ok(PublicKey::EC(p)) => format!("EC P-{}", p.key_size().min(521)),
        _ if key.algorithm.algorithm.to_id_string() == "1.3.101.112" => "Ed25519".into(),
        _ => key.algorithm.algorithm.to_id_string(),
    };
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    Ok(Info {
        common_name: first(&mut s.iter_common_name()),
        subject,
        subject_text: s.to_string(),
        issuer_text: cert.issuer().to_string(),
        names,
        not_before: cert.validity().not_before.to_datetime(),
        not_after: cert.validity().not_after.to_datetime(),
        serial: hex(cert.raw_serial()),
        ca: cert.is_ca(),
        algorithm,
        sha256: hex(&Sha256::digest(der)),
        public_key: key.raw.to_vec(),
    })
}

fn ip(bytes: &[u8]) -> Option<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(std::net::Ipv4Addr::from(v4).to_string());
    }
    <[u8; 16]>::try_from(bytes).ok().map(|v6| std::net::Ipv6Addr::from(v6).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_addresses() {
        assert_eq!(ip(&[10, 0, 0, 1]).unwrap(), "10.0.0.1");
        assert_eq!(ip(&[0; 5]), None);
        assert!(read("nonsense").is_err());
    }
}
