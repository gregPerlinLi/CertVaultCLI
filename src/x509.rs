//! What the CLI reads from certificates itself.

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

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
    pub subject: Subject,
    /// DNS names and IP addresses
    pub names: Vec<String>,
    /// DER of the public key: stays the same when a certificate is renewed
    pub public_key: Vec<u8>,
}

fn invalid() -> Error {
    Error::failed(tr!("Not a valid certificate", "不是有效的证书"))
}

/// The first certificate of a PEM text
pub fn read(pem: &str) -> Result<Info> {
    let (_, block) = parse_x509_pem(pem.as_bytes()).map_err(|_| invalid())?;
    let cert = block.parse_x509().map_err(|_| invalid())?;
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
                GeneralName::DNSName(n) => names.push(n.to_string()),
                GeneralName::IPAddress(b) => names.extend(ip(b)),
                _ => {}
            }
        }
    }
    Ok(Info { subject, names, public_key: cert.public_key().raw.to_vec() })
}

fn ip(bytes: &[u8]) -> Option<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(std::net::Ipv4Addr::from(v4).to_string());
    }
    <[u8; 16]>::try_from(bytes).ok().map(|v6| std::net::Ipv6Addr::from(v6).to_string())
}

/// The PEM blocks of a text, each with its line end
pub fn blocks(pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut block = String::new();
    for line in pem.lines() {
        if line.starts_with("-----BEGIN") {
            block.clear();
        }
        block.push_str(line);
        block.push('\n');
        if line.starts_with("-----END") {
            out.push(std::mem::take(&mut block));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_chains() {
        let one = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        assert_eq!(blocks(&format!("comment\r\n{one}\n{one}")), vec![one, one]);
        assert!(read("nonsense").is_err());
    }

    #[test]
    fn formats_addresses() {
        assert_eq!(ip(&[10, 0, 0, 1]).unwrap(), "10.0.0.1");
        assert_eq!(ip(&[0; 5]), None);
    }
}
