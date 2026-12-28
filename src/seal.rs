//! Private keys that the server encrypts for this process only: HPKE (RFC 9180) with X25519, HKDF-SHA256 and
//! ChaCha20-Poly1305. `PrivkeySealer` is the other side.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const INFO: &[u8] = b"certvault cli privkey v1";

/// Without letters and digits that look alike
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

type Secret = <X25519HkdfSha256 as Kem>::PrivateKey;
type Encapsulated = <X25519HkdfSha256 as Kem>::EncappedKey;

/// A one-time key pair
pub struct Recipient {
    secret: Secret,
    public: Vec<u8>,
}

impl Recipient {
    pub fn new() -> Self {
        let (secret, public) = X25519HkdfSha256::gen_keypair();
        Self { secret, public: public.to_bytes().to_vec() }
    }

    /// From `secret()`, when another process collects the keys
    pub fn restore(secret: &str) -> Result<Self> {
        let bytes = STANDARD.decode(secret).map_err(|_| broken())?;
        let secret = Secret::from_bytes(&bytes).map_err(|_| broken())?;
        let public = X25519HkdfSha256::sk_to_pk(&secret).to_bytes().to_vec();
        Ok(Self { secret, public })
    }

    pub fn secret(&self) -> String {
        STANDARD.encode(self.secret.to_bytes())
    }

    pub fn public(&self) -> String {
        STANDARD.encode(&self.public)
    }

    /// The code the web UI shows for this request. Computed here, so that a different key would be noticed.
    pub fn code(&self, request: &str) -> String {
        let hash = Sha256::new().chain_update(request).chain_update(&self.public).finalize();
        let bits = hash[..5].iter().fold(0u64, |n, &b| n << 8 | b as u64);
        let mut code: String = (0..8).rev().map(|i| ALPHABET[(bits >> (i * 5) & 31) as usize] as char).collect();
        code.insert(4, '-');
        code
    }

    pub fn open(&self, request: &str, cert: &str, enc: &str, ciphertext: &str) -> Result<Vec<u8>> {
        let enc = STANDARD.decode(enc).map_err(|_| broken())?;
        let ciphertext = STANDARD.decode(ciphertext).map_err(|_| broken())?;
        let enc = Encapsulated::from_bytes(&enc).map_err(|_| broken())?;
        let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &self.secret,
            &enc,
            INFO,
        )
        .map_err(|_| broken())?;
        context.open(&ciphertext, format!("{request}/{cert}").as_bytes()).map_err(|_| broken())
    }
}

fn broken() -> Error {
    Error::failed(tr!("The private key could not be decrypted", "私钥解密失败"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::OpModeS;

    fn seal(to: &Recipient, aad: &str, plain: &[u8]) -> (String, String) {
        let public = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&to.public).unwrap();
        let (enc, mut context) =
            hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(&OpModeS::Base, &public, INFO)
                .unwrap();
        (STANDARD.encode(enc.to_bytes()), STANDARD.encode(context.seal(plain, aad.as_bytes()).unwrap()))
    }

    #[test]
    fn opens_only_what_belongs_to_the_request() {
        let me = Recipient::new();
        let (enc, ciphertext) = seal(&me, "r/c", b"key");
        assert_eq!(me.open("r", "c", &enc, &ciphertext).unwrap(), b"key");
        assert!(me.open("r", "other", &enc, &ciphertext).is_err());
        assert!(Recipient::new().open("r", "c", &enc, &ciphertext).is_err());
        let restored = Recipient::restore(&me.secret()).unwrap();
        assert_eq!(restored.public(), me.public());
        assert_eq!(restored.open("r", "c", &enc, &ciphertext).unwrap(), b"key");
    }

    #[test]
    fn code_depends_on_key_and_request() {
        let me = Recipient::new();
        assert_eq!(me.code("r").len(), 9);
        assert_ne!(me.code("r"), me.code("s"));
        assert_ne!(me.code("r"), Recipient::new().code("r"));
    }
}
