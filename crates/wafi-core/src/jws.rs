//! JWTs the gateway signs (JWS compact serialization, RFC 7515): client
//! assertions for `private_key_jwt` (RFC 7523) and DPoP proofs (RFC 9449).

use anyhow::{Context, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use base64::Engine;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use serde_json::Value;

/// Base64url without padding, as JWS wants.
pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub enum SigningKey {
    Rsa(RsaKeyPair),
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl SigningKey {
    /// A private key in PEM: PKCS#8 (RSA, P-256, P-384, Ed25519), PKCS#1
    /// (RSA) or SEC1 (EC).
    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).context("no private key")?;
        let p256 = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let p384 = &signature::ECDSA_P384_SHA384_FIXED_SIGNING;
        Ok(match der {
            PrivateKeyDer::Pkcs8(der) => {
                let der = der.secret_pkcs8_der();
                if let Ok(key) = RsaKeyPair::from_pkcs8(der) {
                    Self::Rsa(key)
                } else if let Ok(key) = EcdsaKeyPair::from_pkcs8(p256, der) {
                    Self::P256(key)
                } else if let Ok(key) = EcdsaKeyPair::from_pkcs8(p384, der) {
                    Self::P384(key)
                } else if let Ok(key) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                    Self::Ed25519(key)
                } else {
                    bail!("unsupported key (RSA, P-256, P-384 or Ed25519)")
                }
            }
            PrivateKeyDer::Pkcs1(der) => Self::Rsa(
                RsaKeyPair::from_der(der.secret_pkcs1_der())
                    .map_err(|e| anyhow::anyhow!("RSA key: {e}"))?,
            ),
            PrivateKeyDer::Sec1(der) => {
                let der = der.secret_sec1_der();
                if let Ok(key) = EcdsaKeyPair::from_private_key_der(p256, der) {
                    Self::P256(key)
                } else if let Ok(key) = EcdsaKeyPair::from_private_key_der(p384, der) {
                    Self::P384(key)
                } else {
                    bail!("unsupported EC key (P-256 or P-384)")
                }
            }
            _ => bail!("unsupported key format"),
        })
    }

    /// A new P-256 key (DPoP).
    pub fn generate_p256() -> anyhow::Result<Self> {
        Ok(Self::P256(
            EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING)
                .map_err(|_| anyhow::anyhow!("generating a key"))?,
        ))
    }

    /// The algorithm for this key unless one is asked for.
    pub fn default_alg(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RS256",
            Self::P256(_) => "ES256",
            Self::P384(_) => "ES384",
            Self::Ed25519(_) => "EdDSA",
        }
    }

    pub fn supports(&self, alg: &str) -> bool {
        match self {
            Self::Rsa(_) => matches!(
                alg,
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512"
            ),
            Self::P256(_) => alg == "ES256",
            Self::P384(_) => alg == "ES384",
            Self::Ed25519(_) => alg == "EdDSA",
        }
    }

    /// The public key as a JWK (EC keys; DPoP proofs carry it).
    pub fn public_jwk(&self) -> Option<Value> {
        let (crv, len, key) = match self {
            Self::P256(key) => ("P-256", 32, key),
            Self::P384(key) => ("P-384", 48, key),
            _ => return None,
        };
        // Uncompressed point: 0x04 || x || y.
        let point = key.public_key().as_ref();
        Some(serde_json::json!({
            "kty": "EC",
            "crv": crv,
            "x": b64(&point[1..1 + len]),
            "y": b64(&point[1 + len..1 + 2 * len]),
        }))
    }

    /// `header` (`alg` added) and `claims`, signed.
    pub fn sign(&self, alg: &str, mut header: Value, claims: &Value) -> anyhow::Result<String> {
        anyhow::ensure!(self.supports(alg), "the key cannot sign {alg}");
        header["alg"] = Value::from(alg);
        let input = format!(
            "{}.{}",
            b64(serde_json::to_vec(&header)?),
            b64(serde_json::to_vec(claims)?)
        );
        let rng = SystemRandom::new();
        let failed = |_| anyhow::anyhow!("signing failed");
        let sig = match self {
            Self::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding = match alg {
                    "RS256" => &signature::RSA_PKCS1_SHA256,
                    "RS384" => &signature::RSA_PKCS1_SHA384,
                    "RS512" => &signature::RSA_PKCS1_SHA512,
                    "PS256" => &signature::RSA_PSS_SHA256,
                    "PS384" => &signature::RSA_PSS_SHA384,
                    _ => &signature::RSA_PSS_SHA512,
                };
                let mut sig = vec![0; key.public_modulus_len()];
                key.sign(padding, &rng, input.as_bytes(), &mut sig)
                    .map_err(failed)?;
                sig
            }
            Self::P256(key) | Self::P384(key) => key
                .sign(&rng, input.as_bytes())
                .map_err(failed)?
                .as_ref()
                .to_vec(),
            Self::Ed25519(key) => key.sign(input.as_bytes()).as_ref().to_vec(),
        };
        Ok(format!("{input}.{}", b64(sig)))
    }
}

/// A random JWT ID.
pub fn jti() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("system randomness");
    b64(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::UnparsedPublicKey;

    fn verify(token: &str, alg: &'static dyn signature::VerificationAlgorithm, public: &[u8]) {
        let (input, sig) = token.rsplit_once('.').unwrap();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig)
            .unwrap();
        UnparsedPublicKey::new(alg, public)
            .verify(input.as_bytes(), &sig)
            .expect("valid signature");
    }

    #[test]
    fn signs_with_each_kind_of_key() {
        let claims = serde_json::json!({"iss": "me"});
        // EC (PKCS#8 from rcgen) with its JWK.
        let ec = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = SigningKey::from_pem(&ec.serialize_pem()).unwrap();
        assert_eq!(key.default_alg(), "ES256");
        let token = key
            .sign("ES256", serde_json::json!({"typ": "JWT"}), &claims)
            .unwrap();
        verify(
            &token,
            &signature::ECDSA_P256_SHA256_FIXED,
            ec.public_key_raw(),
        );
        assert_eq!(key.public_jwk().unwrap()["crv"], "P-256");
        assert!(key.sign("RS256", serde_json::json!({}), &claims).is_err());
        // RSA (PKCS#8), PKCS#1 v1.5 and PSS.
        use aws_lc_rs::encoding::AsDer;
        let rsa = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der = rsa.as_der().unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der.as_ref())
        );
        let key = SigningKey::from_pem(&pem).unwrap();
        for (alg, verifier) in [
            ("RS256", &signature::RSA_PKCS1_2048_8192_SHA256),
            ("PS256", &signature::RSA_PSS_2048_8192_SHA256),
        ] {
            let token = key.sign(alg, serde_json::json!({}), &claims).unwrap();
            verify(&token, verifier, rsa.public_key().as_ref());
        }
    }
}
