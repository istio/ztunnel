// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::tls::Error;
use serde::de::IntoDeserializer;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Key algorithm for workload certificate private keys and CSRs.
/// The serde names are pilot-agent's WORKLOAD_KEY_ALGORITHM values; parsing,
/// Display and the config dump all use them.
/// RSA and ML-DSA are only available in the tls-aws-lc build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "RSA_2048")]
    Rsa2048,
    #[serde(rename = "RSA_3072")]
    Rsa3072,
    #[serde(rename = "RSA_4096")]
    Rsa4096,
    #[default]
    #[serde(rename = "ECDSA_P256")]
    EcdsaP256,
    #[serde(rename = "ECDSA_P384")]
    EcdsaP384,
    #[serde(rename = "ML_DSA_44")]
    MlDsa44,
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    #[serde(rename = "ML_DSA_87")]
    MlDsa87,
}

impl KeyAlgorithm {
    /// Whether this build can generate keys for the algorithm.
    /// RSA and ML-DSA need the tls-aws-lc build; ECDSA works everywhere.
    pub fn is_supported(&self) -> bool {
        match self {
            Self::EcdsaP256 | Self::EcdsaP384 => true,
            Self::Rsa2048
            | Self::Rsa3072
            | Self::Rsa4096
            | Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87 => cfg!(feature = "tls-aws-lc"),
        }
    }
}

impl FromStr for KeyAlgorithm {
    type Err = serde::de::value::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::deserialize(value.into_deserializer())
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

pub struct CertSign {
    pub csr: String,
    pub private_key: Vec<u8>,
}

pub struct CsrOptions {
    pub san: String,
}

impl CsrOptions {
    pub fn generate(&self) -> Result<CertSign, Error> {
        self.generate_for(KeyAlgorithm::default())
    }

    /// # Errors
    /// Returns an error if the algorithm is unsupported by this build or key/CSR generation fails.
    ///
    /// # Panics
    /// Panics if the PEM-encoded CSR is not UTF-8, which PEM output always is.
    #[cfg(feature = "tls-boring")]
    pub fn generate_for(&self, algorithm: KeyAlgorithm) -> Result<CertSign, Error> {
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::stack::Stack;
        use boring::x509::extension::SubjectAlternativeName;
        use boring::x509::{self};
        // TODO: https://github.com/rustls/rcgen/issues/228 can we always use rcgen?

        let (curve, digest) = match algorithm {
            KeyAlgorithm::EcdsaP256 => (Nid::X9_62_PRIME256V1, MessageDigest::sha256()),
            KeyAlgorithm::EcdsaP384 => (Nid::SECP384R1, MessageDigest::sha384()),
            other => return Err(Error::UnsupportedKeyAlgorithm(other)),
        };
        let group = EcGroup::from_curve_name(curve)?;
        let ec_key = EcKey::generate(&group)?;
        let pkey = PKey::from_ec_key(ec_key)?;

        let mut csr = x509::X509ReqBuilder::new()?;
        csr.set_pubkey(&pkey)?;
        let mut extensions = Stack::new()?;
        let subject_alternative_name = SubjectAlternativeName::new()
            .uri(&self.san)
            .critical()
            .build(&csr.x509v3_context(None))?;

        extensions.push(subject_alternative_name)?;
        csr.add_extensions(&extensions)?;
        csr.sign(&pkey, digest)?;

        let csr = csr.build();
        let pkey_pem = pkey.private_key_to_pem_pkcs8()?;
        let csr_pem = csr.to_pem()?;
        let csr_pem = std::str::from_utf8(&csr_pem)
            .expect("CSR is valid string")
            .to_string();
        Ok(CertSign {
            csr: csr_pem,
            private_key: pkey_pem,
        })
    }

    /// # Errors
    /// Returns an error if the algorithm is unsupported by this build or key/CSR generation fails.
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
    pub fn generate_for(&self, algorithm: KeyAlgorithm) -> Result<CertSign, Error> {
        use rcgen::{CertificateParams, DistinguishedName, SanType};
        let kp = match algorithm {
            KeyAlgorithm::EcdsaP256 => {
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?
            }
            KeyAlgorithm::EcdsaP384 => {
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?
            }
            // RSA and ML-DSA key generation needs aws-lc-rs.
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::Rsa2048 => {
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)?
            }
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::Rsa3072 => {
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)?
            }
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::Rsa4096 => {
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096)?
            }
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::MlDsa44 => rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44)?,
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::MlDsa65 => rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?,
            #[cfg(feature = "tls-aws-lc")]
            KeyAlgorithm::MlDsa87 => rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?,
            #[cfg(not(feature = "tls-aws-lc"))]
            other => return Err(Error::UnsupportedKeyAlgorithm(other)),
        };

        let private_key = kp.serialize_pem();
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::URI(self.san.clone().try_into()?)];
        params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        // Avoid setting CN. rcgen defaults it to "rcgen self signed cert" which we don't want
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&kp)?.pem()?;

        Ok(CertSign {
            csr,
            private_key: private_key.into(),
        })
    }

    /// # Errors
    /// Returns an error if the algorithm is unsupported by this build or key/CSR generation fails.
    ///
    /// # Panics
    /// Panics if the PEM-encoded CSR is not UTF-8, which PEM output always is.
    #[cfg(feature = "tls-openssl")]
    pub fn generate_for(&self, algorithm: KeyAlgorithm) -> Result<CertSign, Error> {
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::stack::Stack;
        use openssl::x509::extension::SubjectAlternativeName;
        use openssl::x509::{self};
        // TODO: https://github.com/rustls/rcgen/issues/228 can we always use rcgen?

        let (curve, digest) = match algorithm {
            KeyAlgorithm::EcdsaP256 => (Nid::X9_62_PRIME256V1, MessageDigest::sha256()),
            KeyAlgorithm::EcdsaP384 => (Nid::SECP384R1, MessageDigest::sha384()),
            other => return Err(Error::UnsupportedKeyAlgorithm(other)),
        };
        let group = EcGroup::from_curve_name(curve)?;
        let ec_key = EcKey::generate(&group)?;
        let pkey = PKey::from_ec_key(ec_key)?;

        let mut csr = x509::X509ReqBuilder::new()?;
        csr.set_pubkey(&pkey)?;
        let mut extensions = Stack::new()?;
        let subject_alternative_name = SubjectAlternativeName::new()
            .uri(&self.san)
            .critical()
            .build(&csr.x509v3_context(None))?;

        extensions.push(subject_alternative_name)?;
        csr.add_extensions(&extensions)?;
        csr.sign(&pkey, digest)?;

        let csr = csr.build();
        let pkey_pem = pkey.private_key_to_pem_pkcs8()?;
        let csr_pem = csr.to_pem()?;
        let csr_pem = std::str::from_utf8(&csr_pem)
            .expect("CSR is valid string")
            .to_string();
        Ok(CertSign {
            csr: csr_pem,
            private_key: pkey_pem,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{CertSign, CsrOptions, KeyAlgorithm};

    const ALL_NAMES: [&str; 8] = [
        "RSA_2048",
        "RSA_3072",
        "RSA_4096",
        "ECDSA_P256",
        "ECDSA_P384",
        "ML_DSA_44",
        "ML_DSA_65",
        "ML_DSA_87",
    ];
    use itertools::Itertools;

    const SAN: &str = "spiffe://td/ns/ns1/sa/sa1";

    #[test]
    fn test_csr() {
        let csr = CsrOptions {
            san: SAN.to_string(),
        }
        .generate()
        .unwrap();
        verify_csr(&csr, "1.2.840.10045.4.3.2", true);
        assert_eq!(spki_curve_oid(&csr), "1.2.840.10045.3.1.7");
    }

    #[test]
    fn test_csr_p384() {
        let csr = CsrOptions {
            san: SAN.to_string(),
        }
        .generate_for("ECDSA_P384".parse::<KeyAlgorithm>().unwrap())
        .unwrap();
        verify_csr(&csr, "1.2.840.10045.4.3.3", true);
        assert_eq!(spki_curve_oid(&csr), "1.3.132.0.34");
    }

    #[test]
    fn test_parse_algorithm() {
        for name in ALL_NAMES {
            let alg: KeyAlgorithm = name.parse().unwrap();
            assert_eq!(alg.to_string(), name);
        }

        let err = "ML_DSA_99".parse::<KeyAlgorithm>().unwrap_err().to_string();
        for name in ALL_NAMES {
            assert!(err.contains(name), "{err}");
        }

        assert!("".parse::<KeyAlgorithm>().is_err());
    }

    #[cfg(feature = "tls-aws-lc")]
    #[test]
    fn test_csr_all_algorithms() {
        use KeyAlgorithm::*;
        // (algorithm, CSR signature OID, SPKI algorithm OID, ring can verify)
        let cases = [
            (
                Rsa2048,
                "1.2.840.113549.1.1.11",
                "1.2.840.113549.1.1.1",
                true,
            ),
            (
                Rsa3072,
                "1.2.840.113549.1.1.11",
                "1.2.840.113549.1.1.1",
                true,
            ),
            (
                Rsa4096,
                "1.2.840.113549.1.1.11",
                "1.2.840.113549.1.1.1",
                true,
            ),
            (EcdsaP256, "1.2.840.10045.4.3.2", "1.2.840.10045.2.1", true),
            (EcdsaP384, "1.2.840.10045.4.3.3", "1.2.840.10045.2.1", true),
            (
                MlDsa44,
                "2.16.840.1.101.3.4.3.17",
                "2.16.840.1.101.3.4.3.17",
                false,
            ),
            (
                MlDsa65,
                "2.16.840.1.101.3.4.3.18",
                "2.16.840.1.101.3.4.3.18",
                false,
            ),
            (
                MlDsa87,
                "2.16.840.1.101.3.4.3.19",
                "2.16.840.1.101.3.4.3.19",
                false,
            ),
        ];
        for (alg, sig_oid, spki_oid, verify) in cases {
            let csr = CsrOptions {
                san: SAN.to_string(),
            }
            .generate_for(alg)
            .unwrap();
            verify_csr(&csr, sig_oid, verify);
            assert_eq!(spki_alg_oid(&csr), spki_oid, "{alg:?}");
            match alg {
                Rsa2048 => assert_eq!(rsa_modulus_bits(&csr), 2048),
                Rsa3072 => assert_eq!(rsa_modulus_bits(&csr), 3072),
                Rsa4096 => assert_eq!(rsa_modulus_bits(&csr), 4096),
                MlDsa44 | MlDsa65 | MlDsa87 => verify_ml_dsa_csr(&csr, alg),
                EcdsaP256 | EcdsaP384 => {}
            }
        }
    }

    #[test]
    fn test_is_supported() {
        for name in ALL_NAMES {
            let alg: KeyAlgorithm = name.parse().unwrap();
            let ecdsa = name.starts_with("ECDSA");
            assert_eq!(alg.is_supported(), ecdsa || cfg!(feature = "tls-aws-lc"));
        }
    }

    #[cfg(not(feature = "tls-aws-lc"))]
    #[test]
    fn test_csr_unsupported_without_aws_lc() {
        use KeyAlgorithm::*;
        for alg in [Rsa2048, Rsa3072, Rsa4096, MlDsa44, MlDsa65, MlDsa87] {
            let err = CsrOptions {
                san: SAN.to_string(),
            }
            .generate_for(alg)
            .err()
            .unwrap();
            assert!(err.to_string().contains("tls-aws-lc"), "{err}");
        }
    }

    fn parse_csr(csr: &CertSign) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(csr.csr.as_bytes())
            .unwrap()
            .1
            .contents
    }

    #[cfg(feature = "tls-aws-lc")]
    fn spki_alg_oid(csr: &CertSign) -> String {
        use x509_parser::prelude::*;
        let der = parse_csr(csr);
        let (_, req) = X509CertificationRequest::from_der(&der).unwrap();
        req.certification_request_info
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string()
    }

    #[cfg(feature = "tls-aws-lc")]
    fn rsa_modulus_bits(csr: &CertSign) -> usize {
        use x509_parser::prelude::*;
        let der = parse_csr(csr);
        let (_, req) = X509CertificationRequest::from_der(&der).unwrap();
        let x509_parser::public_key::PublicKey::RSA(rsa) =
            req.certification_request_info.subject_pki.parsed().unwrap()
        else {
            panic!("not an RSA key")
        };

        rsa.key_size()
    }

    /// Pure ML-DSA (RFC 9881, empty context): verify the CSR signature over the raw
    /// CertificationRequestInfo with aws-lc-rs, as the Istio CA's proof-of-possession check would.
    #[cfg(feature = "tls-aws-lc")]
    fn verify_ml_dsa_csr(csr: &CertSign, alg: KeyAlgorithm) {
        use aws_lc_rs::signature::{
            ML_DSA_44, ML_DSA_65, ML_DSA_87, PqdsaVerificationAlgorithm, UnparsedPublicKey,
        };
        use x509_parser::prelude::*;
        let der = parse_csr(csr);
        let (_, req) = X509CertificationRequest::from_der(&der).unwrap();
        let tbs = req.certification_request_info.raw;
        let key = req
            .certification_request_info
            .subject_pki
            .subject_public_key
            .as_ref();
        let sig = req.signature_value.as_ref();
        let params: &PqdsaVerificationAlgorithm = match alg {
            KeyAlgorithm::MlDsa44 => &ML_DSA_44,
            KeyAlgorithm::MlDsa65 => &ML_DSA_65,
            KeyAlgorithm::MlDsa87 => &ML_DSA_87,
            _ => unreachable!(),
        };

        let pk = UnparsedPublicKey::new(params, key);
        pk.verify(tbs, sig)
            .unwrap_or_else(|e| panic!("{alg:?} CSR signature invalid: {e}"));
        // A flipped TBS byte must fail.
        let mut bad = tbs.to_vec();
        bad[0] ^= 1;
        assert!(
            pk.verify(&bad, sig).is_err(),
            "{alg:?} accepted tampered CSR"
        );
    }

    fn spki_curve_oid(csr: &CertSign) -> String {
        use x509_parser::prelude::*;
        let der = parse_csr(csr);
        let (_, req) = X509CertificationRequest::from_der(&der).unwrap();
        req.certification_request_info
            .subject_pki
            .algorithm
            .parameters()
            .unwrap()
            .as_oid()
            .unwrap()
            .to_id_string()
    }

    /// `verify` is false for ML-DSA, which x509-parser's ring-based verify cannot check;
    /// those are checked by `verify_ml_dsa_csr`.
    fn verify_csr(csr: &CertSign, signature_oid: &str, verify: bool) {
        use x509_parser::prelude::*;
        let der = parse_csr(csr);

        let (_, cert) = X509CertificationRequest::from_der(&der).unwrap();
        if verify {
            cert.verify_signature().unwrap();
        }

        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            signature_oid
        );
        let subject = cert.certification_request_info.subject.iter().collect_vec();
        assert_eq!(subject.len(), 0);
        let attr = cert
            .certification_request_info
            .iter_attributes()
            .next()
            .unwrap();

        let ParsedCriAttribute::ExtensionRequest(parsed) = attr.parsed_attribute() else {
            panic!("not a ExtensionRequest")
        };
        let ext = parsed.clone().extensions;
        assert_eq!(ext.len(), 1);
        let ext = ext.into_iter().next().unwrap();
        assert!(ext.critical);
        let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() else {
            panic!("not a SubjectAlternativeName")
        };
        assert_eq!(
            &format!("{san:?}"),
            "SubjectAlternativeName { general_names: [URI(\"spiffe://td/ns/ns1/sa/sa1\")] }"
        )
    }
}
