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

use super::Error;

#[allow(unused_imports)]
use crate::PQC_ENABLED;
use crate::TLS12_ENABLED;
use crate::identity::{self, Identity};

use std::env;
use std::fmt::Debug;
use std::sync::LazyLock;

use std::sync::Arc;

use rustls;
use rustls::crypto::CryptoProvider;

use rustls::ClientConfig;
use rustls::ServerConfig;

pub static MESH_CIPHER_SUITES: LazyLock<Vec<String>> = LazyLock::new(|| {
    env::var("MESH_CIPHER_SUITES")
        .ok()
        .map(|s| parse_cipher_suite_names(&s))
        .unwrap_or_default()
});

fn parse_cipher_suite_names(val: &str) -> Vec<String> {
    let raw: Vec<String> = val
        .split(',')
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    let recognized: Vec<String> = raw
        .iter()
        .filter(|v| {
            if SUPPORTED_CIPHER_SUITES.contains(&v.as_str()) {
                true
            } else {
                tracing::warn!(
                    "unknown cipher suite '{v}', ignoring. Expected names: {}",
                    SUPPORTED_CIPHER_SUITES.join(", ")
                );
                false
            }
        })
        .cloned()
        .collect();
    if !raw.is_empty() && recognized.is_empty() {
        tracing::warn!("all configured cipher suites were unrecognized, falling back to defaults");
    }
    recognized
}

#[async_trait::async_trait]
pub trait ControlPlaneClientCertProvider: Send + Sync {
    async fn fetch_cert(&self, alt_hostname: Option<String>) -> Result<ClientConfig, Error>;
}

#[async_trait::async_trait]
pub trait ServerCertProvider: Send + Sync + Clone {
    async fn fetch_cert(&mut self) -> Result<Arc<ServerConfig>, TlsError>;
}

static TLS_VERSIONS_13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS_VERSIONS_12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

static TLS_VERSIONS: Lazy<&'static [&'static rustls::SupportedProtocolVersion]> = Lazy::new(|| {
    if !MESH_CIPHER_SUITES.is_empty() {
        if *TLS12_ENABLED {
            tracing::warn!(
                "TLS 1.2 disabled despite TLS12_ENABLED=true because MESH_CIPHER_SUITES is set; \
                 custom cipher suites are only supported with TLS 1.3"
            );
        }
        TLS_VERSIONS_13_ONLY
    } else if *TLS12_ENABLED {
        TLS_VERSIONS_12_AND_13
    } else {
        TLS_VERSIONS_13_ONLY
    }
});

pub fn tls_versions() -> &'static [&'static rustls::SupportedProtocolVersion] {
    &TLS_VERSIONS
}

#[cfg(feature = "tls-aws-lc")]
pub static CRYPTO_PROVIDER: &str = "tls-aws-lc";
#[cfg(feature = "tls-ring")]
pub static CRYPTO_PROVIDER: &str = "tls-ring";
#[cfg(feature = "tls-boring")]
pub static CRYPTO_PROVIDER: &str = "tls-boring";
#[cfg(feature = "tls-openssl")]
pub static CRYPTO_PROVIDER: &str = "tls-openssl";

// Ztunnel use `rustls` with pluggable crypto modules.
// All crypto MUST be done via the below providers.
//
// One exception is CSR generation which doesn't currently have a plugin mechanism (https://github.com/rustls/rcgen/issues/228);
// In that case, and any future ones, it is critical to guard the code with appropriate `cfg` guards.

#[allow(dead_code)]
const SUPPORTED_CIPHER_SUITES: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
];

#[allow(unused_macros)]
macro_rules! impl_parse_cipher_suites {
    ($fn_name:ident, $provider_mod:path) => {
        fn $fn_name(names: &[String]) -> Option<Vec<rustls::SupportedCipherSuite>> {
            if names.is_empty() {
                return None;
            }
            use $provider_mod as cs;
            let suites: Vec<_> = names
                .iter()
                .filter_map(|name| match name.as_str() {
                    "TLS_AES_256_GCM_SHA384" => Some(cs::TLS13_AES_256_GCM_SHA384),
                    "TLS_AES_128_GCM_SHA256" => Some(cs::TLS13_AES_128_GCM_SHA256),
                    "TLS_CHACHA20_POLY1305_SHA256" => Some(cs::TLS13_CHACHA20_POLY1305_SHA256),
                    _ => None,
                })
                .collect();
            if suites.is_empty() {
                None
            } else {
                let applied: Vec<_> = suites.iter().map(|s| s.suite()).collect();
                tracing::info!("MESH_CIPHER_SUITES: configured cipher suites: {applied:?}");
                Some(suites)
            }
        }
    };
}

// The provider is built once per process, on first use. Every input (the crypto backend,
// MESH_CIPHER_SUITES, TLS12_ENABLED and PQC_ENABLED) is fixed for the life of the process, and
// provider() is called several times per new connection. Building one can be expensive: for
// example, `rustls_openssl::default_provider()` probes each default key exchange group by
// generating and discarding a real key pair (inside the FIPS provider when FIPS is enabled, since
// rustls-openssl 0.4.2).
static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(provider_with_suites(&MESH_CIPHER_SUITES)));

pub(super) fn provider() -> Arc<CryptoProvider> {
    PROVIDER.clone()
}

#[cfg(feature = "tls-boring")]
fn provider_with_suites(names: &[String]) -> CryptoProvider {
    // Due to 'fips-only' feature on the boring provider, this will use only AES_256_GCM_SHA384
    // and AES_128_GCM_SHA256
    if !names.is_empty() {
        tracing::warn!("MESH_CIPHER_SUITES ignored: BoringSSL FIPS uses fixed cipher suites");
    }
    boring_rustls_provider::provider()
}

#[cfg(feature = "tls-ring")]
impl_parse_cipher_suites!(parse_cipher_suites_ring, rustls::crypto::ring::cipher_suite);

#[cfg(feature = "tls-ring")]
fn provider_with_suites(names: &[String]) -> CryptoProvider {
    let cipher_suites = if let Some(suites) = parse_cipher_suites_ring(names) {
        suites
    } else {
        let mut suites = vec![
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ];
        if *TLS12_ENABLED {
            // Add TLS 1.2 FIPS-compatible cipher suites
            suites.extend([
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]);
        }
        suites
    };
    CryptoProvider {
        cipher_suites,
        ..rustls::crypto::ring::default_provider()
    }
}

#[cfg(feature = "tls-aws-lc")]
impl_parse_cipher_suites!(
    parse_cipher_suites_aws_lc,
    rustls::crypto::aws_lc_rs::cipher_suite
);

#[cfg(feature = "tls-aws-lc")]
fn provider_with_suites(names: &[String]) -> CryptoProvider {
    let cipher_suites = if let Some(suites) = parse_cipher_suites_aws_lc(names) {
        suites
    } else {
        let mut suites = vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ];
        if *TLS12_ENABLED {
            // Add TLS 1.2 FIPS-compatible cipher suites
            suites.extend([
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]);
        }
        suites
    };

    let mut provider = CryptoProvider {
        cipher_suites,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };

    if *PQC_ENABLED {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    }

    provider
}

#[cfg(feature = "tls-openssl")]
impl_parse_cipher_suites!(parse_cipher_suites_openssl, rustls_openssl::cipher_suite);

#[cfg(feature = "tls-openssl")]
fn provider_with_suites(names: &[String]) -> CryptoProvider {
    let cipher_suites = if let Some(suites) = parse_cipher_suites_openssl(names) {
        suites
    } else {
        let mut suites = vec![
            rustls_openssl::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls_openssl::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ];
        if *TLS12_ENABLED {
            // Add TLS 1.2 FIPS-compatible cipher suites
            suites.extend([
                rustls_openssl::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls_openssl::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls_openssl::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls_openssl::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]);
        }
        suites
    };

    let kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = if *PQC_ENABLED {
        #[cfg(ossl350)]
        {
            if openssl::version::number() >= 0x30500000 {
                vec![rustls_openssl::kx_group::X25519MLKEM768]
            } else {
                panic!("COMPLIANCE_POLICY=pqc requires OpenSSL >=3.5.0");
            }
        }
        #[cfg(not(ossl350))]
        {
            panic!("COMPLIANCE_POLICY=pqc requires compilation with OpenSSL >=3.5.0");
        }
    } else {
        vec![
            rustls_openssl::kx_group::SECP256R1,
            rustls_openssl::kx_group::SECP384R1,
        ]
    };

    CryptoProvider {
        cipher_suites,
        kx_groups,
        ..rustls_openssl::default_provider()
    }
}

/// Returns true if the given [`std::io::Error`] wraps a rustls
/// [`rustls::CertificateError::Revoked`] error, meaning the TLS peer's certificate (or a
/// certificate in its chain) was rejected because it appears in a loaded CRL.
pub fn io_error_is_cert_revoked(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|src| src.downcast_ref::<rustls::Error>())
        .is_some_and(|re| {
            matches!(
                re,
                rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
            )
        })
}

/// Returns true if the given [`TlsError`] represents a CRL certificate revocation rejection.
pub fn tls_error_is_cert_revoked(e: &TlsError) -> bool {
    match e {
        TlsError::Handshake(io_err) => io_error_is_cert_revoked(io_err),
        _ => false,
    }
}

#[derive(thiserror::Error, Debug)]
pub enum TlsError {
    #[error("tls handshake error: {0:?}")]
    Handshake(std::io::Error),
    #[error("signing error: {0}")]
    SigningError(#[from] identity::Error),
    #[error(
        "identity verification error: peer did not present the expected SAN ({}), got {}",
        display_list(.0),
        display_list(.1)
    )]
    SanError(Vec<Identity>, Vec<Identity>),
    #[error(
        "identity verification error: peer did not present the expected trustdomain ({}), got {}",
        .0,
        display_list(.1)
    )]
    SanTrustDomainError(String, Vec<Identity>),
    #[error(
        "identity verification error: peer did not present exactly one SPIFFE ID matching ({}), got {}",
        .0,
        display_list(.1)
    )]
    SpiffeIdError(String, Vec<String>),
    #[error("ssl error: {0}")]
    SslError(#[from] Error),
}

fn display_list<T: ToString>(i: &[T]) -> String {
    i.iter()
        .map(|id| id.to_string())
        .collect::<Vec<String>>()
        .join(",")
}

#[cfg(test)]
pub mod tests {
    use std::time::Duration;

    use crate::identity::Identity;
    use crate::tls::WorkloadCertificate;

    use crate::tls::mock::*;

    #[test]
    #[cfg(feature = "tls-boring")]
    fn is_fips_enabled() {
        assert!(boring::fips::enabled());
    }

    #[test]
    fn test_workload_cert() {
        // note that TEST_CERT contains more than one cert - this is how istiod serves it when
        // intermediary cert is used..
        let roots: Vec<String> = std::str::from_utf8(TEST_CERT)
            .unwrap()
            .split("-----END CERTIFICATE-----")
            .filter(|x| !x.trim().is_empty())
            .map(|x| format!("{}{}", x, "-----END CERTIFICATE-----"))
            .collect();
        let roots: Vec<&[u8]> = roots.iter().map(|x| x.as_bytes()).collect();
        let certs = WorkloadCertificate::new(TEST_PKEY, TEST_WORKLOAD_CERT, roots).unwrap();

        // 3 certs that should be here are the istiod cert, intermediary cert and the root cert.
        assert_eq!(certs.chain.len(), 2);
        assert_eq!(certs.roots.len(), 1);
        assert_eq!(
            certs.cert.names(),
            vec![
                "commonName/default.default.svc.cluster.local",
                "URI(spiffe://cluster.local/ns/default/sa/default)",
            ]
        );

        assert_eq!(
            certs.chain[0].names(),
            vec!["organizationName/istiod.cluster.local".to_string()]
        );

        assert_eq!(
            certs.chain[1].names(),
            vec!["organizationName/intermediary.cluster.local".to_string(),]
        );
    }

    #[test]
    fn cert_expiration() {
        let expiry_seconds = 1000;
        let id: TestIdentity = Identity::default().into();
        let zero_dur = Duration::from_secs(0);
        let certs_not_expired = generate_test_certs(
            &id,
            Duration::from_secs(0),
            Duration::from_secs(expiry_seconds),
        );
        assert!(!certs_not_expired.is_expired());
        let seconds_until_refresh = certs_not_expired.get_duration_until_refresh().as_secs();
        // Give a couple second window to avoid flakiness in the test.
        assert!(
            seconds_until_refresh <= expiry_seconds / 2
                && seconds_until_refresh >= expiry_seconds / 2 - 1
        );

        let certs_expired = generate_test_certs(&id, zero_dur, zero_dur);
        assert!(certs_expired.is_expired());
        assert_eq!(certs_expired.get_duration_until_refresh(), zero_dur);

        let future_certs = generate_test_certs(
            &id,
            Duration::from_secs(1000),
            Duration::from_secs(expiry_seconds),
        );
        assert!(!future_certs.is_expired());
        assert_eq!(future_certs.get_duration_until_refresh(), zero_dur);
    }

    #[test]
    #[cfg(feature = "tls-openssl")]
    fn test_openssl_provider_created_successfully() {
        // Test that provider can be created without panicking
        let provider = super::provider();
        assert!(
            !provider.kx_groups.is_empty(),
            "kx_groups should not be empty"
        );
    }

    #[test]
    fn test_provider_is_cached() {
        // provider() is on the per-connection path; it must not rebuild the CryptoProvider on
        // every call.
        let a = super::provider();
        let b = super::provider();
        assert!(
            std::sync::Arc::ptr_eq(&a, &b),
            "provider() should return the cached instance"
        );
    }

    #[test]
    #[cfg(feature = "tls-aws-lc")]
    fn test_aws_lc_provider_prefers_pqc() {
        let provider = super::provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    #[cfg(feature = "tls-openssl")]
    fn test_openssl_provider_kx_groups_valid() {
        // Provider must have valid key exchange groups regardless of PQC state
        let provider = super::provider();
        let expected_len = if *crate::PQC_ENABLED { 1 } else { 2 };
        assert_eq!(
            provider.kx_groups.len(),
            expected_len,
            "PQC={} should have {} kx groups",
            *crate::PQC_ENABLED,
            expected_len
        );
    }

    #[test]
    #[cfg(all(feature = "tls-openssl", not(ossl350)))]
    fn test_pqc_panic_expected_without_ossl350() {
        // Without ossl350 cfg, PQC cannot be enabled (would panic in provider())
        if *crate::PQC_ENABLED {
            panic!("PQC_ENABLED=true without ossl350 cfg - provider() will panic");
        }
    }

    fn suite_names(suites: &[rustls::SupportedCipherSuite]) -> Vec<rustls::CipherSuite> {
        suites.iter().map(|s| s.suite()).collect()
    }

    #[cfg(any(feature = "tls-aws-lc", feature = "tls-ring", feature = "tls-openssl"))]
    mod parse_cipher_suites_tests {
        use super::*;
        use rustls::CipherSuite;

        fn parse(names: &[String]) -> Option<Vec<rustls::SupportedCipherSuite>> {
            #[cfg(feature = "tls-aws-lc")]
            return crate::tls::lib::parse_cipher_suites_aws_lc(names);
            #[cfg(feature = "tls-ring")]
            return crate::tls::lib::parse_cipher_suites_ring(names);
            #[cfg(feature = "tls-openssl")]
            return crate::tls::lib::parse_cipher_suites_openssl(names);
        }

        #[test]
        fn empty_input_returns_none() {
            assert!(parse(&[]).is_none());
        }

        #[test]
        fn single_tls13_suite() {
            let result = parse(&["TLS_AES_256_GCM_SHA384".to_string()]).unwrap();
            assert_eq!(
                suite_names(&result),
                vec![CipherSuite::TLS13_AES_256_GCM_SHA384]
            );
        }

        #[test]
        fn tls12_suite_rejected_as_unknown() {
            assert!(parse(&["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string()]).is_none());
        }

        #[test]
        fn multiple_valid_suites() {
            let input = vec![
                "TLS_AES_256_GCM_SHA384".to_string(),
                "TLS_AES_128_GCM_SHA256".to_string(),
                "TLS_CHACHA20_POLY1305_SHA256".to_string(),
            ];
            let result = parse(&input).unwrap();
            assert_eq!(
                suite_names(&result),
                vec![
                    CipherSuite::TLS13_AES_256_GCM_SHA384,
                    CipherSuite::TLS13_AES_128_GCM_SHA256,
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                ]
            );
        }

        #[test]
        fn all_unknown_returns_none() {
            let input = vec!["BOGUS_CIPHER".to_string(), "ANOTHER_FAKE".to_string()];
            assert!(parse(&input).is_none());
        }

        #[test]
        fn mix_of_valid_and_unknown_keeps_valid() {
            let input = vec![
                "TLS_AES_128_GCM_SHA256".to_string(),
                "BOGUS_CIPHER".to_string(),
                "TLS_CHACHA20_POLY1305_SHA256".to_string(),
            ];
            let result = parse(&input).unwrap();
            assert_eq!(
                suite_names(&result),
                vec![
                    CipherSuite::TLS13_AES_128_GCM_SHA256,
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                ]
            );
        }

        #[test]
        fn all_three_supported_suites() {
            let input = vec![
                "TLS_AES_256_GCM_SHA384".to_string(),
                "TLS_AES_128_GCM_SHA256".to_string(),
                "TLS_CHACHA20_POLY1305_SHA256".to_string(),
            ];
            let result = parse(&input).unwrap();
            assert_eq!(result.len(), 3);
        }

        #[test]
        fn preserves_input_order() {
            let input = vec![
                "TLS_CHACHA20_POLY1305_SHA256".to_string(),
                "TLS_AES_256_GCM_SHA384".to_string(),
            ];
            let result = parse(&input).unwrap();
            assert_eq!(
                suite_names(&result),
                vec![
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                    CipherSuite::TLS13_AES_256_GCM_SHA384,
                ]
            );
        }
    }

    mod mesh_cipher_suites_env_parsing {
        use super::super::parse_cipher_suite_names;

        #[test]
        fn comma_separated() {
            assert_eq!(
                parse_cipher_suite_names("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256"),
                vec!["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
            );
        }

        #[test]
        fn whitespace_trimmed() {
            assert_eq!(
                parse_cipher_suite_names("  TLS_AES_256_GCM_SHA384 , TLS_AES_128_GCM_SHA256  "),
                vec!["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
            );
        }

        #[test]
        fn empty_entries_filtered() {
            assert_eq!(
                parse_cipher_suite_names("TLS_AES_256_GCM_SHA384,,, ,TLS_AES_128_GCM_SHA256"),
                vec!["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
            );
        }

        #[test]
        fn empty_string_produces_empty_vec() {
            assert!(parse_cipher_suite_names("").is_empty());
        }

        #[test]
        fn only_commas_produces_empty_vec() {
            assert!(parse_cipher_suite_names(",,,").is_empty());
        }

        #[test]
        fn unknown_suites_filtered() {
            assert_eq!(
                parse_cipher_suite_names("TLS_AES_256_GCM_SHA384,TLS_BOGUS,TLS_AES_128_GCM_SHA256"),
                vec!["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
            );
        }

        #[test]
        fn all_unknown_produces_empty_vec() {
            assert!(parse_cipher_suite_names("TLS_BOGUS,TLS_FAKE").is_empty());
        }
    }

    #[test]
    #[cfg(any(feature = "tls-aws-lc", feature = "tls-ring", feature = "tls-openssl"))]
    fn provider_applies_configured_suites() {
        let names = vec![
            "TLS_AES_256_GCM_SHA384".to_string(),
            "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        ];
        let provider = super::provider_with_suites(&names);
        assert_eq!(
            suite_names(&provider.cipher_suites),
            vec![
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
    }
}
