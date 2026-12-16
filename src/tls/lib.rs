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
use crate::identity::{self, Identity};
use crate::{MESH_CIPHER_SUITES, MESH_CIPHER_SUITES_VAR, TLS12_ENABLED, TLS12_ENABLED_VAR};

use std::fmt::Debug;
use std::sync::LazyLock;

use std::sync::Arc;

use rustls;
use rustls::CipherSuite;
use rustls::crypto::CryptoProvider;

use rustls::ClientConfig;
use rustls::ServerConfig;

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

#[cfg(feature = "tls-aws-lc")]
pub static CRYPTO_PROVIDER: &str = "tls-aws-lc";
#[cfg(feature = "tls-ring")]
pub static CRYPTO_PROVIDER: &str = "tls-ring";
#[cfg(feature = "tls-boring")]
pub static CRYPTO_PROVIDER: &str = "tls-boring";
#[cfg(feature = "tls-openssl")]
pub static CRYPTO_PROVIDER: &str = "tls-openssl";

/// TLS 1.3 cipher suites accepted in `MESH_CIPHER_SUITES`, by IANA name.
#[cfg(not(feature = "tls-boring"))]
const SUPPORTED_CIPHER_SUITES: &[(&str, CipherSuite)] = &[
    (
        "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_AES_256_GCM_SHA384,
    ),
    (
        "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_AES_128_GCM_SHA256,
    ),
    (
        "TLS_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ),
];

/// BoringSSL FIPS does not offer ChaCha20.
#[cfg(feature = "tls-boring")]
const SUPPORTED_CIPHER_SUITES: &[(&str, CipherSuite)] = &[
    (
        "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_AES_256_GCM_SHA384,
    ),
    (
        "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_AES_128_GCM_SHA256,
    ),
];

#[cfg(not(feature = "tls-boring"))]
const DEFAULT_TLS13_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_AES_128_GCM_SHA256,
];

// Add TLS 1.2 FIPS-compatible cipher suites
#[cfg(not(feature = "tls-boring"))]
const DEFAULT_TLS12_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
];

fn supported_names() -> String {
    SUPPORTED_CIPHER_SUITES
        .iter()
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

/// An empty value requests nothing, which leaves the defaults in place.
pub(crate) fn parse_cipher_suites(val: &str) -> Result<Vec<CipherSuite>, String> {
    let mut suites: Vec<CipherSuite> = Vec::new();
    for name in val.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let (_, id) = SUPPORTED_CIPHER_SUITES
            .iter()
            .find(|(n, _)| *n == name)
            .ok_or_else(|| {
                format!(
                    "{MESH_CIPHER_SUITES_VAR}: unknown cipher suite {name:?}. Expected names: {}",
                    supported_names()
                )
            })?;
        if !suites.contains(id) {
            suites.push(*id);
        }
    }
    Ok(suites)
}

// boring's `default_suites` takes the provider's list as-is, leaving only tests calling this.
#[cfg_attr(feature = "tls-boring", allow(dead_code))]
fn find_suites_offered_by_provider(
    ids: &[CipherSuite],
    available: &[rustls::SupportedCipherSuite],
) -> Vec<rustls::SupportedCipherSuite> {
    ids.iter()
        .filter_map(|id| available.iter().find(|s| s.suite() == *id).copied())
        .collect()
}

fn select_cipher_suites(
    requested: &[CipherSuite],
    available: &[rustls::SupportedCipherSuite],
    tls12_enabled: bool,
) -> Result<Vec<rustls::SupportedCipherSuite>, String> {
    if requested.is_empty() {
        return Ok(default_suites(available, tls12_enabled));
    }
    let mut suites = Vec::with_capacity(requested.len());
    for id in requested {
        let found = available.iter().find(|s| s.suite() == *id).ok_or_else(|| {
            format!(
                "{MESH_CIPHER_SUITES_VAR}: cipher suite {} is not offered by the \
                 {CRYPTO_PROVIDER} crypto provider",
                suite_name(*id)
            )
        })?;
        suites.push(*found);
    }
    let names: Vec<_> = suites.iter().map(|s| suite_name(s.suite())).collect();
    tracing::info!(
        "{MESH_CIPHER_SUITES_VAR}: applied cipher suites: {}",
        names.join(", ")
    );
    Ok(suites)
}

#[cfg(not(feature = "tls-boring"))]
fn default_suites(
    available: &[rustls::SupportedCipherSuite],
    tls12_enabled: bool,
) -> Vec<rustls::SupportedCipherSuite> {
    let mut ids = DEFAULT_TLS13_SUITES.to_vec();
    if tls12_enabled {
        ids.extend_from_slice(DEFAULT_TLS12_SUITES);
    }
    find_suites_offered_by_provider(&ids, available)
}

#[cfg(feature = "tls-boring")]
fn default_suites(
    available: &[rustls::SupportedCipherSuite],
    tls12_enabled: bool,
) -> Vec<rustls::SupportedCipherSuite> {
    let mut suites = available.to_vec();
    if !tls12_enabled {
        suites.retain(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)));
    }
    suites
}

// Ztunnel use `rustls` with pluggable crypto modules.
// All crypto MUST be done via the below providers.
//
// One exception is CSR generation which doesn't currently have a plugin mechanism (https://github.com/rustls/rcgen/issues/228);
// In that case, and any future ones, it is critical to guard the code with appropriate `cfg` guards.

#[cfg(feature = "tls-boring")]
fn provider_with_suites(
    requested: &[CipherSuite],
    tls12_enabled: bool,
) -> Result<CryptoProvider, String> {
    // Due to 'fips-only' feature on the boring provider, this will use only AES_256_GCM_SHA384
    // and AES_128_GCM_SHA256
    let base = boring_rustls_provider::provider();
    // Only suites from the FIPS provider's own list can be selected (never added), and the
    // rest of the provider (kx groups, signature algorithms) is the FIPS default.
    Ok(boring_rustls_provider::provider_with_ciphers(
        select_cipher_suites(requested, &base.cipher_suites, tls12_enabled)?,
    ))
}

#[cfg(feature = "tls-ring")]
fn provider_with_suites(
    requested: &[CipherSuite],
    tls12_enabled: bool,
) -> Result<CryptoProvider, String> {
    let base = rustls::crypto::ring::default_provider();
    Ok(CryptoProvider {
        cipher_suites: select_cipher_suites(requested, &base.cipher_suites, tls12_enabled)?,
        ..base
    })
}

#[cfg(feature = "tls-aws-lc")]
fn provider_with_suites(
    requested: &[CipherSuite],
    tls12_enabled: bool,
) -> Result<CryptoProvider, String> {
    let base = rustls::crypto::aws_lc_rs::default_provider();
    let mut provider = CryptoProvider {
        cipher_suites: select_cipher_suites(requested, &base.cipher_suites, tls12_enabled)?,
        ..base
    };

    if *PQC_ENABLED {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    }

    Ok(provider)
}

#[cfg(feature = "tls-openssl")]
fn provider_with_suites(
    requested: &[CipherSuite],
    tls12_enabled: bool,
) -> Result<CryptoProvider, String> {
    let base = rustls_openssl::default_provider();

    let kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = if *PQC_ENABLED {
        // To use PQC with OpenSSL provider the binary needs to be
        // both compiled and used with OpenSSL >= 3.5.0.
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

    Ok(CryptoProvider {
        cipher_suites: select_cipher_suites(requested, &base.cipher_suites, tls12_enabled)?,
        kx_groups,
        ..base
    })
}

#[derive(Debug)]
struct TlsSettings {
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    provider: Arc<CryptoProvider>,
    cipher_suite_names: Vec<String>,
}

/// Resolves the TLS versions and the crypto provider together; the provider holds only
/// suites for the enabled versions.
fn configure_tls(requested: &[CipherSuite], tls12_enabled: bool) -> Result<TlsSettings, String> {
    // Only TLS 1.3 suites can be named, so honouring both is impossible; erroring beats
    // leaving the operator believing TLS 1.2 is still accepted.
    if !requested.is_empty() && tls12_enabled {
        return Err(format!(
            "{TLS12_ENABLED_VAR}=true cannot be combined with {MESH_CIPHER_SUITES_VAR}: \
             only TLS 1.3 cipher suites can be configured"
        ));
    }
    let versions = if tls12_enabled {
        TLS_VERSIONS_12_AND_13
    } else {
        TLS_VERSIONS_13_ONLY
    };
    let provider = provider_with_suites(requested, tls12_enabled)?;
    let cipher_suite_names = provider
        .cipher_suites
        .iter()
        .map(|s| suite_name(s.suite()))
        .collect();
    Ok(TlsSettings {
        versions,
        provider: Arc::new(provider),
        cipher_suite_names,
    })
}

// Built once per process, on first use: all inputs (the crypto backend, MESH_CIPHER_SUITES,
// TLS12_ENABLED and PQC_ENABLED) are read from env at startup and never change, while
// provider() is called several times per new connection. Building one can be expensive: for
// example, `rustls_openssl::default_provider()` probes each default key exchange group by
// generating and discarding a real key pair (inside the FIPS provider when FIPS is enabled,
// since rustls-openssl 0.4.2).
static TLS_SETTINGS: LazyLock<Result<TlsSettings, String>> = LazyLock::new(|| {
    let requested = MESH_CIPHER_SUITES.as_ref().map_err(Clone::clone)?;
    configure_tls(requested, *TLS12_ENABLED)
});

/// Called once from `construct_config`; the accessors below rely on it having been checked.
pub fn validate() -> Result<(), String> {
    TLS_SETTINGS.as_ref().map(|_| ()).map_err(Clone::clone)
}

fn settings() -> &'static TlsSettings {
    TLS_SETTINGS
        .as_ref()
        .expect("TLS settings are validated by construct_config at startup")
}

pub fn tls_versions() -> &'static [&'static rustls::SupportedProtocolVersion] {
    settings().versions
}

pub(super) fn provider() -> Arc<CryptoProvider> {
    settings().provider.clone()
}

/// Cipher suites in effect, by IANA name.
pub fn cipher_suites() -> &'static [String] {
    &settings().cipher_suite_names
}

/// rustls prefixes TLS 1.3 suite names with `TLS13_`; IANA names use `TLS_`.
fn suite_name(suite: CipherSuite) -> String {
    SUPPORTED_CIPHER_SUITES
        .iter()
        .find(|(_, id)| *id == suite)
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| format!("{suite:?}"))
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
    use std::sync::Arc;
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

    use super::{
        CRYPTO_PROVIDER, MESH_CIPHER_SUITES, MESH_CIPHER_SUITES_VAR, SUPPORTED_CIPHER_SUITES,
        TLS12_ENABLED_VAR, configure_tls, find_suites_offered_by_provider, parse_cipher_suites,
        provider, provider_with_suites, select_cipher_suites, suite_name,
    };
    #[cfg(not(feature = "tls-boring"))]
    use super::{DEFAULT_TLS12_SUITES, DEFAULT_TLS13_SUITES};
    use rustls::{CipherSuite, SupportedCipherSuite};

    const AES256: CipherSuite = CipherSuite::TLS13_AES_256_GCM_SHA384;
    const AES128: CipherSuite = CipherSuite::TLS13_AES_128_GCM_SHA256;
    const CHACHA20: CipherSuite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

    fn available() -> Vec<SupportedCipherSuite> {
        #[cfg(feature = "tls-aws-lc")]
        let base = rustls::crypto::aws_lc_rs::default_provider();
        #[cfg(feature = "tls-ring")]
        let base = rustls::crypto::ring::default_provider();
        #[cfg(feature = "tls-openssl")]
        let base = rustls_openssl::default_provider();
        #[cfg(feature = "tls-boring")]
        let base = boring_rustls_provider::provider();
        base.cipher_suites
    }

    fn ids(suites: &[SupportedCipherSuite]) -> Vec<CipherSuite> {
        suites.iter().map(|s| s.suite()).collect()
    }

    fn selected(
        requested: &[CipherSuite],
        available: &[SupportedCipherSuite],
        tls12_enabled: bool,
    ) -> Vec<CipherSuite> {
        ids(&select_cipher_suites(requested, available, tls12_enabled).unwrap())
    }

    fn suites_of(requested: &[CipherSuite], tls12_enabled: bool) -> Vec<CipherSuite> {
        ids(&provider_with_suites(requested, tls12_enabled)
            .unwrap()
            .cipher_suites)
    }

    // What the env var of this test run requests, as `TLS_SETTINGS` sees it.
    fn env_requested() -> Vec<CipherSuite> {
        MESH_CIPHER_SUITES
            .clone()
            .expect("test run has a valid MESH_CIPHER_SUITES")
    }

    fn parsed(val: &str) -> Vec<CipherSuite> {
        parse_cipher_suites(val).unwrap()
    }

    fn parse_error(val: &str) -> String {
        parse_cipher_suites(val).unwrap_err()
    }

    #[cfg(feature = "tls-boring")]
    fn fips_default() -> rustls::crypto::CryptoProvider {
        boring_rustls_provider::provider()
    }

    #[test]
    fn comma_separated() {
        assert_eq!(
            parsed("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256"),
            vec![AES256, AES128]
        );
    }

    #[test]
    fn whitespace_trimmed() {
        assert_eq!(
            parsed("  TLS_AES_256_GCM_SHA384 , TLS_AES_128_GCM_SHA256  "),
            vec![AES256, AES128]
        );
    }

    #[test]
    fn empty_entries_filtered() {
        assert_eq!(
            parsed("TLS_AES_256_GCM_SHA384,,, ,TLS_AES_128_GCM_SHA256"),
            vec![AES256, AES128]
        );
    }

    #[test]
    fn empty_string_produces_empty_vec() {
        assert!(parsed("").is_empty());
    }

    #[test]
    fn only_commas_produces_empty_vec() {
        assert!(parsed(",,,").is_empty());
    }

    #[test]
    fn unknown_suite_is_an_error() {
        let err = parse_error("TLS_AES_256_GCM_SHA384,TLS_BOGUS,TLS_AES_128_GCM_SHA256");
        assert!(err.contains("TLS_BOGUS"), "{err}");
        // The message tells the operator what to write instead.
        assert!(err.contains("TLS_AES_256_GCM_SHA384"), "{err}");
    }

    #[test]
    fn all_unknown_is_an_error() {
        assert!(parse_error("TLS_BOGUS,TLS_FAKE").contains("TLS_BOGUS"));
    }

    #[test]
    fn tls12_suite_rejected() {
        assert!(
            parse_error("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
                .contains("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
        );
    }

    #[cfg(not(feature = "tls-boring"))]
    #[test]
    fn chacha20_accepted() {
        assert_eq!(
            parsed("TLS_CHACHA20_POLY1305_SHA256,TLS_AES_128_GCM_SHA256"),
            vec![CHACHA20, AES128]
        );
    }

    #[cfg(feature = "tls-boring")]
    #[test]
    fn chacha20_rejected_with_boring() {
        assert!(
            !SUPPORTED_CIPHER_SUITES
                .iter()
                .any(|(_, id)| *id == CHACHA20)
        );
        assert!(
            parse_error("TLS_CHACHA20_POLY1305_SHA256,TLS_AES_128_GCM_SHA256")
                .contains("TLS_CHACHA20_POLY1305_SHA256")
        );
    }

    #[test]
    fn names_are_case_sensitive() {
        assert!(parse_error("tls_aes_256_gcm_sha384").contains("tls_aes_256_gcm_sha384"));
    }

    #[test]
    fn duplicates_removed() {
        assert_eq!(
            parsed("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384"),
            vec![AES256, AES128]
        );
    }

    #[test]
    fn every_supported_suite_is_offered_by_provider() {
        for (name, id) in SUPPORTED_CIPHER_SUITES {
            assert_eq!(
                ids(&find_suites_offered_by_provider(&[*id], &available())),
                vec![*id],
                "'{name}' passes env validation but provider lacks it"
            );
        }
    }

    #[test]
    fn find_suites_offered_by_provider_keeps_order_and_skips_missing() {
        let only_aes256 = find_suites_offered_by_provider(&[AES256], &available());
        assert_eq!(
            ids(&find_suites_offered_by_provider(
                &[AES128, AES256],
                &available()
            )),
            vec![AES128, AES256]
        );
        assert_eq!(
            ids(&find_suites_offered_by_provider(
                &[AES128, AES256],
                &only_aes256
            )),
            vec![AES256]
        );
    }

    #[cfg(not(feature = "tls-boring"))]
    #[test]
    fn every_default_suite_is_offered_by_provider() {
        for id in DEFAULT_TLS13_SUITES.iter().chain(DEFAULT_TLS12_SUITES) {
            assert_eq!(
                ids(&find_suites_offered_by_provider(&[*id], &available())),
                vec![*id],
                "default suite {id:?} missing from provider"
            );
        }
    }

    #[test]
    fn preserves_configured_order() {
        assert_eq!(
            selected(&[AES128, AES256], &available(), false),
            vec![AES128, AES256]
        );
    }

    // Written out on purpose: the default suites must not change.
    #[cfg(not(feature = "tls-boring"))]
    #[test]
    fn default_suites_unchanged() {
        assert_eq!(selected(&[], &available(), false), vec![AES256, AES128]);
        assert_eq!(
            selected(&[], &available(), true),
            vec![
                AES256,
                AES128,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]
        );
    }

    #[cfg(not(feature = "tls-boring"))]
    #[test]
    fn suite_missing_from_provider_is_an_error() {
        let without_aes128: Vec<_> = available()
            .into_iter()
            .filter(|s| s.suite() != AES128)
            .collect();
        for tls12_enabled in [false, true] {
            let err = select_cipher_suites(&[AES256, AES128], &without_aes128, tls12_enabled)
                .unwrap_err();
            assert!(err.contains("TLS_AES_128_GCM_SHA256"), "{err}");
            assert!(!err.contains("TLS_AES_256_GCM_SHA384"), "{err}");
        }
    }

    #[cfg(not(feature = "tls-boring"))]
    #[test]
    fn chacha20_offered_only_when_configured() {
        assert_eq!(selected(&[CHACHA20], &available(), false), vec![CHACHA20]);
        assert!(!selected(&[], &available(), false).contains(&CHACHA20));
    }

    #[test]
    fn tls_versions_selection() {
        use rustls::version::{TLS12, TLS13};
        let v = |suites, tls12| -> Vec<_> {
            configure_tls(suites, tls12)
                .unwrap()
                .versions
                .iter()
                .map(|v| v.version)
                .collect()
        };
        assert_eq!(v(&[], false), vec![TLS13.version]);
        // Nothing requested means "unset", so it does not conflict with TLS 1.2.
        assert_eq!(v(&[], true), vec![TLS13.version, TLS12.version]);
        assert_eq!(v(&[AES128], false), vec![TLS13.version]);
    }

    #[test]
    fn tls12_with_cipher_suites_is_an_error() {
        let err = configure_tls(&[AES128], true).unwrap_err();
        assert!(
            err.contains(TLS12_ENABLED_VAR) && err.contains(MESH_CIPHER_SUITES_VAR),
            "{err}"
        );
    }

    #[test]
    fn suite_names_are_iana_names() {
        assert_eq!(suite_name(AES256), "TLS_AES_256_GCM_SHA384");
        assert_eq!(suite_name(AES128), "TLS_AES_128_GCM_SHA256");
        assert_eq!(
            suite_name(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        );
        #[cfg(not(feature = "tls-boring"))]
        assert_eq!(suite_name(CHACHA20), "TLS_CHACHA20_POLY1305_SHA256");
    }

    #[test]
    fn provider_applies_configured_suites() {
        assert_eq!(suites_of(&[AES128, AES256], false), vec![AES128, AES256]);
        assert_eq!(suites_of(&[AES256], false), vec![AES256]);
        #[cfg(not(feature = "tls-boring"))]
        assert_eq!(
            suites_of(&[CHACHA20, AES256], false),
            vec![CHACHA20, AES256]
        );
    }

    #[test]
    fn provider_uses_mesh_cipher_suites() {
        let requested = env_requested();
        let expected = if requested.is_empty() {
            suites_of(&[], *crate::TLS12_ENABLED)
        } else {
            requested
        };
        assert_eq!(ids(&provider().cipher_suites), expected);
    }

    #[test]
    fn config_reports_effective_tls_settings() {
        let cfg = crate::config::construct_config(Default::default()).unwrap();
        let tls = cfg.mesh_tls;
        assert!(std::sync::Arc::ptr_eq(&provider(), &provider()));
        let tls12_enabled = *crate::TLS12_ENABLED && env_requested().is_empty();
        // IANA names, derived independently of `suite_name`.
        let in_effect: Vec<String> = provider()
            .cipher_suites
            .iter()
            .map(|s| format!("{:?}", s.suite()).replace("TLS13_", "TLS_"))
            .collect();
        assert!(!in_effect.is_empty());
        assert_eq!(tls.cipher_suites, in_effect);
        assert_eq!(tls.tls12_enabled, tls12_enabled);
        assert_eq!(tls.crypto_provider, CRYPTO_PROVIDER);
    }

    #[test]
    fn provider_holds_only_enabled_versions() {
        // TLS 1.2 and named suites cannot be combined, so the enabled combinations are these.
        for (requested, tls12_enabled) in
            [(&[][..], false), (&[][..], true), (&[AES128][..], false)]
        {
            let settings = configure_tls(requested, tls12_enabled).unwrap();
            assert!(!settings.provider.cipher_suites.is_empty());
            for suite in &settings.provider.cipher_suites {
                assert!(
                    settings.versions.contains(&suite.version()),
                    "{:?} held but its TLS version is disabled",
                    suite.suite()
                );
            }
        }
    }

    #[cfg(feature = "tls-boring")]
    #[test]
    fn applied_suites_come_from_fips_provider() {
        let fips = fips_default().cipher_suites;
        for configured in [
            vec![AES256],
            vec![AES128],
            vec![AES256, AES128],
            vec![AES128, AES256],
        ] {
            let provider = provider_with_suites(&configured, false).unwrap();
            assert_eq!(ids(&provider.cipher_suites), configured);
            for suite in &provider.cipher_suites {
                assert!(fips.contains(suite), "{:?} not in FIPS list", suite.suite());
            }
        }
    }

    #[cfg(feature = "tls-boring")]
    #[test]
    fn unset_is_fips_default() {
        assert_eq!(suites_of(&[], true), ids(&fips_default().cipher_suites));
        assert_eq!(suites_of(&[], false), vec![AES256, AES128]);
    }

    #[cfg(feature = "tls-boring")]
    #[test]
    fn suite_outside_fips_list_is_an_error() {
        // Bypasses the parser: suites outside the FIPS list must never be applied.
        for tls12_enabled in [false, true] {
            let err = provider_with_suites(&[CHACHA20], tls12_enabled).unwrap_err();
            assert!(err.contains("TLS13_CHACHA20_POLY1305_SHA256"), "{err}");
        }
    }

    #[cfg(feature = "tls-boring")]
    #[test]
    fn only_cipher_suites_differ_from_fips_default() {
        use rustls::crypto::CryptoProvider;
        let custom = provider_with_suites(&[AES256], false).unwrap();
        let fips = fips_default();
        let kx = |p: &CryptoProvider| -> Vec<_> { p.kx_groups.iter().map(|g| g.name()).collect() };
        assert_eq!(kx(&custom), kx(&fips));
        assert_eq!(
            custom.signature_verification_algorithms.supported_schemes(),
            fips.signature_verification_algorithms.supported_schemes()
        );
    }

    // ---- handshake tests ----
    //
    // Everything above asserts on `CryptoProvider::cipher_suites`. These run a real TLS 1.3
    // handshake over loopback and check the three client-visible behaviours the README promises:
    // configured suites replace the defaults, the client's order decides, and peers with no suite
    // in common cannot connect. Only AES-128 and AES-256 are used, so these run on every backend
    // including boring's FIPS list.

    /// Accepts any server certificate: these tests exercise suite negotiation, not identity, and
    /// the mock certs carry SPIFFE URI SANs rather than a name a default verifier would match.
    #[derive(Debug)]
    struct AnyServerCert(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for AnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Handshakes over loopback with `client_suites` offered by the client and `server_suites` by
    /// the server, returning the suite that was negotiated.
    async fn negotiate(
        client_suites: &[CipherSuite],
        server_suites: &[CipherSuite],
    ) -> Result<CipherSuite, String> {
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let tls13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        let cert = generate_test_certs(
            &TestIdentity::Identity("spiffe://td/ns/n/sa/a".parse::<Identity>().unwrap()),
            Duration::ZERO,
            Duration::from_secs(3600),
        );

        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            provider_with_suites(server_suites, false).unwrap(),
        ))
        .with_protocol_versions(tls13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            cert.cert_and_intermediates_der(),
            cert.private_key.clone_key(),
        )
        .unwrap();

        let client_provider = Arc::new(provider_with_suites(client_suites, false).unwrap());
        let client_config = rustls::ClientConfig::builder_with_provider(client_provider.clone())
            .with_protocol_versions(tls13)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServerCert(client_provider)))
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(Arc::new(server_config))
                .accept(stream)
                .await
                .map_err(|e| e.to_string())
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let client = TlsConnector::from(Arc::new(client_config))
            .connect(name, stream)
            .await
            .map_err(|e| e.to_string())?;
        // Surface a server-side rejection too, rather than losing it with the task.
        accept.await.unwrap()?;

        Ok(client
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .expect("a completed handshake has a negotiated suite")
            .suite())
    }

    #[tokio::test]
    async fn handshake_uses_the_configured_suite() {
        assert_eq!(negotiate(&[AES128], &[AES128]).await.unwrap(), AES128);
        assert_eq!(negotiate(&[AES256], &[AES256]).await.unwrap(), AES256);
    }

    #[tokio::test]
    async fn handshake_follows_client_preference() {
        // Same server list both times, opposite client order: whichever the client puts first is
        // what gets negotiated, which is what the README promises.
        assert_eq!(
            negotiate(&[AES128, AES256], &[AES256, AES128])
                .await
                .unwrap(),
            AES128
        );
        assert_eq!(
            negotiate(&[AES256, AES128], &[AES256, AES128])
                .await
                .unwrap(),
            AES256
        );
    }

    #[tokio::test]
    async fn handshake_fails_without_a_common_suite() {
        let err = negotiate(&[AES256], &[AES128]).await.unwrap_err();
        assert!(
            err.to_lowercase().contains("handshake"),
            "expected a handshake failure, got: {err}"
        );
    }
}
