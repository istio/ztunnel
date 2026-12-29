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

use crate::identity::Identity;
use crate::tls::{Error, IdentityVerifier, OutboundConnector, ServerIdentityMatch};
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use itertools::Itertools;
use std::{cmp, iter};

use rustls::client::Resumption;
use rustls::pki_types::pem::{PemObject, SectionKind};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, CommonState, RootCertStore, ServerConfig};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

use crate::tls;
use x509_parser::certificate::X509Certificate;
use x509_parser::error::X509Result;

#[derive(Clone, Debug)]
pub struct Certificate {
    pub expiry: Expiration,
    pub der: CertificateDer<'static>,
}

#[derive(Clone, Debug)]
pub struct Expiration {
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

#[derive(Debug)]
pub struct WorkloadCertificate {
    /// cert is the leaf certificate
    pub cert: Certificate,
    /// chain is the entire trust chain, excluding the leaf and root
    pub chain: Vec<Certificate>,
    pub private_key: PrivateKeyDer<'static>,

    /// precomputed roots. This is used for verification
    root_store: Arc<RootCertStore>,
    /// original roots, used for debugging
    pub roots: Vec<Certificate>,
}

pub fn certificate_from_connection(conn: &CommonState) -> X509Result<'_, X509Certificate<'_>> {
    use x509_parser::prelude::*;
    conn.peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or(X509Error::InvalidCertificate.into())
        .and_then(|cert| {
            X509Certificate::from_der(cert).inspect_err(|e| warn!("invalid certificate: {e}"))
        })
}

pub fn identity(result: &X509Result<X509Certificate>) -> Option<Identity> {
    result
        .as_ref()
        .map_or(None, |(_, cert)| match identities(cert) {
            Ok(ids) => ids.into_iter().next(),
            Err(e) => {
                warn!("failed to extract identity: {}", e);
                None
            }
        })
}

pub fn identities(cert: &X509Certificate) -> Result<Vec<Identity>, Error> {
    let Some(uri) = uri_san(cert)? else {
        return Ok(Vec::default());
    };
    let id = Identity::from_str(uri).map_err(|err| {
        Error::CertificateParseError(format!("SAN {uri} could not be parsed: {err}"))
    })?;
    Ok(vec![id])
}

/// Returns the URI SAN of `cert`, or `None` if `cert` has no SAN extension.
pub fn uri_san<'a>(cert: &X509Certificate<'a>) -> Result<Option<&'a str>, Error> {
    use x509_parser::prelude::*;
    let names = cert
        .subject_alternative_name()?
        .map(|x| &x.value.general_names);

    let Some(names) = names else {
        return Ok(None);
    };

    // A SPIFFE certificate carries exactly one URI SAN. We must reject anything else before taking
    // an identity from it. A name encoded with another class or as constructed is not a clean URI:
    // x509-parser fails to parse the whole SAN extension for 0x46, and it reads 0xa6 as a second
    // URI. An issuer that copies the requested SAN verbatim would then present a certificate
    // carrying an identity that was never authorized. Refusing any SAN that is not a single, cleanly
    // decoded URI keeps our view consistent with the issuer's authorization.
    let mut uris = Vec::new();
    for n in names {
        match n {
            GeneralName::URI(uri) => uris.push(*uri),
            GeneralName::Invalid(tag, _) => {
                return Err(Error::CertificateParseError(format!(
                    "SAN contains a malformed general name (tag {})",
                    tag.0
                )));
            }
            _ => {}
        }
    }
    if uris.len() != 1 {
        return Err(Error::CertificateParseError(format!(
            "certificate must contain exactly one URI SAN, found {}",
            uris.len()
        )));
    }
    Ok(Some(uris[0]))
}

impl Certificate {
    // TODO: I would love to parse this once, but ran into lifetime issues.
    fn parsed(&self) -> X509Certificate<'_> {
        x509_parser::parse_x509_certificate(&self.der)
            .expect("certificate was already parsed successfully before")
            .1
    }

    pub fn as_pem(&self) -> String {
        der_to_pem(&self.der, CERTIFICATE)
    }

    pub fn identity(&self) -> Option<Identity> {
        // Route through identities(), which enforces that the certificate carries exactly one,
        // cleanly decoded URI SAN, so a smuggled second identity cannot be returned here.
        identities(&self.parsed())
            .ok()
            .and_then(|ids| ids.into_iter().next())
    }

    #[cfg(test)]
    pub fn names(&self) -> Vec<String> {
        let reg = oid_registry::OidRegistry::default().with_x509();

        self.parsed()
            .subject
            .iter()
            .flat_map(|dn| {
                dn.iter().map(|x| {
                    reg.get(x.attr_type()).unwrap().sn().to_string() + "/" + x.as_str().unwrap()
                })
            })
            .chain(
                self.parsed()
                    .subject_alternative_name()
                    .ok()
                    .flatten()
                    .iter()
                    .flat_map(|ext| ext.value.general_names.iter().map(|n| n.to_string())),
            )
            .collect()
    }

    pub fn serial(&self) -> String {
        self.parsed().serial.to_string()
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn serial_bytes(&self) -> Vec<u8> {
        self.parsed().tbs_certificate.raw_serial().to_vec()
    }

    pub fn expiration(&self) -> Expiration {
        self.expiry.clone()
    }
}

fn expiration(cert: X509Certificate) -> Expiration {
    Expiration {
        not_before: UNIX_EPOCH
            + Duration::from_secs(
                cert.validity
                    .not_before
                    .timestamp()
                    .try_into()
                    .unwrap_or_default(),
            ),
        not_after: UNIX_EPOCH
            + Duration::from_secs(
                cert.validity
                    .not_after
                    .timestamp()
                    .try_into()
                    .unwrap_or_default(),
            ),
    }
}

pub fn parse_cert(cert: &[u8]) -> Result<Certificate, Error> {
    let der = CertificateDer::from_pem_slice(cert)
        .map_err(|e| Error::CertificateParseError(format!("no certificate: {e}")))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der)?;
    let expiry = expiration(parsed);
    Ok(Certificate { der, expiry })
}

fn parse_cert_multi(cert: &[u8]) -> Result<Vec<Certificate>, Error> {
    // Iterate over all recognised sections (not just certificates) so that unexpected content,
    // such as a private key in a root bundle, is rejected rather than silently skipped.
    <(SectionKind, Vec<u8>)>::pem_slice_iter(cert)
        .map(|p| {
            let (kind, der) =
                p.map_err(|e| Error::CertificateParseError(format!("invalid certificate: {e}")))?;
            if kind != SectionKind::Certificate {
                return Err(Error::CertificateParseError(format!(
                    "unexpected PEM section in certificate bundle: {kind:?}"
                )));
            }
            let der = CertificateDer::from(der);
            let (_, parsed) = x509_parser::parse_x509_certificate(&der)?;
            let expiry = expiration(parsed);
            Ok(Certificate { der, expiry })
        })
        .collect()
}

/// Parse concatenated DER certificates; each certificate's own length header delimits it.
fn parse_cert_multi_der(mut der: &[u8]) -> Result<Vec<Certificate>, Error> {
    let mut certs = Vec::new();
    while !der.is_empty() {
        let (rest, parsed) = x509_parser::parse_x509_certificate(der)?;
        certs.push(Certificate {
            der: CertificateDer::from(parsed.as_raw().to_vec()),
            expiry: expiration(parsed),
        });
        der = rest;
    }
    Ok(certs)
}

fn parse_key(key: &[u8]) -> Result<PrivateKeyDer<'static>, Error> {
    PrivatePkcs8KeyDer::from_pem_slice(key)
        .map(PrivateKeyDer::Pkcs8)
        .map_err(|e| Error::CertificateParseError(format!("no PKCS#8 private key: {e}")))
}

impl WorkloadCertificate {
    pub fn new(key: &[u8], cert: &[u8], chain: Vec<&[u8]>) -> Result<WorkloadCertificate, Error> {
        let cert = parse_cert(cert)?;

        // The Istio API does something pretty unhelpful, by providing a single chain of certs.
        // The last one is the root. However, there may be multiple roots concatenated in that last cert,
        // so we will need to split them.
        let Some(raw_root) = chain.last() else {
            return Err(Error::InvalidRootCert(
                "no root certificate present".to_string(),
            ));
        };
        let roots = parse_cert_multi(raw_root)?;
        let chain = chain[..cmp::max(0, chain.len() - 1)]
            .iter()
            .copied()
            .map(parse_cert)
            .collect::<Result<Vec<_>, _>>()?;
        let key: PrivateKeyDer = parse_key(key)?;

        let mut roots_store = RootCertStore::empty();
        let (_valid, invalid) = roots_store
            .add_parsable_certificates(roots.iter().map(|c| CertificateDer::from(c.der.as_ref())));
        if invalid > 0 {
            tracing::warn!("warning: found {invalid} invalid root certs");
        }
        Ok(WorkloadCertificate {
            cert,
            chain,
            private_key: key,
            roots,
            root_store: Arc::new(roots_store),
        })
    }

    /// Build a certificate from the three DER fields of a SPIFFE `X509SVID`, as the Workload
    /// and Broker APIs deliver them: a PKCS#8 private key, a chain with the leaf first and any
    /// intermediates after it, and a trust bundle that may hold several roots. A chain
    /// certificate that is also in the bundle is dropped, as `chain` excludes the roots.
    pub fn from_der(key: &[u8], chain: &[u8], bundle: &[u8]) -> Result<WorkloadCertificate, Error> {
        let mut chain = parse_cert_multi_der(chain)?.into_iter();
        let cert = chain
            .next()
            .ok_or_else(|| Error::CertificateParseError("no certificate".to_string()))?;

        // Run the key check that rustls runs when it builds a TLS config, so that a bad key
        // fails here and not on each new connection.
        let private_key = PrivateKeyDer::Pkcs8(key.to_vec().into());
        rustls::sign::CertifiedKey::from_der(
            vec![cert.der.clone()],
            private_key.clone_key(),
            &crate::tls::lib::provider(),
        )?;

        let roots = parse_cert_multi_der(bundle)?;
        if roots.is_empty() {
            return Err(Error::InvalidRootCert(
                "no root certificate present".to_string(),
            ));
        }

        let mut roots_store = RootCertStore::empty();
        let (valid, invalid) =
            roots_store.add_parsable_certificates(roots.iter().map(|c| c.der.clone()));
        if invalid > 0 {
            tracing::warn!("warning: found {invalid} invalid root certs");
        }
        if valid == 0 {
            return Err(Error::InvalidRootCert(
                "no valid root certificate present".to_string(),
            ));
        }
        Ok(WorkloadCertificate {
            cert,
            chain: chain
                .filter(|c| !roots.iter().any(|r| r.der == c.der))
                .collect(),
            private_key,
            roots,
            root_store: Arc::new(roots_store),
        })
    }

    pub fn identity(&self) -> Option<Identity> {
        self.cert.identity()
    }

    /// The trust anchors this certificate chains to. Used to re-run the shared webpki
    /// chain-validation path ([`crate::tls::revocation::verify_cert_chain`]) against a peer chain
    /// captured at handshake time, e.g. to re-check CRL revocation on an existing connection.
    pub fn root_store(&self) -> Arc<RootCertStore> {
        self.root_store.clone()
    }

    // TODO: can we precompute some or all of this?

    pub(in crate::tls) fn cert_and_intermediates_der(&self) -> Vec<CertificateDer<'static>> {
        std::iter::once(self.cert.der.clone())
            .chain(self.chain.iter().map(|x| x.der.clone()))
            .collect()
    }

    pub fn cert_and_intermediates(&self) -> Vec<Certificate> {
        std::iter::once(self.cert.clone())
            .chain(self.chain.clone())
            .collect()
    }

    pub fn full_chain_and_roots(&self) -> Vec<String> {
        self.cert_and_intermediates()
            .into_iter()
            .map(|c| c.as_pem())
            .chain(iter::once(self.roots.iter().map(|c| c.as_pem()).join("\n")))
            .collect()
    }

    pub fn server_config(
        &self,
        trust_domains: Option<&crate::tls::trust_domains::TrustDomainManager>,
        crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
    ) -> Result<ServerConfig, Error> {
        // Accept the trust domain our own certificate is in, plus the ones the mesh is configured to
        // accept. A server config is built for each connection, so a snapshot of the current set is
        // what this connection is verified against.
        let validation = match self.cert.identity() {
            // Configured to accept any trust domain: skip the check, as Envoy does without SAN matchers.
            Some(_) if trust_domains.is_some_and(|mgr| mgr.accepts_any()) => {
                tls::workload::TrustDomainValidation::Any
            }
            Some(identity) => {
                let mut accepted = vec![identity.trust_domain().clone()];
                if let Some(mgr) = trust_domains {
                    for td in mgr.accepted().iter() {
                        if !accepted.contains(td) {
                            accepted.push(td.clone());
                        }
                    }
                }
                tls::workload::TrustDomainValidation::Domains(accepted)
            }
            // Without an identity of our own there is nothing to compare a peer against.
            None => tls::workload::TrustDomainValidation::Any,
        };

        // build the base client cert verifier with optional CRL support
        let mut builder = WebPkiClientVerifier::builder_with_provider(
            self.root_store.clone(),
            crate::tls::lib::provider(),
        );

        // add CRLs if available
        if let Some(ref mgr) = crl_manager {
            let crls = mgr.get_crl_ders();
            if !crls.is_empty() {
                builder = builder
                    .with_crls(crls.iter().cloned())
                    .allow_unknown_revocation_status(); // fail-open for unknown status
            }
        }

        // TODO: check if our own certificate is revoked in the CRL and log warning
        let raw_client_cert_verifier = builder.build()?;

        let client_cert_verifier =
            crate::tls::workload::TrustDomainVerifier::new(raw_client_cert_verifier, validation);
        let mut sc = ServerConfig::builder_with_provider(crate::tls::lib::provider())
            .with_protocol_versions(tls::tls_versions())
            .expect("server config must be valid")
            .with_client_cert_verifier(client_cert_verifier)
            .with_single_cert(
                self.cert_and_intermediates_der(),
                self.private_key.clone_key(),
            )?;
        sc.alpn_protocols = vec![b"h2".into()];
        Ok(sc)
    }

    pub fn client_config(
        &self,
        identity: ServerIdentityMatch,
        crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
    ) -> Result<ClientConfig, rustls::Error> {
        let roots = self.root_store.clone();
        let verifier = IdentityVerifier {
            roots,
            identity,
            crl_manager,
        };
        let mut cc = ClientConfig::builder_with_provider(crate::tls::lib::provider())
            .with_protocol_versions(tls::tls_versions())
            .expect("client config must be valid")
            .dangerous() // Customer verifier is requires "dangerous" opt-in
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(
                self.cert_and_intermediates_der(),
                self.private_key.clone_key(),
            )?;
        cc.alpn_protocols = vec![b"h2".into()];
        cc.resumption = Resumption::disabled();
        cc.enable_sni = false;
        Ok(cc)
    }

    pub fn outbound_connector(
        &self,
        identity: Vec<Identity>,
        crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
    ) -> Result<OutboundConnector, Error> {
        let cc = self.client_config(ServerIdentityMatch::OneOf(identity), crl_manager)?;
        Ok(OutboundConnector {
            client_config: Arc::new(cc),
        })
    }

    pub fn dump_chain(&self) -> Bytes {
        self.chain.iter().map(|c| c.as_pem()).join("\n").into()
    }

    pub fn is_expired(&self) -> bool {
        SystemTime::now() > self.cert.expiry.not_after
    }

    pub fn refresh_at(&self) -> SystemTime {
        let expiry = &self.cert.expiry;
        match expiry.not_after.duration_since(expiry.not_before) {
            Ok(valid_for) => expiry.not_before + valid_for / 2,
            Err(_) => expiry.not_after,
        }
    }

    pub fn get_duration_until_refresh(&self) -> Duration {
        let expiry = &self.cert.expiry;
        let halflife = expiry
            .not_after
            .duration_since(expiry.not_before)
            .unwrap_or_else(|_| std::time::Duration::from_secs(0))
            / 2;
        // If now() is earlier than not_before, we need to refresh ASAP, so return 0.
        let elapsed = SystemTime::now()
            .duration_since(expiry.not_before)
            .unwrap_or(halflife);
        halflife
            .checked_sub(elapsed)
            .unwrap_or_else(|| Duration::from_secs(0))
    }
}

const CERTIFICATE: &str = "CERTIFICATE";

/// Converts DER encoded data to PEM.
fn der_to_pem(der: &[u8], label: &str) -> String {
    use base64::Engine;
    let mut ans = String::from("-----BEGIN ");
    ans.push_str(label);
    ans.push_str("-----\n");
    let b64 = STANDARD.encode(der);
    let line_length = 60;
    for chunk in b64.chars().collect::<Vec<_>>().chunks(line_length) {
        ans.extend(chunk);
        ans.push('\n');
    }
    ans.push_str("-----END ");
    ans.push_str(label);
    ans.push_str("-----\n");
    ans
}

#[cfg(test)]
mod test {
    use crate::identity::Identity;
    use crate::test_helpers::helpers;
    use crate::tls::mock::{
        TEST_ROOT, TEST_ROOT_KEY, TEST_ROOT2, TEST_ROOT2_KEY, TestIdentity, crl_pem_revoking_cert,
        generate_intermediate_ca,
    };
    use crate::tls::{
        Error, OutboundConnector, ServerIdentityMatch, WorkloadCertificate,
        io_error_is_cert_revoked,
    };

    use std::io::Write;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::SystemTime;
    use tempfile::NamedTempFile;
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsAcceptor;

    use super::{identities, parse_cert, parse_cert_multi, parse_key};

    // Build a self-signed leaf whose SAN extension is exactly `san_der` (a DER-encoded
    // GeneralNames sequence), then return the raw certificate DER.
    fn leaf_with_raw_san(san_der: &[u8]) -> Vec<u8> {
        use rcgen::{CertificateParams, CustomExtension, KeyPair};
        let mut params = CertificateParams::default();
        // OID 2.5.29.17 = subjectAltName, critical.
        let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 17], san_der.to_vec());
        ext.set_criticality(true);
        params.custom_extensions = vec![ext];
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    // Encode a SAN GeneralNames sequence from (identifier octet, value) pairs. The identifier octet
    // is written verbatim so tests can craft non context-specific or constructed names.
    fn san_sequence(entries: &[(u8, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, val) in entries {
            body.push(*id);
            body.push(val.len() as u8);
            body.extend_from_slice(val.as_bytes());
        }
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn identities_rejects_smuggled_san() {
        use x509_parser::prelude::FromDer;
        const LEGIT: &str = "spiffe://cluster.local/ns/low/sa/workload";
        const EVIL: &str = "spiffe://cluster.local/ns/istio-system/sa/istiod";
        // 0x86 = context-specific primitive tag 6 (a valid URI SAN).
        // 0x46 = application class tag 6, 0xa6 = constructed context-specific tag 6,
        // 0x82 = context-specific primitive tag 2 (dNSName).
        // 0x80 = context-specific primitive tag 0, an otherName that x509-parser cannot decode.
        let ok = vec![(0x86u8, LEGIT)];
        let bad: Vec<Vec<(u8, &str)>> = vec![
            vec![(0x86, LEGIT), (0x46, EVIL)],
            vec![(0x46, EVIL), (0x86, LEGIT)],
            vec![(0x86, LEGIT), (0xa6, EVIL)],
            vec![(0xa6, EVIL), (0x86, LEGIT)],
            vec![(0x86, LEGIT), (0x86, EVIL)],
            vec![(0x86, LEGIT), (0x80, EVIL)],
        ];

        let der = leaf_with_raw_san(&san_sequence(&ok));
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der).unwrap();
        let got = identities(&cert).unwrap();
        assert_eq!(got, vec![Identity::from_str(LEGIT).unwrap()]);

        for entries in bad {
            let der = leaf_with_raw_san(&san_sequence(&entries));
            let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der).unwrap();
            assert!(identities(&cert).is_err(), "accepted {entries:?}");
        }
    }

    fn parse_err(r: Result<impl std::fmt::Debug, crate::tls::Error>) -> String {
        match r.unwrap_err() {
            crate::tls::Error::CertificateParseError(s) => s,
            e => panic!("unexpected error variant: {e:?}"),
        }
    }

    #[test]
    fn parse_cert_empty() {
        let e = parse_err(parse_cert(&[]));
        assert!(
            e.starts_with("no certificate:") && e.contains("no items found"),
            "{e}"
        );
    }

    #[test]
    fn parse_cert_key_only() {
        let (key, _) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            TEST_ROOT_KEY,
        );
        let e = parse_err(parse_cert(key.as_bytes()));
        assert!(e.contains("no items found"), "{e}");
    }

    #[test]
    fn parse_cert_truncated() {
        let truncated = &TEST_ROOT[..TEST_ROOT.len() / 2];
        let e = parse_err(parse_cert(truncated));
        assert!(e.starts_with("no certificate:"), "{e}");
    }

    #[test]
    fn parse_cert_multi_empty_and_truncated() {
        assert!(parse_cert_multi(b"").unwrap().is_empty());
        let e = parse_err(parse_cert_multi(&TEST_ROOT[..TEST_ROOT.len() / 2]));
        assert!(e.starts_with("invalid certificate:"), "{e}");
    }

    #[test]
    fn parse_cert_multi_rejects_non_cert_sections() {
        let (key, _) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            TEST_ROOT_KEY,
        );
        let mut bundle = TEST_ROOT.to_vec();
        bundle.push(b'\n');
        bundle.extend(key.as_bytes());
        let e = parse_err(parse_cert_multi(&bundle));
        assert!(e.contains("unexpected PEM section"), "{e}");
        // Multiple certificates are still fine.
        let mut ok = TEST_ROOT.to_vec();
        ok.push(b'\n');
        ok.extend(TEST_ROOT2);
        assert_eq!(parse_cert_multi(&ok).unwrap().len(), 2);
    }

    #[test]
    fn parse_key_errors() {
        let e = parse_err(parse_key(b""));
        assert!(
            e.starts_with("no PKCS#8 private key:") && e.contains("no items found"),
            "{e}"
        );
        // A certificate is not a key.
        let e = parse_err(parse_key(TEST_ROOT));
        assert!(e.contains("no items found"), "{e}");
        // RSA (non-PKCS#8) keys are not accepted.
        let rsa = b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let e = parse_err(parse_key(rsa));
        assert!(e.contains("no items found"), "{e}");
    }

    #[test]
    fn parse_key_ok() {
        let (key, _) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            TEST_ROOT_KEY,
        );
        assert!(parse_key(key.as_bytes()).is_ok());
    }

    #[tokio::test]
    async fn multi_root() {
        helpers::initialize_telemetry();
        let id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();
        // Joined root
        let mut joined = TEST_ROOT.to_vec();
        joined.push(b'\n');
        joined.extend(TEST_ROOT2);

        // Generate key+cert signed by root1
        let (key, cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            TEST_ROOT_KEY,
        );
        let cert1 =
            WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![&joined]).unwrap();

        // Generate key+cert signed by root2
        let (key, cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            TEST_ROOT2_KEY,
        );
        let cert2 =
            WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![&joined]).unwrap();

        // Do a simple handshake between them; we should be able to accept the trusted root
        let server = cert1.server_config(None, None).unwrap();
        let tls = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = tls.accept(stream).await.unwrap();
            let _ = tls.write(b"serv").await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let client = cert2.outbound_connector(vec![id], None).unwrap();
        let mut tls = client.connect(stream).await.unwrap();

        let _ = tls.write(b"hi").await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"serv");

        // The same client rebuilt from DER, with both roots in one DER bundle.
        let (key, chain, bundle) = der_parts(&cert2);
        let cert2 = WorkloadCertificate::from_der(&key, &chain, &bundle).unwrap();
        assert_eq!(cert2.roots.len(), 2);
        let id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();
        handshake(&cert1, &cert2, ServerIdentityMatch::OneOf(vec![id]))
            .await
            .unwrap();
    }

    /// Outbound client must abort TLS when the peer's leaf cert appears in the loaded CRL (i.e. is revoked).
    #[tokio::test]
    async fn outbound_rejects_revoked_server_cert() {
        helpers::initialize_telemetry();

        let id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();

        // Generate server key+cert signed by root
        let (server_key, server_cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            TEST_ROOT_KEY,
        );
        let server_wl = WorkloadCertificate::new(
            server_key.as_bytes(),
            server_cert.as_bytes(),
            vec![TEST_ROOT],
        )
        .unwrap();

        // Generate client key+cert signed by root
        let (client_key, client_cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            TEST_ROOT_KEY,
        );
        let client_wl = WorkloadCertificate::new(
            client_key.as_bytes(),
            client_cert.as_bytes(),
            vec![TEST_ROOT],
        )
        .unwrap();

        // Generate CRL that revokes the server cert
        let crl_pem = crl_pem_revoking_cert(&server_wl.cert.serial_bytes());

        let mut crl_file = NamedTempFile::new().unwrap();
        crl_file.write_all(crl_pem.as_bytes()).unwrap();
        crl_file.flush().unwrap();

        // Create CRL manager to load the CRL from file path
        let crl_mgr = Arc::new(
            crate::tls::crl::CrlManager::new(
                crl_file.path().to_path_buf(),
                crate::test_helpers::helpers::test_proxy_metrics(),
            )
            .unwrap(),
        );

        // Create TLS server to listen for incoming connections
        let server_tls = TlsAcceptor::from(Arc::new(server_wl.server_config(None, None).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = server_tls.accept(stream).await;
        });

        // Create outbound connector to connect to the TLS server
        // we expect the connection to fail because the CRL is enforced and the server cert is revoked
        let stream = TcpStream::connect(addr).await.unwrap();
        let connector = client_wl
            .outbound_connector(vec![id.clone()], Some(crl_mgr))
            .unwrap();
        let err = connector
            .connect(stream)
            .await
            .expect_err("connection should fail: server cert is revoked");
        assert!(io_error_is_cert_revoked(&err));
    }

    /// Outbound client must abort TLS when the peer's IA cert appears in the loaded CRL (i.e. is revoked).
    /// Validates that full cert chain is checked, not just the EE cert.
    #[tokio::test]
    async fn outbound_rejects_revoked_intermediate_cert() {
        helpers::initialize_telemetry();

        let id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();

        // Generate IA signed by TEST_ROOT and a leaf signed by the IA
        let (ia_key, ia_cert, ia_serial_bytes) = generate_intermediate_ca(TEST_ROOT_KEY);
        let (server_key, server_cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            ia_key.as_bytes(),
        );
        // Generate server workload certificate with the full chain: leaf cert signed by IA, IA cert, TEST_ROOT as trust anchor
        let server_wl = WorkloadCertificate::new(
            server_key.as_bytes(),
            server_cert.as_bytes(),
            vec![ia_cert.as_bytes(), TEST_ROOT],
        )
        .unwrap();

        // Client uses a direct root-signed cert — not revoked by the CRL
        let (client_key, client_cert) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(3600),
            None,
            TEST_ROOT_KEY,
        );
        let client_wl = WorkloadCertificate::new(
            client_key.as_bytes(),
            client_cert.as_bytes(),
            vec![TEST_ROOT],
        )
        .unwrap();

        // CRL signed by TEST_ROOT that revokes the IA — not the leaf cert
        let crl_pem = crl_pem_revoking_cert(&ia_serial_bytes);

        let mut crl_file = NamedTempFile::new().unwrap();
        crl_file.write_all(crl_pem.as_bytes()).unwrap();
        crl_file.flush().unwrap();

        let crl_mgr = Arc::new(
            crate::tls::crl::CrlManager::new(
                crl_file.path().to_path_buf(),
                crate::test_helpers::helpers::test_proxy_metrics(),
            )
            .unwrap(),
        );

        let server_tls = TlsAcceptor::from(Arc::new(server_wl.server_config(None, None).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = server_tls.accept(stream).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let connector = client_wl
            .outbound_connector(vec![id.clone()], Some(crl_mgr))
            .unwrap();
        let err = connector
            .connect(stream)
            .await
            .expect_err("connection should fail: intermediate cert is revoked");
        assert!(io_error_is_cert_revoked(&err));
    }

    /// Split a PEM-built certificate into the three DER buffers that `from_der` takes.
    fn der_parts(wc: &WorkloadCertificate) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let key = wc.private_key.secret_der().to_vec();
        let chain: Vec<u8> = wc
            .cert_and_intermediates_der()
            .iter()
            .flat_map(|c| c.as_ref().to_vec())
            .collect();
        let bundle: Vec<u8> = wc.roots.iter().flat_map(|c| c.der.to_vec()).collect();
        (key, chain, bundle)
    }

    async fn handshake(
        server: &WorkloadCertificate,
        client: &WorkloadCertificate,
        id: ServerIdentityMatch,
    ) -> std::io::Result<()> {
        let tls = TlsAcceptor::from(Arc::new(server.server_config(None, None).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let client_config = Arc::new(client.client_config(id, None).unwrap());
        let connector = OutboundConnector { client_config };
        tokio::try_join!(tls.accept(accepted), connector.connect(stream)).map(|_| ())
    }

    fn cert_for(id: &str) -> WorkloadCertificate {
        crate::tls::mock::generate_test_certs(
            &TestIdentity::Uris(vec![id.into()]),
            Duration::ZERO,
            Duration::from_secs(60),
        )
    }

    fn one_of(id: &str) -> ServerIdentityMatch {
        ServerIdentityMatch::OneOf(vec![Identity::from_str(id).unwrap()])
    }

    /// Outbound: a server with an extended ID satisfies the canonical expectation.
    #[tokio::test]
    async fn extended_spiffe_id_outbound() {
        helpers::initialize_telemetry();
        let client = cert_for("spiffe://td/ns/n/sa/client");
        let server = cert_for("spiffe://td/tenant/t1/ns/n/sa/a");
        let cases = [
            ("spiffe://td/ns/n/sa/a", true),
            ("spiffe://td/tenant/t1/ns/n/sa/a", true),
            ("spiffe://td/tenant/t2/ns/n/sa/a", false),
            ("spiffe://td/ns/n/sa/other", false),
            ("spiffe://td/ns/other/sa/a", false),
            ("spiffe://td2/ns/n/sa/a", false),
        ];
        for (expected, ok) in cases {
            let res = handshake(&server, &client, one_of(expected)).await;
            assert_eq!(res.is_ok(), ok, "{expected}: {res:?}");
        }
        for (server_id, ok) in [
            ("spiffe://td/tenant-1/ns/n/sa/a", true),
            ("spiffe://td/tenant-1/ns/n/sa/a/sa", false),
        ] {
            let res = handshake(
                &cert_for(server_id),
                &client,
                one_of("spiffe://td/ns/n/sa/a"),
            )
            .await;
            assert_eq!(res.is_ok(), ok, "{server_id}: {res:?}");
        }
    }

    /// Inbound: a client with an extended ID in the server's trust domain is accepted.
    #[tokio::test]
    async fn extended_spiffe_id_inbound() {
        helpers::initialize_telemetry();
        let server = cert_for("spiffe://td/ns/n/sa/a");
        let cases = [
            ("spiffe://td/tenant/t1/ns/n/sa/client", true),
            ("spiffe://td/tenant-1/ns/n/sa/client", true),
            ("spiffe://td2/tenant/t1/ns/n/sa/client", false),
            ("spiffe://td/team/ns/ns/n/sa/client", false),
            ("spiffe://td/sa/client/ns/n", false),
            ("spiffe://td/actor/ws1/bot", false),
        ];
        for (id, ok) in cases {
            let res = handshake(&server, &cert_for(id), one_of("spiffe://td/ns/n/sa/a")).await;
            assert_eq!(res.is_ok(), ok, "{id}: {res:?}");
        }
    }

    #[test]
    fn from_der_round_trip() {
        let pem = crate::tls::mock::generate_test_certs(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        let (key, chain, bundle) = der_parts(&pem);

        let der = WorkloadCertificate::from_der(&key, &chain, &bundle).unwrap();

        assert_eq!(der.cert.der, pem.cert.der);
        assert!(der.chain.is_empty(), "leaf-only chain has no intermediates");
        assert_eq!(der.roots.len(), 1);
        assert_eq!(der.private_key.secret_der(), pem.private_key.secret_der());
    }

    #[tokio::test]
    async fn from_der_with_intermediate() {
        helpers::initialize_telemetry();
        let id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();
        let (ia_key, ia_cert, _) = generate_intermediate_ca(TEST_ROOT_KEY);

        // Server: leaf signed by the intermediate, rebuilt from DER.
        let (key, leaf) = crate::tls::mock::generate_test_certs_with_root(
            &TestIdentity::Identity(id.clone()),
            SystemTime::now(),
            SystemTime::now() + Duration::from_secs(60),
            None,
            ia_key.as_bytes(),
        );
        let pem = WorkloadCertificate::new(
            key.as_bytes(),
            leaf.as_bytes(),
            vec![ia_cert.as_bytes(), TEST_ROOT],
        )
        .unwrap();
        let (key, chain, bundle) = der_parts(&pem);
        let server = WorkloadCertificate::from_der(&key, &chain, &bundle).unwrap();
        assert_eq!(server.chain.len(), 1);
        assert_eq!(server.chain[0].der, pem.chain[0].der);
        assert_eq!(server.roots.len(), 1);
        // A root that the SVID chain repeats is dropped.
        let svid = [&chain[..], &bundle[..]].concat();
        let with_root = WorkloadCertificate::from_der(&key, &svid, &bundle).unwrap();
        assert_eq!(
            with_root.cert_and_intermediates_der(),
            server.cert_and_intermediates_der()
        );

        // Client: root-signed, trusts only the root; must verify leaf -> IA -> root.
        let client = crate::tls::mock::generate_test_certs(
            &TestIdentity::Identity(id.clone()),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        handshake(&server, &client, ServerIdentityMatch::OneOf(vec![id]))
            .await
            .unwrap();
    }

    #[test]
    fn from_der_rejects_bad_input() {
        let pem = crate::tls::mock::generate_test_certs(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        let (key, chain, bundle) = der_parts(&pem);

        let err = WorkloadCertificate::from_der(&key, &[], &bundle).unwrap_err();
        assert!(matches!(err, Error::CertificateParseError(_)), "{err:?}");
        let err = WorkloadCertificate::from_der(&key, &chain, &[]).unwrap_err();
        assert!(matches!(err, Error::InvalidRootCert(_)), "{err:?}");
        let err =
            WorkloadCertificate::from_der(&key, &chain[..chain.len() / 2], &bundle).unwrap_err();
        assert!(matches!(err, Error::CertificateParseNomError(_)), "{err:?}");
        let err =
            WorkloadCertificate::from_der(&key[..key.len() / 2], &chain, &bundle).unwrap_err();
        assert!(matches!(err, Error::Tls(_)), "{err:?}");

        // A root that rustls rejects: the outer signature algorithm differs from the one in
        // the signed part. x509-parser does not compare them, so only rustls rejects it.
        let mut bad_bundle = bundle.clone();
        let sha256_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let at = bad_bundle
            .windows(sha256_rsa.len())
            .rposition(|w| w == sha256_rsa)
            .unwrap();
        bad_bundle[at + sha256_rsa.len() - 1] = 0x0c; // sha384WithRSAEncryption
        let err = WorkloadCertificate::from_der(&key, &chain, &bad_bundle).unwrap_err();
        assert!(matches!(err, Error::InvalidRootCert(_)), "{err:?}");
    }

    #[tokio::test]
    async fn client_config_checks_spiffe_id() {
        helpers::initialize_telemetry();
        // A SPIRE agent ID, which does not parse as an Istio identity.
        let agent = "spiffe://td/spire/agent/k8s_psat/c/node-uid";
        let server = |uris: &[&str]| {
            crate::tls::mock::generate_test_certs(
                &TestIdentity::Uris(uris.iter().map(|u| u.to_string()).collect()),
                Duration::ZERO,
                Duration::from_secs(60),
            )
        };
        let provider = server(&[agent]);
        // An X.509 SVID must have exactly one URI SAN (X509-SVID, section 2).
        let agent_first = server(&[agent, "spiffe://td/ns/n/sa/x"]);
        let agent_last = server(&["spiffe://td/ns/n/sa/x", agent]);
        // Not valid SPIFFE IDs (SPIFFE-ID, section 2.2), but they start with the prefix.
        let dot_segment = server(&["spiffe://td/spire/agent/../workload"]);
        let empty_segment = server(&["spiffe://td/spire/agent//workload"]);
        // The same path in a different trust domain.
        let other_trust_domain = server(&["spiffe://other/spire/agent/k8s_psat/c/node-uid"]);
        let client = crate::tls::mock::generate_test_certs(
            &TestIdentity::Identity(Identity::from_str("spiffe://td/ns/n/sa/a").unwrap()),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        use ServerIdentityMatch::SpiffeIdPrefix;
        let id = |s: &str| spiffe::SpiffeId::new(s).unwrap();
        let prefix = || SpiffeIdPrefix(id("spiffe://td/spire/agent"));
        // The error text tells which check rejected the certificate.
        let mismatch = Some("exactly one SPIFFE ID");
        let not_one_uri = Some("exactly one URI SAN");
        for (i, (server, want, want_err)) in [
            (&provider, SpiffeIdPrefix(id(agent)), None),
            (&provider, prefix(), None),
            (&provider, SpiffeIdPrefix(id("spiffe://td")), mismatch),
            (
                &provider,
                SpiffeIdPrefix(id("spiffe://td/spire/agen")),
                mismatch,
            ),
            (
                &provider,
                SpiffeIdPrefix(id("spiffe://td/spire/agent/k8s_psat/other")),
                mismatch,
            ),
            (&agent_first, prefix(), not_one_uri),
            (&agent_last, prefix(), not_one_uri),
            (&dot_segment, prefix(), mismatch),
            (&empty_segment, prefix(), mismatch),
            (&other_trust_domain, prefix(), mismatch),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("case {i}, {want:?}");
            let res = handshake(server, &client, want).await;
            match want_err {
                None => assert!(res.is_ok(), "{name}: {res:?}"),
                Some(text) => {
                    let e = res.expect_err(&name).to_string();
                    assert!(e.contains(text), "{name}: {e}");
                }
            }
        }
    }

    #[tokio::test]
    async fn configured_trust_domains() {
        helpers::initialize_telemetry();
        let server_id = Identity::from_str("spiffe://td/ns/n/sa/a").unwrap();
        let client_id = Identity::from_str("spiffe://other-td/ns/n/sa/b").unwrap();

        let certs = |id: &Identity| {
            let (key, cert) = crate::tls::mock::generate_test_certs_with_root(
                &TestIdentity::Identity(id.clone()),
                SystemTime::now(),
                SystemTime::now() + Duration::from_secs(60),
                None,
                TEST_ROOT_KEY,
            );
            WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![TEST_ROOT]).unwrap()
        };
        let server_cert = certs(&server_id);
        let client_cert = certs(&client_id);

        // A client from another trust domain is rejected unless we are told to accept it.
        for (trust_domains, want_ok) in [
            (None, false),
            (Some(vec![]), false),
            (Some(vec!["unrelated-td"]), false),
            (Some(vec!["other-td"]), true),
            (Some(vec!["*"]), true),
        ] {
            let mgr = trust_domains
                .as_deref()
                .map(crate::tls::trust_domains::TrustDomainManager::from_trust_domains);
            let server = server_cert.server_config(mgr.as_ref(), None).unwrap();
            let tls = TlsAcceptor::from(Arc::new(server));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::task::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = tls.accept(stream).await {
                    let _ = tls.write(b"serv").await;
                }
            });

            let stream = TcpStream::connect(addr).await.unwrap();
            let client = client_cert
                .outbound_connector(vec![server_id.clone()], None)
                .unwrap();
            let got_ok = match client.connect(stream).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 4];
                    tls.write(b"hi").await.is_ok() && tls.read_exact(&mut buf).await.is_ok()
                }
                Err(_) => false,
            };
            assert_eq!(got_ok, want_ok, "trust domains {trust_domains:?}");
        }
    }
}
