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

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use prost_types::Struct;
use prost_types::value::Kind;
use tonic::IntoRequest;
use tonic::metadata::{AsciiMetadataKey, AsciiMetadataValue};
use tracing::{debug, error, instrument, warn};

use crate::config::RootCert;
use crate::identity::Error;
use crate::identity::auth::AuthSource;
use crate::identity::manager::{CacheKey, Identity};
use crate::tls::csr::EccCurve;
use crate::tls::{self, RootCertManager, TlsGrpcChannel, control_plane_client_config};
use crate::xds::istio::ca::IstioCertificateRequest;
use crate::xds::istio::ca::istio_certificate_service_client::IstioCertificateServiceClient;

pub struct CaClient {
    pub client: std::sync::RwLock<IstioCertificateServiceClient<TlsGrpcChannel>>,
    /// gRPC endpoint of istiod ( retained to be able to "rebuild_channel")
    address: String,
    /// alternate hostname for TLS SNI / certificate verification
    alt_hostname: Option<String>,
    /// Token source for authorization header on gRPC requests
    auth: AuthSource,
    /// Signals when CA root cert file on disk has changed and TLS channel needs to be rebuilt
    root_cert_manager: Option<Arc<RootCertManager>>,
    pub enable_impersonated_identity: bool,
    pub secret_ttl: i64,
    ecc_curve: EccCurve,
    ca_headers: Vec<(AsciiMetadataKey, AsciiMetadataValue)>,
}

impl CaClient {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        address: String,
        alt_hostname: Option<String>,
        root_cert: RootCert,
        auth: AuthSource,
        enable_impersonated_identity: bool,
        secret_ttl: i64,
        ecc_curve: EccCurve,
        ca_headers: Vec<(AsciiMetadataKey, AsciiMetadataValue)>,
    ) -> Result<CaClient, Error> {
        //Build initial TLS ClientConfig from the current root cert
        let client_config = control_plane_client_config(&root_cert, alt_hostname.clone()).await?;
        let tls_grpc_channel = tls::grpc_connector(address.clone(), auth.clone(), client_config)?;
        let initial_client = IstioCertificateServiceClient::new(tls_grpc_channel);

        // Start the file watcher only for file-based certs.
        let root_cert_manager = if let RootCert::File(_) = &root_cert {
            Some(RootCertManager::new(root_cert.clone())?)
        } else {
            None
        };

        Ok(CaClient {
            client: std::sync::RwLock::new(initial_client),
            address,
            alt_hostname,
            auth,
            root_cert_manager,
            enable_impersonated_identity,
            secret_ttl,
            ecc_curve,
            ca_headers,
        })
    }

    /// Rebuilds gRPC client using the current root cert from disk.
    ///
    /// Reads the cert file again and recreates gRPC channel using the new info stored in `CaClient`
    ///
    /// Returns an error if:
    /// - cert file is missing or malformed
    /// - gRPC connector cannot be created.
    async fn rebuild_channel(
        &self,
    ) -> Result<IstioCertificateServiceClient<TlsGrpcChannel>, Error> {
        let root_cert = self
            .root_cert_manager
            .as_ref()
            .expect("rebuild_channel requires root_cert_manager to be Some")
            .root_cert();

        let client_config =
            control_plane_client_config(&root_cert, self.alt_hostname.clone()).await?;
        let tls_grpc_channel =
            tls::grpc_connector(self.address.clone(), self.auth.clone(), client_config)?;
        Ok(IstioCertificateServiceClient::new(tls_grpc_channel))
    }
}

impl CaClient {
    #[instrument(skip_all)]
    async fn fetch_certificate(&self, id: &Identity) -> Result<tls::WorkloadCertificate, Error> {
        // Hot reload check
        // If the cert has changed since last call, rebuild the channel before making the request.
        // If rebuild fails:
        // - log a warning
        // - rearm the flag to try again on next call attempt
        // - fail through the existing channel
        if let Some(ref manager) = self.root_cert_manager
            && manager.take_dirty()
        {
            match self.rebuild_channel().await {
                Ok(new_client) => {
                    // Replace current client
                    let t = std::time::Instant::now();
                    *self.client.write().unwrap() = new_client;
                    debug!(
                        write_lock_wait_ms = t.elapsed().as_millis(),
                        "TLS channel rebuild after CA root cert rotation"
                    );
                }
                Err(e) => {
                    warn!(error = %e, "failed to rebuild TLS channel after root cert rotation; retaining old channel, will retry on next fetch");
                    // rearm so the next fetch_certificate call tries again
                    manager.mark_dirty();
                }
            }
        }

        // Clone the client *before* releasing the RwLock so it is not carried across awaits
        let client = self.client.read().unwrap().clone();

        let cs = tls::csr::CsrOptions {
            san: id.to_string(),
        }
        .generate_for(self.ecc_curve)?;
        let csr = cs.csr;
        let private_key = cs.private_key;

        let mut req = tonic::Request::new(IstioCertificateRequest {
            csr,
            validity_duration: self.secret_ttl,
            metadata: {
                if self.enable_impersonated_identity {
                    Some(Struct {
                        fields: BTreeMap::from([(
                            "ImpersonatedIdentity".into(),
                            prost_types::Value {
                                kind: Some(Kind::StringValue(id.to_string())),
                            },
                        )]),
                    })
                } else {
                    None
                }
            },
        });
        self.ca_headers.iter().for_each(|(k, v)| {
            req.metadata_mut().insert(k.clone(), v.clone());

            if let Ok(v_str) = v.to_str() {
                debug!("CA header added: {}={}", k, v_str);
            }
        });

        let resp = client
            .clone()
            .create_certificate(req.into_request())
            .await
            .map_err(Box::new)?
            .into_inner();

        let leaf = resp
            .cert_chain
            .first()
            .ok_or_else(|| Error::EmptyResponse(id.to_owned()))?
            .as_bytes();
        let chain = if resp.cert_chain.len() > 1 {
            resp.cert_chain[1..].iter().map(|s| s.as_bytes()).collect()
        } else {
            warn!("no chain certs for: {}", id);
            vec![]
        };
        let certs = tls::WorkloadCertificate::new(&private_key, leaf, chain)?;
        // Make the certificate actually matches the identity we requested.
        if self.enable_impersonated_identity && certs.identity().as_ref() != Some(id) {
            error!("expected identity {:?}, got {:?}", id, certs.identity());
            return Err(Error::SanError(id.to_owned()));
        }
        Ok(certs)
    }
}

#[async_trait]
impl crate::identity::CaClientTrait for CaClient {
    // Istio CA issues per identity. Only the identity part of the key is used.
    async fn fetch_certificate(&self, key: &CacheKey) -> Result<tls::WorkloadCertificate, Error> {
        // Workload-keyed fetches must not reach a per-identity CA. Each pod
        // would mint a duplicate certificate, so fail closed instead.
        let id = match key {
            CacheKey::Identity(id) => id,
            CacheKey::Workload { .. } => {
                return Err(Error::BugWorkloadKeyedFetch(key.to_string()));
            }
        };
        self.fetch_certificate(id).await
    }
}

#[cfg(any(test, feature = "testing"))]
pub mod mock {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::RwLock;
    use tokio::time::Instant;

    use crate::identity::{CacheKey, Identity};

    use super::*;

    #[derive(Default)]
    struct ClientState {
        fetches: Vec<CacheKey>,
        error: bool,
        cert_gen: tls::mock::CertGenerator,
    }

    #[derive(Clone)]
    pub struct ClientConfig {
        pub cert_lifetime: Duration,
        pub time_conv: crate::time::Converter,
        // If non-zero, causes fetch_certificate calls to sleep for the specified duration before
        // returning. This is helpful to let tests that pause tokio time get more control over code
        // execution.
        pub fetch_latency: Duration,
    }

    impl Default for ClientConfig {
        fn default() -> Self {
            Self {
                fetch_latency: Duration::ZERO,
                cert_lifetime: Duration::from_secs(10),
                time_conv: crate::time::Converter::new(),
            }
        }
    }

    #[derive(Clone)]
    pub struct CaClient {
        cfg: ClientConfig,
        state: Arc<RwLock<ClientState>>,
        // A std Mutex, because CaClientTrait::forget is not async.
        forgets: Arc<std::sync::Mutex<Vec<CacheKey>>>,
    }

    impl CaClient {
        pub fn new(cfg: ClientConfig) -> CaClient {
            CaClient {
                cfg,
                state: Default::default(),
                forgets: Default::default(),
            }
        }

        // Returns a list of forget calls, in the order they happened.
        pub fn forgets(&self) -> Vec<CacheKey> {
            self.forgets.lock().unwrap().clone()
        }

        pub fn cert_lifetime(&self) -> Duration {
            self.cfg.cert_lifetime
        }

        // Returns a list of fetch_certificate calls, in the order they happened. Calls are added
        // just before the function returns (ie. after the potential sleep controlled by the
        // fetch_latency config option).
        pub async fn fetches(&self) -> Vec<CacheKey> {
            self.state.read().await.fetches.clone()
        }

        pub async fn clear_fetches(&self) {
            self.state.write().await.fetches.clear();
        }

        async fn fetch_certificate(
            &self,
            key: &CacheKey,
        ) -> Result<tls::WorkloadCertificate, Error> {
            let id = key.identity();
            let Identity::Spiffe {
                trust_domain: td,
                namespace: ns,
                ..
            } = id;
            if td == "error" {
                return Err(match ns.as_str() {
                    "forgotten" => Error::Forgotten,
                    _ => panic!("cannot parse injected error: {ns}"),
                });
            }

            if self.cfg.fetch_latency != Duration::ZERO {
                tokio::time::sleep(self.cfg.fetch_latency).await;
            }

            // Get SystemTime::now() via Instant::now() to allow mocking in tests.
            let not_before = self
                .cfg
                .time_conv
                .instant_to_system_time(Instant::now().into())
                .expect("SystemTime cannot represent current time. Was the process started in extreme future?");
            let not_after = not_before + self.cfg.cert_lifetime;

            let mut state = self.state.write().await;
            state.fetches.push(key.to_owned());
            if state.error {
                return Err(Error::Spiffe("injected test error".into()));
            }
            let certs = state
                .cert_gen
                .new_certs(&id.to_owned().into(), not_before, not_after);
            Ok(certs)
        }

        pub async fn set_error(&mut self, error: bool) {
            let mut state = self.state.write().await;
            state.error = error;
        }
    }

    #[async_trait]
    impl crate::identity::CaClientTrait for CaClient {
        async fn fetch_certificate(
            &self,
            key: &CacheKey,
        ) -> Result<tls::WorkloadCertificate, Error> {
            self.fetch_certificate(key).await
        }

        fn forget(&self, key: &CacheKey) {
            self.forgets.lock().unwrap().push(key.clone());
        }
    }
}

#[cfg(test)]
mod tests {

    use std::{io::Write, time::Duration};

    use matches::assert_matches;
    use tempfile::NamedTempFile;

    use crate::{
        config::RootCert,
        identity::{CacheKey, Error, Identity},
        state::WorkloadInfo,
        test_helpers,
        tls::{self, RootCertManager, mock::TEST_ROOT},
        xds::istio::ca::IstioCertificateResponse,
    };
    use std::sync::Arc;

    async fn test_ca_client_with_response(
        res: IstioCertificateResponse,
    ) -> Result<tls::WorkloadCertificate, Error> {
        let (mock, ca_client) = test_helpers::ca::CaServer::spawn().await;
        mock.send(Ok(res)).unwrap();
        ca_client.fetch_certificate(&Identity::default()).await
    }

    #[tokio::test]
    async fn empty_chain() {
        let res =
            test_ca_client_with_response(IstioCertificateResponse { cert_chain: vec![] }).await;
        assert_matches!(res, Err(Error::EmptyResponse(_)));
    }

    #[tokio::test]
    async fn wrong_identity() {
        let id = Identity::Spiffe {
            service_account: "wrong-sa".into(),
            namespace: "foo".into(),
            trust_domain: "cluster.local".into(),
        };
        let certs = tls::mock::generate_test_certs(
            &id.into(),
            Duration::from_secs(0),
            Duration::from_secs(0),
        );

        let res = test_ca_client_with_response(IstioCertificateResponse {
            cert_chain: certs.full_chain_and_roots(),
        })
        .await;
        assert_matches!(res, Err(Error::SanError(_)));
    }

    #[tokio::test]
    async fn fetch_certificate() {
        let certs = tls::mock::generate_test_certs(
            &Identity::default().into(),
            Duration::from_secs(0),
            Duration::from_secs(0),
        );

        let res = test_ca_client_with_response(IstioCertificateResponse {
            cert_chain: certs.full_chain_and_roots(),
        })
        .await;
        assert_matches!(res, Ok(_));
    }

    #[tokio::test]
    async fn workload_keyed_fetch_fails_closed() {
        let (_mock, ca_client) = test_helpers::ca::CaServer::spawn().await;
        let key = CacheKey::Workload {
            id: Identity::default(),
            uid: "pod-uid".into(),
            workload: Arc::new(WorkloadInfo::new(
                "pod".to_string(),
                "ns".to_string(),
                "sa".to_string(),
            )),
        };
        let res = crate::identity::CaClientTrait::fetch_certificate(&ca_client, &key).await;
        assert_matches!(res, Err(Error::BugWorkloadKeyedFetch(_)));
    }

    #[test]
    fn root_cert_manager_dirty_flag_api() {
        let mut root_file = NamedTempFile::new().unwrap();
        root_file.write_all(TEST_ROOT).unwrap();

        let manager = RootCertManager::new(RootCert::File(root_file.path().to_path_buf()))
            .expect("RootCertManager must be created");

        assert!(!manager.take_dirty(), "new manager should not be dirty");

        // simulate file watcher trigger
        manager.mark_dirty();

        assert!(
            manager.take_dirty(),
            "take_dirty must return true when dirty"
        );
        assert!(
            !manager.take_dirty(),
            "take_dirty must return false after reset"
        );
    }
}
