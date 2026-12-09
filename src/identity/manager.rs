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

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::fmt::{Formatter, Write};
use std::hash::{Hash, RandomState};
use std::str::FromStr;
use std::sync::Arc;

use crate::EXTENDED_SPIFFE_IDS;
use crate::identity::metrics::{CertExpiryLabels, Metrics as IdentityMetrics};

use crate::config::ProxyMode;
use async_trait::async_trait;

use prometheus_client::encoding::{EncodeLabelValue, LabelValueEncoder};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Duration, Instant, sleep_until};

use crate::state::WorkloadInfo;
use crate::{strng, tls};

use super::CaClient;
use super::Error::{self, Spiffe};

use crate::strng::Strng;
use backoff::{ExponentialBackoff, backoff::Backoff};
use educe::Educe;
use keyed_priority_queue::KeyedPriorityQueue;

const CERT_REFRESH_FAILURE_RETRY_DELAY_MAX_INTERVAL: Duration = Duration::from_secs(150);

/// Default trust domain to use if not otherwise specified.
pub const DEFAULT_TRUST_DOMAIN: &str = "cluster.local";

/// A SPIFFE identity.
///
/// Equality compares the full ID, so an extended ID does not equal the canonical ID of the same
/// workload. Secure naming uses [`Identity::matches_expected`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Hash)]
pub enum Identity {
    /// The canonical ID `spiffe://<td>/ns/<ns>/sa/<sa>`.
    Spiffe {
        trust_domain: Strng,
        namespace: Strng,
        service_account: Strng,
    },
    /// A valid SPIFFE ID whose path has the segment `ns` once and the segment `sa` once, `ns`
    /// first, each followed by its value, for example `spiffe://td/tenant/t1/ns/prod/sa/api`.
    /// Other segments can be anything. `id` is the full ID. Only accepted from peers; ztunnel's
    /// own identity is canonical.
    Extended {
        trust_domain: Strng,
        namespace: Strng,
        service_account: Strng,
        id: Strng,
    },
}

impl EncodeLabelValue for Identity {
    fn encode(&self, writer: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
        writer.write_str(&self.to_string())
    }
}

impl serde::Serialize for Identity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_string().serialize(serializer)
    }
}

impl FromStr for Identity {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Identity::parse(s, *EXTENDED_SPIFFE_IDS)
    }
}

impl Identity {
    fn parse(s: &str, extended: bool) -> Result<Self, Error> {
        const URI_PREFIX: &str = "spiffe://";
        const SERVICE_ACCOUNT: &str = "sa";
        const NAMESPACE: &str = "ns";
        if !s.starts_with(URI_PREFIX) {
            return Err(Spiffe(s.to_string()));
        }
        let split: Vec<_> = s[URI_PREFIX.len()..].split('/').collect();
        if split.len() == 5 && split[1] == NAMESPACE && split[3] == SERVICE_ACCOUNT {
            return Ok(Identity::Spiffe {
                trust_domain: split[0].into(),
                namespace: split[2].into(),
                service_account: split[4].into(),
            });
        }
        if !extended {
            return Err(Spiffe(s.to_string()));
        }
        // Comparing with `s` rejects IDs the `spiffe` crate normalizes, such as an upper-case
        // trust domain.
        let parsed = spiffe::SpiffeId::new(s).map_err(|_| Spiffe(s.to_string()))?;
        if parsed.to_string() != s || parsed.path().is_empty() {
            return Err(Spiffe(s.to_string()));
        }
        match workload_segments(parsed.path()) {
            Some((ns, sa)) => Ok(Identity::Extended {
                trust_domain: parsed.trust_domain_name().into(),
                namespace: ns.into(),
                service_account: sa.into(),
                id: s.into(),
            }),
            None => Err(Spiffe(s.to_string())),
        }
    }
}

/// The `ns` and `sa` values of an extended ID path. See [`Identity::Extended`].
fn workload_segments(path: &str) -> Option<(&str, &str)> {
    let mut segments = path.split('/').skip(1);
    let (mut ns, mut sa) = (None, None);
    while let Some(segment) = segments.next() {
        let slot = match segment {
            "ns" if sa.is_none() => &mut ns,
            "sa" if ns.is_some() => &mut sa,
            "ns" | "sa" => return None,
            _ => continue,
        };
        let value = segments.next().filter(|v| !matches!(*v, "ns" | "sa"))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    Some((ns?, sa?))
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Identity::Spiffe {
                trust_domain,
                namespace,
                service_account,
            } => write!(
                f,
                "spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}"
            ),
            Identity::Extended { id, .. } => f.write_str(id),
        }
    }
}

impl Identity {
    pub fn from_parts(td: Strng, ns: Strng, sa: Strng) -> Identity {
        Identity::Spiffe {
            trust_domain: td,
            namespace: ns,
            service_account: sa,
        }
    }

    pub fn to_strng(self: &Identity) -> Strng {
        match self {
            Identity::Spiffe {
                trust_domain,
                namespace,
                service_account,
            } => strng::format!("spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}"),
            Identity::Extended { id, .. } => id.clone(),
        }
    }

    pub fn trust_domain(&self) -> &Strng {
        match self {
            Identity::Spiffe { trust_domain, .. } | Identity::Extended { trust_domain, .. } => {
                trust_domain
            }
        }
    }

    pub fn namespace(&self) -> &Strng {
        match self {
            Identity::Spiffe { namespace, .. } | Identity::Extended { namespace, .. } => namespace,
        }
    }

    pub fn service_account(&self) -> &Strng {
        match self {
            Identity::Spiffe {
                service_account, ..
            }
            | Identity::Extended {
                service_account, ..
            } => service_account,
        }
    }

    /// Secure naming check of this peer identity. A canonical `expected` (from WDS) matches on
    /// trust domain, namespace and service account; any other `expected` must be equal.
    pub fn matches_expected(&self, expected: &Identity) -> bool {
        match expected {
            Identity::Spiffe { .. } => {
                self.trust_domain() == expected.trust_domain()
                    && self.namespace() == expected.namespace()
                    && self.service_account() == expected.service_account()
            }
            _ => self == expected,
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl Default for Identity {
    fn default() -> Self {
        const SERVICE_ACCOUNT: &str = "ztunnel";
        const NAMESPACE: &str = "istio-system";
        Identity::Spiffe {
            trust_domain: DEFAULT_TRUST_DOMAIN.into(),
            namespace: NAMESPACE.into(),
            service_account: SERVICE_ACCOUNT.into(),
        }
    }
}

#[async_trait]
pub trait CaClientTrait: Send + Sync {
    async fn fetch_certificate(&self, key: &CacheKey) -> Result<tls::WorkloadCertificate, Error>;
}

/// Cache key for [`SecretManager`].
///
/// [`CacheKey::Identity`] gives all workloads with one SPIFFE identity one
/// shared entry. Per-identity issuers (Istio CA) use this variant.
///
/// [`CacheKey::Workload`] keys the entry by (identity, pod UID). Per-workload
/// issuers (the SPIFFE Broker: istio/ztunnel#1936, istio/istio#42339) need
/// the pod on every fetch, including background refreshes. The `workload`
/// field carries that context as payload. Hash/Eq exclude it, so it does not
/// change the key and needs no side table.
///
/// The payload must be a pure function of (id, uid). The map keeps the first
/// inserted key and ignores the payload of later lookups.
#[derive(Educe, Debug, Clone, Eq)]
#[educe(PartialEq, Hash)]
pub enum CacheKey {
    Identity(Identity),
    Workload {
        id: Identity,
        uid: Strng,
        #[educe(Hash(ignore), PartialEq(ignore))]
        workload: Arc<WorkloadInfo>,
    },
}

impl CacheKey {
    pub fn identity(&self) -> &Identity {
        match self {
            CacheKey::Identity(id) => id,
            CacheKey::Workload { id, .. } => id,
        }
    }
}

impl fmt::Display for CacheKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            CacheKey::Identity(id) => write!(f, "{id}"),
            // Print identity and pod UID only, never the payload.
            CacheKey::Workload { id, uid, .. } => write!(f, "{id} (uid={uid})"),
        }
    }
}

#[derive(PartialOrd, PartialEq, Eq, Ord, Debug, Copy, Clone)]
pub enum Priority {
    // Needs to be in the order of the lowest priority.
    Background,
    Warmup,
    RealTime,
}

// Arguably this type is overloaded - it's used both for internal bookkeeping and reporting state
// to /config_dump (collect_certs). It may be the case we'll wont to fork off a similar copy in the
// future.
#[derive(Debug)]
pub enum CertState {
    // Should happen only on the first request for an Identity.
    Initializing(Priority),
    Available(Arc<tls::WorkloadCertificate>),
    // The last attempt to fetch the certificate has failed and there is no previous certificate
    // available.
    //
    // In the future it may also mean that the last available certificate has expired. Note that
    // this shouldn't change the semantics, strictly speaking - there always is a chance that the
    // certificate will expire before it is used by the caller.
    Unavailable(Error),
}

// Represents a watch::channel storing the certificate state. Contains None only during the first
// request to the CaClient.
struct CertChannel {
    // The initial value must be the last seen value, otherwise fetch_certificate may wait for the
    // certificate to refresh instead of returning a cached one. Since the Receiver is never used
    // directly (it is cloned out of here before reading) this never changes.
    rx: watch::Receiver<CertState>,
    // This struct is referenced by SecretManager, it contains both channel ends: the receiver
    // (used on the SecretManager side) and the sender (used by the background refreshing task).
    // While this makes the code simpler, do note that it makes it impossible to use sender closure
    // as an indication of the background task failing.
    tx: watch::Sender<CertState>,

    // RAII guard for the cert_expiry_timestamp_seconds metric series.
    // `None` until the first certificate is fetched from the CA.
    expiry_metric: Option<MetricGuard>,
}

impl CertChannel {
    /// Update the expiry metric for this channel's certificate, creating the guard on first call.
    fn set_expiry(
        &mut self,
        expiry: i64,
        family: &Family<CertExpiryLabels, Gauge>,
        key: &CacheKey,
    ) {
        match &self.expiry_metric {
            Some(guard) => guard.set(expiry),
            None => {
                let guard = MetricGuard::new(family, CertExpiryLabels::from_cache_key(key));
                guard.set(expiry);
                self.expiry_metric = Some(guard);
            }
        }
    }
}

/// Removes the cert_expiry_timestamp_seconds series from the metric registry on drop.
/// Ties the metric lifetime to the [`CertChannel`] that owns it: when the channel is
/// removed from the cache (via `forget_key`), the metric is automatically cleaned up.
struct MetricGuard {
    family: Family<CertExpiryLabels, Gauge>,
    labels: CertExpiryLabels,
}

impl MetricGuard {
    fn new(family: &Family<CertExpiryLabels, Gauge>, labels: CertExpiryLabels) -> Self {
        Self {
            family: family.clone(),
            labels,
        }
    }

    fn set(&self, value: i64) {
        self.family.get_or_create(&self.labels).set(value);
    }
}

impl Drop for MetricGuard {
    fn drop(&mut self) {
        self.family.remove(&self.labels);
    }
}

#[derive(Eq, PartialEq)]
struct PendingPriority(Priority, Instant);

impl Ord for PendingPriority {
    // Lexicographical comparison but reverse the second component (Instant).
    fn cmp(&self, other: &Self) -> Ordering {
        match self.0.cmp(&other.0) {
            Ordering::Equal => other.1.cmp(&self.1),
            ne => ne,
        }
    }
}

impl PartialOrd for PendingPriority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// Implements the actual logic behind SecretManager.
struct Worker {
    client: Box<dyn CaClientTrait>,
    // For now, certificates contain SystemTime so we need to convert it to Instant. Using Converter
    // allows us to work on Instants without referring to the current SystemTime, which allows for
    // time control in unit tests.
    //
    // TODO: Change tls::Certs to use Instant instead of SystemTime.
    time_conv: crate::time::Converter,
    // Maps each cache key to its certificate state (see [`CacheKey`]).
    certs: Mutex<HashMap<CacheKey, CertChannel>>,
    // How many concurrent fetch_certificate calls can be pending at a time.
    concurrency: u16,
    metrics: Arc<IdentityMetrics>,
}

impl Worker {
    fn new(
        client: Box<dyn CaClientTrait>,
        requests: mpsc::Receiver<Request>,
        cfg: SecretManagerConfig,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        if cfg.concurrency == 0 {
            panic!("concurrency cannot be 0, operations would block forever");
        }
        let worker = Arc::new(Self {
            client,
            time_conv: cfg.time_conv,
            concurrency: cfg.concurrency,
            certs: Default::default(),
            metrics: cfg.metrics,
        });

        // Process requests in the background. The task will terminate on its own when the
        // identities channel is dropped.
        let w = worker.clone();
        (worker, tokio::spawn(async move { w.run(requests).await }))
    }

    async fn has_key(&self, key: &CacheKey) -> bool {
        self.certs.lock().await.contains_key(key)
    }

    // Manages certificate updates. Since all the work is done in a single task, the code is
    // lock-free. This is OK as the code is I/O bound so we don't need the extra parallelism.
    async fn run(&self, mut requests: mpsc::Receiver<Request>) {
        use futures::StreamExt;
        use futures::stream::FuturesUnordered;

        #[derive(Eq, PartialEq)]
        enum Fetch {
            Processing,
            Forgetting,
        }

        // A set of futures refreshing the certificates. Each future completes with the cache key
        // for which it was invoked and a resulting certificate or error.
        let mut fetches = FuturesUnordered::new();
        // The set of cache keys for which there are pending fetches. Elements of `fetches` and
        // `processing` correspond to each other.
        let mut processing: HashMap<CacheKey, Fetch> = HashMap::new();
        // Cache keys for which we will need to refresh certificates in the future, ordered by the
        // priority and time at which the refresh needs to happen.
        //
        // Note that while the sorting criteria may seem too simple, it is in fact correct due to
        // the specifics of values inserted. Only Background priority items are ever inserted into
        // the future, for all other priorities Instant::now() is used as the scheduled time of the
        // refresh. In other words, at any point in time, there are no high-priority
        // (not Background) items scheduled to run in the future.
        let mut pending: KeyedPriorityQueue<CacheKey, PendingPriority> = KeyedPriorityQueue::new();
        // The set of pending cache keys with backoffs (i.e. pending requests that have already failed at least once).
        // Basically, each cert fetch attempt gets its own backoff.
        // This avoids delays where a failing fetch for one workload needlessly stalls the refetch
        // for other workloads. Kept separate from the `pending` KeyedPriorityKey for convenience.
        let mut pending_backoffs_by_key: HashMap<CacheKey, ExponentialBackoff> = HashMap::new();

        'main: loop {
            let next = pending.peek().map(|(_, PendingPriority(_, ts))| *ts);
            tokio::select! {
                // Handle requests from SecretManager. Those are generally split between the
                // client-side processing (operations on the `certs` map) and the worker-side
                // processing (receiving the relevant request and taking action on it). The order
                // of processing of requests here may not match with the order the `certs` map was
                // processed by clients: it is possible for concurrent calls fetch_certificate
                // (id) and forget_certificate(id) to result in id not being present in the `certs`
                // map, but the Fetch and Forget requests arriving in the reverse order in the
                // worker here.
                //
                // For that reason, we check the `certs` map (via the has_key call) before processing
                // each request to decide if it's still relevant. After the check we are free to
                // not worry about ordering and proceed with handling the request - a contradicting
                // call made later by the client would result in another request being delivered to
                // the worker.
                res = requests.recv() => match res {
                    Some(Request::Fetch(key, pri)) => {
                        if !self.has_key(&key).await {
                            // Nobody interested in the key anymore, do nothing.
                            continue 'main;
                        }
                        match processing.get(&key) {
                            None => {
                                push_increase(&mut pending, key, PendingPriority(pri, Instant::now()));
                            },
                            Some(Fetch::Forgetting) => {
                                // Once the associated future completes, the result will be dropped
                                // instead of communicated back to the `certs` map and queued for
                                // refresh.
                                processing.insert(key, Fetch::Processing);
                            },
                            Some(Fetch::Processing) => (),
                        }
                    },
                    Some(Request::Forget(key)) => {
                        // A forget destroys the entry, so its retry backoff dies with
                        // it. Remove before the has_key check so a forgotten key never
                        // keeps backoff state.
                        pending_backoffs_by_key.remove(&key);
                        if self.has_key(&key).await {
                            // After the forget was queued, there was another request to start
                            // managing the key. Do nothing.
                            continue 'main;
                        }

                        match processing.get(&key) {
                            None => {
                                pending.remove(&key);
                            },
                            Some(Fetch::Processing) => {
                                processing.insert(key, Fetch::Forgetting);
                            },
                            Some(Fetch::Forgetting) => (),
                        }
                    },
                    None => break 'main,
                },

                // Handle fetch results.
                Some((key, res)) = fetches.next() => {
                    tracing::trace!(id = %key, "fetch complete");
                    match processing.remove(&key) {
                        Some(Fetch::Processing) => (),
                        Some(Fetch::Forgetting) => continue 'main,
                        None => unreachable!("processing should represent all fetches"),
                    }
                    let (state, refresh_at) = match res {
                        Err(err) => {
                            // Check if we should retain the existing valid certificate
                            let existing_cert_info = self.get_existing_cert_info(&key).await;

                            // Use the next backoff to determine when to retry the fetch and default
                            // to the constant value if the backoff has been reset. In the case of
                            // None we'll use the max_interval to retry the fetch. The max_interval
                            // is set to 150 seconds, otherwise next_backoff will increment the backoff
                            // value based on the current_interval, the multiplier and the randomization_factor
                            // defined earlier. In the case that we hit the max_interval, the 150 second wait
                            // time will continue for a cert until the backoff is reset by a successful fetch.
                            //
                            // The exact formula for how next backoff is calculated, per the backoff crate
                            // documentation (https://docs.rs/backoff/0.4.0/backoff/#enums), is as follows:
                            //
                            // randomized interval =
                            //     retry_interval * (random value in range [1 - randomization_factor, 1 + randomization_factor])
                            //
                            // Note that we are using a backoff-per-unique-key. This is to prevent issues
                            // when a cert cannot be fetched for one workload, but that should not stall
                            // retries for other workloads.

                            let mut keyed_backoff = match pending_backoffs_by_key.remove(&key) {
                                Some(backoff) => {
                                    backoff
                                },
                                None => {
                                    // The backoff strategy used for retrying operations. Sets the initial values for the backoff.
                                    // The values are chosen to be reasonable for the CA client to be able to recover from transient
                                    // errors.
                                    ExponentialBackoff {
                                        initial_interval: Duration::from_millis(500),
                                        current_interval: Duration::from_secs(1),
                                        // The maximum interval is set to 150 seconds, which is the maximum time the backoff will
                                        // wait to retry a cert again.
                                        max_interval: CERT_REFRESH_FAILURE_RETRY_DELAY_MAX_INTERVAL,
                                        multiplier: 2.0,
                                        randomization_factor: 0.2,
                                        ..Default::default()
                                    }
                                }
                            };
                            let retry_delay = keyed_backoff.next_backoff().unwrap_or(CERT_REFRESH_FAILURE_RETRY_DELAY_MAX_INTERVAL);
                            // Store the per-key backoff, we're gonna retry.
                            pending_backoffs_by_key.insert(key.clone(), keyed_backoff);
                            let refresh_at = Instant::now() + retry_delay;

                            match existing_cert_info {
                                // we do have a valid existing certificate, schedule retry
                                Some((valid_cert, cert_expiry_instant)) => {
                                    let effective_refresh_at = std::cmp::min(refresh_at, cert_expiry_instant);
                                    tracing::info!(id = %key, "certificate renewal failed ({err}); retaining existing valid certificate until {:?}; next retry at {:?}", cert_expiry_instant, effective_refresh_at);
                                    (CertState::Available(valid_cert), effective_refresh_at)
                                },
                                // we don't have a valid existing certificate
                                None => {
                                    tracing::warn!(id = %key, "certificate fetch failed ({err}) and no valid existing certificate; will retry in {retry_delay:?} (backoff capped at {CERT_REFRESH_FAILURE_RETRY_DELAY_MAX_INTERVAL:?})");
                                    (CertState::Unavailable(err), refresh_at)
                                }
                            }
                        },
                        Ok(certs) => {
                             tracing::debug!(id = %key, "certificate fetch succeeded");
                            // Reset (pop and drop) the backoff on success.
                            pending_backoffs_by_key.remove(&key);
                            let certs: tls::WorkloadCertificate = certs; // Type annotation.
                            let refresh_at = self.time_conv.system_time_to_instant(certs.refresh_at());
                            let refresh_at = if let Some(t) = refresh_at {
                                t.into()
                            } else {
                                // Malformed certificate (not_after is way too much into the
                                // past or the future). Queue another refresh soon.
                                //
                                // TODO: This is a bit inconsistent since we still return the
                                // certificate to the caller successfully. Basically the
                                // behavior is silly, but simple and avoid panics in time math.
                                // We'll try to get rid of the SystemTime <-> Instant
                                // conversion here, so for now leaving the code as is.
                                Instant::now()
                            };

                            (CertState::Available(Arc::new(certs)), refresh_at)
                        },
                    };
                    if self.update_certs(&key, state).await {
                        push_increase(&mut pending, key, PendingPriority(Priority::Background, refresh_at));
                    }
                },
                // Initiate the next fetch.
                true = maybe_sleep_until(next), if fetches.len() < self.concurrency as usize => {
                    let (key, _) = pending.pop().expect("pending should always have an element at this point");
                    processing.insert(key.clone(), Fetch::Processing);
                    fetches.push(async move {
                        let res = self.client.fetch_certificate(&key).await;
                        (key, res)
                    });
                },
            };
        }
        // SecretManager dropped, drain remaining requests and terminate background processing.
        while fetches.next().await.is_some() {}
    }

    // Returns whether the cache key is still managed.
    async fn update_certs(&self, key: &CacheKey, certs: CertState) -> bool {
        // Both errors (lack of entry in the `certs` map and a send error) are handled the same way
        // (by returning false): either (a) there was no entry in the `certs` map due to a
        // forget_certificate call some time ago or (b) a forget_certificate call was made and
        // finished just after the lock was released (but before certs was sent)
        match self.certs.lock().await.get_mut(key) {
            Some(state) => {
                if let CertState::Available(ref cert) = certs {
                    let expiry = cert
                        .cert
                        .expiration()
                        .not_after
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    state.set_expiry(expiry, &self.metrics.cert_expiry_timestamp_seconds, key);
                }
                state.tx.send(certs).expect("state.rx cannot be gone");
                true
            }
            None => false,
        }
    }

    /// Returns existing valid certificate and its expiry time, or None if unavailable/expired
    async fn get_existing_cert_info(
        &self,
        key: &CacheKey,
    ) -> Option<(Arc<tls::WorkloadCertificate>, Instant)> {
        if let Some(cert_channel) = self.certs.lock().await.get(key) {
            match &*cert_channel.rx.borrow() {
                CertState::Available(cert) => {
                    let now = self
                        .time_conv
                        .instant_to_system_time(std::time::Instant::now());
                    if let Some(now) = now {
                        let cert_expiry = cert.cert.expiration().not_after;

                        if now < cert_expiry {
                            if let Some(expiry_instant) =
                                self.time_conv.system_time_to_instant(cert_expiry)
                            {
                                tracing::debug!(id = %key, "existing certificate valid until {:?}", cert_expiry);
                                return Some((cert.clone(), expiry_instant.into()));
                            }
                        } else {
                            tracing::debug!(id = %key, "existing certificate expired at {:?}", cert_expiry);
                        }
                    }
                }
                _ => {
                    tracing::debug!(id = %key, "no valid certificate available to retain");
                }
            }
        }
        None
    }
}

// tokio::select evaluates each pattern before checking the (optional) associated condition. Work
// around that by returning false to fail the pattern match when sleep is not viable.
async fn maybe_sleep_until(till: Option<Instant>) -> bool {
    match till {
        Some(till) => {
            sleep_until(till).await;
            true
        }
        None => false,
    }
}

enum Request {
    Fetch(CacheKey, Priority),
    Forget(CacheKey),
}

pub struct SecretManagerConfig {
    time_conv: crate::time::Converter,
    concurrency: u16,
    metrics: Arc<IdentityMetrics>,
}

// push_increase pushes an item onto the queue if its not present, otherwise updates the priority to the
// max of (current, new).
fn push_increase<TKey: Hash + Eq, TPriority: Ord>(
    kp: &mut KeyedPriorityQueue<TKey, TPriority, RandomState>,
    key: TKey,
    priority: TPriority,
) {
    if kp.get_priority(&key).is_none_or(|p| priority > *p) {
        kp.push(key, priority);
    }
}

/// SecretManager provides a wrapper around a CaClient with caching.
#[derive(Clone)]
pub struct SecretManager {
    worker: Arc<Worker>,
    // Channel to which worker requests are sent. A Fetch key must have an entry in the
    // worker's certs map, which is where the result is read from. A Forget key was
    // already removed from the map; the worker re-checks the map to confirm.
    requests: mpsc::Sender<Request>,
}

impl fmt::Debug for SecretManager {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretManager").finish()
    }
}

impl SecretManager {
    pub async fn new(cfg: Arc<crate::config::Config>) -> Result<Self, Error> {
        let caclient = CaClient::new(
            cfg.ca_address
                .clone()
                .expect("ca_address must be set to use CA"),
            cfg.alt_ca_hostname.clone(),
            cfg.ca_root_cert.clone(),
            cfg.auth.clone(),
            cfg.proxy_mode == ProxyMode::Shared,
            cfg.secret_ttl.as_secs().try_into().unwrap_or(60 * 60 * 24),
            cfg.workload_key_algorithm,
            cfg.ca_headers.vec.clone(),
        )
        .await?;
        Ok(Self::new_with_client(caclient))
    }

    pub fn new_with_client<C: 'static + CaClientTrait>(client: C) -> Self {
        Self::new_internal(
            Box::new(client),
            SecretManagerConfig {
                time_conv: crate::time::Converter::new(),
                concurrency: 8,
                metrics: Arc::new(IdentityMetrics::default()),
            },
        )
        .0
    }

    fn new_internal(
        client: Box<dyn CaClientTrait>,
        cfg: SecretManagerConfig,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(10);
        let (worker, handle) = Worker::new(client, rx, cfg);
        (
            Self {
                worker,
                requests: tx,
            },
            handle,
        )
    }

    pub fn cert_metrics(&self) -> &IdentityMetrics {
        &self.worker.metrics
    }

    async fn post(&self, req: Request) {
        if let Err(e) = self.requests.send(req).await {
            unreachable!("SecretManager worker died: {e}");
        }
    }

    async fn start_fetch(
        &self,
        id: &Identity,
        pri: Priority,
    ) -> Result<watch::Receiver<CertState>, Error> {
        self.start_fetch_key(CacheKey::Identity(id.clone()), pri)
            .await
    }

    async fn start_fetch_key(
        &self,
        key: CacheKey,
        pri: Priority,
    ) -> Result<watch::Receiver<CertState>, Error> {
        let mut certs = self.worker.certs.lock().await;
        match certs.get(&key) {
            // Key found in cache and is already being refreshed. Bump the priority if needed.
            Some(st) => {
                let rx = st.rx.clone();
                drop(certs);

                if let Some(existing_pri) = init_pri(&rx)
                    && pri > existing_pri
                {
                    self.post(Request::Fetch(key, pri)).await;
                }
                Ok(rx)
            }
            // New key, start managing it and return the newly created channel.
            None => {
                let (tx, rx) = watch::channel(CertState::Initializing(pri));
                certs.insert(
                    key.clone(),
                    CertChannel {
                        rx: rx.clone(),
                        tx,
                        expiry_metric: None,
                    },
                );
                drop(certs);
                // Notify the background worker to start refreshing the certificate.
                self.post(Request::Fetch(key, pri)).await;
                Ok(rx)
            }
        }
    }

    async fn wait(
        &self,
        mut rx: watch::Receiver<CertState>,
    ) -> Result<Arc<tls::WorkloadCertificate>, Error> {
        loop {
            tokio::select! {
                // Wait for the initial value if not ready yet.
                res = rx.changed() => match res {
                    Ok(()) => match *rx.borrow() {
                        CertState::Unavailable(ref err) => return Err(err.to_owned()),
                        CertState::Available(ref certs) => return Ok(certs.to_owned()),
                        // Another call bumped up the priority, but still fetching the first
                        // certificate.
                        CertState::Initializing(_) => (),
                    },
                    Err(_) => return Err(Error::Forgotten),
                },
                // Ideally we'd detect it by rx.changed() failing above, but making sure that senders
                // are owned by the background worker (and so drop on panic/other error) complicates
                // the code.
                _ = self.requests.closed() => unreachable!("SecretManager worker died: requests channel is closed"),
            }
        }
    }

    pub async fn fetch_certificate_pri(
        &self,
        id: &Identity,
        pri: Priority,
    ) -> Result<Arc<tls::WorkloadCertificate>, Error> {
        // This method is intentionally left simple, since unit tests are based on start_fetch
        // and wait. Any changes should go to one of those two methods, and if that proves
        // impossible - unit testing strategy may need to be rethinked.
        self.wait(self.start_fetch(id, pri).await?).await
    }

    pub async fn fetch_certificate(
        &self,
        id: &Identity,
    ) -> Result<Arc<tls::WorkloadCertificate>, Error> {
        self.fetch_certificate_pri(id, Priority::RealTime).await
    }

    /// Fetches (or waits for) the certificate for one workload.
    ///
    /// The entry is cached under [`CacheKey::Workload`]. Two workloads that
    /// share an identity each get their own entry. The key carries the
    /// workload context that per-workload issuers need on every fetch.
    ///
    /// Per-identity issuers (Istio CA) must use
    /// [`SecretManager::fetch_certificate`] instead.
    pub async fn fetch_certificate_by_workload(
        &self,
        id: &Identity,
        workload: Arc<WorkloadInfo>,
        uid: Strng,
    ) -> Result<Arc<tls::WorkloadCertificate>, Error> {
        let key = CacheKey::Workload {
            id: id.clone(),
            uid,
            workload,
        };
        self.wait(self.start_fetch_key(key, Priority::RealTime).await?)
            .await
    }

    pub async fn forget_certificate(&self, id: &Identity) {
        // TODO: consider keeping the cert around for a minute or so to avoid churn
        // We would ideally drop any pending or new requests to rotate.
        //
        // Removes the identity-keyed entry only. Workload-keyed entries are
        // removed by forget_certificate_by_workload.
        self.forget_key(CacheKey::Identity(id.clone())).await
    }

    /// Removes the [`CacheKey::Workload`] entry for `(id, uid)`. All other
    /// entries for the identity stay. The arguments mirror
    /// [`SecretManager::fetch_certificate_by_workload`] so the lookup is a
    /// direct remove; Hash/Eq ignore the workload payload.
    pub async fn forget_certificate_by_workload(
        &self,
        id: &Identity,
        workload: Arc<WorkloadInfo>,
        uid: Strng,
    ) {
        self.forget_key(CacheKey::Workload {
            id: id.clone(),
            uid,
            workload,
        })
        .await
    }

    async fn forget_key(&self, key: CacheKey) {
        if self.worker.certs.lock().await.remove(&key).is_some() {
            self.post(Request::Forget(key)).await;
        }
    }

    // TODO(qfel): It would be much nicer to have something like map_certs returning an iterator,
    // but due to locking that would require a self-referential type.
    pub async fn collect_certs<R>(&self, f: impl Fn(&CacheKey, &CertState) -> R) -> Vec<R> {
        let mut ret = Vec::new();
        for (key, chan) in self.worker.certs.lock().await.iter() {
            ret.push(f(key, &chan.rx.borrow()));
        }
        ret
    }
}

// Matches CertState::Initializing(pri) from a Receiver, wrapped in a function to make borrow
// lifetimes more manageable.
fn init_pri(rx: &watch::Receiver<CertState>) -> Option<Priority> {
    match *rx.borrow() {
        CertState::Initializing(pri) => Some(pri),
        _ => None,
    }
}

#[cfg(any(test, feature = "testing"))]
pub mod mock {
    use std::{
        sync::Arc,
        time::{Duration, SystemTime},
    };

    use crate::identity::caclient::mock::{self, CaClient as MockCaClient};

    use super::SecretManager;
    use crate::identity::metrics::Metrics as IdentityMetrics;

    pub struct Config {
        pub cert_lifetime: Duration,
        pub fetch_latency: Duration,
        pub epoch: Option<SystemTime>,
    }

    pub fn new_secret_manager(cert_lifetime: Duration) -> Arc<SecretManager> {
        new_secret_manager_cfg(Config {
            cert_lifetime,
            fetch_latency: Duration::ZERO,
            epoch: None,
        })
    }

    // There is no need to return Arc, but most callers want one so it simplifies the code - and we
    // don't care about the extra overhead in tests.
    pub fn new_secret_manager_cfg(cfg: Config) -> Arc<SecretManager> {
        let time_conv = crate::time::Converter::new_at(cfg.epoch.unwrap_or_else(SystemTime::now));
        let client = MockCaClient::new(mock::ClientConfig {
            cert_lifetime: cfg.cert_lifetime,
            fetch_latency: cfg.fetch_latency,
            time_conv: time_conv.clone(),
        });
        Arc::new(
            SecretManager::new_internal(
                Box::new(client),
                super::SecretManagerConfig {
                    time_conv,
                    concurrency: 2,
                    metrics: Arc::new(IdentityMetrics::default()),
                },
            )
            .0,
        )
    }

    impl SecretManager {
        pub async fn cache_len(&self) -> usize {
            self.worker.certs.lock().await.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{self, SystemTime, UNIX_EPOCH};

    use matches::assert_matches;

    use crate::identity::caclient::mock::CaClient as MockCaClient;
    use crate::identity::{self, *};
    use crate::strng;

    use super::{mock, *};

    async fn stress_many_ids(sm: Arc<SecretManager>, iterations: u32) {
        for i in 0..iterations {
            let id = identity::Identity::Spiffe {
                trust_domain: "cluster.local".into(),
                namespace: "istio-system".into(),
                service_account: strng::format!("ztunnel{i}"),
            };
            sm.fetch_certificate(&id)
                .await
                .expect("Didn't get a cert as expected.");
        }
    }

    async fn stress_single_id(sm: Arc<SecretManager>, id: Identity, dur: Duration) {
        let start_time = time::Instant::now();
        loop {
            let current_time = time::Instant::now();
            if current_time - start_time > dur {
                break;
            }
            sm.fetch_certificate(&id)
                .await
                .expect("Didn't get a cert as expected.");
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
    }

    async fn verify_cert_updates(sm: Arc<SecretManager>, id: Identity) {
        let current_cert = sm
            .fetch_certificate(&id)
            .await
            .expect("Didn't get a cert as expected.");
        // We should loop until we get a new cert provisioned
        loop {
            let new_cert = sm
                .fetch_certificate(&id)
                .await
                .expect("Didn't get a cert as expected.");

            if current_cert.cert.serial() != new_cert.cert.serial() {
                let new = new_cert.cert.expiration().not_before;
                let old = current_cert.cert.expiration().not_before;
                assert!(old < new, "new cert should be newer");
                return;
            }
            tokio::time::sleep(Duration::from_micros(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_stress_caching() {
        let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let secret_manager = mock::new_secret_manager(Duration::from_millis(50));

        for _n in 0..8 {
            tasks.push(tokio::spawn(stress_many_ids(secret_manager.clone(), 100)));
        }
        let results = futures::future::join_all(tasks).await;
        for result in results.iter() {
            assert!(result.is_ok());
        }
        assert_eq!(100, secret_manager.cache_len().await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_cache_refresh() {
        let test_dur = Duration::from_millis(200);

        let id: Identity = Default::default();

        // Certs added to the cache should be refreshed every 25 millis
        let cert_lifetime = Duration::from_millis(50);
        let secret_manager = mock::new_secret_manager(cert_lifetime);

        // Start spamming fetches for that cert.
        for _n in 0..3 {
            tokio::spawn(stress_single_id(
                secret_manager.clone(),
                id.clone(),
                test_dur,
            ));
        }

        tokio::time::timeout(
            Duration::from_secs(2),
            verify_cert_updates(secret_manager.clone(), id.clone()),
        )
        .await
        .unwrap();
    }

    fn collect_strings<T: IntoIterator>(xs: T) -> Vec<String>
    where
        T::Item: ToString,
    {
        xs.into_iter().map(|x| x.to_string()).collect()
    }

    const NANOSEC: Duration = Duration::from_nanos(1);
    const MILLISEC: Duration = Duration::from_millis(1);
    const SEC: Duration = Duration::from_secs(1);
    const CERT_HALFLIFE: Duration = Duration::from_secs(50);

    // Represents common test case setup.
    struct Test {
        secret_manager: Arc<SecretManager>,
        caclient: MockCaClient,
        worker: tokio::task::JoinHandle<()>,
    }

    impl Test {
        // Deconstructs the Test into the background worker handle. This drops the
        // underlying SecretManager so that the underlying worker should terminate soon after this
        // call.
        fn into_worker(self) -> tokio::task::JoinHandle<()> {
            self.worker
        }

        // Consume the SecretManager and wait for the background worker to finish.
        async fn tear_down(self) {
            self.into_worker().await.unwrap();
        }
    }

    fn setup(concurrency: u16) -> Test {
        // Tests that use this function rely on Tokio's test time pause and auto-advance. It gets a
        // bit tricky so a few things to remember:
        //  - When *all* futures are blocked waiting for a specific time, the runtime will
        //    auto-advance the timer to ~that time.
        //  - Tokio's time functions have millisecond granularity, so sleeping 1ns results in a 1ms
        //    clock skip.
        //  - In practice, sleep calls add some number of microseconds and then round down to the
        //    nearest millisecond. That means eg. sleep(1ms) will advance the timer by 2ms while
        //    sleep(600us) will advance the timer by only 1ms.
        let time_conv = crate::time::Converter::new();
        let caclient = MockCaClient::new(caclient::mock::ClientConfig {
            time_conv: time_conv.clone(),
            fetch_latency: SEC,
            cert_lifetime: 2 * CERT_HALFLIFE,
        });
        let (secret_manager, worker) = SecretManager::new_internal(
            Box::new(caclient.clone()),
            SecretManagerConfig {
                time_conv,
                concurrency,
                metrics: Arc::new(IdentityMetrics::default()),
            },
        );
        Test {
            worker,
            caclient,
            secret_manager: Arc::new(secret_manager),
        }
    }

    fn identity(name: &str) -> Identity {
        Identity::Spiffe {
            trust_domain: "test".into(),
            namespace: "test".into(),
            service_account: name.into(),
        }
    }

    fn identity_n(name: &str, n: u8) -> Identity {
        Identity::Spiffe {
            trust_domain: "test".into(),
            namespace: "test".into(),
            service_account: strng::format!("{name}{n}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_priority() {
        let test = setup(1);

        let requests = vec![
            (identity("id1"), Priority::Background),
            (identity("id2"), Priority::Background),
            (identity("id3"), Priority::Warmup),
            (identity("id4"), Priority::RealTime),
        ];
        let expected = vec![
            identity("id1"),
            identity("id4"),
            identity("id3"),
            identity("id2"),
        ];

        // Capture the start time of the test
        let start = Instant::now();
        let mut tasks = Vec::new();
        for (id, pri) in requests {
            // Force the background worker to proceed as far as possible without sleeping
            // (which happens in CaClient). This is technically not needed before the first
            // SecretManager call but putting it here makes for simpler computation later on.
            tokio::time::sleep(NANOSEC).await;
            let sm = test.secret_manager.clone();
            let rx = sm.start_fetch(&id, pri).await.unwrap();
            tasks.push(tokio::spawn(async move { sm.wait(rx).await }));
            // Now the request has either started (for the first request) or is queued in the
            // background worker.
        }
        // Process all pending requests.
        for result in futures::future::join_all(tasks).await {
            assert_matches!(result, Ok(Ok(_)));
        }

        // Ensure all requests have been issued in the expected order.
        assert_eq!(
            collect_strings(test.caclient.fetches().await),
            collect_strings(&expected),
        );

        test.caclient.clear_fetches().await;
        // Certificates should start refreshing at start + CERT_HALFLIFE, so just before that there
        // should be no new CaClient calls.
        tokio::time::sleep_until(start + CERT_HALFLIFE - MILLISEC).await;
        assert!(test.caclient.fetches().await.is_empty());

        // Each certificate request is delayed by 1ms, and each CaClient call takes 1s. So CaClient
        // calls complete at 1s1ms, 2s2ms, and so on. Wait till the last CaClient call completion +
        // CERT_HALFLIFE to ensure all background refreshes have been issues, and then an extra
        // second to ensure the last one has completed.
        let num_ids = expected.len() as u32;
        tokio::time::sleep_until(start + CERT_HALFLIFE + num_ids * (SEC + MILLISEC) + SEC).await;
        assert_eq!(
            collect_strings(test.caclient.fetches().await),
            collect_strings(&expected),
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_warmup_new() {
        let test = setup(1);

        // Capture the start time of the test
        let mut tasks = Vec::new();
        for i in 1..5 {
            let sm = test.secret_manager.clone();
            tasks.push(tokio::spawn(async move {
                sm.fetch_certificate_pri(&identity_n("warmup-", i), Priority::Warmup)
                    .await
                    .unwrap();
            }));
        }
        // Ensure all requests are executing/queued in the background worker.
        tokio::time::sleep(NANOSEC).await;
        test.secret_manager
            .fetch_certificate_pri(&identity("realtime"), Priority::RealTime)
            .await
            .unwrap();
        assert_eq!(
            collect_strings(test.caclient.fetches().await),
            collect_strings(vec![identity("warmup-1"), identity("realtime")]),
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_warmup_existing() {
        let test = setup(1);

        let mut fetches = Vec::new();
        for i in 1..5 {
            let sm = test.secret_manager.clone();
            fetches.push(tokio::spawn(async move {
                sm.fetch_certificate_pri(&identity_n("warmup-", i), Priority::Warmup)
                    .await
            }));
            // Make sure that fetch order is well-defined (each fetch has a different timestamp).
            // Also ensures that upon exit of the loop, the first fetch is already being processed
            // while the remaining ones have proceeded as far as they could and are now blocked
            // waiting on available workers.
            tokio::time::sleep(MILLISEC).await;
        }
        test.secret_manager
            .fetch_certificate_pri(&identity("warmup-4"), Priority::RealTime)
            .await
            .unwrap();

        assert_eq!(
            collect_strings(test.caclient.fetches().await),
            collect_strings(vec![identity("warmup-1"), identity("warmup-4")]),
        );

        for result in futures::future::join_all(fetches).await {
            assert_matches!(result, Ok(Ok(_)));
        }
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_duplicate_requests() {
        let test = setup(1);
        let id = identity("id1");
        let mut rxs = Vec::new();
        for _ in 1..5 {
            let rx = test
                .secret_manager
                .start_fetch(&id, Priority::RealTime)
                .await
                .unwrap();
            rxs.push(rx);
        }
        let mut rxs_iter = rxs.into_iter();
        let want = test
            .secret_manager
            .wait(rxs_iter.next().unwrap())
            .await
            .unwrap();
        for rx in rxs_iter {
            let got = test.secret_manager.wait(rx).await.unwrap();
            assert!(Arc::ptr_eq(&want, &got));
        }
        assert_eq!(test.caclient.fetches().await.len(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_concurrency() {
        let start = Instant::now();
        let test = setup(4);
        let mut futs = Vec::new();
        for i in 0..4 {
            let id = identity_n("id-", i);
            futs.push(async {
                let id2: Identity = id;
                test.secret_manager
                    .fetch_certificate_pri(&id2, Priority::RealTime)
                    .await
            });
        }
        for result in futures::future::join_all(futs).await {
            assert_matches!(result, Ok(_));
        }
        assert_eq!(Instant::now().duration_since(start), SEC);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_unused_cleanup() {
        setup(1).tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_pending() {
        let test = setup(1);
        let start = Instant::now();
        let sm = test.secret_manager.clone();

        let fetch = tokio::spawn(async move { sm.fetch_certificate(&identity("test")).await });
        // Proceed the fetch till it blocks waiting for the worker.
        tokio::time::sleep_until(start + NANOSEC).await;
        test.secret_manager
            .forget_certificate(&identity("test"))
            .await;

        assert_eq!(test.secret_manager.cache_len().await, 0);
        assert_matches!(fetch.await.unwrap(), Err(Error::Forgotten));
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget() {
        let test = setup(1);
        let _start = Instant::now();
        let sm = test.secret_manager.clone();

        let fetch = tokio::spawn(async move { sm.fetch_certificate(&identity("test")).await });
        let _ = fetch.await.unwrap();
        assert_eq!(test.secret_manager.cache_len().await, 1);
        test.secret_manager
            .forget_certificate(&identity("test"))
            .await;

        assert_eq!(test.secret_manager.cache_len().await, 0);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_backoff_resets_on_successful_fetch_after_failure() {
        let mut test = setup(1);
        let id = identity("test");
        let sm = test.secret_manager.clone();
        test.caclient.set_error(true).await;
        assert!(sm.fetch_certificate(&id).await.is_err());
        test.caclient.set_error(false).await;
        assert!(sm.fetch_certificate(&id).await.is_err());
        tokio::time::sleep(SEC * 3).await;
        assert!(sm.fetch_certificate(&id).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn test_get_existing_cert_info_basic() {
        let test = setup(1);
        let id = identity("basic-test");
        let info = test
            .secret_manager
            .worker
            .get_existing_cert_info(&CacheKey::Identity(id))
            .await;
        assert!(info.is_none());

        // cleanup
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_certificate_retention_on_refresh_failure() {
        let mut test = setup(1);
        let id = identity("retention-test");
        let start = Instant::now();

        // get initial certificate
        let initial_cert = test.secret_manager.fetch_certificate(&id).await.unwrap();
        let initial_serial = initial_cert.cert.serial().clone();
        let initial_fetch_count = test.caclient.fetches().await.len();

        // simulate ca errors
        test.caclient.set_error(true).await;
        assert!(
            test.caclient
                .fetch_certificate(&CacheKey::Identity(id.clone()))
                .await
                .is_err()
        );

        // wait for background refresh
        tokio::time::sleep_until(start + CERT_HALFLIFE + SEC).await;

        // verify background refresh was attempted and valid certs were retained
        let post_refresh_fetch_count = test.caclient.fetches().await.len();
        let current_cert = test.secret_manager.fetch_certificate(&id).await.unwrap();
        let current_serial = current_cert.cert.serial().clone();

        assert!(post_refresh_fetch_count > initial_fetch_count);
        assert_eq!(initial_serial, current_serial);

        test.tear_down().await;
    }

    fn workload_info(name: &str) -> Arc<WorkloadInfo> {
        Arc::new(WorkloadInfo::new(
            name.to_string(),
            "test".to_string(),
            "test".to_string(),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn test_workload_keyed_certs_are_per_pod() {
        let test = setup(2);
        let id = identity("shared-sa");

        let cert_a = test
            .secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-a"), "uid-a".into())
            .await
            .unwrap();
        let cert_b = test
            .secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-b"), "uid-b".into())
            .await
            .unwrap();

        // Two workloads sharing one identity get their own cache entries and
        // their own certificates.
        assert_eq!(test.secret_manager.cache_len().await, 2);
        assert!(!Arc::ptr_eq(&cert_a, &cert_b));
        assert_ne!(cert_a.cert.serial(), cert_b.cert.serial());

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_workload_keyed_cert_rotation_carries_workload() {
        let test = setup(1);
        let id = identity("rotation");
        let wl = workload_info("pod-a");
        let uid: Strng = "uid-a".into();
        let start = Instant::now();

        let initial = test
            .secret_manager
            .fetch_certificate_by_workload(&id, wl.clone(), uid.clone())
            .await
            .unwrap();

        // The background refresh fires at the certificate half-life. The mock
        // fetch takes 1s (fetch_latency), so by half-life + 3s the rotated
        // certificate must be in the cache.
        tokio::time::sleep_until(start + CERT_HALFLIFE + 3 * SEC).await;

        let rotated = test
            .secret_manager
            .fetch_certificate_by_workload(&id, wl.clone(), uid.clone())
            .await
            .unwrap();
        assert_ne!(initial.cert.serial(), rotated.cert.serial());

        // The initial fetch and every background refresh must carry the
        // per-workload key. A per-workload issuer needs it on every fetch.
        let fetches = test.caclient.fetches().await;
        assert!(
            fetches.len() >= 2,
            "expected a background refresh, got {fetches:?}"
        );
        for key in &fetches {
            match key {
                CacheKey::Workload {
                    id: kid,
                    uid: kuid,
                    workload: kwl,
                } => {
                    assert_eq!(kid, &id);
                    assert_eq!(kuid, &uid);
                    assert_eq!(kwl, &wl);
                }
                CacheKey::Identity(_) => panic!("fetch used identity-only key: {key}"),
            }
        }

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_certificate_leaves_workload_entries() {
        let test = setup(2);
        let id = identity("forget-identity");
        let other = identity("other");

        test.secret_manager.fetch_certificate(&id).await.unwrap();
        test.secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-a"), "uid-a".into())
            .await
            .unwrap();
        test.secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-b"), "uid-b".into())
            .await
            .unwrap();
        test.secret_manager.fetch_certificate(&other).await.unwrap();
        assert_eq!(test.secret_manager.cache_len().await, 4);

        // Forgetting the identity removes the identity-keyed entry only. The
        // workload-keyed entries have their own removal path.
        test.secret_manager.forget_certificate(&id).await;
        assert_eq!(test.secret_manager.cache_len().await, 3);

        // The worker stops refreshes for the forgotten key only. Advance past
        // the refresh point: no identity-keyed fetch for `id`, while its
        // workload-keyed entries and `other` keep refreshing.
        let fetches_before = test.caclient.fetches().await.len();
        tokio::time::sleep(CERT_HALFLIFE + 3 * SEC).await;
        let fetches = test.caclient.fetches().await;
        let after = &fetches[fetches_before..];
        assert!(
            after
                .iter()
                .all(|k| !matches!(k, CacheKey::Identity(kid) if kid == &id)),
            "forgotten identity entry must not refresh: {fetches:?}"
        );
        assert!(
            after
                .iter()
                .any(|k| matches!(k, CacheKey::Workload { id: kid, .. } if kid == &id)),
            "workload entries for the identity must keep refreshing: {fetches:?}"
        );
        assert!(
            after.iter().any(|k| k.identity() == &other),
            "other identity must keep refreshing: {fetches:?}"
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_certificate_by_workload_is_per_pod() {
        let test = setup(2);
        let id = identity("forget-one-pod");
        let uid_a: Strng = "uid-a".into();

        test.secret_manager.fetch_certificate(&id).await.unwrap();
        test.secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-a"), uid_a.clone())
            .await
            .unwrap();
        test.secret_manager
            .fetch_certificate_by_workload(&id, workload_info("pod-b"), "uid-b".into())
            .await
            .unwrap();
        assert_eq!(test.secret_manager.cache_len().await, 3);

        // Forgetting one pod removes only that pod's entry. The payload here is
        // a fresh value; the key ignores it.
        test.secret_manager
            .forget_certificate_by_workload(&id, workload_info("pod-a"), uid_a.clone())
            .await;
        assert_eq!(test.secret_manager.cache_len().await, 2);

        // The identity entry and the sibling keep refreshing. The forgotten
        // pod does not.
        let fetches_before = test.caclient.fetches().await.len();
        tokio::time::sleep(CERT_HALFLIFE + 3 * SEC).await;
        let fetches = test.caclient.fetches().await;
        let after = &fetches[fetches_before..];
        assert!(
            after
                .iter()
                .all(|k| !matches!(k, CacheKey::Workload { uid, .. } if uid == &uid_a)),
            "forgotten pod must not refresh: {fetches:?}"
        );
        assert!(
            after
                .iter()
                .any(|k| matches!(k, CacheKey::Workload { uid, .. } if uid == "uid-b")),
            "sibling must keep refreshing: {fetches:?}"
        );
        assert!(
            after.iter().any(|k| matches!(k, CacheKey::Identity(_))),
            "identity entry must keep refreshing: {fetches:?}"
        );

        test.tear_down().await;
    }

    #[test]
    fn cache_key_is_keyed_by_identity_and_uid_only() {
        use std::hash::{DefaultHasher, Hasher};

        let id = identity("key-semantics");
        let a = CacheKey::Workload {
            id: id.clone(),
            uid: "uid-1".into(),
            workload: workload_info("pod-a"),
        };
        let b = CacheKey::Workload {
            id: id.clone(),
            uid: "uid-1".into(),
            workload: workload_info("pod-b"),
        };
        let c = CacheKey::Workload {
            id,
            uid: "uid-2".into(),
            workload: workload_info("pod-a"),
        };

        let hash = |k: &CacheKey| {
            let mut h = DefaultHasher::new();
            k.hash(&mut h);
            h.finish()
        };
        // The payload must not affect the key. A lookup with a different
        // WorkloadInfo hits the same entry.
        assert_eq!(a, b);
        assert_eq!(hash(&a), hash(&b));
        // The pod UID must split the key.
        assert_ne!(a, c);
    }

    #[test]
    fn identity_from_string() {
        assert_eq!(
            Identity::from_str("spiffe://cluster.local/ns/namespace/sa/service-account").ok(),
            Some(Identity::Spiffe {
                trust_domain: "cluster.local".into(),
                namespace: "namespace".into(),
                service_account: "service-account".into(),
            })
        );
        assert_eq!(
            Identity::from_str("spiffe://td/ns/ns/sa/sa").ok(),
            Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "ns".into(),
                service_account: "sa".into(),
            })
        );
        assert_eq!(
            Identity::from_str("spiffe://td.with.dots/ns/ns.with.dots/sa/sa.with.dots").ok(),
            Some(Identity::Spiffe {
                trust_domain: "td.with.dots".into(),
                namespace: "ns.with.dots".into(),
                service_account: "sa.with.dots".into(),
            })
        );
        assert_eq!(
            Identity::from_str("spiffe://td/ns//sa/").ok(),
            Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "".into(),
                service_account: "".into()
            })
        );
        // The canonical form allows `ns` and `sa` as values.
        assert_eq!(
            Identity::from_str("spiffe://td/ns/sa/sa/b").ok(),
            Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "sa".into(),
                service_account: "b".into(),
            })
        );
        assert_matches!(Identity::from_str("td/ns/ns/sa/sa"), Err(_));
        assert_matches!(Identity::from_str("spiffe://td/ns/ns/sa"), Err(_));
        assert_matches!(Identity::from_str("spiffe://td/ns/ns/sa/sa/"), Err(_));
        assert_matches!(Identity::from_str("spiffe://td/ns/ns/foobar/sa/"), Err(_));
    }

    // `want` is {td, ns, sa}, or `None` if rejected.
    #[test_case::test_case("spiffe://td/tenant/t1/ns/prod/sa/api", Some(("td", "prod", "api")); "pair before")]
    #[test_case::test_case("spiffe://td/tenant-1/ns/prod/sa/api", Some(("td", "prod", "api")); "segment before")]
    #[test_case::test_case("spiffe://td/ns/prod/env/e1/sa/api", Some(("td", "prod", "api")); "pair between")]
    #[test_case::test_case("spiffe://td/ns/prod/x/sa/api/y", Some(("td", "prod", "api")); "segments between and after")]
    #[test_case::test_case("spiffe://td/ns/prod/sa/api/env/prod", Some(("td", "prod", "api")); "pair after")]
    #[test_case::test_case("spiffe://td/sa/api/ns/prod", None; "sa before ns")]
    #[test_case::test_case("spiffe://td/ns/a/ns/b/sa/api", None; "duplicate ns")]
    #[test_case::test_case("spiffe://td/ns/prod/sa/a/sa/b", None; "duplicate sa")]
    #[test_case::test_case("spiffe://td/team/ns/ns/prod/sa/api", None; "ns as a value")]
    #[test_case::test_case("spiffe://td/ns/prod/sa/api/team/sa", None; "sa as a value")]
    #[test_case::test_case("spiffe://td/x/ns/sa/sa/api", None; "ns value is sa")]
    #[test_case::test_case("spiffe://td/x/ns/sa/api", None; "ns value is the sa segment")]
    #[test_case::test_case("spiffe://td/tenant/t1/ns/prod", None; "no sa")]
    #[test_case::test_case("spiffe://td/x/ns/prod/sa", None; "sa without value")]
    #[test_case::test_case("spiffe://td/k/ns/v/sa", None; "ns and sa only as values")]
    #[test_case::test_case("spiffe://td/actor/ws1/bot", None; "no ns or sa")]
    #[test_case::test_case("spiffe://TD/t/x/ns/prod/sa/api", None; "upper-case trust domain")]
    #[test_case::test_case("spiffe://td/t/../ns/prod/sa/api", None; "dot segment")]
    #[test_case::test_case("spiffe://td/t/%41/ns/prod/sa/api", None; "percent encoding")]
    #[test_case::test_case("spiffe://td:1/t/x/ns/prod/sa/api", None; "port")]
    #[test_case::test_case("spiffe://td/t/x/ns/prod/sa/api/", None; "trailing slash")]
    #[test_case::test_case("spiffe://td", None; "no path")]
    fn extended_identity_from_string(s: &str, want: Option<(&str, &str, &str)>) {
        let got = Identity::from_str(s);
        let Some((td, ns, sa)) = want else {
            assert_matches!(got, Err(_));
            return;
        };
        let got = got.unwrap();
        assert_eq!(
            got,
            Identity::Extended {
                trust_domain: td.into(),
                namespace: ns.into(),
                service_account: sa.into(),
                id: s.into(),
            }
        );
        assert_eq!(got.to_string(), s);
        assert_eq!(got.to_strng(), s);
        assert_eq!(serde_json::to_string(&got).unwrap(), format!("\"{s}\""));
    }

    #[test]
    fn extended_identity_disabled() {
        assert_matches!(
            Identity::parse("spiffe://td/ns/n/sa/a", false),
            Ok(Identity::Spiffe { .. })
        );
        assert_matches!(Identity::parse("spiffe://td/t/x/ns/n/sa/a", false), Err(_));
        assert_matches!(
            Identity::parse("spiffe://td/t/x/ns/n/sa/a", true),
            Ok(Identity::Extended { .. })
        );
    }

    #[test_case::test_case("spiffe://td/ns/n/sa/a", "spiffe://td/ns/n/sa/a", true; "canonical, same")]
    #[test_case::test_case("spiffe://td/t/1/ns/n/sa/a", "spiffe://td/ns/n/sa/a", true; "extended, canonical expectation")]
    #[test_case::test_case("spiffe://td/t/1/ns/n/sa/a", "spiffe://td/ns/n/sa/b", false; "other service account")]
    #[test_case::test_case("spiffe://td/t/1/ns/n/sa/a", "spiffe://td/ns/m/sa/a", false; "other namespace")]
    #[test_case::test_case("spiffe://td/t/1/ns/n/sa/a", "spiffe://td2/ns/n/sa/a", false; "other trust domain")]
    #[test_case::test_case("spiffe://td/t/1/ns/n/sa/a", "spiffe://td/t/1/ns/n/sa/a", true; "extended expectation, same")]
    #[test_case::test_case("spiffe://td/t/2/ns/n/sa/a", "spiffe://td/t/1/ns/n/sa/a", false; "extended expectation, other pairs")]
    #[test_case::test_case("spiffe://td/ns/n/sa/a", "spiffe://td/t/1/ns/n/sa/a", false; "canonical, extended expectation")]
    fn identity_matches_expected(peer: &str, expected: &str, want: bool) {
        let peer = Identity::from_str(peer).unwrap();
        let expected = Identity::from_str(expected).unwrap();
        assert_eq!(peer.matches_expected(&expected), want);
        // Equality stays on the full ID.
        assert_eq!(peer == expected, peer.to_string() == expected.to_string());
    }

    #[tokio::test(start_paused = true)]
    async fn test_cert_expiry_metric_updated_on_fetch() {
        let test = setup(1);
        let id = identity("test-cert-expiry");
        let key = CacheKey::Identity(id.clone());

        test.secret_manager
            .fetch_certificate(&id)
            .await
            .expect("fetch failed");

        let labels = CertExpiryLabels::from_cache_key(&key);

        let expiry = test
            .secret_manager
            .cert_metrics()
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels)
            .get();

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(expiry > now_secs, "cert expiry should be in the future");

        // clone family before tear_down
        let family = test
            .secret_manager
            .cert_metrics()
            .cert_expiry_timestamp_seconds
            .clone();

        test.secret_manager.forget_certificate(&id).await;
        // ensure forget has been processed
        assert!(
            family.get(&labels).is_none(),
            "metric should not exist after forget"
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_cert_expiry_metric_workload_keyed() {
        const POD_NAME_A: &str = "pod-a";
        const POD_NAME_B: &str = "pod-b";
        const POD_UID_A: &str = "uid-a";
        const POD_UID_B: &str = "uid-b";

        let test = setup(2);
        let id = identity("metric-wl");

        // Fetch certs for two different pods with the same identity
        let cert_a = test
            .secret_manager
            .fetch_certificate_by_workload(&id, workload_info(POD_NAME_A), POD_UID_A.into())
            .await
            .unwrap();
        let cert_b = test
            .secret_manager
            .fetch_certificate_by_workload(&id, workload_info(POD_NAME_B), POD_UID_B.into())
            .await
            .unwrap();

        // Build labels for each pod
        let labels_a = CertExpiryLabels::from_cache_key(&CacheKey::Workload {
            id: id.clone(),
            uid: POD_UID_A.into(),
            workload: workload_info(POD_NAME_A),
        });
        let labels_b = CertExpiryLabels::from_cache_key(&CacheKey::Workload {
            id: id.clone(),
            uid: POD_UID_B.into(),
            workload: workload_info(POD_NAME_B),
        });

        let metrics = test.secret_manager.cert_metrics();

        let expiry_a = metrics
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels_a)
            .get();
        let expiry_b = metrics
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels_b)
            .get();
        assert!(
            expiry_a > 0,
            "{} metric should have a non-zero expiry",
            POD_NAME_A
        );
        assert!(
            expiry_b > 0,
            "{} metric should have a non-zero expiry",
            POD_NAME_B
        );

        // Check both expiry values come from each pod's own cert
        let expected_a = cert_a
            .cert
            .expiration()
            .not_after
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let expected_b = cert_b
            .cert
            .expiration()
            .not_after
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert_eq!(
            expiry_a, expected_a,
            "{} metric must match its cert's not_after",
            POD_NAME_A
        );
        assert_eq!(
            expiry_b, expected_b,
            "{} metric must match its cert's not_after",
            POD_NAME_B
        );

        let family = metrics.cert_expiry_timestamp_seconds.clone();

        // forget one pod cert
        test.secret_manager
            .forget_certificate_by_workload(&id, workload_info(POD_NAME_A), POD_UID_A.into())
            .await;

        // make some time for the forget to actually execute
        tokio::time::sleep(NANOSEC).await;

        // check the metric is removed
        assert!(
            family.get(&labels_a).is_none(),
            "{} metric should not exist after forget",
            POD_NAME_A
        );

        // and the other pod metric is not affected
        let after_b = family.get_or_create(&labels_b).get();
        assert_eq!(
            after_b, expected_b,
            "{} metric must survive {}'s forget",
            POD_NAME_B, POD_NAME_A
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_cert_expiry_metric_mixed_keys() {
        const POD_NAME: &str = "pod-x";
        const POD_UID: &str = "uid-x";

        let test = setup(2);
        let id = identity("metric-mixed");

        let cert_identity = test.secret_manager.fetch_certificate(&id).await.unwrap();
        let cert_workload = test
            .secret_manager
            .fetch_certificate_by_workload(&id, workload_info(POD_NAME), POD_UID.into())
            .await
            .unwrap();

        let labels_id = CertExpiryLabels::from_cache_key(&CacheKey::Identity(id.clone()));
        let labels_wl = CertExpiryLabels::from_cache_key(&CacheKey::Workload {
            id: id.clone(),
            uid: POD_UID.into(),
            workload: workload_info(POD_NAME),
        });

        let metrics = test.secret_manager.cert_metrics();

        let expiry_id = metrics
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels_id)
            .get();
        let expiry_wl = metrics
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels_wl)
            .get();
        assert!(expiry_id > 0, "identity-keyed metric should exist");
        assert!(expiry_wl > 0, "workload-keyed metric should exist");

        let expected_id = cert_identity
            .cert
            .expiration()
            .not_after
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let expected_wl = cert_workload
            .cert
            .expiration()
            .not_after
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert_eq!(
            expiry_id, expected_id,
            "identity metric must match its cert's not_after"
        );
        assert_eq!(
            expiry_wl, expected_wl,
            "workload metric must match its cert's not_after"
        );

        assert_eq!(labels_id.uid, "", "identity key should produce empty uid");
        assert_eq!(
            labels_wl.uid, POD_UID,
            "workload key should produce pod uid"
        );

        let family = metrics.cert_expiry_timestamp_seconds.clone();

        test.secret_manager.forget_certificate(&id).await;
        tokio::time::sleep(NANOSEC).await;

        assert!(
            family.get(&labels_id).is_none(),
            "identity metric should not exist after forget"
        );
        let after_wl = family.get_or_create(&labels_wl).get();
        assert_eq!(
            after_wl, expiry_wl,
            "workload metric must survive identity forget"
        );

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_cert_expiry_metric_updates_on_rotation() {
        let test = setup(1);
        let id = identity("metric-rotation");
        let key = CacheKey::Identity(id.clone());
        let start = Instant::now();

        test.secret_manager
            .fetch_certificate(&id)
            .await
            .expect("initial fetch failed");

        let labels = CertExpiryLabels::from_cache_key(&key);
        let expiry_before = test
            .secret_manager
            .cert_metrics()
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels)
            .get();
        assert!(
            expiry_before > 0,
            "metric should be set after initial fetch"
        );

        // Wait past the certificate half-life so the background refresh fires,
        // plus enough time for the CA call to complete (fetch_latency = 1s).
        tokio::time::sleep_until(start + CERT_HALFLIFE + 3 * SEC).await;

        let expiry_after = test
            .secret_manager
            .cert_metrics()
            .cert_expiry_timestamp_seconds
            .get_or_create(&labels)
            .get();
        assert!(
            expiry_after > expiry_before,
            "metric should update after rotation: before={expiry_before}, after={expiry_after}"
        );

        test.tear_down().await;
    }
}
