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
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::{Formatter, Write};
use std::hash::{Hash, RandomState};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use crate::EXTENDED_SPIFFE_IDS;
use crate::identity::metrics::{CertExpiryLabels, Metrics as IdentityMetrics};

use crate::config::ProxyMode;
use crate::tls::crl::{CrlManager, check_own_cert_revocation};
use async_trait::async_trait;

use prometheus_client::encoding::{EncodeLabelValue, LabelValueEncoder};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use rustls::pki_types::UnixTime;
use tokio::sync::futures::Notified;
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

    /// Releases what the client holds for a key that the [`SecretManager`] no longer manages, such
    /// as a stream that pushes certificates. The worker never calls it while a fetch of the key
    /// runs, but can call it more than once for a key, or for a key that the client never fetched.
    /// The worker does not call it at shutdown. It runs on the worker, so it must not block. The
    /// default does nothing.
    fn forget(&self, _key: &CacheKey) {}

    /// Returns true if the issuer decides when to rotate a certificate. The client then asks for a
    /// fetch with a [`Refresher`] when it has a new one, so the worker does not fetch at half of
    /// the lifetime. After a successful fetch, the worker fetches again by itself only at the
    /// expiry, as a fallback. After a failed fetch, it tries again with the usual backoff. A fetch
    /// that returns an expired certificate is a failed fetch.
    ///
    /// For such a client, `fetch_certificate` must return the newest certificate when it
    /// completes, because a [`Refresher`] request for a key with a fetch in flight is folded into
    /// that fetch. The default is false.
    fn issuer_rotates(&self) -> bool {
        false
    }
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
    /// Certificates and their revocation state, under a single lock
    registry: Mutex<CertificateRegistry>,
    // How many concurrent fetch_certificate calls can be pending at a time.
    concurrency: u16,
    metrics: Arc<IdentityMetrics>,

    // CRL self-check dependencies, plus their readiness signal,
    // injected post-construction via enable_crl_self_check().
    crl_self_check: CrlSelfCheck,
}

// Groups dependencies needed for CRL self-check (own cert revocation detection).
struct CrlSelfCheckDeps {
    crl_manager: Arc<CrlManager>,
    // Fires after each CRL reload, obtained from CrlManager::subscribe_reloads().
    crl_reload_rx: watch::Receiver<u64>,
}

/// CRL self-check dependencies are injected post-construction because CrlManager
/// is created after the worker.
/// We use `OnceLock` to set them one time and `ready` to notify the worker so
/// it can awake from `select!` and clone the reload receiver
/// `set()` function does it all.
#[derive(Default)]
struct CrlSelfCheck {
    /// Stored deps; empty until `enable_crl_self_check()` runs
    deps: OnceLock<CrlSelfCheckDeps>,
    /// One-shot wake up signal for the worker's selec! loop.
    /// Rings when `deps` are stored
    ready: tokio::sync::Notify,
}

impl CrlSelfCheck {
    /// Stores the `deps`` and rings `ready`
    /// `ready` is only notified on success, that is the first time the OnceLock is set
    fn set(&self, deps: CrlSelfCheckDeps) -> Result<(), CrlSelfCheckDeps> {
        let res = self.deps.set(deps);
        if res.is_ok() {
            self.ready.notify_one();
        }
        res
    }

    fn get(&self) -> Option<&CrlSelfCheckDeps> {
        self.deps.get()
    }

    fn notified(&self) -> Notified<'_> {
        self.ready.notified()
    }
}

/// Certificate cache plus the revokation state derived from it.
struct CertificateRegistry {
    certs: HashMap<CacheKey, CertChannel>,
    revoked: HashSet<CacheKey>,
    metrics: Arc<IdentityMetrics>,
}

/// Result of opening a cache key:
/// the receiver to wait on and whether the worker must be asked to fetch.
struct OpenKey {
    rx: watch::Receiver<CertState>,
    request_fetch: bool,
}

impl CertificateRegistry {
    fn new(metrics: Arc<IdentityMetrics>) -> Self {
        Self {
            certs: HashMap::new(),
            revoked: HashSet::new(),
            metrics,
        }
    }

    fn has_key(&self, key: &CacheKey) -> bool {
        self.certs.contains_key(key)
    }

    /// Opens a key creating its channel if needed.
    /// Returns the receiver and whether the worker must be asked to fetch.
    fn open(&mut self, key: &CacheKey, pri: Priority) -> OpenKey {
        match self.certs.get(key) {
            Some(channel) => {
                let rx = channel.rx.clone();
                let request_fetch = init_pri(&rx).is_some_and(|existing| pri > existing);
                OpenKey { rx, request_fetch }
            }
            None => {
                let (tx, rx) = watch::channel(CertState::Initializing(pri));
                self.certs.insert(
                    key.clone(),
                    CertChannel {
                        rx: rx.clone(),
                        tx,
                        expiry_metric: None,
                    },
                );
                OpenKey {
                    rx,
                    request_fetch: true,
                }
            }
        }
    }

    /// Publishes a fetch outcome for `key` and applies its revocation veredict
    ///
    /// `revoked` is the veredict for this publication:
    /// - `Some(true)` -> identity revoked
    /// - `Some(false)` -> clears any previous revocation
    /// - None -> no new veredict was produced.
    ///
    /// Returns whether the cache key is still managed.
    fn publish(&mut self, key: &CacheKey, certs: CertState, revoked: Option<bool>) -> bool {
        let Some(state) = self.certs.get_mut(key) else {
            return false;
        };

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

        // `apply_scan` relies on every revoked key holding a current certificate to validate it.
        if revoked == Some(true) {
            debug_assert!(
                matches!(certs, CertState::Available(_)),
                "a revoked veredict must publish an available certificate"
            );
        }
        state.tx.send(certs).expect("state.rs cannot be gone");

        if let Some(revoked) = revoked {
            let prev_count = self.revoked.len();
            self.set_revoked(key, revoked);
            self.sync_revocation_metrics(prev_count);
        }

        true
    }

    /// Removes the certificate and is revocation state.
    ///
    /// Returns `true` when the key was managed
    fn forget(&mut self, key: &CacheKey) -> bool {
        if self.certs.remove(key).is_none() {
            return false;
        }
        let prev_count = self.revoked.len();
        self.set_revoked(key, false);
        self.sync_revocation_metrics(prev_count);
        true
    }

    /// Returns the certificate published for `key` if available
    fn available_cert(&self, key: &CacheKey) -> Option<Arc<tls::WorkloadCertificate>> {
        match &*self.certs.get(key)?.rx.borrow() {
            CertState::Available(cert) => Some(Arc::clone(cert)),
            _ => None,
        }
    }

    /// Copies the keys and certificates that can be checked against a CRL.
    fn snapshot(&self) -> Vec<(CacheKey, Arc<tls::WorkloadCertificate>)> {
        self.certs
            .iter()
            .filter_map(|(key, channel)| match &*channel.rx.borrow() {
                CertState::Available(cert) => Some((key.clone(), Arc::clone(cert))),
                _ => None,
            })
            .collect()
    }

    /// Applies a CRL scan result, skipping keys whose certificate changed or disappeared
    /// since the snapshot.
    fn apply_scan(
        &mut self,
        scanned: &[(CacheKey, Arc<tls::WorkloadCertificate>)],
        revoked_now: &HashSet<CacheKey>,
    ) {
        let prev_count = self.revoked.len();
        for (key, scanned_cert) in scanned {
            if !self.cert_is_current(key, scanned_cert) {
                continue;
            }
            self.set_revoked(key, revoked_now.contains(key));
        }
        self.sync_revocation_metrics(prev_count);
    }

    /// Collects a projection over every cached key and its current state
    fn collect<R>(&self, f: impl Fn(&CacheKey, &CertState) -> R) -> Vec<R> {
        let mut ret = Vec::new();
        for (key, chan) in self.certs.iter() {
            ret.push(f(key, &chan.rx.borrow()));
        }
        ret
    }

    /// `true` when `scanned` is still the certificate published for `key`
    fn cert_is_current(&self, key: &CacheKey, scanned: &Arc<tls::WorkloadCertificate>) -> bool {
        self.certs
            .get(key)
            .is_some_and(|channel| match &*channel.rx.borrow() {
                CertState::Available(cert) => Arc::ptr_eq(cert, scanned),
                _ => false,
            })
    }

    /// Adds or removes `key` from the revocation set, leaving metrics untouched.
    fn set_revoked(&mut self, key: &CacheKey, revoked: bool) {
        if revoked {
            self.revoked.insert(key.clone());
        } else {
            self.revoked.remove(key);
        }
    }

    /// Syncs the revocation metrics with the current set, given the size before the change
    fn sync_revocation_metrics(&self, prev_count: usize) {
        self.metrics
            .update_managed_certificate_revocation_state(prev_count, self.revoked.len());
    }

    /// Number of cached keys
    #[cfg(any(test, feature = "testing"))]
    fn len(&self) -> usize {
        self.certs.len()
    }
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
        let registry = Mutex::new(CertificateRegistry::new(cfg.metrics.clone()));
        let worker = Arc::new(Self {
            client,
            time_conv: cfg.time_conv,
            concurrency: cfg.concurrency,
            registry,
            metrics: cfg.metrics,
            crl_self_check: Default::default(),
        });

        // Process requests in the background. The task will terminate on its own when the
        // identities channel is dropped.
        let w = worker.clone();
        (worker, tokio::spawn(async move { w.run(requests).await }))
    }

    async fn has_key(&self, key: &CacheKey) -> bool {
        self.registry.lock().await.has_key(key)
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

        // CRL-reload notification: cloned once when deps become available.
        let mut crl_reload_rx: Option<watch::Receiver<u64>> = None;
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
                                self.client.forget(&key);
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
                        Some(Fetch::Forgetting) => {
                            // The key is managed again if its Fetch request did not reach the
                            // worker yet. Then the client keeps its state.
                            if !self.has_key(&key).await {
                                self.client.forget(&key);
                            }
                            continue 'main;
                        },
                        None => unreachable!("processing should represent all fetches"),
                    }
                    // For an issuer-rotated client, the next fetch is at the expiry of the
                    // certificate. For an expired certificate, that is a fetch loop, so handle
                    // such a certificate as a failed fetch.
                    let res = match res {
                        Ok(certs) if self.client.issuer_rotates() && self.is_expired(&certs) => {
                            Err(Error::ExpiredCertificate)
                        },
                        res => res,
                    };
                    // None => no news about this key, leave revoked as is.
                    let mut revoked = None;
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
                                    if self.crl_self_check.get().is_some() {
                                        revoked = Some(false);
                                    }
                                    (CertState::Unavailable(err), refresh_at)
                                }
                            }
                        },
                        Ok(certs) => {
                             tracing::debug!(id = %key, "certificate fetch succeeded");
                            // Reset (pop and drop) the backoff on success.
                            pending_backoffs_by_key.remove(&key);
                            let certs: tls::WorkloadCertificate = certs; // Type annotation.

                            // Check if new certs are in the CRLs
                            revoked = self.crl_self_check.get().map(|deps| {
                                check_own_cert_revocation(&certs, &deps.crl_manager, self.now_unix())
                            });

                            // When the issuer rotates the certificate, the client asks for a
                            // fetch. The fetch at the expiry is only a fallback.
                            let refresh_at = if self.client.issuer_rotates() {
                                certs.cert.expiration().not_after
                            } else {
                                certs.refresh_at()
                            };
                            let refresh_at = self.time_conv.system_time_to_instant(refresh_at);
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
                    let still_managed =  self.update_certs(&key, state, revoked).await;
                    if still_managed {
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
                // Handle CRL reload: check all managed certs against the new CRL set.
                Ok(()) = async {
                    match crl_reload_rx.as_mut() {
                        Some(rx) => rx.changed().await.map_err(|_| ()),
                        None => {std::future::pending::<Result<(),()>>().await}
                    }
                } => {
                    if let Some(deps) = self.crl_self_check.get() {
                        self.check_all_certs_against_crl(deps).await;
                    }
                },
                // Wake up when CRL self-check deps become available
                _ = self.crl_self_check.notified(), if crl_reload_rx.is_none() => {
                    if let Some(deps) = self.crl_self_check.get() {
                        crl_reload_rx = Some(deps.crl_reload_rx.clone());
                    }
                }
            };
        }
        // SecretManager dropped, drain remaining requests and terminate background processing.
        while fetches.next().await.is_some() {}
    }

    /// Publishes the certificate state for `key`, optionally applying a fresh revocation veredict.
    ///
    /// Returns whether the cache key is still managed. `false` means the key was forgotten
    /// so the caller must not schedule a refresh
    async fn update_certs(&self, key: &CacheKey, certs: CertState, revoked: Option<bool>) -> bool {
        self.registry.lock().await.publish(key, certs, revoked)
    }

    // Returns whether the certificate is at or after its expiry.
    fn is_expired(&self, certs: &tls::WorkloadCertificate) -> bool {
        let now = self
            .time_conv
            .instant_to_system_time(Instant::now().into_std());
        now.is_some_and(|now| now >= certs.cert.expiration().not_after)
    }

    /// Returns existing valid certificate and its expiry time, or None if unavailable/expired
    async fn get_existing_cert_info(
        &self,
        key: &CacheKey,
    ) -> Option<(Arc<tls::WorkloadCertificate>, Instant)> {
        let cert = {
            let registry = self.registry.lock().await;
            registry.available_cert(key)
        };
        let Some(cert) = cert else {
            tracing::debug!(id = %key, "no valid certificate available to retain");
            return None;
        };
        let now = self
            .time_conv
            .instant_to_system_time(Instant::now().into_std())?;
        let cert_expiry = cert.cert.expiration().not_after;
        if now >= cert_expiry {
            tracing::debug!(id = %key, "existing certificate expired at {:?}", cert_expiry);
            return None;
        }

        let expiry_instant = self.time_conv.system_time_to_instant(cert_expiry)?;
        tracing::debug!(id = %key, "existing certificate valid until {:?}", cert_expiry);
        Some((cert, expiry_instant.into()))
    }

    fn now_unix(&self) -> UnixTime {
        let now = self
            .time_conv
            .instant_to_system_time(Instant::now().into())
            .expect("SystemTime cannot represent current time");

        UnixTime::since_unix_epoch(
            now.duration_since(std::time::SystemTime::UNIX_EPOCH)
                .expect("time is before Unix epoch"),
        )
    }
    async fn check_all_certs_against_crl(&self, deps: &CrlSelfCheckDeps) {
        let now = self.now_unix();

        let snapshot = self.registry.lock().await.snapshot();
        let revoked_now = snapshot
            .iter()
            .filter(|(_a, cert)| check_own_cert_revocation(cert, &deps.crl_manager, now))
            .map(|(key, _b)| key.clone())
            .collect();

        self.registry
            .lock()
            .await
            .apply_scan(&snapshot, &revoked_now);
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

/// Asks the [`SecretManager`] to fetch a key now, for example after the issuer pushes a new
/// certificate. The SecretManager ignores a key that it no longer manages. A request for a key
/// with a fetch in flight is folded into that fetch.
///
/// It holds a weak sender, so a client that keeps it does not keep the SecretManager worker
/// running after the SecretManager is dropped.
#[derive(Clone)]
pub struct Refresher(mpsc::WeakSender<Request>);

impl Refresher {
    pub async fn refresh(&self, key: CacheKey) {
        // The upgrade fails only after the SecretManager is dropped. Then there is nothing to
        // refresh.
        if let Some(requests) = self.0.upgrade() {
            let _ = requests
                .send(Request::Fetch(key, Priority::Background))
                .await;
        }
    }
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
    // Channel to which worker requests are sent. A Fetch key needs an entry in the worker's
    // certs map, which is where the result is read from; the worker ignores a Fetch without
    // one, such as a Refresher request for a forgotten key. A Forget key was already removed
    // from the map; the worker re-checks the map to confirm.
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
            cfg.ecc_curve,
            cfg.ca_headers.vec.clone(),
        )
        .await?;
        Ok(Self::new_with_client(caclient))
    }

    pub fn new_with_client<C: 'static + CaClientTrait>(client: C) -> Self {
        Self::new_internal(
            Box::new(client),
            mpsc::channel(10),
            SecretManagerConfig {
                time_conv: crate::time::Converter::new(),
                concurrency: 8,
                metrics: Arc::new(IdentityMetrics::default()),
            },
        )
        .0
    }

    // Takes the request channel, so that a client can get a [`Refresher`] for it first.
    fn new_internal(
        client: Box<dyn CaClientTrait>,
        (tx, rx): (mpsc::Sender<Request>, mpsc::Receiver<Request>),
        cfg: SecretManagerConfig,
    ) -> (Self, tokio::task::JoinHandle<()>) {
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
        let opened = self.worker.registry.lock().await.open(&key, pri);
        if opened.request_fetch {
            self.post(Request::Fetch(key, pri)).await;
        }
        Ok(opened.rx)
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
        if self.worker.registry.lock().await.forget(&key) {
            self.post(Request::Forget(key)).await;
        }
    }

    // TODO(qfel): It would be much nicer to have something like map_certs returning an iterator,
    // but due to locking that would require a self-referential type.
    pub async fn collect_certs<R>(&self, f: impl Fn(&CacheKey, &CertState) -> R) -> Vec<R> {
        self.worker.registry.lock().await.collect(f)
    }

    /// Enable CRL self-check for all future certificate fetches and CRL reloads.
    /// Called once during startup after CrlManager is created.
    pub fn enable_crl_self_check(&self, crl_manager: Arc<CrlManager>) {
        let crl_reload_rx = crl_manager.subscribe_reloads();
        let _ = self.worker.crl_self_check.set(CrlSelfCheckDeps {
            crl_manager,
            crl_reload_rx,
        });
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
                tokio::sync::mpsc::channel(10),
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
            self.worker.registry.lock().await.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{self, SystemTime, UNIX_EPOCH};

    use ::time::OffsetDateTime;
    use matches::assert_matches;
    use rcgen::{
        CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType, Issuer,
        KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams, SerialNumber,
    };
    use tempfile::NamedTempFile;

    use crate::identity::caclient::mock::CaClient as MockCaClient;
    use crate::identity::{self, *};
    use crate::strng;
    use crate::test_helpers::helpers::{crl_file_with, test_proxy_metrics};
    use crate::tls::mock::TEST_ROOT_KEY;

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
    // Serial that no real certificate can have.
    const REVOKED_SERIAL: &[u8; 20] = &[0u8; 20];

    // Represents common test case setup.
    struct Test {
        secret_manager: Arc<SecretManager>,
        caclient: MockCaClient,
        worker: tokio::task::JoinHandle<()>,
        refresher: Refresher,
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

    // Keeps the CRL temp file alive and exposes the manager to trigger further reloads
    struct CrlSelfCheckEnv {
        metrics: Arc<IdentityMetrics>,
        crl_manager: Arc<CrlManager>,
        crl_file: NamedTempFile,
    }

    /// PEM CRL signed by TEST_ROOT revoking multiple serials
    fn crl_pem_revoking_many(revoked_serials: &[&[u8]]) -> String {
        let ca_kp = KeyPair::from_pem(str::from_utf8(TEST_ROOT_KEY).unwrap()).unwrap();
        let mut ca_params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "cluster.local");
        ca_params.distinguished_name = dn;
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let now = OffsetDateTime::now_utc();
        let revoked_certs = revoked_serials
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from_slice(s),
                revocation_time: now,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect();

        let params = CertificateRevocationListParams {
            this_update: now,
            next_update: now + ::time::Duration::days(30),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };

        params
            .signed_by(&Issuer::from_params(&ca_params, &ca_kp))
            .unwrap()
            .pem()
            .unwrap()
    }

    async fn wait_for_gauge(metrics: &Arc<IdentityMetrics>, expected: i64) {
        for _ in 0..100 {
            if metrics.managed_certificates_revoked.get() == expected {
                return;
            }
            tokio::time::sleep(MILLISEC).await;
        }

        assert_eq!(
            metrics.managed_certificates_revoked.get(),
            expected,
            "gauge did not converge to {expected} in time"
        );
    }

    async fn setup_revoked_cert(sm: &SecretManager, id: &Identity) -> (CrlSelfCheckEnv, Vec<u8>) {
        let cert = sm.fetch_certificate(id).await.unwrap();
        let serial = cert.cert.serial_bytes().to_vec();

        let crl_file = crl_file_with(&tls::mock::crl_pem_revoking_cert(&serial));
        let crl_metrics = test_proxy_metrics();
        let crl_manager =
            Arc::new(CrlManager::new(crl_file.path().to_path_buf(), crl_metrics).unwrap());

        sm.enable_crl_self_check(crl_manager.clone());
        // let the worker consume the Notify
        tokio::time::sleep(NANOSEC).await;
        // Trigger reload
        crl_manager.load_crl().unwrap();
        let metrics = sm.worker.metrics.clone();
        (
            CrlSelfCheckEnv {
                metrics,
                crl_manager,
                crl_file,
            },
            serial,
        )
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
        let requests = mpsc::channel(10);
        let refresher = Refresher(requests.0.downgrade());
        let (secret_manager, worker) = SecretManager::new_internal(
            Box::new(caclient.clone()),
            requests,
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
            refresher,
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
    async fn test_forget_releases_client_state() {
        let test = setup(1);
        let caclient = test.caclient.clone();
        let id = identity("test");
        test.secret_manager.fetch_certificate(&id).await.unwrap();
        test.secret_manager.forget_certificate(&id).await;
        test.tear_down().await;
        assert_eq!(caclient.forgets(), vec![CacheKey::Identity(id)]);
    }

    #[tokio::test(start_paused = true)]
    async fn test_shutdown_does_not_release_client_state() {
        let test = setup(1);
        let caclient = test.caclient.clone();
        test.secret_manager
            .fetch_certificate(&identity("test"))
            .await
            .unwrap();
        test.tear_down().await;
        assert_eq!(caclient.forgets(), vec![]);
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_during_fetch_releases_client_state_after_the_fetch() {
        let test = setup(1);
        let start = Instant::now();
        let id = identity("test");
        let sm = test.secret_manager.clone();
        let fetch_id = id.clone();
        let fetch = tokio::spawn(async move { sm.fetch_certificate(&fetch_id).await });
        // Proceed the fetch till it blocks waiting for the worker.
        tokio::time::sleep_until(start + NANOSEC).await;
        test.secret_manager.forget_certificate(&id).await;
        assert_matches!(fetch.await.unwrap(), Err(Error::Forgotten));

        // The fetch takes a second, and the client keeps its state until the fetch ends.
        tokio::time::sleep_until(start + SEC / 2).await;
        assert_eq!(test.caclient.forgets(), vec![]);
        tokio::time::sleep_until(start + 2 * SEC).await;
        assert_eq!(test.caclient.forgets(), vec![CacheKey::Identity(id)]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_then_fetch_keeps_client_state() {
        let test = setup(1);
        let id = identity("test");
        test.secret_manager.fetch_certificate(&id).await.unwrap();
        // The worker reads the forget request after the key is managed again, so the client
        // keeps its state.
        test.secret_manager.forget_certificate(&id).await;
        test.secret_manager.fetch_certificate(&id).await.unwrap();
        assert_eq!(test.caclient.forgets(), vec![]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_then_fetch_during_fetch_uses_that_fetch() {
        let test = setup(1);
        let start = Instant::now();
        let id = identity("test");
        let sm = test.secret_manager.clone();
        let fetch_id = id.clone();
        let fetch = tokio::spawn(async move { sm.fetch_certificate(&fetch_id).await });
        // Proceed the fetch till it blocks waiting for the worker.
        tokio::time::sleep_until(start + NANOSEC).await;
        test.secret_manager.forget_certificate(&id).await;
        assert_matches!(fetch.await.unwrap(), Err(Error::Forgotten));

        // The client fetch ends at 1s. The key is managed again before that, so the worker
        // uses the result of that fetch, and the client keeps its state.
        tokio::time::sleep_until(start + SEC / 2).await;
        tokio::time::timeout(SEC, test.secret_manager.fetch_certificate(&id))
            .await
            .expect("the worker uses the result of the fetch in flight")
            .unwrap();
        assert_eq!(test.caclient.fetches().await, vec![CacheKey::Identity(id)]);
        assert_eq!(test.caclient.forgets(), vec![]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_forget_during_fetch_then_fetch_keeps_client_state() {
        let test = setup(1);
        let start = Instant::now();
        let id = identity("test");
        let key = CacheKey::Identity(id.clone());
        let sm = test.secret_manager.clone();
        let fetch_id = id.clone();
        let fetch = tokio::spawn(async move { sm.fetch_certificate(&fetch_id).await });
        // Proceed the fetch till it blocks waiting for the worker.
        tokio::time::sleep_until(start + NANOSEC).await;
        test.secret_manager.forget_certificate(&id).await;
        assert_matches!(fetch.await.unwrap(), Err(Error::Forgotten));

        // fetch_certificate adds the key to the map before it sends the Fetch request.
        // Add only the key here, so that the client fetch ends before the request reaches the worker.
        // `open` creates the same `Initializing` channel the fetch path would, without posting
        // the Fetch request to the worker( the caller decides based on `request_fetch`)
        test.secret_manager
            .worker
            .registry
            .lock()
            .await
            .open(&key, Priority::Background);

        // The client fetch ends at 1s. The key is managed again, so the client keeps its state.
        tokio::time::sleep_until(start + 2 * SEC).await;
        assert_eq!(test.caclient.forgets(), vec![]);

        // The Fetch request reaches the worker, and the worker fetches the key again.
        test.secret_manager.fetch_certificate(&id).await.unwrap();
        assert_eq!(test.caclient.fetches().await, vec![key.clone(), key]);
        assert_eq!(test.caclient.forgets(), vec![]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_refresher_fetches_now() {
        let test = setup(1);
        let start = Instant::now();
        let key = CacheKey::Identity(identity("test"));
        test.secret_manager
            .fetch_certificate(&identity("test"))
            .await
            .unwrap();
        test.refresher.refresh(key.clone()).await;
        // The SecretManager does not manage this key, so it does not fetch it.
        test.refresher
            .refresh(CacheKey::Identity(identity("other")))
            .await;

        // Without the refresh, the next fetch is at half of the certificate lifetime. Each fetch
        // takes a second, so a fetch of the other key ends before this check.
        tokio::time::sleep_until(start + 5 * SEC).await;
        assert_eq!(test.caclient.fetches().await, vec![key.clone(), key]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_refresh_during_fetch_is_folded_into_it() {
        let test = setup(1);
        let start = Instant::now();
        let id = identity("test");
        let sm = test.secret_manager.clone();
        let fetch_id = id.clone();
        let fetch = tokio::spawn(async move { sm.fetch_certificate(&fetch_id).await });
        // The fetch takes a second. Refresh in the middle of it.
        tokio::time::sleep_until(start + SEC / 2).await;
        test.refresher.refresh(CacheKey::Identity(id.clone())).await;
        fetch.await.unwrap().unwrap();

        tokio::time::sleep_until(start + 5 * SEC).await;
        assert_eq!(test.caclient.fetches().await, vec![CacheKey::Identity(id)]);
        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_refresher_does_not_keep_the_worker_alive() {
        let test = setup(1);
        let refresher = test.refresher.clone();
        let worker = test.into_worker();
        tokio::time::timeout(SEC, worker)
            .await
            .expect("the worker stops when the SecretManager is dropped")
            .unwrap();
        // After the SecretManager is dropped, a refresh does nothing.
        refresher
            .refresh(CacheKey::Identity(identity("test")))
            .await;
    }

    // A client whose issuer decides when to rotate a certificate, like a client that receives
    // pushed certificates. A fetch returns the certificate that the client has, which has the
    // validity in `validity`.
    #[derive(Clone)]
    struct IssuerRotatedClient {
        validity: Arc<std::sync::Mutex<(SystemTime, SystemTime)>>,
        // The start time of each fetch.
        fetches: Arc<std::sync::Mutex<Vec<Instant>>>,
    }

    #[async_trait]
    impl CaClientTrait for IssuerRotatedClient {
        async fn fetch_certificate(
            &self,
            key: &CacheKey,
        ) -> Result<tls::WorkloadCertificate, Error> {
            self.fetches.lock().unwrap().push(Instant::now());
            // A fetch takes a second. With no latency, a fetch loop does not let the paused
            // clock advance, and the test does not end.
            tokio::time::sleep(SEC).await;
            let (not_before, not_after) = *self.validity.lock().unwrap();
            Ok(tls::mock::generate_test_certs_at(
                &key.identity().clone().into(),
                not_before,
                not_after,
                None,
            ))
        }

        fn issuer_rotates(&self) -> bool {
            true
        }
    }

    fn setup_issuer_rotated(
        time_conv: crate::time::Converter,
        validity: (SystemTime, SystemTime),
    ) -> (
        IssuerRotatedClient,
        SecretManager,
        Refresher,
        tokio::task::JoinHandle<()>,
    ) {
        let client = IssuerRotatedClient {
            validity: Arc::new(std::sync::Mutex::new(validity)),
            fetches: Default::default(),
        };
        let requests = mpsc::channel(10);
        let refresher = Refresher(requests.0.downgrade());
        let (secret_manager, worker) = SecretManager::new_internal(
            Box::new(client.clone()),
            requests,
            SecretManagerConfig {
                time_conv,
                concurrency: 1,
                metrics: Arc::new(IdentityMetrics::default()),
            },
        );
        (client, secret_manager, refresher, worker)
    }

    #[tokio::test(start_paused = true)]
    async fn test_issuer_rotated_certificate_is_fetched_again_only_at_expiry() {
        let time_conv = crate::time::Converter::new();
        let start = Instant::now();
        let now = time_conv.instant_to_system_time(start.into()).unwrap();
        let expiry = start + 20 * SEC;
        // Half of the lifetime passed 30 seconds ago.
        let (client, secret_manager, _refresher, worker) =
            setup_issuer_rotated(time_conv, (now - 80 * SEC, now + 20 * SEC));
        let id = identity("test");
        secret_manager.fetch_certificate(&id).await.unwrap();

        // The issuer rotates the certificate, but the client does not ask for a fetch.
        tokio::time::sleep_until(start + 10 * SEC).await;
        *client.validity.lock().unwrap() = (now + 10 * SEC, now + 110 * SEC);

        // The worker does not fetch at half of the lifetime. It fetches at the expiry.
        tokio::time::sleep_until(expiry - MILLISEC).await;
        assert_eq!(client.fetches.lock().unwrap().len(), 1);
        tokio::time::sleep_until(expiry + 2 * SEC).await;
        let times = client.fetches.lock().unwrap().clone();
        assert_eq!(times.len(), 2);
        assert!(times[1] >= expiry && times[1] < expiry + 10 * MILLISEC);
        let cert = secret_manager.fetch_certificate(&id).await.unwrap();
        assert_eq!(cert.cert.expiration().not_after, now + 110 * SEC);

        // The new certificate is at half of its lifetime at 60s, and it expires at 110s.
        tokio::time::sleep_until(start + 109 * SEC).await;
        assert_eq!(client.fetches.lock().unwrap().len(), 2);
        drop(secret_manager);
        tokio::time::timeout(SEC, worker).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_refresh_gets_a_rotated_certificate_now() {
        let time_conv = crate::time::Converter::new();
        let start = Instant::now();
        let now = time_conv.instant_to_system_time(start.into()).unwrap();
        let (client, secret_manager, refresher, worker) =
            setup_issuer_rotated(time_conv, (now - 80 * SEC, now + 20 * SEC));
        let id = identity("test");
        secret_manager.fetch_certificate(&id).await.unwrap();

        // The issuer rotates the certificate, and the client asks for a fetch.
        tokio::time::sleep_until(start + 5 * SEC).await;
        *client.validity.lock().unwrap() = (now + 5 * SEC, now + 105 * SEC);
        refresher.refresh(CacheKey::Identity(id.clone())).await;
        tokio::time::sleep_until(start + 7 * SEC).await;
        let cert = secret_manager.fetch_certificate(&id).await.unwrap();
        assert_eq!(cert.cert.expiration().not_after, now + 105 * SEC);

        // The next fetch is at the expiry of the new certificate, not of the old one (20s).
        tokio::time::sleep_until(start + 104 * SEC).await;
        assert_eq!(client.fetches.lock().unwrap().len(), 2);
        drop(secret_manager);
        tokio::time::timeout(SEC, worker).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_issuer_rotated_certificate_recovers_after_expiry() {
        let time_conv = crate::time::Converter::new();
        let start = Instant::now();
        let now = time_conv.instant_to_system_time(start.into()).unwrap();
        let expiry = start + 20 * SEC;
        let (client, secret_manager, refresher, worker) =
            setup_issuer_rotated(time_conv, (now - 80 * SEC, now + 20 * SEC));
        let id = identity("test");
        secret_manager.fetch_certificate(&id).await.unwrap();

        // The issuer does not rotate the certificate, so the fetch at the expiry returns an
        // expired certificate. That is a failed fetch, which ends at 21s. The worker tries again
        // after the first failure backoff, which is 0.8s to 1.2s.
        tokio::time::sleep_until(expiry + 2 * SEC + SEC / 2).await;
        let times = client.fetches.lock().unwrap().clone();
        assert_eq!(times.len(), 3);
        assert!(times[1] >= expiry && times[1] < expiry + 10 * MILLISEC);
        let backoff = times[2] - times[1] - SEC;
        assert!(backoff >= 800 * MILLISEC && backoff < 1210 * MILLISEC);
        assert_matches!(
            secret_manager.fetch_certificate(&id).await,
            Err(Error::ExpiredCertificate)
        );

        // The second fetch of the expired certificate ends before 23.5s, and the second failure
        // backoff is 1.6s or more. The issuer rotates the certificate and the client asks for a
        // fetch, so the worker fetches now.
        let rotated = expiry + 3 * SEC + SEC / 2;
        tokio::time::sleep_until(rotated).await;
        *client.validity.lock().unwrap() = (now + 23 * SEC, now + 123 * SEC);
        refresher.refresh(CacheKey::Identity(id.clone())).await;
        tokio::time::sleep_until(expiry + 7 * SEC).await;
        let times = client.fetches.lock().unwrap().clone();
        assert_eq!(times.len(), 4);
        assert!(times[3] >= rotated && times[3] < rotated + 10 * MILLISEC);
        let cert = secret_manager.fetch_certificate(&id).await.unwrap();
        assert_eq!(cert.cert.expiration().not_after, now + 123 * SEC);
        drop(secret_manager);
        tokio::time::timeout(SEC, worker).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_expired_certificate_is_a_failed_fetch_only_if_the_issuer_rotates() {
        // The certificate lifetime is zero, so each certificate is expired when its fetch ends.
        let secret_manager = mock::new_secret_manager_cfg(mock::Config {
            cert_lifetime: Duration::ZERO,
            fetch_latency: SEC,
            epoch: None,
        });
        // The issuer of this client does not rotate, so the worker gives the certificate to the
        // caller, as before.
        secret_manager
            .fetch_certificate(&identity("test"))
            .await
            .unwrap();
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

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_reload_detects_revoked() {
        let test = setup(2);
        let (env, _serial) = setup_revoked_cert(&test.secret_manager, &identity("a")).await;

        wait_for_gauge(&env.metrics, 1).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_multiple_certs_single_episode() {
        let test = setup(2);

        let cert_a = test
            .secret_manager
            .fetch_certificate(&identity("a"))
            .await
            .unwrap();
        let serial_a = cert_a.cert.serial_bytes();

        let cert_b = test
            .secret_manager
            .fetch_certificate(&identity("b"))
            .await
            .unwrap();
        let serial_b = cert_b.cert.serial_bytes();

        let crl_file = crl_file_with(&crl_pem_revoking_many(&[&serial_a, &serial_b]));
        let crl_metrics = test_proxy_metrics();
        let crl_manager =
            Arc::new(CrlManager::new(crl_file.path().to_path_buf(), crl_metrics).unwrap());

        test.secret_manager
            .enable_crl_self_check(crl_manager.clone());
        tokio::time::sleep(NANOSEC).await;
        crl_manager.load_crl().unwrap();

        let metrics = test.secret_manager.worker.metrics.clone();
        wait_for_gauge(&metrics, 2).await;
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_forget_clears_gauge() {
        let test = setup(2);
        let id = identity("a");
        let (env, _serial) = setup_revoked_cert(&test.secret_manager, &id).await;

        wait_for_gauge(&env.metrics, 1).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        test.secret_manager.forget_certificate(&id).await;

        assert_eq!(env.metrics.managed_certificates_revoked.get(), 0);
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_renewal_clears_drift() {
        let test = setup(2);
        let start = Instant::now();
        let id = identity("a");

        let (env, old_serial) = setup_revoked_cert(&test.secret_manager, &id).await;
        wait_for_gauge(&env.metrics, 1).await;

        // Renewal timeline in virtual time:
        //   +SEC            initial fetch completes, cert minted (not_before)
        //   +CERT_HALFLIFE  worker triggers the renewal (half of the 100s lifetime)
        //   +SEC            the renewal fetch completes, fresh cert replaces the revoked one
        // The extra MILLISEC gives margin so we wake strictly past the deadline.
        tokio::time::sleep_until(start + SEC + CERT_HALFLIFE + SEC + MILLISEC).await;
        wait_for_gauge(&env.metrics, 0).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        let fetches = test.caclient.fetches().await;
        let refreshes = fetches.iter().filter(|k| *k.identity() == id).count();

        assert!(refreshes >= 2, "expected at least one renewal fetch");
        let renewed = test.secret_manager.fetch_certificate(&id).await.unwrap();
        assert_ne!(renewed.cert.serial_bytes(), old_serial.as_slice());

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_failed_refresh_keeps_gauge() {
        let mut test = setup(2);
        let start = Instant::now();
        let id = identity("a");

        let (env, _serial) = setup_revoked_cert(&test.secret_manager, &id).await;
        wait_for_gauge(&env.metrics, 1).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        // Every cert fetch fails
        test.caclient.set_error(true).await;

        // Advance to renewal deadline. Fetch fails and worker retains certificate
        // which is already revoked.
        tokio::time::sleep_until(start + SEC + CERT_HALFLIFE + SEC + MILLISEC).await;

        // retained cert is revoked => gauge must NOT drop
        assert_eq!(env.metrics.managed_certificates_revoked.get(), 1);
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_second_episode() {
        let test = setup(2);
        let start = Instant::now();
        let id = identity("a");
        let (env, _old_serial) = setup_revoked_cert(&test.secret_manager, &id).await;

        // Recover via renewal
        // Renewal timeline in virtual time:
        //   +SEC            initial fetch completes, cert minted (not_before)
        //   +CERT_HALFLIFE  worker triggers the renewal (half of the 100s lifetime)
        //   +SEC            the renewal fetch completes, fresh cert replaces the revoked one
        // The extra MILLISEC gives margin so we wake strictly past the deadline.
        tokio::time::sleep_until(start + SEC + CERT_HALFLIFE + SEC + MILLISEC).await;
        wait_for_gauge(&env.metrics, 0).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        // Revoke the renewed cert's serial => new episode starts
        let renewed = test.secret_manager.fetch_certificate(&id).await.unwrap();
        let renewed_serial = renewed.cert.serial_bytes();
        std::fs::write(
            env.crl_file.path(),
            tls::mock::crl_pem_revoking_cert(&renewed_serial),
        )
        .unwrap();
        env.crl_manager.load_crl().unwrap();

        wait_for_gauge(&env.metrics, 1).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 2);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_reload_recomputes() {
        let test = setup(2);
        let id = identity("a");
        let (env, serial) = setup_revoked_cert(&test.secret_manager, &id).await;

        // Sanity: ensure the generated serial is not the one we are going to revoke
        assert_ne!(serial.as_slice(), REVOKED_SERIAL);

        // Replace CRL file with one that revokes nothing =>
        // next reload fully recompute the set
        std::fs::write(
            env.crl_file.path(),
            tls::mock::crl_pem_revoking_cert(REVOKED_SERIAL),
        )
        .unwrap();

        env.crl_manager.load_crl().unwrap();

        wait_for_gauge(&env.metrics, 0).await;
        assert_eq!(env.metrics.managed_certificate_revocation_episodes.get(), 1);

        test.tear_down().await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_crl_self_check_no_false_positive() {
        let test = setup(2);
        let id = identity("a");

        // cache now have a real
        let cert = test.secret_manager.fetch_certificate(&id).await.unwrap();
        // sanity check
        assert_ne!(cert.cert.serial_bytes(), REVOKED_SERIAL);

        // CRL revoking a serial that cannot match
        let crl_file = crl_file_with(&tls::mock::crl_pem_revoking_cert(REVOKED_SERIAL));
        let crl_metrics = test_proxy_metrics();
        let crl_manager =
            Arc::new(CrlManager::new(crl_file.path().to_path_buf(), crl_metrics).unwrap());

        test.secret_manager
            .enable_crl_self_check(crl_manager.clone());
        // let the worker time to handle the notify
        tokio::time::sleep(NANOSEC).await;
        crl_manager.load_crl().unwrap();

        let metrics = test.secret_manager.worker.metrics.clone();
        wait_for_gauge(&metrics, 0).await;
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 0);

        test.tear_down().await;
    }

    fn test_cert(name: &str) -> Arc<tls::WorkloadCertificate> {
        Arc::new(tls::mock::generate_test_certs(
            &identity(name).into(),
            Duration::ZERO,
            Duration::from_secs(3600),
        ))
    }

    fn registry() -> CertificateRegistry {
        CertificateRegistry::new(Arc::new(IdentityMetrics::default()))
    }

    #[test]
    fn test_registry_open_request_fetch_for_new_and_higher_priority_keys() {
        let mut registry = registry();
        let key = CacheKey::Identity(identity("a"));

        assert!(
            registry.open(&key, Priority::Background).request_fetch,
            "a new key must request a fetch"
        );
        assert!(
            !registry.open(&key, Priority::Background).request_fetch,
            "the same priority must not request another fetch"
        );
        assert!(
            registry.open(&key, Priority::RealTime).request_fetch,
            "a higher priority must request a fetch"
        );
        assert!(
            !registry.open(&key, Priority::Background).request_fetch,
            "a lower priority must not request a fetch"
        );
    }

    #[test]
    #[should_panic(expected = "a revoked veredict must publish an available certificate")]
    fn test_registry_publish_reject_revoked_veredict_without_available_certificate() {
        let mut registry = registry();
        let key = CacheKey::Identity(identity("a"));

        registry.open(&key, Priority::RealTime);
        registry.publish(&key, CertState::Unavailable(Error::Forgotten), Some(true));
    }

    #[test]
    fn test_registry_publish_on_forgotten_key_is_a_no_op() {
        let mut registry = registry();
        let key = CacheKey::Identity(identity("a"));
        let cert = test_cert("a");

        assert!(
            !registry.publish(&key, CertState::Available(cert), Some(true)),
            "publishing to a forgotten key must be rejected"
        );
        assert!(
            !registry.has_key(&key),
            "the forgotten key must stay absent"
        );
        assert!(
            registry.revoked.is_empty(),
            "a forgotten key must not be revoked"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must stay at zero"
        );
    }

    #[test]
    fn test_registry_publish_applies_veredict_and_keeps_gauge_in_sync() {
        const ID_NAME: &str = "a";
        let mut registry = registry();
        let key = CacheKey::Identity(identity(ID_NAME));

        registry.open(&key, Priority::RealTime);

        assert!(
            registry.publish(&key, CertState::Available(test_cert(ID_NAME)), Some(true)),
            "publishing a managed key must succeed"
        );

        assert!(
            registry.revoked.contains(&key),
            "the key must be marked revoked"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            1,
            "the gauge must match the revoked set"
        );
        assert_eq!(
            registry
                .metrics
                .managed_certificate_revocation_episodes
                .get(),
            1,
            "the first revocation is one episode"
        );

        // Some(false) should remove the key and resets the gauge.
        assert!(registry.publish(&key, CertState::Available(test_cert(ID_NAME)), Some(false)));
        assert!(
            registry.revoked.is_empty(),
            "the key must no longer be revoked"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must follow the revoked set"
        );

        // A fresh revocation starts a second episode
        assert!(registry.publish(&key, CertState::Available(test_cert(ID_NAME)), Some(true)));
        assert_eq!(
            registry
                .metrics
                .managed_certificate_revocation_episodes
                .get(),
            2,
            "a zero to non-zero transition starts a new episode"
        );

        //None keeps the previous verdict.
        assert!(registry.publish(&key, CertState::Available(test_cert(ID_NAME)), None));
        assert!(
            registry.revoked.contains(&key),
            "a missing verdict must not clear the revocation state"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            1,
            "the gauge must keep the previous verdict"
        );
    }

    #[test]
    fn test_registry_forget_removes_certificate_and_revocation_together() {
        const ID_NAME: &str = "a";
        let mut registry = registry();
        let key = CacheKey::Identity(identity(ID_NAME));
        let cert = test_cert(ID_NAME);

        registry.open(&key, Priority::RealTime);
        registry.publish(&key, CertState::Available(cert), Some(true));

        assert!(
            registry.forget(&key),
            "the first forget must report a managed key"
        );
        assert!(
            !registry.forget(&key),
            "a second forget must report key as absent"
        );
        assert!(!registry.has_key(&key), "the key must be absent");
        assert!(registry.revoked.is_empty(), "revocation state must be gone");
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must follow revoked set"
        );
    }

    #[test]
    fn test_registry_forget_of_unrevoked_key_keeps_revocation_metrics() {
        const REVOKED_KEY_NAME: &str = "a";
        const CLEAN_KEY_NAME: &str = "b";
        let mut registry = registry();
        let revoked_key = CacheKey::Identity(identity(REVOKED_KEY_NAME));
        let clean_key = CacheKey::Identity(identity(CLEAN_KEY_NAME));

        registry.open(&revoked_key, Priority::RealTime);
        registry.open(&clean_key, Priority::RealTime);

        registry.publish(
            &revoked_key,
            CertState::Available(test_cert(REVOKED_KEY_NAME)),
            Some(true),
        );
        registry.publish(
            &clean_key,
            CertState::Available(test_cert(CLEAN_KEY_NAME)),
            Some(false),
        );

        assert!(registry.forget(&clean_key), "the clean key must be managed");
        assert!(
            registry.has_key(&revoked_key),
            "the revoked key must survive"
        );
        assert!(
            registry.revoked.contains(&revoked_key),
            "the unrelated revocation must survive"
        );

        // `forget` syncs the metrics unconditionally; forgetting a key that was never revoked
        // must not alter the gauge or start a new episode.
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            1,
            "the gauge must keep counting the revoked key"
        );
        assert_eq!(
            registry
                .metrics
                .managed_certificate_revocation_episodes
                .get(),
            1,
            "forgetting a clean key must not start a new episode"
        );
    }

    #[test]
    fn test_registry_apply_scan_skips_replaced_certificate() {
        const ID_NAME: &str = "a";

        let mut registry = registry();
        let key = CacheKey::Identity(identity(ID_NAME));
        let scanned = test_cert(ID_NAME);

        registry.open(&key, Priority::RealTime);
        registry.publish(&key, CertState::Available(scanned.clone()), Some(false));

        // the certificate is renewed after the snapshot
        let renewed = test_cert(ID_NAME);
        registry.publish(&key, CertState::Available(renewed), Some(false));

        let revoked_now = [key.clone()].into_iter().collect::<HashSet<_>>();
        registry.apply_scan(&[(key.clone(), scanned)], &revoked_now);

        assert!(
            registry.revoked.is_empty(),
            "stale verdict must be discarded"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must follow revoked set"
        );
    }

    #[test]
    fn test_registry_apply_scan_skips_forgotten_key() {
        const ID_NAME: &str = "a";

        let mut registry = registry();
        let key = CacheKey::Identity(identity(ID_NAME));
        let cert = test_cert(ID_NAME);

        registry.open(&key, Priority::RealTime);
        registry.publish(&key, CertState::Available(cert.clone()), Some(false));
        registry.forget(&key);

        let revoked_now = [key.clone()].into_iter().collect::<HashSet<_>>();
        registry.apply_scan(&[(key.clone(), cert)], &revoked_now);

        assert!(
            !registry.has_key(&key),
            "the forgotten key must stay absent"
        );
        assert!(
            registry.revoked.is_empty(),
            "a forgotten key must not be resurrected"
        );
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must stay at zero"
        );
    }

    #[test]
    fn test_registry_apply_scan_preserves_unrelated_entries() {
        const SCANNED_ID_NAME: &str = "a";
        const UNRELATED_ID_NAME: &str = "b";

        let mut registry = registry();
        let scanned_key = CacheKey::Identity(identity(SCANNED_ID_NAME));
        let unrelated_key = CacheKey::Identity(identity(UNRELATED_ID_NAME));
        let scanned_cert = test_cert(SCANNED_ID_NAME);
        let unrelated_cert = test_cert(UNRELATED_ID_NAME);

        registry.open(&scanned_key, Priority::RealTime);
        registry.open(&unrelated_key, Priority::RealTime);
        registry.publish(
            &scanned_key,
            CertState::Available(scanned_cert.clone()),
            Some(false),
        );
        registry.publish(
            &unrelated_key,
            CertState::Available(unrelated_cert),
            Some(true),
        );

        let revoked_now = [scanned_key.clone()].into_iter().collect::<HashSet<_>>();
        registry.apply_scan(&[(scanned_key.clone(), scanned_cert)], &revoked_now);

        assert!(
            registry.revoked.contains(&scanned_key),
            "the scanned key must be revoked"
        );
        assert!(
            registry.revoked.contains(&unrelated_key),
            "the scanned key must be revoked"
        );

        // the batch sync must count the delta: `scanned_key` is newly revoked on top of `unrelated_key`
        // so gauge should go from 1 -> 2 without any new episode
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            2,
            "the gauge must count both revoked keys"
        );
        assert_eq!(
            registry
                .metrics
                .managed_certificate_revocation_episodes
                .get(),
            1,
            "revoking a second key must not start a new episode"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_registry_invariant_holds_under_concurrent_operations() {
        const ID_NAME: &str = "a";
        let shared = Arc::new(Mutex::new(CertificateRegistry::new(Arc::new(
            IdentityMetrics::default(),
        ))));

        let mut tasks = Vec::new();
        for idx in 0..8u8 {
            let shared = shared.clone();
            tasks.push(tokio::spawn(async move {
                let key = CacheKey::Identity(identity_n(ID_NAME, idx));
                for _ in 0..50 {
                    shared.lock().await.open(&key, Priority::RealTime);
                    shared.lock().await.publish(
                        &key,
                        CertState::Available(test_cert(ID_NAME)),
                        Some(true),
                    );
                    let registry = shared.lock().await;
                    assert!(
                        registry
                            .revoked
                            .iter()
                            .all(|k| registry.certs.contains_key(k)),
                        "every revoked key must have a certificate"
                    );
                    assert!(
                        registry.revoked.iter().all(|k| {
                            matches!(&*registry.certs[k].rx.borrow(), CertState::Available(_))
                        }),
                        "every revoked key must have an available certificate"
                    );
                }
                shared.lock().await.forget(&key);
                let registry = shared.lock().await;
                assert!(
                    registry
                        .revoked
                        .iter()
                        .all(|k| registry.certs.contains_key(k)),
                    "every revoked key should have a certificate even after forget"
                );
            }));
        }

        let scanner = {
            let shared = shared.clone();
            tokio::spawn(async move {
                for _ in 0..50 {
                    let snap = shared.lock().await.snapshot();
                    let revoked_now = HashSet::new();
                    let mut registry = shared.lock().await;
                    registry.apply_scan(&snap, &revoked_now);
                    assert!(
                        registry
                            .revoked
                            .iter()
                            .all(|k| registry.certs.contains_key(k)),
                        "every revoked key must have a certificate even after apply_scan"
                    );
                }
            })
        };

        for task in tasks {
            task.await.unwrap();
        }
        scanner.await.unwrap();

        let registry = shared.lock().await;
        assert_eq!(
            registry.len(),
            0,
            "all keys must be forgotten at this point"
        );
        assert!(registry.revoked.is_empty(), "no key must stay revoked");
        assert_eq!(
            registry.metrics.managed_certificates_revoked.get(),
            0,
            "the gauge must return to zero"
        );
    }

    fn bench_id_name(i: usize) -> String {
        format!("k{i}")
    }
    fn bench_key(i: usize) -> CacheKey {
        CacheKey::Identity(Identity::Spiffe {
            trust_domain: "test".into(),
            namespace: "test".into(),
            service_account: bench_id_name(i).into(),
        })
    }

    async fn bench_open_under_contention(n: usize, with_scan: bool) -> (Vec<u64>, Vec<u64>) {
        let shared = Arc::new(Mutex::new(CertificateRegistry::new(Arc::new(
            IdentityMetrics::default(),
        ))));

        // Seed n keys, each with an available certificate.
        {
            let mut registry = shared.lock().await;
            for idx in 0..n {
                let key = bench_key(idx);
                registry.open(&key, Priority::Background);
                registry.publish(
                    &key,
                    CertState::Available(test_cert(&bench_id_name(idx))),
                    Some(false),
                );
            }
        }
        let scans = Arc::new(std::sync::Mutex::new(Vec::new()));
        let scanner = if with_scan {
            let shared = shared.clone();
            let scans = scans.clone();
            Some(tokio::spawn(async move {
                // Worst case: a scanner that never idles, like a CRL reload storm
                loop {
                    let t0 = std::time::Instant::now();
                    let snap = shared.lock().await.snapshot();
                    let revoked_now = HashSet::new();
                    shared.lock().await.apply_scan(&snap, &revoked_now);
                    scans.lock().unwrap().push(t0.elapsed().as_micros() as u64);
                }
            }))
        } else {
            None
        };

        const OPENERS: usize = 4;
        const OPS_PER_OPENER: usize = 1000;

        let mut openers = Vec::new();
        for t in 0..OPENERS {
            let shared = shared.clone();
            openers.push(tokio::spawn(async move {
                let mut latencies = Vec::with_capacity(OPS_PER_OPENER);
                for idx in 0..OPS_PER_OPENER {
                    let key = bench_key((t * 131 + idx * 7) % n);
                    let t0 = std::time::Instant::now();
                    shared.lock().await.open(&key, Priority::RealTime);
                    latencies.push(t0.elapsed().as_micros() as u64);
                }
                latencies
            }));
        }
        let mut opens = Vec::new();
        for opener in openers {
            opens.extend(opener.await.unwrap());
        }

        if let Some(scanner) = scanner {
            scanner.abort();
        }

        let scan_durations = std::mem::take(&mut *scans.lock().unwrap());
        (opens, scan_durations)
    }

    fn bench_pct(sorted: &[u64], q: f64) -> u64 {
        sorted[((sorted.len() - 1) as f64 * q) as usize]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "manual benchmark"]
    async fn bench_registry_open_contention() {
        for &n in &[10usize, 100, 1000] {
            let (base_opens, _a) = bench_open_under_contention(n, false).await;
            let (scan_opens, scans) = bench_open_under_contention(n, true).await;

            let report = |label: &str, v: &[u64]| {
                let mut s = v.to_vec();
                s.sort_unstable();
                println!(
                    "    {label} n={n} samples={} p50={}us p90={}us p99={}us max={}us",
                    s.len(),
                    bench_pct(&s, 0.50),
                    bench_pct(&s, 0.90),
                    bench_pct(&s, 0.99),
                    s[s.len() - 1]
                );
            };

            println!("baseline(no scan):");
            report("open", &base_opens);
            println!("with concurret apply_scan");
            report("open", &scan_opens);
            if !scans.is_empty() {
                let mut s = scans.clone();
                s.sort_unstable();
                println!(
                    "    scan  n={n} iterations={} avg={:.1}us p50={}us max={}us",
                    s.len(),
                    scans.iter().sum::<u64>() as f64 / s.len() as f64,
                    bench_pct(&s, 0.50),
                    s[s.len() - 1]
                )
            }
        }
    }
}
