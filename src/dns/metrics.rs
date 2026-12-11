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

use hickory_server::server::Request;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::{Registry, Unit};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::metrics::evict::{Evictable, EvictionStats};
use crate::metrics::{DefaultedUnknown, DeferRecorder, Recorder};

use crate::state::workload::Workload;
use crate::strng;
use crate::strng::RichStrng;

#[derive(Clone)]
pub struct Metrics {
    pub requests: Family<DnsLabels, Counter>,
    pub forwarded_requests: Family<DnsLabels, Counter>,
    pub forwarded_failures: Family<DnsLabels, Counter>,
    pub forwarded_duration: Family<DnsLabels, Histogram>,
    /// Series are evicted once unused for this long. Zero disables eviction.
    ttl: Duration,
    /// Usage of each label set; the same labels key every family.
    last_used: Arc<RwLock<HashMap<DnsLabels, Arc<Usage>>>>,
    epoch: Instant,
    /// Label sets evicted so far.
    evicted: Arc<AtomicU64>,
}

#[derive(Default)]
struct Usage {
    /// Writers currently in flight; the series is not swept while this is non-zero.
    active: AtomicUsize,
    /// Millis since `epoch` of the last write.
    last_ms: AtomicU64,
}

/// Keeps a label set from being swept until dropped; see [Metrics::pin].
struct Pin<'a> {
    metrics: &'a Metrics,
    usage: Arc<Usage>,
}

impl Drop for Pin<'_> {
    fn drop(&mut self) {
        let now = self.metrics.now_ms();
        if now.saturating_sub(self.usage.last_ms.load(Ordering::Relaxed)) >= TOUCH_GRANULARITY_MS {
            self.usage.last_ms.store(now, Ordering::Relaxed);
        }
        self.usage.active.fetch_sub(1, Ordering::Release);
    }
}

/// Writes closer together than this don't refresh `last_used`, keeping the hot path read-only.
const TOUCH_GRANULARITY_MS: u64 = 1000;

impl Metrics {
    pub fn new(registry: &mut Registry) -> Self {
        Self::with_eviction_ttl(registry, Duration::ZERO)
    }

    /// Creates metrics that evict a label set once it has been unused for `ttl`. A zero `ttl`
    /// disables eviction.
    pub fn with_eviction_ttl(registry: &mut Registry, ttl: Duration) -> Self {
        let requests = Family::default();
        registry.register(
            "dns_requests",
            "Total number of DNS requests (unstable)",
            requests.clone(),
        );

        let forwarded_requests = Family::default();
        registry.register(
            "dns_upstream_requests",
            "Total number of DNS requests forwarded to upstream (unstable)",
            forwarded_requests.clone(),
        );

        let forwarded_failures = Family::default();
        registry.register(
            "dns_upstream_failures",
            "Total number of DNS requests that failed to forward upstream (unstable)",
            forwarded_failures.clone(),
        );

        let forwarded_duration = Family::<DnsLabels, Histogram>::new_with_constructor(|| {
            Histogram::new(vec![0.0005f64, 0.001, 0.01, 0.1, 1.0, 5.0])
        });
        registry.register_with_unit(
            "dns_upstream_request_duration",
            "Total time in seconds Istio takes to get DNS response from upstream (unstable)",
            Unit::Seconds,
            forwarded_duration.clone(),
        );

        Self {
            requests,
            forwarded_requests,
            forwarded_failures,
            forwarded_duration,
            ttl,
            last_used: Default::default(),
            epoch: Instant::now(),
            evicted: Default::default(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Keeps `labels` from being swept until the returned guard is dropped. Hold it across the
    /// write, so a concurrent sweep cannot evict the series in between and have the write recreate
    /// it untracked.
    fn pin(&self, labels: &DnsLabels) -> Option<Pin<'_>> {
        if self.ttl.is_zero() {
            return None;
        }
        // Incremented under the lock, which a sweep holds exclusively while it decides.
        let pin = |usage: &Arc<Usage>| {
            usage.active.fetch_add(1, Ordering::Acquire);
            Pin {
                metrics: self,
                usage: usage.clone(),
            }
        };
        if let Some(u) = self.last_used.read().expect("dns metrics lock").get(labels) {
            return Some(pin(u));
        }
        let mut m = self.last_used.write().expect("dns metrics lock");
        let u = m.entry(labels.clone()).or_insert_with(|| {
            Arc::new(Usage {
                active: AtomicUsize::new(0),
                last_ms: AtomicU64::new(self.now_ms()),
            })
        });
        Some(pin(u))
    }

    fn sweep(&self, ttl: Duration) -> usize {
        let now = self.now_ms();
        // `last_ms` can lag the last write by up to TOUCH_GRANULARITY_MS, so wait that much longer:
        // a series is never evicted before it has been idle for `ttl`.
        let ttl = ttl.as_millis() as u64 + TOUCH_GRANULARITY_MS;
        let mut evicted = 0;
        // Removing under the write lock, so a concurrent writer waits and recreates its series after.
        self.last_used
            .write()
            .expect("dns metrics lock")
            .retain(|l, usage| {
                let due = usage.active.load(Ordering::Acquire) == 0
                    && now.saturating_sub(usage.last_ms.load(Ordering::Relaxed)) >= ttl;
                if due {
                    self.requests.remove(l);
                    self.forwarded_requests.remove(l);
                    self.forwarded_failures.remove(l);
                    self.forwarded_duration.remove(l);
                    evicted += 1;
                }
                !due
            });
        self.evicted.fetch_add(evicted as u64, Ordering::Relaxed);
        evicted
    }
}

impl Evictable for Metrics {
    fn evict_idle(&self, ttl: Duration) -> Option<usize> {
        (!self.ttl.is_zero()).then(|| self.sweep(ttl))
    }

    fn eviction_stats(&self) -> Vec<EvictionStats> {
        if self.ttl.is_zero() {
            return vec![];
        }
        vec![EvictionStats {
            group: "dns",
            evicted: self.evicted.load(Ordering::Relaxed),
            tracked: self.last_used.read().expect("dns metrics lock").len(),
        }]
    }
}

impl DeferRecorder for Metrics {}

#[derive(Clone, Hash, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct DnsLabels {
    request_query_type: DefaultedUnknown<RichStrng>,
    request_protocol: RichStrng,

    // Source workload.
    source_canonical_service: DefaultedUnknown<RichStrng>,
    source_canonical_revision: DefaultedUnknown<RichStrng>,
}

impl DnsLabels {
    pub fn new(r: &Request) -> Self {
        Self {
            request_query_type: r
                .request_info()
                .map(|q| q.query.query_type().to_string().to_lowercase())
                .ok()
                .map(|s| RichStrng::from(strng::new(s)))
                .into(),
            request_protocol: r.protocol().to_string().to_lowercase().into(),
            source_canonical_service: Default::default(),
            source_canonical_revision: Default::default(),
        }
    }

    pub fn with_source(mut self, w: &Workload) -> Self {
        self.source_canonical_service = w.canonical_name.clone().into();
        self.source_canonical_revision = w.canonical_revision.clone().into();

        self
    }
}

#[derive(Clone)]
pub struct DnsRequest<'a> {
    pub request: &'a Request,
    pub source: Option<&'a Workload>,
}

impl Recorder<DnsRequest<'_>, u64> for Metrics {
    fn record(&self, reason: &DnsRequest, count: u64) {
        let labels = DnsLabels::from(reason);
        let _pin = self.pin(&labels);
        self.requests.get_or_create(&labels).inc_by(count);
    }
}

impl From<&DnsRequest<'_>> for DnsLabels {
    fn from(value: &DnsRequest) -> Self {
        let mut labels = Self::new(value.request);
        if let Some(source) = &value.source {
            labels = labels.with_source(source)
        }
        labels
    }
}

#[derive(Clone)]
pub struct ForwardedRequest<'a> {
    pub request: &'a Request,
    pub source: Option<&'a Workload>,
}

impl Recorder<ForwardedRequest<'_>, u64> for Metrics {
    fn record(&self, reason: &ForwardedRequest, count: u64) {
        let labels = DnsLabels::from(reason);
        let _pin = self.pin(&labels);
        self.forwarded_requests.get_or_create(&labels).inc_by(count);
    }
}

impl From<&ForwardedRequest<'_>> for DnsLabels {
    fn from(value: &ForwardedRequest) -> Self {
        let mut labels = Self::new(value.request);
        if let Some(source) = &value.source {
            labels = labels.with_source(source)
        }
        labels
    }
}

#[derive(Clone)]
pub struct ForwardedFailure<'a> {
    pub request: &'a Request,
    pub source: Option<&'a Workload>,
}

impl Recorder<ForwardedFailure<'_>, u64> for Metrics {
    fn record(&self, reason: &ForwardedFailure, count: u64) {
        let labels = DnsLabels::from(reason);
        let _pin = self.pin(&labels);
        self.forwarded_failures.get_or_create(&labels).inc_by(count);
    }
}

impl From<&ForwardedFailure<'_>> for DnsLabels {
    fn from(value: &ForwardedFailure) -> Self {
        let mut labels = Self::new(value.request);
        if let Some(source) = &value.source {
            labels = labels.with_source(source)
        }
        labels
    }
}

#[derive(Clone)]
pub struct ForwardedDuration<'a> {
    pub request: &'a Request,
    pub source: Option<&'a Workload>,
}

impl Recorder<ForwardedDuration<'_>, Duration> for Metrics {
    fn record(&self, reason: &ForwardedDuration, duration: Duration) {
        let labels = DnsLabels::from(reason);
        let _pin = self.pin(&labels);
        self.forwarded_duration
            .get_or_create(&labels)
            .observe(duration.as_secs_f64());
    }
}

impl From<&ForwardedDuration<'_>> for DnsLabels {
    fn from(value: &ForwardedDuration) -> Self {
        let mut labels = Self::new(value.request);
        if let Some(source) = &value.source {
            labels = labels.with_source(source)
        }
        labels
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(service: &str) -> DnsLabels {
        DnsLabels {
            request_query_type: Default::default(),
            request_protocol: "udp".into(),
            source_canonical_service: Some(RichStrng::from(strng::new(service))).into(),
            source_canonical_revision: Default::default(),
        }
    }

    /// Metrics with eviction on, whose clock started a minute ago so that [age] can move last uses
    /// into the past.
    fn metrics() -> Metrics {
        let mut m = Metrics::with_eviction_ttl(&mut Registry::default(), Duration::from_secs(3600));
        m.epoch = m.epoch.checked_sub(Duration::from_secs(60)).unwrap();
        m
    }

    /// Moves the last use of every label set `by` into the past.
    fn age(m: &Metrics, by: Duration) {
        for u in m.last_used.read().unwrap().values() {
            u.last_ms
                .fetch_sub(by.as_millis() as u64, Ordering::Relaxed);
        }
    }

    const GRANULARITY: Duration = Duration::from_millis(TOUCH_GRANULARITY_MS);

    #[test]
    fn idle_series_are_evicted_from_every_family() {
        let m = metrics();
        let (a, b) = (labels("a"), labels("b"));
        for l in [&a, &b] {
            drop(m.pin(l));
            m.requests.get_or_create(l).inc();
            m.forwarded_requests.get_or_create(l).inc();
            m.forwarded_failures.get_or_create(l).inc();
            m.forwarded_duration.get_or_create(l).observe(0.1);
        }

        // Nothing has been idle for an hour yet.
        m.evict_idle(Duration::from_secs(3600));
        assert!(m.requests.get(&a).is_some());

        // A clone, like the one the scrape handler holds, shares the totals.
        let stats = |evicted, tracked| {
            vec![EvictionStats {
                group: "dns",
                evicted,
                tracked,
            }]
        };
        assert_eq!(m.clone().eviction_stats(), stats(0, 2));

        drop(m.pin(&b));
        age(&m, GRANULARITY);
        assert_eq!(m.sweep(Duration::ZERO), 2);
        for l in [&a, &b] {
            assert!(m.requests.get(l).is_none());
            assert!(m.forwarded_requests.get(l).is_none());
            assert!(m.forwarded_failures.get(l).is_none());
            assert!(m.forwarded_duration.get(l).is_none());
        }
        assert_eq!(m.clone().eviction_stats(), stats(2, 0));
    }

    #[test]
    fn pinned_series_are_not_evicted() {
        let m = metrics();
        let l = labels("a");
        let pin = m.pin(&l);
        m.requests.get_or_create(&l).inc();
        age(&m, GRANULARITY);
        assert_eq!(m.sweep(Duration::ZERO), 0);
        assert!(m.requests.get(&l).is_some());
        drop(pin);
        age(&m, GRANULARITY);
        assert_eq!(m.sweep(Duration::ZERO), 1);
    }

    // A write less than TOUCH_GRANULARITY_MS after the last stamp does not refresh it, so the stamp
    // can be older than the last write. The series must still not go before it has been idle for
    // the TTL.
    #[test]
    fn evicted_only_once_idle_for_the_ttl() {
        let m = metrics();
        let l = labels("a");
        let ttl = Duration::from_secs(1);
        drop(m.pin(&l));
        age(&m, Duration::from_millis(900));
        // Written again 0.9s after the stamp: not refreshed.
        drop(m.pin(&l));
        age(&m, Duration::from_millis(600));
        assert_eq!(m.sweep(ttl), 0, "idle for 0.6s only");
        age(&m, Duration::from_millis(500));
        assert_eq!(m.sweep(ttl), 1, "idle for 1.1s");
    }

    #[test]
    fn disabled_without_ttl() {
        let m = Metrics::new(&mut Registry::default());
        let l = labels("a");
        drop(m.pin(&l));
        m.requests.get_or_create(&l).inc();
        assert_eq!(m.evict_idle(Duration::ZERO), None);
        assert!(m.requests.get(&l).is_some());
        assert!(m.eviction_stats().is_empty());
    }
}
