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

//! Idle-based eviction of connection metric series.
//!
//! The [Evictor] remembers when each connection label set was last active. A series is dropped once
//! it has had no open connections and no new activity for the configured TTL: by the first scrape
//! after that by default, or by [evict_periodically] when an eviction interval is set. This bounds
//! metric cardinality for short-lived workloads without tracking workload lifecycle at all.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeLabelSet, EncodeMetric};
use prometheus_client::metrics::MetricType;
use prometheus_client::metrics::counter::ConstCounter;
use prometheus_client::metrics::gauge::ConstGauge;
use prometheus_client::registry::Registry;
use tracing::debug;

use crate::config::Config;
use crate::proxy::metrics::{CommonTrafficLabels, OnDemandDnsLabels};

/// A source of metric series that can be evicted when idle.
pub trait Evictable: Send + Sync {
    /// Evicts series idle for at least `ttl`. Returns the number evicted, or None if eviction is
    /// disabled.
    fn evict_idle(&self, ttl: Duration) -> Option<usize>;

    /// Eviction totals for each group of label sets this source tracks. Empty if eviction is
    /// disabled.
    fn eviction_stats(&self) -> Vec<EvictionStats>;
}

/// Eviction totals for one group of label sets, exported by [EvictionCollector].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictionStats {
    /// The metrics keyed by these label sets, named by their prefix: `tcp` for the connection
    /// metrics, `on_demand_dns` or `dns`.
    pub group: &'static str,
    /// Label sets evicted since start-up.
    pub evicted: u64,
    /// Label sets tracked now.
    pub tracked: usize,
}

/// Number of independently locked shards. Connections open and close on the proxy hot path, so
/// label sets are spread over shards to keep unrelated traffic from contending on a single lock.
const SHARDS: usize = 16;

#[derive(Debug)]
struct SeriesState {
    /// Number of connections currently open with these labels.
    active: usize,
    /// Last time a connection with these labels opened or closed.
    last_active: Instant,
}

type Shard = Mutex<HashMap<CommonTrafficLabels, SeriesState>>;

#[derive(Debug)]
pub struct Evictor {
    ttl: Duration,
    hasher: RandomState,
    shards: [Shard; SHARDS],
    /// Writers in flight and last use of each on-demand DNS series. They are not tied to a
    /// connection.
    on_demand_dns: Mutex<HashMap<OnDemandDnsLabels, (usize, Instant)>>,
    /// Connection label sets evicted so far.
    evicted: AtomicU64,
    /// On-demand DNS label sets evicted so far.
    evicted_on_demand_dns: AtomicU64,
}

/// Keeps a series from being swept while it is written; see [Evictor::pin].
#[must_use]
pub struct Pin<'a> {
    evictor: &'a Evictor,
    labels: &'a CommonTrafficLabels,
}

impl Drop for Pin<'_> {
    fn drop(&mut self) {
        self.evictor.with_state(self.labels, |s| {
            s.active = s.active.saturating_sub(1);
            s.last_active = Instant::now();
        });
    }
}

/// Keeps an on-demand DNS series from being swept while it is written; see
/// [Evictor::pin_on_demand_dns].
#[must_use]
pub struct DnsPin<'a> {
    evictor: &'a Evictor,
    labels: &'a OnDemandDnsLabels,
}

impl Drop for DnsPin<'_> {
    fn drop(&mut self) {
        let mut m = self.evictor.on_demand_dns.lock().expect("evictor mutex");
        if let Some((active, last)) = m.get_mut(self.labels) {
            *active = active.saturating_sub(1);
            *last = Instant::now();
        }
    }
}

impl Evictor {
    pub fn new(ttl: Duration) -> Self {
        Evictor {
            ttl,
            hasher: RandomState::new(),
            shards: Default::default(),
            on_demand_dns: Default::default(),
            evicted: Default::default(),
            evicted_on_demand_dns: Default::default(),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Runs `f` on the state for `labels`, creating it if needed.
    fn with_state<R>(
        &self,
        labels: &CommonTrafficLabels,
        f: impl FnOnce(&mut SeriesState) -> R,
    ) -> R {
        let shard = &self.shards[self.hasher.hash_one(labels) as usize % SHARDS];
        let mut shard = shard.lock().expect("evictor mutex");
        if let Some(s) = shard.get_mut(labels) {
            return f(s);
        }
        f(shard.entry(labels.clone()).or_insert(SeriesState {
            active: 0,
            last_active: Instant::now(),
        }))
    }

    /// Records that a connection has opened with `labels`.
    pub fn connection_opened(&self, labels: &CommonTrafficLabels) {
        self.opened_at(labels, Instant::now());
    }

    fn opened_at(&self, labels: &CommonTrafficLabels, now: Instant) {
        self.with_state(labels, |s| {
            s.active += 1;
            s.last_active = now;
        });
    }

    /// Records that a connection opened with `open` has closed. `closed` are the final labels,
    /// which can differ from the ones at open (for example, response flags); both are marked as
    /// recently active.
    pub fn connection_closed(&self, open: &CommonTrafficLabels, closed: &CommonTrafficLabels) {
        self.closed_at(open, closed, Instant::now());
    }

    fn closed_at(&self, open: &CommonTrafficLabels, closed: &CommonTrafficLabels, now: Instant) {
        self.with_state(open, |s| {
            s.active = s.active.saturating_sub(1);
            s.last_active = now;
        });
        if open != closed {
            self.with_state(closed, |s| s.last_active = now);
        }
    }

    /// Keeps `labels` from being swept until the returned guard is dropped, for series written
    /// outside a connection's open/close. Hold it across the write, so a concurrent sweep cannot
    /// evict the series in between and have the write recreate it untracked.
    pub fn pin<'a>(&'a self, labels: &'a CommonTrafficLabels) -> Pin<'a> {
        self.with_state(labels, |s| s.active += 1);
        Pin {
            evictor: self,
            labels,
        }
    }

    /// Like [Self::pin], for an on-demand DNS series.
    pub fn pin_on_demand_dns<'a>(&'a self, labels: &'a OnDemandDnsLabels) -> DnsPin<'a> {
        self.on_demand_dns
            .lock()
            .expect("evictor mutex")
            .entry(labels.clone())
            .or_insert((0, Instant::now()))
            .0 += 1;
        DnsPin {
            evictor: self,
            labels,
        }
    }

    /// Calls `evict` for every on-demand DNS series with no writers in flight that has been unused
    /// for at least `ttl`, and stops tracking it. Returns the number evicted.
    pub fn sweep_on_demand_dns(
        &self,
        now: Instant,
        ttl: Duration,
        mut evict: impl FnMut(&OnDemandDnsLabels),
    ) -> usize {
        let mut evicted = 0;
        // Evicting under the lock, for the same reason as in [Self::sweep_idle].
        self.on_demand_dns
            .lock()
            .expect("evictor mutex")
            .retain(|labels, (active, last)| {
                let due = *active == 0 && now.saturating_duration_since(*last) >= ttl;
                if due {
                    evict(labels);
                    evicted += 1;
                }
                !due
            });
        self.evicted_on_demand_dns
            .fetch_add(evicted as u64, Ordering::Relaxed);
        evicted
    }

    /// Number of label sets currently tracked.
    pub fn tracked(&self) -> usize {
        self.stats().iter().map(|s| s.tracked).sum()
    }

    /// Eviction totals for connection and on-demand DNS label sets.
    pub fn stats(&self) -> [EvictionStats; 2] {
        let connections = self
            .shards
            .iter()
            .map(|s| s.lock().expect("evictor mutex").len())
            .sum();
        let on_demand_dns = self.on_demand_dns.lock().expect("evictor mutex").len();
        [
            EvictionStats {
                group: "tcp",
                evicted: self.evicted.load(Ordering::Relaxed),
                tracked: connections,
            },
            EvictionStats {
                group: "on_demand_dns",
                evicted: self.evicted_on_demand_dns.load(Ordering::Relaxed),
                tracked: on_demand_dns,
            },
        ]
    }

    /// Calls `evict` for every connection label set with no open connections
    /// that has been idle for at least one TTL, and stops tracking it. Returns the number of
    /// connection label sets evicted.
    pub fn sweep(&self, now: Instant, evict: impl FnMut(&CommonTrafficLabels)) -> usize {
        self.sweep_idle(now, self.ttl, evict)
    }

    /// Like [Self::sweep], but evicts label sets idle for at least `ttl` instead of the configured
    /// one.
    pub fn sweep_idle(
        &self,
        now: Instant,
        ttl: Duration,
        mut evict: impl FnMut(&CommonTrafficLabels),
    ) -> usize {
        let mut evicted = 0;
        for shard in &self.shards {
            // One shard at a time, so a scrape never blocks the whole hot path.
            shard.lock().expect("evictor mutex").retain(|labels, s| {
                let due = s.active == 0 && now.saturating_duration_since(s.last_active) >= ttl;
                if due {
                    // Evict while still holding the shard lock. A concurrent open with the same
                    // labels then waits for us and recreates its series afterwards, instead of
                    // having a fresh series deleted underneath it. Metric families take their own
                    // locks, but nothing takes those and then calls back into the evictor.
                    evict(labels);
                    evicted += 1;
                }
                !due
            });
        }
        self.evicted.fetch_add(evicted as u64, Ordering::Relaxed);
        evicted
    }
}

/// Evicts series idle for at least `metrics_eviction_ttl` from every source once per
/// `metrics_eviction_interval`, for as long as the future is polled. This replaces eviction on
/// scrape, so that eviction does not depend on how often, or by how many scrapers, metrics are
/// scraped. The interval must not be zero.
pub async fn evict_periodically(config: Arc<Config>, sources: Vec<Arc<dyn Evictable>>) {
    let ttl = config.metrics_eviction_ttl;
    let mut ticks = tokio::time::interval(config.metrics_eviction_interval);
    // After a stall, sweep once and then wait a full interval, rather than sweeping several times
    // in a row to catch up.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick completes at once, when nothing can have been idle for a TTL yet.
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let evicted: usize = sources.iter().filter_map(|s| s.evict_idle(ttl)).sum();
        if evicted > 0 {
            debug!(evicted, "evicted idle metric label sets");
        }
    }
}

/// Exports, for every group of label sets of every source, how many have been evicted and how
/// many are tracked now.
pub struct EvictionCollector {
    sources: Vec<Arc<dyn Evictable>>,
}

impl EvictionCollector {
    pub fn register(registry: &mut Registry, sources: Vec<Arc<dyn Evictable>>) {
        registry.register_collector(Box::new(EvictionCollector { sources }));
    }
}

impl fmt::Debug for EvictionCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvictionCollector")
            .field("sources", &self.sources.len())
            .finish()
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct GroupLabels {
    metric_group: &'static str,
}

impl Collector for EvictionCollector {
    fn encode(&self, mut encoder: DescriptorEncoder) -> Result<(), fmt::Error> {
        let stats: Vec<EvictionStats> = self
            .sources
            .iter()
            .flat_map(|s| s.eviction_stats())
            .collect();
        if stats.is_empty() {
            return Ok(());
        }
        let mut family = encoder.encode_descriptor(
            "metrics_evicted_label_sets",
            "The total number of idle label sets evicted from metrics (unstable).",
            None,
            MetricType::Counter,
        )?;
        for s in &stats {
            let labels = GroupLabels {
                metric_group: s.group,
            };
            ConstCounter::new(s.evicted).encode(family.encode_family(&labels)?)?;
        }
        let mut family = encoder.encode_descriptor(
            "metrics_tracked_label_sets",
            "The current number of label sets tracked for eviction (unstable).",
            None,
            MetricType::Gauge,
        )?;
        for s in &stats {
            let labels = GroupLabels {
                metric_group: s.group,
            };
            ConstGauge::new(s.tracked as i64).encode(family.encode_family(&labels)?)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::metrics::RequestProtocol;

    fn labels(request_protocol: RequestProtocol) -> CommonTrafficLabels {
        let mut l = CommonTrafficLabels::default();
        l.request_protocol = request_protocol;
        l
    }

    fn swept(e: &Evictor, now: Instant) -> Vec<CommonTrafficLabels> {
        let mut out = vec![];
        e.sweep(now, |l| out.push(l.clone()));
        out
    }

    #[test]
    fn evicts_only_after_idle_ttl() {
        let e = Evictor::new(Duration::from_secs(60));
        let l = labels(RequestProtocol::tcp);
        e.connection_opened(&l);
        e.connection_closed(&l, &l);
        let t0 = Instant::now();

        assert!(swept(&e, t0 + Duration::from_secs(30)).is_empty());
        assert_eq!(swept(&e, t0 + Duration::from_secs(61)), vec![l]);
        // Already evicted and no longer tracked.
        assert_eq!(e.tracked(), 0);
        assert!(swept(&e, t0 + Duration::from_secs(600)).is_empty());
    }

    #[test]
    fn activity_resets_the_idle_clock() {
        let e = Evictor::new(Duration::from_secs(60));
        let l = labels(RequestProtocol::tcp);
        let t0 = Instant::now();
        e.opened_at(&l, t0);
        e.closed_at(&l, &l, t0);
        // New traffic arrives just before the first close would have expired.
        let t1 = t0 + Duration::from_secs(50);
        e.opened_at(&l, t1);
        e.closed_at(&l, &l, t1);
        assert!(swept(&e, t0 + Duration::from_secs(70)).is_empty());
        assert_eq!(swept(&e, t1 + Duration::from_secs(60)), vec![l]);
    }

    #[test]
    fn pinned_series_are_not_evicted() {
        let e = Evictor::new(Duration::from_secs(60));
        let l = labels(RequestProtocol::tcp);
        let later = Instant::now() + Duration::from_secs(600);
        let pin = e.pin(&l);
        assert!(swept(&e, later).is_empty());
        let sweep_idle = |ttl| e.sweep_idle(later, ttl, |_| {});
        assert_eq!(sweep_idle(Duration::ZERO), 0);

        // Unpinning counts as activity.
        drop(pin);
        assert!(swept(&e, Instant::now()).is_empty());
        assert_eq!(swept(&e, Instant::now() + Duration::from_secs(61)), vec![l]);
    }

    #[test]
    fn pinned_on_demand_dns_is_not_evicted() {
        let e = Evictor::new(Duration::from_secs(60));
        let l = OnDemandDnsLabels::new();
        let later = Instant::now() + Duration::from_secs(600);
        let pin = e.pin_on_demand_dns(&l);
        assert_eq!(e.sweep_on_demand_dns(later, Duration::ZERO, |_| {}), 0);
        drop(pin);
        assert_eq!(e.sweep_on_demand_dns(later, Duration::ZERO, |_| {}), 1);
    }

    #[test]
    fn open_connections_are_not_evicted() {
        let e = Evictor::new(Duration::from_secs(60));
        let open = labels(RequestProtocol::tcp);
        let later = Instant::now() + Duration::from_secs(600);
        e.connection_opened(&open);
        assert!(swept(&e, later).is_empty());

        // The connection closes with different final labels: both series are fresh again, and
        // are evicted once idle.
        let closed = labels(RequestProtocol::http);
        e.connection_closed(&open, &closed);
        assert!(swept(&e, Instant::now()).is_empty());
        assert_eq!(swept(&e, Instant::now() + Duration::from_secs(61)).len(), 2);
    }

    #[test]
    fn stats_count_evictions_per_group() {
        let e = Evictor::new(Duration::from_secs(60));
        let (idle, open) = (labels(RequestProtocol::tcp), labels(RequestProtocol::http));
        e.connection_opened(&idle);
        e.connection_closed(&idle, &idle);
        e.connection_opened(&open);
        drop(e.pin_on_demand_dns(&OnDemandDnsLabels::new()));
        let stats = |e: &Evictor| e.stats().map(|s| (s.group, s.evicted, s.tracked));
        assert_eq!(stats(&e), [("tcp", 0, 2), ("on_demand_dns", 0, 1)]);

        let later = Instant::now() + Duration::from_secs(61);
        e.sweep(later, |_| {});
        e.sweep_on_demand_dns(later, e.ttl(), |_| {});
        assert_eq!(stats(&e), [("tcp", 1, 1), ("on_demand_dns", 1, 0)]);
        // Totals only go up.
        e.connection_opened(&idle);
        assert_eq!(stats(&e), [("tcp", 1, 2), ("on_demand_dns", 1, 0)]);
    }

    #[derive(Default)]
    struct FakeSource {
        stats: Vec<EvictionStats>,
        /// The TTL of each call to evict_idle.
        calls: Mutex<Vec<Duration>>,
    }

    impl Evictable for FakeSource {
        fn evict_idle(&self, ttl: Duration) -> Option<usize> {
            self.calls.lock().unwrap().push(ttl);
            Some(0)
        }

        fn eviction_stats(&self) -> Vec<EvictionStats> {
            self.stats.clone()
        }
    }

    fn encode(sources: Vec<Arc<dyn Evictable>>) -> String {
        let mut registry = Registry::default();
        EvictionCollector::register(registry.sub_registry_with_prefix("istio"), sources);
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, &registry).unwrap();
        out
    }

    #[test]
    fn collector_exports_stats_of_every_source() {
        let stats = |group, evicted, tracked| EvictionStats {
            group,
            evicted,
            tracked,
        };
        let out = encode(vec![
            Arc::new(FakeSource {
                stats: vec![stats("tcp", 3, 5), stats("on_demand_dns", 0, 1)],
                ..Default::default()
            }),
            // Eviction disabled: nothing to report.
            Arc::new(FakeSource::default()),
            Arc::new(FakeSource {
                stats: vec![stats("dns", 2, 0)],
                ..Default::default()
            }),
        ]);
        for line in [
            "# TYPE istio_metrics_evicted_label_sets counter",
            "istio_metrics_evicted_label_sets_total{metric_group=\"tcp\"} 3",
            "istio_metrics_evicted_label_sets_total{metric_group=\"on_demand_dns\"} 0",
            "istio_metrics_evicted_label_sets_total{metric_group=\"dns\"} 2",
            "# TYPE istio_metrics_tracked_label_sets gauge",
            "istio_metrics_tracked_label_sets{metric_group=\"tcp\"} 5",
            "istio_metrics_tracked_label_sets{metric_group=\"on_demand_dns\"} 1",
            "istio_metrics_tracked_label_sets{metric_group=\"dns\"} 0",
        ] {
            assert!(out.lines().any(|l| l == line), "missing {line:?}:\n{out}");
        }
    }

    #[test]
    fn collector_exports_nothing_when_disabled() {
        assert_eq!(encode(vec![Arc::new(FakeSource::default())]), "# EOF\n");
        assert_eq!(encode(vec![]), "# EOF\n");
    }

    /// Runs [evict_periodically] over two sources.
    fn spawn_timer(
        interval: Duration,
        ttl: Duration,
    ) -> ([Arc<FakeSource>; 2], tokio::task::JoinHandle<()>) {
        let sources: [Arc<FakeSource>; 2] = Default::default();
        let config = Config {
            metrics_eviction_interval: interval,
            metrics_eviction_ttl: ttl,
            ..crate::test_helpers::test_config()
        };
        let task = tokio::spawn(evict_periodically(
            Arc::new(config),
            sources.iter().map(|s| s.clone() as _).collect(),
        ));
        (sources, task)
    }

    fn calls(sources: &[Arc<FakeSource>; 2]) -> [Vec<Duration>; 2] {
        sources.each_ref().map(|s| s.calls.lock().unwrap().clone())
    }

    #[tokio::test(start_paused = true)]
    async fn evicts_every_source_once_per_interval() {
        let (interval, ttl) = (Duration::from_secs(10), Duration::from_secs(60));
        let (sources, task) = spawn_timer(interval, ttl);

        // Not at start-up.
        tokio::time::sleep(interval / 2).await;
        assert!(calls(&sources).iter().all(Vec::is_empty));
        // Then once per interval, with the configured TTL.
        tokio::time::sleep(interval).await;
        assert_eq!(calls(&sources), [vec![ttl], vec![ttl]]);
        tokio::time::sleep(interval).await;
        assert_eq!(calls(&sources), [vec![ttl, ttl], vec![ttl, ttl]]);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn sweeps_once_after_a_stall() {
        let interval = Duration::from_secs(10);
        let (sources, task) = spawn_timer(interval, Duration::from_secs(60));
        let sweeps = || calls(&sources)[0].len();
        tokio::time::sleep(interval / 2).await;

        // Miss the ticks at 10s, 20s and 30s, as if the runtime had been blocked until 35s.
        tokio::time::advance(interval * 3).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(sweeps(), 1, "one sweep, not one per missed tick");
        // The next sweep is a full interval after that one (45s), not on the old schedule (40s).
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert_eq!(sweeps(), 1);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(sweeps(), 2);
        task.abort();
    }
}
