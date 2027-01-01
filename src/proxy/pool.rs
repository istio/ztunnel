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

#![warn(clippy::cast_lossless)]
use super::{Error, SocketFactory};
use super::{LocalWorkloadInformation, h2};
use futures_util::TryFutureExt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{Mutex, Notify, watch};
use tokio::time::Instant;
use tracing::{debug, trace};

use crate::baggage::Baggage;
use crate::config;
use crate::proxy::h2::H2Stream;
use crate::proxy::h2::client::{ConnReadiness, H2ConnectClient, ReservedClient, WorkloadKey};

const MAX_POOLED_CONNECTIONS: usize = 500;

// A relatively nonstandard HTTP/2 connection pool designed to allow multiplexing proxied workload connections
// over a (smaller) number of HTTP/2 mTLS tunnels.
//
// The following invariants apply to this pool:
// - Every workload (inpod mode) gets its own connpool.
// - Every unique src/dest key gets their own dedicated connections inside the pool.
// - Every unique src/dest key gets 1-n dedicated connections, capped globally at MAX_POOLED_CONNECTIONS.
#[derive(Clone)]
pub struct WorkloadHBONEPool {
    state: Arc<PoolState>,
}

struct PoolState {
    timeout_tx: watch::Sender<bool>,
    keys: flurry::HashMap<WorkloadKey, Arc<KeyState>>,
    total_conns: AtomicUsize,
    next_conn_id: AtomicU64,
    reaper_running: AtomicBool,
    evict_lock: std::sync::Mutex<()>,
    epoch: Instant,
    pool_unused_release_timeout: Duration,
    max_pooled_connections: usize,
    spawner: ConnSpawner,
}

struct KeyState {
    conns: std::sync::Mutex<KeyConns>,
    dial_lock: Mutex<()>,
    stream_freed: Arc<Notify>,
}

impl KeyState {
    fn new() -> Self {
        Self {
            conns: std::sync::Mutex::new(KeyConns {
                entries: Vec::new(),
                retired: false,
            }),
            dial_lock: Mutex::new(()),
            stream_freed: Arc::new(Notify::new()),
        }
    }
}

struct KeyConns {
    entries: Vec<PooledConn>,
    retired: bool,
}

struct PooledConn {
    id: u64,
    client: H2ConnectClient,
}

enum CheckoutOutcome {
    Reserved(ReservedClient),
    None,
    Retired,
}

enum ReapResult {
    Empty,
    NextCheck(Duration),
}

struct DialCleanup<'a> {
    pool: &'a PoolState,
    key: &'a WorkloadKey,
    key_state: &'a Arc<KeyState>,
    guard: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl Drop for DialCleanup<'_> {
    fn drop(&mut self) {
        // Release dial_lock first so try_retire_key can remove an empty key when no waiter takes over.
        drop(self.guard.take());
        let is_empty = self.key_state.conns.lock().unwrap().entries.is_empty();
        if is_empty {
            self.pool.try_retire_key(self.key, self.key_state);
        }
    }
}

struct ConnSpawner {
    cfg: Arc<config::Config>,
    socket_factory: Arc<dyn SocketFactory + Send + Sync>,
    local_workload: Arc<LocalWorkloadInformation>,
    timeout_rx: watch::Receiver<bool>,
    crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
    metrics: Arc<crate::proxy::Metrics>,
}

// Does nothing but spawn new conns when asked
impl ConnSpawner {
    async fn new_pool_conn(
        &self,
        key: WorkloadKey,
        deadline: Option<Instant>,
        epoch: Instant,
        stream_freed: Arc<Notify>,
    ) -> Result<H2ConnectClient, Error> {
        debug!("spawning new pool conn for {}", key);

        let cert = self.local_workload.fetch_certificate().await?;
        let connector = cert.outbound_connector(key.dst_id.clone(), self.crl_manager.clone())?;
        let connect_timeout = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let tcp_stream =
            super::freebind_connect(None, key.dst, self.socket_factory.as_ref(), connect_timeout)
                .await
                .map_err(Error::Io)?;

        let tls_stream = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::Tls,
            connector.connect(tcp_stream).map_err(|e| {
                if crate::tls::io_error_is_cert_revoked(&e) {
                    self.metrics
                        .record_crl_rejection(crate::proxy::metrics::Reporter::source);
                    Error::Teardown(super::h2::Teardown::CertificateRevoked)
                } else {
                    e.into()
                }
            }),
        )
        .await?;
        trace!("connector connected, handshaking");
        // Enforce CRL revocation on this tunnel for its whole lifetime
        let revocation = self.crl_manager.as_ref().map(|crl_manager| {
            let (_, ssl) = tls_stream.get_ref();
            let peer_identity = {
                let x509_cert = crate::tls::certificate_from_connection(ssl);
                crate::tls::identity(&x509_cert)
            };
            crl_manager.register(crate::tls::revocation::ConnRegistration::from_conn(
                ssl,
                peer_identity,
                cert.root_store(),
                webpki::KeyUsage::server_auth(),
                crate::proxy::metrics::Reporter::source,
            ))
        });
        let sender = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::Http2,
            h2::client::spawn_connection(
                self.cfg.clone(),
                tls_stream,
                self.timeout_rx.clone(),
                revocation,
                Default::default(),
                Some((epoch, stream_freed)),
            ),
        )
        .await?;
        Ok(sender)
    }
}

impl PoolState {
    fn now_nanos(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    fn get_or_insert_key(&self, key: &WorkloadKey) -> Arc<KeyState> {
        let guard = self.keys.guard();
        if let Some(existing) = self.keys.get(key, &guard) {
            return existing.clone();
        }
        match self
            .keys
            .try_insert(key.clone(), Arc::new(KeyState::new()), &guard)
        {
            Ok(inserted) => inserted.clone(),
            Err(existing) => existing.current.clone(),
        }
    }

    fn try_checkout_existing(
        &self,
        key: &WorkloadKey,
        key_state: &Arc<KeyState>,
    ) -> CheckoutOutcome {
        let mut dead_conns = Vec::new();
        let chosen = {
            let mut guard = key_state.conns.lock().unwrap();
            if guard.retired {
                return CheckoutOutcome::Retired;
            }
            let mut i = 0;
            let mut selected = None;
            while i < guard.entries.len() {
                match guard.entries[i].client.try_reserve_stream() {
                    Ok(reserved) => {
                        debug!("re-using connection for {}", key);
                        selected = Some(reserved);
                        break;
                    }
                    Err(ConnReadiness::Busy) => {
                        i += 1;
                    }
                    Err(ConnReadiness::Dead) => {
                        debug!("checked out broken connection for {}, dropping it", key);
                        dead_conns.push(guard.entries.remove(i));
                    }
                }
            }
            selected
        };

        let dead_count = dead_conns.len();
        if dead_count > 0 {
            self.total_conns.fetch_sub(dead_count, Ordering::SeqCst);
            drop(dead_conns);
        }

        match chosen {
            Some(reserved) => CheckoutOutcome::Reserved(reserved),
            None => CheckoutOutcome::None,
        }
    }

    fn try_retire_key(&self, key: &WorkloadKey, target: &Arc<KeyState>) {
        let guard = self.keys.guard();
        self.keys.compute_if_present(
            key,
            |_k, current| {
                if !Arc::ptr_eq(current, target) {
                    return Some(current.clone());
                }
                let Ok(_dial) = current.dial_lock.try_lock() else {
                    return Some(current.clone());
                };
                let mut conns = current.conns.lock().unwrap();
                if !conns.entries.is_empty() {
                    return Some(current.clone());
                }
                conns.retired = true;
                None
            },
            &guard,
        );
    }

    fn evict_excess(&self) {
        let _evict_guard = self.evict_lock.lock().unwrap();
        while self.total_conns.load(Ordering::Acquire) > self.max_pooled_connections {
            let victim = {
                let guard = self.keys.guard();
                let mut best: Option<(&WorkloadKey, &Arc<KeyState>, u64, bool, u64)> = None;
                for (key, key_state) in self.keys.iter(&guard) {
                    let conns = key_state.conns.lock().unwrap();
                    for entry in &conns.entries {
                        let is_active = entry.client.stream_count() > 0;
                        let last_used = entry.client.last_used_nanos();
                        let candidate_rank = (is_active, last_used, entry.id);
                        let replace = match &best {
                            None => true,
                            Some((_, _, best_id, best_active, best_last_used)) => {
                                candidate_rank < (*best_active, *best_last_used, *best_id)
                            }
                        };
                        if replace {
                            best = Some((key, key_state, entry.id, is_active, last_used));
                        }
                    }
                }
                best.map(|(k, s, id, _, _)| (k.clone(), s.clone(), id))
            };

            let Some((victim_key, victim_state, victim_id)) = victim else {
                break;
            };

            let (removed, became_empty) = {
                let mut conns = victim_state.conns.lock().unwrap();
                let removed = conns
                    .entries
                    .iter()
                    .position(|e| e.id == victim_id)
                    .map(|idx| conns.entries.remove(idx));
                let became_empty = removed.is_some() && conns.entries.is_empty();
                (removed, became_empty)
            };

            if let Some(evicted) = removed {
                self.total_conns.fetch_sub(1, Ordering::SeqCst);
                drop(evicted);
                if became_empty {
                    self.try_retire_key(&victim_key, &victim_state);
                }
            }
        }
    }

    fn reap_idle_and_next_deadline(&self) -> ReapResult {
        let now = self.now_nanos();
        let idle_ns: u64 = self
            .pool_unused_release_timeout
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX);
        let mut any_conn = false;
        let mut has_idle_remaining = false;
        let mut next_idle_sleep_ns = idle_ns;
        let mut to_retire: Vec<(WorkloadKey, Arc<KeyState>)> = Vec::new();
        let mut dropped_conns: Vec<PooledConn> = Vec::new();

        {
            let guard = self.keys.guard();
            for (key, key_state) in self.keys.iter(&guard) {
                let mut conns = key_state.conns.lock().unwrap();
                let mut i = 0;
                while i < conns.entries.len() {
                    let entry = &conns.entries[i];
                    if entry.client.stream_count() > 0 {
                        any_conn = true;
                        i += 1;
                        continue;
                    }
                    let last_used = entry.client.last_used_nanos();
                    let elapsed = now.saturating_sub(last_used);
                    if elapsed >= idle_ns || entry.client.is_closed() {
                        dropped_conns.push(conns.entries.remove(i));
                    } else {
                        any_conn = true;
                        has_idle_remaining = true;
                        next_idle_sleep_ns = next_idle_sleep_ns.min(idle_ns - elapsed);
                        i += 1;
                    }
                }
                if conns.entries.is_empty() && !conns.retired {
                    to_retire.push((key.clone(), key_state.clone()));
                }
            }
        }

        let removed_count = dropped_conns.len();
        if removed_count > 0 {
            self.total_conns.fetch_sub(removed_count, Ordering::SeqCst);
            drop(dropped_conns);
        }
        for (key, key_state) in to_retire {
            self.try_retire_key(&key, &key_state);
        }

        if !any_conn {
            ReapResult::Empty
        } else if has_idle_remaining {
            ReapResult::NextCheck(
                Duration::from_nanos(next_idle_sleep_ns).max(Duration::from_millis(1)),
            )
        } else {
            // Only active connections remain; bound recheck cadence even if idle timeout is 0.
            ReapResult::NextCheck(
                self.pool_unused_release_timeout
                    .max(Duration::from_millis(250)),
            )
        }
    }
}

async fn run_reaper(
    weak_state: Weak<PoolState>,
    mut timeout_rx: watch::Receiver<bool>,
    idle_timeout: Duration,
) {
    loop {
        let sleep_dur = {
            let Some(state) = weak_state.upgrade() else {
                return;
            };
            match state.reap_idle_and_next_deadline() {
                ReapResult::Empty => {
                    state.reaper_running.store(false, Ordering::SeqCst);
                    if state.total_conns.load(Ordering::SeqCst) == 0 {
                        return;
                    }
                    if state
                        .reaper_running
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err()
                    {
                        return;
                    }
                    idle_timeout.max(Duration::from_millis(250))
                }
                ReapResult::NextCheck(dur) => dur,
            }
        };

        tokio::select! {
            _ = timeout_rx.changed() => return,
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

// When the Arc-wrapped PoolState is finally dropped, trigger the drain,
// which will terminate all connection driver spawns and stop the idle reaper
impl Drop for PoolState {
    fn drop(&mut self) {
        debug!("poolstate dropping, stopping all connection drivers and idle reaper");
        let _ = self.timeout_tx.send(true);
    }
}

impl WorkloadHBONEPool {
    // Creates a new pool instance, which should be owned by a single proxied workload.
    // The pool will watch the provided drain signal and drain itself when notified.
    // Callers should then be safe to drop() the pool instance.
    pub fn new(
        cfg: Arc<crate::config::Config>,
        socket_factory: Arc<dyn SocketFactory + Send + Sync>,
        local_workload: Arc<LocalWorkloadInformation>,
        crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
        metrics: Arc<crate::proxy::Metrics>,
    ) -> WorkloadHBONEPool {
        Self::new_with_capacity(
            cfg,
            socket_factory,
            local_workload,
            crl_manager,
            metrics,
            MAX_POOLED_CONNECTIONS,
        )
    }

    fn new_with_capacity(
        cfg: Arc<crate::config::Config>,
        socket_factory: Arc<dyn SocketFactory + Send + Sync>,
        local_workload: Arc<LocalWorkloadInformation>,
        crl_manager: Option<Arc<crate::tls::crl::CrlManager>>,
        metrics: Arc<crate::proxy::Metrics>,
        max_pooled_connections: usize,
    ) -> WorkloadHBONEPool {
        let (timeout_send, timeout_recv) = watch::channel(false);
        let pool_duration = cfg.pool_unused_release_timeout;

        let spawner = ConnSpawner {
            cfg,
            socket_factory,
            local_workload,
            timeout_rx: timeout_recv,
            crl_manager,
            metrics,
        };

        Self {
            state: Arc::new(PoolState {
                timeout_tx: timeout_send,
                keys: flurry::HashMap::new(),
                total_conns: AtomicUsize::new(0),
                next_conn_id: AtomicU64::new(0),
                reaper_running: AtomicBool::new(false),
                evict_lock: std::sync::Mutex::new(()),
                epoch: Instant::now(),
                pool_unused_release_timeout: pool_duration,
                max_pooled_connections,
                spawner,
            }),
        }
    }

    fn ensure_reaper_running(&self) {
        if self
            .state
            .reaper_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let weak = Arc::downgrade(&self.state);
            let timeout_rx = self.state.spawner.timeout_rx.clone();
            let idle_timeout = self.state.pool_unused_release_timeout;
            tokio::spawn(run_reaper(weak, timeout_rx, idle_timeout));
        }
    }

    fn insert_new_conn(
        &self,
        key_state: &Arc<KeyState>,
        client: H2ConnectClient,
    ) -> ReservedClient {
        let reserved = client.reserve_initial_stream();
        if client.max_allowed_streams == 0 {
            return reserved;
        }
        let id = self.state.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let spare_slots = usize::from(client.max_allowed_streams.saturating_sub(1));
        let total = {
            let mut guard = key_state.conns.lock().unwrap();
            debug_assert!(
                !guard.retired,
                "cannot insert into a retired key while holding dial_lock"
            );
            // Increment total_conns before exposing the entry so a concurrent prune
            // of a broken connection can never underflow total_conns.
            let total = self.state.total_conns.fetch_add(1, Ordering::SeqCst) + 1;
            guard.entries.push(PooledConn { id, client });
            total
        };
        for _ in 0..spare_slots {
            key_state.stream_freed.notify_one();
        }
        self.ensure_reaper_running();
        if total > self.state.max_pooled_connections {
            self.state.evict_excess();
        }
        reserved
    }

    pub async fn send_request_pooled(
        &self,
        workload_key: &WorkloadKey,
        request: http::Request<()>,
        deadline: Option<Instant>,
    ) -> Result<(H2Stream, Option<Baggage>), Error> {
        let connection = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::PoolWait,
            self.connect(workload_key, deadline),
        )
        .await?;

        super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::Connect,
            connection.send_request(request),
        )
        .await
    }

    // Obtain a pooled connection with a reserved stream slot. Prefers the earliest ready
    // connection for this key. When none has capacity, serializes connection creation per key
    // while waking waiters immediately if an existing connection frees a stream.
    async fn connect(
        &self,
        workload_key: &WorkloadKey,
        deadline: Option<Instant>,
    ) -> Result<ReservedClient, Error> {
        trace!("pool connect START");
        loop {
            let key_state = self.state.get_or_insert_key(workload_key);
            match self.state.try_checkout_existing(workload_key, &key_state) {
                CheckoutOutcome::Reserved(reserved) => return Ok(reserved),
                CheckoutOutcome::Retired => {
                    tokio::task::yield_now().await;
                    continue;
                }
                CheckoutOutcome::None => {}
            }

            let dial_guard = {
                // Keep the dial_lock wait future pinned across stream-freed wakeups so
                // a woken waiter that loses a race to a fast-path caller keeps its FIFO place.
                let dial_fut = key_state.dial_lock.lock();
                tokio::pin!(dial_fut);
                loop {
                    let notified = key_state.stream_freed.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    match self.state.try_checkout_existing(workload_key, &key_state) {
                        CheckoutOutcome::Reserved(reserved) => return Ok(reserved),
                        CheckoutOutcome::Retired => break None,
                        CheckoutOutcome::None => {}
                    }

                    tokio::select! {
                        biased;
                        guard = &mut dial_fut => break Some(guard),
                        _ = &mut notified => {}
                    }
                }
            };
            let Some(dial_guard) = dial_guard else {
                tokio::task::yield_now().await;
                continue;
            };
            let _cleanup = DialCleanup {
                pool: &self.state,
                key: workload_key,
                key_state: &key_state,
                guard: Some(dial_guard),
            };

            match self.state.try_checkout_existing(workload_key, &key_state) {
                CheckoutOutcome::Reserved(reserved) => return Ok(reserved),
                CheckoutOutcome::Retired => {
                    drop(_cleanup);
                    tokio::task::yield_now().await;
                    continue;
                }
                CheckoutOutcome::None => {}
            }

            debug!("new connection needed for {}", workload_key);
            let client = self
                .state
                .spawner
                .new_pool_conn(
                    workload_key.clone(),
                    deadline,
                    self.state.epoch,
                    key_state.stream_freed.clone(),
                )
                .await?;
            let reserved = self.insert_new_conn(&key_state, client);
            return Ok(reserved);
        }
    }
}

#[cfg(test)]
mod test {
    use std::convert::Infallible;
    use std::net::IpAddr;
    use std::net::SocketAddr;
    use std::time::Instant;

    use crate::{drain, identity, proxy};

    use futures_util::{StreamExt, future};
    use hyper::body::Incoming;

    use hickory_resolver::config::{ResolverConfig, ResolverOpts};
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use prometheus_client::registry::Registry;
    use std::sync::RwLock;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
    use tokio::sync::oneshot;

    use tracing::{Instrument, error};

    use crate::test_helpers::helpers::initialize_telemetry;

    use crate::identity::Identity;

    use self::h2::TokioH2Stream;

    use super::*;
    use crate::drain::DrainWatcher;
    use crate::proxy::HBONEHandshakeStage;
    use crate::state::workload;
    use crate::state::{DemandProxyState, ProxyState, WorkloadInfo};
    use crate::test_helpers::test_default_workload;
    use ztunnel::test_helpers::*;

    macro_rules! assert_opens_drops {
        ($srv:expr_2021, $open:expr_2021, $drops:expr_2021) => {
            assert_eq!(
                $srv.conn_counter.load(Ordering::Relaxed),
                $open,
                "total connections opened, wanted {}",
                $open
            );
            #[allow(clippy::reversed_empty_ranges)]
            for want in 0..$drops {
                tokio::time::timeout(Duration::from_secs(2), $srv.drop_rx.recv())
                    .await
                    .expect(&format!(
                        "wanted {} drops, but timed out after getting {}",
                        $drops, want
                    ))
                    .expect("wanted drop");
            }
            assert!(
                $srv.drop_rx.is_empty(),
                "after {} drops, we shouldn't have more, but got {}",
                $drops,
                $srv.drop_rx.len()
            )
        };
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connections_reused() {
        let (pool, mut srv) = setup_test(3).await;

        let key = key(&srv, 2);

        // Pool allows 3. When we spawn 2 concurrently, we should open a single connection and keep it alive
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        assert_opens_drops!(srv, 1, 0);

        // Since the last two closed, we are free to re-use the same connection
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        assert_opens_drops!(srv, 1, 0);

        // Once we drop the pool, we should drop the connections as well
        drop(pool);
        assert_opens_drops!(srv, 1, 1);
    }

    /// This is really a test for TokioH2Stream, but its nicer here because we have access to
    /// streams.
    /// Most important, we make sure there are no panics.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_buffering() {
        let (pool, srv) = setup_test(3).await;

        let key = key(&srv, 2);
        let req = || {
            http::Request::builder()
                .uri(srv.addr.to_string())
                .method(http::Method::CONNECT)
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap()
        };

        let (c, _baggage) = pool
            .send_request_pooled(&key.clone(), req(), None)
            .await
            .unwrap();
        let mut c = TokioH2Stream::new(c);
        c.write_all(b"abcde").await.unwrap();
        let mut b = [0u8; 100];
        // Properly buffer reads and don't error
        assert_eq!(c.read(&mut b).await.unwrap(), 8);
        assert_eq!(&b[..8], b"poolsrv\n"); // this is added by itself
        assert_eq!(c.read(&mut b[..1]).await.unwrap(), 1);
        assert_eq!(&b[..1], b"a");
        assert_eq!(c.read(&mut b[..1]).await.unwrap(), 1);
        assert_eq!(&b[..1], b"b");
        assert_eq!(c.read(&mut b[..1]).await.unwrap(), 1);
        assert_eq!(&b[..1], b"c");
        assert_eq!(c.read(&mut b).await.unwrap(), 2); // there are only two bytes left
        assert_eq!(&b[..2], b"de");

        // Once we drop the pool, we should still retained the buffered data,
        // but then we should error.
        c.write_all(b"abcde").await.unwrap();
        assert_eq!(c.read(&mut b[..3]).await.unwrap(), 3);
        assert_eq!(&b[..3], b"abc");
        drop(pool);
        assert_eq!(c.read(&mut b[..2]).await.unwrap(), 2);
        assert_eq!(&b[..2], b"de");
        assert!(c.read(&mut b).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unique_keys_have_unique_connections() {
        let (pool, mut srv) = setup_test(3).await;

        let key1 = key(&srv, 1);
        let key2 = key(&srv, 2);

        test_client(pool.clone(), key1, srv.addr).await;
        test_client(pool.clone(), key2, srv.addr).await;
        assert_opens_drops!(srv, 2, 0);
        // Once we drop the pool, we should drop the connections as well
        drop(pool);
        assert_opens_drops!(srv, 2, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_limits() {
        let (pool, mut srv) = setup_test(2).await;

        let key = key(&srv, 1);

        // Pool allows 2. Spawning 4 concurrently opens 2 connections and keeps both pooled.
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 4).await;
        assert_opens_drops!(srv, 2, 0);

        // Spawning 5 concurrently reuses both pooled connections and opens 1 new connection.
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 5).await;
        assert_opens_drops!(srv, 3, 0);

        // Dropping the pool closes all 3 pooled connections.
        drop(pool);
        assert_opens_drops!(srv, 3, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_goaway() {
        let (pool, mut srv) = setup_test(2).await;

        let key = key(&srv, 1);

        // Establish one connection, it will be pooled
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 1).await;
        assert_opens_drops!(srv, 1, 0);

        // Trigger server GOAWAY. Wait for the server to finish
        srv.goaway_tx.send(()).unwrap();
        assert_opens_drops!(srv, 1, 1);

        // Open a new connection. We should create a new one, since the last one is busted
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 1).await;
        assert_opens_drops!(srv, 2, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_pool() {
        let (pool, mut srv) = setup_test(1).await;

        let key = key(&srv, 1);

        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        assert_opens_drops!(srv, 2, 0);

        // Saturated connections at cap=1 stay pooled and are reused once their stream drops.
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        assert_opens_drops!(srv, 2, 0);

        drop(pool);
        assert_opens_drops!(srv, 2, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stress_test_single_source() {
        let (pool, mut srv) = setup_test(101).await;

        let key = key(&srv, 1);

        // Spin up 100 requests, they should all work
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 100).await;
        assert_opens_drops!(srv, 1, 0);

        // Once we drop the pool, we should drop the connections as well
        drop(pool);
        assert_opens_drops!(srv, 1, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stress_test_multiple_source() {
        let (pool, mut srv) = setup_test(100).await;

        // Spin up 100 requests each from their own source, they should all work
        let mut tasks = vec![];
        for count in 0..100 {
            let key = key(&srv, count);
            tasks.push(test_client(pool.clone(), key.clone(), srv.addr));
        }
        future::join_all(tasks).await;

        drop(pool);
        assert_opens_drops!(srv, 100, 100);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stress_test_many_client_many_sources() {
        let (pool, mut srv) = setup_test(100).await;

        // Spin up 300 requests each from 3 different sources, they should all work
        let mut tasks = vec![];
        for count in 0..300u16 {
            let key = key(&srv, (count % 3) as u8);
            tasks.push(test_client(pool.clone(), key.clone(), srv.addr));
        }
        future::join_all(tasks).await;
        drop(pool);
        assert_opens_drops!(srv, 3, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_eviction() {
        let (pool, mut srv) = setup_test_with_idle(3, Duration::from_millis(100)).await;

        let key = key(&srv, 1);

        // Pool allows 3. When we spawn 2 concurrently, we should open a single connection and keep it alive
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        // After 100ms, we should drop everything and the reaper should retire the empty key and exit
        assert_opens_drops!(srv, 1, 1);
        {
            let guard = pool.state.keys.guard();
            assert!(pool.state.keys.get(&key, &guard).is_none());
        }

        // A second cycle after the pool drained to empty must restart the reaper and evict again
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        assert_opens_drops!(srv, 2, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_eviction_with_persistent() {
        let (pool, mut srv) = setup_test_with_idle(4, Duration::from_millis(100)).await;

        let key = key(&srv, 1);
        let (client_stop_signal, client_stop) = drain::new();
        // Spin up 1 connection
        spawn_persistent_client(pool.clone(), key.clone(), srv.addr, client_stop).await;
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 2).await;
        // We shouldn't drop anything yet
        assert_opens_drops!(srv, 1, 0);
        // This should spill over into a new connection, which should drop
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 4).await;
        assert_opens_drops!(srv, 2, 1);

        // Trigger the persistent client to stop, we should evict that connection as well
        client_stop_signal
            .start_drain_and_wait(drain::DrainMode::Immediate)
            .await;
        assert_opens_drops!(srv, 2, 1);
    }

    async fn spawn_clients_concurrently(
        pool: WorkloadHBONEPool,
        key: WorkloadKey,
        remote_addr: SocketAddr,
        req_count: u32,
    ) {
        let (shutdown_send, _shutdown_recv) = tokio::sync::broadcast::channel::<()>(1);

        let mut tasks = vec![];
        for req_num in 0..req_count {
            let req = || {
                hyper::Request::builder()
                    .uri(format!("{remote_addr}"))
                    .method(hyper::Method::CONNECT)
                    .version(hyper::Version::HTTP_2)
                    .body(())
                    .unwrap()
            };

            let start = Instant::now();

            let c1 = pool
                .send_request_pooled(&key.clone(), req(), None)
                .instrument(tracing::debug_span!("client", request = req_num))
                .await
                .expect("connect should succeed");
            debug!(
                "client spent {}ms waiting for conn",
                start.elapsed().as_millis()
            );
            let mut shutdown_recv = shutdown_send.subscribe();
            tasks.push(tokio::spawn(async move {
                let _ = shutdown_recv.recv().await;
                drop(c1);
                debug!("dropped stream");
            }));
        }
        drop(shutdown_send);
        future::join_all(tasks).await;
    }

    async fn test_client(pool: WorkloadHBONEPool, key: WorkloadKey, remote_addr: SocketAddr) {
        let req = || {
            hyper::Request::builder()
                .uri(format!("{remote_addr}"))
                .method(hyper::Method::CONNECT)
                .version(hyper::Version::HTTP_2)
                .body(())
                .unwrap()
        };

        let start = Instant::now();

        let _c1 = pool
            .send_request_pooled(&key.clone(), req(), None)
            .await
            .expect("connect should succeed");
        debug!(
            "client spent {}ms waiting for conn",
            start.elapsed().as_millis()
        );
    }

    async fn spawn_persistent_client(
        pool: WorkloadHBONEPool,
        key: WorkloadKey,
        remote_addr: SocketAddr,
        stop: DrainWatcher,
    ) {
        let req = || {
            http::Request::builder()
                .uri(format!("{remote_addr}"))
                .method(http::Method::CONNECT)
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap()
        };

        let start = Instant::now();

        let c1 = pool
            .send_request_pooled(&key.clone(), req(), None)
            .await
            .unwrap();
        debug!(
            "client spent {}ms waiting for conn",
            start.elapsed().as_millis()
        );
        tokio::spawn(async move {
            let _ = stop.wait_for_drain().await;
            debug!("persistent client stop");
            // Close our connection
            drop(c1);
        });
    }

    async fn spawn_server(
        conn_count: Arc<AtomicU32>,
        drop_tx: UnboundedSender<()>,
        goaway: oneshot::Receiver<()>,
    ) -> SocketAddr {
        use http_body_util::Empty;
        // We'll bind to 127.0.0.1:3000
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let test_cfg = test_config();
        async fn hello_world(
            req: Request<Incoming>,
        ) -> Result<Response<Empty<bytes::Bytes>>, Infallible> {
            debug!("hello world: received request");
            tokio::task::spawn(async move {
                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        let mut io = hyper_util::rt::TokioIo::new(upgraded);
                        io.write_all(b"poolsrv\n").await.unwrap();
                        tcp::handle_stream(tcp::Mode::ReadWrite, &mut io).await;
                    }
                    Err(e) => panic!("No upgrade {e}"),
                }
                debug!("hello world: completed request");
            });
            Ok::<_, Infallible>(Response::new(http_body_util::Empty::<bytes::Bytes>::new()))
        }

        // We create a TcpListener and bind it to 127.0.0.1:3000
        let listener = TcpListener::bind(addr).await.unwrap();
        let bound_addr = listener.local_addr().unwrap();

        let certs = crate::tls::mock::generate_test_certs(
            &Identity::default().into(),
            Duration::from_secs(0),
            Duration::from_secs(100),
        );
        let acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let mut tls_stream = crate::hyper_util::tls_server(acceptor, listener);

        let mut goaway = Some(goaway);
        tokio::spawn(async move {
            // We start a loop to continuously accept incoming connections
            // and also count them
            let conn_count = conn_count.clone();
            let drop_tx = drop_tx.clone();
            let accept = async move {
                loop {
                    let goaway_rx = goaway.take();
                    let stream = tls_stream.next().await.unwrap();
                    conn_count.fetch_add(1, Ordering::SeqCst);
                    debug!("server stream started");
                    let drop_tx = drop_tx.clone();

                    let server = crate::hyper_util::http2_server()
                        .initial_stream_window_size(test_cfg.window_size)
                        .initial_connection_window_size(test_cfg.connection_window_size)
                        .max_frame_size(test_cfg.frame_size)
                        .max_header_list_size(65536)
                        .serve_connection(
                            hyper_util::rt::TokioIo::new(stream),
                            service_fn(hello_world),
                        );

                    // Spawn a tokio task to serve multiple connections concurrently
                    tokio::task::spawn(async move {
                        let recv = async move {
                            match goaway_rx {
                                Some(rx) => {
                                    let _ = rx.await;
                                }
                                None => futures_util::future::pending::<()>().await,
                            };
                        };
                        let res = match futures_util::future::select(Box::pin(recv), server).await {
                            futures_util::future::Either::Left((_shutdown, mut server)) => {
                                debug!("server drain starting... {_shutdown:?}");
                                let drain = std::pin::Pin::new(&mut server);
                                drain.graceful_shutdown();
                                let _res = server.await;
                                debug!("server drain done");
                                Ok(())
                            }
                            // Serving finished, just return the result.
                            futures_util::future::Either::Right((res, _shutdown)) => {
                                debug!("inbound serve done {:?}", res);
                                res
                            }
                        };
                        if let Err(err) = res {
                            error!("server failed: {err:?}");
                        }
                        let _ = drop_tx.send(());
                    });
                }
            };
            accept.await;
        });

        bound_addr
    }

    async fn setup_test(max_conns: u16) -> (WorkloadHBONEPool, TestServer) {
        setup_test_with_idle(max_conns, Duration::from_secs(100)).await
    }

    async fn setup_test_with_idle(
        max_conns: u16,
        idle: Duration,
    ) -> (WorkloadHBONEPool, TestServer) {
        setup_test_with_cap(max_conns, idle, MAX_POOLED_CONNECTIONS).await
    }

    async fn setup_test_with_cap(
        max_conns: u16,
        idle: Duration,
        max_pooled_connections: usize,
    ) -> (WorkloadHBONEPool, TestServer) {
        initialize_telemetry();
        let conn_counter: Arc<AtomicU32> = Arc::new(AtomicU32::new(0));
        let (drop_tx, drop_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (goaway_tx, goaway_rx) = oneshot::channel::<()>();
        let addr = spawn_server(conn_counter.clone(), drop_tx, goaway_rx).await;

        let cfg = crate::config::Config {
            pool_max_streams_per_conn: max_conns,
            pool_unused_release_timeout: idle,
            ..crate::config::parse_config().unwrap()
        };
        let sock_fact = Arc::new(crate::proxy::DefaultSocketFactory::default());

        let mut state = ProxyState::new(None);
        let wl = Arc::new(workload::Workload {
            uid: "uid".into(),
            name: "source-workload".into(),
            namespace: "ns".into(),
            service_account: "default".into(),
            ..test_default_workload()
        });
        state.workloads.insert(wl.clone());
        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        let mock_proxy_state = DemandProxyState::new(
            Arc::new(RwLock::new(state)),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        );
        let local_workload = Arc::new(proxy::LocalWorkloadInformation::new(
            Arc::new(WorkloadInfo {
                name: wl.name.to_string(),
                namespace: wl.namespace.to_string(),
                service_account: wl.service_account.to_string(),
            }),
            mock_proxy_state,
            identity::mock::new_secret_manager(Duration::from_secs(10)),
        ));
        let pool = WorkloadHBONEPool::new_with_capacity(
            Arc::new(cfg),
            sock_fact,
            local_workload,
            None,
            Arc::new(crate::proxy::Metrics::new(&mut Registry::default())),
            max_pooled_connections,
        );
        let server = TestServer {
            conn_counter,
            drop_rx,
            goaway_tx,
            addr,
        };
        (pool, server)
    }

    struct TestServer {
        conn_counter: Arc<AtomicU32>,
        drop_rx: UnboundedReceiver<()>,
        goaway_tx: oneshot::Sender<()>,
        addr: SocketAddr,
    }

    fn connect_req(addr: SocketAddr) -> http::Request<()> {
        http::Request::builder()
            .uri(addr.to_string())
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap()
    }

    async fn send_with_deadline(pool: &WorkloadHBONEPool, dst: SocketAddr) -> (Error, Duration) {
        let key = key_to(dst, 2);
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(200);
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            pool.send_request_pooled(&key, connect_req(dst), Some(deadline)),
        )
        .await
        .expect("the deadline must end the request, not the test timeout");
        let Err(err) = res else {
            panic!("a stalled peer must not yield a stream");
        };
        (err, start.elapsed())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_bounds_a_stalled_tls_handshake() {
        let (pool, _srv) = setup_test(3).await;
        let addr = spawn_stalled_tls_server().await;

        let (err, took) = send_with_deadline(&pool, addr).await;
        assert!(
            matches!(err, Error::HandshakeTimeout(HBONEHandshakeStage::Tls)),
            "got {err:?}"
        );
        assert!(took < Duration::from_secs(1), "took {took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_bounds_an_unanswered_connect() {
        let (pool, _srv) = setup_test(3).await;
        let addr = spawn_connect_server(None).await;
        let reserved = pool.connect(&key_to(addr, 2), None).await.unwrap();
        let conn = reserved.client().clone();
        drop(reserved);

        let (err, took) = send_with_deadline(&pool, addr).await;
        assert!(
            matches!(err, Error::HandshakeTimeout(HBONEHandshakeStage::Connect)),
            "got {err:?}"
        );
        assert!(took < Duration::from_secs(1), "took {took:?}");
        // Dropping the timed-out CONNECT must release its stream.
        assert_eq!(conn.stream_count(), 0);
    }

    /// Accepts TCP connections and then never says anything, so the TLS handshake stalls.
    async fn spawn_stalled_tls_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        addr
    }

    /// Completes TLS and HTTP/2, then answers each CONNECT with `status`, or never if `None`.
    async fn spawn_connect_server(status: Option<hyper::StatusCode>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let certs = crate::tls::mock::generate_test_certs(
            &Identity::default().into(),
            Duration::from_secs(0),
            Duration::from_secs(100),
        );
        let acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let mut tls_stream = crate::hyper_util::tls_server(acceptor, listener);
        tokio::spawn(async move {
            while let Some(stream) = tls_stream.next().await {
                tokio::spawn(crate::hyper_util::http2_server().serve_connection(
                    hyper_util::rt::TokioIo::new(stream),
                    service_fn(move |_req: Request<Incoming>| async move {
                        match status {
                            Some(status) => {
                                let mut resp =
                                    Response::new(http_body_util::Empty::<bytes::Bytes>::new());
                                *resp.status_mut() = status;
                                Ok::<_, Infallible>(resp)
                            }
                            None => future::pending().await,
                        }
                    }),
                ));
            }
        });
        addr
    }

    fn key_to(dst: SocketAddr, ip: u8) -> WorkloadKey {
        WorkloadKey {
            src_id: Identity::default(),
            dst_id: vec![Identity::default()],
            src: IpAddr::from([127, 0, 0, ip]),
            dst,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_connect_releases_stream_count() {
        let (pool, _srv) = setup_test(3).await;
        let addr = spawn_connect_server(Some(hyper::StatusCode::FORBIDDEN)).await;
        let reserved = pool.connect(&key_to(addr, 2), None).await.unwrap();
        let conn = reserved.client().clone();
        drop(reserved);

        let (err, _) = send_with_deadline(&pool, addr).await;
        assert!(
            matches!(err, Error::HttpStatus(hyper::StatusCode::FORBIDDEN)),
            "got {err:?}"
        );
        assert_eq!(conn.stream_count(), 0);
    }

    // Concurrent connects to a new key race: one creates the connection, the rest wait for it.
    // If creation fails, the waiters must still be woken rather than wait for an unrelated checkin.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_failed_connects_do_not_hang() {
        const ITERS: usize = 20;
        const CONC: usize = 8;
        let (pool, _srv) = setup_test(3).await;
        for i in 0..ITERS {
            // A fresh destination (so a fresh pool key) that fails every TLS handshake.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                loop {
                    let (s, _) = listener.accept().await.unwrap();
                    drop(s);
                }
            });
            let key = key_to(addr, 2);
            let barrier = Arc::new(tokio::sync::Barrier::new(CONC));
            let tasks = (0..CONC).map(|_| {
                let p = pool.clone();
                let key = key.clone();
                let b = barrier.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    p.connect(&key, None).await
                })
            });
            let res =
                tokio::time::timeout(Duration::from_millis(500), future::join_all(tasks)).await;
            srv.abort();
            let res = res.unwrap_or_else(|_| panic!("iteration {i}: a connect hung"));
            for r in res {
                assert!(r.unwrap().is_err(), "connect to a failing peer must fail");
            }
        }
    }

    #[tokio::test]
    async fn cancelled_connect_releases_waiters() {
        let (pool, _srv) = setup_test(3).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = key_to(addr, 2);

        let mut first = Box::pin(pool.connect(&key, None));
        let stalled_socket = tokio::select! {
            _ = &mut first => panic!("connect unexpectedly completed"),
            accepted = listener.accept() => accepted.unwrap().0,
        };
        let mut second = Box::pin(pool.connect(&key, None));
        assert!(futures::poll!(&mut second).is_pending());

        // Cancellation must release the key and wake the queued connect without
        // any successful pool checkin or explicit connection error notification.
        drop(first);
        drop(stalled_socket);
        tokio::time::timeout(Duration::from_secs(1), async {
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                drop(socket); // Fail the replacement handshake promptly.
            };
            let (result, ()) = tokio::join!(second, server);
            assert!(result.is_err());
        })
        .await
        .expect("waiter remained blocked after cancellation");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_bounds_waiting_on_another_connect() {
        let (pool, _srv) = setup_test(3).await;
        let addr = spawn_stalled_tls_server().await;

        // With no deadline, this connect holds the key's lock for as long as the TLS handshake stalls.
        let holder = pool.clone();
        let key = key_to(addr, 2);
        tokio::spawn(async move {
            let _ = holder
                .send_request_pooled(&key, connect_req(addr), None)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (err, took) = send_with_deadline(&pool, addr).await;
        assert!(
            matches!(err, Error::HandshakeTimeout(HBONEHandshakeStage::PoolWait)),
            "got {err:?}"
        );
        assert!(took < Duration::from_secs(1), "took {took:?}");
    }

    async fn spawn_counting_server(
        hold_connect: Option<Arc<tokio::sync::Barrier>>,
    ) -> (
        SocketAddr,
        Arc<std::sync::Mutex<Vec<Arc<AtomicU32>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use http_body_util::Empty;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let certs = crate::tls::mock::generate_test_certs(
            &Identity::default().into(),
            Duration::from_secs(0),
            Duration::from_secs(100),
        );
        let acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let mut tls_stream = crate::hyper_util::tls_server(acceptor, listener);
        let per_conn_reqs: Arc<std::sync::Mutex<Vec<Arc<AtomicU32>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let per_conn_reqs_out = per_conn_reqs.clone();
        let task = tokio::spawn(async move {
            while let Some(stream) = tls_stream.next().await {
                let req_count = Arc::new(AtomicU32::new(0));
                per_conn_reqs.lock().unwrap().push(req_count.clone());
                let hold = hold_connect.clone();
                tokio::spawn(crate::hyper_util::http2_server().serve_connection(
                    hyper_util::rt::TokioIo::new(stream),
                    service_fn(move |req: Request<Incoming>| {
                        let req_count = req_count.clone();
                        let hold = hold.clone();
                        async move {
                            req_count.fetch_add(1, Ordering::SeqCst);
                            if let Some(barrier) = hold {
                                barrier.wait().await;
                            }
                            tokio::spawn(async move {
                                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                    let mut io = hyper_util::rt::TokioIo::new(upgraded);
                                    tcp::handle_stream(tcp::Mode::ReadWrite, &mut io).await;
                                }
                            });
                            Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
                        }
                    }),
                ));
            }
        });
        (addr, per_conn_reqs_out, task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn max_streams_enforced_under_concurrent_checkout() {
        let (pool, _srv) = setup_test(2).await;
        let (addr, per_conn_reqs, srv_task) =
            spawn_counting_server(Some(Arc::new(tokio::sync::Barrier::new(6)))).await;

        let key = key_to(addr, 2);
        let start = Arc::new(tokio::sync::Barrier::new(6));
        let tasks = (0..6).map(|_| {
            let pool = pool.clone();
            let key = key.clone();
            let start = start.clone();
            tokio::spawn(async move {
                start.wait().await;
                pool.send_request_pooled(&key, connect_req(addr), None)
                    .await
                    .expect("connect should succeed")
            })
        });
        let streams = tokio::time::timeout(Duration::from_secs(5), future::join_all(tasks))
            .await
            .expect("concurrent checkouts should complete");
        assert_eq!(streams.len(), 6);
        let counts: Vec<u32> = per_conn_reqs
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.load(Ordering::SeqCst))
            .collect();
        assert_eq!(counts.len(), 3);
        assert!(
            counts.iter().all(|&c| c == 2),
            "expected 2 streams per connection, got {counts:?}"
        );
        drop(streams);
        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiter_wakes_on_stream_close_during_stalled_dial() {
        use http_body_util::Empty;
        let (pool, _srv) = setup_test(1).await;

        // First accepted connection completes TLS+H2 normally; second connection stalls TLS
        // forever so any caller waiting on dial_lock would time out unless woken by stream close.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (second_accepted_tx, second_accepted_rx) = oneshot::channel::<()>();
        let certs = crate::tls::mock::generate_test_certs(
            &Identity::default().into(),
            Duration::from_secs(0),
            Duration::from_secs(100),
        );
        use crate::tls::ServerCertProvider;
        let mut acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let srv_task = tokio::spawn(async move {
            let (first_tcp, _) = listener.accept().await.unwrap();
            let tls_cfg = acceptor.fetch_cert().await.unwrap();
            let tls_acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
            let first_tls = tls_acceptor.accept(first_tcp).await.unwrap();
            tokio::spawn(crate::hyper_util::http2_server().serve_connection(
                hyper_util::rt::TokioIo::new(first_tls),
                service_fn(|req: Request<Incoming>| async move {
                    tokio::spawn(async move {
                        if let Ok(upgraded) = hyper::upgrade::on(req).await {
                            let mut io = hyper_util::rt::TokioIo::new(upgraded);
                            tcp::handle_stream(tcp::Mode::ReadWrite, &mut io).await;
                        }
                    });
                    Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
                }),
            ));

            // Hold the second TCP connection without speaking TLS.
            let (_stalled_tcp, _) = listener.accept().await.unwrap();
            let _ = second_accepted_tx.send(());
            future::pending::<()>().await;
        });

        let key = key_to(addr, 2);
        // Saturate connection 0 (cap=1).
        let s0 = pool
            .send_request_pooled(&key, connect_req(addr), None)
            .await
            .unwrap();

        // Caller 2 sees connection 0 saturated and enters the stalled dial while holding dial_lock.
        let p2 = pool.clone();
        let k2 = key.clone();
        let dialer = tokio::spawn(async move {
            let _ = p2.send_request_pooled(&k2, connect_req(addr), None).await;
        });
        second_accepted_rx.await.unwrap();

        // Caller 3 arrives while dial_lock is held by the stalled dialer.
        let p3 = pool.clone();
        let k3 = key.clone();
        let waiter = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            p3.send_request_pooled(&k3, connect_req(addr), Some(deadline))
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Closing s0 frees a slot on connection 0 and must wake caller 3 immediately.
        drop(s0);
        let s3 = tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("waiter should wake on stream close instead of blocking on stalled dial")
            .unwrap()
            .expect("waiter should reuse connection 0");
        drop(s3);
        dialer.abort();
        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn goaway_prunes_closed_connection_and_reuses_healthy_sibling() {
        let (pool, mut srv) = setup_test(2).await;
        let key = key(&srv, 1);

        // Open connection 0 first (receives goaway_rx), then saturate to open sibling connection 1.
        let s0 = pool
            .send_request_pooled(&key, connect_req(srv.addr), None)
            .await
            .unwrap();
        let s1 = pool
            .send_request_pooled(&key, connect_req(srv.addr), None)
            .await
            .unwrap();
        let s2 = pool
            .send_request_pooled(&key, connect_req(srv.addr), None)
            .await
            .unwrap();
        drop((s0, s1, s2));
        assert_opens_drops!(srv, 2, 0);

        srv.goaway_tx.send(()).unwrap();
        assert_opens_drops!(srv, 2, 1);

        // Next checkout prunes closed connection 0 and reuses healthy sibling connection 1.
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 1).await;
        assert_opens_drops!(srv, 2, 0);
        assert_eq!(pool.state.total_conns.load(Ordering::Acquire), 1);

        drop(pool);
        assert_opens_drops!(srv, 2, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn surplus_connections_age_out_while_primary_stays_warm() {
        let (pool, mut srv) = setup_test_with_idle(2, Duration::from_millis(300)).await;
        let key = key(&srv, 1);

        // Burst of 6 at cap=2 opens 3 connections.
        spawn_clients_concurrently(pool.clone(), key.clone(), srv.addr, 6).await;
        assert_opens_drops!(srv, 3, 0);

        // Steady single-stream requests pack onto connection 0 while connections 1 and 2 age out.
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            test_client(pool.clone(), key.clone(), srv.addr).await;
        }
        assert_opens_drops!(srv, 3, 2);

        drop(pool);
        assert_opens_drops!(srv, 3, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_capacity_evicts_lru_idle_connection() {
        let (pool, mut srv) = setup_test_with_cap(3, Duration::from_secs(100), 2).await;
        let k1 = key(&srv, 1);
        let k2 = key(&srv, 2);
        let k3 = key(&srv, 3);

        test_client(pool.clone(), k1.clone(), srv.addr).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        test_client(pool.clone(), k2.clone(), srv.addr).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        test_client(pool.clone(), k1.clone(), srv.addr).await;
        assert_opens_drops!(srv, 2, 0);

        // Adding k3 exceeds cap 2 and evicts LRU idle k2 while keeping k1 warm.
        test_client(pool.clone(), k3.clone(), srv.addr).await;
        assert_opens_drops!(srv, 3, 1);
        assert_eq!(pool.state.total_conns.load(Ordering::Acquire), 2);
        {
            let guard = pool.state.keys.guard();
            assert!(pool.state.keys.get(&k1, &guard).is_some());
            assert!(pool.state.keys.get(&k2, &guard).is_none());
            assert!(pool.state.keys.get(&k3, &guard).is_some());
        }

        test_client(pool.clone(), k1.clone(), srv.addr).await;
        assert_opens_drops!(srv, 3, 0);

        drop(pool);
        assert_opens_drops!(srv, 3, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_capacity_prefers_idle_over_older_active_connection() {
        let (pool, mut srv) = setup_test_with_cap(3, Duration::from_secs(100), 2).await;
        let k1 = key(&srv, 1);
        let k2 = key(&srv, 2);
        let k3 = key(&srv, 3);

        // k1 is older but keeps an active stream open; k2 is newer and idle.
        let active_k1 = pool
            .send_request_pooled(&k1, connect_req(srv.addr), None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        test_client(pool.clone(), k2.clone(), srv.addr).await;
        assert_opens_drops!(srv, 2, 0);

        // Adding k3 exceeds cap 2 and must evict idle k2 rather than older active k1.
        test_client(pool.clone(), k3.clone(), srv.addr).await;
        assert_opens_drops!(srv, 3, 1);
        {
            let guard = pool.state.keys.guard();
            assert!(pool.state.keys.get(&k1, &guard).is_some());
            assert!(pool.state.keys.get(&k2, &guard).is_none());
            assert!(pool.state.keys.get(&k3, &guard).is_some());
        }

        drop(active_k1);
        drop(pool);
        assert_opens_drops!(srv, 3, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn per_key_dial_backpressure_serializes_handshakes() {
        let (pool, _srv) = setup_test(2).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicU32::new(0));
        let inflight = Arc::new(AtomicU32::new(0));
        let max_inflight = Arc::new(AtomicU32::new(0));
        let accepted_srv = accepted.clone();
        let inflight_srv = inflight.clone();
        let max_inflight_srv = max_inflight.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let cur = inflight_srv.fetch_add(1, Ordering::SeqCst) + 1;
                max_inflight_srv.fetch_max(cur, Ordering::SeqCst);
                let inflight_conn = inflight_srv.clone();
                tokio::spawn(async move {
                    // Server controls close timing so client deadlines cannot race EOF cleanup.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    drop(stream);
                    inflight_conn.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let key = key_to(addr, 2);
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let p = pool.clone();
                let k = key.clone();
                let b = barrier.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    p.send_request_pooled(&k, connect_req(addr), None).await
                })
            })
            .collect();

        let results = tokio::time::timeout(Duration::from_secs(3), future::join_all(tasks))
            .await
            .expect("serialized failed handshakes should complete promptly");
        for r in results {
            assert!(r.unwrap().is_err());
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 16);
        assert_eq!(max_inflight.load(Ordering::SeqCst), 1);
        // After all failed callers exit, the empty key is removed.
        {
            let guard = pool.state.keys.guard();
            assert!(pool.state.keys.get(&key, &guard).is_none());
        }
        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unrelated_destination_unaffected_by_stalled_key() {
        let (pool, mut srv) = setup_test(2).await;
        let stalled_addr = spawn_stalled_tls_server().await;
        let healthy_key = key(&srv, 1);
        let stalled_key = key_to(stalled_addr, 2);

        // Warm up healthy destination.
        test_client(pool.clone(), healthy_key.clone(), srv.addr).await;
        assert_opens_drops!(srv, 1, 0);

        // Hold a stalled dial on an unrelated destination.
        let p_stalled = pool.clone();
        let stalled_task = tokio::spawn(async move {
            let _ = p_stalled
                .send_request_pooled(&stalled_key, connect_req(stalled_addr), None)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Warm checkout on healthy destination must complete immediately with 0 new opens.
        let start = Instant::now();
        test_client(pool.clone(), healthy_key, srv.addr).await;
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_opens_drops!(srv, 1, 0);

        stalled_task.abort();
        drop(pool);
        assert_opens_drops!(srv, 1, 1);
    }

    fn key(srv: &TestServer, ip: u8) -> WorkloadKey {
        key_to(srv.addr, ip)
    }
}
