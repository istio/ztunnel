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

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use futures_util::TryFutureExt;
use hyper::header::FORWARDED;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::watch;

use tracing::{Instrument, debug, error, info, info_span, trace_span};

use crate::identity::Identity;
use crate::strng::Strng;

use crate::proxy::connection_manager::OutboundConnectionGuard;
use crate::proxy::metrics::Reporter;
use crate::proxy::{
    BAGGAGE_HEADER, Error, HboneAddress, ProxyInputs, TRACEPARENT_HEADER, TraceParent,
    X_FORWARDED_NETWORK_HEADER, util,
};
use crate::proxy::{
    ConnectionOpen, ConnectionResult, ConnectionResultBuilder, DerivedWorkload, metrics,
};

use crate::baggage::{self, Baggage};
use crate::drain::DrainWatcher;
use crate::drain::run_with_drain;
use crate::proxy::h2::{H2Stream, TeardownCause, client::WorkloadKey};
use crate::proxy::pool::OnGoaway;
use crate::state::service::{LoadBalancerMode, Service, ServiceDescription};
use crate::state::workload::OutboundProtocol;
use crate::state::workload::{InboundProtocol, NetworkAddress, Workload, address::Address};
use crate::state::{DeprioritizedEndpoints, ServiceResolutionMode, Upstream};
use crate::{assertions, copy, proxy, socket, tls};

use super::h2::TokioH2Stream;

pub struct Outbound {
    pi: Arc<ProxyInputs>,
    drain: DrainWatcher,
    listener: socket::Listener,
}

impl Outbound {
    pub(super) async fn new(pi: Arc<ProxyInputs>, drain: DrainWatcher) -> Result<Outbound, Error> {
        let mut listener = pi
            .socket_factory
            .tcp_bind(pi.cfg.outbound_addr)
            .map_err(|e| Error::Bind(pi.cfg.outbound_addr, e))?;
        let transparent = super::maybe_set_transparent(&pi, &listener)?;
        listener.set_socket_options(Some(pi.cfg.socket_config));

        info!(
            address=%listener.local_addr(),
            component="outbound",
            transparent,
            "listener established",
        );
        Ok(Outbound {
            pi,
            listener,
            drain,
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    pub(super) async fn run(self) {
        let pool = proxy::pool::WorkloadHBONEPool::new(
            self.pi.cfg.clone(),
            self.pi.socket_factory.clone(),
            self.pi.local_workload_information.clone(),
            self.pi.crl_manager.clone(),
            self.pi.metrics.clone(),
        );
        let pi = self.pi.clone();
        let accept = async move |drain: DrainWatcher, force_shutdown: watch::Receiver<()>| {
            loop {
                // Asynchronously wait for an inbound socket.
                let socket = self.listener.accept().await;
                let start = Instant::now();
                let drain = drain.clone();
                let mut force_shutdown = force_shutdown.clone();
                match socket {
                    Ok((stream, _remote)) => {
                        let socket_labels = metrics::SocketLabels {
                            reporter: Reporter::source,
                        };
                        self.pi.metrics.record_socket_open(&socket_labels);

                        let mut oc = OutboundConnection {
                            pi: self.pi.clone(),
                            id: TraceParent::new(),
                            pool: pool.clone(),
                            hbone_port: self.pi.cfg.inbound_addr.port(),
                        };
                        let span = info_span!("outbound", id=%oc.id);
                        let metrics_for_socket_close = self.pi.metrics.clone();
                        let serve_outbound_connection = async move {
                            let _socket_guard = metrics::SocketCloseGuard::new(
                                metrics_for_socket_close,
                                Reporter::source,
                            );
                            debug!(component="outbound", "connection started");
                            // Since this task is spawned, make sure we are guaranteed to terminate
                            tokio::select! {
                                _ = force_shutdown.changed() => {
                                    debug!(component="outbound", "connection forcefully terminated");
                                }
                                _ = oc.proxy(stream) => {}
                            }
                            // Mark we are done with the connection, so drain can complete
                            drop(drain);
                            debug!(component="outbound", dur=?start.elapsed(), "connection completed");
                        }.instrument(span);

                        assertions::size_between_ref(800, 1100, &serve_outbound_connection);
                        tokio::spawn(serve_outbound_connection);
                    }
                    Err(e) => {
                        if util::is_runtime_shutdown(&e) {
                            return;
                        }
                        error!("Failed TCP handshake {}", e);
                        util::accept_error_backoff(&e).await;
                    }
                }
            }
        };

        run_with_drain(
            "outbound".to_string(),
            self.drain,
            pi.cfg.self_termination_deadline,
            accept,
        )
        .await
    }
}

/// An established upstream connection, before any downstream bytes have moved.
enum ConnectedUpstream {
    Hbone {
        stream: H2Stream,
        /// Drains the unpooled inner tunnel after copying; the pool drains single-hop tunnels.
        inner_drain: Option<watch::Sender<bool>>,
    },
    Tcp(TcpStream),
}

pub(super) struct OutboundConnection {
    pub(super) pi: Arc<ProxyInputs>,
    pub(super) id: TraceParent,
    pub(super) pool: proxy::pool::WorkloadHBONEPool,
    pub(super) hbone_port: u16,
}

fn drain_retry_reason(steering: bool, e: &Error) -> Option<metrics::DrainRetryReason> {
    if !steering {
        None
    } else if e.is_unprocessed_goaway() {
        Some(metrics::DrainRetryReason::goaway)
    } else if e.is_draining_refusal() {
        Some(metrics::DrainRetryReason::draining_response)
    } else {
        None
    }
}

impl OutboundConnection {
    async fn proxy(&mut self, source_stream: TcpStream) {
        let peer = match source_stream.peer_addr() {
            Ok(addr) => addr,
            Err(e) => {
                debug!(
                    component = "outbound",
                    "failed to get peer address, dropping connection: {}", e
                );
                return;
            }
        };

        let source_addr = socket::to_canonical(peer);
        let dst_addr = socket::orig_dst_addr_or_default(&source_stream);
        self.proxy_to(source_stream, source_addr, dst_addr).await;
    }

    fn is_retriable_connection_error(err: &Error) -> bool {
        matches!(
            err,
            Error::Io(_)
                | Error::Tls(_)
                | Error::Http2Handshake(_)
                | Error::H2(_)
                | Error::HandshakeTimeout(_)
                | Error::MaybeHBONENetworkPolicyError(_)
        ) || matches!(err, Error::HttpStatus(status) | Error::DrainingHttpStatus(status) if status.is_server_error())
    }

    /// Minimum budget for a useful connection attempt.
    const MIN_CONNECT_BUDGET: Duration = Duration::from_millis(50);

    /// Split what is left of the deadline across the remaining attempts. The floor may extend an
    /// attempt past the deadline. Always bounded, since it also covers waiting on the pool.
    fn adjust_timeout(deadline: Instant, retries_left: usize) -> Duration {
        let attempts_left = u32::try_from(retries_left.saturating_add(1)).unwrap_or(u32::MAX);
        let share = deadline.saturating_duration_since(Instant::now()) / attempts_left;
        share.max(Self::MIN_CONNECT_BUDGET)
    }

    async fn connect_with_retries(
        &mut self,
        source_addr: SocketAddr,
        dest_addr: SocketAddr,
        max_retries: usize,
        start: Instant,
    ) -> Option<(
        ConnectedUpstream,
        Option<DerivedWorkload>,
        Box<ConnectionResultBuilder>,
        OutboundConnectionGuard,
    )> {
        let resolved = match self.resolve_target(source_addr.ip(), dest_addr).await {
            Ok(resolved) => resolved,
            Err(err) => {
                metrics::log_early_deny(source_addr, dest_addr, Reporter::source, err);
                return None;
            }
        };

        let deadline = start + super::CONNECTION_TIMEOUT;
        let max_backoff = self.pi.cfg.outbound_connect_max_backoff;
        let mut backoff = self.pi.cfg.outbound_connect_base_backoff.min(max_backoff);
        let mut retries = 0;
        // A CONNECT a draining peer refused gets one immediate retry elsewhere that does not count
        // against `max_retries`.
        let mut drain_retried = false;
        let mut deprioritized = if self.pi.cfg.enable_hbone_goaway_steering {
            self.pi.state.draining_endpoints()
        } else {
            Default::default()
        };
        let mut last_attempt: Option<Box<ConnectionResultBuilder>> = None;
        let attempts_retried = |retries: usize, drain_retried: bool| {
            u32::try_from(retries + usize::from(drain_retried)).unwrap_or(u32::MAX)
        };
        loop {
            let req = match Box::pin(self.select_next_hop(&resolved, &deprioritized)).await {
                Ok(req) => {
                    // Selection only falls back to a workload marked draining when nothing else
                    // can serve the connection.
                    if req
                        .actual_destination_workload
                        .as_ref()
                        .is_some_and(|wl| deprioritized.is_draining(&wl.uid))
                    {
                        self.pi.metrics.draining_endpoint_selections.inc();
                    }
                    Box::new(req)
                }
                Err(err) => {
                    match last_attempt {
                        Some(builder) => builder
                            .with_retries(attempts_retried(retries, drain_retried))
                            .build()
                            .record(Err(err)),
                        None => {
                            metrics::log_early_deny(source_addr, dest_addr, Reporter::source, err)
                        }
                    }
                    return None;
                }
            };
            // TODO: should we use the original address or the actual address? Both seems nice!
            let conn_guard = self.pi.connection_manager.track_outbound(
                source_addr,
                dest_addr,
                req.actual_destination,
                req.protocol,
            );

            let metrics = self.pi.metrics.clone();
            let hbone_target = req.hbone_target_destination.clone();
            let connection_result_builder = Box::new(
                ConnectionResultBuilder::new(
                    source_addr,
                    req.actual_destination,
                    hbone_target,
                    start,
                    Self::conn_metrics_from_request(&req),
                    metrics,
                )
                .with_retries(attempts_retried(retries, drain_retried)),
            );

            debug_assert!(retries <= max_retries);
            let connect_timeout = Some(Self::adjust_timeout(deadline, max_retries - retries));
            // Only fail on a pooled connection's GOAWAY while the free drain retry can pick another
            // endpoint; after that, reconnect as if steering were off.
            let on_goaway = if drain_retried {
                OnGoaway::Reconnect
            } else {
                OnGoaway::Fail
            };

            let connected = match req.protocol {
                OutboundProtocol::DOUBLEHBONE => {
                    // We box this since its not a common path and it would make the future really big.
                    Box::pin(self.connect_hbone_double(
                        source_addr,
                        &req,
                        on_goaway,
                        connect_timeout,
                    ))
                    .await
                }
                OutboundProtocol::HBONE => self
                    .connect_hbone(source_addr, &req, on_goaway, connect_timeout)
                    .await
                    .map(|upstream| (upstream, None)),
                OutboundProtocol::TCP => self
                    .connect_tcp(&req, connect_timeout)
                    .await
                    .map(|upstream| (upstream, None)),
            };

            match connected {
                Ok((connected, derived_workload)) => {
                    debug!(
                        dst=%req.actual_destination,
                        target=?req.hbone_target_destination,
                        "connected",
                    );
                    return Some((
                        connected,
                        derived_workload,
                        connection_result_builder,
                        conn_guard,
                    ));
                }
                Err(e) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let drain_retry = (!drain_retried && !remaining.is_zero())
                        .then(|| drain_retry_reason(self.pi.cfg.enable_hbone_goaway_steering, &e))
                        .flatten();
                    let retry = drain_retry.is_some()
                        || (retries < max_retries
                            && Self::is_retriable_connection_error(&e)
                            && backoff < remaining);
                    if !retry {
                        connection_result_builder.build().record(Err(e));
                        return None;
                    }
                    connection_result_builder.record_retry(&e);
                    // Deprioritize the failed next hop (possibly a waypoint or gateway).
                    if let Some(wl) = &req.actual_destination_workload {
                        deprioritized.push(wl.uid.clone());
                    }
                    last_attempt = Some(connection_result_builder);
                    if let Some(reason) = drain_retry {
                        self.pi
                            .metrics
                            .drain_retries
                            .get_or_create(&metrics::DrainRetryLabels { reason })
                            .inc();
                        drain_retried = true;
                        continue;
                    }
                    retries += 1;
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                }
            };
        }
    }

    pub async fn proxy_to(
        &mut self,
        source_stream: TcpStream,
        source_addr: SocketAddr,
        dest_addr: SocketAddr,
    ) {
        let start = Instant::now();

        let illegal_call =
            dest_addr.ip().is_loopback() && self.pi.cfg.illegal_ports.contains(&dest_addr.port());
        if illegal_call {
            metrics::log_early_deny(source_addr, dest_addr, Reporter::source, Error::SelfCall);
            return;
        }
        // Keep the tracking guard alive through the splice.
        let (connected, derived_workload, mut connection_result_builder, _conn_guard) =
            match Box::pin(self.connect_with_retries(
                source_addr,
                dest_addr,
                self.pi.cfg.outbound_connect_max_retries,
                start,
            ))
            .await
            {
                Some(result) => result,
                None => return,
            };
        if let Some(derived_workload) = derived_workload {
            *connection_result_builder =
                connection_result_builder.with_derived_destination(&derived_workload);
        }
        let connection_stats = Box::new(connection_result_builder.build());
        let res = Box::pin(self.splice(source_stream, connected, &connection_stats)).await;
        connection_stats.record(res);
    }

    async fn connect_hbone_double(
        &mut self,
        remote_addr: SocketAddr,
        req: &Request,
        on_goaway: OnGoaway,
        connect_timeout: Option<Duration>,
    ) -> Result<(ConnectedUpstream, Option<DerivedWorkload>), Error> {
        let cert = self
            .pi
            .local_workload_information
            .fetch_certificate()
            .await?;
        let deadline = connect_timeout.map(|timeout| tokio::time::Instant::now() + timeout);
        // Both HBONE legs share the attempt deadline.
        let (upgraded, _) =
            Box::pin(self.send_hbone_request(remote_addr, req, on_goaway, deadline)).await?;
        // The inner tunnel's streams also report the outer tunnel's teardown, which otherwise
        // only reaches them as an opaque error from the inner TLS stream.
        let teardown = TeardownCause::nested(upgraded.teardown_cause());
        // Wrap upgraded to implement tokio's Async{Write,Read}
        let upgraded = TokioH2Stream::new(upgraded);

        // For the inner one, we do it manually to avoid connection pooling.
        // Otherwise, we would only ever reach one workload in the remote cluster.
        // We also need to abort tasks the right way to get graceful terminations.
        let wl_key = WorkloadKey {
            src_id: req.source.identity(),
            dst_id: req.final_sans.clone(),
            src: remote_addr.ip(),
            dst: req.actual_destination,
        };

        let connector =
            cert.outbound_connector(wl_key.dst_id.clone(), self.pi.crl_manager.clone())?;
        let tls_stream = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::InnerTls,
            connector.connect(upgraded).map_err(|e| {
                if crate::tls::io_error_is_cert_revoked(&e) {
                    self.pi
                        .metrics
                        .record_crl_rejection(crate::proxy::metrics::Reporter::source);
                    Error::Teardown(super::h2::Teardown::CertificateRevoked)
                } else {
                    e.into()
                }
            }),
        )
        .await?;
        let (_, ssl) = tls_stream.get_ref();
        let peer_identity = {
            let x509_cert = tls::certificate_from_connection(ssl);
            tls::identity(&x509_cert)
        };

        // Spawn inner CONNECT tunnel
        let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        // Enforce CRL revocation on this inner tunnel for its lifetime
        let revocation = self.pi.crl_manager.as_ref().map(|crl_manager| {
            crl_manager.register(crate::tls::revocation::ConnRegistration::from_conn(
                ssl,
                peer_identity.clone(),
                cert.root_store(),
                webpki::KeyUsage::server_auth(),
                crate::proxy::metrics::Reporter::source,
            ))
        });
        let mut sender = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::InnerHttp2,
            super::h2::client::spawn_connection(
                self.pi.cfg.clone(),
                tls_stream,
                drain_rx,
                wl_key,
                revocation,
                teardown,
                // The remote gateway picks the workload, so there is none to mark.
                None,
            ),
        )
        .await?;
        let origin_network = &self.pi.cfg.network;
        let http_request = self.create_hbone_request(remote_addr, req, Some(origin_network));
        let (inner_upgraded, baggage) = super::with_deadline(
            deadline,
            super::HBONEHandshakeStage::InnerConnect,
            sender.send_request(http_request),
        )
        .await?;

        let derived_workload = baggage.map(|baggage| DerivedWorkload {
            workload_name: baggage.workload_name,
            app: baggage.service_name,
            namespace: baggage.namespace,
            identity: peer_identity,
            cluster_id: baggage.cluster_id,
            region: baggage.region,
            zone: baggage.zone,
            revision: baggage.revision,
        });
        Ok((
            ConnectedUpstream::Hbone {
                stream: inner_upgraded,
                inner_drain: Some(drain_tx),
            },
            derived_workload,
        ))
    }

    async fn connect_hbone(
        &mut self,
        remote_addr: SocketAddr,
        req: &Request,
        on_goaway: OnGoaway,
        connect_timeout: Option<Duration>,
    ) -> Result<ConnectedUpstream, Error> {
        let deadline = self.deadline_after_cert_fetch(connect_timeout).await?;
        let (stream, _) =
            Box::pin(self.send_hbone_request(remote_addr, req, on_goaway, deadline)).await?;
        Ok(ConnectedUpstream::Hbone {
            stream,
            inner_drain: None,
        })
    }

    /// Fetch the certificate before starting the attempt deadline so CSR latency doesn't consume it.
    async fn deadline_after_cert_fetch(
        &self,
        connect_timeout: Option<Duration>,
    ) -> Result<Option<tokio::time::Instant>, Error> {
        let Some(timeout) = connect_timeout else {
            return Ok(None);
        };
        self.pi
            .local_workload_information
            .fetch_certificate()
            .await?;
        Ok(Some(tokio::time::Instant::now() + timeout))
    }

    /// Retries must finish before splicing: downstream bytes may be consumed here.
    async fn splice(
        &self,
        source: TcpStream,
        upstream: ConnectedUpstream,
        connection_stats: &ConnectionResult,
    ) -> Result<(), Error> {
        match upstream {
            ConnectedUpstream::Hbone {
                stream: upstream,
                inner_drain,
            } => {
                let res = copy::copy_bidirectional(
                    copy::TcpStreamSplitter(source),
                    upstream,
                    connection_stats,
                )
                .await;
                if let Some(inner_drain) = inner_drain {
                    let _ = inner_drain.send(true);
                }
                res
            }
            ConnectedUpstream::Tcp(upstream) => {
                copy::copy_bidirectional(
                    copy::TcpStreamSplitter(source),
                    copy::TcpStreamSplitter(upstream),
                    connection_stats,
                )
                .await
            }
        }
    }

    fn create_hbone_request(
        &self,
        remote_addr: SocketAddr,
        req: &Request,
        origin_network: Option<&Strng>,
    ) -> http::Request<()> {
        let mut builder = http::Request::builder()
            .uri(
                req.hbone_target_destination
                    .as_ref()
                    .expect("HBONE must have target")
                    .to_string(),
            )
            .method(hyper::Method::CONNECT)
            .version(hyper::Version::HTTP_2)
            .header(BAGGAGE_HEADER, baggage(req))
            .header(
                FORWARDED,
                build_forwarded(remote_addr, &req.intended_destination_service),
            )
            .header(TRACEPARENT_HEADER, self.id.header());

        // Add x-istio-origin-network header for inner CONNECT requests in double HBONE
        if let Some(network) = origin_network {
            builder = builder.header(X_FORWARDED_NETWORK_HEADER, network.as_str());
        }

        builder
            .body(())
            .expect("builder with known status code should not fail")
    }

    /// returns upgraded stream and peer's baggage
    async fn send_hbone_request(
        &mut self,
        remote_addr: SocketAddr,
        req: &Request,
        on_goaway: OnGoaway,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(H2Stream, Option<Baggage>), Error> {
        // This is the single cluster/single-HBONE codepath (and also the outer tunnel
        // for double HBONE). We don't need the x-istio-origin-network header here because:
        // - For single HBONE: both source and destination are in the same network
        // - For double HBONE outer: the gateway doesn't need origin network info
        let request = self.create_hbone_request(remote_addr, req, None);
        let pool_key = Box::new(WorkloadKey {
            src_id: req.source.identity(),
            // Clone here shouldn't be needed ideally, we could just take ownership of Request.
            dst_id: req.upstream_sans.clone(),
            src: remote_addr.ip(),
            dst: req.actual_destination,
        });
        let dst_uid = req.actual_destination_workload.as_ref().map(|wl| &wl.uid);
        Box::pin(
            self.pool
                .send_request_pooled(&pool_key, dst_uid, on_goaway, request, deadline),
        )
        .instrument(trace_span!("outbound connect"))
        .await
    }

    async fn connect_tcp(
        &self,
        req: &Request,
        connect_timeout: Option<Duration>,
    ) -> Result<ConnectedUpstream, Error> {
        let outbound = super::freebind_connect(
            None, // No need to spoof source IP on outbound
            req.actual_destination,
            self.pi.socket_factory.as_ref(),
            connect_timeout,
        )
        .await?;
        Ok(ConnectedUpstream::Tcp(outbound))
    }

    fn conn_metrics_from_request(req: &Request) -> ConnectionOpen {
        let (derived_source, security_policy) = match req.protocol {
            OutboundProtocol::HBONE | OutboundProtocol::DOUBLEHBONE => (
                Some(DerivedWorkload {
                    // We are going to do mTLS, so report our identity
                    identity: Some(req.source.as_ref().identity()),
                    ..Default::default()
                }),
                metrics::SecurityPolicy::mutual_tls,
            ),
            OutboundProtocol::TCP => (None, metrics::SecurityPolicy::unknown),
        };
        ConnectionOpen {
            reporter: Reporter::source,
            derived_source,
            source: Some(req.source.clone()),
            destination: req.actual_destination_workload.clone(),
            connection_security_policy: security_policy,
            destination_service: req.intended_destination_service.clone(),
        }
    }

    // This function is called when the select next hop is on a different network,
    // so we expect the upstream workload to have a network gatewy configured.
    //
    // When we use a gateway to reach to a workload on a remote network we have to
    // use double HBONE (HBONE incapsulated inside HBONE). The gateway will
    // terminate the outer HBONE tunnel and forward the inner HBONE to the actual
    // destination as a opaque stream of bytes and the actual destination will
    // interpret it as an HBONE connection.
    //
    // If the upstream workload does not have an E/W gateway this function returns
    // an error indicating that it could not find a valid destination.
    //
    // A note about double HBONE, in double HBONE both inner and outer HBONE use
    // destination service name as HBONE target URI.
    //
    // Having target URI in the outer HBONE tunnel allows E/W gateway to figure out
    // where to route the data next witout the need to terminate inner HBONE tunnel.
    // In other words, it could forward inner HBONE as if it's an opaque stream of
    // bytes without trying to interpret it.
    //
    // NOTE: when connecting through an E/W gateway, regardless of whether there is
    // a waypoint or not, we always use service hostname and the service port. It's
    // somewhat different from how regular HBONE works, so I'm calling it out here.
    async fn select_next_hop_through_gateway(
        &self,
        source: Arc<Workload>,
        // next hop on the remote network that we picked as our destination.
        // It may be a local view of a Waypoint workload on remote network or
        // a local view of the service workload (when waypoint is not
        // configured).
        upstream: Upstream,
        // This is a target service we wanted to reach in the first place.
        //
        // NOTE: Crossing network boundaries is only supported for services
        // at the moment, so we should always have a service we could use.
        service: &Service,
        target: SocketAddr,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Request, Error> {
        if let Some(gateway) = &upstream.workload.network_gateway {
            let gateway_upstream = self
                .pi
                .state
                .fetch_network_gateway(gateway, &source, target, deprioritized)
                .await?;
            let hbone_target_destination = Some(HboneAddress::SvcHostname(
                service.hostname.clone(),
                target.port(),
            ));

            debug!("built request to a destination on another network through an E/W gateway");
            Ok(Request {
                protocol: OutboundProtocol::DOUBLEHBONE,
                source,
                hbone_target_destination,
                actual_destination_workload: Some(gateway_upstream.workload.clone()),
                intended_destination_service: Some(ServiceDescription::from(service)),
                actual_destination: gateway_upstream.workload_socket_addr().ok_or_else(|| {
                    Error::NoValidDestination(Box::new((*gateway_upstream.workload).clone()))
                })?,
                // The outer tunnel of double HBONE is terminated by the E/W
                // gateway and so for the credentials of the next hop
                // (upstream_sans) we use gateway credentials.
                upstream_sans: gateway_upstream.workload_and_services_san(),
                // The inner HBONE tunnel is terminated by either the server
                // we want to reach or a Waypoint in front of it, depending on
                // the configuration. So for the final destination credentials
                // (final_sans) we use the upstream workload credentials.
                final_sans: upstream.service_sans(),
            })
        } else {
            // Do not try to send cross-network traffic without network gateway.
            Err(Error::NoValidDestination(Box::new(
                (*upstream.workload).clone(),
            )))
        }
    }

    async fn resolve_target(
        &self,
        downstream: IpAddr,
        target: SocketAddr,
    ) -> Result<ResolvedTarget, Error> {
        // If we don't know where the request is from we will reject it.
        let source = self.pi.local_workload_information.get_workload().await?;
        Ok(ResolvedTarget {
            source,
            downstream,
            target,
        })
    }

    async fn select_next_hop(
        &self,
        resolved: &ResolvedTarget,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Request, Error> {
        let state = &self.pi.state;
        let source_workload = resolved.source.clone();
        let downstream = resolved.downstream;
        let target = resolved.target;

        // If this is to-service traffic check for a service waypoint
        // Capture result of whether this is svc addressed
        let service = if let Some(Address::Service(target_service)) = state
            .fetch_address(
                &NetworkAddress {
                    network: self.pi.cfg.network.clone(),
                    address: target.ip(),
                },
                Some(&source_workload.namespace),
            )
            .await
        {
            // if we have a waypoint for this svc, use it; otherwise route traffic normally
            if let Some(waypoint) = state
                .fetch_service_waypoint(&target_service, &source_workload, target, deprioritized)
                .await?
            {
                if waypoint.workload.network != source_workload.network {
                    debug!("picked a waypoint on remote network");
                    return self
                        .select_next_hop_through_gateway(
                            source_workload.clone(),
                            waypoint,
                            &target_service,
                            target,
                            deprioritized,
                        )
                        .await;
                }

                let upstream_sans = waypoint.workload_and_services_san();
                let actual_destination = waypoint.workload_socket_addr().ok_or_else(|| {
                    Error::NoValidDestination(Box::new((*waypoint.workload).clone()))
                })?;
                debug!("built request to service waypoint proxy");
                return Ok(Request {
                    protocol: OutboundProtocol::HBONE,
                    source: source_workload,
                    hbone_target_destination: Some(HboneAddress::SocketAddr(target)),
                    actual_destination_workload: Some(waypoint.workload),
                    intended_destination_service: Some(ServiceDescription::from(&*target_service)),
                    actual_destination,
                    upstream_sans,
                    final_sans: vec![],
                });
            }
            // this was service addressed but we did not find a waypoint
            Some(target_service)
        } else {
            // this wasn't service addressed
            None
        };

        let Some(us) = state
            .fetch_upstream(
                source_workload.network.clone(),
                &source_workload,
                target,
                ServiceResolutionMode::Standard,
                deprioritized,
            )
            .await?
        else {
            if let Some(service) = service
                && service.
                load_balancer.
                as_ref().
                // If we are not a passthrough service, we should have an upstream
                map(|lb| lb.mode != LoadBalancerMode::Passthrough).
                // If the service had no lb, we should have an upstream
                unwrap_or(true)
            {
                return Err(Error::NoHealthyUpstream(target));
            }
            debug!("built request as passthrough; no upstream found");
            return Ok(Request {
                protocol: OutboundProtocol::TCP,
                source: source_workload,
                hbone_target_destination: None,
                actual_destination_workload: None,
                intended_destination_service: None,
                actual_destination: target,
                upstream_sans: vec![],
                final_sans: vec![],
            });
        };

        // Check whether we are using an E/W gateway and sending cross network traffic
        if us.workload.network != source_workload.network {
            // Workloads on remote network must be service addressed, so if we got here
            // and we don't have a service for the original target address then it's a
            // bug either in ztunnel itself or in istiod.
            //
            // For a double HBONE protocol implementation we have to know the
            // destination service and if there is no service for the target it's a bug.
            //
            // This situation "should never happen" because for workloads fetch_upstream
            // above only checks the workloads on the same network as this ztunnel
            // instance and therefore it should not be able to find a workload on a
            // different network.
            debug_assert!(
                service.is_some(),
                "workload on remote network is not service addressed"
            );
            debug!("picked a workload on remote network");
            let service = service.as_ref().ok_or(Error::NoService(target))?;
            return self
                .select_next_hop_through_gateway(
                    source_workload.clone(),
                    us,
                    service,
                    target,
                    deprioritized,
                )
                .await;
        }

        // We are not using a network gateway and there is no workload address.
        let from_waypoint = proxy::check_from_waypoint(
            state,
            &us.workload,
            Some(&source_workload.identity()),
            &downstream,
        )
        .await;

        // Check if we need to go through a workload addressed waypoint.
        // Don't traverse waypoint twice if the source is sandwich-outbound.
        // Don't traverse waypoint if traffic was addressed to a service (handled before)
        if !from_waypoint && service.is_none() {
            // For case upstream server has enabled waypoint
            let waypoint = state
                .fetch_workload_waypoint(&us.workload, &source_workload, target, deprioritized)
                .await?;
            if let Some(waypoint) = waypoint {
                let actual_destination = waypoint.workload_socket_addr().ok_or_else(|| {
                    Error::NoValidDestination(Box::new((*waypoint.workload).clone()))
                })?;
                let upstream_sans = waypoint.workload_and_services_san();
                debug!("built request to workload waypoint proxy");
                return Ok(Request {
                    // Always use HBONE here
                    protocol: OutboundProtocol::HBONE,
                    source: source_workload,
                    // Use the original VIP, not translated
                    hbone_target_destination: Some(HboneAddress::SocketAddr(target)),
                    actual_destination_workload: Some(waypoint.workload),
                    intended_destination_service: us.destination_service.clone(),
                    actual_destination,
                    upstream_sans,
                    final_sans: vec![],
                });
            }
            // Workload doesn't have a waypoint; send directly
        }

        let selected_workload_ip = us
            .selected_workload_ip
            .ok_or_else(|| Error::NoValidDestination(Box::new((*us.workload).clone())))?;

        // only change the port if we're sending HBONE
        let actual_destination = match us.workload.protocol {
            InboundProtocol::HBONE => SocketAddr::from((selected_workload_ip, self.hbone_port)),
            InboundProtocol::TCP => us
                .workload_socket_addr()
                .ok_or_else(|| Error::NoValidDestination(Box::new((*us.workload).clone())))?,
        };
        let hbone_target_destination = match us.workload.protocol {
            InboundProtocol::HBONE => Some(HboneAddress::SocketAddr(
                us.workload_socket_addr()
                    .ok_or_else(|| Error::NoValidDestination(Box::new((*us.workload).clone())))?,
            )),
            InboundProtocol::TCP => None,
        };

        // For case no waypoint for both side and direct to remote node proxy
        let (upstream_sans, final_sans) = (us.workload_and_services_san(), vec![]);
        debug!("built request to workload");
        Ok(Request {
            protocol: OutboundProtocol::from(us.workload.protocol),
            source: source_workload,
            hbone_target_destination,
            actual_destination_workload: Some(us.workload.clone()),
            intended_destination_service: us.destination_service.clone(),
            actual_destination,
            upstream_sans,
            final_sans,
        })
    }
}

fn build_forwarded(remote_addr: SocketAddr, server: &Option<ServiceDescription>) -> String {
    match server {
        None => {
            format!("for=\"{remote_addr}\"")
        }
        Some(svc) => {
            format!("for=\"{remote_addr}\";host={}", svc.hostname)
        }
    }
}

fn baggage(r: &Request) -> String {
    baggage::baggage_header_val(&r.source.baggage(), &r.source.workload_type)
}

#[derive(Debug)]
struct ResolvedTarget {
    source: Arc<Workload>,
    downstream: IpAddr,
    // The original destination address.
    target: SocketAddr,
}

#[derive(Debug)]
struct Request {
    protocol: OutboundProtocol,
    // Source workload sending the request
    source: Arc<Workload>,
    // The actual destination workload we are targeting. When proxying through a waypoint, this is the waypoint,
    // not the original.
    // May be unset in case of passthrough.
    actual_destination_workload: Option<Arc<Workload>>,
    // The intended destination service for the request. When proxying through a waypoint, this is *not* the waypoint
    // service, but rather the original intended service.
    // May be unset in case of non-service traffic
    intended_destination_service: Option<ServiceDescription>,
    // The address we should actually request to. This is the "next hop" address; could be a waypoint, network gateway,
    // etc.
    // When using HBONE, the `hbone_target_destination` is the inner :authority and `actual_destination` is the TCP destination.
    actual_destination: SocketAddr,
    // If using HBONE, the inner (:authority) of the HBONE request.
    hbone_target_destination: Option<HboneAddress>,

    // The identity we will assert for the next hop; this may not be the same as actual_destination_workload
    // in the case of proxies along the path.
    upstream_sans: Vec<Identity>,

    // The identity of workload that will ultimately process this request.
    // This field only matters if we need to know both the identity of the next hop, as well as the
    // final hop (currently, this is only double HBONE).
    final_sans: Vec<Identity>,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::time::Duration;

    use bytes::Bytes;

    use super::*;
    use crate::config::Config;
    use crate::metrics::sub_registry;
    use crate::proxy::HBONEHandshakeStage;
    use crate::proxy::connection_manager::ConnectionManager;
    use crate::proxy::{LocalWorkloadInformation, pool::WorkloadHBONEPool};
    use crate::state::WorkloadInfo;
    use crate::test_helpers::app::ParsedMetrics;
    use crate::test_helpers::helpers::{initialize_telemetry, test_proxy_metrics};
    use crate::test_helpers::new_proxy_state;
    use crate::xds::istio::workload::Workload as XdsWorkload;
    use crate::xds::istio::workload::address::Type as XdsAddressType;
    use crate::xds::istio::workload::{IpFamilies, Port};
    use crate::xds::istio::workload::{LoadBalancing, TunnelProtocol as XdsProtocol};
    use crate::xds::istio::workload::{
        NamespacedHostname as XdsNamespacedHostname, NetworkAddress as XdsNetworkAddress, PortList,
    };
    use crate::xds::istio::workload::{NetworkMode, Service as XdsService};
    use crate::{identity, xds};
    use prometheus_client::registry::Registry;
    use std::collections::HashMap;

    async fn run_select_next_hop(
        from: &str,
        to: &str,
        xds: XdsAddressType,
        expect: Option<ExpectedRequest<'_>>,
    ) {
        run_select_next_hop_multi(from, to, vec![xds], expect).await;
    }

    async fn run_select_next_hop_multi(
        from: &str,
        to: &str,
        xds: Vec<XdsAddressType>,
        expect: Option<ExpectedRequest<'_>>,
    ) -> Option<Request> {
        let cfg = Arc::new(Config {
            local_node: Some("local-node".to_string()),
            ..crate::config::parse_config().unwrap()
        });
        let source = XdsWorkload {
            uid: "cluster1//v1/Pod/ns/source-workload".to_string(),
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![
                Bytes::copy_from_slice(&[127, 0, 0, 1]),
                Bytes::copy_from_slice("::1".parse::<Ipv6Addr>().unwrap().octets().as_slice()),
            ],
            node: "local-node".to_string(),
            ..Default::default()
        };
        let waypoint = XdsWorkload {
            uid: "cluster1//v1/Pod/ns/waypoint-workload".to_string(),
            name: "waypoint-workload".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 10])],
            node: "local-node".to_string(),
            service_account: "waypoint-sa".to_string(),
            ..Default::default()
        };
        let waypoint_dual = XdsWorkload {
            uid: "cluster1//v1/Pod/ns/waypoint-workload-dual".to_string(),
            name: "waypoint-workload-dual".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![
                Bytes::copy_from_slice(&[127, 0, 0, 11]),
                Bytes::copy_from_slice("ff06::c5".parse::<Ipv6Addr>().unwrap().octets().as_slice()),
            ],
            node: "local-node".to_string(),
            service_account: "waypoint-sa".to_string(),
            ..Default::default()
        };
        let mut workloads = vec![source, waypoint, waypoint_dual];
        let mut services = vec![];
        for x in xds {
            match x {
                XdsAddressType::Workload(wl) => workloads.push(wl),
                XdsAddressType::Service(svc) => services.push(svc),
            };
        }
        let state = new_proxy_state(&workloads, &services, &[]);

        let sock_fact = std::sync::Arc::new(crate::proxy::DefaultSocketFactory::default());

        let wi = WorkloadInfo {
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            service_account: "default".to_string(),
        };
        let local_workload_information = Arc::new(LocalWorkloadInformation::new(
            Arc::new(wi.clone()),
            state.clone(),
            identity::mock::new_secret_manager(Duration::from_secs(10)),
        ));
        let outbound = OutboundConnection {
            pi: Arc::new(ProxyInputs {
                state: state.clone(),
                cfg: cfg.clone(),
                metrics: test_proxy_metrics(),
                socket_factory: sock_fact.clone(),
                local_workload_information: local_workload_information.clone(),
                connection_manager: ConnectionManager::default(),
                resolver: None,
                disable_inbound_freebind: false,
                crl_manager: None,
            }),
            id: TraceParent::new(),
            pool: WorkloadHBONEPool::new(
                cfg.clone(),
                sock_fact,
                local_workload_information.clone(),
                None,
                test_proxy_metrics(),
            ),
            hbone_port: cfg.inbound_addr.port(),
        };

        let resolved = outbound
            .resolve_target(from.parse().unwrap(), to.parse().unwrap())
            .await
            .unwrap();
        let req = outbound
            .select_next_hop(&resolved, &Default::default())
            .await
            .ok();
        if let Some(ref r) = req {
            assert_eq!(
                expect,
                Some(ExpectedRequest {
                    protocol: r.protocol,
                    hbone_destination: &r
                        .hbone_target_destination
                        .as_ref()
                        .map(|s| s.to_string())
                        .unwrap_or_default(),
                    destination: &r.actual_destination.to_string(),
                })
            );
        } else {
            assert_eq!(expect, None);
        }
        req
    }

    #[tokio::test]
    async fn select_next_hop_unknown_dest() {
        run_select_next_hop(
            "127.0.0.1",
            "1.2.3.4:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/my-pod".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "1.2.3.4:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_wrong_network() {
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                XdsAddressType::Service(XdsService {
                    hostname: "example.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/remote-pod".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[10, 0, 0, 2])],
                    network: "remote".to_string(),
                    services: std::collections::HashMap::from([(
                        "/example.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 80,
                                target_port: 8080,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
            ],
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_double_hbone() {
        // example.com service has a workload on remote network.
        // E/W gateway is addressed by an IP.
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                XdsAddressType::Service(XdsService {
                    hostname: "example.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/remote-pod".to_string(),
                    addresses: vec![],
                    network: "remote".to_string(),
                    network_gateway: Some(xds::istio::workload::GatewayAddress {
                        destination: Some(
                            xds::istio::workload::gateway_address::Destination::Address(
                                XdsNetworkAddress {
                                    network: "remote".to_string(),
                                    address: vec![10, 22, 1, 1],
                                    length: None,
                                },
                            ),
                        ),
                        hbone_mtls_port: 15009,
                    }),
                    services: std::collections::HashMap::from([(
                        "/example.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 80,
                                target_port: 8080,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/ew-gtw".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[10, 22, 1, 1])],
                    network: "remote".to_string(),
                    ..Default::default()
                }),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::DOUBLEHBONE,
                hbone_destination: "example.com:80",
                destination: "10.22.1.1:15009",
            }),
        )
        .await;
        // example.com service has a workload on remote network.
        // E/W gateway is addressed by a hostname.
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                XdsAddressType::Service(XdsService {
                    hostname: "example.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                    ..Default::default()
                }),
                XdsAddressType::Service(XdsService {
                    hostname: "ew-gtw".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 4],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 15009,
                        target_port: 15009,
                        app_protocol: 0,
                    }],
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/remote-pod".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 6])],
                    network: "remote".to_string(),
                    network_gateway: Some(xds::istio::workload::GatewayAddress {
                        hbone_mtls_port: 15009,
                        destination: Some(
                            xds::istio::workload::gateway_address::Destination::Hostname(
                                XdsNamespacedHostname {
                                    namespace: Default::default(),
                                    hostname: "ew-gtw".into(),
                                },
                            ),
                        ),
                    }),
                    services: std::collections::HashMap::from([(
                        "/example.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 80,
                                target_port: 8080,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/ew-gtw".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 5])],
                    network: "remote".to_string(),
                    services: std::collections::HashMap::from([(
                        "/ew-gtw".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 15009,
                                target_port: 15008,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::DOUBLEHBONE,
                hbone_destination: "example.com:80",
                destination: "127.0.0.5:15008",
            }),
        )
        .await;
        // example.com service has a waypoint and waypoint workload is on remote network.
        // E/W gateway is addressed by an IP.
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                XdsAddressType::Service(XdsService {
                    hostname: "example.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                    waypoint: Some(xds::istio::workload::GatewayAddress {
                        destination: Some(
                            xds::istio::workload::gateway_address::Destination::Hostname(
                                XdsNamespacedHostname {
                                    namespace: Default::default(),
                                    hostname: "waypoint.com".into(),
                                },
                            ),
                        ),
                        hbone_mtls_port: 15008,
                    }),
                    ..Default::default()
                }),
                XdsAddressType::Service(XdsService {
                    hostname: "waypoint.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 4],
                        length: None,
                    }],
                    ports: vec![Port {
                        service_port: 15008,
                        target_port: 15008,
                        app_protocol: 0,
                    }],
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "Kubernetes//Pod/default/remote-waypoint-pod".to_string(),
                    addresses: vec![],
                    network: "remote".to_string(),
                    network_gateway: Some(xds::istio::workload::GatewayAddress {
                        destination: Some(
                            xds::istio::workload::gateway_address::Destination::Address(
                                XdsNetworkAddress {
                                    network: "remote".to_string(),
                                    address: vec![10, 22, 1, 1],
                                    length: None,
                                },
                            ),
                        ),
                        hbone_mtls_port: 15009,
                    }),
                    services: std::collections::HashMap::from([(
                        "/waypoint.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 15008,
                                target_port: 15008,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "Kubernetes//Pod/default/remote-ew-gtw".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[10, 22, 1, 1])],
                    network: "remote".to_string(),
                    ..Default::default()
                }),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::DOUBLEHBONE,
                hbone_destination: "example.com:80",
                destination: "10.22.1.1:15009",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_failover_to_remote() {
        // Similar to the double HBONE test that we already have, but it sets up a scenario when
        // load balancing logic will pick a workload on a remote cluster when local workloads are
        // unhealthy, thus showing the expected failover behavior.
        let service = XdsAddressType::Service(XdsService {
            hostname: "example.com".to_string(),
            addresses: vec![XdsNetworkAddress {
                network: "".to_string(),
                address: vec![127, 0, 0, 3],
                length: None,
            }],
            ports: vec![Port {
                service_port: 80,
                target_port: 8080,
                app_protocol: 0,
            }],
            // Prefer routing to workloads on the same network, but when nothing is healthy locally
            // allow failing over to remote networks.
            load_balancing: Some(xds::istio::workload::LoadBalancing {
                routing_preference: vec![
                    xds::istio::workload::load_balancing::Scope::Network.into(),
                ],
                mode: xds::istio::workload::load_balancing::Mode::Failover.into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let ew_gateway = XdsAddressType::Workload(XdsWorkload {
            uid: "Kubernetes//Pod/default/remote-ew-gtw".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[10, 22, 1, 1])],
            network: "remote".to_string(),
            ..Default::default()
        });
        let remote_workload = XdsAddressType::Workload(XdsWorkload {
            uid: "Kubernetes//Pod/default/remote-example.com-pod".to_string(),
            addresses: vec![],
            network: "remote".to_string(),
            network_gateway: Some(xds::istio::workload::GatewayAddress {
                destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                    XdsNetworkAddress {
                        network: "remote".to_string(),
                        address: vec![10, 22, 1, 1],
                        length: None,
                    },
                )),
                hbone_mtls_port: 15009,
            }),
            services: std::collections::HashMap::from([(
                "/example.com".to_string(),
                PortList {
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                },
            )]),
            ..Default::default()
        });
        let healthy_local_workload = XdsAddressType::Workload(XdsWorkload {
            uid: "Kubernetes//Pod/default/local-example.com-pod".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
            network: "".to_string(),
            tunnel_protocol: xds::istio::workload::TunnelProtocol::Hbone.into(),
            services: std::collections::HashMap::from([(
                "/example.com".to_string(),
                PortList {
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                },
            )]),
            status: xds::istio::workload::WorkloadStatus::Healthy.into(),
            ..Default::default()
        });
        let unhealthy_local_workload = XdsAddressType::Workload(XdsWorkload {
            uid: "Kubernetes//Pod/default/local-example.com-pod".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
            network: "".to_string(),
            tunnel_protocol: xds::istio::workload::TunnelProtocol::Hbone.into(),
            services: std::collections::HashMap::from([(
                "/example.com".to_string(),
                PortList {
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                },
            )]),
            status: xds::istio::workload::WorkloadStatus::Unhealthy.into(),
            ..Default::default()
        });

        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                service.clone(),
                ew_gateway.clone(),
                remote_workload.clone(),
                healthy_local_workload.clone(),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:8080",
                destination: "127.0.0.2:15008",
            }),
        )
        .await;

        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                service.clone(),
                ew_gateway.clone(),
                remote_workload.clone(),
                unhealthy_local_workload.clone(),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::DOUBLEHBONE,
                hbone_destination: "example.com:80",
                destination: "10.22.1.1:15009",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_known_dest_remote_node_tcp() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/ns/test-tcp".to_string(),
                name: "test-tcp".to_string(),
                namespace: "ns".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                tunnel_protocol: XdsProtocol::None as i32,
                node: "remote-node".to_string(),
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "127.0.0.2:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_known_dest_remote_node_hbone() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/ns/test-tcp".to_string(),
                name: "test-tcp".to_string(),
                namespace: "ns".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                tunnel_protocol: XdsProtocol::Hbone as i32,
                node: "remote-node".to_string(),
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:80",
                destination: "127.0.0.2:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_known_dest_local_node_tcp() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/ns/test-tcp".to_string(),
                name: "test-tcp".to_string(),
                namespace: "ns".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                tunnel_protocol: XdsProtocol::None as i32,
                node: "local-node".to_string(),
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "127.0.0.2:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_known_dest_local_node_hbone() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/ns/test-tcp".to_string(),
                name: "test-tcp".to_string(),
                namespace: "ns".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                tunnel_protocol: XdsProtocol::Hbone as i32,
                node: "local-node".to_string(),
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:80",
                destination: "127.0.0.2:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_source_waypoint() {
        run_select_next_hop(
            "127.0.0.2",
            "127.0.0.1:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/my-pod".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                waypoint: Some(xds::istio::workload::GatewayAddress {
                    destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                        XdsNetworkAddress {
                            network: "".to_string(),
                            address: [127, 0, 0, 10].to_vec(),
                            length: None,
                        },
                    )),
                    hbone_mtls_port: 15008,
                }),
                ..Default::default()
            }),
            // Even though source has a waypoint, we don't use it
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "127.0.0.1:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_destination_waypoint() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/my-pod".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                waypoint: Some(xds::istio::workload::GatewayAddress {
                    destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                        XdsNetworkAddress {
                            network: "".to_string(),
                            address: [127, 0, 0, 10].to_vec(),
                            length: None,
                        },
                    )),
                    hbone_mtls_port: 15008,
                }),
                ..Default::default()
            }),
            // Should use the waypoint
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:80",
                destination: "127.0.0.10:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_destination_waypoint_mismatch_ip() {
        run_select_next_hop(
            "127.0.0.1",
            "[ff06::c3]:80",
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/my-pod".to_string(),
                addresses: vec![
                    Bytes::copy_from_slice(&[127, 0, 0, 2]),
                    Bytes::copy_from_slice(
                        "ff06::c3".parse::<Ipv6Addr>().unwrap().octets().as_slice(),
                    ),
                ],
                waypoint: Some(xds::istio::workload::GatewayAddress {
                    destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                        XdsNetworkAddress {
                            network: "".to_string(),
                            address: [127, 0, 0, 11].to_vec(),
                            length: None,
                        },
                    )),
                    hbone_mtls_port: 15008,
                }),
                ..Default::default()
            }),
            // Should use the waypoint
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "[ff06::c3]:80",
                destination: "127.0.0.11:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_destination_svc_waypoint() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.3:80",
            XdsAddressType::Service(XdsService {
                addresses: vec![XdsNetworkAddress {
                    network: "".to_string(),
                    address: vec![127, 0, 0, 3],
                    length: None,
                }],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 8080,
                    app_protocol: 0,
                }],
                waypoint: Some(xds::istio::workload::GatewayAddress {
                    destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                        XdsNetworkAddress {
                            network: "".to_string(),
                            address: [127, 0, 0, 10].to_vec(),
                            length: None,
                        },
                    )),
                    hbone_mtls_port: 15008,
                }),
                ..Default::default()
            }),
            // Should use the waypoint
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.3:80",
                destination: "127.0.0.10:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_empty_service() {
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.3:80",
            XdsAddressType::Service(XdsService {
                addresses: vec![XdsNetworkAddress {
                    network: "".to_string(),
                    address: vec![127, 0, 0, 3],
                    length: None,
                }],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 8080,
                    app_protocol: 0,
                }],
                ..Default::default()
            }),
            // Should use the waypoint
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_target_port() {
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![
                XdsAddressType::Service(XdsService {
                    hostname: "example.com".to_string(),
                    addresses: vec![XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    }],
                    ports: vec![
                        Port {
                            service_port: 80,
                            target_port: 0, // named port
                            app_protocol: 0,
                        },
                        Port {
                            service_port: 8080,
                            target_port: 0, // named port
                            app_protocol: 0,
                        },
                    ],
                    ..Default::default()
                }),
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/matching-pod".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                    services: std::collections::HashMap::from([(
                        "/example.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 80,
                                target_port: 1234,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
                // This pod does not have a port 80 defined at all
                XdsAddressType::Workload(XdsWorkload {
                    uid: "cluster1//v1/Pod/default/unmatching-pod".to_string(),
                    addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 4])],
                    services: std::collections::HashMap::from([(
                        "/example.com".to_string(),
                        PortList {
                            ports: vec![Port {
                                service_port: 8080,
                                target_port: 9999,
                                app_protocol: 0,
                            }],
                        },
                    )]),
                    ..Default::default()
                }),
            ],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "127.0.0.2:1234",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_host_network() {
        let xds = vec![
            // Normal service
            XdsAddressType::Service(XdsService {
                hostname: "example.com".to_string(),
                addresses: vec![XdsNetworkAddress {
                    network: "".to_string(),
                    address: vec![127, 0, 0, 3],
                    length: None,
                }],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 80,
                    app_protocol: 0,
                }],
                ..Default::default()
            }),
            // Workload is host network, so it's going to have the same IP as another workload
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/pod1".to_string(),
                name: "pod1".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                services: std::collections::HashMap::from([(
                    "/example.com".to_string(),
                    PortList {
                        ports: vec![Port {
                            service_port: 80,
                            target_port: 80,
                            app_protocol: 0,
                        }],
                    },
                )]),
                network_mode: NetworkMode::HostNetwork as i32,
                ..Default::default()
            }),
            XdsAddressType::Workload(XdsWorkload {
                uid: "cluster1//v1/Pod/default/pod2".to_string(),
                name: "pod2".to_string(),
                addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 2])],
                network_mode: NetworkMode::HostNetwork as i32,
                ..Default::default()
            }),
        ];
        let res = run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            xds.clone(),
            // Traffic to the service should go to the pod in the service
            Some(ExpectedRequest {
                destination: "127.0.0.2:80",
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
            }),
        )
        .await
        .expect("must resolve");
        // Ensure it actually went to pod1, not the other pod with the same IP
        assert_eq!(
            res.actual_destination_workload.expect("found a dest").name,
            "pod1"
        );

        // Traffic to the node directly. We should forward the request, but as passthrough, rather than
        // associating it with a random pod.
        let res = run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.2:80",
            xds.clone(),
            // Traffic to the service should go to the pod in the service
            Some(ExpectedRequest {
                destination: "127.0.0.2:80",
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
            }),
        )
        .await
        .expect("must resolve");
        // Ensure it actually went to pod1, not the other pod with the same IP
        assert_eq!(res.actual_destination_workload, None);
    }

    #[tokio::test]
    async fn multiple_address_workload() {
        let workload = XdsAddressType::Workload(XdsWorkload {
            uid: "cluster1//v1/Pod/ns/test-tcp".to_string(),
            name: "test-tcp".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![
                Bytes::copy_from_slice(&[127, 0, 0, 2]),
                Bytes::copy_from_slice("ff06::c3".parse::<Ipv6Addr>().unwrap().octets().as_slice()),
            ],
            tunnel_protocol: XdsProtocol::None as i32,
            node: "remote-node".to_string(),
            ..Default::default()
        });
        // v4 goes go v4
        run_select_next_hop(
            "127.0.0.1",
            "127.0.0.2:80",
            workload.clone(),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "127.0.0.2:80",
            }),
        )
        .await;
        // v6 goes go v6
        run_select_next_hop(
            "127.0.0.1",
            "[ff06::c3]:80",
            workload.clone(),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "[ff06::c3]:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn service_ip_families() {
        initialize_telemetry();
        let workload = XdsAddressType::Workload(XdsWorkload {
            uid: "cluster1//v1/Pod/default/dual".to_string(),
            addresses: vec![
                Bytes::copy_from_slice(&[127, 0, 0, 2]),
                Bytes::copy_from_slice("ff06::c3".parse::<Ipv6Addr>().unwrap().octets().as_slice()),
            ],
            tunnel_protocol: 1,
            services: std::collections::HashMap::from([(
                "/example.com".to_string(),
                PortList { ports: vec![] },
            )]),
            ..Default::default()
        });
        let svc = |f: IpFamilies| {
            let mut s = XdsService {
                hostname: "example.com".to_string(),
                addresses: vec![
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![127, 0, 0, 3],
                        length: None,
                    },
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: "::3".parse::<Ipv6Addr>().unwrap().octets().into(),
                        length: None,
                    },
                ],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 80,
                    app_protocol: 0,
                }],
                ..Default::default()
            };
            s.set_ip_families(f);
            XdsAddressType::Service(s)
        };
        // V6 only should always use V6 IP
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![svc(IpFamilies::Ipv6Only), workload.clone()],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "[ff06::c3]:80",
                destination: "[ff06::c3]:15008",
            }),
        )
        .await;
        // V4 only should always use V4 IP
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![svc(IpFamilies::Ipv4Only), workload.clone()],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:80",
                destination: "127.0.0.2:15008",
            }),
        )
        .await;
        // Dual stack should always prefer the original family (here ipv4)
        run_select_next_hop_multi(
            "127.0.0.1",
            "127.0.0.3:80",
            vec![svc(IpFamilies::Dual), workload.clone()],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "127.0.0.2:80",
                destination: "127.0.0.2:15008",
            }),
        )
        .await;
        // Dual stack should always prefer the original family (here ipv6)
        run_select_next_hop_multi(
            "::1",
            "[::3]:80",
            vec![svc(IpFamilies::Dual), workload.clone()],
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                hbone_destination: "[ff06::c3]:80",
                destination: "[ff06::c3]:15008",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_passthrough_svc() {
        run_select_next_hop(
            "127.0.0.1",
            "1.2.3.4:80",
            XdsAddressType::Service(XdsService {
                hostname: "example.com".to_string(),
                waypoint: None,
                load_balancing: Some(LoadBalancing {
                    mode: xds::istio::workload::load_balancing::Mode::Passthrough.into(),
                    ..Default::default()
                }),
                addresses: vec![
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![1, 2, 3, 4],
                        length: None,
                    },
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![1, 5, 6, 7],
                        length: None,
                    },
                ],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 80,
                    app_protocol: 0,
                }],
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::TCP,
                hbone_destination: "",
                destination: "1.2.3.4:80",
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn select_next_hop_passthrough_svc_with_waypoint() {
        run_select_next_hop(
            "127.0.0.1",
            "1.2.3.4:80",
            XdsAddressType::Service(XdsService {
                hostname: "example.com".to_string(),
                waypoint: Some(xds::istio::workload::GatewayAddress {
                    destination: Some(xds::istio::workload::gateway_address::Destination::Address(
                        XdsNetworkAddress {
                            network: "".to_string(),
                            address: [127, 0, 0, 10].to_vec(),
                            length: None,
                        },
                    )),
                    hbone_mtls_port: 15008,
                }),
                load_balancing: Some(LoadBalancing {
                    mode: xds::istio::workload::load_balancing::Mode::Passthrough.into(),
                    ..Default::default()
                }),
                addresses: vec![
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![1, 2, 3, 4],
                        length: None,
                    },
                    XdsNetworkAddress {
                        network: "".to_string(),
                        address: vec![1, 5, 6, 7],
                        length: None,
                    },
                ],
                ports: vec![Port {
                    service_port: 80,
                    target_port: 80,
                    app_protocol: 0,
                }],
                ..Default::default()
            }),
            Some(ExpectedRequest {
                protocol: OutboundProtocol::HBONE,
                destination: "127.0.0.10:15008",
                hbone_destination: "1.2.3.4:80",
            }),
        )
        .await;
    }

    #[test]
    fn build_forwarded() {
        assert_eq!(
            super::build_forwarded("127.0.0.1:80".parse().unwrap(), &None),
            r#"for="127.0.0.1:80""#,
        );
        assert_eq!(
            super::build_forwarded("[::1]:80".parse().unwrap(), &None),
            r#"for="[::1]:80""#,
        );
        assert_eq!(
            super::build_forwarded(
                "127.0.0.1:80".parse().unwrap(),
                &Some(ServiceDescription {
                    hostname: "example.com".into(),
                    name: Default::default(),
                    namespace: Default::default(),
                }),
            ),
            r#"for="127.0.0.1:80";host=example.com"#,
        );
    }

    #[tokio::test]
    async fn test_x_forwarded_network_header() {
        initialize_telemetry();

        // Create a test config with a specific network
        let cfg = Arc::new(Config {
            network: "test-network".into(),
            local_node: Some("local-node".to_string()),
            ..crate::config::parse_config().unwrap()
        });

        // Create a source workload and add it to state
        let source = XdsWorkload {
            uid: "cluster1//v1/Pod/ns/source-workload".to_string(),
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 1])],
            node: "local-node".to_string(),
            ..Default::default()
        };

        let state = new_proxy_state(&[source], &[], &[]);
        let sock_fact = Arc::new(crate::proxy::DefaultSocketFactory::default());

        let wi = WorkloadInfo {
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            service_account: "default".to_string(),
        };
        let local_workload_information = Arc::new(LocalWorkloadInformation::new(
            Arc::new(wi.clone()),
            state.clone(),
            identity::mock::new_secret_manager(Duration::from_secs(10)),
        ));

        let outbound = OutboundConnection {
            pi: Arc::new(ProxyInputs {
                state: state.clone(),
                cfg: cfg.clone(),
                metrics: test_proxy_metrics(),
                socket_factory: sock_fact.clone(),
                local_workload_information: local_workload_information.clone(),
                connection_manager: ConnectionManager::default(),
                resolver: None,
                disable_inbound_freebind: false,
                crl_manager: None,
            }),
            id: TraceParent::new(),
            pool: WorkloadHBONEPool::new(
                cfg.clone(),
                sock_fact,
                local_workload_information.clone(),
                None,
                test_proxy_metrics(),
            ),
            hbone_port: cfg.inbound_addr.port(),
        };

        // Get the source workload from state
        let source_workload = outbound
            .pi
            .local_workload_information
            .get_workload()
            .await
            .unwrap();

        // Create a minimal test request with required fields
        let req = Request {
            protocol: OutboundProtocol::HBONE,
            source: source_workload,
            hbone_target_destination: Some(HboneAddress::SocketAddr(
                "10.0.0.1:8080".parse().unwrap(),
            )),
            actual_destination_workload: None,
            intended_destination_service: None,
            actual_destination: "10.0.0.1:8080".parse().unwrap(),
            upstream_sans: vec![],
            final_sans: vec![],
        };

        let remote_addr = "127.0.0.1:12345".parse().unwrap();

        // Test the single HBONE case - header should NOT be added when origin_network is None
        let http_request_no_header = outbound.create_hbone_request(remote_addr, &req, None);
        assert!(
            http_request_no_header
                .headers()
                .get(X_FORWARDED_NETWORK_HEADER)
                .is_none(),
            "x-istio-origin-network header should not be present when origin_network is None (single HBONE)"
        );

        // Test the double HBONE inner request case - header should be added when network is specified
        let network = crate::strng::Strng::from("test-network");
        let http_request_with_header =
            outbound.create_hbone_request(remote_addr, &req, Some(&network));
        assert_eq!(
            http_request_with_header
                .headers()
                .get(X_FORWARDED_NETWORK_HEADER)
                .unwrap(),
            "test-network",
            "x-istio-origin-network header should contain the network name for double HBONE inner request"
        );
    }

    async fn test_outbound_connection(
        workloads: Vec<XdsWorkload>,
        services: Vec<XdsService>,
    ) -> OutboundConnection {
        test_outbound_connection_with_metrics(workloads, services, test_proxy_metrics()).await
    }

    async fn test_outbound_connection_with_metrics(
        workloads: Vec<XdsWorkload>,
        services: Vec<XdsService>,
        metrics: Arc<crate::proxy::Metrics>,
    ) -> OutboundConnection {
        let cfg = Arc::new(Config {
            local_node: Some("local-node".to_string()),
            ..crate::config::parse_config().unwrap()
        });
        let source = XdsWorkload {
            uid: "cluster1//v1/Pod/ns/source-workload".to_string(),
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, 1])],
            node: "local-node".to_string(),
            ..Default::default()
        };
        let mut all_workloads = vec![source];
        all_workloads.extend(workloads);
        let state = new_proxy_state(&all_workloads, &services, &[]);

        let sock_fact = Arc::new(crate::proxy::DefaultSocketFactory::default());
        let wi = WorkloadInfo {
            name: "source-workload".to_string(),
            namespace: "ns".to_string(),
            service_account: "default".to_string(),
        };
        let local_workload_information = Arc::new(LocalWorkloadInformation::new(
            Arc::new(wi),
            state.clone(),
            identity::mock::new_secret_manager(Duration::from_secs(10)),
        ));
        OutboundConnection {
            pi: Arc::new(ProxyInputs {
                state,
                cfg: cfg.clone(),
                metrics,
                socket_factory: sock_fact.clone(),
                local_workload_information: local_workload_information.clone(),
                connection_manager: ConnectionManager::default(),
                resolver: None,
                disable_inbound_freebind: false,
                crl_manager: None,
            }),
            id: TraceParent::new(),
            pool: WorkloadHBONEPool::new(
                cfg.clone(),
                sock_fact,
                local_workload_information,
                None,
                test_proxy_metrics(),
            ),
            hbone_port: cfg.inbound_addr.port(),
        }
    }

    fn example_service() -> XdsService {
        XdsService {
            hostname: "example.com".to_string(),
            addresses: vec![XdsNetworkAddress {
                network: "".to_string(),
                address: vec![127, 0, 0, 3],
                length: None,
            }],
            ports: vec![Port {
                service_port: 80,
                target_port: 8080,
                app_protocol: 0,
            }],
            ..Default::default()
        }
    }

    fn dest_workload(last_octet: u8, name: &str) -> XdsWorkload {
        XdsWorkload {
            uid: format!("cluster1//v1/Pod/ns/{name}"),
            name: name.to_string(),
            namespace: "ns".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, last_octet])],
            ..Default::default()
        }
    }

    #[test]
    fn outbound_connect_defaults() {
        let cfg = crate::config::parse_config().unwrap();
        assert_eq!(cfg.outbound_connect_max_retries, 0);
        assert_eq!(cfg.outbound_connect_base_backoff, Duration::from_millis(10));
        assert_eq!(cfg.outbound_connect_max_backoff, Duration::from_millis(500));
    }

    fn started_ago(spent: Duration) -> Instant {
        Instant::now() - spent
    }

    #[test]
    fn is_retriable_error_classification() {
        let retriable = OutboundConnection::is_retriable_connection_error;
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();

        assert!(!retriable(&Error::NoHealthyUpstream(addr)));
        assert!(!retriable(&Error::NoValidDestination(Box::new(
            crate::test_helpers::test_default_workload()
        ))));
        assert!(!retriable(&Error::NoService(addr)));

        assert!(retriable(&Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        ))));
        assert!(retriable(&Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        ))));

        for stage in [
            HBONEHandshakeStage::Tls,
            HBONEHandshakeStage::Http2,
            HBONEHandshakeStage::Connect,
            HBONEHandshakeStage::InnerTls,
            HBONEHandshakeStage::InnerHttp2,
            HBONEHandshakeStage::InnerConnect,
            HBONEHandshakeStage::PoolWait,
        ] {
            assert!(retriable(&Error::HandshakeTimeout(stage)), "{stage}");
        }
        assert!(retriable(&Error::MaybeHBONENetworkPolicyError(
            std::io::Error::from(std::io::ErrorKind::TimedOut)
        )));

        assert!(!retriable(&Error::HttpStatus(
            http::StatusCode::UNAUTHORIZED
        )));
        assert!(retriable(&Error::HttpStatus(
            http::StatusCode::SERVICE_UNAVAILABLE
        )));
        assert!(retriable(&Error::HttpStatus(
            http::StatusCode::INTERNAL_SERVER_ERROR
        )));
        assert!(retriable(&Error::HttpStatus(http::StatusCode::BAD_GATEWAY)));
        assert!(retriable(&Error::HttpStatus(
            http::StatusCode::GATEWAY_TIMEOUT
        )));
        assert!(retriable(&Error::DrainingHttpStatus(
            http::StatusCode::SERVICE_UNAVAILABLE
        )));

        assert!(
            Error::DrainingHttpStatus(http::StatusCode::SERVICE_UNAVAILABLE).is_draining_refusal()
        );
        assert!(!Error::DrainingHttpStatus(http::StatusCode::UNAUTHORIZED).is_draining_refusal());
        assert_eq!(
            super::drain_retry_reason(
                true,
                &Error::DrainingHttpStatus(http::StatusCode::SERVICE_UNAVAILABLE)
            ),
            Some(metrics::DrainRetryReason::draining_response)
        );
        assert_eq!(
            super::drain_retry_reason(
                false,
                &Error::DrainingHttpStatus(http::StatusCode::SERVICE_UNAVAILABLE)
            ),
            None
        );
        assert_eq!(
            super::drain_retry_reason(
                true,
                &Error::DrainingHttpStatus(http::StatusCode::UNAUTHORIZED)
            ),
            None
        );
        assert_eq!(
            super::drain_retry_reason(
                true,
                &Error::HttpStatus(http::StatusCode::SERVICE_UNAVAILABLE)
            ),
            None
        );
        assert!(!Error::HttpStatus(http::StatusCode::SERVICE_UNAVAILABLE).is_draining_refusal());
        assert!(!retriable(&Error::Teardown(
            crate::proxy::h2::Teardown::CertificateRevoked
        )));

        assert!(!retriable(&Error::SelfCall));
        assert!(!retriable(&Error::NoWorkloadEndpoints(
            "example.com".to_string()
        )));
        assert!(!retriable(&Error::NoResolvedAddresses(
            "example.com".to_string()
        )));
        assert!(!retriable(&Error::UnknownWaypoint(
            "example.com".to_string()
        )));
    }

    fn listed_outbound(cm: &ConnectionManager) -> usize {
        let dump = serde_json::to_value(cm).expect("connection manager serializes");
        dump["outbound"]
            .as_array()
            .expect("dump has an outbound array")
            .len()
    }

    #[tokio::test]
    async fn an_open_connection_stays_listed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        initialize_telemetry();
        let upstream = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let dest = upstream.local_addr().unwrap();
        let mut oc =
            test_outbound_connection(vec![dest_workload(2, "dest-workload")], vec![]).await;
        let cm = oc.pi.connection_manager.clone();

        let downstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tokio::net::TcpStream::connect(downstream.local_addr().unwrap())
            .await
            .unwrap();
        let (source_stream, source_addr) = downstream.accept().await.unwrap();

        assert_eq!(listed_outbound(&cm), 0, "nothing is open yet");

        let proxy = tokio::spawn(async move {
            oc.proxy_to(source_stream, source_addr, dest).await;
        });

        // Round-trip data to ensure proxy_to has entered the splice before checking the listing.
        let (mut upstream_side, _) = upstream.accept().await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        upstream_side.read_exact(&mut buf).await.unwrap();

        assert_eq!(listed_outbound(&cm), 1, "an open connection must be listed");

        drop(client);
        drop(upstream_side);
        tokio::time::timeout(Duration::from_secs(5), proxy)
            .await
            .expect("the splice ends once both ends close")
            .unwrap();
        assert_eq!(
            listed_outbound(&cm),
            0,
            "a closed connection must be unlisted"
        );
    }

    #[tokio::test]
    async fn review_2142_retries_hbone_503_before_success() {
        use futures_util::StreamExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut dest = dest_workload(2, "dest-workload");
        dest.tunnel_protocol = XdsProtocol::Hbone as i32;
        initialize_telemetry();
        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(sub_registry(&mut registry)));
        let mut oc = test_outbound_connection_with_metrics(vec![dest], vec![], metrics).await;
        oc.hbone_port = addr.port();
        let id = Identity::Spiffe {
            trust_domain: "cluster.local".into(),
            namespace: "ns".into(),
            service_account: "default".into(),
        };
        let certs = crate::tls::mock::generate_test_certs(
            &id.into(),
            Duration::ZERO,
            Duration::from_secs(100),
        );
        let acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let mut tls_stream = crate::hyper_util::tls_server(acceptor, listener);
        let calls = Arc::new(AtomicUsize::new(0));
        let server_calls = calls.clone();
        tokio::spawn(async move {
            while let Some(stream) = tls_stream.next().await {
                let calls = server_calls.clone();
                tokio::spawn(crate::hyper_util::http2_server().serve_connection(
                    hyper_util::rt::TokioIo::new(stream),
                    hyper::service::service_fn(
                        move |_req: hyper::Request<hyper::body::Incoming>| {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(if n == 0 { 503 } else { 200 })
                                        .body(http_body_util::Empty::<Bytes>::new())
                                        .unwrap(),
                                )
                            }
                        },
                    ),
                ));
            }
        });
        let result = oc
            .connect_with_retries(
                "127.0.0.1:1234".parse().unwrap(),
                "127.0.0.2:8080".parse().unwrap(),
                2,
                Instant::now(),
            )
            .await;
        assert!(
            result.is_some(),
            "transient HBONE 503 ended the connection after {} CONNECT request(s)",
            calls.load(Ordering::SeqCst)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let (_connected, _derived, builder, _guard) = result.unwrap();
        builder.build().record(Ok::<(), Error>(()));
        let metrics = ParsedMetrics::from_registry(&registry);
        let total = |name: &str| metrics.query_sum(name, &Default::default());
        assert_eq!(total("istio_tcp_connections_opened_total"), 1);
        assert_eq!(total("istio_tcp_connections_closed_total"), 1);
        assert_eq!(total("istio_tcp_connections_failed_total"), 0);
        assert_eq!(total("istio_tcp_connection_retries_total"), 1);
    }

    /// An HBONE server that answers every CONNECT with 200 and sends each open connection a
    /// graceful GOAWAY once `goaway` is set. Returns its accepted and closed connection counts.
    fn spawn_goaway_hbone_server(
        listener: tokio::net::TcpListener,
        goaway: tokio::sync::watch::Receiver<bool>,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use futures_util::StreamExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let id = Identity::Spiffe {
            trust_domain: "cluster.local".into(),
            namespace: "ns".into(),
            service_account: "default".into(),
        };
        let certs = crate::tls::mock::generate_test_certs(
            &id.into(),
            Duration::ZERO,
            Duration::from_secs(100),
        );
        let acceptor = crate::tls::mock::MockServerCertProvider::new(certs);
        let mut tls_stream = crate::hyper_util::tls_server(acceptor, listener);
        let (opened, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (server_opened, server_closed) = (opened.clone(), closed.clone());
        tokio::spawn(async move {
            while let Some(stream) = tls_stream.next().await {
                server_opened.fetch_add(1, Ordering::SeqCst);
                let closed = server_closed.clone();
                let mut goaway = goaway.clone();
                tokio::spawn(async move {
                    let conn = crate::hyper_util::http2_server().serve_connection(
                        hyper_util::rt::TokioIo::new(stream),
                        hyper::service::service_fn(
                            |_req: hyper::Request<hyper::body::Incoming>| async {
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Empty::<Bytes>::new(),
                                ))
                            },
                        ),
                    );
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = async { goaway.wait_for(|goaway| *goaway).await.is_ok() } => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        (opened, closed)
    }

    // A peer ztunnel restart sends every pooled connection to it a GOAWAY. With two endpoints on
    // that node and no configured retries, the drain retry fails over from the first to the
    // second, whose pooled connection also has a GOAWAY; that checkout must reconnect rather than
    // fail the connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn second_pooled_goaway_reconnects_after_the_drain_retry() {
        use std::sync::atomic::Ordering;
        initialize_telemetry();
        let listener_a = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let port = listener_a.local_addr().unwrap().port();
        let listener_b = tokio::net::TcpListener::bind(("127.0.0.4", port))
            .await
            .unwrap();
        let (goaway_tx, goaway_rx) = tokio::sync::watch::channel(false);
        let (opened_a, closed_a) = spawn_goaway_hbone_server(listener_a, goaway_rx.clone());
        let (opened_b, closed_b) = spawn_goaway_hbone_server(listener_b, goaway_rx);

        let backend = |last_octet, name| {
            let mut wl = dest_workload(last_octet, name);
            wl.tunnel_protocol = XdsProtocol::Hbone as i32;
            wl.services = HashMap::from([(
                "/example.com".to_string(),
                PortList {
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                },
            )]);
            wl
        };
        let metrics = test_proxy_metrics();
        let mut oc = test_outbound_connection_with_metrics(
            vec![backend(2, "backend-a"), backend(4, "backend-b")],
            vec![example_service()],
            metrics.clone(),
        )
        .await;
        oc.hbone_port = port;
        let src: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        // Pool one connection to each endpoint.
        for pod in ["127.0.0.2:8080", "127.0.0.4:8080"] {
            let (connected, _, _builder, _guard) = oc
                .connect_with_retries(src, pod.parse().unwrap(), 0, Instant::now())
                .await
                .expect("priming connect should succeed");
            drop(connected);
        }
        let opened = || opened_a.load(Ordering::SeqCst) + opened_b.load(Ordering::SeqCst);
        assert_eq!(opened(), 2);

        goaway_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while closed_a.load(Ordering::SeqCst) + closed_b.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("both servers should close their connections after the GOAWAY");
        // Give the client connection drivers time to read the GOAWAY before the EOF.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let result = oc
            .connect_with_retries(src, "127.0.0.3:80".parse().unwrap(), 0, Instant::now())
            .await;
        assert!(
            result.is_some(),
            "a second pooled GOAWAY after the drain retry failed the connection"
        );
        assert_eq!(opened(), 3, "exactly one reconnect after the drain retry");
        assert_eq!(
            metrics
                .drain_retries
                .get_or_create(&metrics::DrainRetryLabels {
                    reason: metrics::DrainRetryReason::goaway,
                })
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn review_2142_records_final_failure_when_endpoint_removed_during_retry() {
        initialize_telemetry();
        let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut dest = dest_workload(2, "dest-workload");
        dest.services = HashMap::from([(
            "/example.com".to_string(),
            PortList {
                ports: vec![Port {
                    service_port: 80,
                    target_port: port.into(),
                    app_protocol: 0,
                }],
            },
        )]);
        let uid = crate::strng::new(&dest.uid);
        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(sub_registry(&mut registry)));
        let mut oc = test_outbound_connection_with_metrics(vec![], vec![], metrics.clone()).await;
        // Retain the backing state so this test can simulate an xDS removal during backoff.
        let state = Arc::new(std::sync::RwLock::new(crate::state::ProxyState::new(None)));
        let updater = crate::xds::ProxyStateUpdateMutator::new_no_fetch();
        {
            let mut state = state.write().unwrap();
            updater.insert_workload(&mut state, dest).unwrap();
            updater
                .insert_service(&mut state, example_service())
                .unwrap();
        }
        let pi = Arc::make_mut(&mut oc.pi);
        pi.state = crate::state::DemandProxyState::new(
            state.clone(),
            None,
            pi.cfg.dns_resolver_cfg.clone(),
            pi.cfg.dns_resolver_opts.clone(),
            metrics,
        );
        let cfg = Arc::make_mut(&mut pi.cfg);
        cfg.outbound_connect_base_backoff = Duration::from_millis(500);
        cfg.outbound_connect_max_backoff = Duration::from_millis(500);
        let proxy = tokio::spawn(async move {
            oc.connect_with_retries(
                "127.0.0.1:1234".parse().unwrap(),
                "127.0.0.3:80".parse().unwrap(),
                2,
                Instant::now(),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let metrics = ParsedMetrics::from_registry(&registry);
                if metrics.query_sum("istio_tcp_connection_retries_total", &Default::default()) == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("first connect must fail and enter backoff");
        updater.remove(&mut state.write().unwrap(), &uid);
        assert!(proxy.await.unwrap().is_none());
        crate::telemetry::testing::assert_contains(HashMap::from([
            ("error", "no healthy upstream: 127.0.0.3:80"),
            ("message", "connection complete"),
        ]));
        let metrics = ParsedMetrics::from_registry(&registry);
        let total = |name: &str| metrics.query_sum(name, &Default::default());
        assert_eq!(total("istio_tcp_connection_retries_total"), 1);
        assert_eq!(
            [
                total("istio_tcp_connections_opened_total"),
                total("istio_tcp_connections_closed_total"),
                total("istio_tcp_connections_failed_total")
            ],
            [1, 1, 1],
            "the failed downstream connection must still have one final result",
        );
    }

    #[tokio::test]
    async fn connect_with_retries_succeeds_without_backoff() {
        initialize_telemetry();
        let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let dest = listener.local_addr().unwrap();

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(sub_registry(&mut registry)));
        let mut oc = test_outbound_connection_with_metrics(
            vec![dest_workload(2, "dest-workload")],
            vec![],
            metrics,
        )
        .await;

        let start = Instant::now();
        let (connected, derived_workload, _builder, _conn_guard) = oc
            .connect_with_retries("127.0.0.1:1234".parse().unwrap(), dest, 2, start)
            .await
            .expect("connect to a live listener should succeed");

        let ConnectedUpstream::Tcp(stream) = connected else {
            panic!("expected a TCP upstream");
        };
        assert_eq!(stream.peer_addr().unwrap(), dest);
        assert!(derived_workload.is_none());
        assert!(
            start.elapsed() < oc.pi.cfg.outbound_connect_base_backoff,
            "a first-try success must not sleep"
        );
        let metrics = ParsedMetrics::from_registry(&registry);
        assert_eq!(
            metrics.query_sum("istio_tcp_connection_retries_total", &Default::default()),
            0
        );
    }

    #[tokio::test]
    async fn connect_with_retries_retries_a_refused_connect() {
        initialize_telemetry();
        // Bind to grab a free port, then drop the listener so the connect is refused.
        let dest = {
            let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
            listener.local_addr().unwrap()
        };

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(sub_registry(&mut registry)));
        let mut oc = test_outbound_connection_with_metrics(
            vec![dest_workload(2, "dest-workload")],
            vec![],
            metrics,
        )
        .await;

        let start = Instant::now();
        let res = oc
            .connect_with_retries("127.0.0.1:1234".parse().unwrap(), dest, 2, start)
            .await;

        assert!(
            res.is_none(),
            "a refused connect must not yield an upstream"
        );
        let base = oc.pi.cfg.outbound_connect_base_backoff;
        let backoffs = base + (base * 2).min(oc.pi.cfg.outbound_connect_max_backoff);
        assert!(
            start.elapsed() >= backoffs,
            "a refused connect is retriable, so both backoffs must have been paid"
        );

        let metrics = ParsedMetrics::from_registry(&registry);
        let total = |name: &str| metrics.query_sum(name, &Default::default());
        assert_eq!(total("istio_tcp_connections_opened_total"), 1);
        assert_eq!(total("istio_tcp_connections_closed_total"), 1);
        assert_eq!(total("istio_tcp_connections_failed_total"), 1);
        let flags = HashMap::from([("response_flags".to_string(), "CONNECT".to_string())]);
        assert_eq!(
            metrics.query_sum("istio_tcp_connection_retries_total", &flags),
            2
        );
        let dest = dest.to_string();
        crate::telemetry::testing::assert_contains(HashMap::from([
            ("message", "connection complete"),
            ("dst.addr", dest.as_str()),
            ("retries", "2"),
        ]));
    }

    #[tokio::test]
    async fn connect_with_retries_does_not_retry_routing_failures() {
        initialize_telemetry();
        let target: SocketAddr = "127.0.0.3:80".parse().unwrap();
        let mut oc = test_outbound_connection(vec![], vec![example_service()]).await;

        let start = Instant::now();
        let res = oc
            .connect_with_retries("127.0.0.1:1234".parse().unwrap(), target, 2, start)
            .await;

        assert!(res.is_none());
        assert!(
            start.elapsed() < oc.pi.cfg.outbound_connect_base_backoff,
            "a routing failure must not sleep for a retry"
        );
        crate::telemetry::testing::assert_contains(std::collections::HashMap::from([
            ("error", "no healthy upstream: 127.0.0.3:80"),
            ("message", "connection failed"),
        ]));
    }

    #[tokio::test]
    async fn adjust_timeout_is_bounded_without_retries() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let no_retries = OutboundConnection::adjust_timeout(deadline, 0);
        assert!(no_retries > Duration::from_secs(9) && no_retries <= Duration::from_secs(10));

        let split = OutboundConnection::adjust_timeout(deadline, 1);
        assert!(split <= Duration::from_secs(5));

        let expired = OutboundConnection::adjust_timeout(Instant::now(), 0);
        assert_eq!(expired, OutboundConnection::MIN_CONNECT_BUDGET);
    }

    #[tokio::test]
    async fn connect_with_retries_stops_at_the_deadline() {
        initialize_telemetry();
        let dest = {
            let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let mut oc =
            test_outbound_connection(vec![dest_workload(2, "dest-workload")], vec![]).await;

        let start = started_ago(crate::proxy::CONNECTION_TIMEOUT);
        let before = Instant::now();
        let res = oc
            .connect_with_retries("127.0.0.1:1234".parse().unwrap(), dest, 1000, start)
            .await;

        assert!(res.is_none());
        assert!(
            before.elapsed() < oc.pi.cfg.outbound_connect_base_backoff,
            "a connect past its deadline must not sleep for a retry"
        );
    }

    #[tokio::test]
    async fn connect_with_retries_retries_until_the_deadline() {
        initialize_telemetry();
        let dest = {
            let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let mut oc =
            test_outbound_connection(vec![dest_workload(2, "dest-workload")], vec![]).await;

        let left = Duration::from_millis(200);
        let start = started_ago(crate::proxy::CONNECTION_TIMEOUT - left);
        let before = Instant::now();
        let res = oc
            .connect_with_retries("127.0.0.1:1234".parse().unwrap(), dest, 1000, start)
            .await;

        assert!(res.is_none());
        let elapsed = before.elapsed();
        assert!(
            elapsed >= oc.pi.cfg.outbound_connect_base_backoff,
            "a refused connect with time left must be retried"
        );
        assert!(
            elapsed < left + OutboundConnection::MIN_CONNECT_BUDGET,
            "retries must stop at the deadline, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn select_next_hop_skips_deprioritized_endpoint() {
        initialize_telemetry();
        let svc_addr: SocketAddr = "127.0.0.3:80".parse().unwrap();
        let backend = |name: &str, last_octet: u8| XdsWorkload {
            uid: format!("cluster1//v1/Pod/ns/{name}"),
            name: name.to_string(),
            namespace: "ns".to_string(),
            addresses: vec![Bytes::copy_from_slice(&[127, 0, 0, last_octet])],
            services: std::collections::HashMap::from([(
                "/example.com".to_string(),
                PortList {
                    ports: vec![Port {
                        service_port: 80,
                        target_port: 8080,
                        app_protocol: 0,
                    }],
                },
            )]),
            ..Default::default()
        };
        let (backend_a, backend_b) = (backend("backend-a", 10), backend("backend-b", 11));
        let addr_a: SocketAddr = "127.0.0.10:8080".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.11:8080".parse().unwrap();

        let oc = test_outbound_connection(
            vec![backend_a.clone(), backend_b.clone()],
            vec![example_service()],
        )
        .await;
        let resolved = oc
            .resolve_target("127.0.0.1".parse().unwrap(), svc_addr)
            .await
            .unwrap();

        let build = async |deprioritized: &DeprioritizedEndpoints| {
            oc.select_next_hop(&resolved, deprioritized)
                .await
                .expect("service has healthy endpoints")
                .actual_destination
        };

        // Sample randomized selection before applying endpoint deprioritization.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            seen.insert(build(&Default::default()).await);
        }
        assert_eq!(
            seen,
            std::collections::HashSet::from_iter([addr_a, addr_b]),
            "both endpoints must be reachable without a deprioritized list"
        );

        let mut deprioritized = DeprioritizedEndpoints::default();
        deprioritized.push(backend_a.uid.as_str().into());
        for _ in 0..50 {
            assert_eq!(
                build(&deprioritized).await,
                addr_b,
                "a deprioritized endpoint must not be re-selected while another remains"
            );
        }
    }

    #[derive(PartialEq, Debug)]
    struct ExpectedRequest<'a> {
        protocol: OutboundProtocol,
        hbone_destination: &'a str,
        destination: &'a str,
    }
}
