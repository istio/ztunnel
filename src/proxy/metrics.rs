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

use std::borrow::Cow;
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, atomic};
use std::time::{Duration, Instant};

use prometheus_client::encoding::{
    EncodeLabelSet, EncodeLabelValue, LabelSetEncoder, LabelValueEncoder,
};
use prometheus_client::metrics::counter::{Atomic, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use rustls::NamedGroup;

use tracing::event;
use tracing_core::field::Value;

use crate::identity::Identity;
use crate::metrics::DefaultedUnknown;
use crate::proxy::{self, HboneAddress};

use crate::state::service::ServiceDescription;
use crate::state::workload::Workload;
use crate::strng::{RichStrng, Strng};

#[derive(Debug)]
pub struct Metrics {
    pub connection_opens: Family<CommonTrafficLabels, Counter>,
    pub connection_close: Family<CommonTrafficLabels, Counter>,
    pub connection_failures: Family<CommonTrafficLabels, Counter>,
    pub connection_retries: Family<CommonTrafficLabels, Counter>,
    pub open_sockets: Family<SocketLabels, Gauge>,
    pub received_bytes: Family<CommonTrafficLabels, Counter>,
    pub sent_bytes: Family<CommonTrafficLabels, Counter>,

    // on-demand DNS is not a part of DNS proxy, but part of ztunnel proxy itself
    pub on_demand_dns: Family<OnDemandDnsLabels, Counter>,

    pub crl_policy_rejections: Family<CrlLabels, Counter>,

    pub crl_untracked_connections: Family<CrlLabels, Counter>,

    /// Tracks idle connection series so they can be evicted. None when eviction is disabled.
    evictor: Option<crate::metrics::evict::Evictor>,
}

#[derive(Clone, Copy, Default, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum Reporter {
    #[default]
    source,
    #[allow(dead_code)]
    destination,
}

#[derive(Clone, Copy, Default, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum RequestProtocol {
    #[default]
    tcp,
    #[allow(dead_code)]
    http,
}

#[derive(Default, Copy, Clone, Debug, Hash, PartialEq, Eq)]
pub enum ResponseFlags {
    #[default]
    None,
    // connection denied due to policy
    AuthorizationPolicyDenied,
    // connection denied because we could not establish an upstream connection
    ConnectionFailure,
    // TLS handshake failure
    TlsFailure,
    // HTTP/2 handshake failure
    Http2HandshakeFailure,
    // Network policy blocking connection
    NetworkPolicyError,
    // Identity/certificate error
    IdentityError,
    // Connection terminated because a peer certificate was revoked by a CRL
    CertificateRevoked,
}

impl EncodeLabelValue for ResponseFlags {
    fn encode(&self, writer: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
        match self {
            ResponseFlags::None => writer.write_str("-"),
            ResponseFlags::AuthorizationPolicyDenied => writer.write_str("DENY"),
            ResponseFlags::ConnectionFailure => writer.write_str("CONNECT"),
            ResponseFlags::TlsFailure => writer.write_str("TLS_FAILURE"),
            ResponseFlags::Http2HandshakeFailure => writer.write_str("H2_HANDSHAKE_FAILURE"),
            ResponseFlags::NetworkPolicyError => writer.write_str("NETWORK_POLICY"),
            ResponseFlags::IdentityError => writer.write_str("IDENTITY_ERROR"),
            ResponseFlags::CertificateRevoked => writer.write_str("CERT_REVOKED"),
        }
    }
}

#[derive(Default, Copy, Clone, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum SecurityPolicy {
    #[default]
    unknown,
    mutual_tls,
}

/// The TLS key-exchange group negotiated on the HBONE mTLS connection a stream rides on.
/// Stored as the IANA code point so it is cheap to copy and hash; `None` means unknown or not mTLS.
#[derive(Default, Copy, Clone, Debug, Hash, PartialEq, Eq)]
pub struct TlsGroup(Option<u16>);

impl TlsGroup {
    /// Reads the group negotiated on a completed TLS handshake.
    pub fn from_conn(conn: &rustls::CommonState) -> Self {
        TlsGroup(
            conn.negotiated_key_exchange_group()
                .map(|g| u16::from(g.name())),
        )
    }

    /// True when no group was negotiated or recorded.
    pub fn is_unknown(&self) -> bool {
        self.0.is_none()
    }

    /// The label value, e.g. `X25519MLKEM768`; `unknown` when not known.
    fn name(&self) -> Cow<'static, str> {
        let Some(code) = self.0 else {
            return Cow::Borrowed("unknown");
        };
        Cow::Borrowed(match NamedGroup::from(code) {
            NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
            NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768",
            NamedGroup::Unknown(SECP384R1_MLKEM1024) => "SecP384r1MLKEM1024",
            NamedGroup::MLKEM768 => "MLKEM768",
            NamedGroup::MLKEM1024 => "MLKEM1024",
            NamedGroup::X25519 => "X25519",
            NamedGroup::secp256r1 => "P-256",
            NamedGroup::secp384r1 => "P-384",
            NamedGroup::secp521r1 => "P-521",
            other => return Cow::Owned(format!("{other:?}")),
        })
    }
}

/// IANA code point for SecP384r1MLKEM1024 (the pinned rustls has no `NamedGroup` variant for it).
const SECP384R1_MLKEM1024: u16 = 0x11ed;

impl std::fmt::Display for TlsGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

impl EncodeLabelValue for TlsGroup {
    fn encode(&self, writer: &mut LabelValueEncoder) -> Result<(), std::fmt::Error> {
        writer.write_str(&self.name())
    }
}

#[derive(Clone, Debug, Default)]
pub struct DerivedWorkload {
    pub workload_name: Option<Strng>,
    pub app: Option<Strng>,
    pub revision: Option<Strng>,
    pub namespace: Option<Strng>,
    pub identity: Option<Identity>,
    pub cluster_id: Option<Strng>,
    pub region: Option<Strng>,
    pub zone: Option<Strng>,
}

#[derive(Clone)]
pub struct ConnectionOpen {
    pub reporter: Reporter,
    pub source: Option<Arc<Workload>>,
    pub derived_source: Option<DerivedWorkload>,
    pub destination: Option<Arc<Workload>>,
    pub destination_service: Option<ServiceDescription>,
    pub connection_security_policy: SecurityPolicy,
}

impl CommonTrafficLabels {
    fn new() -> Self {
        Default::default()
    }

    fn with_source(mut self, w: Option<&Workload>) -> Self {
        let Some(w) = w else { return self };
        self.source_workload = w.workload_name.clone().into();
        self.source_canonical_service = w.canonical_name.clone().into();
        self.source_canonical_revision = w.canonical_revision.clone().into();
        self.source_workload_namespace = w.namespace.clone().into();
        // We explicitly do not set source_principal here. This is set only with with_derived_source
        // based on the real mTLS identity.
        self.source_app = w.canonical_name.clone().into();
        self.source_version = w.canonical_revision.clone().into();
        self.source_cluster = w.cluster_id.to_string().into();

        let mut local = self.locality.0.unwrap_or_default();
        local.source_region = w.locality.region.clone().into();
        local.source_zone = w.locality.zone.clone().into();
        self.locality = OptionallyEncode(Some(local));

        self
    }

    fn with_derived_source(mut self, w: Option<&DerivedWorkload>) -> Self {
        let Some(w) = w else { return self };
        self.source_workload = w.workload_name.clone().into();
        self.source_canonical_service = w.app.clone().into();
        self.source_canonical_revision = w.revision.clone().into();
        self.source_workload_namespace = w.namespace.clone().into();
        self.source_app = w.workload_name.clone().into();
        self.source_version = w.revision.clone().into();
        self.source_cluster = w.cluster_id.clone().into();
        // This is the identity from the TLS handshake; this is the most trustworthy source so use it
        self.source_principal = w.identity.clone().into();

        let mut local = self.locality.0.unwrap_or_default();
        local.source_region = w.region.clone().into();
        local.source_zone = w.zone.clone().into();
        self.locality = OptionallyEncode(Some(local));

        self
    }

    fn with_destination(mut self, w: Option<&Workload>) -> Self {
        let Some(w) = w else { return self };
        self.destination_workload = w.workload_name.clone().into();
        self.destination_canonical_service = w.canonical_name.clone().into();
        self.destination_canonical_revision = w.canonical_revision.clone().into();
        self.destination_workload_namespace = w.namespace.clone().into();
        self.destination_principal = w.identity().into();
        self.destination_app = w.canonical_name.clone().into();
        self.destination_version = w.canonical_revision.clone().into();
        self.destination_cluster = w.cluster_id.to_string().into();

        let mut local = self.locality.0.unwrap_or_default();
        local.destination_region = w.locality.region.clone().into();
        local.destination_zone = w.locality.zone.clone().into();
        self.locality = OptionallyEncode(Some(local));

        self
    }

    fn with_destination_service(mut self, w: Option<&ServiceDescription>) -> Self {
        let Some(w) = w else { return self };
        self.destination_service = w.hostname.clone().into();
        self.destination_service_name = w.name.clone().into();
        self.destination_service_namespace = w.namespace.clone().into();
        self
    }

    fn with_derived_destination(mut self, w: Option<&DerivedWorkload>) -> Self {
        let Some(w) = w else { return self };
        self.destination_workload = w.workload_name.clone().into();
        self.destination_canonical_service = w.app.clone().into();
        self.destination_canonical_revision = w.revision.clone().into();
        self.destination_workload_namespace = w.namespace.clone().into();
        self.destination_app = w.workload_name.clone().into();
        self.destination_version = w.revision.clone().into();
        self.destination_cluster = w.cluster_id.clone().into();
        // This is the identity from the TLS handshake; this is the most trustworthy source so use it
        self.destination_principal = w.identity.clone().into();

        let mut local = self.locality.0.unwrap_or_default();
        local.destination_region = w.region.clone().into();
        local.destination_zone = w.zone.clone().into();
        self.locality = OptionallyEncode(Some(local));

        self
    }
}

impl From<ConnectionOpen> for CommonTrafficLabels {
    fn from(c: ConnectionOpen) -> Self {
        CommonTrafficLabels {
            reporter: c.reporter,
            request_protocol: RequestProtocol::tcp,
            response_flags: ResponseFlags::None,
            connection_security_policy: c.connection_security_policy,
            ..CommonTrafficLabels::new()
                // Intentionally before with_source; source is more reliable
                .with_derived_source(c.derived_source.as_ref())
                .with_source(c.source.as_deref())
                .with_destination(c.destination.as_deref())
                .with_destination_service(c.destination_service.as_ref())
        }
    }
}

/// Minimal labels for socket metrics (without direction)
#[derive(Clone, Hash, Default, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct SocketLabels {
    pub reporter: Reporter,
}

#[derive(Clone, Copy, Hash, Default, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct CrlLabels {
    pub reporter: Reporter,
}

#[derive(Clone, Hash, Default, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct CommonTrafficLabels {
    reporter: Reporter,

    source_workload: DefaultedUnknown<RichStrng>,
    source_canonical_service: DefaultedUnknown<RichStrng>,
    source_canonical_revision: DefaultedUnknown<RichStrng>,
    source_workload_namespace: DefaultedUnknown<RichStrng>,
    source_principal: DefaultedUnknown<Identity>,
    source_app: DefaultedUnknown<RichStrng>,
    source_version: DefaultedUnknown<RichStrng>,
    source_cluster: DefaultedUnknown<RichStrng>,

    destination_service: DefaultedUnknown<RichStrng>,
    destination_service_namespace: DefaultedUnknown<RichStrng>,
    destination_service_name: DefaultedUnknown<RichStrng>,

    destination_workload: DefaultedUnknown<RichStrng>,
    destination_canonical_service: DefaultedUnknown<RichStrng>,
    destination_canonical_revision: DefaultedUnknown<RichStrng>,
    destination_workload_namespace: DefaultedUnknown<RichStrng>,
    destination_principal: DefaultedUnknown<Identity>,
    destination_app: DefaultedUnknown<RichStrng>,
    destination_version: DefaultedUnknown<RichStrng>,
    destination_cluster: DefaultedUnknown<RichStrng>,

    pub(crate) request_protocol: RequestProtocol,
    response_flags: ResponseFlags,
    connection_security_policy: SecurityPolicy,
    connection_tls_group: TlsGroup,
    // double hbone only
    connection_outer_tls_group: TlsGroup,

    #[prometheus(flatten)]
    locality: OptionallyEncode<LocalityLabels>,
}

/// OptionallyEncode is a wrapper that will optionally encode the entire label set.
/// This differs from something like DefaultedUnknown which handles only the value - this makes the
/// entire label not show up.
#[derive(Clone, Hash, Default, Debug, PartialEq, Eq)]
struct OptionallyEncode<T>(Option<T>);
impl<T: EncodeLabelSet> EncodeLabelSet for OptionallyEncode<T> {
    fn encode(&self, encoder: &mut LabelSetEncoder) -> Result<(), std::fmt::Error> {
        match &self.0 {
            None => Ok(()),
            Some(ll) => ll.encode(encoder),
        }
    }
}
#[derive(Clone, Hash, Default, Debug, PartialEq, Eq, EncodeLabelSet)]
struct LocalityLabels {
    source_region: DefaultedUnknown<RichStrng>,
    source_zone: DefaultedUnknown<RichStrng>,
    destination_region: DefaultedUnknown<RichStrng>,
    destination_zone: DefaultedUnknown<RichStrng>,
}

#[derive(Clone, Hash, Default, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct OnDemandDnsLabels {
    // on-demand DNS client information is just nice-to-have
    source_workload: DefaultedUnknown<RichStrng>,
    source_canonical_service: DefaultedUnknown<RichStrng>,
    source_canonical_revision: DefaultedUnknown<RichStrng>,
    source_workload_namespace: DefaultedUnknown<RichStrng>,
    source_principal: DefaultedUnknown<Identity>,
    source_app: DefaultedUnknown<RichStrng>,
    source_version: DefaultedUnknown<RichStrng>,
    source_cluster: DefaultedUnknown<RichStrng>,

    // on-demand DNS is resolved per hostname, so this is the most interesting part
    hostname: DefaultedUnknown<RichStrng>,
}

impl OnDemandDnsLabels {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn with_source(mut self, w: &Workload) -> Self {
        self.source_workload = w.workload_name.clone().into();
        self.source_canonical_service = w.canonical_name.clone().into();
        self.source_canonical_revision = w.canonical_revision.clone().into();
        self.source_workload_namespace = w.namespace.clone().into();
        self.source_principal = w.identity().into();
        self.source_app = w.canonical_name.clone().into();
        self.source_version = w.canonical_revision.clone().into();
        self.source_cluster = w.cluster_id.to_string().into();
        self
    }

    pub fn with_destination(mut self, w: &Workload) -> Self {
        self.hostname = w.hostname.clone().into();
        self
    }
}

impl crate::metrics::evict::Evictable for Metrics {
    fn evict_idle(&self, ttl: Duration) -> Option<usize> {
        Metrics::evict_idle(self, ttl)
    }
}

impl Metrics {
    /// Creates metrics with eviction of idle connection series disabled.
    pub fn new(registry: &mut Registry) -> Self {
        Self::with_eviction_ttl(registry, Duration::ZERO)
    }

    /// Creates metrics that evict a connection series once it has been idle for `ttl`.
    /// A zero `ttl` disables eviction.
    pub fn with_eviction_ttl(registry: &mut Registry, ttl: Duration) -> Self {
        let connection_opens = Family::default();
        registry.register(
            "tcp_connections_opened",
            "The total number of TCP connections opened",
            connection_opens.clone(),
        );
        let connection_close = Family::default();
        registry.register(
            "tcp_connections_closed",
            "The total number of TCP connections closed",
            connection_close.clone(),
        );

        let received_bytes = Family::default();
        registry.register(
            "tcp_received_bytes",
            "The size of total bytes received during request in case of a TCP connection",
            received_bytes.clone(),
        );
        let sent_bytes = Family::default();
        registry.register(
            "tcp_sent_bytes",
            "The size of total bytes sent during response in case of a TCP connection",
            sent_bytes.clone(),
        );
        let on_demand_dns = Family::default();
        registry.register(
            "on_demand_dns",
            "The total number of requests that used on-demand DNS (unstable)",
            on_demand_dns.clone(),
        );

        let connection_failures = Family::default();
        registry.register(
            "tcp_connections_failed",
            "The total number of TCP connections that failed to establish (unstable)",
            connection_failures.clone(),
        );

        let connection_retries = Family::default();
        registry.register(
            "tcp_connection_retries",
            "The total number of upstream connection attempts that failed and were retried (unstable)",
            connection_retries.clone(),
        );

        let open_sockets = Family::default();
        registry.register(
            "tcp_sockets_open",
            "The current number of open TCP sockets (unstable)",
            open_sockets.clone(),
        );

        let crl_policy_rejections = Family::default();
        registry.register(
            "crl_policy_rejections",
            "The total number of connections rejected due to CRL certificate revocation (unstable)",
            crl_policy_rejections.clone(),
        );

        let crl_untracked_connections = Family::default();
        registry.register(
            "crl_untracked_connections",
            "The total number of connections not tracked for CRL enforcement (unstable)",
            crl_untracked_connections.clone(),
        );

        Self {
            connection_opens,
            connection_close,
            received_bytes,
            sent_bytes,
            on_demand_dns,
            connection_failures,
            connection_retries,
            open_sockets,
            crl_policy_rejections,
            crl_untracked_connections,
            evictor: (!ttl.is_zero()).then(|| crate::metrics::evict::Evictor::new(ttl)),
        }
    }

    pub fn evictor(&self) -> Option<&crate::metrics::evict::Evictor> {
        self.evictor.as_ref()
    }

    /// Drops connection metric series that have had no open connections or activity for at least
    /// `ttl`. Returns None if eviction is disabled.
    pub fn evict_idle(&self, ttl: Duration) -> Option<usize> {
        let evictor = self.evictor.as_ref()?;
        let now = std::time::Instant::now();
        evictor.sweep_on_demand_dns(now, ttl, |l| {
            self.on_demand_dns.remove(l);
        });
        Some(evictor.sweep_idle(now, ttl, |l| self.remove_series(l)))
    }

    pub fn record_on_demand_dns(&self, labels: &OnDemandDnsLabels) {
        let _pin = self.evictor.as_ref().map(|e| e.pin_on_demand_dns(labels));
        self.on_demand_dns.get_or_create(labels).inc();
    }

    fn remove_series(&self, l: &CommonTrafficLabels) {
        // Exhaustive, so a new metric must be either evicted here or explicitly exempted.
        let Metrics {
            connection_opens,
            connection_close,
            connection_failures,
            connection_retries,
            received_bytes,
            sent_bytes,
            // Labels are bounded (reporter only).
            open_sockets: _,
            crl_policy_rejections: _,
            crl_untracked_connections: _,
            on_demand_dns: _, // Not tied to a connection; see Evictor::pin_on_demand_dns.
            evictor: _,
        } = self;
        connection_opens.remove(l);
        connection_close.remove(l);
        connection_failures.remove(l);
        connection_retries.remove(l);
        received_bytes.remove(l);
        sent_bytes.remove(l);
    }

    pub fn record_socket_open(&self, labels: &SocketLabels) {
        self.open_sockets.get_or_create(labels).inc();
    }

    pub fn record_socket_close(&self, labels: &SocketLabels) {
        self.open_sockets.get_or_create(labels).dec();
    }

    pub fn record_crl_rejection(&self, reporter: Reporter) {
        self.crl_policy_rejections
            .get_or_create(&CrlLabels { reporter })
            .inc();
    }

    pub fn record_crl_untracked_connection(&self, reporter: Reporter) {
        self.crl_untracked_connections
            .get_or_create(&CrlLabels { reporter })
            .inc();
    }
}

/// Guard to ensure socket close is recorded even if task is cancelled
/// This should be created at the start of an async block that handles a socket
/// Stores only the minimal information needed to reconstruct labels, avoiding
/// cloning the large CommonTrafficLabels struct
pub struct SocketCloseGuard {
    metrics: Arc<Metrics>,
    reporter: Reporter,
}

impl Drop for SocketCloseGuard {
    fn drop(&mut self) {
        let labels = SocketLabels {
            reporter: self.reporter,
        };
        self.metrics.record_socket_close(&labels);
    }
}

impl SocketCloseGuard {
    /// Create a new socket close guard
    pub fn new(metrics: Arc<Metrics>, reporter: Reporter) -> Self {
        Self { metrics, reporter }
    }
}

#[derive(Debug)]
/// ConnectionResult abstracts recording a metric and emitting an access log upon a connection completion
pub struct ConnectionResult {
    // Src address and name
    pub(crate) src: (SocketAddr, Option<RichStrng>),
    // Dst address and name
    pub(crate) dst: (SocketAddr, Option<RichStrng>),
    pub(crate) hbone_target: Option<HboneAddress>,
    pub(crate) start: Instant,

    // TODO: storing CommonTrafficLabels adds ~600 bytes retained throughout a connection life time.
    // We can pre-fetch the metrics we need at initialization instead of storing this, then keep a more
    // efficient representation for the fields we need to log. Ideally, this would even be optional
    // in case logs were disabled.
    pub(crate) tl: CommonTrafficLabels,
    pub(crate) metrics: Arc<Metrics>,

    // sent records the number of bytes sent on this connection
    pub(crate) sent: AtomicU64,
    // sent_metric records the number of bytes sent on this connection to the aggregated metric counter
    pub(crate) sent_metric: Counter,
    // recv records the number of bytes received on this connection
    pub(crate) recv: AtomicU64,
    // recv_metric records the number of bytes received on this connection to the aggregated metric counter
    pub(crate) recv_metric: Counter,
    // Number of failed upstream attempts that were retried before this one
    pub(crate) retries: u32,
    // Have we recorded yet?
    pub(crate) recorded: bool,
    // The labels the connection was opened with, for metric eviction.
    open_tl: Option<CommonTrafficLabels>,
}

// log_early_deny allows logging a connection is denied before we have enough information to emit proper
// access logs/metrics
pub fn log_early_deny<E: std::error::Error>(
    src: SocketAddr,
    dst: SocketAddr,
    reporter: Reporter,
    err: E,
) {
    event!(
            target: "access",
            parent: None,
            tracing::Level::WARN,

            src.addr = %src,
            dst.addr = %dst,

            direction = if reporter == Reporter::source {
                "outbound"
            } else {
                "inbound"
            },

            error = format!("{err}"),

            "connection failed"
    );
}

/// Logs a message at INFO level if AUTHZ_POLICY_INFO_LOGGING is set to "true",
/// otherwise logs at DEBUG level.
#[macro_export]
macro_rules! authpol_log {
    ($($arg:tt)+) => {
        if *$crate::config::AUTHZ_POLICY_INFO_LOGGING {
            tracing::info!($($arg)+);
        } else {
            tracing::debug!($($arg)+);
        }
    };
}

macro_rules! access_log {
    ($res:expr, $($fields:tt)*) => {
        let err = $res.as_ref().err().map(|e| e.to_string());
        match $res {
            Ok(_) => {
                event!(
                    target: "access",
                    parent: None,
                    tracing::Level::INFO,
                    $($fields)*
                    "connection complete"
                );
            }
            Err(_) => {
                event!(
                    target: "access",
                    parent: None,
                    tracing::Level::ERROR,
                    $($fields)*
                    error = err,
                    "connection complete"
                );
            }
        }
    };
}

pub struct ConnectionResultBuilder {
    src: (SocketAddr, Option<RichStrng>),
    dst: (SocketAddr, Option<RichStrng>),
    hbone_target: Option<HboneAddress>,
    start: Instant,
    tl: CommonTrafficLabels,
    metrics: Arc<Metrics>,
    retries: u32,
}

impl ConnectionResultBuilder {
    pub fn new(
        src: SocketAddr,
        dst: SocketAddr,
        // If using hbone, the inner HBONE address
        // That is, dst is the L4 address, while is the :authority.
        hbone_target: Option<HboneAddress>,
        start: Instant,
        conn: ConnectionOpen,
        metrics: Arc<Metrics>,
    ) -> Self {
        // for src and dest, try to get pod name but fall back to "canonical service"
        let mut src = (src, conn.source.as_ref().map(|wl| wl.name.clone().into()));
        let mut dst = (
            dst,
            conn.destination.as_ref().map(|wl| wl.name.clone().into()),
        );
        let tl = CommonTrafficLabels::from(conn);

        src.1 = src.1.or(tl.source_canonical_service.clone().inner());
        dst.1 = dst.1.or(tl.destination_canonical_service.clone().inner());
        Self {
            src,
            dst,
            hbone_target,
            start,
            tl,
            metrics,
            retries: 0,
        }
    }

    pub fn with_derived_source(mut self, w: &DerivedWorkload) -> Self {
        self.tl = self.tl.with_derived_source(Some(w));
        self.src.1 = w.workload_name.clone().map(RichStrng::from);
        self
    }

    pub fn with_derived_destination(mut self, w: &DerivedWorkload) -> Self {
        self.tl = self.tl.with_derived_destination(Some(w));
        self.dst.1 = w.workload_name.clone().map(RichStrng::from);
        self
    }

    /// Records the TLS key-exchange group of the HBONE connection this stream rides on.
    pub fn with_tls_group(mut self, group: TlsGroup) -> Self {
        self.tl.connection_tls_group = group;
        self
    }

    /// Records the TLS key-exchange group of the outer double HBONE.
    pub fn with_outer_tls_group(mut self, group: TlsGroup) -> Self {
        self.tl.connection_outer_tls_group = group;
        self
    }

    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    // Record a failed attempt that will be retried.
    pub fn record_retry<E: std::error::Error + 'static>(&self, err: &E) {
        let mut tl = self.tl.clone();
        tl.response_flags = failure_reason(err);
        let _pin = self.metrics.evictor.as_ref().map(|e| e.pin(&tl));
        self.metrics.connection_retries.get_or_create(&tl).inc();
        event!(
            target: "access",
            parent: None,
            tracing::Level::DEBUG,

            src.addr = %self.src.0,

            dst.addr = %self.dst.0,
            dst.hbone_addr = self.hbone_target.as_ref().map(display),
            dst.service = tl.destination_service.to_value(),
            dst.workload = self.dst.1.as_deref().map(to_value),

            direction = if tl.reporter == Reporter::source {
                "outbound"
            } else {
                "inbound"
            },

            error = format!("{err}"),

            "connection attempt failed"
        );
    }

    pub fn build(self) -> ConnectionResult {
        // Track before incrementing, so a concurrent sweep cannot evict the series in between and
        // orphan the cached counters below.
        let open_tl = self.metrics.evictor.as_ref().map(|e| {
            e.connection_opened(&self.tl);
            self.tl.clone()
        });
        // Grab the metrics with our labels now, so we don't need to fetch them each time.
        // The inner metric is an Arc so clone is fine/cheap.
        // With the raw Counter, we increment is a simple atomic add operation (~1ns).
        // Fetching the metric itself is ~300ns; fast, but we call it on each read/write so it would
        // add up.
        let sent_metric = self.metrics.sent_bytes.get_or_create(&self.tl).clone();
        let recv_metric = self.metrics.received_bytes.get_or_create(&self.tl).clone();
        let sent = atomic::AtomicU64::new(0);
        let recv = atomic::AtomicU64::new(0);

        let mtls = self.tl.connection_security_policy == SecurityPolicy::mutual_tls;
        event!(
            target: "access",
            parent: None,
            tracing::Level::DEBUG,

            src.addr = %self.src.0,
            src.workload = self.src.1.as_deref().map(to_value),
            src.namespace = self.tl.source_workload_namespace.to_value(),
            src.identity = self.tl.source_principal.as_ref().filter(|_| mtls).map(to_value_owned),
            src.cluster = self.tl.source_cluster.to_value(),

            dst.addr = %self.dst.0,
            dst.hbone_addr = self.hbone_target.as_ref().map(display),
            dst.service = self.tl.destination_service.to_value(),
            dst.workload = self.dst.1.as_deref().map(to_value),
            dst.namespace = self.tl.destination_workload_namespace.to_value(),
            dst.identity = self.tl.destination_principal.as_ref().filter(|_| mtls).map(to_value_owned),
            dst.cluster = self.tl.destination_cluster.to_value(),

            direction = if self.tl.reporter == Reporter::source {
                "outbound"
            } else {
                "inbound"
            },
            tls_group = (!self.tl.connection_tls_group.is_unknown()).then(|| self.tl.connection_tls_group.to_string()),
            outer_tls_group = (!self.tl.connection_outer_tls_group.is_unknown()).then(|| self.tl.connection_outer_tls_group.to_string()),

            "connection opened"
        );

        self.metrics.connection_opens.get_or_create(&self.tl).inc();
        ConnectionResult {
            src: self.src,
            dst: self.dst,
            hbone_target: self.hbone_target,
            start: self.start,
            tl: self.tl,
            metrics: self.metrics,
            sent,
            sent_metric,
            recv,
            recv_metric,
            retries: self.retries,
            recorded: false,
            open_tl,
        }
    }
}

impl ConnectionResult {
    pub fn increment_send(&self, res: u64) {
        self.sent.inc_by(res);
        self.sent_metric.inc_by(res);
    }

    pub fn increment_recv(&self, res: u64) {
        self.recv.inc_by(res);
        self.recv_metric.inc_by(res);
    }

    // Record our final result, with more details as a response flag.
    pub fn record_with_flag<E: std::error::Error + 'static>(
        mut self,
        res: Result<(), E>,
        flag: ResponseFlags,
    ) {
        self.tl.response_flags = flag;
        self.record(res)
    }

    // Record our final result.
    pub fn record<E: std::error::Error + 'static>(mut self, res: Result<(), E>) {
        // If no specific flag was set and we have an error, try to infer the failure reason
        if self.tl.response_flags == ResponseFlags::None
            && let Err(ref err) = res
        {
            self.tl.response_flags = failure_reason(err);
        }
        self.record_internal(res)
    }

    // Internal-only function that takes `&mut` to facilitate Drop. Public consumers must use consuming functions.
    fn record_internal<E: std::error::Error + 'static>(&mut self, res: Result<(), E>) {
        debug_assert!(!self.recorded, "record called multiple times");
        if self.recorded {
            return;
        }
        self.recorded = true;
        let tl = &self.tl;

        // Pinned until the end of the function, so a concurrent sweep cannot evict the series
        // between the open connection being released and the writes below.
        let _pin = self.metrics.evictor.as_ref().map(|e| e.pin(tl));
        if let (Some(e), Some(open_tl)) = (&self.metrics.evictor, &self.open_tl) {
            e.connection_closed(open_tl, tl);
        }

        // Unconditionally record the connection was closed
        self.metrics.connection_close.get_or_create(tl).inc();

        if matches!(
            tl.response_flags,
            ResponseFlags::ConnectionFailure
                | ResponseFlags::AuthorizationPolicyDenied
                | ResponseFlags::TlsFailure
                | ResponseFlags::Http2HandshakeFailure
                | ResponseFlags::NetworkPolicyError
                | ResponseFlags::IdentityError
                | ResponseFlags::CertificateRevoked
        ) {
            self.metrics.connection_failures.get_or_create(tl).inc();
        }

        // Unconditionally write out an access log
        let mtls = tl.connection_security_policy == SecurityPolicy::mutual_tls;
        let bytes = (
            self.recv.load(Ordering::SeqCst),
            self.sent.load(Ordering::SeqCst),
        );
        let dur = format!("{}ms", self.start.elapsed().as_millis());

        // We use our own macro to allow setting the level dynamically
        access_log!(
            res,

            src.addr = %self.src.0,
            src.workload = self.src.1.as_deref().map(to_value),
            src.namespace = tl.source_workload_namespace.to_value(),
            src.identity = tl.source_principal.as_ref().filter(|_| mtls).map(to_value_owned),
            src.cluster = tl.source_cluster.to_value(),

            dst.addr = %self.dst.0,
            dst.hbone_addr = self.hbone_target.as_ref().map(display),
            dst.service = tl.destination_service.to_value(),
            dst.workload = self.dst.1.as_deref().map(to_value),
            dst.namespace = tl.destination_workload_namespace.to_value(),
            dst.identity = tl.destination_principal.as_ref().filter(|_| mtls).map(to_value_owned),
            dst.cluster = tl.destination_cluster.to_value(),

            direction = if tl.reporter == Reporter::source {
                "outbound"
            } else {
                "inbound"
            },
            tls_group = (!tl.connection_tls_group.is_unknown()).then(|| tl.connection_tls_group.to_string()),
            outer_tls_group = (!tl.connection_outer_tls_group.is_unknown()).then(|| tl.connection_outer_tls_group.to_string()),

            // Istio flips the metric for source: https://github.com/istio/istio/issues/32399
            // Unflip for logs
            bytes_sent = if tl.reporter == Reporter::source {bytes.0} else {bytes.1},
            bytes_recv = if tl.reporter == Reporter::source {bytes.1} else {bytes.0},
            duration = dur,
            retries = (self.retries > 0).then_some(self.retries),
        );
    }
}

// Extract failure reason from error type using downcasting
pub(crate) fn failure_reason<E: std::error::Error + 'static>(err: &E) -> ResponseFlags {
    use std::any::Any;

    // Try to downcast the error itself to proxy::Error
    if let Some(proxy_err) = (err as &dyn Any).downcast_ref::<proxy::Error>() {
        return match proxy_err {
            proxy::Error::Tls(_) => ResponseFlags::TlsFailure,
            proxy::Error::Http2Handshake(_) | proxy::Error::H2(_) => {
                ResponseFlags::Http2HandshakeFailure
            }
            proxy::Error::MaybeHBONENetworkPolicyError(_) => ResponseFlags::NetworkPolicyError,
            proxy::Error::HandshakeTimeout(stage) => match stage {
                proxy::HBONEHandshakeStage::Tls | proxy::HBONEHandshakeStage::InnerTls => {
                    ResponseFlags::TlsFailure
                }
                proxy::HBONEHandshakeStage::Http2 | proxy::HBONEHandshakeStage::InnerHttp2 => {
                    ResponseFlags::Http2HandshakeFailure
                }
                proxy::HBONEHandshakeStage::Connect
                | proxy::HBONEHandshakeStage::InnerConnect
                | proxy::HBONEHandshakeStage::PoolWait => ResponseFlags::ConnectionFailure,
            },
            proxy::Error::Identity(_) => ResponseFlags::IdentityError,
            proxy::Error::AuthorizationPolicyRejection(_)
            | proxy::Error::AuthorizationPolicyLateRejection => {
                ResponseFlags::AuthorizationPolicyDenied
            }
            proxy::Error::Teardown(proxy::h2::Teardown::CertificateRevoked) => {
                ResponseFlags::CertificateRevoked
            }
            proxy::Error::ConnectionFailed(_) => ResponseFlags::ConnectionFailure,
            _ => ResponseFlags::ConnectionFailure,
        };
    }

    // Default to generic connection failure if we can't identify the error type
    ResponseFlags::ConnectionFailure
}

impl Drop for ConnectionResult {
    fn drop(&mut self) {
        if !self.recorded {
            self.record_internal(Err(proxy::Error::ClosedFromDrain))
        }
    }
}

fn to_value_owned<T: ToString>(t: T) -> impl Value {
    t.to_string()
}

fn to_value<T: AsRef<str>>(t: &T) -> impl Value + '_ {
    let v: &str = t.as_ref();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::h2::Teardown;
    use crate::test_helpers::app::ParsedMetrics;
    use prometheus_client::encoding::text::encode;
    use std::collections::HashMap;
    use std::time::Duration;

    #[test]
    fn teardown_failure_reason() {
        let reason = |e: proxy::Error| failure_reason(&e);
        assert_eq!(
            reason(proxy::Error::Teardown(Teardown::CertificateRevoked)),
            ResponseFlags::CertificateRevoked
        );
        assert_eq!(
            reason(proxy::Error::Teardown(Teardown::PingTimeout)),
            ResponseFlags::ConnectionFailure
        );
    }

    fn open(m: &Arc<Metrics>) -> ConnectionResult {
        connection_builder(m, SecurityPolicy::unknown).build()
    }

    fn connection_builder(m: &Arc<Metrics>, policy: SecurityPolicy) -> ConnectionResultBuilder {
        ConnectionResultBuilder::new(
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            None,
            Instant::now(),
            ConnectionOpen {
                reporter: Reporter::source,
                source: None,
                derived_source: None,
                destination: None,
                destination_service: None,
                connection_security_policy: policy,
            },
            m.clone(),
        )
    }

    #[test]
    fn evict_idle_removes_series() {
        let m = Metrics::with_eviction_ttl(&mut Registry::default(), Duration::from_secs(60));
        let tl = CommonTrafficLabels::new();
        m.connection_opens.get_or_create(&tl).inc();
        m.sent_bytes.get_or_create(&tl).inc();
        let e = m.evictor().unwrap();
        e.connection_opened(&tl);
        e.connection_closed(&tl, &tl);

        // Freshly active: still exported.
        assert_eq!(m.evict_idle(Duration::from_secs(60)), Some(0));
        assert!(m.connection_opens.get(&tl).is_some());

        // Idle for longer than the TTL: gone.
        let sweep = Instant::now() + Duration::from_secs(61);
        assert_eq!(e.sweep(sweep, |l| m.remove_series(l)), 1);
        assert!(m.connection_opens.get(&tl).is_none());
        assert!(m.sent_bytes.get(&tl).is_none());
    }

    // Every series written by a connection's lifecycle must be gone once it is idle, except the
    // explicitly exempt families.
    #[test]
    fn idle_connection_leaves_no_series_behind() {
        const EXEMPT: &[&str] = &["tcp_sockets_open", "crl_"];
        let mut registry = Registry::default();
        let ttl = Duration::from_secs(60);
        let m = Arc::new(Metrics::with_eviction_ttl(&mut registry, ttl));
        let samples = |registry: &Registry| {
            let mut buf = String::new();
            encode(&mut buf, registry).unwrap();
            buf.lines()
                .filter(|l| !l.starts_with('#'))
                .map(|l| l.split(['{', ' ']).next().unwrap().to_string())
                .filter(|n| !EXEMPT.iter().any(|e| n.starts_with(e)))
                .collect::<Vec<_>>()
        };

        let builder = || {
            ConnectionResultBuilder::new(
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap(),
                None,
                Instant::now(),
                ConnectionOpen {
                    reporter: Reporter::source,
                    source: None,
                    derived_source: None,
                    destination: None,
                    destination_service: None,
                    connection_security_policy: SecurityPolicy::unknown,
                },
                m.clone(),
            )
        };
        // A retried attempt, then a failed one, then a successful one.
        let b = builder();
        b.record_retry(&proxy::Error::Identity(crate::identity::Error::Forgotten));
        b.build()
            .record(Err(proxy::Error::AuthorizationPolicyLateRejection));
        builder().build().record::<proxy::Error>(Ok(()));
        m.record_socket_open(&SocketLabels {
            reporter: Reporter::source,
        });
        m.record_on_demand_dns(&OnDemandDnsLabels::new());
        m.record_crl_rejection(Reporter::source);

        let before = samples(&registry);
        for name in [
            "tcp_connections_opened_total",
            "tcp_connections_closed_total",
            "tcp_connections_failed_total",
            "tcp_connection_retries_total",
            "tcp_sent_bytes_total",
            "tcp_received_bytes_total",
            "on_demand_dns_total",
        ] {
            assert!(
                before.iter().any(|n| n == name),
                "{name} not written: {before:?}"
            );
        }

        m.evict_idle(Duration::ZERO).unwrap();
        let left = samples(&registry);
        assert!(left.is_empty(), "series survived eviction: {left:?}");
    }

    // the group reaches the label on both the success and the failure samples
    #[test]
    fn tls_group_label() {
        let mut registry = Registry::default();
        let m = Arc::new(Metrics::new(&mut registry));
        let builder =
            |group| connection_builder(&m, SecurityPolicy::mutual_tls).with_tls_group(group);
        builder(TlsGroup(Some(0x11ec)))
            .build()
            .record::<proxy::Error>(Ok(()));
        builder(TlsGroup(Some(0x001d)))
            .build()
            .record(Err(proxy::Error::HttpStatus(
                http::StatusCode::UNAUTHORIZED,
            )));
        builder(TlsGroup::default())
            .build()
            .record(Err(proxy::Error::HandshakeTimeout(
                proxy::HBONEHandshakeStage::Tls,
            )));

        // outer is set independently of the inner
        connection_builder(&m, SecurityPolicy::mutual_tls)
            .with_outer_tls_group(TlsGroup(Some(0x001d)))
            .build()
            .record::<proxy::Error>(Ok(()));

        let metrics = ParsedMetrics::from_registry(&registry);
        for (name, group) in [
            ("tcp_connections_opened_total", "X25519MLKEM768"),
            ("tcp_connections_closed_total", "X25519MLKEM768"),
            ("tcp_connections_failed_total", "X25519"),
            ("tcp_connections_failed_total", "unknown"),
        ] {
            let labels = HashMap::from([("connection_tls_group".to_string(), group.to_string())]);
            assert_eq!(
                metrics.query_sum(name, &labels),
                1,
                "{name} {group}: {}",
                metrics.dump()
            );
        }
        let outer = HashMap::from([(
            "connection_outer_tls_group".to_string(),
            "X25519".to_string(),
        )]);
        assert_eq!(
            metrics.query_sum("tcp_connections_opened_total", &outer),
            1,
            "{}",
            metrics.dump()
        );
    }

    #[test]
    fn disabled_without_ttl() {
        let m = Arc::new(Metrics::new(&mut Registry::default()));
        assert!(m.evictor().is_none());
        open(&m).record::<crate::proxy::Error>(Ok(()));
        assert_eq!(m.evict_idle(Duration::ZERO), None);
    }

    #[tokio::test]
    async fn evicts_idle_series_after_ttl() {
        let mut registry = Registry::default();
        let ttl = Duration::from_millis(300);
        let metrics = Arc::new(Metrics::with_eviction_ttl(&mut registry, ttl));

        let conn = open(&metrics);
        // Mirrors the scrape handler: encode, then evict.
        let scrape = |m: &Metrics| {
            let mut buf = String::new();
            encode(&mut buf, &registry).unwrap();
            m.evict_idle(ttl);
            buf
        };
        let has_series = |out: &str| out.contains("tcp_connections_opened_total{");

        // An open connection is never evicted, however long it has been quiet.
        tokio::time::sleep(ttl * 2).await;
        assert!(has_series(&scrape(&metrics)), "series kept while open");

        // Once closed, the series survive scrapes within the TTL...
        conn.record::<crate::proxy::Error>(Ok(()));
        assert!(has_series(&scrape(&metrics)), "series kept within TTL");

        // The first scrape after the TTL still exports the series, then evicts it.
        tokio::time::sleep(ttl + Duration::from_millis(100)).await;
        let out = scrape(&metrics);
        assert!(has_series(&out), "series exported one last time:\n{out}");
        let out = scrape(&metrics);
        assert!(!has_series(&out), "series evicted after TTL:\n{out}");
    }
}
