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

use crate::authpol_log;
use crate::identity::{Identity, SecretManager};
use crate::proxy::metrics::{DrainMarkLabels, DrainMarkResult, DrainSignal};
use crate::proxy::{Error, OnDemandDnsLabels};
use crate::rbac::Authorization;
use crate::state::policy::PolicyStore;
use crate::state::service::{
    Endpoint, IpFamily, LoadBalancerMode, LoadBalancerScopes, ServiceStore,
};
use crate::state::service::{Service, ServiceDescription};
use crate::state::workload::{
    GatewayAddress, NamespacedHostname, NetworkAddress, Workload, WorkloadStore, address::Address,
    gatewayaddress::Destination, network_addr,
};
use crate::strng::Strng;
use crate::tls;
use crate::xds::istio::security::Authorization as XdsAuthorization;
use crate::xds::istio::workload::Address as XdsAddress;
use crate::xds::{AdsClient, Demander, LocalClient, ProxyStateUpdater};
use crate::{cert_fetcher, config, rbac, xds};
use crate::{proxy, strng};
use educe::Educe;
use futures_util::FutureExt;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::*;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use itertools::Itertools;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use rand::prelude::IteratorRandom;
use rand::seq::IndexedRandom;
use serde::Serializer;
use std::collections::{HashMap, HashSet};
use std::convert::Into;
use std::default::Default;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, RwLock, RwLockReadGuard};
use std::time::Duration;
use tracing::{debug, info, trace, warn};

use self::workload::ApplicationTunnel;

pub mod policy;
pub mod service;
pub mod workload;

/// Endpoints to avoid for one connection: those already tried, and a snapshot of the node-wide
/// draining set.
#[derive(Debug, Clone)]
pub struct DeprioritizedEndpoints {
    tried: HashSet<Strng>,
    draining: DrainingSnapshot,
    now: std::time::Instant,
}

impl Default for DeprioritizedEndpoints {
    fn default() -> Self {
        Self {
            tried: HashSet::new(),
            draining: DrainingSnapshot::default(),
            now: std::time::Instant::now(),
        }
    }
}

impl DeprioritizedEndpoints {
    pub fn push(&mut self, uid: Strng) {
        self.tried.insert(uid);
    }

    pub fn is_empty(&self) -> bool {
        self.tried.is_empty() && self.draining.is_empty()
    }

    pub fn contains(&self, uid: &Strng) -> bool {
        self.tried.contains(uid) || self.is_draining(uid)
    }

    /// Whether `uid` was marked draining node-wide when this snapshot was taken.
    pub fn is_draining(&self, uid: &Strng) -> bool {
        self.draining
            .get(uid)
            .is_some_and(|expires| *expires > self.now)
    }
}

/// Draining UID to the time it stops being deprioritized.
type DrainingSnapshot = Arc<HashMap<Strng, std::time::Instant>>;

/// Workloads that recently said they are draining, shared node-wide. Keyed by UID so IP reuse is unaffected.
///
/// Read on every outbound connection but written only when a workload is marked, so writers replace the
/// whole map and readers just clone the `Arc`. All publishers hold `updates` and build replacements
/// outside the snapshot lock.
#[derive(Debug, Default)]
pub struct DrainingEndpoints {
    snapshot: std::sync::RwLock<DrainingSnapshot>,
    // Marks wait for publication. Readers skip publishing a prune if a writer is busy.
    updates: std::sync::Mutex<()>,
    marks: Family<DrainMarkLabels, Counter>,
}

impl DrainingEndpoints {
    pub fn new(marks: Family<DrainMarkLabels, Counter>) -> Self {
        Self {
            snapshot: Default::default(),
            updates: Default::default(),
            marks,
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_count(&self, signal: DrainSignal, result: DrainMarkResult) -> u64 {
        self.marks
            .get_or_create(&DrainMarkLabels { signal, result })
            .get()
    }

    pub fn mark(&self, uid: Strng, signal: DrainSignal, ttl: std::time::Duration) {
        let now = std::time::Instant::now();
        if self
            .snapshot
            .read()
            .expect("mutex")
            .get(&uid)
            .is_some_and(|expires| *expires > now + ttl / 2)
        {
            return;
        }
        let updating = self.updates.lock().expect("mutex");
        let now = std::time::Instant::now();
        let current = {
            let current = self.snapshot.read().expect("mutex");
            // Every CONNECT to a draining workload reports it. Only the first rebuilds
            // the map; later ones refresh the TTL once half of it has passed.
            if current
                .get(&uid)
                .is_some_and(|expires| *expires > now + ttl / 2)
            {
                return;
            }
            current.clone()
        };
        let mut next = Self::live(&current, now);
        let result = if next.insert(uid.clone(), now + ttl).is_none() {
            DrainMarkResult::added
        } else {
            DrainMarkResult::extended
        };
        let next = Arc::new(next);
        *self.snapshot.write().expect("mutex") = next;
        drop(updating);
        if result == DrainMarkResult::added {
            info!(workload = %uid, reason = signal.describe(), "upstream is draining, deprioritizing endpoint");
        }
        self.marks
            .get_or_create(&DrainMarkLabels { signal, result })
            .inc();
    }

    /// The current set, pruned of expired entries so an idle set is empty again and readers can
    /// take the fast path.
    fn snapshot(&self) -> DrainingSnapshot {
        let current = self.snapshot.read().expect("mutex").clone();
        let now = std::time::Instant::now();
        if current.values().all(|expires| *expires > now) {
            return current;
        }
        // The filtered view is valid for this connection even if another writer wins.
        let next = Arc::new(Self::live(&current, now));
        self.try_publish_prune(&current, next.clone());
        next
    }

    fn try_publish_prune(&self, previous: &DrainingSnapshot, next: DrainingSnapshot) -> bool {
        let Ok(_updating) = self.updates.try_lock() else {
            return false;
        };
        // A mark may have been published while we filtered the map.
        let mut current = self.snapshot.write().expect("mutex");
        if !Arc::ptr_eq(&current, previous) {
            return false;
        }
        *current = next;
        true
    }

    fn live(
        snap: &DrainingSnapshot,
        now: std::time::Instant,
    ) -> HashMap<Strng, std::time::Instant> {
        // Clone the table rather than reinserting and rehashing every live UID.
        let mut next = (**snap).clone();
        next.retain(|_, expires| *expires > now);
        // Release peak-rollout capacity once most entries have expired.
        next.shrink_to(next.len().saturating_mul(2));
        next
    }
}

#[derive(Debug, Eq, PartialEq, Clone)]
pub struct Upstream {
    /// Workload is the workload we are connecting to
    pub workload: Arc<Workload>,
    /// selected_workload_ip defines the IP address we should actually use to connect to this workload
    /// This handles multiple IPs (dual stack) or Hostname destinations (DNS resolution)
    /// The workload IP might be empty if we have to go through a network gateway.
    pub selected_workload_ip: Option<IpAddr>,
    /// Port is the port we should connect to
    pub port: u16,
    /// Service SANs defines SANs defined at the service level *only*. A complete view of things requires
    /// looking at workload.identity() as well.
    pub service_sans: Vec<Strng>,
    /// If this was from a service, the service info.
    pub destination_service: Option<ServiceDescription>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum UpstreamDestination {
    UpstreamParts(Arc<Workload>, u16, Option<Arc<Service>>),
    OriginalDestination,
}

impl Upstream {
    pub fn workload_socket_addr(&self) -> Option<SocketAddr> {
        self.selected_workload_ip
            .map(|ip| SocketAddr::new(ip, self.port))
    }
    pub fn workload_and_services_san(&self) -> Vec<Identity> {
        self.service_sans
            .iter()
            .flat_map(|san| match Identity::from_str(san) {
                Ok(id) => Some(id),
                Err(err) => {
                    warn!("ignoring invalid SAN {}: {}", san, err);
                    None
                }
            })
            .chain(std::iter::once(self.workload.identity()))
            .collect()
    }

    pub fn service_sans(&self) -> Vec<Identity> {
        self.service_sans
            .iter()
            .flat_map(|san| match Identity::from_str(san) {
                Ok(id) => Some(id),
                Err(err) => {
                    warn!("ignoring invalid SAN {}: {}", san, err);
                    None
                }
            })
            .collect()
    }
}

// Workload information that a specific proxy instance represents. This is used to cross check
// with the workload fetched using destination address when making RBAC decisions.
#[derive(
    Debug, Clone, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadInfo {
    pub name: String,
    pub namespace: String,
    pub service_account: String,
}

impl fmt::Display for WorkloadInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{} ({})",
            self.service_account, self.namespace, self.name
        )
    }
}

impl WorkloadInfo {
    pub fn new(name: String, namespace: String, service_account: String) -> Self {
        Self {
            name,
            namespace,
            service_account,
        }
    }

    pub fn matches(&self, w: &Workload) -> bool {
        self.name == w.name
            && self.namespace == w.namespace
            && self.service_account == w.service_account
    }
}

#[derive(Educe, Debug, Clone, Eq, serde::Serialize)]
#[educe(PartialEq, Hash)]
pub struct ProxyRbacContext {
    pub conn: rbac::Connection,
    #[educe(Hash(ignore), PartialEq(ignore))]
    pub dest_workload: Arc<Workload>,
}

impl ProxyRbacContext {
    pub fn into_conn(self) -> rbac::Connection {
        self.conn
    }
}

impl fmt::Display for ProxyRbacContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.conn, self.dest_workload.uid)?;
        Ok(())
    }
}
/// The current state information for this proxy.
#[derive(Debug)]
pub struct ProxyState {
    pub workloads: WorkloadStore,

    pub services: ServiceStore,

    pub policies: PolicyStore,
}

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
struct ProxyStateSerialization<'a> {
    workloads: Vec<Arc<Workload>>,
    services: Vec<Arc<Service>>,
    policies: Vec<Authorization>,
    staged_services: &'a HashMap<NamespacedHostname, HashMap<Strng, Endpoint>>,
}

impl serde::Serialize for ProxyState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Services all have hostname, so use that as the key
        let services: Vec<_> = self
            .services
            .by_host
            .iter()
            .sorted_by_key(|k| k.0)
            .flat_map(|k| k.1)
            .cloned()
            .collect();
        // Workloads all have a UID, so use that as the key
        let workloads: Vec<_> = self
            .workloads
            .by_uid
            .iter()
            .sorted_by_key(|k| k.0)
            .map(|k| k.1)
            .cloned()
            .collect();
        let policies: Vec<_> = self
            .policies
            .by_key
            .iter()
            .sorted_by_key(|k| k.0)
            .map(|k| k.1)
            .cloned()
            .collect();
        let serializable = ProxyStateSerialization {
            workloads,
            services,
            policies,
            staged_services: &self.services.staged_services,
        };
        serializable.serialize(serializer)
    }
}

impl ProxyState {
    pub fn new(local_node: Option<Strng>) -> ProxyState {
        ProxyState {
            workloads: WorkloadStore::new(local_node),
            services: Default::default(),
            policies: Default::default(),
        }
    }

    /// Find either a workload or service by the destination.
    /// If `ns` is provided, prefer a service in that namespace when multiple share the same VIP.
    pub fn find_destination(&self, dest: &Destination, ns: Option<&Strng>) -> Option<Address> {
        match dest {
            Destination::Address(addr) => self.find_address(addr, ns),
            Destination::Hostname(hostname) => self.find_hostname(hostname),
        }
    }

    /// Find either a workload or a service by address.
    /// If `ns` is provided, prefer a service in that namespace when multiple share the same VIP.
    pub fn find_address(
        &self,
        network_addr: &NetworkAddress,
        ns: Option<&Strng>,
    ) -> Option<Address> {
        // 1. handle workload ip, if workload not found fallback to service.
        match self.workloads.find_address(network_addr) {
            None => {
                // 2. handle service
                if let Some(svc) = self.services.get_best_by_vip(network_addr, ns) {
                    return Some(Address::Service(svc));
                }
                None
            }
            Some(wl) => Some(Address::Workload(wl)),
        }
    }

    /// Find either a workload or a service by hostname.
    pub fn find_hostname(&self, name: &NamespacedHostname) -> Option<Address> {
        // Hostnames for services are more common, so lookup service first and fallback to workload.
        self.services
            .get_by_namespaced_host(name)
            .map(Address::Service)
            .or_else(|| {
                // Slow path: lookup workload by O(n) lookup. This is an uncommon path, so probably not worth
                // the memory cost to index currently
                self.workloads
                    .by_uid
                    .values()
                    .find(|w| w.hostname == name.hostname && w.namespace == name.namespace)
                    .cloned()
                    .map(Address::Workload)
            })
    }

    /// Find services by hostname.
    pub fn find_service_by_hostname(
        &self,
        hostname: &Strng,
        namespace: &Strng,
    ) -> Result<Arc<Service>, Error> {
        // Hostnames for services are more common, so lookup service first and fallback to workload.
        self.services
            .get_best_by_host(hostname, Some(namespace))
            .ok_or_else(|| Error::NoHostname(hostname.to_string()))
    }

    fn find_upstream(
        &self,
        network: Strng,
        source_workload: &Workload,
        addr: SocketAddr,
        resolution_mode: ServiceResolutionMode,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Option<UpstreamDestination> {
        if let Some(svc) = self.services.get_best_by_vip(
            &network_addr(network.clone(), addr.ip()),
            Some(&source_workload.namespace),
        ) {
            if let Some(lb) = &svc.load_balancer
                && lb.mode == LoadBalancerMode::Passthrough
            {
                return Some(UpstreamDestination::OriginalDestination);
            }
            return self.find_upstream_from_service(
                source_workload,
                addr.port(),
                resolution_mode,
                svc,
                deprioritized,
            );
        }
        if let Some(wl) = self
            .workloads
            .find_address(&network_addr(network, addr.ip()))
        {
            return Some(UpstreamDestination::UpstreamParts(wl, addr.port(), None));
        }
        None
    }

    fn find_upstream_from_service(
        &self,
        source_workload: &Workload,
        svc_port: u16,
        resolution_mode: ServiceResolutionMode,
        svc: Arc<Service>,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Option<UpstreamDestination> {
        // Randomly pick an upstream
        // TODO: do this more efficiently, and not just randomly
        let Some((ep, wl)) = self.load_balance(
            source_workload,
            &svc,
            svc_port,
            resolution_mode,
            deprioritized,
        ) else {
            debug!("Service {} has no healthy endpoints", svc.hostname);
            return None;
        };

        let svc_target_port = svc.ports.get(&svc_port).copied().unwrap_or_default();
        let target_port = if let Some(&ep_target_port) = ep.port.get(&svc_port) {
            // prefer endpoint port mapping
            ep_target_port
        } else if svc_target_port > 0 {
            // otherwise, see if the service has this port
            svc_target_port
        } else if let Some(ApplicationTunnel { port: Some(_), .. }) = &wl.application_tunnel {
            // when using app tunnel, we don't require the port to be found on the service
            svc_port
        } else {
            // no app tunnel or port mapping, error
            debug!(
                "found service {}, but port {} was unknown",
                svc.hostname, svc_port
            );
            return None;
        };

        Some(UpstreamDestination::UpstreamParts(
            wl,
            target_port,
            Some(svc),
        ))
    }

    fn load_balance<'a>(
        &self,
        src: &Workload,
        svc: &'a Service,
        svc_port: u16,
        resolution_mode: ServiceResolutionMode,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Option<(&'a Endpoint, Arc<Workload>)> {
        let target_port = svc.ports.get(&svc_port).copied();

        if resolution_mode == ServiceResolutionMode::Standard && target_port.is_none() {
            // Port doesn't exist on the service at all, this is invalid
            debug!("service {} does not have port {}", svc.hostname, svc_port);
            return None;
        };

        let candidates = svc.endpoints.iter().filter_map(|ep| {
            let Some(wl) = self.workloads.find_uid(&ep.workload_uid) else {
                debug!("failed to fetch workload for {}", ep.workload_uid);
                return None;
            };

            let in_network = wl.network == src.network;
            let has_network_gateway = wl.network_gateway.is_some();
            let has_address = !wl.workload_ips.is_empty() || !wl.hostname.is_empty();
            if !has_address {
                // Workload has no IP. We can only reach it via a network gateway
                // WDS is client-agnostic, so we will get a network gateway for a workload
                // even if it's in the same network; we should never use it.
                if in_network || !has_network_gateway {
                    return None;
                }
            }

            match resolution_mode {
                ServiceResolutionMode::Standard => {
                    if target_port.unwrap_or_default() == 0 && !ep.port.contains_key(&svc_port) {
                        // Filter workload out, it doesn't have a matching port
                        trace!(
                            "filter endpoint {}, it does not have service port {}",
                            ep.workload_uid, svc_port
                        );
                        return None;
                    }
                }
                ServiceResolutionMode::Waypoint => {
                    if target_port.is_none() && wl.application_tunnel.is_none() {
                        // We ignore this for app_tunnel; in this case, the port does not need to be on the service.
                        // This is only valid for waypoints, which are not explicitly addressed by users.
                        // We do happen to do a lookup by `waypoint-svc:15008`, this is not a literal call on that service;
                        // the port is not required at all if they have application tunnel, as it will be handled by ztunnel on the other end.
                        trace!(
                            "filter waypoint endpoint {}, target port is not defined",
                            ep.workload_uid
                        );
                        return None;
                    }
                }
            }
            Some((ep, wl))
        });

        if deprioritized.is_empty() {
            return self.select_endpoint(src, svc, candidates);
        }

        let candidates: Vec<_> = candidates.collect();
        {
            let fresh = candidates
                .iter()
                .filter(|(_, wl)| !deprioritized.contains(&wl.uid))
                .cloned();
            // Apply deprioritization before locality ranking; Strict locality constraints still apply.
            if let Some(selected) = self.select_endpoint(src, svc, fresh) {
                return Some(selected);
            }
        }

        self.select_endpoint(src, svc, candidates.into_iter())
    }

    fn select_endpoint<'a>(
        &self,
        src: &Workload,
        svc: &Service,
        candidates: impl Iterator<Item = (&'a Endpoint, Arc<Workload>)>,
    ) -> Option<(&'a Endpoint, Arc<Workload>)> {
        let options = match svc.load_balancer {
            Some(ref lb) if lb.mode != LoadBalancerMode::Standard => {
                let network_preferred = !lb.routing_preferences.is_empty()
                    && lb.routing_preferences[0] == LoadBalancerScopes::Network;
                let ranks = candidates
                    .filter_map(|(ep, wl)| {
                        // Load balancer will define N targets we want to match
                        // Consider [network, region, zone]
                        // Rank = 5 means we match all of them
                        // Rank = 4 means network and region match
                        // Rank = 3 means network match
                        // Rank = 2 means region and zone match
                        // Rank = 1 means region match
                        // Rank = 0 means none match
                        let mut rank = 0;
                        let mut adjust = 0;
                        for target in &lb.routing_preferences {
                            let matches = match target {
                                LoadBalancerScopes::Region => {
                                    src.locality.region == wl.locality.region
                                }
                                LoadBalancerScopes::Zone => src.locality.zone == wl.locality.zone,
                                LoadBalancerScopes::Subzone => {
                                    src.locality.subzone == wl.locality.subzone
                                }
                                LoadBalancerScopes::Node => src.node == wl.node,
                                LoadBalancerScopes::Cluster => src.cluster_id == wl.cluster_id,
                                LoadBalancerScopes::Network => {
                                    let m = src.network == wl.network;
                                    if network_preferred {
                                        if m {
                                            adjust = lb.routing_preferences.len() - 1;
                                        } else {
                                            // try the other scopes
                                            continue;
                                        }
                                    }
                                    m
                                }
                            };
                            if matches {
                                rank += 1;
                            } else {
                                break;
                            }
                        }
                        // Doesn't match all, and required to. Do not select this endpoint
                        if lb.mode == LoadBalancerMode::Strict
                            && rank != lb.routing_preferences.len()
                        {
                            return None;
                        }
                        // adjust for the network match
                        rank += adjust;
                        Some((rank, ep, wl))
                    })
                    .collect::<Vec<_>>();
                let max = *ranks.iter().map(|(rank, _ep, _wl)| rank).max()?;
                let options: Vec<_> = ranks
                    .into_iter()
                    .filter(|(rank, _ep, _wl)| *rank == max)
                    .map(|(_, ep, wl)| (ep, wl))
                    .collect();
                options
            }
            _ => candidates.collect(),
        };
        options
            .choose_weighted(&mut rand::rng(), |(_, wl)| wl.capacity as u64)
            // This can fail if there are no weights, the sum is zero (not possible in our API), or if it overflows
            // The API has u32 but we sum into an u64, so it would take ~4 billion entries of max weight to overflow
            .ok()
            .cloned()
    }
}

/// Wrapper around [ProxyState] that provides additional methods for requesting information
/// on-demand.
#[derive(serde::Serialize, Clone)]
pub struct DemandProxyState {
    #[serde(flatten)]
    state: Arc<RwLock<ProxyState>>,

    /// If present, used to request on-demand updates for workloads.
    #[serde(skip_serializing)]
    demand: Option<Demander>,

    #[serde(skip_serializing)]
    metrics: Arc<proxy::Metrics>,

    #[serde(skip_serializing)]
    dns_resolver: TokioResolver,

    #[serde(skip_serializing)]
    draining: Arc<DrainingEndpoints>,
}

impl DemandProxyState {
    pub(crate) fn get_services_by_workload(&self, wl: &Workload) -> Vec<Arc<Service>> {
        self.state
            .read()
            .expect("mutex")
            .services
            .get_by_workload(wl)
    }
}

/// sample_weighted_waypoint picks one waypoint from a service's weighted set, proportional to
/// each entry's weight (used to shift a share of connections between waypoints during a canary).
/// Returns None when there is no usable weighted set — an empty set, or one that is not samplable
/// (e.g. all weights zero) — in which case the caller falls back to the single `waypoint` field.
fn sample_weighted_waypoint<'a>(
    service: &'a Service,
    rng: &mut impl rand::Rng,
) -> Option<&'a GatewayAddress> {
    if service.weighted_waypoints.is_empty() {
        return None;
    }
    service
        .weighted_waypoints
        .choose_weighted(rng, |ww| ww.weight)
        .ok()
        .map(|ww| &ww.destination)
}

impl DemandProxyState {
    pub fn new(
        state: Arc<RwLock<ProxyState>>,
        demand: Option<Demander>,
        dns_resolver_cfg: ResolverConfig,
        dns_resolver_opts: ResolverOpts,
        metrics: Arc<proxy::Metrics>,
    ) -> Self {
        let mut rb = hickory_resolver::Resolver::builder_with_config(
            dns_resolver_cfg,
            TokioRuntimeProvider::default(),
        );
        *rb.options_mut() = dns_resolver_opts;
        let dns_resolver = rb.build().expect("dns resolver config should be valid");
        Self {
            state,
            demand,
            dns_resolver,
            draining: Arc::new(DrainingEndpoints::new(
                metrics.draining_endpoint_marks.clone(),
            )),
            metrics,
        }
    }

    /// The node-wide draining set, for marking an endpoint without holding the rest of the state.
    pub fn draining(&self) -> Arc<DrainingEndpoints> {
        self.draining.clone()
    }

    pub fn draining_endpoints(&self) -> DeprioritizedEndpoints {
        DeprioritizedEndpoints {
            draining: self.draining.snapshot(),
            ..Default::default()
        }
    }

    pub fn read(&self) -> RwLockReadGuard<'_, ProxyState> {
        self.state.read().unwrap()
    }

    pub async fn assert_rbac(
        &self,
        ctx: &ProxyRbacContext,
    ) -> Result<(), proxy::AuthorizationRejectionError> {
        let wl = &ctx.dest_workload;
        let conn = &ctx.conn;
        let state = self.read();

        // We can get policies from namespace, global, and workload...
        let ns = state.policies.get_by_namespace(&wl.namespace);
        let global = state.policies.get_by_namespace(&crate::strng::EMPTY);
        let workload = wl.authorization_policies.iter();

        // Aggregate all of them based on type
        let (all_allow, all_deny): (Vec<_>, Vec<_>) = ns
            .chain(global)
            .chain(workload)
            .filter_map(|k| {
                let pol = state.policies.get(k);
                // Policy not found. This is probably transition state where the policy hasn't been sent
                // by the control plane, or it was just removed.
                if pol.is_none() {
                    warn!("skipping unknown policy {k}");
                }
                pol
            })
            .partition(|p| p.action == rbac::RbacAction::Allow);

        let (deny, deny_dry_run): (Vec<&Authorization>, Vec<&Authorization>) =
            all_deny.iter().partition(|p| !p.dry_run);
        let (allow, allow_dry_run): (Vec<&Authorization>, Vec<&Authorization>) =
            all_allow.iter().partition(|p| !p.dry_run);

        trace!(
            allow = allow.len(),
            deny = deny.len(),
            "checking connection"
        );

        // Allow and deny logic follows https://istio.io/latest/docs/reference/config/security/authorization-policy/

        for pol in deny_dry_run.iter() {
            if pol.matches(conn) {
                authpol_log!(policy = pol.to_key().as_str(), "dry-run: deny policy match");
            }
        }
        // "If there are any DENY policies that match the request, deny the request."
        for pol in deny.iter() {
            if pol.matches(conn) {
                authpol_log!(policy = pol.to_key().as_str(), "deny policy match");
                return Err(proxy::AuthorizationRejectionError::ExplicitlyDenied(
                    pol.namespace.to_owned(),
                    pol.name.to_owned(),
                ));
            } else {
                trace!(policy = pol.to_key().as_str(), "deny policy does not match");
            }
        }
        let mut dry_run_allow_matched = false;
        for pol in allow_dry_run.iter() {
            if pol.matches(conn) {
                dry_run_allow_matched = true;
                authpol_log!(
                    policy = pol.to_key().as_str(),
                    "dry-run: allow policy match"
                );
            }
        }
        if allow.is_empty() && !allow_dry_run.is_empty() && !dry_run_allow_matched {
            // this is going to be an allow, but the conn would be denied if dry-run policies
            // became enforced because none matched
            authpol_log!("dry-run: no allow policies match");
        }
        // "If there are no ALLOW policies for the workload, allow the request."
        if allow.is_empty() {
            authpol_log!("no allow policies, allow");
            return Ok(());
        }
        // "If any of the ALLOW policies match the request, allow the request."
        for pol in allow.iter() {
            if pol.matches(conn) {
                authpol_log!(policy = pol.to_key().as_str(), "allow policy match");
                return Ok(());
            } else {
                trace!(
                    policy = pol.to_key().as_str(),
                    "allow policy does not match"
                );
            }
        }
        // "Deny the request."
        authpol_log!("no allow policies matched");
        Err(proxy::AuthorizationRejectionError::NotAllowed)
    }

    // Select a workload IP, with DNS resolution if needed
    async fn pick_workload_destination_or_resolve(
        &self,
        dst_workload: &Workload,
        src_workload: &Workload,
        original_target_address: SocketAddr,
        ip_family_restriction: Option<IpFamily>,
    ) -> Result<Option<IpAddr>, Error> {
        // If the user requested the pod by a specific IP, use that directly.
        if dst_workload
            .workload_ips
            .contains(&original_target_address.ip())
        {
            return Ok(Some(original_target_address.ip()));
        }
        // They may have 1 or 2 IPs (single/dual stack)
        // Ensure we are meeting the Service family restriction (if any is defined).
        // Otherwise, prefer the same IP family as the original request.
        if let Some(ip) = dst_workload
            .workload_ips
            .iter()
            .filter(|ip| {
                ip_family_restriction
                    .map(|f| f.accepts_ip(**ip))
                    .unwrap_or(true)
            })
            .find_or_first(|ip| ip.is_ipv6() == original_target_address.is_ipv6())
        {
            return Ok(Some(*ip));
        }
        if dst_workload.hostname.is_empty() {
            if dst_workload.network_gateway.is_none() {
                debug!(
                    "workload {} has no suitable workload IPs for routing",
                    dst_workload.name
                );
                return Err(Error::NoValidDestination(Box::new(dst_workload.clone())));
            } else {
                // We can route through network gateway
                return Ok(None);
            }
        }
        let ip = Box::pin(self.resolve_workload_address(
            dst_workload,
            src_workload,
            original_target_address,
        ))
        .await?;
        Ok(Some(ip))
    }

    async fn resolve_workload_address(
        &self,
        workload: &Workload,
        src_workload: &Workload,
        original_target_address: SocketAddr,
    ) -> Result<IpAddr, Error> {
        let labels = OnDemandDnsLabels::new()
            .with_destination(workload)
            .with_source(src_workload);
        self.metrics.record_on_demand_dns(&labels);
        self.resolve_on_demand_dns(workload, original_target_address)
            .await
    }

    async fn resolve_on_demand_dns(
        &self,
        workload: &Workload,
        original_target_address: SocketAddr,
    ) -> Result<IpAddr, Error> {
        let workload_uid = workload.uid.clone();
        let hostname = workload.hostname.clone();
        trace!(%hostname, "starting DNS lookup");

        let resp = match self.dns_resolver.lookup_ip(hostname.as_str()).await {
            Err(err) => {
                warn!(?err,%hostname,"dns lookup failed");
                return Err(Error::NoResolvedAddresses(workload_uid.to_string()));
            }
            Ok(resp) => resp,
        };
        trace!(%hostname, "dns lookup complete {resp:?}");

        let (matching, unmatching): (Vec<_>, Vec<_>) = resp
            .iter()
            .partition(|record| record.is_ipv6() == original_target_address.is_ipv6());
        // Randomly pick an IP, prefer to match the IP family of the downstream request.
        // Without this, we run into trouble in pure v4 or pure v6 environments.
        matching
            .into_iter()
            .choose(&mut rand::rng())
            .or_else(|| unmatching.into_iter().choose(&mut rand::rng()))
            .ok_or_else(|| Error::EmptyResolvedAddresses(workload_uid.to_string()))
    }

    // same as fetch_workload, but if the caller knows the workload is enroute already,
    // will retry on cache miss for a configured amount of time - returning the workload
    // when we get it, or nothing if the timeout is exceeded, whichever happens first
    pub async fn wait_for_workload(
        &self,
        wl: &WorkloadInfo,
        deadline: Duration,
    ) -> Option<Arc<Workload>> {
        debug!(%wl, "wait for workload");

        // Take a watch listener *before* checking state (so we don't miss anything)
        let mut wl_sub = self.read().workloads.new_subscriber();

        debug!(%wl, "got sub, waiting for workload");

        if let Some(wl) = self.find_by_info(wl) {
            return Some(wl);
        }

        // We didn't find the workload we expected, so
        // loop until the subscriber wakes us on new workload,
        // or we hit the deadline timeout and give up
        let timeout = tokio::time::sleep(deadline);
        tokio::pin!(timeout);
        loop {
            tokio::select! {
                _ = &mut timeout => {
                    warn!("timed out waiting for workload '{wl}' from xds");
                    break None;
                },
                _ = wl_sub.changed() => {
                    if let Some(wl) = self.find_by_info(wl) {
                        break Some(wl);
                    }
                }
            }
        }
    }

    /// Finds the workload by workload information, as an arc.
    /// Note: this does not currently support on-demand.
    fn find_by_info(&self, wl: &WorkloadInfo) -> Option<Arc<Workload>> {
        self.read().workloads.find_by_info(wl)
    }

    // fetch_workload_by_address looks up a Workload by address.
    // Note this should never be used to lookup the local workload we are running, only the peer.
    // Since the peer connection may come through gateways, NAT, etc, this should only ever be treated
    // as a best-effort.
    pub async fn fetch_workload_by_address(&self, addr: &NetworkAddress) -> Option<Arc<Workload>> {
        // Wait for it on-demand, *if* needed
        debug!(%addr, "fetch workload");
        if let Some(wl) = self.read().workloads.find_address(addr) {
            return Some(wl);
        }
        if !self.supports_on_demand() {
            return None;
        }
        self.fetch_on_demand(addr.to_string().into()).await;
        self.read().workloads.find_address(addr)
    }

    // only support workload
    pub async fn fetch_workload_by_uid(&self, uid: &Strng) -> Option<Arc<Workload>> {
        // Wait for it on-demand, *if* needed
        debug!(%uid, "fetch workload");
        if let Some(wl) = self.read().workloads.find_uid(uid) {
            return Some(wl);
        }
        if !self.supports_on_demand() {
            return None;
        }
        self.fetch_on_demand(uid.clone()).await;
        self.read().workloads.find_uid(uid)
    }

    pub async fn fetch_upstream(
        &self,
        network: Strng,
        source_workload: &Workload,
        addr: SocketAddr,
        resolution_mode: ServiceResolutionMode,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Option<Upstream>, Error> {
        self.fetch_address(
            &network_addr(network.clone(), addr.ip()),
            Some(&source_workload.namespace),
        )
        .await;
        let upstream = {
            self.read().find_upstream(
                network,
                source_workload,
                addr,
                resolution_mode,
                deprioritized,
            )
            // Drop the lock
        };
        tracing::trace!(%addr, ?upstream, "fetch_upstream");
        self.finalize_upstream(source_workload, addr, upstream)
            .await
    }

    async fn finalize_upstream(
        &self,
        source_workload: &Workload,
        original_target_address: SocketAddr,
        upstream: Option<UpstreamDestination>,
    ) -> Result<Option<Upstream>, Error> {
        let (wl, port, svc) = match upstream {
            Some(UpstreamDestination::UpstreamParts(wl, port, svc)) => (wl, port, svc),
            None | Some(UpstreamDestination::OriginalDestination) => return Ok(None),
        };
        let svc_desc = svc.clone().map(|s| ServiceDescription::from(s.as_ref()));
        let ip_family_restriction = svc.as_ref().and_then(|s| s.ip_families);
        let selected_workload_ip = self
            .pick_workload_destination_or_resolve(
                &wl,
                source_workload,
                original_target_address,
                ip_family_restriction,
            )
            .await?; // if we can't load balance just return the error
        let res = Upstream {
            workload: wl,
            selected_workload_ip,
            port,
            service_sans: svc.map(|s| s.subject_alt_names.clone()).unwrap_or_default(),
            destination_service: svc_desc,
        };
        tracing::trace!(?res, "finalize_upstream");
        Ok(Some(res))
    }

    /// Returns destination address, upstream sans, and final sans, for
    /// connecting to a remote workload through a gateway.
    /// Would be nice to return this as an Upstream, but gateways don't necessarily
    /// have workloads. That is, they could just be IPs without a corresponding workload.
    pub async fn fetch_network_gateway(
        &self,
        gw_address: &GatewayAddress,
        source_workload: &Workload,
        original_destination_address: SocketAddr,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Upstream, Error> {
        let (res, target_address) = match &gw_address.destination {
            Destination::Address(ip) => {
                let addr = SocketAddr::new(ip.address, gw_address.hbone_mtls_port);
                let us = self.state.read().unwrap().find_upstream(
                    ip.network.clone(),
                    source_workload,
                    addr,
                    ServiceResolutionMode::Standard,
                    deprioritized,
                );
                // If the workload references a network gateway by IP, use that IP as the destination.
                // Note this means that an IPv6 call may be translated to IPv4 if the network
                // gateway is specified as an IPv4 address.
                // For this reason, the Hostname method is preferred which can adapt to the callers IP family.
                (us, addr)
            }
            Destination::Hostname(host) => {
                let state = self.read();
                match state.find_hostname(host) {
                    Some(Address::Service(s)) => {
                        let us = state.find_upstream_from_service(
                            source_workload,
                            gw_address.hbone_mtls_port,
                            ServiceResolutionMode::Standard,
                            s,
                            deprioritized,
                        );
                        // For hostname, use the original_destination_address as the target so we can
                        // adapt to the callers IP family.
                        (us, original_destination_address)
                    }
                    Some(Address::Workload(w)) => {
                        let us = Some(UpstreamDestination::UpstreamParts(
                            w,
                            gw_address.hbone_mtls_port,
                            None,
                        ));
                        (us, original_destination_address)
                    }
                    None => {
                        return Err(Error::UnknownNetworkGateway(format!(
                            "network gateway {} not found",
                            host.hostname
                        )));
                    }
                }
            }
        };
        self.finalize_upstream(source_workload, target_address, res)
            .await?
            .ok_or_else(|| {
                Error::UnknownNetworkGateway(format!("network gateway {gw_address:?} not found"))
            })
    }

    async fn fetch_waypoint(
        &self,
        gw_address: &GatewayAddress,
        source_workload: &Workload,
        original_destination_address: SocketAddr,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Upstream, Error> {
        // Waypoint can be referred to by an IP or Hostname.
        // Hostname is preferred as it is a more stable identifier.
        let (res, target_address) = match &gw_address.destination {
            Destination::Address(ip) => {
                let addr = SocketAddr::new(ip.address, gw_address.hbone_mtls_port);
                let us = self.read().find_upstream(
                    ip.network.clone(),
                    source_workload,
                    addr,
                    ServiceResolutionMode::Waypoint,
                    deprioritized,
                );
                // If they referenced a waypoint by IP, use that IP as the destination.
                // Note this means that an IPv6 call may be translated to IPv4 if the waypoint is specified
                // as an IPv4 address.
                // For this reason, the Hostname method is preferred which can adapt to the callers IP family.
                (us, addr)
            }
            Destination::Hostname(host) => {
                let state = self.read();
                match state.find_hostname(host) {
                    Some(Address::Service(s)) => {
                        let us = state.find_upstream_from_service(
                            source_workload,
                            gw_address.hbone_mtls_port,
                            ServiceResolutionMode::Waypoint,
                            s,
                            deprioritized,
                        );
                        // For hostname, use the original_destination_address as the target so we can
                        // adapt to the callers IP family.
                        (us, original_destination_address)
                    }
                    Some(Address::Workload(w)) => {
                        let us = Some(UpstreamDestination::UpstreamParts(
                            w,
                            gw_address.hbone_mtls_port,
                            None,
                        ));
                        (us, original_destination_address)
                    }
                    None => {
                        return Err(Error::UnknownWaypoint(format!(
                            "waypoint {} not found",
                            host.hostname
                        )));
                    }
                }
            }
        };
        self.finalize_upstream(source_workload, target_address, res)
            .await?
            .ok_or_else(|| Error::UnknownWaypoint(format!("waypoint {gw_address:?} not found")))
    }

    pub async fn fetch_service_waypoint(
        &self,
        service: &Service,
        source_workload: &Workload,
        original_destination_address: SocketAddr,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Option<Upstream>, Error> {
        // Choose a weighted waypoint, else fall back to the single
        // `waypoint` field, preserving existing behavior.
        let gw_address = match sample_weighted_waypoint(service, &mut rand::rng()) {
            Some(gw_address) => gw_address,
            None => {
                let Some(gw_address) = &service.waypoint else {
                    // no waypoint
                    return Ok(None);
                };
                gw_address
            }
        };
        self.fetch_waypoint(
            gw_address,
            source_workload,
            original_destination_address,
            deprioritized,
        )
        .await
        .map(Some)
    }

    pub async fn fetch_workload_waypoint(
        &self,
        wl: &Workload,
        source_workload: &Workload,
        original_destination_address: SocketAddr,
        deprioritized: &DeprioritizedEndpoints,
    ) -> Result<Option<Upstream>, Error> {
        let Some(gw_address) = &wl.waypoint else {
            // no waypoint
            return Ok(None);
        };
        self.fetch_waypoint(
            gw_address,
            source_workload,
            original_destination_address,
            deprioritized,
        )
        .await
        .map(Some)
    }

    /// Looks for either a workload or service by the destination. If not found locally,
    /// attempts to fetch on-demand.
    /// If `ns` is provided, prefer a service in that namespace when multiple share the same VIP.
    pub async fn fetch_destination(
        &self,
        dest: &Destination,
        ns: Option<&Strng>,
    ) -> Option<Address> {
        match dest {
            Destination::Address(addr) => self.fetch_address(addr, ns).await,
            Destination::Hostname(hostname) => self.fetch_hostname(hostname).await,
        }
    }

    /// Looks for the given address to find either a workload or service by IP. If not found
    /// locally, attempts to fetch on-demand.
    /// If `ns` is provided, prefer a service in that namespace when multiple share the same VIP.
    pub async fn fetch_address(
        &self,
        network_addr: &NetworkAddress,
        ns: Option<&Strng>,
    ) -> Option<Address> {
        // Wait for it on-demand, *if* needed
        debug!(%network_addr.address, "fetch address");
        if let Some(address) = self.read().find_address(network_addr, ns) {
            return Some(address);
        }
        if !self.supports_on_demand() {
            return None;
        }
        // if both cache not found, start on demand fetch
        self.fetch_on_demand(network_addr.to_string().into()).await;
        self.read().find_address(network_addr, ns)
    }

    /// Looks for the given hostname to find either a workload or service by IP. If not found
    /// locally, attempts to fetch on-demand.
    async fn fetch_hostname(&self, hostname: &NamespacedHostname) -> Option<Address> {
        // Wait for it on-demand, *if* needed
        debug!(%hostname, "fetch hostname");
        if let Some(address) = self.read().find_hostname(hostname) {
            return Some(address);
        }
        if !self.supports_on_demand() {
            return None;
        }
        // if both cache not found, start on demand fetch
        self.fetch_on_demand(hostname.to_string().into()).await;
        self.read().find_hostname(hostname)
    }

    pub fn supports_on_demand(&self) -> bool {
        self.demand.is_some()
    }

    /// fetch_on_demand looks up the provided key on-demand and waits for it to return
    pub async fn fetch_on_demand(&self, key: Strng) {
        if let Some(demand) = &self.demand {
            debug!(%key, "sending demand request");
            Box::pin(
                demand
                    .demand(xds::ADDRESS_TYPE, key.clone())
                    .then(|o| o.recv()),
            )
            .await;
            debug!(%key, "on demand ready");
        }
    }
}

#[derive(Eq, PartialEq, Clone, Copy, Debug)]
pub enum ServiceResolutionMode {
    // We are resolving a normal service
    Standard,
    // We are resolving a waypoint proxy
    Waypoint,
}

#[derive(serde::Serialize)]
pub struct ProxyStateManager {
    #[serde(flatten)]
    state: DemandProxyState,

    #[serde(skip_serializing)]
    xds_client: Option<AdsClient>,
}

impl ProxyStateManager {
    pub async fn new(
        config: Arc<config::Config>,
        xds_metrics: xds::Metrics,
        proxy_metrics: Arc<proxy::Metrics>,
        awaiting_ready: tokio::sync::watch::Sender<()>,
        cert_manager: Arc<SecretManager>,
    ) -> anyhow::Result<ProxyStateManager> {
        let cert_fetcher = cert_fetcher::new(&config, cert_manager);
        let state: Arc<RwLock<ProxyState>> = Arc::new(RwLock::new(ProxyState::new(
            config.local_node.as_ref().map(strng::new),
        )));
        let xds_client = if config.xds_address.is_some() {
            let updater = ProxyStateUpdater::new(state.clone(), cert_fetcher.clone());
            let tls_client_fetcher = Box::new(tls::ControlPlaneAuthentication::RootCert(
                config.xds_root_cert.clone(),
            ));
            Some(
                xds::Config::new(config.clone(), tls_client_fetcher)
                    .with_watched_handler::<XdsAddress>(xds::ADDRESS_TYPE, updater.clone())
                    .with_watched_handler::<XdsAuthorization>(xds::AUTHORIZATION_TYPE, updater)
                    .build(xds_metrics, awaiting_ready),
            )
        } else {
            None
        };
        if let Some(cfg) = &config.local_xds_config {
            let local_client = LocalClient {
                local_node: config.local_node.as_ref().map(strng::new),
                cfg: cfg.clone(),
                state: state.clone(),
                cert_fetcher,
            };
            local_client.run().await?;
        }
        let demand = xds_client.as_ref().and_then(AdsClient::demander);
        Ok(ProxyStateManager {
            xds_client,
            state: DemandProxyState::new(
                state,
                demand,
                config.dns_resolver_cfg.clone(),
                config.dns_resolver_opts.clone(),
                proxy_metrics,
            ),
        })
    }

    pub fn state(&self) -> DemandProxyState {
        self.state.clone()
    }

    pub async fn run(self) -> anyhow::Result<()> {
        match self.xds_client {
            Some(xds) => xds.run().await.map_err(|e| anyhow::anyhow!(e)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::state::service::{EndpointSet, LoadBalancer, LoadBalancerHealthPolicy};
    use crate::state::workload::{HealthStatus, Locality};
    use prometheus_client::registry::Registry;
    use rbac::StringMatch;
    use std::cmp::max;
    use std::collections::HashSet;
    use std::{net::Ipv4Addr, net::SocketAddrV4, time::Duration};

    use self::workload::{ApplicationTunnel, application_tunnel::Protocol as AppProtocol};

    use super::*;
    use crate::test_helpers::helpers::initialize_telemetry;

    use crate::{strng, test_helpers};
    use test_case::test_case;

    #[test]
    fn test_sample_weighted_waypoint() {
        use crate::state::service::WeightedWaypoint;
        let ga = |ip: &str| GatewayAddress {
            destination: Destination::Address(NetworkAddress {
                network: "".into(),
                address: ip.parse().unwrap(),
            }),
            hbone_mtls_port: 15008,
        };
        let svc = |waypoint: Option<GatewayAddress>, weighted: Vec<WeightedWaypoint>| Service {
            waypoint,
            weighted_waypoints: weighted,
            ..test_helpers::mock_default_service()
        };
        let a = ga("10.0.0.1");
        let b = ga("10.0.0.2");
        // Seed deterministically so the distribution assertion below cannot flake.
        use rand::SeedableRng;
        let mut rng = rand::rngs::SmallRng::seed_from_u64(0);

        // No weighted set -> None (caller falls back to the single `waypoint` field).
        assert_eq!(sample_weighted_waypoint(&svc(None, vec![]), &mut rng), None);

        // A zero-weight entry is never selected: [100, 0] always picks the first (primary).
        let primary_only = svc(
            None,
            vec![
                WeightedWaypoint {
                    destination: a.clone(),
                    weight: 100,
                },
                WeightedWaypoint {
                    destination: b.clone(),
                    weight: 0,
                },
            ],
        );
        for _ in 0..50 {
            assert_eq!(sample_weighted_waypoint(&primary_only, &mut rng), Some(&a));
        }

        // [0, 100] always picks the second (canary fully promoted).
        let canary_only = svc(
            None,
            vec![
                WeightedWaypoint {
                    destination: a.clone(),
                    weight: 0,
                },
                WeightedWaypoint {
                    destination: b.clone(),
                    weight: 100,
                },
            ],
        );
        for _ in 0..50 {
            assert_eq!(sample_weighted_waypoint(&canary_only, &mut rng), Some(&b));
        }

        // All-zero weights are not samplable -> None (fall back to primary).
        let all_zero = svc(
            Some(a.clone()),
            vec![
                WeightedWaypoint {
                    destination: a.clone(),
                    weight: 0,
                },
                WeightedWaypoint {
                    destination: b.clone(),
                    weight: 0,
                },
            ],
        );
        assert_eq!(sample_weighted_waypoint(&all_zero, &mut rng), None);

        // A genuine split tracks the configured weights across many samples.
        // 75/25 is asymmetric so the assertion would catch a swapped or ignored weight.
        let split = svc(
            None,
            vec![
                WeightedWaypoint {
                    destination: a.clone(),
                    weight: 75,
                },
                WeightedWaypoint {
                    destination: b.clone(),
                    weight: 25,
                },
            ],
        );
        let n = 10_000;
        let (mut count_a, mut count_b) = (0, 0);
        for _ in 0..n {
            match sample_weighted_waypoint(&split, &mut rng) {
                Some(x) if *x == a => count_a += 1,
                Some(x) if *x == b => count_b += 1,
                other => panic!("unexpected selection: {other:?}"),
            }
        }
        // Expect ~75/25. With a fixed seed and a wide tolerance this is stable, not statistical.
        let frac_a = count_a as f64 / n as f64;
        assert!(
            (0.70..0.80).contains(&frac_a),
            "expected ~75% for a, got {frac_a} (a={count_a}, b={count_b})"
        );
    }

    #[tokio::test]
    async fn test_wait_for_workload() {
        let mut state = ProxyState::new(None);
        let delayed_wl = Arc::new(test_helpers::test_default_workload());
        state.workloads.insert(delayed_wl.clone());

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        let mock_proxy_state = DemandProxyState::new(
            Arc::new(RwLock::new(state)),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        );

        let want = WorkloadInfo {
            name: delayed_wl.name.to_string(),
            namespace: delayed_wl.namespace.to_string(),
            service_account: delayed_wl.service_account.to_string(),
        };

        test_helpers::assert_eventually(
            Duration::from_secs(1),
            || mock_proxy_state.wait_for_workload(&want, Duration::from_millis(50)),
            Some(delayed_wl),
        )
        .await;
    }

    #[tokio::test]
    async fn test_wait_for_workload_delay_fails() {
        let state = ProxyState::new(None);

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        let mock_proxy_state = DemandProxyState::new(
            Arc::new(RwLock::new(state)),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        );

        let want = WorkloadInfo {
            name: "fake".to_string(),
            namespace: "fake".to_string(),
            service_account: "fake".to_string(),
        };

        test_helpers::assert_eventually(
            Duration::from_millis(10),
            || mock_proxy_state.wait_for_workload(&want, Duration::from_millis(5)),
            None,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_wait_for_workload_eventually() {
        initialize_telemetry();
        let state = ProxyState::new(None);
        let wrap_state = Arc::new(RwLock::new(state));
        let not_delayed_wl = Arc::new(Workload {
            workload_ips: vec!["1.2.3.4".parse().unwrap()],
            uid: "uid".into(),
            name: "n".into(),
            namespace: "ns".into(),
            ..test_helpers::test_default_workload()
        });
        let delayed_wl = Arc::new(test_helpers::test_default_workload());

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        let mock_proxy_state = DemandProxyState::new(
            wrap_state.clone(),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        );

        // Some from Address
        let want = WorkloadInfo {
            name: delayed_wl.name.to_string(),
            namespace: delayed_wl.namespace.to_string(),
            service_account: delayed_wl.service_account.to_string(),
        };

        let expected_wl = delayed_wl.clone();
        let t = tokio::spawn(async move {
            test_helpers::assert_eventually(
                Duration::from_millis(500),
                || mock_proxy_state.wait_for_workload(&want, Duration::from_millis(250)),
                Some(expected_wl),
            )
            .await;
        });
        // Send the wrong workload through
        wrap_state.write().unwrap().workloads.insert(not_delayed_wl);
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Send the correct workload through
        wrap_state.write().unwrap().workloads.insert(delayed_wl);
        t.await.expect("should not fail");
    }

    #[tokio::test]
    async fn lookup_address() {
        let mut state = ProxyState::new(None);
        state
            .workloads
            .insert(Arc::new(test_helpers::test_default_workload()));
        state.services.insert(test_helpers::mock_default_service());

        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        let mock_proxy_state = DemandProxyState::new(
            Arc::new(RwLock::new(state)),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        );

        // Some from Address
        let dst = Destination::Address(NetworkAddress {
            network: strng::EMPTY,
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        });
        test_helpers::assert_eventually(
            Duration::from_secs(5),
            || mock_proxy_state.fetch_destination(&dst, None),
            Some(Address::Workload(Arc::new(
                test_helpers::test_default_workload(),
            ))),
        )
        .await;

        // Some from Hostname
        let dst = Destination::Hostname(NamespacedHostname {
            namespace: "default".into(),
            hostname: "defaulthost".into(),
        });
        test_helpers::assert_eventually(
            Duration::from_secs(5),
            || mock_proxy_state.fetch_destination(&dst, None),
            Some(Address::Service(Arc::new(
                test_helpers::mock_default_service(),
            ))),
        )
        .await;

        // None from Address
        let dst = Destination::Address(NetworkAddress {
            network: "".into(),
            address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        });
        test_helpers::assert_eventually(
            Duration::from_secs(5),
            || mock_proxy_state.fetch_destination(&dst, None),
            None,
        )
        .await;

        // None from Hostname
        let dst = Destination::Hostname(NamespacedHostname {
            namespace: "default".into(),
            hostname: "nothost".into(),
        });
        test_helpers::assert_eventually(
            Duration::from_secs(5),
            || mock_proxy_state.fetch_destination(&dst, None),
            None,
        )
        .await;
    }

    enum PortMappingTestCase {
        EndpointMapping,
        ServiceMapping,
        AppTunnel,
    }

    impl PortMappingTestCase {
        fn service_mapping(&self) -> HashMap<u16, u16> {
            if let PortMappingTestCase::ServiceMapping = self {
                return HashMap::from([(80, 8080)]);
            }
            HashMap::from([(80, 0)])
        }

        fn endpoint_mapping(&self) -> HashMap<u16, u16> {
            if let PortMappingTestCase::EndpointMapping = self {
                return HashMap::from([(80, 9090)]);
            }
            HashMap::from([])
        }

        fn app_tunnel(&self) -> Option<ApplicationTunnel> {
            if let PortMappingTestCase::AppTunnel = self {
                return Some(ApplicationTunnel {
                    protocol: AppProtocol::PROXY,
                    port: Some(15088),
                });
            }
            None
        }

        fn expected_port(&self) -> u16 {
            match self {
                PortMappingTestCase::ServiceMapping => 8080,
                PortMappingTestCase::EndpointMapping => 9090,
                _ => 80,
            }
        }
    }

    #[test_case(PortMappingTestCase::EndpointMapping; "ep mapping")]
    #[test_case(PortMappingTestCase::ServiceMapping; "svc mapping")]
    #[test_case(PortMappingTestCase::AppTunnel; "app tunnel")]
    #[tokio::test]
    async fn find_upstream_port_mappings(tc: PortMappingTestCase) {
        initialize_telemetry();
        let wl = Workload {
            uid: "cluster1//v1/Pod/default/ep_no_port_mapping".into(),
            name: "ep_no_port_mapping".into(),
            namespace: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))],
            application_tunnel: tc.app_tunnel(),
            ..test_helpers::test_default_workload()
        };
        let svc = Service {
            name: "test-svc".into(),
            hostname: "example.com".into(),
            namespace: "default".into(),
            vips: vec![NetworkAddress {
                address: "10.0.0.1".parse().unwrap(),
                network: "".into(),
            }],
            endpoints: EndpointSet::from_list([Endpoint {
                workload_uid: "cluster1//v1/Pod/default/ep_no_port_mapping".into(),
                port: tc.endpoint_mapping(),
                status: HealthStatus::Healthy,
            }]),
            ports: tc.service_mapping(),
            ..test_helpers::mock_default_service()
        };

        let mut state = ProxyState::new(None);
        state.workloads.insert(wl.clone().into());
        state.services.insert(svc);

        let mode = match tc {
            PortMappingTestCase::AppTunnel => ServiceResolutionMode::Waypoint,
            _ => ServiceResolutionMode::Standard,
        };

        let port = match state.find_upstream(
            "".into(),
            &wl,
            "10.0.0.1:80".parse().unwrap(),
            mode,
            &Default::default(),
        ) {
            Some(UpstreamDestination::UpstreamParts(_, port, _)) => port,
            _ => panic!("upstream to be found"),
        };

        assert_eq!(port, tc.expected_port());
    }

    fn create_workload(dest_uid: u8) -> Workload {
        Workload {
            name: "test".into(),
            namespace: format!("ns{dest_uid}").into(),
            trust_domain: "cluster.local".into(),
            service_account: "defaultacct".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, dest_uid))],
            uid: format!("{dest_uid}").into(),
            ..test_helpers::test_default_workload()
        }
    }

    fn get_workload(state: &DemandProxyState, dest_uid: u8) -> Arc<Workload> {
        let key: Strng = format!("{dest_uid}").into();
        state.read().workloads.by_uid[&key].clone()
    }

    fn get_rbac_context(
        state: &DemandProxyState,
        dest_uid: u8,
        src_svc_acct: &str,
    ) -> crate::state::ProxyRbacContext {
        let key: Strng = format!("{dest_uid}").into();
        let workload = &state.read().workloads.by_uid[&key];
        crate::state::ProxyRbacContext {
            conn: rbac::Connection {
                src_identity: Some(Identity::Spiffe {
                    trust_domain: "cluster.local".into(),
                    namespace: "default".into(),
                    service_account: src_svc_acct.to_string().into(),
                }),
                src: std::net::SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(192, 168, 1, 1),
                    1234,
                )),
                dst_network: "".into(),
                dst: SocketAddr::new(workload.workload_ips[0], 8080),
            },
            dest_workload: get_workload(state, dest_uid),
        }
    }
    fn create_state(state: ProxyState) -> DemandProxyState {
        let mut registry = Registry::default();
        let metrics = Arc::new(crate::proxy::Metrics::new(&mut registry));
        DemandProxyState::new(
            Arc::new(RwLock::new(state)),
            None,
            ResolverConfig::default(),
            ResolverOpts::default(),
            metrics,
        )
    }

    fn create_dry_run_wildcard_rbac_policy(action: rbac::RbacAction) -> rbac::Authorization {
        rbac::Authorization {
            action,
            namespace: "ns1".into(),
            name: "wildcard".into(),
            rules: vec![vec![]],
            scope: rbac::RbacScope::Namespace,
            dry_run: true,
        }
    }

    // test that we confirm with https://istio.io/latest/docs/reference/config/security/authorization-policy/.
    // We don't test #1 as ztunnel doesn't support custom policies.
    // 1. If there are any CUSTOM policies that match the request, evaluate and deny the request if the evaluation result is deny.
    // 2. If there are any DENY policies that match the request, deny the request.
    // 3. If there are no ALLOW policies for the workload, allow the request.
    // 4. If any of the ALLOW policies match the request, allow the request.
    // 5. Deny the request.
    #[tokio::test]
    async fn assert_rbac_logic_deny_allow() {
        let mut state = ProxyState::new(None);
        state.workloads.insert(Arc::new(create_workload(1)));
        state.workloads.insert(Arc::new(create_workload(2)));
        // Dry run policies should have no effect.
        state.policies.insert(
            "wildcard-allow".into(),
            create_dry_run_wildcard_rbac_policy(rbac::RbacAction::Allow),
        );
        state.policies.insert(
            "wildcard-deny".into(),
            create_dry_run_wildcard_rbac_policy(rbac::RbacAction::Deny),
        );
        state.policies.insert(
            "allow".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Allow,
                namespace: "ns1".into(),
                name: "foo".into(),
                rules: vec![
                    // rule1:
                    vec![
                        // from:
                        vec![rbac::RbacMatch {
                            principals: vec![StringMatch::Exact(
                                "cluster.local/ns/default/sa/defaultacct".into(),
                            )],
                            ..Default::default()
                        }],
                    ],
                ],
                scope: rbac::RbacScope::Namespace,
                dry_run: false,
            },
        );
        state.policies.insert(
            "deny".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Deny,
                namespace: "ns1".into(),
                name: "deny".into(),
                rules: vec![
                    // rule1:
                    vec![
                        // from:
                        vec![rbac::RbacMatch {
                            principals: vec![StringMatch::Exact(
                                "cluster.local/ns/default/sa/denyacct".into(),
                            )],
                            ..Default::default()
                        }],
                    ],
                ],
                scope: rbac::RbacScope::Namespace,
                dry_run: false,
            },
        );

        let mock_proxy_state = create_state(state);

        // test workload in ns2. this should work as ns2 doesn't have any policies. this tests:
        // 3. If there are no ALLOW policies for the workload, allow the request.
        assert!(
            mock_proxy_state
                .assert_rbac(&get_rbac_context(&mock_proxy_state, 2, "not-defaultacct"))
                .await
                .is_ok()
        );

        let ctx = get_rbac_context(&mock_proxy_state, 1, "defaultacct");
        // 4. if any allow policies match, allow
        assert!(mock_proxy_state.assert_rbac(&ctx).await.is_ok());

        {
            // test a src workload with unknown svc account. this should fail as we have allow policies,
            // but they don't match.
            // 5. deny the request
            let mut ctx = ctx.clone();
            ctx.conn.src_identity = Some(Identity::Spiffe {
                trust_domain: "cluster.local".into(),
                namespace: "default".into(),
                service_account: "not-defaultacct".into(),
            });

            assert_eq!(
                mock_proxy_state.assert_rbac(&ctx).await.err().unwrap(),
                proxy::AuthorizationRejectionError::NotAllowed
            );
        }
        {
            let mut ctx = ctx.clone();
            ctx.conn.src_identity = Some(Identity::Spiffe {
                trust_domain: "cluster.local".into(),
                namespace: "default".into(),
                service_account: "denyacct".into(),
            });

            // 2. If there are any DENY policies that match the request, deny the request.
            assert_eq!(
                mock_proxy_state.assert_rbac(&ctx).await.err().unwrap(),
                proxy::AuthorizationRejectionError::ExplicitlyDenied("ns1".into(), "deny".into())
            );
        }
    }

    #[test_case(false; "enforced")]
    #[test_case(true; "dry run")]
    #[tokio::test]
    async fn assert_rbac_deny_with_http_when(dry_run: bool) {
        use crate::xds::istio::security;

        let from_namespace = |namespace: &str| security::Clause {
            matches: vec![security::Match {
                namespaces: vec![security::StringMatch {
                    match_type: Some(security::string_match::MatchType::Exact(namespace.into())),
                }],
                ..Default::default()
            }],
        };
        // Istiod strips HTTP attributes from DENY rules, leaving an empty match
        // for the `when` condition in the second rule:
        // - from: [{source: {namespaces: [staging]}}]
        // - from: [{source: {namespaces: [pci]}}]
        //   when: [{key: "request.headers[x-canary]", values: ["true"]}]
        let policy = Authorization::try_from(XdsAuthorization {
            name: "deny".into(),
            namespace: "ns1".into(),
            scope: security::Scope::Namespace.into(),
            action: security::Action::Deny.into(),
            rules: vec![
                security::Rule {
                    clauses: vec![from_namespace("staging")],
                },
                security::Rule {
                    clauses: vec![
                        from_namespace("pci"),
                        security::Clause {
                            matches: vec![security::Match::default()],
                        },
                    ],
                },
            ],
            dry_run,
            ..Default::default()
        })
        .unwrap();
        let mut state = ProxyState::new(None);
        state.workloads.insert(Arc::new(create_workload(1)));
        state.policies.insert(policy.to_key(), policy);
        // A matching DENY must take precedence over an explicit ALLOW.
        let allow = Authorization {
            name: "allow".into(),
            dry_run: false,
            ..create_dry_run_wildcard_rbac_policy(rbac::RbacAction::Allow)
        };
        state.policies.insert(allow.to_key(), allow);
        let state = create_state(state);

        for namespace in [Some("staging"), Some("pci"), Some("other"), None] {
            let mut ctx = get_rbac_context(&state, 1, "defaultacct");
            ctx.conn.src_identity = namespace.map(|namespace| Identity::Spiffe {
                trust_domain: "cluster.local".into(),
                namespace: namespace.into(),
                service_account: "defaultacct".into(),
            });
            let expected = if !dry_run && matches!(namespace, Some("staging" | "pci")) {
                Err(proxy::AuthorizationRejectionError::ExplicitlyDenied(
                    "ns1".into(),
                    "deny".into(),
                ))
            } else {
                Ok(())
            };
            assert_eq!(state.assert_rbac(&ctx).await, expected, "{namespace:?}");
        }
    }

    #[tokio::test]
    async fn assert_rbac_with_dest_workload_info() {
        let mut state = ProxyState::new(None);
        state.workloads.insert(Arc::new(create_workload(1)));

        let mock_proxy_state = create_state(state);

        let ctx = get_rbac_context(&mock_proxy_state, 1, "defaultacct");
        assert!(mock_proxy_state.assert_rbac(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn assert_rbac_dry_run_with_real_policies() {
        initialize_telemetry();
        crate::telemetry::set_level(true, "debug").ok();

        let mut state = ProxyState::new(None);
        state.workloads.insert(Arc::new(create_workload(1)));

        // Real deny policy that matches denyacct
        state.policies.insert(
            "real-deny".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Deny,
                namespace: "ns1".into(),
                name: "real-deny".into(),
                rules: vec![vec![vec![rbac::RbacMatch {
                    principals: vec![StringMatch::Exact(
                        "cluster.local/ns/default/sa/denyacct".into(),
                    )],
                    ..Default::default()
                }]]],
                scope: rbac::RbacScope::Namespace,
                dry_run: false,
            },
        );

        // Dry-run deny policy that matches both defaultacct and denyacct
        state.policies.insert(
            "dry-run-deny".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Deny,
                namespace: "ns1".into(),
                name: "dry-run-deny".into(),
                rules: vec![
                    vec![vec![rbac::RbacMatch {
                        principals: vec![StringMatch::Exact(
                            "cluster.local/ns/default/sa/defaultacct".into(),
                        )],
                        ..Default::default()
                    }]],
                    vec![vec![rbac::RbacMatch {
                        principals: vec![StringMatch::Exact(
                            "cluster.local/ns/default/sa/denyacct".into(),
                        )],
                        ..Default::default()
                    }]],
                ],
                scope: rbac::RbacScope::Namespace,
                dry_run: true,
            },
        );

        // Real allow policy that matches defaultacct
        state.policies.insert(
            "real-allow".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Allow,
                namespace: "ns1".into(),
                name: "real-allow".into(),
                rules: vec![vec![vec![rbac::RbacMatch {
                    principals: vec![StringMatch::Exact(
                        "cluster.local/ns/default/sa/defaultacct".into(),
                    )],
                    ..Default::default()
                }]]],
                scope: rbac::RbacScope::Namespace,
                dry_run: false,
            },
        );

        // Dry-run allow policy that matches defaultacct
        state.policies.insert(
            "dry-run-allow".into(),
            rbac::Authorization {
                action: rbac::RbacAction::Allow,
                namespace: "ns1".into(),
                name: "dry-run-allow".into(),
                rules: vec![vec![vec![rbac::RbacMatch {
                    principals: vec![StringMatch::Exact(
                        "cluster.local/ns/default/sa/defaultacct".into(),
                    )],
                    ..Default::default()
                }]]],
                scope: rbac::RbacScope::Namespace,
                dry_run: true,
            },
        );

        let mock_proxy_state = create_state(state);

        let ctx = get_rbac_context(&mock_proxy_state, 1, "defaultacct");
        assert!(mock_proxy_state.assert_rbac(&ctx).await.is_ok());

        crate::telemetry::testing::assert_contains(std::collections::HashMap::from([
            ("policy", "ns1/dry-run-deny"),
            ("message", "dry-run: deny policy match"),
        ]));
        crate::telemetry::testing::assert_contains(std::collections::HashMap::from([
            ("policy", "ns1/dry-run-allow"),
            ("message", "dry-run: allow policy match"),
        ]));
    }

    #[tokio::test]
    async fn test_load_balance() {
        initialize_telemetry();
        let mut state = ProxyState::new(None);
        let wl_no_locality = Workload {
            uid: "cluster1//v1/Pod/default/wl_no_locality".into(),
            name: "wl_no_locality".into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))],
            network: "network".into(),
            ..test_helpers::test_default_workload()
        };
        let wl_match = Workload {
            uid: "cluster1//v1/Pod/default/wl_match".into(),
            name: "wl_match".into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2))],
            network: "network".into(),
            locality: Locality {
                region: "reg".into(),
                zone: "zone".into(),
                subzone: "".into(),
            },
            ..test_helpers::test_default_workload()
        };
        let wl_almost = Workload {
            uid: "cluster1//v1/Pod/default/wl_almost".into(),
            name: "wl_almost".into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, 3))],
            network: "network".into(),
            locality: Locality {
                region: "reg".into(),
                zone: "not-zone".into(),
                subzone: "".into(),
            },
            ..test_helpers::test_default_workload()
        };
        let wl_other = Workload {
            uid: "cluster1//v1/Pod/default/wl_other".into(),
            name: "wl_other".into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, 5))],
            network: "other".into(),
            locality: Locality {
                region: "reg".into(),
                zone: "zone".into(),
                subzone: "".into(),
            },
            ..test_helpers::test_default_workload()
        };
        let wl_empty_ip = Workload {
            uid: "cluster1//v1/Pod/default/wl_empty_ip".into(),
            name: "wl_empty_ip".into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![], // none!
            network: "network".into(),
            locality: Locality {
                region: "reg".into(),
                zone: "zone".into(),
                subzone: "".into(),
            },
            ..test_helpers::test_default_workload()
        };

        let endpoints = EndpointSet::from_list([
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/ep_almost".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/wl_match".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/wl_almost".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/wl_no_locality".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/wl_other".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
            Endpoint {
                workload_uid: "cluster1//v1/Pod/default/wl_empty_ip".into(),
                port: HashMap::from([(80u16, 80u16)]),
                status: HealthStatus::Healthy,
            },
        ]);
        let strict_svc = Service {
            endpoints: endpoints.clone(),
            load_balancer: Some(LoadBalancer {
                mode: LoadBalancerMode::Strict,
                routing_preferences: vec![
                    LoadBalancerScopes::Network,
                    LoadBalancerScopes::Region,
                    LoadBalancerScopes::Zone,
                ],
                health_policy: LoadBalancerHealthPolicy::OnlyHealthy,
            }),
            ports: HashMap::from([(80u16, 80u16)]),
            ..test_helpers::mock_default_service()
        };
        let failover_svc = Service {
            endpoints,
            load_balancer: Some(LoadBalancer {
                mode: LoadBalancerMode::Failover,
                routing_preferences: vec![
                    LoadBalancerScopes::Network,
                    LoadBalancerScopes::Region,
                    LoadBalancerScopes::Zone,
                ],
                health_policy: LoadBalancerHealthPolicy::OnlyHealthy,
            }),
            ports: HashMap::from([(80u16, 80u16)]),
            ..test_helpers::mock_default_service()
        };
        state.workloads.insert(Arc::new(wl_match.clone()));
        state.workloads.insert(Arc::new(wl_almost.clone()));
        state.workloads.insert(Arc::new(wl_no_locality.clone()));
        state.workloads.insert(Arc::new(wl_other.clone()));
        state.workloads.insert(Arc::new(wl_empty_ip.clone()));
        state.services.insert(strict_svc.clone());
        state.services.insert(failover_svc.clone());

        let assert_endpoint = |src: &Workload, svc: &Service, workloads: Vec<&str>, desc: &str| {
            let want: Vec<String> = workloads.iter().map(ToString::to_string).collect();
            let tries = max(1, workloads.len() * 10);
            let mut gots = HashSet::new();
            for _ in 0..tries {
                let got = state
                    .load_balance(
                        src,
                        svc,
                        80,
                        ServiceResolutionMode::Standard,
                        &Default::default(),
                    )
                    .map(|(ep, _)| ep.workload_uid.to_string());
                if workloads.is_empty() {
                    assert!(got.is_none(), "{} {:?}", desc, got);
                } else {
                    gots.insert(got.unwrap());
                }
            }
            assert_eq!(HashSet::from_iter(want), gots, "{}", desc);
        };
        let assert_not_endpoint =
            |src: &Workload, svc: &Service, uid: &str, tries: usize, desc: &str| {
                for _ in 0..tries {
                    let got = state
                        .load_balance(
                            src,
                            svc,
                            80,
                            ServiceResolutionMode::Standard,
                            &Default::default(),
                        )
                        .map(|(ep, _)| ep.workload_uid.as_str());
                    assert!(got != Some(uid), "{}", desc);
                }
            };

        assert_endpoint(
            &Workload {
                ..test_helpers::test_default_workload()
            },
            &strict_svc,
            vec![],
            "strict no match should not select",
        );
        assert_endpoint(
            &wl_match,
            &strict_svc,
            vec!["cluster1//v1/Pod/default/wl_match"],
            "strict match",
        );

        assert_endpoint(
            &Workload {
                network: "no-match".into(),
                locality: Locality {
                    region: "no-match".into(),
                    zone: "no-match".into(),
                    subzone: "".into(),
                },
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            vec![
                "cluster1//v1/Pod/default/wl_match",
                "cluster1//v1/Pod/default/wl_almost",
                "cluster1//v1/Pod/default/wl_no_locality",
                "cluster1//v1/Pod/default/wl_other",
            ],
            "failover no match can select any endpoint",
        );
        assert_endpoint(
            &Workload {
                network: "network".into(),
                locality: Locality {
                    region: "reg".into(),
                    zone: "zone".into(),
                    subzone: "".into(),
                },
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            vec!["cluster1//v1/Pod/default/wl_match"],
            "failover matches network+region+zone",
        );
        assert_endpoint(
            &Workload {
                network: "network".into(),
                locality: Locality {
                    region: "reg".into(),
                    zone: "".into(),
                    subzone: "".into(),
                },
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            vec![
                "cluster1//v1/Pod/default/wl_match",
                "cluster1//v1/Pod/default/wl_almost",
            ],
            "failover matches network+region",
        );
        assert_endpoint(
            &Workload {
                network: "network".into(),
                locality: Locality {
                    region: "no-match".into(),
                    zone: "no-match".into(),
                    subzone: "".into(),
                },
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            vec![
                "cluster1//v1/Pod/default/wl_match",
                "cluster1//v1/Pod/default/wl_almost",
                "cluster1//v1/Pod/default/wl_no_locality",
            ],
            "failover matches network",
        );
        assert_endpoint(
            &Workload {
                network: "no-match".into(),
                locality: Locality {
                    region: "reg".into(),
                    zone: "zone".into(),
                    subzone: "".into(),
                },
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            vec![
                "cluster1//v1/Pod/default/wl_match",
                "cluster1//v1/Pod/default/wl_other",
            ],
            "failover matches region+zone",
        );
        assert_not_endpoint(
            &Workload {
                ..test_helpers::test_default_workload()
            },
            &failover_svc,
            "cluster1//v1/Pod/default/wl_empty_ip",
            10,
            "failover never selects missing ip",
        );
    }

    #[test]
    fn draining_endpoints_expire() {
        let draining = Arc::new(DrainingEndpoints::default());
        let current = || DeprioritizedEndpoints {
            draining: draining.snapshot(),
            ..Default::default()
        };
        assert!(current().is_empty());
        draining.mark(
            strng::new("fresh"),
            DrainSignal::response_header,
            Duration::from_secs(10),
        );
        // A zero TTL is already expired by the time anything reads it.
        draining.mark(
            strng::new("stale"),
            DrainSignal::response_header,
            Duration::ZERO,
        );
        let d = current();
        assert!(d.contains(&strng::new("fresh")));
        assert!(!d.contains(&strng::new("stale")));
        // Taking the snapshot pruned the expired entry.
        assert_eq!(draining.snapshot().len(), 1);

        let draining = Arc::new(DrainingEndpoints::default());
        draining.mark(
            strng::new("stale"),
            DrainSignal::response_header,
            Duration::ZERO,
        );
        assert!(draining.snapshot().is_empty());
    }

    #[test]
    fn draining_mark_skips_fresh_entry() {
        let draining = DrainingEndpoints::default();
        draining.mark(
            strng::new("a"),
            DrainSignal::response_header,
            Duration::from_secs(10),
        );
        let before = draining.snapshot();
        draining.mark(
            strng::new("a"),
            DrainSignal::response_header,
            Duration::from_secs(10),
        );
        // Still within half the TTL, so the map was not rebuilt.
        assert!(Arc::ptr_eq(&before, &draining.snapshot()));
    }

    #[test]
    fn draining_marks_are_counted() {
        use DrainMarkResult::{added, extended};
        use DrainSignal::{goaway, response_header};
        let a = strng::new("a");
        let draining = DrainingEndpoints::default();
        draining.mark(a.clone(), goaway, Duration::from_secs(2));
        // Still fresh: no change, not counted.
        draining.mark(a.clone(), goaway, Duration::from_secs(2));
        draining.mark(a.clone(), response_header, Duration::from_secs(10));
        assert_eq!(draining.mark_count(goaway, added), 1);
        assert_eq!(draining.mark_count(goaway, extended), 0);
        assert_eq!(draining.mark_count(response_header, added), 0);
        assert_eq!(draining.mark_count(response_header, extended), 1);
    }

    #[test]
    fn draining_mark_extends_but_never_shortens() {
        let a = strng::new("a");
        let expires = |draining: &DrainingEndpoints| draining.snapshot()[&a];
        let short = Duration::from_secs(2);
        let long = Duration::from_secs(10);

        let draining = DrainingEndpoints::default();
        draining.mark(a.clone(), DrainSignal::response_header, short);
        let brief = expires(&draining);
        draining.mark(a.clone(), DrainSignal::response_header, long);
        assert!(expires(&draining) > brief + Duration::from_secs(5));

        let full = expires(&draining);
        draining.mark(a.clone(), DrainSignal::response_header, short);
        assert_eq!(expires(&draining), full);
    }

    #[test]
    fn draining_stale_prune_preserves_a_concurrent_mark() {
        let draining = DrainingEndpoints::default();
        draining.mark(strng::new("expired"), DrainSignal::goaway, Duration::ZERO);
        // Capture a reader's snapshot before another thread publishes a mark.
        let previous = draining.snapshot.read().unwrap().clone();
        let pruned = Arc::new(DrainingEndpoints::live(
            &previous,
            std::time::Instant::now(),
        ));
        assert!(pruned.is_empty());

        draining.mark(
            strng::new("new"),
            DrainSignal::goaway,
            Duration::from_secs(10),
        );
        assert!(!draining.try_publish_prune(&previous, pruned));
        let current = draining.snapshot();
        assert_eq!(current.len(), 1);
        assert!(current.contains_key(&strng::new("new")));
        // Publishing and pruning must not mutate snapshots already held by connections.
        assert!(previous.contains_key(&strng::new("expired")));
        assert!(!previous.contains_key(&strng::new("new")));
    }

    #[test]
    fn draining_concurrent_marks_are_not_lost_or_double_counted() {
        let draining = DrainingEndpoints::default();
        let uids: Vec<_> = (0..256).map(|i| strng::format!("workload-{i}")).collect();
        let start = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            for writer in 0..4 {
                let draining = &draining;
                let uids = &uids;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    // Each writer starts on a different UID, then overlaps the others.
                    for index in 0..uids.len() {
                        let uid = &uids[(index + writer * 64) % uids.len()];
                        draining.mark(
                            uid.clone(),
                            DrainSignal::response_header,
                            Duration::from_secs(60),
                        );
                        assert!(draining.snapshot().contains_key(uid));
                    }
                });
            }
            start.wait();
            for _ in 0..256 {
                let _ = draining.snapshot();
            }
        });
        let current = draining.snapshot();
        assert_eq!(current.len(), uids.len());
        assert!(uids.iter().all(|uid| current.contains_key(uid)));
        assert_eq!(
            draining.mark_count(DrainSignal::response_header, DrainMarkResult::added),
            256
        );
        assert_eq!(
            draining.mark_count(DrainSignal::response_header, DrainMarkResult::extended),
            0
        );
    }

    #[test]
    fn draining_refresh_preserves_existing_snapshot() {
        let draining = DrainingEndpoints::default();
        let uid = strng::new("workload");
        draining.mark(uid.clone(), DrainSignal::goaway, Duration::from_secs(2));
        let before = draining.snapshot();
        let expiry = before[&uid];
        draining.mark(
            uid.clone(),
            DrainSignal::response_header,
            Duration::from_secs(10),
        );
        assert_eq!(before[&uid], expiry);
        assert!(draining.snapshot()[&uid] > expiry + Duration::from_secs(5));
    }

    #[test]
    fn draining_readers_and_fresh_marks_do_not_wait_for_rebuilds() {
        let draining = DrainingEndpoints::default();
        let uid = strng::new("workload");
        let ttl = Duration::from_secs(60);
        draining.mark(uid.clone(), DrainSignal::response_header, ttl);
        draining.mark(strng::new("expired"), DrainSignal::goaway, Duration::ZERO);
        std::thread::scope(|scope| {
            // Pause a writer in the rebuild phase, when it holds only the updates mutex.
            let updating = draining.updates.lock().unwrap();
            let (sent, received) = std::sync::mpsc::channel();
            let draining = &draining;
            let uid = &uid;
            scope.spawn(move || {
                let view = draining.snapshot();
                assert!(view.contains_key(uid));
                assert_eq!(view.len(), 1);
                assert_eq!(draining.snapshot.read().unwrap().len(), 2);
                draining.mark(uid.clone(), DrainSignal::response_header, ttl);
                sent.send(()).unwrap();
            });
            let completed = received.recv_timeout(Duration::from_secs(5));
            // Release before asserting so even a failing test can join the worker.
            drop(updating);
            assert!(
                completed.is_ok(),
                "snapshot reads and fresh marks must not wait for a rebuild"
            );
        });
    }

    #[tokio::test]
    async fn test_load_balance_deprioritized_endpoints() {
        initialize_telemetry();
        let mut state = ProxyState::new(None);

        // Include a remote endpoint to exercise locality failover.
        let workload = |name: &str, last_octet: u8, zone: &str| Workload {
            uid: format!("cluster1//v1/Pod/default/{name}").into(),
            name: name.into(),
            namespace: "default".into(),
            trust_domain: "cluster.local".into(),
            service_account: "default".into(),
            workload_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 0, last_octet))],
            network: "network".into(),
            locality: Locality {
                region: "reg".into(),
                zone: zone.into(),
                subzone: "".into(),
            },
            ..test_helpers::test_default_workload()
        };
        let wl_a = workload("wl_a", 1, "zone");
        let wl_b = workload("wl_b", 2, "zone");
        let wl_c = workload("wl_c", 3, "zone");
        let wl_far = workload("wl_far", 4, "other-zone");
        for wl in [&wl_a, &wl_b, &wl_c, &wl_far] {
            state.workloads.insert(Arc::new(wl.clone()));
        }

        let endpoint = |wl: &Workload| Endpoint {
            workload_uid: wl.uid.clone(),
            port: HashMap::from([(80u16, 80u16)]),
            status: HealthStatus::Healthy,
        };
        let endpoints = EndpointSet::from_list([
            endpoint(&wl_a),
            endpoint(&wl_b),
            endpoint(&wl_c),
            endpoint(&wl_far),
        ]);
        let svc = Service {
            endpoints: endpoints.clone(),
            ports: HashMap::from([(80u16, 80u16)]),
            ..test_helpers::mock_default_service()
        };
        let locality_lb = |mode: LoadBalancerMode| {
            Some(LoadBalancer {
                mode,
                routing_preferences: vec![
                    LoadBalancerScopes::Network,
                    LoadBalancerScopes::Region,
                    LoadBalancerScopes::Zone,
                ],
                health_policy: LoadBalancerHealthPolicy::OnlyHealthy,
            })
        };
        let failover_svc = Service {
            load_balancer: locality_lb(LoadBalancerMode::Failover),
            ..svc.clone()
        };
        let strict_svc = Service {
            load_balancer: locality_lb(LoadBalancerMode::Strict),
            ..svc.clone()
        };
        state.services.insert(svc.clone());

        let deprioritize = |uids: &[&Workload]| {
            let mut d = DeprioritizedEndpoints::default();
            for wl in uids {
                d.push(wl.uid.clone());
            }
            d
        };
        let selected = |src: &Workload, svc: &Service, d: &DeprioritizedEndpoints| {
            let mut got = HashSet::new();
            for _ in 0..50 {
                got.insert(
                    state
                        .load_balance(src, svc, 80, ServiceResolutionMode::Standard, d)
                        .map(|(ep, _)| ep.workload_uid.to_string()),
                );
            }
            got
        };

        assert_eq!(
            selected(&wl_a, &svc, &DeprioritizedEndpoints::default()),
            HashSet::from_iter([
                Some(wl_a.uid.to_string()),
                Some(wl_b.uid.to_string()),
                Some(wl_c.uid.to_string()),
                Some(wl_far.uid.to_string()),
            ]),
            "without a deprioritized list, selection is unchanged",
        );

        assert_eq!(
            selected(&wl_a, &svc, &deprioritize(&[&wl_a, &wl_b, &wl_far])),
            HashSet::from_iter([Some(wl_c.uid.to_string())]),
            "the only untried endpoint must be selected every time",
        );

        let all_tried = selected(&wl_a, &svc, &deprioritize(&[&wl_a, &wl_b, &wl_c, &wl_far]));
        assert!(
            !all_tried.contains(&None),
            "exhausting the endpoints must fall back, not return None: {all_tried:?}"
        );

        assert_eq!(
            selected(&wl_a, &failover_svc, &DeprioritizedEndpoints::default()),
            HashSet::from_iter([
                Some(wl_a.uid.to_string()),
                Some(wl_b.uid.to_string()),
                Some(wl_c.uid.to_string()),
            ]),
            "failover prefers the matching locality when nothing is deprioritized",
        );
        assert_eq!(
            selected(&wl_a, &failover_svc, &deprioritize(&[&wl_a, &wl_b, &wl_c])),
            HashSet::from_iter([Some(wl_far.uid.to_string())]),
            "failover must cross the locality boundary rather than reuse a tried endpoint",
        );

        let strict_all_tried = selected(&wl_a, &strict_svc, &deprioritize(&[&wl_a, &wl_b, &wl_c]));
        assert!(
            !strict_all_tried.contains(&None)
                && !strict_all_tried.contains(&Some(wl_far.uid.to_string())),
            "strict must fall back within its locality, never past it: {strict_all_tried:?}"
        );
    }
}
