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

use bytes::Bytes;
use ipnet::IpNet;
use itertools::Itertools;
use serde::{Deserializer, Serializer};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use tracing::{debug, trace};

use xds::istio::workload::Service as XdsService;

use crate::state::workload::{
    GatewayAddress, NamespacedHostname, NetworkAddress, NetworkCidr, Workload, WorkloadError,
    byte_to_ip, network_addr, network_cidr,
};
use crate::state::workload::{HealthStatus, is_default};
use crate::strng::Strng;
use crate::xds::istio::workload::IpFamilies;
use crate::xds::istio::workload::load_balancing::Scope as XdsScope;
use crate::{strng, xds};

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Service {
    pub name: Strng,
    pub namespace: Strng,
    pub hostname: Strng,
    pub vips: Vec<NetworkAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidr_vips: Vec<NetworkCidr>,
    pub ports: HashMap<u16, u16>,

    /// Maps endpoint UIDs to service [Endpoint]s.
    #[serde(default)]
    pub endpoints: EndpointSet,
    #[serde(default)]
    pub subject_alt_names: Vec<Strng>,

    #[serde(default, skip_serializing_if = "is_default")]
    pub waypoint: Option<GatewayAddress>,

    /// When non-empty, a weighted set of waypoints for this service. The client samples one
    /// per connection proportional to weight (see [WeightedWaypoint]); used to shift a
    /// share of connections between waypoints during a canary. When empty, `waypoint` is used
    /// as before. `waypoint` stays populated with the primary for backward compatibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weighted_waypoints: Vec<WeightedWaypoint>,

    #[serde(default, skip_serializing_if = "is_default")]
    pub load_balancer: Option<LoadBalancer>,

    #[serde(default, skip_serializing_if = "is_default")]
    pub ip_families: Option<IpFamily>,

    #[serde(default)]
    pub canonical: bool,

    // Always rendered (no skip_serializing_if) so a service's visibility is visible in a
    // ztunnel config dump even when it is the default PUBLIC.
    #[serde(default)]
    pub visibility: Visibility,
}

/// WeightedWaypoint is a candidate waypoint plus its relative selection weight, used to shift a
/// share of a service's connections between waypoints (see [Service::weighted_waypoints]).
#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WeightedWaypoint {
    pub destination: GatewayAddress,
    pub weight: u32,
}

/// EndpointSet is an abstraction over a set of endpoints.
/// While this is currently not very useful, merely wrapping a HashMap, the intent is to make this future
/// proofed to future enhancements, such as keeping track of load balancing information the ability
/// to incrementally update.
#[derive(Debug, Eq, PartialEq, Clone, Default)]
pub struct EndpointSet {
    pub inner: HashMap<Strng, Arc<Endpoint>>,
}

impl serde::Serialize for EndpointSet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.inner.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for EndpointSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        <HashMap<Strng, Arc<Endpoint>>>::deserialize(deserializer)
            .map(|inner| EndpointSet { inner })
    }
}

impl EndpointSet {
    pub fn from_list<const N: usize>(eps: [Endpoint; N]) -> EndpointSet {
        let mut endpoints = HashMap::with_capacity(eps.len());
        for ep in eps.into_iter() {
            endpoints.insert(ep.workload_uid.clone(), Arc::new(ep));
        }
        EndpointSet { inner: endpoints }
    }

    pub fn insert(&mut self, k: Strng, v: Endpoint) {
        self.inner.insert(k, Arc::new(v));
    }

    pub fn extend(&mut self, eps: impl IntoIterator<Item = (Strng, Endpoint)>) {
        for (k, v) in eps {
            self.inner.insert(k, Arc::new(v));
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn contains(&self, key: &Strng) -> bool {
        self.inner.contains_key(key)
    }

    pub fn get(&self, key: &Strng) -> Option<&Endpoint> {
        self.inner.get(key).map(Arc::as_ref)
    }

    pub fn remove(&mut self, key: &Strng) -> bool {
        self.inner.remove(key).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Endpoint> {
        self.inner.values().map(Arc::as_ref)
    }
}

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
pub enum LoadBalancerMode {
    // Do not consider LoadBalancerScopes when picking endpoints
    Standard,
    // Only select endpoints matching all LoadBalancerScopes when picking endpoints; otherwise, fail.
    Strict,
    // Prefer select endpoints matching all LoadBalancerScopes when picking endpoints but allow mismatches
    Failover,
    // In PASSTHROUGH mode, endpoint selection will not be done and traffic passes directly through to the original
    // desitnation address.
    Passthrough,
}

impl From<xds::istio::workload::load_balancing::Mode> for LoadBalancerMode {
    fn from(value: xds::istio::workload::load_balancing::Mode) -> Self {
        match value {
            xds::istio::workload::load_balancing::Mode::Strict => LoadBalancerMode::Strict,
            xds::istio::workload::load_balancing::Mode::Failover => LoadBalancerMode::Failover,
            xds::istio::workload::load_balancing::Mode::UnspecifiedMode => {
                LoadBalancerMode::Standard
            }
            xds::istio::workload::load_balancing::Mode::Passthrough => {
                LoadBalancerMode::Passthrough
            }
        }
    }
}

#[derive(Default, Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
pub enum LoadBalancerHealthPolicy {
    #[default]
    OnlyHealthy,
    AllowAll,
}

impl From<xds::istio::workload::load_balancing::HealthPolicy> for LoadBalancerHealthPolicy {
    fn from(value: xds::istio::workload::load_balancing::HealthPolicy) -> Self {
        match value {
            xds::istio::workload::load_balancing::HealthPolicy::OnlyHealthy => {
                LoadBalancerHealthPolicy::OnlyHealthy
            }
            xds::istio::workload::load_balancing::HealthPolicy::AllowAll => {
                LoadBalancerHealthPolicy::AllowAll
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
pub enum LoadBalancerScopes {
    Region,
    Zone,
    Subzone,
    Node,
    Cluster,
    Network,
}

impl TryFrom<XdsScope> for LoadBalancerScopes {
    type Error = WorkloadError;
    fn try_from(value: XdsScope) -> Result<Self, Self::Error> {
        match value {
            XdsScope::Region => Ok(LoadBalancerScopes::Region),
            XdsScope::Zone => Ok(LoadBalancerScopes::Zone),
            XdsScope::Subzone => Ok(LoadBalancerScopes::Subzone),
            XdsScope::Node => Ok(LoadBalancerScopes::Node),
            XdsScope::Cluster => Ok(LoadBalancerScopes::Cluster),
            XdsScope::Network => Ok(LoadBalancerScopes::Network),
            _ => Err(WorkloadError::EnumParse("invalid target".to_string())),
        }
    }
}

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoadBalancer {
    pub routing_preferences: Vec<LoadBalancerScopes>,
    pub mode: LoadBalancerMode,
    pub health_policy: LoadBalancerHealthPolicy,
}

impl From<xds::istio::workload::IpFamilies> for Option<IpFamily> {
    fn from(value: xds::istio::workload::IpFamilies) -> Self {
        match value {
            IpFamilies::Automatic => None,
            IpFamilies::Ipv4Only => Some(IpFamily::IPv4),
            IpFamilies::Ipv6Only => Some(IpFamily::IPv6),
            IpFamilies::Dual => Some(IpFamily::Dual),
        }
    }
}

#[derive(Debug, Eq, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum IpFamily {
    Dual,
    IPv4,
    IPv6,
}

impl IpFamily {
    /// accepts_ip returns true if the provided IP is supposed by the IP family
    pub fn accepts_ip(&self, ip: IpAddr) -> bool {
        match self {
            IpFamily::Dual => true,
            IpFamily::IPv4 => ip.is_ipv4(),
            IpFamily::IPv6 => ip.is_ipv6(),
        }
    }
}

/// Visibility controls which clients can resolve and route to a service.
#[derive(Debug, Eq, PartialEq, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub enum Visibility {
    /// Visible to every client the control plane serves (default / legacy behavior).
    #[default]
    Public,
    /// Visible only to clients in the same namespace as the service.
    Namespace,
}

impl From<xds::istio::workload::service::Visibility> for Visibility {
    fn from(value: xds::istio::workload::service::Visibility) -> Self {
        use xds::istio::workload::service::Visibility as XdsVisibility;
        match value {
            XdsVisibility::Public => Visibility::Public,
            XdsVisibility::Namespace => Visibility::Namespace,
        }
    }
}

impl Service {
    /// visible_to reports whether a client in the given namespace may resolve and route to
    /// this service. Namespace-scoped services are only visible within their own namespace;
    /// all others are visible everywhere the control plane serves.
    pub fn visible_to(&self, client_namespace: &Strng) -> bool {
        self.visibility != Visibility::Namespace || &self.namespace == client_namespace
    }
}

impl Service {
    pub fn namespaced_hostname(&self) -> NamespacedHostname {
        NamespacedHostname {
            namespace: self.namespace.clone(),
            hostname: self.hostname.clone(),
        }
    }

    /// Returns true if this is a Kubernetes headless service (no VIP, cluster-local hostname).
    //
    // TODO: we should have a reliable way to distinguish these. In sidecars, we use
    // `svc.Attributes.ServiceRegistry`, but we don't pass anything similar over WDS.
    // For now, checking the domain is good enough.
    // This does mean a `.svc.cluster.local` ServiceEntry will use these semantics, but
    // its better than *ALL* ServiceEntry doing this
    pub fn is_kubernetes_headless(&self, cluster_local_domain: &str) -> bool {
        self.vips.is_empty() && self.hostname.ends_with(cluster_local_domain)
    }

    pub fn contains_endpoint(&self, wl: &Workload) -> bool {
        self.endpoints.contains(&wl.uid)
    }

    pub fn should_include_endpoint(&self, ep_health: HealthStatus) -> bool {
        ep_health == HealthStatus::Healthy
            || self
                .load_balancer
                .as_ref()
                .map(|lb| lb.health_policy == LoadBalancerHealthPolicy::AllowAll)
                .unwrap_or(false)
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, serde::Serialize)]
pub struct ServiceDescription {
    pub hostname: Strng,
    pub name: Strng,
    pub namespace: Strng,
}

impl From<&Service> for ServiceDescription {
    fn from(value: &Service) -> Self {
        ServiceDescription {
            hostname: value.hostname.clone(),
            name: value.name.clone(),
            namespace: value.namespace.clone(),
        }
    }
}

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    /// The workload UID for this endpoint.
    pub workload_uid: Strng,

    /// The port mapping.
    pub port: HashMap<u16, u16>,

    /// Health status for the endpoint
    pub status: HealthStatus,
}

impl TryFrom<&XdsService> for Service {
    type Error = WorkloadError;

    fn try_from(s: &XdsService) -> Result<Self, Self::Error> {
        let mut nw_addrs = Vec::new();
        let mut cidr_vips = Vec::new();
        for addr in &s.addresses {
            let ip = byte_to_ip(&Bytes::copy_from_slice(&addr.address))?;
            let network = strng::new(&addr.network);
            let max_prefix: u32 = if ip.is_ipv4() { 32 } else { 128 };
            match addr.length {
                Some(pl) if pl != max_prefix => {
                    let cidr = IpNet::new(ip, pl as u8)?;
                    cidr_vips.push(network_cidr(network, cidr));
                }
                _ => {
                    nw_addrs.push(network_addr(network, ip));
                }
            }
        }
        let waypoint = match &s.waypoint {
            Some(w) => Some(GatewayAddress::try_from(w)?),
            None => None,
        };
        let weighted_waypoints = s
            .weighted_waypoints
            .iter()
            .map(|ww| {
                let dest = ww
                    .destination
                    .as_ref()
                    .ok_or(WorkloadError::MissingGatewayAddress)?;
                Ok(WeightedWaypoint {
                    destination: GatewayAddress::try_from(dest)?,
                    weight: ww.weight,
                })
            })
            .collect::<Result<Vec<_>, WorkloadError>>()?;
        let lb = if let Some(lb) = &s.load_balancing {
            Some(LoadBalancer {
                routing_preferences: lb
                    .routing_preference
                    .iter()
                    .map(|r| {
                        xds::istio::workload::load_balancing::Scope::try_from(*r)
                            .map_err(WorkloadError::EnumError)
                            .and_then(|r| r.try_into())
                    })
                    .collect::<Result<Vec<LoadBalancerScopes>, WorkloadError>>()?,
                mode: xds::istio::workload::load_balancing::Mode::try_from(lb.mode)?.into(),
                health_policy: xds::istio::workload::load_balancing::HealthPolicy::try_from(
                    lb.health_policy,
                )?
                .into(),
            })
        } else {
            None
        };
        let ip_families = xds::istio::workload::IpFamilies::try_from(s.ip_families)?.into();
        let svc = Service {
            name: Strng::from(&s.name),
            namespace: Strng::from(&s.namespace),
            hostname: Strng::from(&s.hostname),
            vips: nw_addrs,
            cidr_vips,
            ports: s
                .ports
                .iter()
                .map(|p| (p.service_port as u16, p.target_port as u16))
                .collect(),
            endpoints: Default::default(), // Will be populated once inserted into the store.
            subject_alt_names: s.subject_alt_names.iter().map(strng::new).collect(),
            waypoint,
            weighted_waypoints,
            load_balancer: lb,
            ip_families,
            canonical: s.canonical,
            // Unknown values fall back to PUBLIC (fail open) rather than dropping the Service.
            visibility: xds::istio::workload::service::Visibility::try_from(s.visibility)
                .unwrap_or_default()
                .into(),
        };
        Ok(svc)
    }
}

/// Data store for service information.
#[derive(Default, Debug)]
pub struct ServiceStore {
    /// Maintains a mapping of service key -> (endpoint UID -> workload endpoint)
    /// this is used to handle ordering issues if workloads are received before services.
    pub(super) staged_services: HashMap<NamespacedHostname, HashMap<Strng, Endpoint>>,

    /// Allows for lookup of services by network address, the service's xds secondary key.
    /// Multiple services in different namespaces may share the same VIP.
    pub(super) by_vip: HashMap<NetworkAddress, Vec<Arc<Service>>>,

    /// Allows for lookup of services by CIDR VIP. Checked as a fallback when exact VIP
    /// lookup misses, using longest-prefix-match semantics.
    pub(super) by_cidr_vip: Vec<(NetworkCidr, Arc<Service>)>,

    /// Allows for lookup of services by hostname, and then by namespace. XDS uses a combination
    /// of hostname and namespace as the primary key. In most cases, there will be a single
    /// service for a given hostname. However, `ServiceEntry` allows hostnames to be overridden
    /// on a per-namespace basis.
    pub(super) by_host: HashMap<Strng, Vec<Arc<Service>>>,

    /// Counts endpoint-only reindexes (one per service per [Self::apply_endpoints]
    /// that mutates an existing service). Used by tests to assert that a push
    /// clones each service at most once, not once per endpoint.
    #[cfg(test)]
    endpoint_reindexes: usize,
}

impl ServiceStore {
    /// Returns the list of [Service]s matching the given VIP. Multiple services in
    /// different namespaces may share the same VIP.
    pub fn get_by_vip(&self, vip: &NetworkAddress) -> Option<Vec<Arc<Service>>> {
        self.by_vip.get(vip).map(|v| v.to_vec())
    }

    /// Returns the "best" [Service] matching the given VIP.
    /// If a namespace is provided, filter for visibility.
    /// Next, prefer a Service from that namespace.
    /// Next, a Service marked `canonical` is preferred.
    /// Fall back to CIDR matching if no exact VIP match: namespace match wins
    /// over specificity, then longest-prefix, then canonical.
    pub fn get_best_by_vip(
        &self,
        vip: &NetworkAddress,
        ns: Option<&Strng>,
    ) -> Option<Arc<Service>> {
        if let Some(services) = self.by_vip.get(vip) {
            // only return a service that is visible to the passed in workload's namespace
            if let Some(m) = ServiceMatch::find_best_match(
                services.iter().filter(|s| {
                    let visible = ns.is_none_or(|n| s.visible_to(n));
                    if !visible {
                        debug!(
                            hostname = %s.hostname,
                            service_namespace = %s.namespace,
                            client_namespace = ns.map(Strng::as_str).unwrap_or(""),
                            vip = %vip.address,
                            "visibility filtering: service not visible to client namespace"
                        );
                    }
                    visible
                }),
                ns,
                None,
            ) {
                return Some(m.clone());
            }
        }
        self.get_best_by_cidr_vip(vip, ns)
    }

    /// Picks the best CIDR-VIP match for `vip`. Ranking is lexicographic over
    /// `(in_namespace, prefix_len, canonical)` — a less-specific CIDR in the
    /// client's namespace beats a more-specific CIDR in a different namespace.
    fn get_best_by_cidr_vip(
        &self,
        vip: &NetworkAddress,
        ns: Option<&Strng>,
    ) -> Option<Arc<Service>> {
        let mut best: Option<RankedMatch<'_>> = None;
        for (nc, svc) in &self.by_cidr_vip {
            if nc.network != vip.network || !nc.cidr.contains(&vip.address) {
                continue;
            }
            // Skip services not visible to the client's namespace (see get_best_by_vip); only
            // enforced when a client namespace is provided.
            if ns.is_some_and(|n| !svc.visible_to(n)) {
                debug!(
                    hostname = %svc.hostname,
                    service_namespace = %svc.namespace,
                    client_namespace = ns.map(Strng::as_str).unwrap_or(""),
                    vip = %vip.address,
                    "visibility filtering: service not visible to client namespace"
                );
                continue;
            }
            let rank = CidrMatchRank {
                in_namespace: ns.is_some_and(|n| &svc.namespace == n),
                prefix_len: nc.cidr.prefix_len(),
                canonical: svc.canonical,
            };
            if best.as_ref().is_none_or(|b| rank > b.rank) {
                best = Some(RankedMatch { rank, svc });
            }
        }
        best.map(|m| m.svc.clone())
    }

    /// Returns the list of [Service]s matching the given hostname. Istio `ServiceEntry`
    /// affords the ability to define the same hostname (e.g. `www.google.com`) in different
    /// namespaces. In most cases, only a single [Service] will be returned.
    ///
    /// # Arguments
    ///
    /// * `hostname` - the hostname of the service.
    pub fn get_by_host(&self, hostname: &Strng) -> Option<Vec<Arc<Service>>> {
        self.by_host.get(hostname).map(|v| v.to_vec())
    }

    // Returns the "best" [Srevice] matching the given hostname.
    // If a namespace is provided, a Service from that namespace is preferred.
    // Next, a Service marked `canonical` is prerferred.
    pub fn get_best_by_host(&self, hostname: &Strng, ns: Option<&Strng>) -> Option<Arc<Service>> {
        let services = self.by_host.get(hostname)?;
        // When a client namespace is provided, skip services not visible to it so a NAMESPACE-scoped
        // service is not resolvable by hostname from another namespace. The namespace also ranks the
        // match (find_best_match).
        Some(
            ServiceMatch::find_best_match(
                services.iter().filter(|s| {
                    let visible = ns.is_none_or(|n| s.visible_to(n));
                    if !visible {
                        debug!(
                            hostname = %s.hostname,
                            service_namespace = %s.namespace,
                            client_namespace = ns.map(Strng::as_str).unwrap_or(""),
                            "visibility filtering: service not visible to client namespace"
                        );
                    }
                    visible
                }),
                ns,
                None,
            )?
            .clone(),
        )
    }

    pub fn get_by_workload(&self, workload: &Workload) -> Vec<Arc<Service>> {
        workload
            .services
            .iter()
            .filter_map(|s| self.get_by_namespaced_host(s))
            .collect()
    }

    /// Returns the [Service] matching the given namespace and hostname. Istio `ServiceEntry`
    /// affords the ability to define the same hostname (e.g. `www.google.com`) in different
    /// namespaces. This method will return the [Service] for the requested namespace.
    ///
    /// # Arguments
    ///
    /// * `host` - the namespaced hostname.
    pub fn get_by_namespaced_host(&self, host: &NamespacedHostname) -> Option<Arc<Service>> {
        // Get the list of services that match the hostname. Typically there will only be one, but
        // ServiceEntry allows configuring arbitrary hostnames on a per-namespace basis.
        match self.by_host.get(&host.hostname) {
            None => None,
            Some(services) => {
                // Return the service that matches the requested namespace.
                for service in services {
                    if service.namespace == host.namespace {
                        return Some(service.clone());
                    }
                }
                None
            }
        }
    }

    /// Returns the namespaced hostnames of the Kubernetes headless [Service]s matching the
    /// given hostname. If a namespace is provided, filter for visibility, as
    /// [Self::get_best_by_host] does: a NAMESPACE-scoped service must not be reachable from
    /// another namespace through the pod FQDN of one of its endpoints either.
    pub fn get_headless_by_host(
        &self,
        host: &Strng,
        cluster_local_domain: &str,
        ns: Option<&Strng>,
    ) -> Vec<NamespacedHostname> {
        self.get_by_host(&strng::new(host))
            .into_iter()
            .flat_map(|svcs| svcs.into_iter())
            .filter(|svc| svc.is_kubernetes_headless(cluster_local_domain))
            .filter(|svc| {
                let visible = ns.is_none_or(|n| svc.visible_to(n));
                if !visible {
                    debug!(
                        hostname = %svc.hostname,
                        service_namespace = %svc.namespace,
                        client_namespace = ns.map(Strng::as_str).unwrap_or(""),
                        "visibility filtering: service not visible to client namespace"
                    );
                }
                visible
            })
            .map(|svc| svc.namespaced_hostname())
            .collect_vec()
    }

    /// Adds an endpoint for the service VIP.
    /// Applies a batch of endpoint upserts and removals to a single service with
    /// a single clone + single reindex (or a single staged-map update when the
    /// service has not been received yet). The xDS push handler uses this to
    /// coalesce all of a service's endpoint changes in one push, avoiding the
    /// O(E²) cost of cloning the service's whole [EndpointSet] per endpoint.
    ///
    /// Removals are applied before upserts, so a uid present in both (a
    /// re-inserted workload) reflects the upsert — or, if the upsert is
    /// health-filtered out, is correctly left removed.
    pub fn apply_endpoints(
        &mut self,
        service_name: &NamespacedHostname,
        upserts: HashMap<Strng, Endpoint>,
        removals: HashSet<Strng>,
    ) {
        if let Some(svc) = self.get_by_namespaced_host(service_name) {
            let mut svc = Arc::unwrap_or_clone(svc);
            let mut changed = false;

            for uid in &removals {
                changed |= svc.endpoints.remove(uid);
            }

            // We may or may not accept an endpoint based on its health.
            let accepted: Vec<(Strng, Endpoint)> = upserts
                .into_iter()
                .filter(|(_, ep)| svc.should_include_endpoint(ep.status))
                .collect();
            if !accepted.is_empty() {
                changed = true;
                svc.endpoints.extend(accepted);
            }

            // Single reindex for the whole batch.
            if changed {
                self.insert_endpoint_update(svc);
            }
        } else {
            // We received workload endpoints, but don't have the Service yet.
            // This can happen due to ordering issues. Stage them; they are
            // health-filtered at flush time (see insert_internal). Apply removals
            // before upserts, matching the present-service path.
            if !removals.is_empty()
                && let Some(staged) = self.staged_services.get_mut(service_name)
            {
                staged.retain(|uid, _| !removals.contains(uid));
                if staged.is_empty() {
                    self.staged_services.remove(service_name);
                }
            }
            if !upserts.is_empty() {
                self.staged_services
                    .entry(service_name.clone())
                    .or_default()
                    .extend(upserts);
            }
        }
    }

    /// Adds the given service.
    pub fn insert(&mut self, service: Service) {
        self.insert_internal(service, false)
    }

    /// insert_endpoint_update is like insert, but optimized for the case where we know only endpoints change.
    pub fn insert_endpoint_update(&mut self, service: Service) {
        self.insert_internal(service, true)
    }

    fn insert_internal(&mut self, mut service: Service, endpoint_update_only: bool) {
        #[cfg(test)]
        if endpoint_update_only {
            self.endpoint_reindexes += 1;
        }
        let namespaced_hostname = service.namespaced_hostname();
        // If we're replacing an existing service, remove the old one from all data structures.
        if !endpoint_update_only {
            // First add any staged service endpoints. Due to ordering issues, we may have received
            // the workloads before their associated services.
            if let Some(endpoints) = self.staged_services.remove(&namespaced_hostname) {
                trace!(
                    "staged service found, inserting {} endpoints",
                    endpoints.len()
                );
                for (wip, ep) in endpoints {
                    if service.should_include_endpoint(ep.status) {
                        service.endpoints.insert(wip.clone(), ep);
                    }
                }
            }

            let _ = self.remove(&namespaced_hostname);
        }

        // Create the Arc.
        let service = Arc::new(service);
        let hostname = &service.hostname;

        // Map the vips to the service.
        for vip in &service.vips {
            match self.by_vip.get_mut(vip) {
                None => {
                    self.by_vip.insert(vip.clone(), vec![service.clone()]);
                }
                Some(services) => {
                    if let Some((cur, _)) = services
                        .iter()
                        .find_position(|s| s.namespace == service.namespace)
                    {
                        services[cur] = service.clone();
                    } else {
                        services.push(service.clone());
                    }
                }
            }
        }

        // Update the CIDR VIP mapping, first by removing the old service snapshot
        self.by_cidr_vip
            .retain(|(_, svc)| svc.namespaced_hostname() != namespaced_hostname);
        // Then adding the new service snapshot
        for cidr in &service.cidr_vips {
            self.by_cidr_vip.push((cidr.clone(), service.clone()));
        }

        // Map the hostname to the service.
        match self.by_host.get_mut(hostname) {
            None => {
                let _ = self.by_host.insert(hostname.clone(), vec![service.clone()]);
            }
            Some(services) => {
                if let Some((cur, _)) = services
                    .iter()
                    .find_position(|s| s.namespace == service.namespace)
                {
                    // Service already exists; replace the slot
                    services[cur] = service.clone()
                } else {
                    // No service exists yet, append it
                    services.push(service.clone());
                }
            }
        }
    }

    /// Removes the service for the given host and namespace, and returns whether something was removed
    pub fn remove(&mut self, namespaced_host: &NamespacedHostname) -> bool {
        match self.by_host.get_mut(&namespaced_host.hostname) {
            None => false,
            Some(services) => {
                // Remove the previous service from the by_host map.
                let Some(prev) = ({
                    let mut prev = None;
                    for i in 0..services.len() {
                        if services[i].namespace == namespaced_host.namespace {
                            // Remove this service from the list.
                            prev = Some(services.remove(i));

                            // If the the services list is empty, remove the entire entry.
                            if services.is_empty() {
                                self.by_host.remove(&namespaced_host.hostname);
                            }
                            break;
                        }
                    }
                    prev
                }) else {
                    // Not found.
                    return false;
                };

                // Remove the entries for the previous service VIPs.
                prev.vips.iter().for_each(|addr| {
                    if let Some(vip_services) = self.by_vip.get_mut(addr) {
                        vip_services.retain(|s| s.namespace != prev.namespace);
                        if vip_services.is_empty() {
                            self.by_vip.remove(addr);
                        }
                    }
                });
                let prev_host = prev.namespaced_hostname();
                self.by_cidr_vip
                    .retain(|(_, svc)| svc.namespaced_hostname() != prev_host);

                // Remove the staged service.
                // TODO(nmittler): no endpoints for this service should be staged at this point.
                self.staged_services.remove(namespaced_host);

                // Remove successful.
                true
            }
        }
    }

    #[cfg(test)]
    pub fn num_vips(&self) -> usize {
        self.by_vip.len()
    }

    #[cfg(test)]
    pub fn num_services(&self) -> usize {
        let mut count = 0;
        for value in self.by_host.values() {
            count += value.len();
        }
        count
    }

    #[cfg(test)]
    pub fn num_staged_services(&self) -> usize {
        self.staged_services.len()
    }

    #[cfg(test)]
    pub fn endpoint_reindexes(&self) -> usize {
        self.endpoint_reindexes
    }
}

/// Ranking for a CIDR-VIP match. Ordered lexicographically over
/// `(in_namespace, prefix_len, canonical)` via the derived `Ord`: a service
/// in the client's namespace wins, then the longest matching prefix, then
/// a service marked `canonical`.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CidrMatchRank {
    in_namespace: bool,
    prefix_len: u8,
    canonical: bool,
}

struct RankedMatch<'a> {
    rank: CidrMatchRank,
    svc: &'a Arc<Service>,
}

/// Represents the reason a service was matched during lookup.
/// Used with fold_while to implement priority-based service selection
/// with short-circuit on best match (namespace + primary hostname).
///
/// Priority order (lower is better): Namespace > Canonical > First
pub enum ServiceMatch<'a> {
    Canonical(&'a Arc<Service>),
    Namespace(&'a Arc<Service>),
    PreferredNamespace(&'a Arc<Service>),
    First(&'a Arc<Service>),
    None,
}

impl<'a> From<ServiceMatch<'a>> for Option<&'a Arc<Service>> {
    fn from(value: ServiceMatch<'a>) -> Option<&'a Arc<Service>> {
        match value {
            ServiceMatch::Canonical(s)
            | ServiceMatch::First(s)
            | ServiceMatch::Namespace(s)
            | ServiceMatch::PreferredNamespace(s) => Some(s),
            ServiceMatch::None => None,
        }
    }
}

impl<'a> ServiceMatch<'a> {
    /// Finds the best matching service from an iterator using fold_while.
    /// Short-circuits on Namespace match - the best possible result.
    /// Picks the best service among candidates sharing a key (VIP, CIDR-VIP, or hostname). Ranking:
    /// a service in `client_ns` first, then a `canonical` service, then one in `preferred_namespace`,
    /// then the first seen.
    pub fn find_best_match(
        mut services: impl Iterator<Item = &'a Arc<Service>>,
        client_ns: Option<&Strng>,
        preferred_namespace: Option<&Strng>,
    ) -> Option<&'a Arc<Service>> {
        services
            .fold_while(ServiceMatch::None, |r, s| {
                if Some(&s.namespace) == client_ns {
                    itertools::FoldWhile::Done(ServiceMatch::Namespace(s))
                } else if s.canonical {
                    itertools::FoldWhile::Continue(ServiceMatch::Canonical(s))
                } else {
                    // TODO: deprecate preferred_service_namespace
                    // https://github.com/istio/ztunnel/issues/1709
                    if let Some(preferred_namespace) = preferred_namespace
                        && preferred_namespace == &s.namespace
                        && !matches!(r, ServiceMatch::Canonical(_))
                    {
                        return itertools::FoldWhile::Continue(ServiceMatch::PreferredNamespace(s));
                    }
                    match r {
                        ServiceMatch::None => {
                            itertools::FoldWhile::Continue(ServiceMatch::First(s))
                        }
                        _ => itertools::FoldWhile::Continue(r),
                    }
                }
            })
            .into_inner()
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::workload::{NetworkCidr, network_cidr};
    use ipnet::IpNet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn nw(ip: IpAddr) -> NetworkAddress {
        NetworkAddress {
            address: ip,
            network: crate::strng::EMPTY,
        }
    }

    fn make_service(name: &str, ns: &str, vips: Vec<IpAddr>, cidrs: Vec<IpNet>) -> Service {
        Service {
            name: name.into(),
            namespace: ns.into(),
            hostname: format!("{name}.{ns}.svc.cluster.local").into(),
            vips: vips.into_iter().map(nw).collect(),
            cidr_vips: cidrs
                .into_iter()
                .map(|c| network_cidr(crate::strng::EMPTY, c))
                .collect(),
            ports: HashMap::new(),
            endpoints: EndpointSet::from_list([]),
            subject_alt_names: vec![],
            waypoint: None,
            weighted_waypoints: vec![],
            load_balancer: None,
            ip_families: None,
            canonical: false,
            visibility: Visibility::Public,
        }
    }

    fn cidr(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn ip6(segments: [u16; 8]) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(segments))
    }

    fn nshost(name: &str, ns: &str) -> NamespacedHostname {
        NamespacedHostname {
            namespace: ns.into(),
            hostname: format!("{name}.{ns}.svc.cluster.local").into(),
        }
    }

    fn endpoint(uid: &str, status: HealthStatus) -> Endpoint {
        Endpoint {
            workload_uid: uid.into(),
            port: HashMap::new(),
            status,
        }
    }

    #[test]
    fn shared_vip_different_namespaces() {
        let mut store = ServiceStore::default();
        let shared = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let only_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let only_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();

        let svc_a = make_service("svc", "ns-a", vec![shared, only_a], vec![]);
        let svc_b = make_service("svc", "ns-b", vec![shared, only_b], vec![]);

        store.insert(svc_a);
        store.insert(svc_b);

        assert_eq!(store.num_vips(), 3);
        assert_eq!(store.num_services(), 2);

        let all = store.get_by_vip(&nw(shared)).unwrap();
        assert_eq!(all.len(), 2);

        assert_eq!(store.get_by_vip(&nw(only_a)).unwrap().len(), 1);
        assert_eq!(store.get_by_vip(&nw(only_b)).unwrap().len(), 1);

        assert_eq!(
            store
                .get_best_by_vip(&nw(shared), Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );
        assert_eq!(
            store
                .get_best_by_vip(&nw(shared), Some(&ns_b))
                .unwrap()
                .namespace,
            ns_b,
        );

        assert_eq!(
            store
                .get_best_by_vip(&nw(only_a), Some(&ns_b))
                .unwrap()
                .namespace,
            ns_a,
        );
        assert_eq!(
            store
                .get_best_by_vip(&nw(only_b), Some(&ns_a))
                .unwrap()
                .namespace,
            ns_b,
        );

        assert!(store.get_best_by_vip(&nw(shared), None).is_some());

        store.remove(&NamespacedHostname {
            namespace: "ns-a".into(),
            hostname: "svc.ns-a.svc.cluster.local".into(),
        });
        assert_eq!(store.num_vips(), 2);
        assert_eq!(store.num_services(), 1);

        let all = store.get_by_vip(&nw(shared)).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].namespace, ns_b);

        assert!(store.get_by_vip(&nw(only_a)).is_none());
        assert!(store.get_by_vip(&nw(only_b)).is_some());

        store.remove(&NamespacedHostname {
            namespace: "ns-b".into(),
            hostname: "svc.ns-b.svc.cluster.local".into(),
        });
        assert_eq!(store.num_vips(), 0);
        assert_eq!(store.num_services(), 0);
        assert!(store.get_by_vip(&nw(shared)).is_none());
        assert!(store.get_by_vip(&nw(only_b)).is_none());
    }

    #[test]
    fn namespace_visibility_vip() {
        let mut store = ServiceStore::default();
        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();

        // Exact-VIP path: a NAMESPACE-scoped service.
        let vip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut nslocal = make_service("nslocal", "ns-a", vec![vip], vec![]);
        nslocal.visibility = Visibility::Namespace;
        store.insert(nslocal);

        // Same-namespace client resolves it.
        assert_eq!(
            store
                .get_best_by_vip(&nw(vip), Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );
        // Out-of-namespace client sees no match -> caller falls through to passthrough.
        assert!(store.get_best_by_vip(&nw(vip), Some(&ns_b)).is_none());
        // No client namespace (e.g. inbound path) -> visibility is not enforced, so it resolves.
        assert!(store.get_best_by_vip(&nw(vip), None).is_some());

        // CIDR-VIP path: same behavior.
        let cidr_vip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5));
        let mut cidr_svc = make_service("cidrlocal", "ns-a", vec![], vec![cidr("10.1.0.0/16")]);
        cidr_svc.visibility = Visibility::Namespace;
        store.insert(cidr_svc);
        assert!(store.get_best_by_vip(&nw(cidr_vip), Some(&ns_a)).is_some());
        assert!(store.get_best_by_vip(&nw(cidr_vip), Some(&ns_b)).is_none());
    }

    #[test]
    fn visibility_filtered_exact_vip_falls_through_to_cidr() {
        // Regression: when a VIP is present in by_vip but its only service is filtered out by
        // visibility, the lookup must fall through to the CIDR-VIP path rather than short-circuiting
        // to None. (A `?` on the exact-VIP match previously returned None and skipped CIDR.)
        let mut store = ServiceStore::default();
        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();
        let vip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 5));

        // Exact-VIP service, NAMESPACE-scoped to ns-a.
        let mut exact = make_service("exactlocal", "ns-a", vec![vip], vec![]);
        exact.visibility = Visibility::Namespace;
        store.insert(exact);

        // A PUBLIC service in ns-b whose CIDR-VIP covers the same address.
        store.insert(make_service(
            "cidrpublic",
            "ns-b",
            vec![],
            vec![cidr("10.2.0.0/16")],
        ));

        // Same-namespace client: the visible exact-VIP match wins (checked before CIDR).
        assert_eq!(
            store
                .get_best_by_vip(&nw(vip), Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );

        // Cross-namespace client: the exact-VIP service is filtered out, so the lookup must fall
        // through to the CIDR-VIP and return the PUBLIC service instead of None.
        assert_eq!(
            store
                .get_best_by_vip(&nw(vip), Some(&ns_b))
                .expect("cross-ns client should fall through to the CIDR-VIP match, not None")
                .namespace,
            ns_b,
        );
    }

    #[test]
    fn namespace_visibility_host() {
        let mut store = ServiceStore::default();
        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();

        // NAMESPACE-scoped service, resolvable by hostname.
        let mut nslocal = make_service("hostlocal", "ns-a", vec![ip(10, 3, 0, 1)], vec![]);
        nslocal.visibility = Visibility::Namespace;
        let ns_host = nslocal.hostname.clone();
        store.insert(nslocal);

        // Same-namespace client resolves it.
        assert_eq!(
            store
                .get_best_by_host(&ns_host, Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );
        // Out-of-namespace client: not visible -> no match (caller gets NoHostname).
        assert!(store.get_best_by_host(&ns_host, Some(&ns_b)).is_none());
        // No client namespace (e.g. no verified mTLS peer) -> visibility not enforced.
        assert!(store.get_best_by_host(&ns_host, None).is_some());

        // A PUBLIC service is resolvable by hostname from any namespace.
        let pub_svc = make_service("hostpublic", "ns-a", vec![ip(10, 3, 0, 2)], vec![]);
        let pub_host = pub_svc.hostname.clone();
        store.insert(pub_svc);
        assert!(store.get_best_by_host(&pub_host, Some(&ns_b)).is_some());

        // Two services share one hostname across namespaces (SEs may define the same host): a
        // NAMESPACE service in ns-a and a PUBLIC service in ns-b.
        let shared_host: Strng = "shared.example.com".into();
        let mut shared_ns = make_service("sharedlocal", "ns-a", vec![ip(10, 3, 0, 3)], vec![]);
        shared_ns.hostname = shared_host.clone();
        shared_ns.visibility = Visibility::Namespace;
        store.insert(shared_ns);
        let mut shared_pub = make_service("sharedpublic", "ns-b", vec![ip(10, 3, 0, 4)], vec![]);
        shared_pub.hostname = shared_host.clone();
        store.insert(shared_pub);

        // A client in a third namespace: the NAMESPACE candidate is filtered out, so the lookup
        // returns the surviving PUBLIC service rather than None or the invisible one.
        let ns_c: Strng = "ns-c".into();
        assert_eq!(
            store
                .get_best_by_host(&shared_host, Some(&ns_c))
                .expect("cross-ns client should resolve the visible PUBLIC service, not None")
                .namespace,
            ns_b,
        );
        // A client in ns-a still gets its co-located NAMESPACE service (client_ns ranks first).
        assert_eq!(
            store
                .get_best_by_host(&shared_host, Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );
    }

    #[test]
    fn namespace_visibility_headless_host() {
        const DOMAIN: &str = ".svc.cluster.local";
        let mut store = ServiceStore::default();
        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();

        // NAMESPACE-scoped headless service (no VIP). The DNS server resolves a pod FQDN
        // (`pod-0.<svc>.<ns>.svc.cluster.local`) against this.
        let mut nslocal = make_service("headlesslocal", "ns-a", vec![], vec![]);
        nslocal.visibility = Visibility::Namespace;
        let ns_host = nslocal.hostname.clone();
        store.insert(nslocal);

        // Same-namespace client resolves it.
        let same_ns = store.get_headless_by_host(&ns_host, DOMAIN, Some(&ns_a));
        assert_eq!(same_ns, vec![nshost("headlesslocal", "ns-a")]);

        // Out-of-namespace client: the service is not visible, so its pods are not served either.
        let other_ns = store.get_headless_by_host(&ns_host, DOMAIN, Some(&ns_b));
        assert!(other_ns.is_empty(), "{other_ns:?}");

        // No client namespace (e.g. inbound path) -> visibility is not enforced.
        let no_ns = store.get_headless_by_host(&ns_host, DOMAIN, None);
        assert!(!no_ns.is_empty());

        // A PUBLIC headless service stays resolvable from any namespace.
        let pub_svc = make_service("headlesspublic", "ns-a", vec![], vec![]);
        let pub_host = pub_svc.hostname.clone();
        store.insert(pub_svc);
        let public = store.get_headless_by_host(&pub_host, DOMAIN, Some(&ns_b));
        assert!(!public.is_empty());
    }

    #[test]
    fn cidr_match_v4() {
        let mut store = ServiceStore::default();
        store.insert(make_service("svc", "ns", vec![], vec![cidr("10.0.0.0/24")]));

        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_some());
        assert!(
            store
                .get_best_by_vip(&nw(ip(10, 0, 0, 255)), None)
                .is_some()
        );
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 1, 5)), None).is_none());
    }

    #[test]
    fn cidr_vip_lookup_reflects_endpoint_updates() {
        let mut store = ServiceStore::default();
        store.insert(make_service("svc", "ns", vec![], vec![cidr("0.0.0.0/0")]));
        let name = nshost("svc", "ns");
        let target = nw(ip(140, 82, 112, 21));

        store.apply_endpoints(
            &name,
            HashMap::from([("uid-a".into(), endpoint("uid-a", HealthStatus::Healthy))]),
            HashSet::new(),
        );
        let svc = store.get_best_by_vip(&target, None).unwrap();
        assert!(
            svc.endpoints.contains(&"uid-a".into()),
            "endpoint added after service insert must be visible via CIDR lookup"
        );

        // Replace uid-a's with uid-b
        store.apply_endpoints(
            &name,
            HashMap::from([("uid-b".into(), endpoint("uid-b", HealthStatus::Healthy))]),
            HashSet::from(["uid-a".into()]),
        );
        let svc = store.get_best_by_vip(&target, None).unwrap();
        assert!(
            !svc.endpoints.contains(&"uid-a".into()),
            "removed endpoint must not be in CIDR lookup results"
        );
        assert!(
            svc.endpoints.contains(&"uid-b".into()),
            "replacement endpoint must be visible via CIDR lookup"
        );
        assert_eq!(store.by_cidr_vip.len(), 1);
    }

    #[test]
    fn cidr_match_v6() {
        let mut store = ServiceStore::default();
        store.insert(make_service("svc", "ns", vec![], vec![cidr("fd00::/112")]));

        // Inside the /112
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_some()
        );
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 0xffff])), None)
                .is_some()
        );
        // Outside the /112
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 1, 0])), None)
                .is_none()
        );
        // Different prefix entirely
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd01, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_none()
        );
    }

    #[test]
    fn longest_prefix_match_v4() {
        let mut store = ServiceStore::default();
        store.insert(make_service(
            "wide",
            "ns",
            vec![],
            vec![cidr("10.0.0.0/16")],
        ));
        store.insert(make_service(
            "narrow",
            "ns",
            vec![],
            vec![cidr("10.0.0.0/24")],
        ));

        let svc = store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).unwrap();
        assert_eq!(svc.name, "narrow");

        let svc = store.get_best_by_vip(&nw(ip(10, 0, 1, 5)), None).unwrap();
        assert_eq!(svc.name, "wide");
    }

    #[test]
    fn longest_prefix_match_v6() {
        let mut store = ServiceStore::default();
        store.insert(make_service("wide", "ns", vec![], vec![cidr("fd00::/48")]));
        store.insert(make_service(
            "narrow",
            "ns",
            vec![],
            vec![cidr("fd00::/112")],
        ));

        // Inside both, /112 wins
        let svc = store
            .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
            .unwrap();
        assert_eq!(svc.name, "narrow");

        // Outside /112 but inside /48
        let svc = store
            .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 1, 0])), None)
            .unwrap();
        assert_eq!(svc.name, "wide");
    }

    #[test]
    fn dual_stack_cidr() {
        let mut store = ServiceStore::default();
        // A single service with both v4 and v6 CIDRs
        store.insert(make_service(
            "dual",
            "ns",
            vec![],
            vec![cidr("10.0.0.0/24"), cidr("fd00::/112")],
        ));

        // v4 matches
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_some());
        // v6 matches
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_some()
        );
        // v4 outside range
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 1, 5)), None).is_none());
        // v6 outside range
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 1, 0])), None)
                .is_none()
        );
    }

    #[test]
    fn cidr_family_mismatch() {
        let mut store = ServiceStore::default();
        store.insert(make_service("v4", "ns", vec![], vec![cidr("10.0.0.0/24")]));
        store.insert(make_service("v6", "ns", vec![], vec![cidr("fd00::/112")]));

        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_some()
        );
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_some());

        // IPv4 addresses should never match IPv6 CIDRs.
        assert!(
            store
                .get_best_by_vip(&nw(ip(0xfd, 0, 0, 0)), None)
                .is_none()
        );
        // IPv6 addresses should never match IPv4 CIDRs.
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0x0a00, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_none()
        );
    }

    #[test]
    fn exact_v4_with_cidr_v6() {
        let mut store = ServiceStore::default();
        // Service with exact v4 VIP and v6 CIDR
        store.insert(make_service(
            "mixed",
            "ns",
            vec![ip(10, 0, 0, 1)],
            vec![cidr("fd00::/112")],
        ));

        // Exact v4 match
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 1)), None).is_some());
        // v6 CIDR match
        assert!(
            store
                .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
                .is_some()
        );
        // v4 not in exact set
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 2)), None).is_none());
    }

    #[test]
    fn exact_match_priority_over_cidr_v4() {
        let mut store = ServiceStore::default();
        store.insert(make_service(
            "cidr-svc",
            "ns",
            vec![],
            vec![cidr("10.0.0.0/24")],
        ));
        store.insert(make_service(
            "exact-svc",
            "ns",
            vec![ip(10, 0, 0, 5)],
            vec![],
        ));

        let svc = store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).unwrap();
        assert_eq!(svc.name, "exact-svc");

        let svc = store.get_best_by_vip(&nw(ip(10, 0, 0, 6)), None).unwrap();
        assert_eq!(svc.name, "cidr-svc");
    }

    #[test]
    fn exact_match_priority_over_cidr_v6() {
        let mut store = ServiceStore::default();
        store.insert(make_service(
            "cidr-svc",
            "ns",
            vec![],
            vec![cidr("fd00::/112")],
        ));
        store.insert(make_service(
            "exact-svc",
            "ns",
            vec![ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])],
            vec![],
        ));

        let svc = store
            .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 5])), None)
            .unwrap();
        assert_eq!(svc.name, "exact-svc");

        let svc = store
            .get_best_by_vip(&nw(ip6([0xfd00, 0, 0, 0, 0, 0, 0, 6])), None)
            .unwrap();
        assert_eq!(svc.name, "cidr-svc");
    }

    #[test]
    fn cidr_network_scoping() {
        let mut store = ServiceStore::default();
        let svc = Service {
            name: "svc".into(),
            namespace: "ns".into(),
            hostname: "svc.ns.svc.cluster.local".into(),
            vips: vec![],
            cidr_vips: vec![NetworkCidr {
                network: "net-a".into(),
                cidr: cidr("10.0.0.0/24"),
            }],
            ports: HashMap::new(),
            endpoints: EndpointSet::from_list([]),
            subject_alt_names: vec![],
            waypoint: None,
            weighted_waypoints: vec![],
            load_balancer: None,
            ip_families: None,
            canonical: false,
            visibility: Visibility::Public,
        };
        store.insert(svc);

        let addr_a = NetworkAddress {
            network: "net-a".into(),
            address: ip(10, 0, 0, 5),
        };
        assert!(store.get_best_by_vip(&addr_a, None).is_some());

        let addr_b = NetworkAddress {
            network: "net-b".into(),
            address: ip(10, 0, 0, 5),
        };
        assert!(store.get_best_by_vip(&addr_b, None).is_none());
    }

    #[test]
    fn cidr_remove_cleanup() {
        let mut store = ServiceStore::default();
        store.insert(make_service("svc", "ns", vec![], vec![cidr("10.0.0.0/24")]));

        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_some());

        store.remove(&NamespacedHostname {
            namespace: "ns".into(),
            hostname: "svc.ns.svc.cluster.local".into(),
        });

        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_none());
        assert!(store.by_cidr_vip.is_empty());
    }

    #[test]
    fn overlapping_cidr_different_namespaces() {
        let mut store = ServiceStore::default();
        store.insert(make_service(
            "svc",
            "ns-a",
            vec![],
            vec![cidr("10.0.0.0/24")],
        ));
        store.insert(make_service(
            "svc",
            "ns-b",
            vec![],
            vec![cidr("10.0.0.0/24")],
        ));

        assert_eq!(store.by_cidr_vip.len(), 2);

        let ns_a: Strng = "ns-a".into();
        let ns_b: Strng = "ns-b".into();

        assert_eq!(
            store
                .get_best_by_vip(&nw(ip(10, 0, 0, 5)), Some(&ns_a))
                .unwrap()
                .namespace,
            ns_a,
        );
        assert_eq!(
            store
                .get_best_by_vip(&nw(ip(10, 0, 0, 5)), Some(&ns_b))
                .unwrap()
                .namespace,
            ns_b,
        );

        store.remove(&NamespacedHostname {
            namespace: "ns-a".into(),
            hostname: "svc.ns-a.svc.cluster.local".into(),
        });
        assert_eq!(store.by_cidr_vip.len(), 1);
        let svc = store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).unwrap();
        assert_eq!(svc.namespace, "ns-b");

        store.remove(&NamespacedHostname {
            namespace: "ns-b".into(),
            hostname: "svc.ns-b.svc.cluster.local".into(),
        });
        assert!(store.by_cidr_vip.is_empty());
        assert!(store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).is_none());
    }

    #[test]
    fn cidr_namespace_preferred_over_cidr_specificity() {
        let mut store = ServiceStore::default();
        // Less-specific /16 in the local namespace.
        store.insert(make_service(
            "local",
            "ns-local",
            vec![],
            vec![cidr("10.0.0.0/16")],
        ));
        // More-specific /24 in a shared/global namespace that no client belongs to.
        store.insert(make_service(
            "global",
            "istio-system",
            vec![],
            vec![cidr("10.0.0.0/24")],
        ));

        let ns_local: Strng = "ns-local".into();
        let ns_other: Strng = "ns-other".into();

        // Local namespace wins even though its CIDR is less specific.
        let svc = store
            .get_best_by_vip(&nw(ip(10, 0, 0, 5)), Some(&ns_local))
            .unwrap();
        assert_eq!(svc.namespace, ns_local);
        assert_eq!(svc.name, "local");

        // From ns-other, neither service is in-namespace, so longest prefix wins.
        let svc = store
            .get_best_by_vip(&nw(ip(10, 0, 0, 5)), Some(&ns_other))
            .unwrap();
        assert_eq!(svc.name, "global");

        // With no namespace preference, longest prefix wins.
        let svc = store.get_best_by_vip(&nw(ip(10, 0, 0, 5)), None).unwrap();
        assert_eq!(svc.name, "global");

        // Outside /24 but inside /16 — only the local match is available regardless of ns.
        let svc = store
            .get_best_by_vip(&nw(ip(10, 0, 1, 5)), Some(&ns_other))
            .unwrap();
        assert_eq!(svc.name, "local");
    }

    // Endpoints arriving before their service are staged, not reindexed, until the
    // service materializes; on flush the unhealthy one is filtered out.
    #[test]
    fn apply_endpoints_stages_and_filters_on_flush() {
        let mut store = ServiceStore::default();
        let host = nshost("svc", "ns");

        let mut upserts = HashMap::new();
        upserts.insert(
            "ep-healthy".into(),
            endpoint("ep-healthy", HealthStatus::Healthy),
        );
        upserts.insert(
            "ep-unhealthy".into(),
            endpoint("ep-unhealthy", HealthStatus::Unhealthy),
        );
        store.apply_endpoints(&host, upserts, HashSet::new());

        // Staged, not applied: no service exists yet, so nothing is reindexed.
        assert_eq!(store.num_staged_services(), 1);
        assert_eq!(store.endpoint_reindexes(), 0);
        assert!(store.get_by_namespaced_host(&host).is_none());

        // Once the service arrives, staged endpoints are flushed and the unhealthy
        // one is filtered out.
        store.insert(make_service("svc", "ns", vec![ip(10, 0, 0, 1)], vec![]));
        assert_eq!(store.num_staged_services(), 0);
        let svc = store.get_by_namespaced_host(&host).unwrap();
        assert_eq!(svc.endpoints.len(), 1);
        assert!(svc.endpoints.contains(&"ep-healthy".into()));
        assert!(!svc.endpoints.contains(&"ep-unhealthy".into()));
    }

    // Removals against staged (not-yet-received) services: pruning an entry keeps
    // the service key staged, emptying the staged map drops the key, and a removal
    // with nothing staged is a no-op (no panic, no empty entry created).
    #[test]
    fn apply_endpoints_staged_removals() {
        let mut store = ServiceStore::default();
        let host = nshost("svc", "ns");

        let mut upserts = HashMap::new();
        upserts.insert("ep1".into(), endpoint("ep1", HealthStatus::Healthy));
        upserts.insert("ep2".into(), endpoint("ep2", HealthStatus::Healthy));
        store.apply_endpoints(&host, upserts, HashSet::new());
        assert_eq!(store.num_staged_services(), 1);

        // Remove one of two staged endpoints: the service key remains staged.
        store.apply_endpoints(&host, HashMap::new(), HashSet::from(["ep1".into()]));
        assert_eq!(store.num_staged_services(), 1);

        // Removing the last staged endpoint drops the staged service entirely.
        store.apply_endpoints(&host, HashMap::new(), HashSet::from(["ep2".into()]));
        assert_eq!(store.num_staged_services(), 0);

        // Removing again with nothing staged is a no-op: no empty entry created.
        store.apply_endpoints(&host, HashMap::new(), HashSet::from(["missing".into()]));
        assert_eq!(store.num_staged_services(), 0);
        assert_eq!(store.endpoint_reindexes(), 0);
    }

    // A workload going unhealthy on re-insertion (same uid in both the removal and
    // the upsert) must still evict its previously-healthy endpoint.
    #[test]
    fn apply_endpoints_present_unhealthy_reinsert_evicts() {
        let mut store = ServiceStore::default();
        let host = nshost("svc", "ns");

        // Service present, with a healthy endpoint already applied.
        store.insert(make_service("svc", "ns", vec![ip(10, 0, 0, 1)], vec![]));
        let mut upserts = HashMap::new();
        upserts.insert("ep1".into(), endpoint("ep1", HealthStatus::Healthy));
        store.apply_endpoints(&host, upserts, HashSet::new());
        assert_eq!(store.endpoint_reindexes(), 1);
        assert!(
            store
                .get_by_namespaced_host(&host)
                .unwrap()
                .endpoints
                .contains(&"ep1".into())
        );

        // Re-insertion of the same uid, now unhealthy: the removal drops the stale
        // endpoint and the unhealthy upsert is filtered out, so ep1 disappears.
        let mut upserts = HashMap::new();
        upserts.insert("ep1".into(), endpoint("ep1", HealthStatus::Unhealthy));
        store.apply_endpoints(&host, upserts, HashSet::from(["ep1".into()]));
        assert_eq!(store.endpoint_reindexes(), 2);
        let svc = store.get_by_namespaced_host(&host).unwrap();
        assert_eq!(svc.endpoints.len(), 0);
        assert!(!svc.endpoints.contains(&"ep1".into()));
    }

    // A healthy re-upsert of an already-present uid (same uid in both the removal and the upsert) must
    // leave the new endpoint in place.
    #[test]
    fn apply_endpoints_present_removal_applied_before_upsert() {
        let mut store = ServiceStore::default();
        let host = nshost("svc", "ns");

        // Service present, with the original endpoint (port 80 -> 8080).
        store.insert(make_service("svc", "ns", vec![ip(10, 0, 0, 1)], vec![]));
        let mut old = endpoint("ep1", HealthStatus::Healthy);
        old.port = HashMap::from([(80, 8080)]);
        store.apply_endpoints(&host, HashMap::from([("ep1".into(), old)]), HashSet::new());

        // Same uid removed and re-upserted (healthy) in one batch, now port 90 -> 9090.
        let mut new = endpoint("ep1", HealthStatus::Healthy);
        new.port = HashMap::from([(90, 9090)]);
        store.apply_endpoints(
            &host,
            HashMap::from([("ep1".into(), new)]),
            HashSet::from(["ep1".into()]),
        );

        // The new endpoint survives (not deleted by its own removal) and reflects
        // the upsert, not the stale port mapping.
        let svc = store.get_by_namespaced_host(&host).unwrap();
        assert_eq!(svc.endpoints.len(), 1);
        assert_eq!(
            svc.endpoints.get(&"ep1".into()).unwrap().port,
            HashMap::from([(90, 9090)])
        );
    }
}
