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

use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{counter::Counter, family::Family, gauge::Gauge},
    registry::{Registry, Unit},
};

use crate::identity::{CacheKey, Identity};

#[derive(Clone, Hash, Debug, PartialEq, Eq, EncodeLabelSet)]
pub struct CertExpiryLabels {
    pub identity: Identity,
    pub uid: String,
}

impl CertExpiryLabels {
    pub fn from_cache_key(key: &CacheKey) -> Self {
        match key {
            CacheKey::Identity(id) => CertExpiryLabels {
                identity: id.clone(),
                uid: String::new(),
            },
            CacheKey::Workload { id, uid, .. } => CertExpiryLabels {
                identity: id.clone(),
                uid: uid.to_string(),
            },
        }
    }
}

#[derive(Default)]
pub struct Metrics {
    pub cert_expiry_timestamp_seconds: Family<CertExpiryLabels, Gauge>,
    /// Number of managed workload certificates currently revoked in loaded CRLs.
    pub managed_certificates_revoked: Gauge,
    /// Number of revocation episodes: times `managed_certificates_revoked` went from zero to non-zero
    pub managed_certificate_revocation_episodes: Counter,
}

impl Metrics {
    pub fn register(&self, registry: &mut Registry) {
        registry.register_with_unit(
            "cert_expiry_timestamp",
            "Unix timestamp when the workload certificate expires",
            Unit::Seconds,
            self.cert_expiry_timestamp_seconds.clone(),
        );

        registry.register(
            "managed_certificates_revoked",
            "Number of managed workload certificates currently revoked in loaded CRLs (unstable)",
            self.managed_certificates_revoked.clone(),
        );
        registry.register(
            "managed_certificate_revocation_episodes",
             "Number of times the number of workload certificates revoked in loaded CRLs went from zero to non-zero (unstable)", 
             self.managed_certificate_revocation_episodes.clone()
        );
    }

    /// Sync recovation metrics after a change in the set of revoked certificates.
    pub fn update_managed_certificate_revocation_state(&self, prev_count: usize, new_count: usize) {
        self.managed_certificates_revoked.set(new_count as i64);
        if prev_count == 0 && new_count > 0 {
            self.managed_certificate_revocation_episodes.inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::identity::metrics::Metrics;

    #[test]
    fn test_managed_certificate_revocation_episode_semantics() {
        let metrics = Metrics::default();

        // No-op: 0 -> 0
        metrics.update_managed_certificate_revocation_state(0, 0);
        assert_eq!(metrics.managed_certificates_revoked.get(), 0);
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 0);

        // 0 -> 2: episode 1 starts
        metrics.update_managed_certificate_revocation_state(0, 2);
        assert_eq!(metrics.managed_certificates_revoked.get(), 2);
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 1);

        // 2 -> 1: same episode
        metrics.update_managed_certificate_revocation_state(2, 1);
        assert_eq!(metrics.managed_certificates_revoked.get(), 1);
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 1);

        // 1 -> 0: episode ends
        metrics.update_managed_certificate_revocation_state(1, 0);
        assert_eq!(metrics.managed_certificates_revoked.get(), 0);
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 1);

        // 0 -> 1: episode 2 starts
        metrics.update_managed_certificate_revocation_state(0, 1);
        assert_eq!(metrics.managed_certificates_revoked.get(), 1);
        assert_eq!(metrics.managed_certificate_revocation_episodes.get(), 2);
    }
}
