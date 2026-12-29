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

use std::env;
use std::sync::LazyLock;

pub mod admin;
pub mod app;
pub mod assertions;
pub mod baggage;
pub mod cert_fetcher;
pub mod config;
pub mod copy;
pub mod dns;
pub mod drain;
pub mod hyper_util;
pub mod identity;
#[cfg(target_os = "linux")]
pub mod inpod;
pub mod metrics;
pub mod proxy;
pub mod proxyfactory;
pub mod rbac;
pub mod readiness;
pub mod signal;
pub mod socket;
pub mod state;
pub mod strng;
pub mod telemetry;
pub mod time;
pub mod tls;
pub mod version;
pub mod xds;

#[cfg(any(test, feature = "testing"))]
pub mod test_helpers;

#[allow(dead_code)]
static PQC_ENABLED: LazyLock<bool> =
    LazyLock::new(|| env::var("COMPLIANCE_POLICY").unwrap_or_default() == "pqc");

pub(crate) const TLS12_ENABLED_VAR: &str = "TLS12_ENABLED";
pub(crate) const MESH_CIPHER_SUITES_VAR: &str = "MESH_CIPHER_SUITES";

#[allow(dead_code)]
static TLS12_ENABLED: LazyLock<bool> =
    LazyLock::new(|| env::var(TLS12_ENABLED_VAR).unwrap_or_default() == "true");

// `Err` holds an operator-facing message, surfaced at startup by `construct_config`.
static MESH_CIPHER_SUITES: LazyLock<Result<Vec<rustls::CipherSuite>, String>> =
    LazyLock::new(|| {
        tls::parse_cipher_suites(&env::var(MESH_CIPHER_SUITES_VAR).unwrap_or_default())
    });

/// Set `ENABLE_EXTENDED_SPIFFE_IDS=false` to accept only canonical SPIFFE IDs, as before extended
/// IDs were supported. istiod has the same switch for sidecars: `PILOT_ENABLE_EXTENDED_SPIFFE_IDS`.
static EXTENDED_SPIFFE_IDS: LazyLock<bool> =
    LazyLock::new(|| env::var("ENABLE_EXTENDED_SPIFFE_IDS").unwrap_or_default() != "false");
