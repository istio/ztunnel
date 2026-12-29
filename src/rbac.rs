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

use ipnet::IpNet;

use std::fmt;
use std::fmt::{Display, Formatter};
use std::net::SocketAddr;
use tracing::{instrument, trace, warn};
use xds::istio::security::Address as XdsAddress;
use xds::istio::security::Authorization as XdsRbac;
use xds::istio::security::Match;
use xds::istio::security::ServiceAccountMatch as XdsServiceAccountMatch;
use xds::istio::security::StringMatch as XdsStringMatch;
use xds::istio::security::string_match::MatchType;

use crate::identity::Identity;

use crate::state::workload::{WorkloadError, byte_to_ip};
use crate::strng::Strng;
use crate::{strng, xds};

#[derive(Debug, Hash, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Authorization {
    pub name: Strng,
    pub namespace: Strng,
    pub scope: RbacScope,
    pub action: RbacAction,
    pub rules: Vec<Vec<Vec<RbacMatch>>>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub struct Connection {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub src_identity: Option<Identity>,
    pub dst_network: Strng,
}

struct OptionDisplay<'a, T>(&'a Option<T>);

impl<T: Display> Display for OptionDisplay<'_, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => write!(f, "None"),
            Some(i) => write!(f, "{i}"),
        }
    }
}

impl Display for Connection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}({})->{}",
            self.src,
            OptionDisplay(&self.src_identity),
            self.dst
        )
    }
}

impl Authorization {
    pub fn to_key(&self) -> Strng {
        let mut res = String::with_capacity(1 + self.namespace.len() + self.name.len());
        res.push_str(&self.namespace);
        res.push('/');
        res.push_str(&self.name);
        res.into()
    }

    #[instrument(level = "trace", skip_all, fields(policy=self.to_key().as_str()))]
    pub fn matches(&self, conn: &Connection) -> bool {
        let full_identity = conn.src_identity.as_ref();
        let id = conn
            .src_identity
            .as_ref()
            .map(|i| i.to_strng())
            .unwrap_or_default();
        let ns = conn
            .src_identity
            .as_ref()
            .map(|i| i.namespace().clone())
            .unwrap_or_default();
        if self.rules.is_empty() {
            trace!(matches = false, "empty rules");
            return false;
        }
        // An Authorization Policy can have multiple rules
        // If ANY rule matches it's a match...
        for rule in self.rules.iter() {
            // Rule typically has 1-3 clauses (from,to,when)
            // If ALL clauses match, it is a match...
            let mut rule_match = true;
            for clause in rule.iter() {
                // We can have multiple mg (RbacMatch) in a clause, for example "Match ns=A,SA=B or ns=C"
                // So we need ANY mg to match...
                let mut clause_match = false;
                for mg in clause.iter() {
                    // Empty matches come from HTTP attributes istiod stripped.
                    // ALLOW skips them, so they can't widen access.
                    // DENY only requires L4 attributes to match:
                    //   from: ns=pci, when: header x=y  =>  deny from ns=pci
                    //   when: header x=y                =>  deny everything (fail closed)
                    if self.action == RbacAction::Allow && mg.is_empty() {
                        trace!(matches = false, "empty match");
                        continue;
                    }
                    if mg.unsupported {
                        // One of this match's conditions could not be represented, so we cannot
                        // tell whether it holds. Resolve it the way that does not grant access:
                        // an ALLOW match we cannot evaluate must not match, a DENY match must.
                        let matches = self.action == RbacAction::Deny;
                        trace!(%matches, "match has a condition we could not read");
                        if matches {
                            clause_match = true;
                            break;
                        }
                        continue;
                    }
                    // We need ALL of these to match. Within each type, ANY must match
                    let mut m = true;
                    m &= Self::matches_internal(
                        "destination_ip",
                        &mg.destination_ips,
                        &mg.not_destination_ips,
                        |i| i.contains(&conn.dst.ip()),
                    );
                    m &= Self::matches_internal(
                        "source_ips",
                        &mg.source_ips,
                        &mg.not_source_ips,
                        |i| i.contains(&conn.src.ip()),
                    );
                    m &= Self::matches_internal(
                        "destination_ports",
                        &mg.destination_ports,
                        &mg.not_destination_ports,
                        |p| *p == conn.dst.port(),
                    );
                    m &= Self::matches_internal(
                        "service_accounts",
                        &mg.service_accounts,
                        &mg.not_service_accounts,
                        |p| p.matches(&full_identity),
                    );
                    m &= Self::matches_internal(
                        "principals",
                        &mg.principals,
                        &mg.not_principals,
                        |p| p.matches_principal(&id),
                    );
                    m &= Self::matches_internal(
                        "namespaces",
                        &mg.namespaces,
                        &mg.not_namespaces,
                        |p| p.matches(&ns),
                    );

                    if m {
                        clause_match = true;
                        break;
                    }
                }

                if clause.is_empty() {
                    clause_match = true;
                    trace!(matches = clause_match, "empty clause");
                } else {
                    trace!(matches = clause_match, "clause");
                }
                rule_match &= clause_match;
                if !rule_match {
                    // Short circuit
                    break;
                }
            }
            trace!(matches = rule_match, "rule");
            if rule_match {
                return true;
            }
        }
        false
    }

    #[instrument(name= "match", level = "trace", skip_all, fields(%desc))]
    fn matches_internal<T: fmt::Debug>(
        desc: &'static str,
        positive: &Vec<T>,
        negative: &Vec<T>,
        mut predicate: impl FnMut(&T) -> bool,
    ) -> bool {
        let pm = if positive.is_empty() {
            trace!(matches = true, "type" = "positive", "no match declared");
            true
        } else {
            let matches = positive.iter().any(&mut predicate);
            trace!(%matches, "type"="positive", "{positive:?}");
            matches
        };
        let nm = if negative.is_empty() {
            trace!(matches = true, "type" = "negative", "no match declared");
            true
        } else {
            let matches = !negative.iter().any(&mut predicate);
            trace!(%matches, "type"="negative", "{negative:?}");
            matches
        };
        pm && nm
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RbacMatch {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub namespaces: Vec<StringMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_namespaces: Vec<StringMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub service_accounts: Vec<ServiceAccountMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_service_accounts: Vec<ServiceAccountMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub principals: Vec<StringMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_principals: Vec<StringMatch>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub source_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_source_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub destination_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_destination_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub destination_ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub not_destination_ports: Vec<u16>,
    /// Set when the control plane sent a condition we could not represent, such as a string
    /// match type we do not know about. The match is then resolved by action rather than by
    /// its conditions, since the conditions we kept are not the whole match.
    #[serde(skip_serializing_if = "is_false", default)]
    pub unsupported: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl RbacMatch {
    fn is_empty(&self) -> bool {
        !self.unsupported
            && self.namespaces.is_empty()
            && self.not_namespaces.is_empty()
            && self.service_accounts.is_empty()
            && self.not_service_accounts.is_empty()
            && self.principals.is_empty()
            && self.not_principals.is_empty()
            && self.source_ips.is_empty()
            && self.not_source_ips.is_empty()
            && self.destination_ips.is_empty()
            && self.not_destination_ips.is_empty()
            && self.destination_ports.is_empty()
            && self.not_destination_ports.is_empty()
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
pub enum StringMatch {
    Prefix(Strng),
    Suffix(Strng),
    Exact(Strng),
    Presence(),
}

impl StringMatch {
    pub fn matches_principal(&self, check: &Strng) -> bool {
        // Istio matches all assumes spiffe:// prefix. This includes prefix matches.
        // A prefix match for "*foo" means "spiffe://*foo".
        // So we strip it, and fail if it isn't present.
        let Some(check) = check.strip_prefix("spiffe://") else {
            return false;
        };
        self.matches(check)
    }

    pub fn matches(&self, check: &str) -> bool {
        match self {
            StringMatch::Prefix(pre) => check.starts_with(pre.as_str()),
            StringMatch::Suffix(suf) => check.ends_with(suf.as_str()),
            StringMatch::Exact(exact) => exact.as_str() == check,
            StringMatch::Presence() => !check.is_empty(),
        }
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountMatch {
    namespace: Strng,
    service_account: Strng,
}

impl ServiceAccountMatch {
    pub fn matches(&self, check: &Option<&Identity>) -> bool {
        match check {
            Some(id) => {
                id.namespace() == &self.namespace && id.service_account() == &self.service_account
            }
            // No identity at all, this does not match
            None => false,
        }
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum RbacScope {
    Global,
    Namespace,
    WorkloadSelector,
}

impl From<xds::istio::security::Scope> for RbacScope {
    fn from(value: xds::istio::security::Scope) -> Self {
        match value {
            xds::istio::security::Scope::WorkloadSelector => RbacScope::WorkloadSelector,
            xds::istio::security::Scope::Namespace => RbacScope::Namespace,
            xds::istio::security::Scope::Global => RbacScope::Global,
        }
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum RbacAction {
    Allow,
    Deny,
}

impl From<xds::istio::security::Action> for RbacAction {
    fn from(value: xds::istio::security::Action) -> Self {
        match value {
            xds::istio::security::Action::Allow => RbacAction::Allow,
            xds::istio::security::Action::Deny => RbacAction::Deny,
        }
    }
}

impl TryFrom<XdsRbac> for Authorization {
    type Error = WorkloadError;

    fn try_from(resource: XdsRbac) -> Result<Self, Self::Error> {
        let rules = resource
            .rules
            .into_iter()
            .map(|r| {
                r.clauses
                    .into_iter()
                    .map(|c| {
                        c.matches
                            .into_iter()
                            .map(|m| TryInto::<RbacMatch>::try_into(&m))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Authorization {
            name: strng::new(&resource.name),
            namespace: strng::new(&resource.namespace),
            scope: RbacScope::from(xds::istio::security::Scope::try_from(resource.scope)?),
            action: RbacAction::from(xds::istio::security::Action::try_from(resource.action)?),
            rules,
            dry_run: resource.dry_run,
        })
    }
}

fn to_string_matches(matches: &[XdsStringMatch], unsupported: &mut bool) -> Vec<StringMatch> {
    matches
        .iter()
        .filter_map(|m| match StringMatch::try_from(m) {
            Ok(m) => Some(m),
            Err(e) => {
                warn!("policy has a string match we cannot apply: {e}");
                *unsupported = true;
                None
            }
        })
        .collect()
}

fn to_cidrs(addresses: &[XdsAddress], unsupported: &mut bool) -> Vec<IpNet> {
    addresses
        .iter()
        .filter_map(|a| match IpNet::try_from(a) {
            Ok(a) => Some(a),
            Err(e) => {
                warn!("policy has an address we cannot apply: {e}");
                *unsupported = true;
                None
            }
        })
        .collect()
}

fn to_ports(ports: &[u32], unsupported: &mut bool) -> Vec<u16> {
    ports
        .iter()
        .filter_map(|p| match u16::try_from(*p) {
            Ok(p) => Some(p),
            Err(_) => {
                warn!("policy has a port we cannot apply: {p}");
                *unsupported = true;
                None
            }
        })
        .collect()
}

impl TryFrom<&Match> for RbacMatch {
    type Error = WorkloadError;

    // A condition we cannot represent is recorded rather than quietly left out. Leaving one out
    // drops the whole condition when it was the only entry of its type, and a match with no
    // conditions of a type matches every connection, which grants more than was configured.
    fn try_from(resource: &Match) -> Result<Self, Self::Error> {
        let mut unsupported = false;
        let m = RbacMatch {
            namespaces: to_string_matches(&resource.namespaces, &mut unsupported),
            not_namespaces: to_string_matches(&resource.not_namespaces, &mut unsupported),
            service_accounts: resource.service_accounts.iter().map(From::from).collect(),
            not_service_accounts: resource
                .not_service_accounts
                .iter()
                .map(From::from)
                .collect(),
            principals: to_string_matches(&resource.principals, &mut unsupported),
            not_principals: to_string_matches(&resource.not_principals, &mut unsupported),
            source_ips: to_cidrs(&resource.source_ips, &mut unsupported),
            not_source_ips: to_cidrs(&resource.not_source_ips, &mut unsupported),
            destination_ips: to_cidrs(&resource.destination_ips, &mut unsupported),
            not_destination_ips: to_cidrs(&resource.not_destination_ips, &mut unsupported),
            destination_ports: to_ports(&resource.destination_ports, &mut unsupported),
            not_destination_ports: to_ports(&resource.not_destination_ports, &mut unsupported),
            unsupported: false,
        };
        Ok(RbacMatch { unsupported, ..m })
    }
}

impl TryFrom<&XdsAddress> for IpNet {
    type Error = WorkloadError;
    fn try_from(resource: &XdsAddress) -> Result<Self, Self::Error> {
        Ok(IpNet::new(
            byte_to_ip(&resource.address)?,
            resource.length as u8,
        )?)
    }
}

impl TryFrom<&XdsStringMatch> for StringMatch {
    type Error = WorkloadError;

    fn try_from(resource: &XdsStringMatch) -> Result<Self, Self::Error> {
        match resource.match_type.as_ref() {
            Some(MatchType::Exact(s)) => Ok(StringMatch::Exact(s.into())),
            Some(MatchType::Prefix(s)) => Ok(StringMatch::Prefix(s.into())),
            Some(MatchType::Suffix(s)) => Ok(StringMatch::Suffix(s.into())),
            Some(MatchType::Presence(_)) => Ok(StringMatch::Presence()),
            // Unset also covers a match type added by a newer control plane than this build.
            None => Err(WorkloadError::MissingStringMatchType),
        }
    }
}

impl From<&XdsServiceAccountMatch> for ServiceAccountMatch {
    fn from(resource: &XdsServiceAccountMatch) -> Self {
        Self {
            namespace: resource.namespace.as_str().into(),
            service_account: resource.service_account.as_str().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    macro_rules! rbac_test{
        ($name:ident, $m:expr, $($con:expr => $res:expr),*) => {
            rbac_test!($name, $name, $m, $($con => $res),*);
        };
        ($test_name:ident, $name:ident, $m:expr, $($con:expr => $res:expr),*) => {
            #[test]
            fn $test_name() {
                let m = RbacMatch {
                    $name: $m,
                    ..Default::default()
                };
                let pol = allow_policy(stringify!($name), vec![vec![vec![m]]]);
                $(
                    assert_eq!(pol.matches($con), $res, "{}", $con);
                )*
            }
        };
    }

    fn allow_policy(name: &str, rules: Vec<Vec<Vec<RbacMatch>>>) -> Authorization {
        Authorization {
            name: name.into(),
            namespace: "namespace".into(),
            scope: RbacScope::Global,
            action: RbacAction::Allow,
            rules,
            dry_run: false,
        }
    }

    fn plaintext_conn() -> Connection {
        Connection {
            src_identity: None,
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:8080".parse().unwrap(),
        }
    }

    fn tls_conn() -> Connection {
        Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "namespace".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:8080".parse().unwrap(),
        }
    }

    fn tls_conn_alt() -> Connection {
        Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td-alt".into(),
                namespace: "ns-alt".into(),
                service_account: "sa=alt".into(),
            }),
            src: "127.0.0.3:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.4:9090".parse().unwrap(),
        }
    }

    /// `tls_conn` with an extended ID.
    fn tls_conn_extended() -> Connection {
        Connection {
            src_identity: Some("spiffe://td/t/1/ns/namespace/sa/account".parse().unwrap()),
            ..tls_conn()
        }
    }

    #[test_case(RbacAction::Allow; "allow")]
    #[test_case(RbacAction::Deny; "deny")]
    fn rbac_empty_policy(action: RbacAction) {
        for (rules, expected) in [
            (
                vec![vec![vec![RbacMatch::default()]]],
                action == RbacAction::Deny,
            ),
            (vec![vec![vec![]]], true),
            (vec![vec![]], true),
            (vec![], false),
        ] {
            let pol = Authorization {
                action,
                ..allow_policy("empty", rules)
            };
            for conn in [plaintext_conn(), tls_conn(), tls_conn_alt()] {
                assert_eq!(pol.matches(&conn), expected, "{pol:?}: {conn}");
            }
        }
    }

    #[test_case(RbacAction::Allow; "allow")]
    #[test_case(RbacAction::Deny; "deny")]
    fn rbac_empty_match_with_l4(action: RbacAction) {
        let port = RbacMatch {
            destination_ports: vec![8080],
            ..Default::default()
        };
        let not_port = RbacMatch {
            not_destination_ports: vec![8080],
            ..Default::default()
        };
        let empty_matches = action == RbacAction::Deny;
        for (name, rule, expected, expected_alt) in [
            (
                "l4 with http-only when",
                vec![vec![port.clone()], vec![RbacMatch::default()]],
                empty_matches,
                false,
            ),
            (
                "http-only from with l4 exclusion",
                vec![vec![RbacMatch::default()], vec![not_port.clone()]],
                false,
                empty_matches,
            ),
            (
                "l4 or http-only to",
                vec![vec![port.clone(), RbacMatch::default()]],
                true,
                empty_matches,
            ),
            (
                "http-only or l4 to with l4 when",
                vec![vec![RbacMatch::default(), not_port], vec![port]],
                empty_matches,
                false,
            ),
        ] {
            let pol = Authorization {
                action,
                ..allow_policy(name, vec![rule])
            };
            assert_eq!(pol.matches(&plaintext_conn()), expected, "{name}");
            assert_eq!(pol.matches(&tls_conn()), expected, "{name}");
            assert_eq!(pol.matches(&tls_conn_alt()), expected_alt, "{name}");
        }
    }

    #[test]
    fn rbac_nesting() {
        let pol = allow_policy(
            "nested",
            vec![vec![
                vec![
                    RbacMatch {
                        namespaces: vec![StringMatch::Exact("a".into())],
                        ..Default::default()
                    },
                    RbacMatch {
                        namespaces: vec![StringMatch::Exact("b".into())],
                        ..Default::default()
                    },
                ],
                vec![RbacMatch {
                    destination_ports: vec![80],
                    ..Default::default()
                }],
            ]],
        );
        // Can match either namespace...
        assert!(pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "a".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        assert!(pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "b".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        // Policy is applied regardless of network
        assert!(pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "b".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "remote".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        // Wrong namespace
        assert!(!pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "bad".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        // Wrong port
        assert!(!pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "b".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:12345".parse().unwrap(),
        }));
    }

    #[test]
    fn rbac_multi_rule() {
        let pol = allow_policy(
            "nested",
            vec![
                vec![vec![RbacMatch {
                    namespaces: vec![StringMatch::Exact("a".into())],
                    ..Default::default()
                }]],
                vec![vec![RbacMatch {
                    namespaces: vec![StringMatch::Exact("b".into())],
                    ..Default::default()
                }]],
            ],
        );
        // Can match either namespace...
        assert!(pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "a".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        assert!(pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "b".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
        // Wrong namespace
        assert!(!pol.matches(&Connection {
            src_identity: Some(Identity::Spiffe {
                trust_domain: "td".into(),
                namespace: "bad".into(),
                service_account: "account".into(),
            }),
            src: "127.0.0.1:1234".parse().unwrap(),
            dst_network: "".into(),
            dst: "127.0.0.2:80".parse().unwrap(),
        }));
    }

    rbac_test!(namespaces, vec![StringMatch::Exact("namespace".into())],
        &plaintext_conn() => false,
        &tls_conn() => true,
        &tls_conn_alt() => false,
        &tls_conn_extended() => true);
    rbac_test!(not_namespaces, vec![StringMatch::Exact("namespace".into())],
        &plaintext_conn() => true,
        &tls_conn() => false,
        &tls_conn_alt() => true,
        &tls_conn_extended() => false);

    rbac_test!(service_accounts, vec![ServiceAccountMatch {namespace: "namespace".into(), service_account: "account".into() }],
        &plaintext_conn() => false,
        &tls_conn() => true,
        &tls_conn_alt() => false,
        &tls_conn_extended() => true);
    rbac_test!(not_service_accounts, vec![ServiceAccountMatch {namespace: "namespace".into(), service_account: "account".into() }],
        &plaintext_conn() => true,
        &tls_conn() => false,
        &tls_conn_alt() => true,
        &tls_conn_extended() => false);

    // `principals` match the full ID.
    rbac_test!(principals, vec![StringMatch::Exact("td/ns/namespace/sa/account".into())],
        &plaintext_conn() => false,
        &tls_conn() => true,
        &tls_conn_alt() => false,
        &tls_conn_extended() => false);
    rbac_test!(not_principals, vec![StringMatch::Exact("td/ns/namespace/sa/account".into())],
        &plaintext_conn() => true,
        &tls_conn() => false,
        &tls_conn_alt() => true,
        &tls_conn_extended() => true);
    rbac_test!(principals_extended, principals, vec![StringMatch::Exact("td/t/1/ns/namespace/sa/account".into())],
        &tls_conn() => false,
        &tls_conn_extended() => true);
    rbac_test!(not_principals_extended, not_principals, vec![StringMatch::Exact("td/t/1/ns/namespace/sa/account".into())],
        &tls_conn() => true,
        &tls_conn_extended() => false);

    rbac_test!(source_ips, vec![IpNet::new("127.0.0.1".parse().unwrap(), 32).unwrap()],
        &plaintext_conn() => true,
        &tls_conn() => true,
        &tls_conn_alt() => false);
    rbac_test!(not_source_ips, vec![IpNet::new("127.0.0.1".parse().unwrap(), 32).unwrap()],
        &plaintext_conn() => false,
        &tls_conn() => false,
        &tls_conn_alt() => true);

    rbac_test!(destination_ips, vec![IpNet::new("127.0.0.2".parse().unwrap(), 32).unwrap()],
        &plaintext_conn() => true,
        &tls_conn() => true,
        &tls_conn_alt() => false);
    rbac_test!(not_destination_ips, vec![IpNet::new("127.0.0.2".parse().unwrap(), 32).unwrap()],
        &plaintext_conn() => false,
        &tls_conn() => false,
        &tls_conn_alt() => true);
    rbac_test!(cidr_range, destination_ips, vec![IpNet::new("127.0.0.1".parse().unwrap(), 24).unwrap()],
        &plaintext_conn() => true,
        &tls_conn() => true,
        &tls_conn_alt() => true);

    rbac_test!(destination_ports, vec![8080],
        &plaintext_conn() => true,
        &tls_conn() => true,
        &tls_conn_alt() => false);
    rbac_test!(not_destination_ports, vec![8080],
        &plaintext_conn() => false,
        &tls_conn() => false,
        &tls_conn_alt() => true);

    #[test_case(StringMatch::Exact("foo".into()), "foo", true; "exact match")]
    #[test_case(StringMatch::Exact("foo".into()), "not", false; "exact mismatch")]
    #[test_case(StringMatch::Exact("foo".into()), "", false; "exact empty mismatch")]
    #[test_case(StringMatch::Prefix("foo".into()), "foobar", true; "prefix match")]
    #[test_case(StringMatch::Prefix("foo".into()), "notfoo", false; "prefix mismatch")]
    #[test_case(StringMatch::Prefix("foo".into()), "", false; "prefix empty mismatch")]
    #[test_case(StringMatch::Suffix("foo".into()), "barfoo", true; "suffix match")]
    #[test_case(StringMatch::Suffix("foo".into()), "foonot", false; "suffix mismatch")]
    #[test_case(StringMatch::Suffix("foo".into()), "", false; "suffix empty mismatch")]
    #[test_case(StringMatch::Presence(), "foo", true; "presence match")]
    #[test_case(StringMatch::Presence(), "", false; "presence mismatch")]
    fn string_match(matcher: StringMatch, matchee: &str, expect: bool) {
        assert_eq!(matcher.matches(matchee), expect)
    }

    // "allow namespace on port 8080", where the namespace condition uses a match type this
    // build does not know about.
    fn unreadable_namespace_match() -> Match {
        Match {
            namespaces: vec![XdsStringMatch { match_type: None }],
            destination_ports: vec![8080],
            ..Default::default()
        }
    }

    #[test]
    fn rbac_records_conditions_it_cannot_read() {
        let m = RbacMatch::try_from(&unreadable_namespace_match()).unwrap();
        assert!(m.namespaces.is_empty());
        assert!(m.unsupported);
        // A match that holds only a condition we could not read is still a match.
        assert!(!m.is_empty());

        let m = RbacMatch::try_from(&Match {
            source_ips: vec![XdsAddress {
                address: bytes::Bytes::copy_from_slice(&[10, 0, 0, 0]),
                length: 33,
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(m.source_ips.is_empty());
        assert!(m.unsupported);

        // 65536 truncated to a u16 is port 0, a condition the policy never asked for.
        let m = RbacMatch::try_from(&Match {
            destination_ports: vec![65536],
            ..Default::default()
        })
        .unwrap();
        assert!(m.destination_ports.is_empty());
        assert!(m.unsupported);

        let m = RbacMatch::try_from(&Match {
            namespaces: vec![XdsStringMatch {
                match_type: Some(MatchType::Exact("namespace".to_string())),
            }],
            destination_ports: vec![8080],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(m.namespaces, vec![StringMatch::Exact("namespace".into())]);
        assert!(!m.unsupported);
    }

    #[test]
    fn rbac_condition_it_cannot_read_does_not_grant_access() {
        let m = RbacMatch::try_from(&unreadable_namespace_match()).unwrap();

        // Without the namespace condition this match covers every source on port 8080, so an
        // ALLOW rule built from it must not match at all.
        let allow = allow_policy("allow", vec![vec![vec![m.clone()]]]);
        assert!(!allow.matches(&tls_conn()));
        assert!(!allow.matches(&tls_conn_alt()));
        assert!(!allow.matches(&plaintext_conn()));

        // A DENY we cannot read in full has to deny rather than let the connection past.
        let deny = Authorization {
            action: RbacAction::Deny,
            ..allow_policy("deny", vec![vec![vec![m]]])
        };
        assert!(deny.matches(&tls_conn()));
        assert!(deny.matches(&tls_conn_alt()));
        assert!(deny.matches(&plaintext_conn()));
    }
}
