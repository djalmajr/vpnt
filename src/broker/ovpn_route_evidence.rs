//! Linux OpenVPN route evidence: the broker side of the negotiated private
//! query. Only an ack on the current pipe announces the capability; one slot
//! carries the answer the Log form reads, and every answer must match the
//! request, profile, generation and destination it belongs to.
use super::*;
use crate::{
    helper::protocol::{RouteConfiguration, RouteCoverage},
    model::{
        OvpnRouteConfiguration, OvpnRouteCoverage, OvpnRouteDiagnostic, OvpnRouteStatus, Profile,
    },
    netd::protocol::{TunName, supported_transport},
};
use std::net::Ipv4Addr;

/// Longest dotted-quad IPv4 literal. A longer input is refused before any
/// echo: the broker never republishes an unbounded caller string.
const MAX_IPV4_LITERAL: usize = 15;
/// The broker waits at most this long for the helper's evidence, and never
/// past the bridge request's own deadline.
const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(2);
/// Keeps route requests apart from operations and admin queries on the pipe.
const REQUEST_PREFIX: &str = "ovpn-route-evidence-";

/// The single published slot. A well-formed request replaces the whole value,
/// so the reply of a new query never carries the previous ready answer.
pub(super) struct RouteEvidence {
    /// The outstanding request while an answer may still arrive.
    request: Option<RouteRequest>,
    /// What the snapshot publishes: pending until concluded, then the answer.
    diagnostic: OvpnRouteDiagnostic,
    /// The attempt the evidence belongs to, frozen when the request was sent.
    profile: Profile,
    generation: u64,
    /// The connection's transition counter at send time: any later state
    /// change (a reconnect at the same generation included) invalidates it.
    transitions: u64,
    /// The helper pipe epoch: a reconnect invalidates every answer.
    epoch: u64,
}

struct RouteRequest {
    id: String,
    destination: Ipv4Addr,
    deadline: Instant,
}

impl RouteEvidence {
    fn conclude_unavailable(&mut self) {
        self.request = None;
        self.diagnostic.status = OvpnRouteStatus::Unavailable;
        self.diagnostic.interface = None;
        self.diagnostic.coverage = None;
        self.diagnostic.configuration = None;
    }
}

impl From<RouteCoverage> for OvpnRouteCoverage {
    fn from(coverage: RouteCoverage) -> Self {
        match coverage {
            RouteCoverage::Unknown => Self::Unknown,
            RouteCoverage::NotObserved => Self::NotObserved,
            RouteCoverage::Covered => Self::Covered,
            RouteCoverage::NotCovered => Self::NotCovered,
        }
    }
}

impl From<RouteConfiguration> for OvpnRouteConfiguration {
    fn from(configuration: RouteConfiguration) -> Self {
        match configuration {
            RouteConfiguration::Unknown => Self::Unknown,
            RouteConfiguration::NotAttempted => Self::NotAttempted,
            RouteConfiguration::ParserRejected => Self::ParserRejected,
            RouteConfiguration::LocalRejected => Self::LocalRejected,
            RouteConfiguration::HelperRejected => Self::HelperRejected,
            RouteConfiguration::Applied => Self::Applied,
            RouteConfiguration::Withdrawn => Self::Withdrawn,
        }
    }
}

impl<S: SecretStore> Broker<S> {
    pub(super) fn route_diagnostics(&self) -> (Option<bool>, Option<Box<OvpnRouteDiagnostic>>) {
        (
            self.route_evidence_capable.then_some(true),
            self.route_evidence
                .as_ref()
                .map(|evidence| Box::new(evidence.diagnostic.clone())),
        )
    }

    /// Negotiates the route-evidence capability on a valid initial snapshot,
    /// after the cleanup and failure-note probes. `Client::send` is a
    /// `try_send`: a full pipe refuses this optional probe, which is not a
    /// channel failure, so no session is dropped and nothing is retried.
    pub(super) fn request_route_evidence_snapshot(&mut self) {
        if self.route_evidence_probe.is_some() {
            return;
        }
        let Some(client) = &self.client else {
            return;
        };
        let observed = self
            .connections
            .iter()
            .map(|(id, c)| (id.clone(), c.generation))
            .collect();
        if client
            .send(Request {
                id: protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID.into(),
                command: protocol::Command::Snapshot {},
            })
            .is_ok()
        {
            self.route_evidence_probe = Some(observed);
        }
    }

    /// Takes the captured generations of the outstanding probe. `None` when
    /// nothing is outstanding (a late or repeated answer), and only the ack
    /// announces the capability.
    pub(super) fn take_route_probe(&mut self, id: &str) -> Option<BTreeMap<String, u64>> {
        let observed = self.route_evidence_probe.take()?;
        self.route_evidence_capable = id == protocol::OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID;
        Some(observed)
    }

    /// The pipe is gone: forget the capability and conclude the slot so the
    /// UI leaves pending even before it sees the helper-missing state.
    pub(super) fn lose_route_evidence(&mut self) {
        self.route_evidence_capable = false;
        self.route_evidence_probe = None;
        if let Some(evidence) = &mut self.route_evidence {
            evidence.conclude_unavailable();
        }
    }

    /// One explicit query: validate the profile, the capability and the
    /// destination, then send the generation the broker itself holds.
    pub(super) fn inspect_ovpn_route(
        &mut self,
        id: &str,
        destination: &str,
        expires: Instant,
    ) -> Result<(), &'static str> {
        let connection = self.connections.get(id).ok_or("not_found")?;
        if !self.ready {
            return Err("backend_unavailable");
        }
        if !self.route_evidence_capable {
            return Err("unavailable");
        }
        if connection.view.profile.kind != VpnKind::Ovpn {
            return Err("unsupported");
        }
        let generation = connection.generation;
        let profile = connection.view.profile.clone();
        let transitions = connection.transitions;
        // Bounded before any echo: only a short printable literal can be
        // published, never an unbounded caller string or a control sequence.
        let destination = destination.trim();
        if destination.len() > MAX_IPV4_LITERAL || destination.chars().any(char::is_control) {
            return Err("invalid_request");
        }
        let Ok(address) = destination.parse::<Ipv4Addr>() else {
            self.publish_unavailable(&profile, destination, generation, transitions);
            return Ok(());
        };
        if !supported_transport(address) || generation == 0 {
            self.publish_unavailable(&profile, destination, generation, transitions);
            return Ok(());
        }
        let next = self.next.checked_add(1).ok_or("unavailable")?;
        let request_id = format!("{REQUEST_PREFIX}{next}");
        let deadline = expires.min(Instant::now() + EVIDENCE_TIMEOUT);
        self.client
            .as_ref()
            .ok_or("backend_unavailable")?
            .send(Request {
                id: request_id.clone(),
                command: protocol::Command::OvpnRouteEvidence {
                    profile: profile.id.clone(),
                    generation,
                    destination: address,
                },
            })
            .map_err(|_| "backend_unavailable")?;
        self.next = next;
        self.route_evidence = Some(RouteEvidence {
            request: Some(RouteRequest {
                id: request_id,
                destination: address,
                deadline,
            }),
            diagnostic: OvpnRouteDiagnostic {
                profile_id: profile.id.clone(),
                destination: destination.to_string(),
                status: OvpnRouteStatus::Pending,
                interface: None,
                coverage: None,
                configuration: None,
            },
            profile,
            generation,
            transitions,
            epoch: self.epoch,
        });
        Ok(())
    }

    /// Publishes an immediate conclusion without consulting the pipe.
    fn publish_unavailable(
        &mut self,
        profile: &Profile,
        destination: &str,
        generation: u64,
        transitions: u64,
    ) {
        self.route_evidence = Some(RouteEvidence {
            request: None,
            diagnostic: OvpnRouteDiagnostic {
                profile_id: profile.id.clone(),
                destination: destination.to_string(),
                status: OvpnRouteStatus::Unavailable,
                interface: None,
                coverage: None,
                configuration: None,
            },
            profile: profile.clone(),
            generation,
            transitions,
            epoch: self.epoch,
        });
    }

    /// A correlated answer fills the slot; a late, superseded or foreign one
    /// changes nothing and never takes the tunnel down.
    pub(super) fn receive_route_evidence(
        &mut self,
        id: String,
        profile: String,
        generation: u64,
        destination: Ipv4Addr,
        (interface, coverage, configuration): (Option<String>, RouteCoverage, RouteConfiguration),
    ) {
        let Some(evidence) = &mut self.route_evidence else {
            return;
        };
        let Some(request) = &evidence.request else {
            return;
        };
        if request.id != id
            || evidence.diagnostic.profile_id != profile
            || evidence.generation != generation
            || request.destination != destination
        {
            return;
        }
        if !self.route_evidence_capable || evidence.epoch != self.epoch {
            return;
        }
        let Some(connection) = self.connections.get(&profile) else {
            return;
        };
        if connection.generation != generation || connection.transitions != evidence.transitions {
            return;
        }
        if Instant::now() >= request.deadline {
            evidence.conclude_unavailable();
            return;
        }
        // The interface is the attempt's own name, under the protocol's
        // tun-name rule; an invalid one is dropped, never published.
        let interface = interface.filter(|name| TunName::parse(name).is_ok());
        evidence.request = None;
        evidence.diagnostic.status = OvpnRouteStatus::Ready;
        evidence.diagnostic.interface = interface;
        evidence.diagnostic.coverage = Some(coverage.into());
        evidence.diagnostic.configuration = Some(configuration.into());
    }

    /// A correlated `Failed` concludes the slot; an unrelated id is not ours.
    pub(super) fn fail_route_evidence(&mut self, id: &str) -> bool {
        let Some(evidence) = &mut self.route_evidence else {
            return false;
        };
        if evidence.request.as_ref().is_none_or(|r| r.id != id) {
            return false;
        }
        evidence.conclude_unavailable();
        true
    }

    /// Reconciles the published slot with the attempt it belongs to and its
    /// deadline. A changed generation, profile, state transition or pipe makes
    /// a ready or pending answer stale: it becomes unavailable without data.
    pub(super) fn reconcile_route_evidence(&mut self, now: Instant) {
        let Some(evidence) = &mut self.route_evidence else {
            return;
        };
        let expired = evidence.request.as_ref().is_some_and(|r| now >= r.deadline);
        let stale = !self.route_evidence_capable
            || evidence.epoch != self.epoch
            || self
                .connections
                .get(&evidence.diagnostic.profile_id)
                .is_none_or(|c| {
                    c.generation != evidence.generation
                        || c.transitions != evidence.transitions
                        || c.view.profile != evidence.profile
                });
        if expired || stale {
            evidence.conclude_unavailable();
        }
    }
}

#[cfg(test)]
mod tests;
