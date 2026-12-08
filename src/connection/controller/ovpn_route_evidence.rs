//! In-memory route-evidence observation of one live OpenVPN attempt. The
//! attempt owns the observation and publishes it through the engine's worker
//! cell; queries read it only through the worker of the matching generation.
//! Nothing in this module crosses the wire directly: a query maps an
//! observation to the closed wire enums and never sends a CIDR list, a raw
//! parser detail or the profile's own name as an interface. Prefixes live
//! with the attempt only; after a valid join the slot keeps nothing but the
//! terminal classification enum.
use std::net::Ipv4Addr;

/// The network parser indexes pushed routes 1..=256 and refuses anything
/// larger, so the observation keeps the same bound on prefixes.
pub(super) const MAX_OBSERVED_PREFIXES: usize = 256;

/// One received route: network and prefix, exactly as the UP pushed it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Prefix {
    network: Ipv4Addr,
    prefix: u8,
}
impl Prefix {
    pub(super) fn new(network: Ipv4Addr, prefix: u8) -> Self {
        Self { network, prefix }
    }
    /// Whether `destination` falls inside this route.
    pub(super) fn covers(self, destination: Ipv4Addr) -> bool {
        let mask = match self.prefix {
            0 => 0,
            1..=31 => u32::MAX << (32 - self.prefix),
            _ => u32::MAX,
        };
        u32::from(destination) & mask == u32::from(self.network) & mask
    }
}

/// Where the network configuration of one attempt stands. An observation here
/// always belongs to an attempt that was created; `Unknown` states that its
/// configuration is not known, whether because an operation is in flight, its
/// outcome was lost, or the attempt ended without a usable result.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Configuration {
    /// The attempt exists but no network configuration was attempted yet.
    #[default]
    NotAttempted,
    /// The netd operation is in flight or its result is unconfirmed.
    Unknown,
    /// The session parser rejected the UP's network block.
    ParserRejected,
    /// The attempt itself could not prepare the configuration.
    LocalRejected,
    /// The network daemon refused the configuration.
    HelperRejected,
    /// The configuration was applied.
    Applied,
    /// The configuration was withdrawn at a restart epoch change.
    Withdrawn,
}

/// The observation of one attempt, in memory only while it lives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Observation {
    /// The attempt's own interface while it is active; never a name rebuilt
    /// from the profile.
    pub(super) interface: Option<String>,
    /// The latest UP's routes, capped at the network limit. `None` until an
    /// UP is observed and again after every epoch change without a new UP.
    pub(super) routes: Option<Vec<Prefix>>,
    pub(super) configuration: Configuration,
}
impl Observation {
    pub(super) fn fresh() -> Self {
        Self {
            interface: None,
            routes: None,
            configuration: Configuration::NotAttempted,
        }
    }
    /// Coverage of one destination: `None` while no UP is observed.
    pub(super) fn covers(&self, destination: Ipv4Addr) -> Option<bool> {
        self.routes
            .as_ref()
            .map(|routes| routes.iter().any(|route| route.covers(destination)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_coverage_computes_the_route_boundaries() {
        let route = Prefix::new("192.0.2.0".parse().unwrap(), 24);
        assert!(route.covers("192.0.2.0".parse().unwrap()));
        assert!(route.covers("192.0.2.255".parse().unwrap()));
        assert!(!route.covers("192.0.3.0".parse().unwrap()));
        let host = Prefix::new("198.51.100.7".parse().unwrap(), 32);
        assert!(host.covers("198.51.100.7".parse().unwrap()));
        assert!(!host.covers("198.51.100.8".parse().unwrap()));
        // A /0 covers everything even though the parser refuses it.
        let any = Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
        assert!(any.covers("203.0.113.9".parse().unwrap()));
        // The maximum prefix does not shift past the word: a /32 covers
        // only its own address.
        let full = Prefix::new(Ipv4Addr::UNSPECIFIED, 32);
        assert!(full.covers(Ipv4Addr::UNSPECIFIED));
        assert!(!full.covers("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn coverage_is_absent_until_an_up_is_observed() {
        let observed = Observation::fresh();
        assert_eq!(
            observed.covers("192.0.2.5".parse().unwrap()),
            None,
            "no UP yet proves nothing"
        );
        let mut observed = Observation::fresh();
        observed.routes = Some(vec![Prefix::new("192.0.2.0".parse().unwrap(), 24)]);
        assert_eq!(
            observed.covers("192.0.2.5".parse().unwrap()),
            Some(true),
            "a pushed route covers the destination"
        );
        assert_eq!(
            observed.covers("10.9.0.1".parse().unwrap()),
            Some(false),
            "an observed UP without the destination is not coverage"
        );
    }

    #[test]
    fn the_observation_bound_matches_the_network_limit() {
        assert_eq!(MAX_OBSERVED_PREFIXES, 256);
    }
}
