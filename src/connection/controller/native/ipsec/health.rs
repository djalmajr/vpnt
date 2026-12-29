//! Ready, maintenance health and traffic probe for the native IPsec attempt.
//! The connection deadline governs only start/ready; maintenance uses a fresh
//! short budget and the existing probe keeps its own timeout.
use super::*;
use crate::connection::macos::{
    probe::{self, Outcome},
    routing::{TransportDefault, TunnelPlan},
};
use crate::helper::protocol::AddressConflict;
use std::net::IpAddr;

/// One pass of the maintenance check. A pass asks charon, another process, so
/// a full machine can make it late with the tunnel in order.
const PASS: Duration = Duration::from_secs(2);
/// How long a verified tunnel may go without a pass that finished. Ending one
/// costs about the same time, and the traffic with it.
const LATE_LIMIT: Duration = Duration::from_secs(15);

/// Why a pass did not verify the tunnel.
#[derive(Debug)]
enum Unverified {
    /// The time ended first. It saw nothing wrong, and nothing right either.
    Late,
    Failed(Failure),
}

impl Unverified {
    fn from(error: crate::connection::ipsec::Error, step: Step) -> Self {
        match error {
            crate::connection::ipsec::Error::Timeout => Self::Late,
            _ => Self::Failed(Failure::at(step)),
        }
    }

    /// For what only says that it did not finish: canceled goes first.
    fn stopped(expires: Instant, canceled: &AtomicBool, step: Step) -> Self {
        if !canceled.load(Ordering::Acquire) && Instant::now() >= expires {
            Self::Late
        } else {
            Self::Failed(Failure::at(step))
        }
    }

    /// While connecting, the end of the time is a failure of that step.
    fn failure(self, step: Step) -> Failure {
        match self {
            Self::Late => Failure::at(step),
            Self::Failed(failure) => failure,
        }
    }
}

/// What a pass asks outside this process, in order. `Ok(false)`: charon has no
/// active selection. `leased` fails without a reason when it did not finish.
fn verify<S>(
    (expires, canceled, step): (Instant, &AtomicBool, Step),
    peer: impl FnOnce() -> Result<(), crate::connection::ipsec::Error>,
    selected: impl FnOnce() -> Result<S, crate::connection::ipsec::Error>,
    same: impl FnOnce(&S) -> bool,
    leased: impl FnOnce() -> Result<bool, ()>,
) -> Result<bool, Unverified> {
    peer().map_err(|error| Unverified::from(error, step))?;
    let selected = match selected() {
        Ok(selected) => selected,
        Err(crate::connection::ipsec::Error::Busy) => return Ok(false),
        Err(error) => return Err(Unverified::from(error, step)),
    };
    if same(&selected) && leased().map_err(|()| Unverified::stopped(expires, canceled, step))? {
        Ok(true)
    } else {
        Err(Unverified::Failed(Failure::at(step)))
    }
}

/// The routes ask charon too, with their own time.
fn leased(routes: Result<(), crate::connection::routes::Error>) -> Result<bool, ()> {
    match routes {
        Ok(()) => Ok(true),
        Err(crate::connection::routes::Error::TimedOut) => Err(()),
        Err(_) => Ok(false),
    }
}

/// A late pass leaves a verified tunnel as it was until `LATE_LIMIT`; anything
/// that a pass saw ends the tunnel at once. The log tells the two apart:
/// `health:unavailable` for the time, `health:backend_failure` for the rest.
fn settle(
    pass: Result<bool, Unverified>,
    now: Instant,
    verified: &mut Option<Instant>,
) -> Result<(), Failure> {
    match pass {
        Ok(true) => {
            *verified = Some(now);
            Ok(())
        }
        Ok(false) => Err(Failure::at(Step::Health)),
        Err(Unverified::Failed(failure)) => Err(failure),
        Err(Unverified::Late)
            if verified.is_some_and(|at| now.saturating_duration_since(at) < LATE_LIMIT) =>
        {
            Ok(())
        }
        Err(Unverified::Late) => Err(Failure {
            error: ErrorCode::Unavailable,
            ..Failure::at(Step::Health)
        }),
    }
}

/// One maintenance pass. It has its own time, and counts from when it ended.
fn maintain(
    verified: &mut Option<Instant>,
    pass: impl FnOnce(Instant) -> Result<bool, Unverified>,
) -> Result<(), Failure> {
    let pass = pass(Instant::now() + PASS);
    settle(pass, Instant::now(), verified)
}

/// Connecting reads the same selection, peer and routes as a pass, so it is
/// the first one: the check right after it may be late too.
pub(super) fn connected(
    ready: Result<bool, Failure>,
    verified: &mut Option<Instant>,
) -> Result<bool, Failure> {
    if matches!(ready, Ok(true)) {
        *verified = Some(Instant::now());
    }
    ready
}

/// The plan and the transport decision are `Routes`, as they were inside
/// `register_utun`; configuring the owned utun is `Tunnel`.
fn prepare_owned_utun<T>(
    networks: &[String],
    families: (bool, bool),
    transport_default: impl FnOnce()
        -> Result<Option<TransportDefault>, crate::connection::routes::Error>,
    configure: impl FnOnce() -> Result<T, crate::connection::routes::Error>,
) -> Result<(TunnelPlan, T), Failure> {
    let mut configuring = false;
    TunnelPlan::prepare(networks, families, transport_default, |plan| {
        configuring = true;
        Ok((plan, configure()?))
    })
    .map_err(|_| {
        if configuring {
            Failure::at(Step::Tunnel)
        } else {
            Failure::at(Step::Routes)
        }
    })
}

/// The admission configure error: the VIP refusal keeps its `{address,
/// interface}` pair for the note; every other error flattens to
/// `Unavailable`, exactly as before. The diagnostics never see the pair.
fn configure_error(
    error: crate::connection::ipsec::Error,
) -> (crate::connection::routes::Error, Option<AddressConflict>) {
    match error {
        crate::connection::ipsec::Error::AddressConflict(conflict) => (
            crate::connection::routes::Error::Unavailable,
            Some(conflict),
        ),
        _ => (crate::connection::routes::Error::Unavailable, None),
    }
}

impl NativeIpsecAttempt<'_> {
    /// IKE selection and the owned utun are `Tunnel`; route registration and
    /// the lease are `Routes`.
    pub(super) fn ready_driver(&mut self) -> Result<bool, Failure> {
        let unavailable = || Failure::at(Step::Tunnel);
        let routing = || Failure::at(Step::Routes);
        let expires = self.expires.ok_or_else(unavailable)?;
        check(expires, &self.canceled, Step::Tunnel)?;
        self.profile_use
            .as_ref()
            .ok_or_else(unavailable)?
            .validate()
            .map_err(|_| unavailable())?;
        if self.configured.is_none() {
            let selected = {
                let control = self.control.as_mut().ok_or_else(unavailable)?;
                match control.selected(expires, self.canceled.clone()) {
                    Ok(selected) => Some(selected),
                    Err(crate::connection::ipsec::Error::Busy) => None,
                    Err(_) => return Err(unavailable()),
                }
            };
            let Some((candidate, networks)) = selected else {
                return Ok(false);
            };
            check(expires, &self.canceled, Step::Tunnel)?;
            let admission = self.admission.as_mut().ok_or_else(unavailable)?;
            let egress = self.egress.as_deref().ok_or_else(unavailable)?;
            let families = (
                candidate.vips.iter().any(IpAddr::is_ipv4),
                candidate.vips.iter().any(IpAddr::is_ipv6),
            );
            let (route_plan, link) = {
                let mut conflict = None;
                let prepared = prepare_owned_utun(
                    &networks,
                    families,
                    || egress.transport_default(),
                    || {
                        admission
                            .configure(&candidate, expires, self.canceled.clone())
                            .map_err(|error| {
                                let (flattened, refusal) = configure_error(error);
                                conflict = refusal;
                                flattened
                            })
                    },
                );
                match prepared {
                    Ok(prepared) => prepared,
                    Err(mut failure) => {
                        failure.conflict = conflict;
                        return Err(failure);
                    }
                }
            };
            self.selected_vips = candidate.vips.clone();
            self.selected_networks = networks.clone();
            self.configured = Some(link.clone());
            let peer = admission
                .native_peer(expires, self.canceled.clone())
                .map_err(|_| unavailable())?;
            let work = admission
                .begin_routes(expires, self.canceled.clone())
                .map_err(|_| routing())?;
            let owner = self.owner.clone();
            let context = self.domain.context().clone();
            let canceled = self.canceled.clone();
            let (token, plan) = {
                let mut routes =
                    lock_until(&self.routes, expires, &canceled).map_err(|()| routing())?;
                routes
                    .backend_mut()
                    .register_utun(
                        &link,
                        (context, peer),
                        owner.clone(),
                        route_plan,
                        &canceled,
                        work,
                    )
                    .map_err(|_| routing())?
            };
            self.token = Some(token);
            let lease = {
                let mut routes =
                    lock_until(&self.routes, expires, &canceled).map_err(|()| routing())?;
                routes
                    .acquire_guarded(owner.clone(), &plan, || {
                        if canceled.load(Ordering::Acquire) {
                            Err(crate::connection::routes::Error::Canceled)
                        } else if Instant::now() >= expires {
                            Err(crate::connection::routes::Error::TimedOut)
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(route_acquire_failure)?
            };
            self.lease = Some(OwnedLease::new(lease, owner));
            check(expires, &self.canceled, Step::Routes)?;
            return Ok(true);
        }
        self.revalidate(expires, Step::Tunnel)
            .map_err(|unverified| unverified.failure(Step::Tunnel))
    }

    pub(super) fn healthy_driver(&mut self) -> Result<(), Failure> {
        // Maintenance is outside the 60 s connection deadline. Use a fresh
        // short budget and the same real cancellation flag.
        let mut verified = self.verified;
        let result = maintain(&mut verified, |expires| {
            self.revalidate(expires, Step::Health)
        });
        self.verified = verified;
        result
    }

    /// `step`: `Health` for maintenance; `Tunnel` if a ready poll repeats.
    fn revalidate(&mut self, expires: Instant, step: Step) -> Result<bool, Unverified> {
        let unavailable = || Unverified::Failed(Failure::at(step));
        if self.canceled.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        self.profile_use
            .as_ref()
            .ok_or_else(unavailable)?
            .validate()
            .map_err(|_| unavailable())?;
        let configured = self.configured.as_ref().ok_or_else(unavailable)?;
        configured.validate().map_err(|_| unavailable())?;
        let admission = self.admission.as_ref().ok_or_else(unavailable)?;
        let control = self.control.as_mut().ok_or_else(unavailable)?;
        let lease = self.lease.as_ref().ok_or_else(unavailable)?;
        verify(
            (expires, &self.canceled, step),
            || {
                admission
                    .native_peer(expires, self.canceled.clone())
                    .map(drop)
            },
            || control.selected(expires, self.canceled.clone()),
            |(candidate, networks)| {
                same_selection(
                    candidate,
                    networks,
                    &self.selected_vips,
                    &self.selected_networks,
                )
            },
            || {
                let mut routes = lock_until(&self.routes, expires, &self.canceled)?;
                leased(lease.validate(&mut routes))
            },
        )
    }

    /// A periodic probe failure is `Health`; the worker marks the initial
    /// probe, which verifies the new tunnel, as `Verify`.
    pub(super) fn probe_driver(
        &mut self,
        canceled: &AtomicBool,
        timeout: Duration,
    ) -> Result<bool, Failure> {
        let unavailable = || Failure::at(Step::Health);
        if canceled.load(Ordering::Acquire) {
            return Ok(false);
        }
        if !std::ptr::eq(canceled, self.canceled.as_ref()) {
            return Err(unavailable());
        }
        let link = self.configured.as_ref().ok_or_else(unavailable)?;
        let context = self.domain.context().as_ref();
        match probe::probe_utun(
            link,
            (context, &self.owner),
            &self.profile,
            &self.canceled,
            timeout,
        ) {
            Outcome::Responsive(_) => Ok(true),
            Outcome::Unresponsive | Outcome::Canceled => Ok(false),
            Outcome::InvalidLink | Outcome::InvalidTarget => Err(unavailable()),
        }
    }
}

#[cfg(test)]
mod tests {
    //! `ready_driver` needs a root-built `NativeDomain`, so these drive the
    //! step split it delegates to, with the real `TunnelPlan::prepare`.
    use super::*;
    use crate::connection::routes::{Address, Error, NextHop};
    use std::cell::Cell;

    /// The VIP refusal keeps its pair for the note; every other configure
    /// error flattens to `Unavailable` with no conflict, as before.
    #[test]
    fn configure_error_keeps_the_refusal_pair_and_flattens_the_rest() {
        let conflict = AddressConflict {
            address: "192.0.2.10".to_owned(),
            interface: "en0".to_owned(),
        };
        let (flat, refusal) = configure_error(crate::connection::ipsec::Error::AddressConflict(
            conflict.clone(),
        ));
        assert!(matches!(flat, Error::Unavailable));
        assert_eq!(refusal, Some(conflict));
        for error in [
            crate::connection::ipsec::Error::Busy,
            crate::connection::ipsec::Error::Changed,
            crate::connection::ipsec::Error::Unavailable,
            crate::connection::ipsec::Error::Canceled,
            crate::connection::ipsec::Error::Timeout,
        ] {
            let name = format!("{error:?}");
            let (flat, refusal) = configure_error(error);
            assert!(matches!(flat, Error::Unavailable), "{name}");
            assert_eq!(refusal, None, "{name} must not carry a conflict");
        }
    }

    /// One late pass, or a few, leave a verified tunnel up.
    #[test]
    fn a_late_pass_leaves_a_verified_tunnel_until_the_limit() {
        let start = Instant::now();
        let mut verified = None;
        settle(Ok(true), start, &mut verified).unwrap();
        for late in [1, 4, 14] {
            let now = start + Duration::from_secs(late);
            settle(Err(Unverified::Late), now, &mut verified).unwrap();
        }
        let failure = settle(Err(Unverified::Late), start + LATE_LIMIT, &mut verified).unwrap_err();
        assert_eq!(failure.step, Step::Health);
        assert_eq!(failure.error, ErrorCode::Unavailable);
        assert_eq!(failure.state, ConnectionState::Dropped);
    }

    /// The limit counts from the last pass that finished, and a late pass is
    /// not one of them.
    #[test]
    fn only_a_finished_pass_starts_the_limit_again() {
        let start = Instant::now();
        let mut verified = None;
        settle(Ok(true), start, &mut verified).unwrap();
        let second = start + Duration::from_secs(10);
        settle(Err(Unverified::Late), second, &mut verified).unwrap();
        assert!(settle(Err(Unverified::Late), start + LATE_LIMIT, &mut verified).is_err());
        settle(Ok(true), second, &mut verified).unwrap();
        settle(Err(Unverified::Late), start + LATE_LIMIT, &mut verified).unwrap();
        assert!(settle(Err(Unverified::Late), second + LATE_LIMIT, &mut verified).is_err());
    }

    #[test]
    fn a_tunnel_that_no_pass_verified_ends_at_the_first_late_one() {
        let failure = settle(Err(Unverified::Late), Instant::now(), &mut None).unwrap_err();
        assert_eq!(failure.error, ErrorCode::Unavailable);
    }

    /// What a pass saw ends the tunnel at once, however fresh the last good one.
    #[test]
    fn a_failure_or_a_lost_selection_ends_a_verified_tunnel_at_once() {
        let now = Instant::now();
        for pass in [
            Ok(false),
            Err(Unverified::Failed(Failure::at(Step::Health))),
        ] {
            let name = format!("{pass:?}");
            let failure = settle(pass, now, &mut Some(now)).unwrap_err();
            assert_eq!(failure.error, ErrorCode::BackendFailure, "{name}");
            assert_eq!(failure.step, Step::Health, "{name}");
        }
    }

    /// A pass has two seconds, and the time it took is part of the limit.
    #[test]
    fn a_pass_has_two_seconds_and_counts_from_its_end() {
        let mut verified = None;
        let (mut given, mut ended) = (None, None);
        let before = Instant::now();
        maintain(&mut verified, |expires| {
            given = Some(expires);
            thread::sleep(Duration::from_millis(5));
            ended = Some(Instant::now());
            Ok(true)
        })
        .unwrap();
        let budget = Duration::from_secs(2);
        assert!(given >= Some(before + budget));
        assert!(given <= ended.map(|at| at + budget));
        assert!(verified >= ended);
    }

    /// The first check comes right after the connection, on the same machine.
    #[test]
    fn only_a_finished_connection_counts_as_a_pass() {
        let mut verified = None;
        assert!(matches!(connected(Ok(false), &mut verified), Ok(false)));
        assert!(connected(Err(Failure::at(Step::Tunnel)), &mut verified).is_err());
        assert_eq!(verified, None);
        assert!(matches!(connected(Ok(true), &mut verified), Ok(true)));
        maintain(&mut verified, |_| Err(Unverified::Late)).unwrap();
    }

    #[test]
    fn only_the_time_makes_a_pass_late() {
        use crate::connection::ipsec::Error;
        assert!(matches!(
            Unverified::from(Error::Timeout, Step::Health),
            Unverified::Late
        ));
        for error in [
            Error::Busy,
            Error::Changed,
            Error::Unavailable,
            Error::Canceled,
            Error::Invalid,
            Error::Rejected,
            Error::Incompatible,
        ] {
            let name = format!("{error:?}");
            assert!(
                matches!(Unverified::from(error, Step::Health), Unverified::Failed(_)),
                "{name}"
            );
        }
        let (past, future) = (Instant::now(), Instant::now() + Duration::from_secs(60));
        for (expires, canceled, late) in [
            (past, false, true),
            (past, true, false),
            (future, false, false),
        ] {
            let stopped = Unverified::stopped(expires, &AtomicBool::new(canceled), Step::Health);
            assert_eq!(
                matches!(stopped, Unverified::Late),
                late,
                "canceled {canceled}"
            );
        }
    }

    /// Every answer that a pass can get, in the order that it asks.
    #[test]
    fn a_pass_tells_the_end_of_the_time_from_what_it_saw() {
        use crate::connection::ipsec::Error;
        let future = Instant::now() + Duration::from_secs(60);
        let past = Instant::now();
        for (expires, peer, selected, leased, expected) in [
            (future, Ok(()), Ok(1), Ok(true), "verified"),
            (future, Err(Error::Timeout), Ok(1), Ok(true), "late"),
            (future, Err(Error::Changed), Ok(1), Ok(true), "failed"),
            (future, Ok(()), Err(Error::Timeout), Ok(true), "late"),
            (future, Ok(()), Err(Error::Busy), Ok(true), "lost"),
            (future, Ok(()), Err(Error::Changed), Ok(true), "failed"),
            (future, Ok(()), Ok(2), Ok(true), "failed"),
            // The routes: still in use at the end of the time, or no lock.
            (past, Ok(()), Ok(1), Err(()), "late"),
            (future, Ok(()), Ok(1), Err(()), "failed"),
            // What was seen counts, even if the time ended then.
            (past, Ok(()), Ok(1), Ok(false), "failed"),
            (past, Ok(()), Ok(2), Err(()), "failed"),
        ] {
            let name = format!("{peer:?} {selected:?} {leased:?}");
            let pass = verify(
                (expires, &AtomicBool::new(false), Step::Health),
                || peer,
                || selected,
                |selected| *selected == 1,
                || leased,
            );
            let got = match pass {
                Ok(true) => "verified",
                Ok(false) => "lost",
                Err(Unverified::Late) => "late",
                Err(Unverified::Failed(_)) => "failed",
            };
            assert_eq!(got, expected, "{name}");
        }
    }

    #[test]
    fn routes_that_did_not_answer_are_not_routes_that_were_lost() {
        assert_eq!(leased(Ok(())), Ok(true));
        assert_eq!(leased(Err(Error::TimedOut)), Err(()));
        for error in [
            Error::Busy,
            Error::Canceled,
            Error::Changed,
            Error::Conflict,
            Error::Invalid,
            Error::Limit,
            Error::Unavailable,
        ] {
            assert_eq!(leased(Err(error)), Ok(false), "{error:?}");
        }
    }

    #[test]
    fn a_connection_that_runs_out_of_time_fails_at_its_step() {
        let failure = Unverified::Late.failure(Step::Tunnel);
        assert_eq!(failure.step, Step::Tunnel);
        assert_eq!(failure.error, ErrorCode::BackendFailure);
        let kept = Unverified::Failed(Failure::at(Step::Routes)).failure(Step::Tunnel);
        assert_eq!(kept.step, Step::Routes);
    }

    fn transport_default() -> TransportDefault {
        TransportDefault::from_egress(
            7,
            NextHop::Gateway(Address::unscoped("192.0.2.1".parse().unwrap())),
        )
        .unwrap()
    }

    /// Calls `prepare_owned_utun`, counting how often each callback ran.
    fn prepare(
        networks: &[&str],
        families: (bool, bool),
        decision: Result<Option<TransportDefault>, Error>,
        configured: Result<u16, Error>,
    ) -> (Result<u16, Failure>, usize, usize) {
        let networks: Vec<String> = networks.iter().map(|text| (*text).to_owned()).collect();
        let (decided, configures) = (Cell::new(0), Cell::new(0));
        let result = prepare_owned_utun(
            &networks,
            families,
            || {
                decided.set(decided.get() + 1);
                decision
            },
            || {
                configures.set(configures.get() + 1);
                configured
            },
        )
        .map(|(_, link)| link);
        (result, decided.get(), configures.get())
    }

    /// Before the owned utun is configured, a refused plan or a failed
    /// transport decision is `Routes`, and nothing is configured.
    #[test]
    fn plan_and_transport_failures_before_configuring_are_routes() {
        for (case, networks, families, decision, decided) in [
            (
                "unparsable network",
                &["10.20.0.0/33"][..],
                (true, false),
                Ok(None),
                0,
            ),
            (
                "no address family",
                &["10.20.0.0/24"][..],
                (false, false),
                Ok(None),
                0,
            ),
            (
                "unsupported family",
                &["2001:db8::/32"][..],
                (true, false),
                Ok(None),
                0,
            ),
            (
                "transport decision",
                &[][..],
                (true, false),
                Err(Error::Changed),
                1,
            ),
        ] {
            let (result, decisions, configures) = prepare(networks, families, decision, Ok(9));
            let failure = result.expect_err(case);
            assert_eq!(failure.step, Step::Routes, "{case}");
            assert_eq!(failure.state, ConnectionState::Dropped, "{case}");
            assert_eq!(failure.error, ErrorCode::BackendFailure, "{case}");
            assert_eq!((decisions, configures), (decided, 0), "{case}");
        }
    }

    /// Once the plan and the transport decision passed, a failed utun
    /// configuration is `Tunnel`; the same inputs that configure succeed.
    #[test]
    fn utun_configuration_failure_is_tunnel() {
        for (case, networks, decision, decided) in [
            ("split tunnel", &["10.20.0.0/24"][..], Ok(None), 0),
            ("full tunnel", &[][..], Ok(Some(transport_default())), 1),
        ] {
            let (result, decisions, configures) =
                prepare(networks, (true, false), decision, Err(Error::Unavailable));
            let failure = result.expect_err(case);
            assert_eq!(failure.step, Step::Tunnel, "{case}");
            assert_eq!(failure.state, ConnectionState::Dropped, "{case}");
            assert_eq!(failure.error, ErrorCode::BackendFailure, "{case}");
            assert_eq!((decisions, configures), (decided, 1), "{case}");

            // Control: the configured link comes back through the same path.
            let (result, decisions, configures) = prepare(networks, (true, false), decision, Ok(9));
            assert_eq!(result.ok(), Some(9), "{case}");
            assert_eq!((decisions, configures), (decided, 1), "{case}");
        }
    }
}
