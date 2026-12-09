//! Local egress and TCP probe for one OpenVPN destination. Read-only proof
//! for the operator: the kernel route table and a single bounded TCP attempt.
//! Never a tunnel attestation and never the server's announcement.
use super::iproute::Backend;
use super::protocol::{TunName, supported_transport};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU32,
    time::Duration,
};

/// The single TCP attempt carries this fixed deadline; there are no retries.
pub const TCP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpStatus {
    /// Nothing was probed: the interface or the kernel route stayed
    /// unproven, or the route selected another interface.
    NotAttempted,
    Connected,
    TimedOut,
    Refused,
    /// No usable source, a bind or socket failure, or TCP evidence
    /// invalidated because the TUN identity changed or disappeared.
    Unavailable,
}

/// The short operator report. `openvpn_up` stays `"unknown"` until the
/// structured UP/helper state lands in a later step of VPT-63.
#[derive(Debug, Serialize)]
pub struct Report {
    /// The interface the operator asked about.
    pub interface: String,
    pub destination: Ipv4Addr,
    pub port: u16,
    /// The egress interface name the kernel observed, when it proved one.
    pub egress: Option<String>,
    pub tcp: TcpStatus,
    pub openvpn_up: &'static str,
}

/// The single bounded IPv4 TCP attempt. The production connector binds the
/// proven interface and source; tests substitute a recording fixture.
pub trait Connector {
    fn connect(
        &self,
        ifindex: NonZeroU32,
        source: Ipv4Addr,
        destination: SocketAddrV4,
        timeout: Duration,
    ) -> io::Result<()>;
}

/// The production connector. The socket is local to the invocation and is
/// closed when the attempt ends; nothing else touches the network.
pub struct SocketConnector;

impl Connector for SocketConnector {
    fn connect(
        &self,
        ifindex: NonZeroU32,
        source: Ipv4Addr,
        destination: SocketAddrV4,
        timeout: Duration,
    ) -> io::Result<()> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        // Bind the proven interface identity, then the kernel source, before
        // the single connect. There is no fallback.
        socket.bind_device_by_index_v4(Some(ifindex))?;
        socket.bind(&SocketAddrV4::new(source, 0).into())?;
        socket.connect_timeout(&destination.into(), timeout)
    }
}

/// Run the proof for one interface and one destination. Every unproven step
/// stops the probe; the report is produced either way.
pub fn run<B: Backend + ?Sized, C: Connector + ?Sized>(
    backend: &B,
    connector: &C,
    name: &TunName,
    destination: Ipv4Addr,
    port: u16,
) -> Report {
    let mut report = Report {
        interface: name.as_str().to_owned(),
        destination,
        port,
        egress: None,
        tcp: TcpStatus::NotAttempted,
        openvpn_up: "unknown",
    };
    // Prove the interface first: the helper-marked TUN with its ifindex.
    // Never attest a tunnel by name alone.
    let Some(ifindex) = backend.existing().ok().and_then(|links| {
        links
            .iter()
            .find(|link| &link.name == name)
            .filter(|link| link.owned)
            .map(|link| link.ifindex)
    }) else {
        return report;
    };
    // Then prove the kernel egress for the single destination.
    let Ok(Some(egress)) = backend.transport_egress(destination) else {
        return report;
    };
    // Show the observed egress even when the kernel selected another
    // interface; a connection through the physical network is never opened.
    report.egress = Some(egress.dev.clone());
    if egress.dev != *name.as_str() {
        return report;
    }
    // Only a usable IPv4 source allows the attempt; absence is unavailable.
    let Some(source) = egress.src.filter(|source| supported_transport(*source)) else {
        report.tcp = TcpStatus::Unavailable;
        return report;
    };
    let attempted = match connector.connect(
        ifindex,
        source,
        SocketAddrV4::new(destination, port),
        TCP_TIMEOUT,
    ) {
        Ok(()) => TcpStatus::Connected,
        Err(error) => match error.kind() {
            io::ErrorKind::TimedOut => TcpStatus::TimedOut,
            io::ErrorKind::ConnectionRefused => TcpStatus::Refused,
            // Bind and socket failures carry no TCP evidence.
            _ => TcpStatus::Unavailable,
        },
    };
    // The TCP evidence counts only while the TUN identity survived the attempt.
    report.tcp = if attempted == TcpStatus::Unavailable || identity_held(backend, name, ifindex) {
        attempted
    } else {
        TcpStatus::Unavailable
    };
    report
}

/// The identity proved before the attempt must survive it: the same name,
/// still helper-marked, with the same ifindex.
fn identity_held<B: Backend + ?Sized>(backend: &B, name: &TunName, ifindex: NonZeroU32) -> bool {
    backend.existing().is_ok_and(|links| {
        links
            .iter()
            .any(|link| &link.name == name && link.owned && link.ifindex == ifindex)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netd::iproute::{Egress, Existing};
    use crate::netd::protocol::Config;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    const DESTINATION: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);

    fn interface() -> TunName {
        TunName::parse("vpnt7").unwrap()
    }

    /// A link description the fixture rebuilds per call; `Existing` is not
    /// cloneable and the fixture never mutates shared kernel state.
    #[derive(Clone, Copy)]
    struct LinkSpec {
        name: &'static str,
        ifindex: NonZeroU32,
        owned: bool,
    }

    fn link(name: &'static str, ifindex: u32, owned: bool) -> LinkSpec {
        LinkSpec {
            name,
            ifindex: NonZeroU32::new(ifindex).unwrap(),
            owned,
        }
    }

    #[derive(Clone, Copy)]
    enum EgressFixture {
        /// `Some` proves an egress device and source; `None` proves nothing.
        Route(Option<(&'static str, Option<Ipv4Addr>)>),
        /// The backend itself fails.
        Failure,
    }

    struct FakeBackend {
        before: Vec<LinkSpec>,
        after: Vec<LinkSpec>,
        fail_existing_call: Option<usize>,
        egress: EgressFixture,
        existing_calls: AtomicUsize,
        egress_calls: AtomicUsize,
    }

    impl FakeBackend {
        fn new(before: Vec<LinkSpec>, egress: EgressFixture) -> Self {
            Self {
                after: before.clone(),
                before,
                fail_existing_call: None,
                egress,
                existing_calls: AtomicUsize::new(0),
                egress_calls: AtomicUsize::new(0),
            }
        }
        fn egress_on(dev: &'static str, src: Option<Ipv4Addr>) -> EgressFixture {
            EgressFixture::Route(Some((dev, src)))
        }
    }

    impl Backend for FakeBackend {
        fn create_tun(&self, _name: &TunName, _owner: u32) -> io::Result<()> {
            unimplemented!("the route check never creates a TUN")
        }
        fn configure(&self, _config: &Config) -> io::Result<()> {
            unimplemented!("the route check never configures a TUN")
        }
        fn delete_tun(&self, _name: &TunName) -> io::Result<()> {
            unimplemented!("the route check never deletes a TUN")
        }
        fn existing(&self) -> io::Result<Vec<Existing>> {
            let call = self.existing_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_existing_call == Some(call) {
                return Err(io::Error::other("link inventory failed"));
            }
            let specs = if call == 0 { &self.before } else { &self.after };
            Ok(specs
                .iter()
                .map(|spec| Existing {
                    name: TunName::parse(spec.name).unwrap(),
                    owned: spec.owned,
                    ifindex: spec.ifindex,
                    is_tun: spec.owned,
                })
                .collect())
        }
        fn transport_egress(&self, _destination: Ipv4Addr) -> io::Result<Option<Egress>> {
            self.egress_calls.fetch_add(1, Ordering::SeqCst);
            match self.egress {
                EgressFixture::Failure => Err(io::Error::other("egress lookup failed")),
                EgressFixture::Route(None) => Ok(None),
                EgressFixture::Route(Some((dev, src))) => Ok(Some(Egress {
                    dev: dev.to_owned(),
                    via: None,
                    src,
                })),
            }
        }
    }

    /// The fixture replays one outcome: success, or an error of the given
    /// kind (rebuilt per call, since `io::Error` is not cloneable).
    struct RecordingConnector {
        failure: Option<io::ErrorKind>,
        calls: AtomicUsize,
        last: Mutex<Option<(NonZeroU32, Ipv4Addr, SocketAddrV4, Duration)>>,
    }

    impl RecordingConnector {
        fn new(result: io::Result<()>) -> Self {
            Self {
                failure: result.err().map(|error| error.kind()),
                calls: AtomicUsize::new(0),
                last: Mutex::new(None),
            }
        }
    }

    impl Connector for RecordingConnector {
        fn connect(
            &self,
            ifindex: NonZeroU32,
            source: Ipv4Addr,
            destination: SocketAddrV4,
            timeout: Duration,
        ) -> io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last.lock().unwrap() = Some((ifindex, source, destination, timeout));
            match self.failure {
                None => Ok(()),
                Some(kind) => Err(io::Error::new(kind, "fixture")),
            }
        }
    }

    #[test]
    fn unproven_device_never_reaches_the_kernel_egress_or_the_connector() {
        for backend in [
            // No link with the requested name at all.
            FakeBackend::new(vec![], EgressFixture::Route(None)),
            // A foreign, unmarked link with the same name is not proof.
            FakeBackend::new(vec![link("vpnt7", 9, false)], EgressFixture::Route(None)),
        ] {
            let connector = RecordingConnector::new(Ok(()));
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, TcpStatus::NotAttempted);
            assert_eq!(report.egress, None);
            assert_eq!(backend.egress_calls.load(Ordering::SeqCst), 0);
            assert_eq!(connector.calls.load(Ordering::SeqCst), 0);
        }
        // A failing link inventory proves nothing either.
        let mut backend =
            FakeBackend::new(vec![link("vpnt7", 9, true)], EgressFixture::Route(None));
        backend.fail_existing_call = Some(0);
        let connector = RecordingConnector::new(Ok(()));
        let report = run(&backend, &connector, &interface(), DESTINATION, 443);
        assert_eq!(report.tcp, TcpStatus::NotAttempted);
        assert_eq!(backend.egress_calls.load(Ordering::SeqCst), 0);
        assert_eq!(connector.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn missing_route_or_failing_lookup_never_probes() {
        for egress in [EgressFixture::Route(None), EgressFixture::Failure] {
            let backend = FakeBackend::new(vec![link("vpnt7", 9, true)], egress);
            let connector = RecordingConnector::new(Ok(()));
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, TcpStatus::NotAttempted);
            assert_eq!(report.egress, None);
            assert_eq!(connector.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn a_route_selecting_another_interface_is_shown_never_probed() {
        let backend = FakeBackend::new(
            vec![link("vpnt7", 9, true)],
            FakeBackend::egress_on("wlp1s0", Some(Ipv4Addr::new(192, 0, 2, 53))),
        );
        let connector = RecordingConnector::new(Ok(()));
        let report = run(&backend, &connector, &interface(), DESTINATION, 443);
        // The difference stays visible: expected interface against observed egress.
        assert_eq!(report.interface, "vpnt7");
        assert_eq!(report.egress, Some("wlp1s0".to_owned()));
        assert_eq!(report.tcp, TcpStatus::NotAttempted);
        assert_eq!(connector.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_expected_target_receives_the_proven_interface_and_source() {
        let backend = FakeBackend::new(
            vec![link("vpnt7", 9, true)],
            FakeBackend::egress_on("vpnt7", Some(SOURCE)),
        );
        let connector = RecordingConnector::new(Ok(()));
        let report = run(&backend, &connector, &interface(), DESTINATION, 443);
        assert_eq!(report.egress, Some("vpnt7".to_owned()));
        assert_eq!(report.tcp, TcpStatus::Connected);
        assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *connector.last.lock().unwrap(),
            Some((
                NonZeroU32::new(9).unwrap(),
                SOURCE,
                SocketAddrV4::new(DESTINATION, 443),
                TCP_TIMEOUT,
            ))
        );
        assert_eq!(TCP_TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn timeout_refused_and_success_stay_distinct() {
        for (result, expected) in [
            (Ok(()), TcpStatus::Connected),
            (
                Err(io::Error::new(io::ErrorKind::TimedOut, "deadline")),
                TcpStatus::TimedOut,
            ),
            (
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
                TcpStatus::Refused,
            ),
        ] {
            let backend = FakeBackend::new(
                vec![link("vpnt7", 9, true)],
                FakeBackend::egress_on("vpnt7", Some(SOURCE)),
            );
            let connector = RecordingConnector::new(result);
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, expected);
            assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn a_changed_tun_identity_invalidates_the_tcp_evidence() {
        for after in [
            // Same name, different ifindex: the link was replaced.
            vec![link("vpnt7", 7, true)],
            // The interface disappeared.
            vec![],
            // The interface lost the helper mark.
            vec![link("vpnt7", 9, false)],
        ] {
            let mut backend = FakeBackend::new(
                vec![link("vpnt7", 9, true)],
                FakeBackend::egress_on("vpnt7", Some(SOURCE)),
            );
            backend.after = after;
            let connector = RecordingConnector::new(Ok(()));
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, TcpStatus::Unavailable);
        }
        // A failing re-check cannot confirm the identity either.
        let mut backend = FakeBackend::new(
            vec![link("vpnt7", 9, true)],
            FakeBackend::egress_on("vpnt7", Some(SOURCE)),
        );
        backend.fail_existing_call = Some(1);
        let connector = RecordingConnector::new(Ok(()));
        let report = run(&backend, &connector, &interface(), DESTINATION, 443);
        assert_eq!(report.tcp, TcpStatus::Unavailable);
    }

    #[test]
    fn a_missing_or_unusable_source_is_unavailable_without_probing() {
        for src in [
            None,
            Some(Ipv4Addr::UNSPECIFIED),
            Some(Ipv4Addr::LOCALHOST),
            Some(Ipv4Addr::BROADCAST),
            Some(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            let backend = FakeBackend::new(
                vec![link("vpnt7", 9, true)],
                FakeBackend::egress_on("vpnt7", src),
            );
            let connector = RecordingConnector::new(Ok(()));
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, TcpStatus::Unavailable);
            assert_eq!(report.egress, Some("vpnt7".to_owned()));
            assert_eq!(connector.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn bind_and_socket_failures_carry_no_tcp_evidence() {
        for error in [
            io::Error::new(io::ErrorKind::PermissionDenied, "bind"),
            io::Error::new(io::ErrorKind::AddrNotAvailable, "source"),
            io::Error::new(io::ErrorKind::HostUnreachable, "unreachable"),
        ] {
            let backend = FakeBackend::new(
                vec![link("vpnt7", 9, true)],
                FakeBackend::egress_on("vpnt7", Some(SOURCE)),
            );
            let connector = RecordingConnector::new(Err(error));
            let report = run(&backend, &connector, &interface(), DESTINATION, 443);
            assert_eq!(report.tcp, TcpStatus::Unavailable);
            assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn the_report_keeps_the_short_json_shape() {
        let report = run(
            &FakeBackend::new(
                vec![link("vpnt7", 9, true)],
                FakeBackend::egress_on("vpnt7", Some(SOURCE)),
            ),
            &RecordingConnector::new(Ok(())),
            &interface(),
            DESTINATION,
            443,
        );
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "interface": "vpnt7",
                "destination": "198.51.100.7",
                "port": 443,
                "egress": "vpnt7",
                "tcp": "connected",
                "openvpn_up": "unknown",
            })
        );
        // An unproven egress stays null; the UP state stays unknown.
        let report = run(
            &FakeBackend::new(vec![], EgressFixture::Route(None)),
            &RecordingConnector::new(Ok(())),
            &interface(),
            DESTINATION,
            443,
        );
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "interface": "vpnt7",
                "destination": "198.51.100.7",
                "port": 443,
                "egress": null,
                "tcp": "not_attempted",
                "openvpn_up": "unknown",
            })
        );
    }

    #[test]
    fn the_socket_connector_proves_binding_on_loopback() {
        // A fixture on the loopback interface only: no VPN, no secrets, no
        // remote destination.
        let lo =
            NonZeroU32::new(unsafe { libc::if_nametoindex(c"lo".as_ptr()) }).expect("lo exists");
        let connector = SocketConnector;
        // The kernel completes the handshake from the backlog; the listener
        // never needs to accept.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            connector
                .connect(
                    lo,
                    Ipv4Addr::LOCALHOST,
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                    TCP_TIMEOUT,
                )
                .is_ok()
        );
        drop(listener);
        // A closed local port refuses.
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let error = connector
            .connect(
                lo,
                Ipv4Addr::LOCALHOST,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port),
                TCP_TIMEOUT,
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn the_bound_source_reaches_the_accepted_peer_on_loopback() {
        // Loopback only: a listener on 127.0.0.1 and an origin on the other
        // loopback address. No remote destination is ever touched.
        let lo =
            NonZeroU32::new(unsafe { libc::if_nametoindex(c"lo".as_ptr()) }).expect("lo exists");
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let source = Ipv4Addr::new(127, 0, 0, 2);
        SocketConnector
            .connect(
                lo,
                source,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                Duration::from_secs(1),
            )
            .expect("the loopback attempt completes");
        // The kernel completes the handshake from the backlog; accepting the
        // stream proves which source address the socket actually bound.
        let (stream, peer) = listener.accept().unwrap();
        drop(stream);
        match peer {
            std::net::SocketAddr::V4(peer) => {
                // Without the source bind the kernel would have chosen the
                // route default 127.0.0.1 instead of the bound 127.0.0.2.
                assert_eq!(*peer.ip(), source);
                assert_ne!(peer.port(), 0);
            }
            std::net::SocketAddr::V6(_) => panic!("the loopback peer must be IPv4"),
        }
    }

    #[test]
    fn an_invalid_ifindex_never_reaches_a_local_listener() {
        // Loopback only: the listener accepts an attempt without the device
        // bind, so silence here proves the invalid index stopped the attempt.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let invalid = NonZeroU32::new(u32::MAX).expect("u32::MAX is nonzero");
        let error = SocketConnector
            .connect(
                invalid,
                Ipv4Addr::LOCALHOST,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                Duration::from_secs(1),
            )
            .expect_err("the kernel rejects an unknown device index");
        // A bind failure carries no TCP evidence, and it is not a refusal.
        assert_ne!(error.kind(), io::ErrorKind::ConnectionRefused);
        listener.set_nonblocking(true).unwrap();
        match listener.accept() {
            Err(rejected) if rejected.kind() == io::ErrorKind::WouldBlock => {}
            accepted => {
                panic!("the listener saw a connection with an invalid ifindex: {accepted:?}")
            }
        }
    }
}
