//! Observation-only recovery: recorded data never grants cleanup authority.
use super::{interfaces::Interfaces, process::Process, routing::Snapshot, store};
use crate::{
    connection::{
        fence::{self, Fence, Interface, ProcessIdentity, Sink},
        routes::Route,
    },
    helper::ppp_supervisor::ServiceId,
    model::{Profile, VpnKind},
};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

trait Observer {
    fn process_absent(&mut self, process: &ProcessIdentity) -> Result<bool, ()>;
    fn boot_session(&mut self) -> Result<String, ()> {
        Err(())
    }
    fn boottime(&mut self) -> Result<(u64, u64), ()> {
        Ok((0, 0))
    }
    fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
        Ok((0, 0))
    }
    fn service_absent(&mut self, service: &str) -> Result<bool, ()>;
    fn dns_absent(&mut self, key: &str) -> Result<bool, ()>;
    fn interface_absent(&mut self, name: &str, index: u32) -> Result<bool, ()>;
    fn route_absent(&mut self, route: Route) -> Result<bool, ()>;
    #[cfg(test)]
    fn remove_route(&mut self, _: Route) -> Result<(), ()> {
        Err(())
    }
    #[cfg(test)]
    fn remove_interface(&mut self, _: &str, _: u32) -> Result<(), ()> {
        Err(())
    }
    #[cfg(test)]
    fn terminate(&mut self, _: &ProcessIdentity) -> Result<(), ()> {
        Err(())
    }
}
struct NativeObserver;
fn different_or_exited(process: &ProcessIdentity, running: bool, start: (u64, u64)) -> bool {
    !running || start != (process.start_sec as u64, process.start_usec as u64)
}
impl Observer for NativeObserver {
    fn boot_session(&mut self) -> Result<String, ()> {
        super::boot::boot_session().map_err(|_| ())
    }
    fn boottime(&mut self) -> Result<(u64, u64), ()> {
        super::boot::boottime().map_err(|_| ())
    }
    fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
        super::boot::launchd_start().map_err(|_| ())
    }
    fn process_absent(&mut self, process: &ProcessIdentity) -> Result<bool, ()> {
        if process.pid == 0
            || process.pid > i32::MAX as u32
            || process.start_sec < 0
            || process.start_usec < 0
        {
            return Err(());
        }
        match Process::read(process.pid) {
            Ok(current) => Ok(different_or_exited(
                process,
                current.running,
                current.identity.start,
            )),
            Err(_) => {
                // Signal zero observes existence; it never signals or kills a process.
                if unsafe { libc::kill(process.pid as i32, 0) } == 0 {
                    return Err(());
                }
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    Ok(true)
                } else {
                    Err(())
                }
            }
        }
    }
    fn service_absent(&mut self, service: &str) -> Result<bool, ()> {
        let service = ServiceId::parse(service).ok_or(())?;
        Ok(!store::has_attempt_key(&service).map_err(|_| ())?)
    }
    fn dns_absent(&mut self, key: &str) -> Result<bool, ()> {
        let id = key
            .strip_prefix("State:/Network/Service/")
            .and_then(|v| v.strip_suffix("/DNS"))
            .ok_or(())?;
        let service = ServiceId::parse(id).ok_or(())?;
        Ok(!store::has_dns_attempt_key(&service).map_err(|_| ())?)
    }
    fn interface_absent(&mut self, name: &str, index: u32) -> Result<bool, ()> {
        let interfaces = Interfaces::read().map_err(|_| ())?;
        Ok(!interfaces
            .entries
            .values()
            .any(|entry| entry.name == name && entry.index == index))
    }
    fn route_absent(&mut self, route: Route) -> Result<bool, ()> {
        route_absent_in(&Snapshot::read().map_err(|_| ())?, route)
    }
}
struct ObserverBoot<'a>(&'a mut dyn Observer);
impl super::boot::BootReads for ObserverBoot<'_> {
    fn boot_session(&mut self) -> Result<String, ()> {
        self.0.boot_session()
    }
    fn boottime(&mut self) -> Result<(u64, u64), ()> {
        self.0.boottime()
    }
    fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
        self.0.launchd_start()
    }
}
impl super::boot::BootAndProcess for ObserverBoot<'_> {
    fn process_absent(&mut self, process: &ProcessIdentity) -> Result<bool, ()> {
        self.0.process_absent(process)
    }
}

/// One privacy-safe line per retired fence: no profile, server or path.
fn log_retired() {
    // SAFETY: fixed format with no conversion specifiers.
    unsafe { libc::syslog(libc::LOG_INFO, c"vpnt: fence retired after reboot".as_ptr()) };
}

fn route_absent_in(table: &Snapshot, route: Route) -> Result<bool, ()> {
    match table.exact(route.key).map_err(|_| ())? {
        None => Ok(true),
        Some(_) if super::routing::TransportDefault::try_from(route).is_ok() => Ok(false),
        Some(record) => Ok(record.route().map_err(|_| ())? != route),
    }
}

pub(crate) fn ovpn_network_absent(interface: &Interface) -> io::Result<bool> {
    ovpn_network_absent_with(interface, Interfaces::read, Snapshot::read)
}

pub(crate) fn ovpn_network_absent_with(
    interface: &Interface,
    read_interfaces: impl FnOnce() -> io::Result<Interfaces>,
    read_routes: impl FnOnce() -> Result<Snapshot, crate::connection::routes::Error>,
) -> io::Result<bool> {
    if read_interfaces()?
        .entries
        .values()
        .any(|entry| entry.name == interface.name && entry.index == interface.index)
    {
        return Ok(false);
    }
    let routes = read_routes().map_err(|_| io::Error::other("route observation"))?;
    Ok(routes
        .records
        .iter()
        .all(|route| u32::from(route.interface) != interface.index))
}

fn interface_absent(observer: &mut impl Observer, interface: &Interface) -> Result<bool, ()> {
    if interface.name.is_empty() || interface.index == 0 {
        return Err(());
    }
    observer.interface_absent(&interface.name, interface.index)
}
fn sink_absent(observer: &mut impl Observer, sink: &Sink) -> Result<bool, ()> {
    if sink.name.is_empty() || sink.index == 0 {
        return Err(());
    }
    observer.interface_absent(&sink.name, sink.index)
}
fn absent(record: &Fence, observer: &mut impl Observer) -> Result<bool, ()> {
    if record.incomplete {
        return Ok(false);
    }
    for process in &record.processes {
        if !observer.process_absent(process)? {
            return Ok(false);
        }
    }
    if let Some(service) = &record.service_id
        && !observer.service_absent(service)?
    {
        return Ok(false);
    }
    if let Some(key) = &record.dns_key {
        let id = key
            .strip_prefix("State:/Network/Service/")
            .and_then(|v| v.strip_suffix("/DNS"))
            .ok_or(())?;
        if record.service_id.as_deref() != Some(id) || ServiceId::parse(id).is_none() {
            return Err(());
        }
        if !observer.dns_absent(key)? {
            return Ok(false);
        }
    }
    if let Some(interface) = &record.interface
        && !interface_absent(observer, interface)?
    {
        return Ok(false);
    }
    if let Some(sink) = &record.sink
        && !sink_absent(observer, sink)?
    {
        return Ok(false);
    }
    for old in &record.retired {
        if let Some(interface) = &old.interface
            && !interface_absent(observer, interface)?
        {
            return Ok(false);
        }
        if let Some(sink) = &old.sink
            && !sink_absent(observer, sink)?
        {
            return Ok(false);
        }
    }
    for route in &record.routes {
        if !observer.route_absent(route.route)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) struct Recovery {
    root: PathBuf,
    owner: u32,
    uid: u32,
    global: bool,
    blocked: BTreeSet<String>,
}
impl Recovery {
    pub fn new(root: &Path, owner: u32, uid: u32) -> Self {
        let mut result = Self {
            root: root.into(),
            owner,
            uid,
            global: true,
            blocked: BTreeSet::new(),
        };
        result.reconcile(None, &BTreeSet::new(), &mut NativeObserver);
        result
    }
    pub fn blocked(&self, profile: &Profile) -> bool {
        // A failed journal scan withholds SSL and OVPN attempts; IPsec keeps
        // its own recovery path. Per-profile blocks still apply to every kind.
        (self.global && matches!(profile.kind, VpnKind::Ssl | VpnKind::Ovpn))
            || self.blocked.contains(&profile.id)
    }
    pub fn verify(&mut self, profile: &Profile, live: &BTreeSet<(String, u64)>) -> bool {
        self.reconcile(Some(&profile.id), live, &mut NativeObserver);
        !self.blocked(profile)
    }
    fn reconcile(
        &mut self,
        target: Option<&str>,
        live: &BTreeSet<(String, u64)>,
        observer: &mut impl Observer,
    ) {
        let records = match fence::scan(&self.root, self.owner, self.uid, live) {
            Ok(records) => records,
            Err(_) => {
                self.global = true;
                return;
            }
        };
        let mut blocked = BTreeSet::new();
        for (profile, generation, record) in records {
            if target.is_some_and(|wanted| wanted != profile) {
                blocked.insert(profile);
                continue;
            }
            // A fence from a previous boot is retired even when it is
            // incomplete or another program reused its interface or route.
            // OVPN fences stay with startup recovery, which removes the
            // private session directory before the fence. A legacy record
            // whose proof cannot be read is kept without any other check.
            let verdict = match &record {
                Ok(record) if record.kind != fence::Kind::Ovpn => {
                    Some(super::boot::prior_boot(record, &mut ObserverBoot(observer)))
                }
                _ => None,
            };
            let retired = verdict == Some(super::boot::BootVerdict::Prior);
            let unknown_legacy = verdict == Some(super::boot::BootVerdict::Unknown)
                && record
                    .as_ref()
                    .is_ok_and(|record| record.boot_session.is_none());
            if unknown_legacy {
                blocked.insert(profile);
                continue;
            }
            let verified = retired
                || record.as_ref().is_ok_and(|record| {
                    // Startup recovery also proves the private directory was
                    // removed. Observation of network state alone can't do so.
                    record.kind != fence::Kind::Ovpn && absent(record, observer).unwrap_or(false)
                });
            if !verified
                || fence::remove(&self.root, self.owner, self.uid, &profile, generation).is_err()
            {
                blocked.insert(profile);
            } else if retired {
                log_retired();
            }
        }
        self.global = false;
        self.blocked = blocked;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connection::{
        fence::RetiredIdentity,
        routes::{AbandonedRoute, Key, Network, NextHop},
    };
    use std::{
        cell::RefCell,
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Fake {
        process: Option<(bool, (u64, u64))>,
        fail: bool,
        route_present: bool,
        dns_present: bool,
        snapshot: Option<Snapshot>,
        calls: RefCell<Vec<&'static str>>,
        destructive: RefCell<Vec<&'static str>>,
        session: Result<&'static str, ()>,
        boot: Result<(u64, u64), ()>,
        launchd: Result<(u64, u64), ()>,
    }
    impl Observer for Fake {
        fn boot_session(&mut self) -> Result<String, ()> {
            self.calls.borrow_mut().push("boot_session");
            self.session.map(str::to_owned)
        }
        fn boottime(&mut self) -> Result<(u64, u64), ()> {
            self.calls.borrow_mut().push("boottime");
            self.boot
        }
        fn launchd_start(&mut self) -> Result<(u64, u64), ()> {
            self.calls.borrow_mut().push("launchd");
            self.launchd
        }
        fn process_absent(&mut self, p: &ProcessIdentity) -> Result<bool, ()> {
            self.calls.borrow_mut().push("process");
            if self.fail {
                return Err(());
            }
            Ok(self
                .process
                .is_none_or(|(running, start)| different_or_exited(p, running, start)))
        }
        fn service_absent(&mut self, _: &str) -> Result<bool, ()> {
            self.calls.borrow_mut().push("service");
            if self.fail { Err(()) } else { Ok(true) }
        }
        fn dns_absent(&mut self, _: &str) -> Result<bool, ()> {
            self.calls.borrow_mut().push("dns");
            if self.fail {
                Err(())
            } else {
                Ok(!self.dns_present)
            }
        }
        fn interface_absent(&mut self, _: &str, _: u32) -> Result<bool, ()> {
            self.calls.borrow_mut().push("interface");
            if self.fail { Err(()) } else { Ok(true) }
        }
        fn route_absent(&mut self, route: Route) -> Result<bool, ()> {
            self.calls.borrow_mut().push("route");
            if self.fail {
                Err(())
            } else if let Some(snapshot) = &self.snapshot {
                route_absent_in(snapshot, route)
            } else {
                Ok(!self.route_present)
            }
        }
        fn remove_route(&mut self, _: Route) -> Result<(), ()> {
            self.destructive.borrow_mut().push("route");
            Err(())
        }
        fn remove_interface(&mut self, _: &str, _: u32) -> Result<(), ()> {
            self.destructive.borrow_mut().push("interface");
            Err(())
        }
        fn terminate(&mut self, _: &ProcessIdentity) -> Result<(), ()> {
            self.destructive.borrow_mut().push("process");
            Err(())
        }
    }
    fn fake() -> Fake {
        Fake {
            process: None,
            fail: false,
            route_present: false,
            dns_present: false,
            snapshot: None,
            calls: RefCell::new(vec![]),
            destructive: RefCell::new(vec![]),
            session: Ok("CE2DD70F-0000-4000-8000-000000000001"),
            boot: Ok((0, 0)),
            launchd: Ok((0, 0)),
        }
    }
    fn profile(id: &str) -> Profile {
        serde_json::from_value(serde_json::json!({"id":id,"name":id,"kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap()
    }
    fn record(uid: u32, id: &str) -> Fence {
        Fence {
            version: 1,
            uid,
            profile: id.into(),
            generation: 1,
            kind: fence::Kind::Ssl,
            reason: "route_owner_pending".into(),
            incomplete: false,
            written_unix_ms: 1,
            boot_session: None,
            service_id: Some("12345678-1234-4123-8123-123456789ABC".into()),
            dns_key: None,
            session_dir: None,
            processes: vec![ProcessIdentity {
                pid: 42,
                start_sec: 123,
                start_usec: 456,
                program: "fixture".into(),
            }],
            interface: Some(Interface {
                name: "ppp0".into(),
                index: 3,
            }),
            sink: Some(Sink {
                name: "utun4".into(),
                index: 4,
                source: None,
            }),
            retired: vec![RetiredIdentity {
                interface: Some(Interface {
                    name: "ppp1".into(),
                    index: 5,
                }),
                sink: None,
            }],
            routes: vec![AbandonedRoute {
                route: Route {
                    key: Key {
                        network: "10.20.0.0/16".parse::<Network>().unwrap(),
                        scope: 0,
                    },
                    interface: 3,
                    next_hop: NextHop::Interface,
                },
                created: true,
            }],
        }
    }
    fn root() -> (Root, u32) {
        let path = std::env::current_dir().unwrap().join(format!(
            ".fence-recovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        (Root(path), unsafe { libc::geteuid() })
    }
    pub(crate) fn assert_attempt_dns_recovery(
        root: &Path,
        uid: u32,
        profile: &Profile,
        expected_key: &str,
        state: &std::sync::Mutex<Option<String>>,
    ) {
        let mut recovery = Recovery {
            root: root.into(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        assert_eq!(state.lock().unwrap().as_deref(), Some(expected_key));
        let mut observer = fake();
        // The fence was stamped with the real current boot session; the
        // fake must report that same session, or the fence is (correctly)
        // retired as a previous-boot record before the DNS check runs.
        if let Ok(Some(written)) = fence::read(root, uid, uid, &profile.id, 1)
            && let Some(session) = written.boot_session
        {
            observer.session = Ok(Box::leak(session.into_boxed_str()));
        }
        observer.dns_present = state.lock().unwrap().is_some();
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(profile));
        assert!(observer.calls.borrow().contains(&"dns"));
        *state.lock().unwrap() = None;
        observer.dns_present = state.lock().unwrap().is_some();
        recovery.reconcile(Some(&profile.id), &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(profile));
        assert!(
            fence::read(root, uid, uid, &profile.id, 1)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn persisted_dns_key_blocks_recovery_until_absent() {
        let (root, uid) = root();
        let mut item = record(uid, "one");
        item.dns_key =
            Some("State:/Network/Service/12345678-1234-4123-8123-123456789ABC/DNS".into());
        fence::write(&root.0, uid, &item).unwrap();
        let loaded = fence::read(&root.0, uid, uid, "one", 1).unwrap().unwrap();
        assert_eq!(loaded.dns_key, item.dns_key);
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        let mut observer = fake();
        observer.dns_present = true;
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(observer.calls.borrow().contains(&"dns"));
        observer.dns_present = false;
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_none());
        item.dns_key =
            Some("State:/Network/Service/12345678-1234-4123-8123-123456789ABB/DNS".into());
        assert!(absent(&item, &mut observer).is_err());
    }
    /// Persisted fence plus a routing snapshot, consumed through the actual
    /// recovery reconciliation and the controller dispatcher.
    pub(crate) struct RecoveryFixture {
        root: Root,
        uid: u32,
        state: std::sync::Mutex<(Recovery, Fake)>,
        verifies: std::sync::atomic::AtomicUsize,
    }
    impl RecoveryFixture {
        pub(crate) fn new() -> Self {
            let (root, uid) = root();
            let fence = record(uid, "one");
            fence::write(&root.0, uid, &fence).unwrap();
            let route = fence.routes[0].route;
            let mut observer = fake();
            observer.snapshot = Some(Snapshot {
                records: vec![super::super::routing::Record {
                    key: route.key,
                    interface: route.interface,
                    flags: libc::RTF_UP,
                    gateway: None,
                    source: None,
                }],
            });
            // Controls show that all three forbidden operations are observable
            // and rejected; clear them before exercising recovery.
            assert!(observer.remove_route(route).is_err());
            assert!(observer.remove_interface("ppp0", 3).is_err());
            assert!(observer.terminate(&fence.processes[0]).is_err());
            assert_eq!(
                &*observer.destructive.borrow(),
                &["route", "interface", "process"]
            );
            observer.destructive.borrow_mut().clear();
            let mut recovery = Recovery {
                root: root.0.clone(),
                owner: uid,
                uid,
                global: true,
                blocked: BTreeSet::new(),
            };
            recovery.reconcile(None, &BTreeSet::new(), &mut observer);
            assert!(observer.destructive.borrow().is_empty());
            Self {
                root,
                uid,
                state: std::sync::Mutex::new((recovery, observer)),
                verifies: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        pub(crate) fn blocked(&self, profile: &Profile) -> bool {
            self.state.lock().unwrap().0.blocked(profile)
        }
        pub(crate) fn remove_observed_route(&self) {
            self.state
                .lock()
                .unwrap()
                .1
                .snapshot
                .as_mut()
                .unwrap()
                .records
                .clear();
        }
        pub(crate) fn verify(&self, profile: &Profile) -> bool {
            self.verifies.fetch_add(1, Ordering::SeqCst);
            let mut state = self.state.lock().unwrap();
            let (recovery, observer) = &mut *state;
            recovery.reconcile(Some(&profile.id), &BTreeSet::new(), observer);
            assert!(observer.destructive.borrow().is_empty());
            !recovery.blocked(profile)
        }
        pub(crate) fn fence_exists(&self) -> bool {
            fence::read(&self.root.0, self.uid, self.uid, "one", 1)
                .unwrap()
                .is_some()
        }
        pub(crate) fn verifies(&self) -> usize {
            self.verifies.load(Ordering::SeqCst)
        }
    }
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn observation_errors_reused_pid_and_incomplete_record_fail_closed() {
        let record = record(501, "one");
        let mut observer = fake();
        observer.process = Some((true, (123, 456)));
        assert!(!absent(&record, &mut observer).unwrap());
        observer.process = Some((true, (123, 457)));
        assert!(absent(&record, &mut observer).unwrap());
        observer.fail = true;
        assert!(absent(&record, &mut observer).is_err());
        observer.fail = false;
        let mut incomplete = record.clone();
        incomplete.incomplete = true;
        assert!(!absent(&incomplete, &mut observer).unwrap());
        assert!(!observer.calls.borrow().contains(&"delete"));
    }
    #[test]
    fn transport_default_fence_blocks_on_occupied_exact_key_until_absent() {
        use super::super::routing::{Gateway, Record, TransportDefault};
        use crate::connection::routes::Address;

        let (root, uid) = root();
        let hop = |ip: &str| Address::unscoped(ip.parse().unwrap());
        let route = TransportDefault::from_egress(7, NextHop::Gateway(hop("192.0.2.1")))
            .unwrap()
            .route();
        let mut item = record(uid, "one");
        item.routes = vec![AbandonedRoute {
            route,
            created: true,
        }];
        fence::write(&root.0, uid, &item).unwrap();
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        let mut observer = fake();
        observer.snapshot = Some(Snapshot {
            records: vec![Record {
                key: route.key,
                interface: route.interface,
                flags: libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_IFSCOPE,
                gateway: Some(Gateway::Address(hop("192.0.2.2"))),
                source: None,
            }],
        });
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
        observer.snapshot.as_mut().unwrap().records[0].key.scope = 0;
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_none());
        assert!(observer.destructive.borrow().is_empty());
    }

    #[test]
    fn journal_scan_failure_globally_blocks_ovpn_but_not_ipsec() {
        let (root, uid) = root();
        // A symlinked fence directory makes `fence::scan` fail, which sets the
        // fail-closed global block through the real reconciliation path.
        symlink("missing", root.0.join("fences")).unwrap();
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut fake());
        let ssl = profile("ssl-one");
        let mut ovpn = ssl.clone();
        ovpn.kind = VpnKind::Ovpn;
        let mut ipsec = ssl.clone();
        ipsec.kind = VpnKind::Ipsec;
        assert!(recovery.blocked(&ssl));
        assert!(recovery.blocked(&ovpn), "OVPN escaped the global block");
        assert!(!recovery.blocked(&ipsec), "IPsec must stay outside");
    }

    #[test]
    fn passive_verification_keeps_ovpn_for_startup_recovery() {
        let (root, uid) = root();
        let mut item = record(uid, "one");
        item.kind = fence::Kind::Ovpn;
        fence::write(&root.0, uid, &item).unwrap();
        let mut recovery = Recovery::new(&root.0, uid, uid);
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut fake());
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
    }

    #[test]
    fn reconciliation_removes_only_after_absence_and_blocks_invalid_by_profile() {
        let (root, uid) = root();
        let mut observer = fake();
        let mut first = record(uid, "one");
        fence::write(&root.0, uid, &first).unwrap();
        fence::write(&root.0, uid, &record(uid, "two")).unwrap();
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: true,
            blocked: BTreeSet::new(),
        };
        observer.route_present = true;
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(recovery.blocked(&profile("two")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
        observer.fail = true;
        observer.route_present = false;
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
        observer.fail = false;
        observer.route_present = false;
        recovery.reconcile(Some("one"), &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(&profile("one")));
        assert!(recovery.blocked(&profile("two")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_none());
        first.profile = "bad".into();
        fence::write(&root.0, uid, &first).unwrap();
        let bad = root
            .0
            .join("fences")
            .join(uid.to_string())
            .join("bad-1.json");
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o644)).unwrap();
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("bad")));
        assert!(!recovery.blocked(&profile("two")));
        assert!(bad.exists());
    }
    #[test]
    fn untrusted_uid_and_owner_never_remove_fence() {
        let (root, uid) = root();
        fence::write(&root.0, uid, &record(uid, "one")).unwrap();
        let path = root
            .0
            .join("fences")
            .join(uid.to_string())
            .join("one-1.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["uid"] = serde_json::json!(uid.wrapping_add(1));
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut fake());
        assert!(recovery.blocked(&profile("one")));
        assert!(path.exists());
        recovery.owner = uid.wrapping_add(1);
        recovery.reconcile(None, &BTreeSet::new(), &mut fake());
        assert!(recovery.blocked(&profile("one")));
        assert!(path.exists());
    }
    #[test]
    fn verification_skips_live_fence_and_keeps_other_generations() {
        let (root, uid) = root();
        let mut recovery = Recovery::new(&root.0, uid, uid);
        let active = record(uid, "live");
        fence::write(&root.0, uid, &active).unwrap();
        let path = root
            .0
            .join("fences")
            .join(uid.to_string())
            .join("live-1.json");
        // If the active file is opened and validated, this mode is untrusted.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let live = BTreeSet::from([("live".to_string(), 1)]);
        assert!(recovery.verify(&profile("other"), &live));
        assert!(!recovery.blocked(&profile("live")));
        assert!(path.exists());
        assert!(recovery.verify(
            &profile("other"),
            &BTreeSet::from([("live".to_string(), 2)])
        ));
        assert!(
            recovery.blocked(&profile("live")),
            "a different generation must not exempt this fence"
        );
        assert!(path.exists());
    }

    const SESSION: &str = "CE2DD70F-0000-4000-8000-000000000001";
    const OTHER: &str = "CE2DD70F-0000-4000-8000-000000000002";

    #[test]
    fn stamped_fence_from_another_boot_retires_even_when_incomplete_and_live() {
        let (root, uid) = root();
        let mut item = record(uid, "one");
        item.boot_session = Some(SESSION.into());
        item.incomplete = true;
        fence::write(&root.0, uid, &item).unwrap();
        let mut observer = fake();
        observer.session = Ok(OTHER);
        // Live process, route and interface: today's rule would keep it.
        observer.process = Some((true, (123, 456)));
        observer.route_present = true;
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_none());
    }

    #[test]
    fn stamped_fence_from_the_current_boot_stays() {
        let (root, uid) = root();
        let mut item = record(uid, "one");
        item.boot_session = Some(SESSION.into());
        item.incomplete = true;
        fence::write(&root.0, uid, &item).unwrap();
        let mut observer = fake();
        observer.session = Ok(SESSION);
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
    }

    #[test]
    fn stamped_fence_with_an_unreadable_current_session_stays() {
        let (root, uid) = root();
        let mut item = record(uid, "one");
        item.boot_session = Some(SESSION.into());
        item.incomplete = true;
        fence::write(&root.0, uid, &item).unwrap();
        let mut observer = fake();
        observer.session = Err(());
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
    }

    #[test]
    fn legacy_fence_retires_only_before_both_anchors_with_processes_absent() {
        // Written at 1 s, boot at 2 s, launchd at 1.9 s, process absent.
        let (first, uid) = root();
        let mut item = record(uid, "one");
        item.written_unix_ms = 1000;
        item.incomplete = true;
        fence::write(&first.0, uid, &item).unwrap();
        let mut observer = fake();
        observer.boot = Ok((2, 0));
        observer.launchd = Ok((1, 900_000));
        let mut recovery = Recovery {
            root: first.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(!recovery.blocked(&profile("one")));
        assert!(fence::read(&first.0, uid, uid, "one", 1).unwrap().is_none());
        // Control: a live recorded process keeps the same anchors.
        let (root, uid) = root();
        fence::write(&root.0, uid, &item).unwrap();
        let mut observer = fake();
        observer.boot = Ok((2, 0));
        observer.launchd = Ok((1, 900_000));
        observer.process = Some((true, (123, 456)));
        let mut recovery = Recovery {
            root: root.0.clone(),
            owner: uid,
            uid,
            global: false,
            blocked: BTreeSet::new(),
        };
        recovery.reconcile(None, &BTreeSet::new(), &mut observer);
        assert!(recovery.blocked(&profile("one")));
        assert!(fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some());
    }

    #[test]
    fn legacy_fence_keeps_on_equal_anchor_forward_step_and_failed_reads() {
        struct Case {
            label: &'static str,
            boot: Option<(u64, u64)>,
            launchd: Option<(u64, u64)>,
        }
        let cases = [
            Case {
                label: "equal to launchd",
                boot: Some((2, 0)),
                launchd: Some((1, 0)),
            },
            Case {
                label: "forward step moves only boottime",
                boot: Some((3, 0)),
                launchd: Some((1, 0)),
            },
            Case {
                label: "boottime unreadable",
                boot: None,
                launchd: Some((1, 900_000)),
            },
            Case {
                label: "launchd unreadable",
                boot: Some((2, 0)),
                launchd: None,
            },
        ];
        for case in cases {
            let label = case.label;
            let boot = case.boot;
            let launchd = case.launchd;
            let (root, uid) = root();
            let mut item = record(uid, "one");
            item.written_unix_ms = 1000;
            item.incomplete = true;
            fence::write(&root.0, uid, &item).unwrap();
            let mut observer = fake();
            observer.boot = boot.map(Ok).unwrap_or(Err(()));
            observer.launchd = launchd.map(Ok).unwrap_or(Err(()));
            let mut recovery = Recovery {
                root: root.0.clone(),
                owner: uid,
                uid,
                global: false,
                blocked: BTreeSet::new(),
            };
            recovery.reconcile(None, &BTreeSet::new(), &mut observer);
            assert!(recovery.blocked(&profile("one")), "{label}");
            assert!(
                fence::read(&root.0, uid, uid, "one", 1).unwrap().is_some(),
                "{label}"
            );
        }
    }
}
