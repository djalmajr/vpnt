//! Network effects of the Fortinet PPP link: the routes and DNS of the gateway
//! that policy accepts, journaled by a receipt and serialized by the shared
//! network writer lock (the caller holds the `NetworkGuard`).
//!
//! The PPP link itself belongs to the instance (the client starts `pppd`, which
//! creates and removes it). The writer never creates or deletes it: it plans
//! the interface name and the egress, waits for the instance to observe the
//! link, then adds only the accepted routes and the per-link DNS, and removes
//! them by the receipt. DNS uses the same `resolvectl` per-link commands as the
//! netd backend (`netd::iproute`); that backend is bound to `TunName` links and
//! flushes addresses, so it cannot configure a PPP link and is not reused as is.
use super::{
    fortinet_instance::{Event, Failure},
    network::{
        ConfirmationQueue, MAX_CONFIRMATION_ATTEMPTS, MarkedRouteProof, PolicyInventory,
        RouteRefusal, SetupCancellation, bounded_confirmation, check_deadline, check_ipv4_rules,
        check_shadow, cidr_text, collision, fib_destination, holder, is_connected_network,
        lease_scope, number, overlaps, prefix, probe_addresses, refusal_error, rollback_error,
        route_key, valid_generation, verify_tunnel_routes,
    },
    policy::Entry,
    protocol::{CidrV4, Generation, ProbeBinding},
};
use crate::netd::protocol::TunName;
use crate::netlease::{LeaseClaim, LeaseKind, LeaseScope, NetworkGuard, RouteRange};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[cfg(test)]
use std::sync::Mutex;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

pub(super) const RECEIPT: &str = "fortinet.json";
const IP: &str = "/usr/bin/ip";
const RESOLVECTL: &str = "/usr/bin/resolvectl";
const MAX_ORDINAL: u32 = 99;
const MAX_OUTPUT: usize = 1024 * 1024;
// Fixed by the packaged openfortivpn argv to pppd, without ipcp-accept-remote.
const PPP_PEER: Ipv4Addr = Ipv4Addr::new(169, 254, 2, 1);
const PPP_PEER_PREFIX: (u32, u8) = (PPP_PEER.to_bits(), 32);
// Same protocol and scope as the routes netd adds.
const PROTOCOL: &str = "boot";
// The alias the helper sets on every tun it owns.
const HELPER_ALIAS: &str = "vpnt-helper";
const COMMAND_DEADLINE: Duration = Duration::from_secs(4);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The refusal of the local scope against the host inventory: an existing
/// address or route inside the approved range that is not the proven
/// sibling's identity. Narrowing the scope to the shared /32 dissolves the
/// overlap, so the class is reported as a type: the caller weighs the exact
/// pin fallback without reading the message text.
#[derive(Debug)]
pub(super) struct LocalScopeOverlap(&'static str);

impl std::fmt::Display for LocalScopeOverlap {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for LocalScopeOverlap {}

fn scope_overlap(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, LocalScopeOverlap(message))
}

/// Whether a refusal is a local scope overlap that the exact shared /32 pin
/// can dissolve, read from the typed error and not from its text.
pub(super) fn local_scope_overlap(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LocalScopeOverlap>())
        .is_some()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Egress {
    dev: String,
    prefsrc: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    ifindex: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dns {
    servers: Vec<Ipv4Addr>,
    domains: Vec<String>,
}

/// What the writer did and may have to undo, saved before each step. The
/// whole record is retained in memory for the session lifetime: the proof
/// and the dialogue take it from the session, never by re-reading it from
/// the disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    generation: String,
    boot: String,
    netns: (u64, u64),
    /// The PPP interface name the instance is told to configure.
    pub(super) ifname: String,
    remote: Ipv4Addr,
    egress: Egress,
    /// The policy's transport addresses: no accepted route may cover them.
    approved: Vec<Ipv4Addr>,
    /// Identity of the link once the writer saw it; cleanup touches only it.
    ifindex: Option<u32>,
    local: Option<Ipv4Addr>,
    peer: Option<Ipv4Addr>,
    routes: Vec<CidrV4>,
    routes_intended: usize,
    dns: Option<Dns>,
    dns_intended: bool,
    refused_routes: usize,
    refused_dns: usize,
    confirmed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    probe_marked: bool,
    pub(super) complete: bool,
}

struct Namespace {
    _fd: File,
    id: (u64, u64),
    boot: String,
}

impl Namespace {
    fn current() -> io::Result<Self> {
        let fd = File::open("/proc/self/ns/net")?;
        let meta = fd.metadata()?;
        Ok(Self {
            _fd: fd,
            id: (meta.dev(), meta.ino()),
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
        })
    }
}

impl Receipt {
    /// The receipt is provably the plan that precedes the first effect: no link
    /// identity, no local or peer address, no routes, no write intent, no
    /// refusals and no probe evidence. Static target, approval and egress
    /// fields are never effects.
    pub(super) fn pre_effect_plan(&self) -> bool {
        self.ifindex.is_none()
            && self.local.is_none()
            && self.peer.is_none()
            && self.routes.is_empty()
            && self.routes_intended == 0
            && self.dns.is_none()
            && !self.dns_intended
            && self.refused_routes == 0
            && self.refused_dns == 0
            && !self.confirmed
            && !self.probe_marked
    }

    fn validate(&self, directory: &Path, namespace: &Namespace) -> io::Result<()> {
        if !valid_generation(&self.generation)
            || directory.file_name().and_then(|n| n.to_str()) != Some(&self.generation)
            || !valid_ifname(&self.ifname)
            || self.routes_intended > self.routes.len()
            || (self.routes_intended > 0 || self.dns_intended) && self.ifindex.is_none()
            || self.probe_marked && (!self.confirmed || self.ifindex.is_none())
            || self.netns != namespace.id
            || self.boot != namespace.boot
        {
            return Err(invalid(
                "receipt identity does not match generation and namespace",
            ));
        }
        Ok(())
    }

    pub(super) fn load(directory: &Path, _guard: &NetworkGuard) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(RECEIPT))?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != directory.metadata()?.uid()
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(invalid("unprotected network receipt"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut bytes)?;
        let receipt: Self = decode(&bytes)?;
        receipt.validate(directory, &Namespace::current()?)?;
        Ok(receipt)
    }

    pub(super) fn save(&self, directory: &Path, _guard: &NetworkGuard) -> io::Result<()> {
        // Only the renamed receipt is authoritative after interruption.
        let temp = directory.join("fortinet.tmp");
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.sync_all()?;
        fs::rename(temp, directory.join(RECEIPT))?;
        File::open(directory)?.sync_all()
    }

    /// The egress the client must bind to: policy-resolved gateway, planned link.
    pub(super) fn binding(&self) -> (&str, u32, Ipv4Addr) {
        (&self.egress.dev, self.egress.ifindex, self.remote)
    }

    /// The generation the receipt was validated against.
    pub(super) fn generation(&self) -> &str {
        &self.generation
    }

    /// The local address, the interface that proved it and that link's kernel
    /// index, once the session was confirmed on a link the kernel identified.
    /// `None` while no address is proven, or while the link has no identity.
    /// This is evidence the receipt already carries for its own cleanup path,
    /// exposed for a sibling's proof: it authorizes nothing by itself.
    pub(super) fn proven_local_identity(&self) -> Option<(Ipv4Addr, &str, u32)> {
        if !self.confirmed {
            return None;
        }
        Some((self.local?, self.ifname.as_str(), self.ifindex?))
    }

    fn marker(&self) -> String {
        format!("vpnt:{}", self.generation)
    }

    fn protected_transport(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.approved
            .iter()
            .copied()
            .chain([self.egress.prefsrc, self.remote])
            .chain(self.egress.gateway)
    }

    pub(super) fn report(&self) -> Report {
        Report {
            accepted_routes: self.routes.len(),
            refused_routes: self.refused_routes,
            dns_servers: self.dns.as_ref().map_or(0, |dns| dns.servers.len()),
            refused_dns: self.refused_dns,
        }
    }

    /// The exact effect scope of this installation: the accepted routes, the
    /// session's proven local address as a /32, the fixed PPP peer, the
    /// protected endpoints and, only when resolver state was published, the
    /// DNS domains. The approved range authorizes an address; it is not an
    /// effect itself. The claim published for the generation names exactly
    /// this scope, so a sibling admission compares against what was really
    /// installed, never against what was attempted or refused. A receipt
    /// without an address proven inside the authorization (an older
    /// pre-address state, or one whose address left the range) has no effect
    /// scope to publish.
    pub(super) fn published_scope(&self, grant: &Grant) -> io::Result<LeaseScope> {
        let local = proven_local(self, grant)?;
        Ok(lease_scope(
            self.routes
                .iter()
                .map(|route| (route.network(), route.prefix()))
                .chain([(local, 32)])
                .chain([(PPP_PEER, 32)]),
            self.protected_transport()
                .chain(grant.transport_ipv4.iter().copied())
                .chain(
                    self.dns
                        .as_ref()
                        .into_iter()
                        .flat_map(|dns| dns.servers.iter().copied()),
                ),
            self.dns
                .as_ref()
                .map(|dns| dns.domains.clone())
                .unwrap_or_default(),
        ))
    }
}

/// Counts only: nothing the gateway printed reaches it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Report {
    pub accepted_routes: usize,
    pub refused_routes: usize,
    pub dns_servers: usize,
    pub refused_dns: usize,
}

fn valid_ifname(name: &str) -> bool {
    name.strip_prefix("vpntp").is_some_and(|ordinal| {
        ordinal
            .parse::<u32>()
            .is_ok_and(|n| (1..=MAX_ORDINAL).contains(&n) && n.to_string() == ordinal)
    })
}

/// One route of a corroborated helper (OpenVPN) tunnel this attempt was
/// admitted to nest under: the destination the sibling's own claim published,
/// the lease key that owns it and the kernel index the claim names for the
/// helper-owned tun. The claim alone never authorizes anything: the planning
/// re-proves the row and the live link of that exact identity in the same
/// snapshot it reads the FIB, and every read of the setup path re-proves it.
/// A session with no sibling, or one whose overlap is not strict nesting,
/// holds none of these and keeps every existing refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NestedRoute {
    /// The sibling's published destination, in canonical FIB form.
    destination: (u32, u8),
    /// The lease key of the corroborated claim, which is the tun's name.
    owner: String,
    /// The kernel index the claim names for that tun.
    ifindex: u32,
}

impl NestedRoute {
    /// The authorization of one overlap between a candidate range and one
    /// range a sibling published. Strictly broader is the whole rule: a
    /// sibling route that sits under the candidate route, or shares its
    /// destination, is not the kernel's longest-prefix case but a real
    /// conflict, and an OpenVPN claim without its tun index names no device
    /// to prove. The candidate's own range is what gets nested, so the caller
    /// keeps the comparison reciprocal instead of trusting either side.
    pub(super) fn new(
        claim: &LeaseClaim,
        published: &RouteRange,
        candidate: &RouteRange,
    ) -> Option<Self> {
        if claim.kind != LeaseKind::Openvpn
            || published.prefix() >= candidate.prefix()
            || !published.contains(candidate.network())
        {
            return None;
        }
        Some(Self {
            destination: (published.network().into(), published.prefix()),
            owner: claim.name.clone(),
            ifindex: claim.scope.tun_ifindex?,
        })
    }

    /// The live proof of the authorizing sibling: the row goes out over the
    /// tun the claim names, and that tun is the one the claim names by index.
    fn proven_by(&self, row: &Route, links: &[Link]) -> bool {
        row.dev.as_deref() == Some(self.owner.as_str())
            && links
                .iter()
                .any(|link| link.ifname == self.owner && link.ifindex == self.ifindex)
    }
}

/// An address already installed on the confirmed XFRM link of a sibling.
/// Its identity is captured from the IPsec receipt and rechecked against the
/// kernel before accepting the sibling's local host route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SharedVip {
    pub address: Ipv4Addr,
    pub interface: String,
    pub ifindex: u32,
    /// The XFRM interface id the sibling's receipt reserves: the kernel link of
    /// the identity must answer to it, which is what makes the row's link an
    /// XFRM interface of this VPN and not merely a link with our alias.
    pub if_id: u32,
    pub generation: String,
}

impl SharedVip {
    fn owns_local_route(&self, route: &Route) -> bool {
        route.dev.as_deref() == Some(self.interface.as_str())
            && route.table.as_deref() == Some("local")
            && route.kind.as_deref() == Some("local")
            && route.scope.as_deref() == Some("host")
            && route.protocol.as_deref() == Some("kernel")
            && route.prefsrc == Some(self.address)
            && route.direct()
            && fib_destination(&route.dst).ok() == Some((self.address.into(), 32))
    }

    fn owns_host_address(&self, ifindex: u32, address: &Address) -> bool {
        ifindex == self.ifindex
            && address.local == self.address
            && address.prefixlen == 32
            && address.address.is_none()
    }
}

/// Which identity authorizes the sibling's local host row in one read of the
/// FIB. The row is exempt only while the identity behind it is the one this
/// read holds, so a session that outlives the sibling it was admitted beside
/// must bring the sibling's live identity rather than the one the admission
/// saw.
#[derive(Debug, Clone, Copy)]
pub(super) enum SiblingAuthority<'s> {
    /// The identity the admission proved for this session, retained in memory.
    /// The setup, its planning and its confirmation run under the writer lock,
    /// where no fresh read of the registry is possible.
    Retained,
    /// The identity read live for this round from the sibling's READY claim and
    /// its receipt. `None` means the live state names no owner for the shared
    /// address: the row stays a foreign row, and the retained identity does not
    /// fall back into place — a sibling that left, was replaced or is still
    /// installing must not be authorized by a pin of an earlier moment.
    Live(Option<&'s SharedVip>),
}

impl<'s> SiblingAuthority<'s> {
    /// The identity that exempts a row in this read, judged against the address
    /// this session itself holds. A live identity of some other address owns
    /// nothing here: the exemption covers the row of one address, and an address
    /// recreated under a different identity carries no proof of this session's
    /// sibling.
    fn identity<'b>(self, scope: &'b ActiveScope) -> Option<&'b SharedVip>
    where
        's: 'b,
    {
        match self {
            Self::Retained => scope.shared_vip.as_ref(),
            Self::Live(Some(fresh)) if scope.proves_own_address(fresh.address) => Some(fresh),
            Self::Live(_) => None,
        }
    }
}

/// Projection of the canonical policy entry (the entry's own fields are private).
#[derive(Debug, Deserialize)]
pub(super) struct Grant {
    pub hostname: String,
    pub transport_ipv4: Vec<Ipv4Addr>,
    pub port: u16,
    pub certificate_sha256: String,
    #[serde(deserialize_with = "deserialize_local_scope")]
    pub fortinet_local_cidr: CidrV4,
    #[serde(skip)]
    pub(super) shared_vip: Option<SharedVip>,
    /// The helper-tunnel routes the admission authorized this attempt to nest
    /// under. Never from the policy: it is recorded from the corroborated
    /// claims of the moment, so a resumed session holds none and the proof of
    /// an established session then rests on the kernel alone.
    #[serde(skip)]
    pub(super) nested: Vec<NestedRoute>,
    route_cidrs: Vec<String>,
    pub dns_domains: Vec<String>,
    pub dns_servers: Vec<Ipv4Addr>,
}

impl Grant {
    pub(super) fn from_entry(entry: &Entry) -> io::Result<Self> {
        serde_json::to_value(entry)
            .and_then(serde_json::from_value)
            .map_err(|_| invalid("unreadable policy entry"))
    }

    pub(super) fn pin_shared_vip(&mut self, shared: SharedVip) -> io::Result<()> {
        self.share_proven_vip(shared.clone())?;
        self.fortinet_local_cidr =
            CidrV4::new(shared.address, 32).map_err(|_| invalid("invalid shared address"))?;
        Ok(())
    }

    /// The attempt shares the sibling's proven address without pinning to
    /// it: the approved range stays the session's local scope and the
    /// evidence is attached, so the sibling's own host rows stay exempt
    /// while every other address of the range keeps the normal checks. The
    /// exact pin remains the protected fallback for a range the host
    /// inventory does not leave clear.
    pub(super) fn share_proven_vip(&mut self, shared: SharedVip) -> io::Result<()> {
        if !contains(&self.fortinet_local_cidr, shared.address) {
            return Err(invalid(
                "IPsec address is outside the approved Fortinet scope",
            ));
        }
        self.shared_vip = Some(shared);
        Ok(())
    }

    /// Record the helper-tunnel routes this attempt was admitted to nest
    /// under, replacing whatever it held. The reservation itself is unchanged:
    /// the session still reserves its approved destinations, range, peer,
    /// transports and DNS, because those are the effects it will install; only
    /// the comparison of the sibling's broader destination is excepted, and
    /// the planning has to prove the row in the kernel before anything runs.
    pub(super) fn nest_helper_routes(&mut self, nested: Vec<NestedRoute>) {
        self.nested = nested;
    }

    /// Whether the nested-route exception covers one overlapping pair for one
    /// sibling: the destination must be the row that very claim published, on
    /// the device it names, and it must strictly contain this session's own
    /// range so the kernel keeps this session's route on top of it.
    fn nests(&self, mine: &RouteRange, theirs: &RouteRange, sibling: &LeaseClaim) -> bool {
        self.nested.iter().any(|nested| {
            nested.destination == (theirs.network().into(), theirs.prefix())
                && nested.owner == sibling.name
                && sibling.scope.tun_ifindex == Some(nested.ifindex)
                && theirs.prefix() < mine.prefix()
                && theirs.contains(mine.network())
        })
    }

    /// The reciprocal scope comparison with this grant's exception applied to
    /// destination overlap only: a physical egress captured either way and a
    /// DNS collision keep the same rules whatever the exception covers.
    fn scope_conflicts(
        &self,
        candidate: &LeaseScope,
        sibling: &LeaseScope,
        claim: &LeaseClaim,
    ) -> bool {
        if self.nested.is_empty() {
            return candidate.conflicts(sibling);
        }
        candidate.conflicts_except_routes(sibling, |mine, theirs| self.nests(mine, theirs, claim))
    }

    pub(super) fn conflicts_with_sibling(
        &self,
        candidate: &LeaseScope,
        sibling: &LeaseClaim,
    ) -> bool {
        let Some(shared) = self.shared_with(sibling) else {
            return self.scope_conflicts(candidate, &sibling.scope, sibling);
        };
        let mut other = sibling.scope.clone();
        other
            .routes
            .retain(|route| route.prefix() != 32 || route.network() != shared.address);
        self.scope_conflicts(candidate, &other, sibling)
    }

    /// The sibling whose proven address this grant shares, if any.
    fn shared_with(&self, sibling: &LeaseClaim) -> Option<&SharedVip> {
        self.shared_vip
            .as_ref()
            .filter(|shared| sibling.kind == LeaseKind::Ipsec && sibling.name == shared.generation)
    }

    /// The install's own comparison with one refreshed sibling claim: the same
    /// rules as [`Grant::conflicts_with_sibling`], except that the nesting
    /// exception comes from what this FIB snapshot holds rather than from what
    /// the admission recorded. A pair is excused only when the sibling's claim
    /// publishes that destination over the tun it names, this very snapshot
    /// shows the row on that device — its shape, the helper alias, its unique
    /// index and the live index the claim names — and this session's own range
    /// sits strictly inside it. What the admission knew cannot excuse a row that
    /// is gone, a link that was replaced, or a delivered route equal to or
    /// broader than the sibling's destination: those keep their refusal, which
    /// the caller reports as the sibling being present.
    pub(super) fn conflicts_with_sibling_in_snapshot(
        &self,
        candidate: &LeaseScope,
        sibling: &LeaseClaim,
        helper_rows: &[NestedRoute],
    ) -> bool {
        let mut other = sibling.scope.clone();
        if let Some(shared) = self.shared_with(sibling) {
            other
                .routes
                .retain(|route| route.prefix() != 32 || route.network() != shared.address);
        }
        candidate.conflicts_except_routes(&other, |mine, theirs| {
            NestedRoute::new(sibling, theirs, mine)
                .is_some_and(|authorized| helper_rows.contains(&authorized))
        })
    }

    /// Protect the PPP peer, local scope, transports and fixed DNS servers
    /// before starting the client: those are the effects the client can
    /// produce before the daemon ever reads the gateway's selection. A
    /// standalone attempt also reserves the approved destinations up front.
    /// An attempt with the sibling's identity proved does not: whatever the
    /// local scope ends up being — the approved range or the pinned /32 — the
    /// approved destinations are ceilings, not effects, and they are checked
    /// as the routes the gateway really delivers, in `apply`, before the
    /// first write.
    pub(super) fn admission_scope(&self) -> io::Result<LeaseScope> {
        self.build_admission_scope(self.shared_vip.is_none())
    }

    /// The preflight scope of an attempt admitted beside an established
    /// sibling, of any kind: the local IPCP range, the fixed technical peer, the
    /// transports and the DNS this session publishes, without the approved
    /// destination ceiling. Two properties make the ceiling safe to leave out of
    /// this comparison: this session writes no route and no resolver state before
    /// `apply`, and `apply` judges every delivered route twice over — against the
    /// policy ceiling through [`Entry::route_allowed`], and against the sibling
    /// claims refreshed under the install lock through
    /// [`Grant::conflicts_with_sibling_in_snapshot`], which excuses only a
    /// destination this very snapshot proves as a helper row over the device the
    /// claim names. A delivered route that shares or captures a sibling's
    /// destination is therefore refused where the effect would happen, before the
    /// first write; what a sibling of another kind can excuse stays as narrow as
    /// it was, because only a helper claim names a device to prove. The ceiling
    /// itself authorizes the whole range the gateway may select from, so
    /// reserving it beside a tunnel that already publishes broad destinations
    /// would refuse a session for space it may never install. A session with no
    /// established sibling keeps reserving its destinations, as before.
    pub(super) fn admission_scope_without_destinations(&self) -> io::Result<LeaseScope> {
        self.build_admission_scope(false)
    }

    fn build_admission_scope(&self, reserve_destinations: bool) -> io::Result<LeaseScope> {
        let mut routes: Vec<(Ipv4Addr, u8)> = Vec::new();
        // A deferred reservation means the accepted split routes arrive later,
        // as the gateway's exact selection: check them before applying them,
        // not before the client starts.
        if reserve_destinations {
            for text in &self.route_cidrs {
                let route: CidrV4 = text
                    .parse()
                    .map_err(|_| invalid("invalid policy route in grant"))?;
                routes.push((route.network(), route.prefix()));
            }
        }
        routes.push((
            self.fortinet_local_cidr.network(),
            self.fortinet_local_cidr.prefix(),
        ));
        routes.push((PPP_PEER, 32));
        Ok(lease_scope(
            routes,
            self.transport_ipv4
                .iter()
                .copied()
                .chain(self.dns_servers.iter().copied()),
            self.dns_domains.clone(),
        ))
    }
}

fn deserialize_local_scope<'de, D: serde::Deserializer<'de>>(input: D) -> Result<CidrV4, D::Error> {
    String::deserialize(input)?
        .parse()
        .map_err(|_| serde::de::Error::custom("invalid Fortinet local IPv4 scope"))
}

/// What the instance reported for this attempt, from its typed events.
#[derive(Debug, Default)]
pub(super) struct Delivered {
    interface: Option<String>,
    routes: Vec<(Ipv4Addr, u8)>,
    route_count: Option<usize>,
    split_invalid: bool,
    dns_servers: Vec<Ipv4Addr>,
    dns_domains: Vec<String>,
    dns_count: Option<(usize, usize)>,
    dns_invalid: bool,
    mismatch: bool,
    failure: Option<Failure>,
    exited: Option<(Option<i32>, Option<i32>)>,
}

/// Why an attempt cannot go on, from what the instance reported.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Fatal {
    /// The client announced another interface than the planned one.
    InterfaceMismatch,
    Failure(Failure),
    /// The client ended before the network was ready.
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// Contradictory or invalid data from the gateway.
    Invalid,
}

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exited { code, signal } => match (code, signal) {
                (Some(code), Some(signal)) => write!(f, "Exited (code={code}, signal={signal})"),
                (Some(code), None) => write!(f, "Exited (code={code})"),
                (None, Some(signal)) => write!(f, "Exited (signal={signal})"),
                (None, None) => f.write_str("Exited"),
            },
            _ => write!(f, "{self:?}"),
        }
    }
}

impl Delivered {
    pub(super) fn absorb(&mut self, event: Event) {
        match event {
            Event::Started => {}
            Event::Interface { name } => self.interface = Some(name),
            Event::Failure { kind } => self.failure = Some(kind),
            Event::SplitRoute { network, prefix } => self.routes.push((network, prefix)),
            Event::SplitRoutes { count } => {
                // The count line is sent once; a second one is a contradiction.
                self.split_invalid |= self.route_count.replace(count).is_some();
            }
            Event::SplitInvalid => self.split_invalid = true,
            Event::InterfaceMismatch => self.mismatch = true,
            Event::DnsServer { address } => self.dns_servers.push(address),
            Event::DnsDomain { name } => self.dns_domains.push(name),
            Event::DnsCount { servers, domains } => {
                self.dns_invalid |= self.dns_count.replace((servers, domains)).is_some();
            }
            Event::DnsInvalid => self.dns_invalid = true,
            Event::Exited { code, signal } => self.exited = Some((code, signal)),
        }
    }

    /// Anything that ends the attempt, whatever else was delivered.
    pub(super) fn fatal(&self) -> Option<Fatal> {
        if self.mismatch {
            Some(Fatal::InterfaceMismatch)
        } else if let Some(kind) = self.failure {
            Some(Fatal::Failure(kind))
        } else if let Some((code, signal)) = self.exited {
            Some(Fatal::Exited { code, signal })
        } else if self.split_invalid
            || self
                .route_count
                .is_some_and(|count| count != self.routes.len())
            || self
                .dns_count
                .is_some_and(|count| count != (self.dns_servers.len(), self.dns_domains.len()))
        {
            Some(Fatal::Invalid)
        } else {
            None
        }
    }

    /// The interface is up and both lists are complete (their count lines seen).
    pub(super) fn ready(&self) -> bool {
        self.progress() == [true; 3]
    }

    /// What `ready` waits for, as booleans, for the message of a setup that ran
    /// out of time. Nothing the instance reported is copied into it.
    pub(super) fn arrived(&self) -> String {
        let [interface, routes, dns] = self.progress();
        format!("(interface={interface} routes={routes} dns={dns})")
    }

    /// The interface, the complete route list and the DNS offer, valid or not.
    fn progress(&self) -> [bool; 3] {
        [
            self.interface.is_some(),
            self.route_count.is_some(),
            self.dns_count.is_some() || self.dns_invalid,
        ]
    }
}

/// Validate the receipt against the current namespace and the receipt's
/// generation directory. Returns the validated namespace identity for arming
/// the passive observer before the apply.
pub(super) fn validate_receipt(receipt: &Receipt, directory: &Path) -> io::Result<(u64, u64)> {
    let namespace = Namespace::current()?;
    receipt.validate(directory, &namespace)?;
    Ok(namespace.id)
}

/// The approved policy, its DNS settings and the established sibling claims
/// read under the writer guard.
pub(super) struct Scope<'a> {
    pub entry: &'a Entry,
    pub grant: &'a Grant,
    pub siblings: &'a [LeaseClaim],
}

/// The minimal projection of the approved policy a read-only active proof
/// retains in memory: the session's local scope, the parsed tunnel
/// destinations and the destinations of the helper routes the admission let
/// this session nest under. Nothing else is kept — no hostname, port,
/// certificate, raw policy text, transport addresses or DNS details. The proof
/// reads it through `fib_clear`; the future revalidation keeps it across
/// rounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveScope {
    local_cidr: CidrV4,
    route_cidrs: Vec<(u32, u8)>,
    shared_vip: Option<SharedVip>,
    nested: Vec<NestedRoute>,
}

impl ActiveScope {
    /// The address this session was authorized to share with a sibling, if
    /// any. Only the address is a standing authorization: the identity behind
    /// it is whatever a given read brings — the one the admission proved for
    /// the setup, the sibling's live one for a proof round. Production reads the
    /// identity itself through [`SiblingAuthority`], never this projection, so
    /// it exists to pin what the admission recorded.
    #[cfg(test)]
    pub(super) fn shared_address(&self) -> Option<Ipv4Addr> {
        self.shared_vip.as_ref().map(|shared| shared.address)
    }

    /// The address a live sibling lookup is keyed on: this session's own
    /// confirmed local address, which the receipt proved on the PPP link. The
    /// proof never asks what the admission was told to share — a sibling that
    /// arrives after this session was admitted alone was no claim to share at
    /// that moment, and the row it leaves is this session's own address. Only
    /// the confirmed /32 is a key: the planning scope is a range, and a range
    /// names no address whose owner a row could prove.
    pub(super) fn proof_address(&self) -> Option<Ipv4Addr> {
        (self.local_cidr.prefix() == 32).then(|| self.local_cidr.network())
    }

    /// Whether an address is the one this session holds, and so the only one a
    /// live sibling identity may be authorized for.
    fn proves_own_address(&self, address: Ipv4Addr) -> bool {
        contains(&self.local_cidr, address)
    }

    /// The planning projection, before PPP: the approved local range still
    /// stands for an address the session has not observed yet, so the plan
    /// protects the whole of it. Parse the grant's approved destinations once,
    /// keeping the parsed form that `fib_clear` consumes. The grant's routes
    /// are validated before the receipt is saved; a malformed one still
    /// surfaces here, as before.
    pub(super) fn from_grant(grant: &Grant) -> io::Result<Self> {
        let route_cidrs = grant
            .route_cidrs
            .iter()
            .map(|route| prefix(route))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            local_cidr: grant.fortinet_local_cidr,
            route_cidrs,
            shared_vip: grant.shared_vip.clone(),
            nested: grant.nested.clone(),
        })
    }

    /// The projection of the established session: the same tunnel ceilings,
    /// with the approved range narrowed to the /32 the receipt proved on the
    /// PPP link. The confirmation and the continuous proof protect only the
    /// address the session really holds: the rest of the range is the
    /// authorization, not an effect, so a route of an established sibling
    /// elsewhere in the range keeps the proof standing. A missing address, or
    /// one outside the authorization, is refused.
    pub(super) fn from_proven(receipt: &Receipt, grant: &Grant) -> io::Result<Self> {
        let mut scope = Self::from_grant(grant)?;
        let local = proven_local(receipt, grant)?;
        scope.local_cidr = CidrV4::new(local, 32).map_err(|_| {
            invalid("published scope has no local address proven inside the approved range")
        })?;
        Ok(scope)
    }
}

/// Whether a subprocess already in flight is interrupted by a cancellation
/// that lands mid-wait. The mode is explicit in the caller: it is never
/// inferred from the program, its arguments or the deadline, and the two
/// disciplines never share the wait loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tunneld) enum RunMode {
    /// Setup effects (route/DNS writes, the alias write, the default-route
    /// read and every read on the setup path): the spawn is refused once
    /// the setup is cancelled, but a subprocess already in flight waits out
    /// its normal deadline and is never aborted mid-wait.
    Protected,
    /// Active-proof reads: cancellation interrupts before spawn and mid-wait,
    /// killing and reaping only the child itself and forwarding
    /// `ConnectionAborted`.
    Abortable,
}

/// Every privileged effect carries the setup's cancellation, so that it
/// begins under the same lock as the cancellation mark.
type Run = dyn Fn(&str, &[&str], Option<&SetupCancellation>, Option<Instant>, RunMode) -> io::Result<Vec<u8>>
    + Send
    + Sync;

/// One recorded subprocess attempt: command, deadline and run mode.
#[cfg(test)]
type RecordedRun = (String, Option<Instant>, RunMode);
/// The recorder shared with the fake runner in tests.
#[cfg(test)]
type RecordedRuns = Arc<Mutex<Vec<RecordedRun>>>;

/// Network operations shared by setup and its read-only proof worker.
#[derive(Clone)]
pub(super) struct FortinetNetwork(Arc<Run>);

impl Default for FortinetNetwork {
    fn default() -> Self {
        Self(Arc::new(run_command))
    }
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: Option<String>,
    #[serde(default)]
    info_data: Option<serde_json::Value>,
}

impl LinkInfo {
    /// The XFRM interface id the kernel reports for this link, when the link is
    /// an XFRM interface at all. `info_kind` names the interface kind —
    /// `link_type` is the layer-two type, which every link reports — so it is
    /// what distinguishes a tunnel interface from a link wearing its alias. A
    /// link that claims to be XFRM without an id is not a judgment to guess.
    fn xfrm_id(&self) -> io::Result<Option<u32>> {
        if self.info_kind.as_deref() != Some("xfrm") {
            return Ok(None);
        }
        let id = self
            .info_data
            .as_ref()
            .and_then(|data| data.get("if_id"))
            .and_then(|id| id.as_str())
            .ok_or_else(|| invalid("unrecognized XFRM link ID"))?;
        number(id).map(Some)
    }
}

#[derive(Deserialize)]
struct Link {
    ifname: String,
    ifindex: u32,
    #[serde(default)]
    link_type: Option<String>,
    #[serde(default)]
    linkinfo: Option<LinkInfo>,
    ifalias: Option<String>,
    flags: Vec<String>,
}

#[derive(Deserialize)]
struct Route {
    dst: String,
    dev: Option<String>,
    protocol: Option<String>,
    table: Option<String>,
    scope: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    nexthops: Option<serde_json::Value>,
    gateway: Option<Ipv4Addr>,
    nhid: Option<u32>,
    metric: Option<u32>,
    prefsrc: Option<Ipv4Addr>,
    encap: Option<serde_json::Value>,
    via: Option<serde_json::Value>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl Route {
    fn main_table(&self) -> bool {
        self.table.as_deref().is_none_or(|table| table == "main")
    }

    /// Every host address the route names: next hop, source and the next hops
    /// of a multipath route. A hop that is not an IPv4 address is refused.
    fn named_addresses(&self) -> io::Result<Vec<Ipv4Addr>> {
        let mut named: Vec<Ipv4Addr> = self.gateway.into_iter().chain(self.prefsrc).collect();
        if let Some(hops) = &self.nexthops {
            let hops = hops
                .as_array()
                .ok_or_else(|| invalid("unreadable multipath route"))?;
            for hop in hops {
                if let Some(gateway) = hop.get("gateway") {
                    named.push(
                        gateway
                            .as_str()
                            .and_then(|text| text.parse().ok())
                            .ok_or_else(|| invalid("unreadable multipath next hop"))?,
                    );
                }
            }
        }
        Ok(named)
    }

    fn connected_network(&self) -> bool {
        is_connected_network(
            self.kind.as_deref(),
            self.protocol.as_deref(),
            self.scope.as_deref(),
            self.gateway.is_some()
                || self.nhid.is_some()
                || self.nexthops.is_some()
                || self.via.is_some()
                || self.encap.is_some(),
        )
    }

    fn direct(&self) -> bool {
        self.gateway.is_none()
            && self.metric.is_none()
            && self.nhid.is_none()
            && self.nexthops.is_none()
            && self.encap.is_none()
            && self.via.is_none()
            && self.flags.is_empty()
            && self.extra.is_empty()
    }

    fn is_simple_default(&self) -> bool {
        self.main_table()
            && self.kind.as_deref() == Some("unicast")
            && self.dev.as_deref().is_some_and(|dev| !dev.is_empty())
            && self
                .scope
                .as_deref()
                .is_none_or(|scope| scope == "global" || scope == "link" && self.gateway.is_none())
            && self.nhid.is_none()
            && self.nexthops.is_none()
            && self.encap.is_none()
            && self.via.is_none()
            && self.flags.iter().all(|flag| flag == "onlink")
            && self.extra.keys().all(|field| field == "metrics")
    }

    fn is_ppp_kernel_route(&self, receipt: &Receipt, dst: (u32, u8)) -> bool {
        if self.protocol.as_deref() != Some("kernel")
            || dst.1 != 32
            || !self.direct()
            || self.prefsrc.is_some_and(|src| Some(src) != receipt.local)
        {
            return false;
        }
        if dst == PPP_PEER_PREFIX {
            return receipt.peer == Some(PPP_PEER)
                && self.table.as_deref() == Some("main")
                && self.kind.as_deref() == Some("unicast")
                && self.scope.as_deref() == Some("link");
        }
        Some(Ipv4Addr::from(dst.0)) == receipt.local
            && self.table.as_deref() == Some("local")
            && self.kind.as_deref() == Some("local")
            && self.scope.as_deref() == Some("host")
    }
}

#[derive(Default)]
struct Applied {
    routes: Vec<CidrV4>,
    technical_peer: bool,
    /// The receipt's own local host route over the PPP link is in the same
    /// snapshot that admitted the inventory.
    local_route: bool,
}

#[derive(Deserialize)]
struct AddressList {
    ifindex: u32,
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    family: String,
    local: Ipv4Addr,
    /// The peer of a point-to-point link.
    address: Option<Ipv4Addr>,
    prefixlen: u8,
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    if bytes.len() > MAX_OUTPUT {
        return Err(invalid("network response exceeds limit"));
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid network JSON response"))
}

fn contains(route: &CidrV4, ip: Ipv4Addr) -> bool {
    overlaps(route_key(route), (ip.into(), 32))
}

/// The session's effective local address: the address the receipt proved on
/// the PPP link, checked against the approved range. The range authorizes the
/// address and protects the plan before PPP; it only becomes an effect once
/// the session holds the address. A receipt without a proven address, or one
/// whose address is not inside the authorization, has no effect scope: no
/// state without a proven address is accepted.
fn proven_local(receipt: &Receipt, grant: &Grant) -> io::Result<Ipv4Addr> {
    receipt
        .local
        .filter(|&local| contains(&grant.fortinet_local_cidr, local))
        .ok_or_else(|| {
            invalid("published scope has no local address proven inside the approved range")
        })
}

/// The path to a tunnel DNS server must be the tunnel: `destination` may not
/// hold a server with a longer prefix than every accepted route that does.
fn takes_dns_server(receipt: &Receipt, destination: (u32, u8)) -> bool {
    receipt
        .dns
        .iter()
        .flat_map(|dns| &dns.servers)
        .any(|&server| {
            overlaps(destination, (server.into(), 32))
                && receipt
                    .routes
                    .iter()
                    .filter(|route| contains(route, server))
                    .all(|route| route.prefix() < destination.1)
        })
}

/// The row of a helper tunnel route, exactly as `ip route add <network> dev
/// vpnt<n>` leaves it in the kernel: unicast in the main table, direct, link
/// scope, the protocol of the routes the writers add, over a unique link the
/// current inventory proves to be a helper-owned tun that is up — the alias of
/// the helper, the tun kind in the link info, the canonical name, one row under
/// the name and one under the index. The inventory is the live kernel read,
/// never a lease the sibling may not have published yet while its tunnel is
/// still installing.
fn helper_tunnel_row(route: &Route, links: &[Link]) -> bool {
    helper_tunnel_identity(route, links).is_some()
}

/// The kernel index behind a helper tunnel route, or `None` when the row is
/// not one. The proof is the one [`helper_tunnel_row`] gives; the index is what
/// lets a snapshot say *which* device carries the row, so a caller can tie it to
/// the index an established claim names for that tunnel.
fn helper_tunnel_identity(route: &Route, links: &[Link]) -> Option<u32> {
    let dev = route
        .dev
        .as_deref()
        .filter(|dev| TunName::parse(dev).is_ok())?;
    if !(route.main_table()
        && route.kind.as_deref() == Some("unicast")
        && route.protocol.as_deref() == Some(PROTOCOL)
        && route.scope.as_deref() == Some("link")
        && route.direct()
        && route.prefsrc.is_none())
    {
        return None;
    }
    let mut named = links.iter().filter(|link| link.ifname == dev);
    let link = named.next()?;
    if named.next().is_some()
        || link.ifindex == 0
        || link
            .linkinfo
            .as_ref()
            .and_then(|info| info.info_kind.as_deref())
            != Some("tun")
        || link.ifalias.as_deref() != Some(HELPER_ALIAS)
        || !link.flags.iter().any(|flag| flag == "UP")
        || links
            .iter()
            .filter(|other| other.ifindex == link.ifindex)
            .count()
            != 1
    {
        return None;
    }
    Some(link.ifindex)
}

/// The destinations this FIB snapshot holds as a helper tunnel route, each with
/// the device and the live index carrying it: the same three fields an
/// authorization names, read from the kernel instead of from what the admission
/// was told. A row whose shape or link the proof rejects is absent here, so an
/// exception that has to point at a live row finds nothing.
fn helper_rows(snapshot: &[Route], links: &[Link]) -> Vec<NestedRoute> {
    snapshot
        .iter()
        .filter_map(|route| {
            let ifindex = helper_tunnel_identity(route, links)?;
            Some(NestedRoute {
                destination: fib_destination(&route.dst).ok()?,
                owner: route.dev.as_deref()?.to_owned(),
                ifindex,
            })
        })
        .collect()
}

/// The destination may nest the proven local /32 under a helper tunnel route:
/// the kernel's longest-prefix rule keeps the own host route on top, so the
/// shared and the active proof accept a strictly broader OpenVPN route while
/// the /32 itself is proven in the same snapshot.
fn helper_nests_local(
    destination: (u32, u8),
    local: Option<Ipv4Addr>,
    route: &Route,
    links: &[Link],
) -> bool {
    destination.1 < 32
        && local.is_some_and(|local| overlaps(destination, (local.into(), 32)))
        && helper_tunnel_row(route, links)
}

/// The destination may nest under a helper tunnel route the admission
/// authorized from a corroborated claim, and this is the phase where that
/// exception applies: the row must lie over the very device the claim names,
/// and must strictly contain the local scope the session holds right now.
/// Before PPP that scope is the whole approved range, so no address the gateway
/// can hand out escapes the premise; afterwards it is the /32 the receipt
/// proved, which `helper_nests_local` proves from the kernel alone as well.
fn claim_nests_local(
    destination: (u32, u8),
    route: &Route,
    links: &[Link],
    nested: &[NestedRoute],
    local: (u32, u8),
) -> bool {
    destination.1 < local.1
        && overlaps(destination, local)
        && nested
            .iter()
            .any(|sibling| sibling.destination == destination && sibling.proven_by(route, links))
        && helper_tunnel_row(route, links)
}

impl FortinetNetwork {
    #[cfg(test)]
    pub(super) fn fake_recording(
        run: impl Fn(&str, &[&str]) -> io::Result<Vec<u8>> + Send + Sync + 'static,
        reads: Option<RecordedRuns>,
    ) -> Self {
        Self(Arc::new(move |program, args, cancel, deadline, mode| {
            check_deadline(deadline)?;
            let push = |reads: &Option<RecordedRuns>| {
                if let Some(reads) = reads {
                    reads.lock().unwrap().push((
                        format!("{program} {}", args.join(" ")),
                        deadline,
                        mode,
                    ));
                }
            };
            match mode {
                // A setup effect stays gated under the cancellation lock,
                // like the real runner: a fresh effect is refused once the
                // setup is cancelled — recording and running both happen
                // only after that gate passes. The fake models no wait of
                // its own; the real runner owns the wait.
                RunMode::Protected => match cancel {
                    Some(cancel) => cancel.start(|| {
                        push(&reads);
                        run(program, args)
                    }),
                    None => {
                        push(&reads);
                        run(program, args)
                    }
                },
                // An abortable read is refused at its start like the real
                // spawn gate; the fake models no wait of its own, so the
                // mid-wait abort is a real runner property, never faked.
                RunMode::Abortable => {
                    if let Some(cancel) = cancel {
                        cancel.check()?;
                    }
                    push(&reads);
                    run(program, args)
                }
            }
        }))
    }

    fn ip(&self, args: &[&str]) -> io::Result<Vec<u8>> {
        self.ip_until(args, None, None, RunMode::Protected)
    }

    fn ip_until(
        &self,
        args: &[&str],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Vec<u8>> {
        (self.0)(IP, args, cancel, deadline, mode)
    }

    fn json<T: DeserializeOwned>(&self, args: &[&str]) -> io::Result<T> {
        decode(&self.ip(args)?)
    }

    fn json_until<T: DeserializeOwned>(
        &self,
        args: &[&str],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<T> {
        decode(&self.ip_until(args, deadline, cancel, mode)?)
    }

    fn resolvectl(&self, args: &[&str], cancel: Option<&SetupCancellation>) -> io::Result<Vec<u8>> {
        self.resolvectl_until(args, cancel, None, RunMode::Protected)
    }

    fn resolvectl_until(
        &self,
        args: &[&str],
        cancel: Option<&SetupCancellation>,
        deadline: Option<Instant>,
        mode: RunMode,
    ) -> io::Result<Vec<u8>> {
        (self.0)(RESOLVECTL, args, cancel, deadline, mode)
    }

    fn links(
        &self,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Vec<Link>> {
        self.json_until(&["-j", "-d", "link", "show"], deadline, cancel, mode)
    }

    /// The sibling's link as this round sees it, under its own absolute
    /// deadline and after the FIB read that found the row: one link answers to
    /// the name or the index of the identity, and it answers to both, carries
    /// the alias of the generation it claims, and is up. An alias names no XFRM
    /// interface — any link can be given one — so the link must also answer to
    /// the XFRM interface id its receipt reserves: the same kernel confirmation
    /// the admission takes from `Network::probe_binding` before it shares an
    /// address. The link read is a separate subprocess from the row read, so a
    /// sibling that changes state between the two leaves the row exempted by an
    /// identity the later read no longer confirms, and the round answers with
    /// the refusal it already has — never with a write or a teardown of its
    /// own.
    fn shared_link_is_live(
        &self,
        shared: &SharedVip,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<bool> {
        let links = self.links(deadline, cancel, mode)?;
        let mut possible = links
            .iter()
            .filter(|link| link.ifname == shared.interface || link.ifindex == shared.ifindex);
        let Some(link) = possible.next() else {
            return Ok(false);
        };
        if possible.next().is_some() {
            // Two links answer to one identity: the row names no sibling.
            return Ok(false);
        }
        let marker = format!("vpnt:{}", shared.generation);
        let xfrm = link
            .linkinfo
            .as_ref()
            .map(LinkInfo::xfrm_id)
            .transpose()?
            .flatten();
        Ok(link.ifname == shared.interface
            && link.ifindex == shared.ifindex
            && link.ifalias.as_deref() == Some(marker.as_str())
            && link.flags.iter().any(|flag| flag == "UP")
            && xfrm == Some(shared.if_id))
    }

    fn egress(&self, remote: Ipv4Addr) -> io::Result<Egress> {
        self.egress_until(remote, None, None, RunMode::Protected)
    }

    fn egress_until(
        &self,
        remote: Ipv4Addr,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Egress> {
        #[derive(Deserialize)]
        struct SelectedRoute {
            dev: String,
            prefsrc: Ipv4Addr,
            gateway: Option<Ipv4Addr>,
        }
        let routes: Vec<SelectedRoute> = self.json_until(
            &["-4", "-j", "route", "get", &remote.to_string()],
            deadline,
            cancel,
            mode,
        )?;
        let [route] = routes.as_slice() else {
            return Err(invalid("ambiguous egress lookup"));
        };
        let links = self.links(deadline, cancel, mode)?;
        let link = links
            .iter()
            .find(|link| link.ifname == route.dev && link.flags.iter().any(|flag| flag == "UP"))
            .ok_or_else(|| invalid("egress link unavailable"))?;
        if link.ifindex == 0
            || link.ifname.starts_with("vpnt")
            || link.link_type.as_deref() == Some("ppp")
        {
            return Err(invalid("egress is a VPN link"));
        }
        Ok(Egress {
            dev: route.dev.clone(),
            prefsrc: route.prefsrc,
            gateway: route.gateway,
            ifindex: link.ifindex,
        })
    }

    /// Choose the egress and the PPP name for one attempt. Call under the lock,
    /// before the lease is registered; save the receipt right after.
    pub(super) fn plan(
        &self,
        _guard: &NetworkGuard,
        generation: &str,
        remote: Ipv4Addr,
        grant: &Grant,
    ) -> io::Result<Receipt> {
        let namespace = Namespace::current()?;
        let egress = self.egress(remote)?;
        let links = self.links(None, None, RunMode::Protected)?;
        let ordinal = (1..=MAX_ORDINAL)
            .find(|n| !links.iter().any(|link| link.ifname == format!("vpntp{n}")))
            .ok_or_else(|| invalid("no PPP interface name is available"))?;
        let receipt = Receipt {
            generation: generation.into(),
            boot: namespace.boot,
            netns: namespace.id,
            ifname: format!("vpntp{ordinal}"),
            remote,
            egress,
            approved: grant.transport_ipv4.clone(),
            ifindex: None,
            local: None,
            peer: None,
            routes: Vec::new(),
            routes_intended: 0,
            dns: None,
            dns_intended: false,
            refused_routes: 0,
            refused_dns: 0,
            confirmed: false,
            probe_marked: false,
            complete: false,
        };
        // Prove the technical peer is clear before pppd can assign it.
        if receipt.protected_transport().any(|ip| ip == PPP_PEER) {
            return Err(invalid("PPP peer conflicts with protected transport"));
        }
        let scope = grant.fortinet_local_cidr;
        if receipt
            .protected_transport()
            .chain(grant.dns_servers.iter().copied())
            .chain([PPP_PEER])
            .any(|ip| contains(&scope, ip))
        {
            return Err(scope_overlap(
                "Fortinet local scope overlaps protected addresses",
            ));
        }
        let addresses: Vec<AddressList> = self.json(&["-j", "-4", "addr", "show"])?;
        for link in addresses {
            for address in link.addr_info {
                if address.family != "inet" || address.prefixlen > 32 {
                    return Err(invalid("invalid host address inventory"));
                }
                if !contains(&scope, address.local)
                    && !address.address.is_some_and(|ip| contains(&scope, ip))
                {
                    continue;
                }
                if let Some(shared) = &grant.shared_vip
                    && shared.owns_host_address(link.ifindex, &address)
                    && self.shared_link_is_live(shared, None, None, RunMode::Protected)?
                {
                    continue;
                }
                return Err(scope_overlap(
                    "Fortinet local scope overlaps a host address",
                ));
            }
        }
        // Pre-PPP: the approved range still stands for the address the
        // session has not observed yet, so the plan protects the whole of it.
        // A helper route the admission authorized is the one exception, and it
        // applies only while that row strictly contains the whole range: no
        // address the gateway can be assigned escapes the nesting the
        // exception rests on, and the row itself is proven in this snapshot.
        self.fib_clear(&receipt, &ActiveScope::from_grant(grant)?)?;
        Ok(receipt)
    }

    /// The link of this attempt as it stands now. A link that answers to the
    /// name under another identity than the recorded one is not ours.
    fn link(&self, receipt: &Receipt) -> io::Result<Option<Link>> {
        self.link_until(receipt, None, None, RunMode::Protected)
    }

    fn link_until(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Option<Link>> {
        let mut found = None;
        for link in self.links(deadline, cancel, mode)? {
            if link.ifname == receipt.ifname {
                if found.is_some() || link.ifindex == 0 {
                    return Err(invalid("PPP link identity is ambiguous"));
                }
                found = Some(link);
            }
        }
        Ok(found)
    }

    fn address(&self, link: &Link) -> io::Result<Ipv4Addr> {
        self.address_until(link, None, None, RunMode::Protected)
    }

    fn address_until(
        &self,
        link: &Link,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Ipv4Addr> {
        let result: Vec<AddressList> = self.json_until(
            &["-j", "-4", "addr", "show", "dev", &link.ifname],
            deadline,
            cancel,
            mode,
        )?;
        let [row] = result.as_slice() else {
            return Err(invalid("ambiguous address inventory"));
        };
        if row.ifindex != link.ifindex {
            return Err(invalid("address inventory link changed"));
        }
        match row.addr_info.as_slice() {
            [addr]
                if addr.family == "inet"
                    && addr.prefixlen == 32
                    && addr.address == Some(PPP_PEER)
                    && addr.local != PPP_PEER
                    && !addr.local.is_unspecified()
                    && !addr.local.is_loopback()
                    && !addr.local.is_multicast() =>
            {
                Ok(addr.local)
            }
            _ => Err(invalid("unexpected addresses on the PPP link")),
        }
    }

    fn route_change(
        &self,
        op: &str,
        route: &CidrV4,
        name: &str,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<()> {
        (self.0)(
            IP,
            &[
                "-4",
                "route",
                op,
                &cidr_text(route),
                "dev",
                name,
                "table",
                "main",
                "proto",
                PROTOCOL,
                "scope",
                "link",
            ],
            cancel,
            None,
            RunMode::Protected,
        )?;
        Ok(())
    }

    fn routes(&self) -> io::Result<Vec<Route>> {
        self.routes_until(None, None, RunMode::Protected)
    }

    /// The one byte-level read of the FIB dump; every projection reuses the
    /// same bytes instead of issuing a second kernel call.
    fn routes_bytes_until(
        &self,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Vec<u8>> {
        self.ip_until(
            &["-4", "-j", "-d", "route", "show", "table", "all"],
            deadline,
            cancel,
            mode,
        )
    }

    fn routes_until(
        &self,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Vec<Route>> {
        decode(&self.routes_bytes_until(deadline, cancel, mode)?)
    }

    /// Prove each route on the identified PPP link against the saved intent.
    /// Kernel address entries are identified independently of the policy CIDRs.
    fn applied(receipt: &Receipt, routes: &[Route]) -> io::Result<Applied> {
        let mut applied = Applied::default();
        for existing in routes
            .iter()
            .filter(|r| r.dev.as_deref() == Some(&receipt.ifname))
        {
            let dst = prefix(&existing.dst)?;
            if existing.is_ppp_kernel_route(receipt, dst) {
                if dst == PPP_PEER_PREFIX && std::mem::replace(&mut applied.technical_peer, true) {
                    return Err(invalid("ambiguous PPP peer route"));
                }
                applied.local_route |= receipt.local == Some(Ipv4Addr::from(dst.0));
                continue;
            }
            let route = receipt.routes[..receipt.routes_intended]
                .iter()
                .find(|r| route_key(r) == dst)
                .filter(|r| !applied.routes.contains(*r))
                .filter(|_| {
                    existing.main_table()
                        && existing.kind.as_deref() == Some("unicast")
                        && existing.protocol.as_deref() == Some(PROTOCOL)
                        && existing.scope.as_deref() == Some("link")
                        && existing.direct()
                        && existing.prefsrc.is_none()
                })
                .ok_or_else(|| invalid("unexpected IPv4 route on the PPP link"))?;
            applied.routes.push(*route);
        }
        Ok(applied)
    }

    /// The setup path's read of the protected scope, with the FIB bytes it
    /// validated: [`FortinetNetwork::snapshot_helper_rows`] names the sibling
    /// rows of those bytes for the install's own comparison, so only that path
    /// pays for the link identity this read does not need.
    fn fib_clear(
        &self,
        receipt: &Receipt,
        scope: &ActiveScope,
    ) -> io::Result<(PolicyInventory, Vec<u8>)> {
        self.fib_clear_until(
            receipt,
            scope,
            SiblingAuthority::Retained,
            None,
            None,
            RunMode::Protected,
        )
    }

    /// The destinations the given FIB bytes hold as helper tunnel rows. The rows
    /// are read from the bytes the setup path already validated, so the snapshot
    /// is the one the caller is acting on; the link identity — the only thing the
    /// dump cannot answer — is read once, here, under the caller's writer lock,
    /// and only when the table names a tun a helper claim could own. A row whose
    /// shape or link the proof rejects is absent from the result, so an exception
    /// that has to point at a live row finds nothing.
    fn snapshot_helper_rows(&self, dump: &[u8]) -> io::Result<Vec<NestedRoute>> {
        let routes: Vec<Route> = decode(dump)?;
        if !routes.iter().any(|row| {
            row.dev
                .as_deref()
                .is_some_and(|dev| TunName::parse(dev).is_ok())
        }) {
            return Ok(Vec::new());
        }
        let links = self.links(None, None, RunMode::Protected)?;
        Ok(helper_rows(&routes, &links))
    }

    /// Prove the protected scope unchanged and return the inventory with the
    /// same FIB bytes so the caller can build
    /// the marked route proof from one read: the Fortinet parser and the
    /// shared projection decode the same admitted bytes.
    fn fib_clear_until(
        &self,
        receipt: &Receipt,
        scope: &ActiveScope,
        sibling: SiblingAuthority<'_>,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<(PolicyInventory, Vec<u8>)> {
        let local_scope = scope.local_cidr;
        let mut policy_scope = Vec::with_capacity(scope.route_cidrs.len() + 3);
        policy_scope.extend_from_slice(&scope.route_cidrs);
        policy_scope.extend(
            receipt
                .protected_transport()
                .map(|ip| (ip.into(), 32))
                .chain([PPP_PEER_PREFIX, route_key(&local_scope)]),
        );
        let inventory = check_ipv4_rules(
            |args| self.ip_until(args, deadline, cancel, mode),
            &policy_scope,
        )?;
        let bytes = self.routes_bytes_until(deadline, cancel, mode)?;
        let routes: Vec<Route> = decode(&bytes)?;
        let shared = match sibling.identity(scope) {
            Some(shared) if routes.iter().any(|route| shared.owns_local_route(route)) => self
                .shared_link_is_live(shared, deadline, cancel, mode)?
                .then_some(shared),
            _ => None,
        };
        // Planning has no PPP link. Once identified, the technical peer
        // and all intended routes must be present in this same snapshot.
        let applied = Self::applied(receipt, &routes)?;
        if receipt.ifindex.is_some() && !applied.technical_peer {
            return Err(invalid("missing PPP peer route"));
        }
        if applied.routes.len() != receipt.routes_intended {
            return Err(invalid("network configuration confirmation failed"));
        }
        let mut default_count = 0;
        let mut has_egress_device = false;
        let mut has_egress_default = false;
        let mut others = Vec::new();
        let mut helper_links: Option<Vec<Link>> = None;
        for existing in routes
            .iter()
            .filter(|r| r.dev.as_deref() != Some(&receipt.ifname))
        {
            if shared.is_some_and(|shared| shared.owns_local_route(existing)) {
                continue;
            }
            if matches!(existing.dst.as_str(), "default" | "0.0.0.0/0") {
                if !existing.is_simple_default() {
                    return Err(invalid("nonstandard default route"));
                }
                if existing
                    .gateway
                    .into_iter()
                    .chain(existing.prefsrc)
                    .any(|ip| {
                        ip == PPP_PEER || receipt.routes.iter().any(|route| contains(route, ip))
                    })
                {
                    return Err(invalid("VPN scope conflicts with protected transport"));
                }
                // The default route's next hop and source are host addresses
                // too: the approved range must not hand one to the PPP peer.
                if existing
                    .named_addresses()?
                    .into_iter()
                    .any(|ip| contains(&local_scope, ip))
                {
                    return Err(scope_overlap(
                        "Fortinet local scope overlaps the default route",
                    ));
                }
                default_count += 1;
                let same_device = existing.dev.as_deref() == Some(&receipt.egress.dev);
                has_egress_device |= same_device;
                has_egress_default |= same_device
                    && existing.gateway == receipt.egress.gateway
                    && existing
                        .prefsrc
                        .is_none_or(|src| src == receipt.egress.prefsrc);
                continue;
            }
            // A route pointing at an unresolved next-hop object names no
            // address in the inventory: an empty list, or one expanded only
            // for some other field, proves nothing about the hop. Refuse the
            // reference rather than widen the kernel probe.
            if existing.nhid.is_some() {
                return Err(invalid("Fortinet next-hop inventory is indeterminate"));
            }
            // So are the next hops and sources of every other route.
            if existing
                .named_addresses()?
                .into_iter()
                .any(|ip| contains(&local_scope, ip))
            {
                return Err(scope_overlap("Fortinet local scope overlaps a host route"));
            }
            let dst = fib_destination(&existing.dst)?;
            if overlaps(PPP_PEER_PREFIX, dst) {
                return Err(invalid("PPP peer conflicts with an existing route"));
            }
            if overlaps(route_key(&local_scope), dst) {
                // Planning uses a corroborated claim. Once PPP has been
                // identified, its own /32 must be in the same snapshot. Both
                // phases check the helper row against the live link inventory.
                let proven = |links: &[Link]| {
                    (applied.local_route && helper_nests_local(dst, receipt.local, existing, links))
                        || (receipt.ifindex.is_none()
                            && claim_nests_local(
                                dst,
                                existing,
                                links,
                                &scope.nested,
                                route_key(&local_scope),
                            ))
                };
                let proven = match &helper_links {
                    Some(links) => proven(links),
                    None => {
                        let links = self.links(deadline, cancel, mode)?;
                        let proven = proven(&links);
                        helper_links = Some(links);
                        proven
                    }
                };
                if !proven {
                    return Err(scope_overlap("Fortinet local scope overlaps a host route"));
                }
            }
            // Broader routes coexist by longest prefix; the same destination
            // cannot be shared, and narrower ones are checked by their shape.
            if receipt.routes.iter().any(|route| route_key(route) == dst) {
                return Err(collision(dst.1, existing.dev.as_deref()));
            }
            if existing.main_table() {
                check_shadow(
                    receipt.routes.iter().map(route_key),
                    dst,
                    existing.dev.as_deref(),
                    existing.connected_network(),
                )?;
            }
            if (existing.main_table() || existing.table.as_deref() == Some("local"))
                && takes_dns_server(receipt, dst)
            {
                return Err(refusal_error(
                    RouteRefusal::DnsShadowed,
                    format!(
                        "VPN DNS server is shadowed by a more specific route /{} {}",
                        dst.1,
                        holder(existing.dev.as_deref())
                    ),
                ));
            }
            if existing.main_table() || existing.table.as_deref() == Some("local") {
                others.push(dst);
            }
        }
        if default_count == 0 {
            return Err(invalid("missing default route"));
        }
        if !has_egress_device || default_count > 1 && !has_egress_default {
            return Err(invalid("default routes do not match the proved egress"));
        }
        probe_addresses(receipt.routes.iter().map(route_key), &others)?;
        Ok((inventory, bytes))
    }

    fn dns_state(&self, name: &str) -> io::Result<Dns> {
        self.dns_state_until(name, None, None, RunMode::Protected)
    }

    fn dns_state_until(
        &self,
        name: &str,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Dns> {
        fn words(output: &[u8]) -> io::Result<Vec<String>> {
            let text =
                std::str::from_utf8(output).map_err(|_| invalid("invalid resolver output"))?;
            // `Link 7 (name): value value`
            Ok(text
                .lines()
                .filter_map(|line| line.split_once(':'))
                .flat_map(|(_, rest)| rest.split_ascii_whitespace().map(str::to_owned))
                .collect())
        }
        let servers = words(&self.resolvectl_until(&["dns", name], cancel, deadline, mode)?)?
            .iter()
            .map(|word| word.parse().map_err(|_| invalid("unreadable DNS server")))
            .collect::<io::Result<Vec<Ipv4Addr>>>()?;
        let domains = words(&self.resolvectl_until(&["domain", name], cancel, deadline, mode)?)?
            .into_iter()
            .map(|word| word.strip_prefix('~').map_or(word.clone(), str::to_owned))
            .collect();
        Ok(Dns { servers, domains })
    }

    fn dns_default_route_disabled(
        &self,
        name: &str,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<bool> {
        self.dns_default_route_disabled_until(name, cancel, None, RunMode::Protected)
    }

    fn dns_default_route_disabled_until(
        &self,
        name: &str,
        cancel: Option<&SetupCancellation>,
        deadline: Option<Instant>,
        mode: RunMode,
    ) -> io::Result<bool> {
        let output = self.resolvectl_until(&["default-route", name], cancel, deadline, mode)?;
        let text = std::str::from_utf8(&output).map_err(|_| invalid("invalid resolver output"))?;
        Ok(text
            .split_once(':')
            .is_some_and(|(_, value)| value.trim() == "no"))
    }

    /// Read-only proof that the configured session is in place: the PPP link
    /// exists under the recorded name and identity, is up and holds the exact
    /// address. Plain errors, as in the original block. Returns the current
    /// link so the caller can prove the resolver state on its name.
    fn prove_configured(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Link> {
        let current = self
            .link_until(receipt, deadline, cancel, mode)?
            .filter(|current| {
                receipt.ifindex == Some(current.ifindex)
                    && current.link_type.as_deref() == Some("ppp")
                    && current.flags.iter().any(|flag| flag == "UP")
            })
            .ok_or_else(|| invalid("PPP link changed during configuration"))?;
        let local = receipt
            .local
            .ok_or_else(|| invalid("missing PPP address"))?;
        if self.address_until(&current, deadline, cancel, mode)? != local {
            return Err(invalid("network configuration confirmation failed"));
        }
        Ok(current)
    }

    /// Read-only proof that the original egress is unchanged.
    fn prove_egress(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<()> {
        if self.egress_until(receipt.remote, deadline, cancel, mode)? != receipt.egress {
            return Err(invalid("network configuration confirmation failed"));
        }
        Ok(())
    }

    /// Read-only proof that the authorized DNS is in place on the link and that
    /// the effective default route is disabled.
    fn prove_dns(
        &self,
        name: &str,
        dns: &Dns,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<()> {
        if self.dns_state_until(name, deadline, cancel, mode)? != *dns
            || !self.dns_default_route_disabled_until(name, cancel, deadline, mode)?
        {
            return Err(invalid("DNS confirmation failed"));
        }
        Ok(())
    }

    /// Read-only proof that the protected scope still proves the session: the
    /// route inventory, the approved local scope, the technical peer and the
    /// applied routes. Returns the inventory and the bytes used to prove it;
    /// the caller keeps the comparison with
    /// the setup inventory and any rollback decision.
    fn prove_inventory(
        &self,
        receipt: &Receipt,
        scope: &ActiveScope,
        sibling: SiblingAuthority<'_>,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<(PolicyInventory, Vec<u8>)> {
        self.fib_clear_until(receipt, scope, sibling, deadline, cancel, mode)
    }

    /// Read-only active proof for one proof round: the confirmed session
    /// is in place. The receipt and the scope are retained in memory only —
    /// never re-read from the disk — and everything is re-checked against
    /// the live kernel under one absolute deadline, with optional setup
    /// cancellation. Never writes; a future revalidation must not call the
    /// setup path.
    ///
    /// The gate: the receipt must be confirmed, not torn down and carry the
    /// full intended route count — the identity (generation, namespace and
    /// boot id) is proven before the first query, the link is re-proven
    /// under its recorded name and index with the exact alias of the
    /// generation when the marker was saved (the v1 unmarked path stays
    /// acceptable), then the inventory, the plan and the zero-class egress
    /// are proven in one order, the marked selection is executed by the
    /// shared runner and the authorized DNS (the recorded receipt DNS) is
    /// proven afterwards. Without recorded DNS (the policy with no DNS) the
    /// DNS leg is skipped; recorded DNS intent without recorded DNS is
    /// refused.
    ///
    /// A session admitted beside a sibling's address brings that sibling's
    /// identity for this round through [`SiblingAuthority::Live`], read by the
    /// caller from the live READY claim and receipt before the first query here:
    /// the row is then exempt only while the kernel still shows that identity's
    /// row on its live, marked and unambiguous link. `SiblingAuthority::Retained`
    /// keeps the identity the admission proved, which is what the setup and its
    /// confirmation use because they hold the writer lock and cannot re-read it.
    /// A round that brings no live identity for a shared address refuses, so the
    /// window between the sibling's first address write and its READY
    /// publication, and the same window on its way out, reads as one round that
    /// did not converge — never as a proven round, and never as a teardown of
    /// this session on its own.
    pub(super) fn prove_active_scope(
        &self,
        receipt: &Receipt,
        scope: &ActiveScope,
        sibling: SiblingAuthority<'_>,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<()> {
        check_deadline(deadline)?;
        if !valid_generation(&receipt.generation) {
            return Err(invalid(
                "receipt identity does not match generation and namespace",
            ));
        }
        let namespace = Namespace::current()?;
        if receipt.netns != namespace.id || receipt.boot != namespace.boot {
            return Err(invalid(
                "receipt identity does not match generation and namespace",
            ));
        }
        let link = self.probe_link(receipt, deadline, cancel, RunMode::Abortable)?;
        if receipt.probe_marked && link.ifalias.as_deref() != Some(&receipt.marker()) {
            return Err(invalid("PPP probe ownership is unproven"));
        }
        // The FIB admission is the only read the marked proof reuses: the
        // inventory and the same dump come
        // from it, and the plan is validated against the budget before any
        // selection query — tunnel or egress, marked or zero class.
        let (inventory, dump) = self.prove_inventory(
            receipt,
            scope,
            sibling,
            deadline,
            cancel,
            RunMode::Abortable,
        )?;
        let requested: Vec<(u32, u8)> = receipt.routes.iter().map(route_key).collect();
        let proof = MarkedRouteProof::from_dump(&dump, &requested, &inventory, receipt.remote)?;
        // The zero-class egress proof is the one unmarked read; the shared
        // runner covers the marked selection and skips that class of egress.
        self.prove_egress(receipt, deadline, cancel, RunMode::Abortable)?;
        proof.run(
            &receipt.ifname,
            &receipt.egress.dev,
            receipt.egress.prefsrc,
            receipt.egress.gateway,
            |args| self.ip_until(args, deadline, cancel, RunMode::Abortable),
        )?;
        if receipt.dns_intended {
            let dns = receipt
                .dns
                .as_ref()
                .ok_or_else(|| invalid("receipt DNS intent is unproven"))?;
            self.prove_dns(&receipt.ifname, dns, deadline, cancel, RunMode::Abortable)?;
        }
        Ok(())
    }

    /// Apply what policy accepts of what the instance delivered. The receipt is
    /// saved before every write, so cleanup undoes at most what was attempted.
    pub(super) fn apply(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        receipt: &mut Receipt,
        delivered: &Delivered,
        scope: &Scope<'_>,
        cancel: &SetupCancellation,
    ) -> io::Result<()> {
        cancel.check()?;
        let namespace = Namespace::current()?;
        receipt.validate(directory, &namespace)?;
        if delivered.fatal().is_some() || !delivered.ready() {
            return Err(invalid("the instance did not deliver a complete network"));
        }
        if delivered.interface.as_deref() != Some(receipt.ifname.as_str()) {
            return Err(invalid("the instance announced another interface"));
        }
        if self.egress(receipt.remote)? != receipt.egress {
            return Err(invalid("egress changed between start and establishment"));
        }
        let link = self
            .link(receipt)?
            .filter(|link| {
                link.link_type.as_deref() == Some("ppp")
                    && link.ifindex != receipt.egress.ifindex
                    && link.flags.iter().any(|flag| flag == "UP")
            })
            .ok_or_else(|| invalid("PPP link is not up or is not a PPP link"))?;
        let local = self.address(&link)?;
        let local_scope = scope.grant.fortinet_local_cidr;
        if !contains(&local_scope, local) {
            return Err(invalid(
                "PPP local address is outside the approved Fortinet scope",
            ));
        }
        receipt.ifindex = Some(link.ifindex);
        receipt.local = Some(local);
        receipt.peer = Some(PPP_PEER);

        // Routes: only what policy accepts; the rest is refused and counted.
        let mut accepted: Vec<CidrV4> = Vec::new();
        let mut refused = 0;
        for &(network, prefix) in &delivered.routes {
            match CidrV4::new(network, prefix) {
                Ok(route) if scope.entry.route_allowed(route) => {
                    if !accepted.contains(&route) {
                        accepted.push(route);
                    }
                }
                _ => refused += 1,
            }
        }
        if scope
            .grant
            .shared_vip
            .as_ref()
            .is_some_and(|shared| accepted.iter().any(|route| contains(route, shared.address)))
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if receipt
            .protected_transport()
            .any(|ip| accepted.iter().any(|route| contains(route, ip)))
        {
            return Err(invalid("VPN scope conflicts with protected transport"));
        }
        receipt.routes = accepted.clone();
        receipt.refused_routes = refused;

        // Fixed servers take precedence. Either source must be reachable via
        // an accepted route. Domains always come from policy.
        let domains = scope.grant.dns_domains.clone();
        let servers: Vec<Ipv4Addr> = if !scope.grant.dns_servers.is_empty() {
            let servers: Vec<_> = scope
                .grant
                .dns_servers
                .iter()
                .copied()
                .filter(|&server| {
                    server != local && accepted.iter().any(|route| contains(route, server))
                })
                .collect();
            receipt.refused_dns = scope.grant.dns_servers.len() - servers.len();
            servers
        } else if delivered.dns_invalid {
            receipt.refused_dns = delivered.dns_servers.len().max(1);
            Vec::new()
        } else {
            let (allowed, denied): (Vec<_>, Vec<_>) =
                delivered.dns_servers.iter().partition(|&&server| {
                    server != local && scope.entry.gateway_dns_allowed(server, &accepted)
                });
            receipt.refused_dns = denied.len();
            allowed.into_iter().copied().collect()
        };
        let unreachable = !domains.is_empty() && servers.is_empty();
        let dns = (!domains.is_empty()).then_some(Dns { servers, domains });
        receipt.dns = dns.clone();
        // Before any write, the existing routes are checked against the
        // accepted routes and against the path to each server to be
        // published. The address is proven on the link above, so the proof
        // protects the session's /32, not the whole approved range.
        let active_scope = ActiveScope::from_proven(receipt, scope.grant)?;
        let (inventory, dump) = self.fib_clear(receipt, &active_scope)?;
        if unreachable {
            return Err(invalid("no reachable DNS server for policy domains"));
        }
        receipt.save(directory, guard)?;

        // Established siblings are rechecked against the exact accepted
        // scope before the first protected write: a claim published during
        // the window between the admission checks and this lock acquisition
        // is refused here, before any route, address or resolver change. The
        // claims are the refreshed ones the caller read under this lock, and
        // the nesting exception is granted only on the strength of the FIB
        // bytes this read validated plus the link identity read in this same
        // locked phase — see [`Grant::conflicts_with_sibling_in_snapshot`] — so a sibling row that is gone, on a replaced link, or equal to a
        // route the gateway delivered stays a refusal even when the admission
        // authorized that destination. Every accepted route was already held to
        // the policy ceiling by `Entry::route_allowed` above, and egress
        // capture, DNS shadowing and DNS collision are compared here with no
        // exception at all: what the pair of nested prefixes may be trusted on
        // is the kernel's own longest-prefix rule over a helper row that this
        // snapshot proves, and nothing wider.
        let effect = receipt.published_scope(scope.grant)?;
        let helper_rows = self.snapshot_helper_rows(&dump)?;
        if scope.siblings.iter().any(|sibling| {
            scope
                .grant
                .conflicts_with_sibling_in_snapshot(&effect, sibling, &helper_rows)
        }) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }

        for (index, route) in accepted.iter().enumerate() {
            receipt.routes_intended = index + 1;
            receipt.save(directory, guard)?;
            self.route_change("add", route, &link.ifname, Some(cancel))?;
        }
        if dns.is_some() {
            // Prove the installed FIB entries before publishing resolver state.
            self.fib_clear(receipt, &active_scope)?;
        }
        if let Err(error) =
            verify_tunnel_routes(|args| self.ip(args), &receipt.routes, &link.ifname)
        {
            return Err(rollback_error(error, self.clean(guard, directory, receipt)));
        }
        if let Some(dns) = &dns {
            receipt.dns_intended = true;
            receipt.save(directory, guard)?;
            self.resolvectl(&["revert", &link.ifname], Some(cancel))?;
            // Publish routing restrictions before the link gains any servers.
            self.resolvectl(&["default-route", &link.ifname, "false"], Some(cancel))?;
            let mut args = vec!["domain", link.ifname.as_str()];
            let domains: Vec<String> = dns.domains.iter().map(|d| format!("~{d}")).collect();
            args.extend(domains.iter().map(String::as_str));
            self.resolvectl(&args, Some(cancel))?;
            // Before publishing any servers, prove the routing restriction took
            // effect: the resolver must affirmatively report the default route
            // as disabled. An affirmative, ambiguous, invalid or unreadable
            // answer stops here, keeping the intent receipt for the rollback.
            if !self.dns_default_route_disabled(&link.ifname, Some(cancel))? {
                return Err(invalid("DNS default route is not disabled"));
            }
            let mut args = vec!["dns", link.ifname.as_str()];
            let servers: Vec<String> = dns.servers.iter().map(ToString::to_string).collect();
            args.extend(servers.iter().map(String::as_str));
            self.resolvectl(&args, Some(cancel))?;
        }

        let current = self.prove_configured(receipt, None, None, RunMode::Protected)?;
        if let Err(error) = self.prove_egress(receipt, None, None, RunMode::Protected) {
            return Err(rollback_error(error, self.clean(guard, directory, receipt)));
        }
        if let Some(dns) = &dns {
            self.prove_dns(&current.ifname, dns, None, None, RunMode::Protected)?;
        }
        let confirmation = self
            .prove_inventory(
                receipt,
                &active_scope,
                SiblingAuthority::Retained,
                None,
                None,
                RunMode::Protected,
            )
            .and_then(|(current_inventory, _)| inventory.require_unchanged(&current_inventory));
        if let Err(error) = confirmation {
            return Err(rollback_error(error, self.clean(guard, directory, receipt)));
        }
        receipt.confirmed = true;
        receipt.save(directory, guard)
    }

    fn probe_link(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
        mode: RunMode,
    ) -> io::Result<Link> {
        if !receipt.confirmed || receipt.complete || receipt.routes_intended != receipt.routes.len()
        {
            return Err(invalid("PPP probe scope is unconfirmed"));
        }
        let link = self
            .link_until(receipt, deadline, cancel, mode)?
            .filter(|link| {
                receipt.ifindex == Some(link.ifindex)
                    && link.link_type.as_deref() == Some("ppp")
                    && link.flags.iter().any(|flag| flag == "UP")
            })
            .ok_or_else(|| invalid("PPP probe link is unproven"))?;
        if Some(self.address_until(&link, deadline, cancel, mode)?) != receipt.local {
            return Err(invalid("PPP probe address is unproven"));
        }
        Ok(link)
    }

    pub(super) fn mark_probe_link(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        receipt: &mut Receipt,
        cancel: &SetupCancellation,
    ) -> io::Result<()> {
        let link = self.probe_link(receipt, None, None, RunMode::Protected)?;
        if link.ifalias.is_some() {
            return Err(invalid("PPP probe link is already marked"));
        }
        receipt.probe_marked = true;
        receipt.save(directory, guard)?;
        (self.0)(
            IP,
            &[
                "link",
                "set",
                "dev",
                &link.ifname,
                "alias",
                &receipt.marker(),
            ],
            Some(cancel),
            None,
            RunMode::Protected,
        )?;
        self.probe_binding(guard, receipt, None).map(|_| ())
    }

    /// The initial confirmation for a freshly applied session: the same
    /// bounded phase the IPsec establishment uses — one fresh stamp per
    /// attempt, a bounded drain observed quiet before and after the read-only
    /// round, no event, loss, cap or interruption crossing a round, the one
    /// establishment deadline and the aggregate attempt limit. The round
    /// revalidates the confirmed session against the ephemeral scope the
    /// proven session projects and the receipt's recorded DNS; the rollback is left to the
    /// current teardown, which keeps the receipt and removes exactly what the
    /// attempt applied.
    pub(super) fn confirm_setup<Q: ConfirmationQueue>(
        &self,
        receipt: &Receipt,
        grant: &Grant,
        queue: &mut Q,
        cancel: &SetupCancellation,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut round = || -> io::Result<()> {
            let scope = ActiveScope::from_proven(receipt, grant)?;
            self.prove_active_scope(
                receipt,
                &scope,
                SiblingAuthority::Retained,
                deadline,
                Some(cancel),
            )
        };
        let rollback = |error| error;
        bounded_confirmation(
            queue,
            &mut round,
            cancel,
            deadline,
            MAX_CONFIRMATION_ATTEMPTS,
            io::ErrorKind::TimedOut,
            rollback,
        )
    }

    pub(super) fn probe_binding(
        &self,
        _guard: &NetworkGuard,
        receipt: &Receipt,
        deadline: Option<Instant>,
    ) -> io::Result<ProbeBinding> {
        let link = self.probe_link(receipt, deadline, None, RunMode::Protected)?;
        if !receipt.probe_marked || link.ifalias.as_deref() != Some(&receipt.marker()) {
            return Err(invalid("PPP probe ownership is unproven"));
        }
        let generation = Generation::parse(receipt.generation.clone())
            .ok_or_else(|| invalid("invalid probe generation"))?;
        let local = receipt
            .local
            .ok_or_else(|| invalid("missing probe address"))?;
        ProbeBinding::new(generation, link.ifindex, local, receipt.routes.clone())
            .ok_or_else(|| invalid("invalid PPP probe scope"))
    }

    fn cleanup_link(&self, receipt: &Receipt, ifindex: u32) -> io::Result<Option<Link>> {
        let marker = receipt.marker();
        let mut owned = None;
        for link in self.links(None, None, RunMode::Protected)? {
            let recorded = link.ifname == receipt.ifname && link.ifindex == ifindex;
            let marked = link.ifalias.as_deref() == Some(marker.as_str());
            if receipt.probe_marked && recorded != marked {
                return Err(invalid("PPP cleanup ownership is unproven"));
            }
            if recorded && owned.replace(link).is_some() {
                return Err(invalid("PPP cleanup link identity is ambiguous"));
            }
        }
        Ok(owned)
    }

    /// Remove what the receipt says was attempted, then prove it is gone. A
    /// link that disappeared took its routes and DNS with it; a link that now
    /// answers to the name with another identity is not touched.
    pub(super) fn clean(
        &self,
        _guard: &NetworkGuard,
        directory: &Path,
        receipt: &Receipt,
    ) -> io::Result<()> {
        receipt.validate(directory, &Namespace::current()?)?;
        let Some(ifindex) = receipt.ifindex else {
            return Ok(());
        };
        if let Some(link) = self.cleanup_link(receipt, ifindex)? {
            let present = Self::applied(receipt, &self.routes()?)?;
            for route in receipt.routes[..receipt.routes_intended]
                .iter()
                .rev()
                .filter(|route| present.routes.contains(route))
            {
                self.route_change("del", route, &link.ifname, None)?;
            }
            if receipt.dns_intended {
                self.resolvectl(&["revert", &link.ifname], None)?;
            }
        }
        // Prove it: nothing of ours is left under the recorded identity.
        if let Some(link) = self.cleanup_link(receipt, ifindex)? {
            if !Self::applied(receipt, &self.routes()?)?.routes.is_empty() {
                return Err(invalid("a route remains on the PPP link"));
            }
            if receipt.dns_intended {
                let state = self.dns_state(&link.ifname)?;
                if !state.servers.is_empty() || !state.domains.is_empty() {
                    return Err(invalid("DNS remains on the PPP link"));
                }
            }
        }
        Ok(())
    }
}

fn drain(pipe: &mut impl Read, captured: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0; 8192];
    // Bound each drain to keep the absolute command deadline effective.
    for _ in 0..16 {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) if captured.len() + n <= MAX_OUTPUT => captured.extend_from_slice(&buffer[..n]),
            Ok(_) => return Err(invalid("network command output limit")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Fixed program, clean environment, absolute deadline, bounded output.
fn run_command(
    program: &str,
    args: &[&str],
    cancel: Option<&SetupCancellation>,
    deadline: Option<Instant>,
    mode: RunMode,
) -> io::Result<Vec<u8>> {
    let ordinary_deadline = Instant::now() + COMMAND_DEADLINE;
    let deadline = deadline.map_or(ordinary_deadline, |deadline| {
        deadline.min(ordinary_deadline)
    });
    check_deadline(Some(deadline))?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The effect begins under the cancellation lock: once cancelled, nothing starts.
    let mut child = match cancel {
        Some(cancel) => cancel.start(|| command.spawn()),
        None => command.spawn(),
    }?;
    let cancellation_flag = cancel.map(|cancel| cancel.flag());
    let result = (|| {
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            // SAFETY: each descriptor is a live, exclusively owned pipe.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        loop {
            if mode == RunMode::Abortable
                && cancellation_flag
                    .as_ref()
                    .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "client canceled setup",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            drain(&mut stdout, &mut output)?;
            drain(&mut stderr, &mut diagnostics)?;
            if let Some(status) = child.try_wait()? {
                drain(&mut stdout, &mut output)?;
                drain(&mut stderr, &mut diagnostics)?;
                if !status.success() {
                    return Err(io::Error::other(format!("{program} exited with {status}")));
                }
                check_deadline(Some(deadline))?;
                return Ok(output);
            }
            thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5)),
            );
        }
    })();
    if result.is_err() {
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
    result
}

/// A fake kernel and resolver for this module's tests and for the launcher's.
#[cfg(test)]
pub(super) mod fixture {
    use super::*;
    use crate::netlease::NetworkLock;
    use serde_json::json;
    use std::{
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    pub(in crate::tunneld) struct Kernel {
        pub ops: Vec<String>,
        /// The PPP link exists (the instance's pppd made it).
        pub ppp: bool,
        pub up: bool,
        pub link_type: &'static str,
        pub ifindex: u32,
        pub ifalias: Option<String>,
        /// Foreign link rows the inventory answers besides the fixture's own.
        pub links: Vec<serde_json::Value>,
        pub peer: Option<&'static str>,
        pub peer_route: Option<&'static str>,
        pub local_route: bool,
        pub routes: Vec<String>,
        pub host_address: &'static str,
        /// Extra address rows the host inventory answers besides the fixture's
        /// own egress: a sibling's local /32 as `ip -4 addr show` lists it.
        pub host_addresses: Vec<serde_json::Value>,
        pub foreign: Vec<serde_json::Value>,
        pub wrong_tunnel_path: bool,
        pub default_override: Option<Vec<serde_json::Value>>,
        pub rules: Vec<serde_json::Value>,
        pub foreign_on_add: Option<serde_json::Value>,
        pub rule_on_add: Option<serde_json::Value>,
        pub foreign_after_dns: Option<serde_json::Value>,
        pub dns: Vec<String>,
        pub domains: Vec<String>,
        pub dns_default_route: bool,
        pub ignore_dns_default_route: bool,
        pub default_route_read_fails: bool,
        /// Overrides the resolver's `default-route` read with this text.
        pub default_route_output: Option<String>,
        /// Overrides the gateway reported by the egress lookup.
        pub egress_gateway: Option<String>,
        pub egress_dev: &'static str,
        pub egress_index: u32,
        pub refuse_delete: bool,
        pub ignore_revert: bool,
        /// Answer the marked tunnel query with the egress device.
        pub wrong_marked_tunnel_path: bool,
        /// Answer the marked egress query with this device.
        pub wrong_marked_egress_dev: Option<String>,
        /// Fail the n-th (1-based) route add.
        pub fail_add: Option<usize>,
        pub adds: usize,
        pub resolver_fails: bool,
    }

    impl Default for Kernel {
        fn default() -> Self {
            Self {
                ops: Vec::new(),
                ppp: false,
                up: true,
                link_type: "ppp",
                ifindex: 9,
                ifalias: None,
                links: Vec::new(),
                peer: Some(PEER),
                peer_route: Some(PEER),
                local_route: true,
                routes: Vec::new(),
                host_address: "192.0.2.2",
                host_addresses: Vec::new(),
                foreign: Vec::new(),
                wrong_tunnel_path: false,
                default_override: None,
                rules: vec![
                    json!({"priority": 0, "src": "all", "table": "local"}),
                    json!({"priority": 32766, "src": "all", "table": "main"}),
                    json!({"priority": 32767, "src": "all", "table": "default"}),
                ],
                foreign_on_add: None,
                rule_on_add: None,
                foreign_after_dns: None,
                dns: Vec::new(),
                domains: Vec::new(),
                dns_default_route: true,
                ignore_dns_default_route: false,
                default_route_read_fails: false,
                default_route_output: None,
                egress_gateway: None,
                egress_dev: "eth-fixture",
                egress_index: 2,
                refuse_delete: false,
                ignore_revert: false,
                wrong_marked_tunnel_path: false,
                wrong_marked_egress_dev: None,
                fail_add: None,
                adds: 0,
                resolver_fails: false,
            }
        }
    }

    pub(in crate::tunneld) const LOCAL: &str = "10.99.0.2";
    pub(in crate::tunneld) const PEER: &str = "169.254.2.1";
    pub(in crate::tunneld) const NAME: &str = "vpntp1";

    /// A kernel whose every command is checked against the writer lock when a
    /// runtime directory is given. Commands that actually ran stay in the
    /// kernel's ops.
    pub(in crate::tunneld) fn network(
        kernel: Arc<Mutex<Kernel>>,
        runtime: Option<PathBuf>,
    ) -> FortinetNetwork {
        network_with(kernel, runtime, None)
    }

    /// The same kernel with a recorder of read attempts (command, deadline,
    /// mode) for the local tests that need to see the deadline and the mode
    /// on each read.
    pub(in crate::tunneld) fn network_recording(
        kernel: Arc<Mutex<Kernel>>,
        runtime: Option<PathBuf>,
        reads: RecordedRuns,
    ) -> FortinetNetwork {
        network_with(kernel, runtime, Some(reads))
    }

    /// The fixture's FIB dump, as the kernel lists it: the default route,
    /// every foreign row and, once the PPP link is up, the peer, local and
    /// tunnel routes.
    fn dump_rows(k: &Kernel) -> Vec<serde_json::Value> {
        let mut routes = k.default_override.clone().unwrap_or_else(|| {
            vec![json!({
                "dst": "default", "dev": k.egress_dev, "type": "unicast",
                "table": "main", "protocol": "dhcp", "scope": "global",
                "gateway": "192.0.2.1", "metric": 100, "flags": []
            })]
        });
        routes.extend(k.foreign.iter().cloned());
        if k.ppp {
            if let Some(peer_route) = k.peer_route {
                routes.push(json!({
                    "dst": peer_route, "dev": NAME, "type": "unicast", "table": "main",
                    "protocol": "kernel", "scope": "link", "prefsrc": LOCAL, "flags": []
                }));
            }
            if k.local_route {
                routes.push(json!({
                    "dst": LOCAL, "dev": NAME, "type": "local", "table": "local",
                    "protocol": "kernel", "scope": "host", "prefsrc": LOCAL, "flags": []
                }));
            }
            routes.extend(k.routes.iter().map(|dst| {
                json!({
                    "dst": dst, "dev": NAME, "type": "unicast", "table": "main",
                    "protocol": "boot", "scope": "link", "flags": []
                })
            }));
        }
        routes
    }

    pub(in crate::tunneld) fn kernel_mock(
        kernel: &Arc<Mutex<Kernel>>,
        runtime: Option<&PathBuf>,
        program: &str,
        args: &[&str],
    ) -> io::Result<Vec<u8>> {
        if let Some(runtime) = runtime {
            assert_eq!(
                NetworkLock::acquire_test(runtime, Instant::now() + Duration::from_millis(12))
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::TimedOut,
                "network operation outside the writer lock: {args:?}",
            );
        }
        let mut k = kernel.lock().unwrap();
        k.ops.push(format!("{} {}", program, args.join(" ")));
        let say = |value: serde_json::Value| Ok(serde_json::to_vec(&value).unwrap());
        if program == RESOLVECTL {
            if k.resolver_fails {
                return Err(io::Error::other("fixture resolver failure"));
            }
            let name = NAME;
            return match args {
                ["revert", n] if *n == name => {
                    if !k.ignore_revert {
                        k.dns.clear();
                        k.domains.clear();
                        k.dns_default_route = true;
                    }
                    Ok(vec![])
                }
                ["dns", n] if *n == name => {
                    Ok(format!("Link {} ({name}): {}\n", k.ifindex, k.dns.join(" ")).into_bytes())
                }
                ["domain", n] if *n == name => {
                    Ok(
                        format!("Link {} ({name}): {}\n", k.ifindex, k.domains.join(" "))
                            .into_bytes(),
                    )
                }
                ["dns", n, servers @ ..] if *n == name => {
                    k.dns = servers.iter().map(|s| (*s).to_owned()).collect();
                    if let Some(route) = k.foreign_after_dns.take() {
                        k.foreign.push(route);
                    }
                    Ok(vec![])
                }
                ["domain", n, domains @ ..] if *n == name => {
                    k.domains = domains.iter().map(|s| (*s).to_owned()).collect();
                    Ok(vec![])
                }
                ["default-route", n] if *n == name => {
                    if k.default_route_read_fails {
                        return Err(io::Error::other("fixture default route read failure"));
                    }
                    if let Some(output) = &k.default_route_output {
                        return Ok(output.clone().into_bytes());
                    }
                    let value = if k.dns_default_route { "yes" } else { "no" };
                    Ok(format!("Link {} ({name}): {value}\n", k.ifindex).into_bytes())
                }
                ["default-route", n, "false"] if *n == name => {
                    if !k.ignore_dns_default_route {
                        k.dns_default_route = false;
                    }
                    Ok(vec![])
                }
                _ => panic!("unexpected resolver operation: {args:?}"),
            };
        }
        assert_eq!(program, IP);
        match args {
            ["-4", "-j", "route", "get", dst] => {
                // The longest prefix among the tunnel routes and the other
                // routes of the main and local tables, as the kernel picks.
                let address = (dst.parse::<Ipv4Addr>().unwrap().to_bits(), 32);
                let length = |text: &str| {
                    prefix(text)
                        .ok()
                        .filter(|&key| overlaps(key, address))
                        .map(|key| key.1)
                };
                let tunnel = k.routes.iter().filter_map(|route| length(route)).max();
                let other = k
                    .foreign
                    .iter()
                    .filter(|route| route["table"] == "main" || route["table"] == "local")
                    .filter_map(|route| Some((length(route["dst"].as_str()?)?, route)))
                    .max_by_key(|(length, _)| *length);
                match (tunnel, other) {
                    (Some(tunnel), Some((length, route))) if length >= tunnel => {
                        say(json!([{"dev": route["dev"]}]))
                    }
                    (Some(_), _) => say(json!([
                        {"dev": if k.wrong_tunnel_path { k.egress_dev } else { NAME }}
                    ])),
                    // A foreign route covering the lookup beats the default
                    // route, as the kernel's longest prefix picks.
                    (None, Some((_, route))) => say(json!([
                        {"dev": route["dev"], "prefsrc": "192.0.2.2"}
                    ])),
                    (None, None) => say(json!([
                        {"dev": k.egress_dev, "prefsrc": "192.0.2.2", "gateway": k.egress_gateway.as_deref().unwrap_or("192.0.2.1")}
                    ])),
                }
            }
            // The marked egress selection is the one query that asks for
            // detailed output, so the kernel reports the type; divergent
            // answers are refused by the runner exactly as the unmarked one is.
            ["-4", "-j", "-d", "route", "get", dst, "mark", _mark] => {
                assert_eq!(
                    *dst, "192.0.2.20",
                    "unexpected detailed marked query: {dst}"
                );
                say(json!([{
                    "type": "unicast",
                    "dev": k.wrong_marked_egress_dev.as_deref().map(str::to_owned).unwrap_or_else(|| k.egress_dev.into()),
                    "prefsrc": "192.0.2.2",
                    "gateway": k.egress_gateway.as_deref().unwrap_or("192.0.2.1")
                }]))
            }
            // Marked simple queries (the marked tunnel): the same selection
            // as the unmarked lookup, carrying the same identity the receipt
            // recorded; divergent answers are refused by the runner exactly
            // as the unmarked one is. The marked egress is the only query
            // that asks for detailed output, so it must not reach this arm.
            ["-4", "-j", "route", "get", dst, "mark", _mark] => {
                assert_ne!(
                    *dst, "192.0.2.20",
                    "the marked egress query must ask for detailed output"
                );
                let address = (dst.parse::<Ipv4Addr>().unwrap().to_bits(), 32);
                let length = |text: &str| {
                    prefix(text)
                        .ok()
                        .filter(|&key| overlaps(key, address))
                        .map(|key| key.1)
                };
                let tunnel = k.routes.iter().filter_map(|route| length(route)).max();
                let other = k
                    .foreign
                    .iter()
                    .filter(|route| route["table"] == "main" || route["table"] == "local")
                    .filter_map(|route| Some((length(route["dst"].as_str()?)?, route)))
                    .max_by_key(|(length, _)| *length);
                match (tunnel, other) {
                    (Some(tunnel), Some((length, route))) if length >= tunnel => {
                        say(json!([{"dev": route["dev"]}]))
                    }
                    (Some(_), _) => say(json!([
                        {"dev": if k.wrong_marked_tunnel_path { k.egress_dev } else { NAME }}
                    ])),
                    (None, Some((_, route))) => say(json!([{"dev": route["dev"]}])),
                    (None, None) => say(json!([{
                        "type": "unicast",
                        "dev": k.wrong_marked_egress_dev.as_deref().map(str::to_owned).unwrap_or_else(|| k.egress_dev.into()),
                        "prefsrc": "192.0.2.2",
                        "gateway": k.egress_gateway.as_deref().unwrap_or("192.0.2.1")
                    }])),
                }
            }
            // Marked and unmarked fibmatch queries: the raw dump row for the
            // most specific route covering the address, as the kernel lists it.
            ["-4", "-j", "-d", "route", "get", "fibmatch", dst, ..] => {
                let address = dst.parse::<Ipv4Addr>().unwrap().to_bits();
                let dumped = dump_rows(&k);
                let mut best: Option<(u8, &serde_json::Value)> = None;
                for row in &dumped {
                    let Some(text) = row["dst"].as_str() else {
                        continue;
                    };
                    let key = if text == "default" || text == "0.0.0.0/0" {
                        (0, 0)
                    } else {
                        let Ok(key) = prefix(text) else { continue };
                        if !overlaps(key, (address, 32)) {
                            continue;
                        }
                        key
                    };
                    if best.is_none_or(|(length, _)| key.1 > length) {
                        best = Some((key.1, row));
                    }
                }
                let Some((_, row)) = best else {
                    panic!("no fibmatch row covers {dst}")
                };
                say(json!([row.clone()]))
            }
            ["-j", "-d", "link", "show"] => {
                let mut links = vec![json!({
                    "ifname": k.egress_dev, "ifindex": k.egress_index,
                    "link_type": "ether", "flags": ["UP"]
                })];
                if k.ppp {
                    links.push(json!({
                            "ifname": NAME, "ifindex": k.ifindex, "link_type": k.link_type, "ifalias": k.ifalias,
                            "flags": if k.up { vec!["POINTOPOINT", "UP"] } else { vec!["POINTOPOINT"] }
                        }));
                }
                links.extend(k.links.iter().cloned());
                say(json!(links))
            }
            ["link", "set", "dev", NAME, "alias", alias] if k.ppp => {
                k.ifalias = Some((*alias).into());
                Ok(vec![])
            }
            ["-j", "-4", "addr", "show", "dev", NAME] => say(json!([{
                "ifindex": k.ifindex,
                "addr_info": [{"family": "inet", "local": LOCAL, "address": k.peer, "prefixlen": 32}]
            }])),
            ["-j", "-4", "addr", "show"] => {
                let mut rows = vec![json!({
                    "ifindex": k.egress_index,
                    "addr_info": [{"family": "inet", "local": k.host_address, "prefixlen": 24}]
                })];
                rows.extend(k.host_addresses.iter().cloned());
                say(json!(rows))
            }
            ["-4", "-j", "rule", "show"] => say(json!(k.rules)),
            ["-4", "-j", "route", "show", "table", table] => say(json!(
                k.foreign
                    .iter()
                    .filter(|route| route["table"] == *table)
                    .collect::<Vec<_>>()
            )),
            ["-4", "-j", "-d", "route", "show", "table", "all"] => say(json!(dump_rows(&k))),
            [
                "-4",
                "route",
                "add",
                dst,
                "dev",
                NAME,
                "table",
                "main",
                "proto",
                "boot",
                "scope",
                "link",
            ] => {
                k.adds += 1;
                if k.fail_add == Some(k.adds) {
                    return Err(io::Error::other("fixture refused add"));
                }
                k.routes.push((*dst).to_owned());
                if let Some(route) = k.foreign_on_add.take() {
                    k.foreign.push(route);
                }
                if let Some(rule) = k.rule_on_add.take() {
                    k.rules.push(rule);
                }
                Ok(vec![])
            }
            [
                "-4",
                "route",
                "del",
                dst,
                "dev",
                NAME,
                "table",
                "main",
                "proto",
                "boot",
                "scope",
                "link",
            ] => {
                if k.refuse_delete {
                    return Err(io::Error::other("fixture refused delete"));
                }
                k.routes.retain(|route| route != dst);
                Ok(vec![])
            }
            _ => panic!("unexpected network operation: {args:?}"),
        }
    }

    fn network_with(
        kernel: Arc<Mutex<Kernel>>,
        runtime: Option<PathBuf>,
        reads: Option<RecordedRuns>,
    ) -> FortinetNetwork {
        FortinetNetwork::fake_recording(
            move |program, args| kernel_mock(&kernel, runtime.as_ref(), program, args),
            reads,
        )
    }

    pub(in crate::tunneld) fn entry(
        routes: &[&str],
        dns_servers: &[&str],
        domains: &[&str],
    ) -> Entry {
        serde_json::from_value(json!({
            "backend": "fortinet", "uid": 1000, "hostname": "vpn.example",
            "peer_identity": "vpn.example", "transport_ipv4": ["192.0.2.20"], "port": 443,
            "certificate_sha256": "ab".repeat(32), "route_cidrs": routes,
            "fortinet_local_cidr": "10.99.0.0/24",
            "dns_domains": domains, "dns_servers": dns_servers
        }))
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::{fixture::*, *};
    use crate::netlease::NetworkLock;
    use crate::tunneld::network::{coexistence_tests, route_refusal};
    use crate::tunneld::observer::{DrainLoss, DrainOutcome};
    use serde_json::{Value, json};
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    struct Root(PathBuf);

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        root: Root,
        directory: PathBuf,
        kernel: Arc<Mutex<Kernel>>,
        reads: RecordedRuns,
        network: FortinetNetwork,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "vpnt-fnet-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let root = Root(root);
            let directory = root.0.join(GENERATION);
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let reads = Arc::new(Mutex::new(Vec::new()));
            let network = network_recording(kernel.clone(), Some(root.0.clone()), reads.clone());
            Self {
                root,
                directory,
                kernel,
                reads,
                network,
            }
        }

        fn guard(&self) -> NetworkGuard {
            NetworkLock::acquire_test(&self.root.0, Instant::now() + Duration::from_secs(2))
                .unwrap()
        }

        fn plan(&self) -> Receipt {
            let guard = self.guard();
            let receipt = self
                .network
                .plan(&guard, GENERATION, REMOTE, &self.grant())
                .unwrap();
            receipt.save(&self.directory, &guard).unwrap();
            receipt
        }

        fn grant(&self) -> Grant {
            Grant::from_entry(&entry(&[], &[], &[])).unwrap()
        }

        fn ops(&self) -> Vec<String> {
            self.kernel.lock().unwrap().ops.clone()
        }

        fn reads_since(&self, mark: usize) -> Vec<RecordedRun> {
            self.reads.lock().unwrap()[mark..].to_vec()
        }

        fn ops_since(&self, mark: usize) -> Vec<String> {
            self.kernel.lock().unwrap().ops[mark..].to_vec()
        }

        fn writes_since(&self, mark: usize) -> Vec<String> {
            self.ops_since(mark)
                .into_iter()
                .filter(|op| {
                    op.contains(" route add ")
                        || op.contains(" route del ")
                        || op.contains(" link set ")
                        || op.contains(" revert ")
                        || op.starts_with(&format!("{RESOLVECTL} dns {NAME} "))
                        || op.starts_with(&format!("{RESOLVECTL} domain {NAME} "))
                        || op.starts_with(&format!("{RESOLVECTL} default-route {NAME} "))
                })
                .collect()
        }

        fn writes(&self) -> Vec<String> {
            self.writes_since(0)
        }
    }

    fn ready(routes: &[(&str, u8)], dns: &[&str]) -> Delivered {
        let mut delivered = Delivered::default();
        delivered.absorb(Event::Interface { name: NAME.into() });
        for (network, prefix) in routes {
            delivered.absorb(Event::SplitRoute {
                network: network.parse().unwrap(),
                prefix: *prefix,
            });
        }
        delivered.absorb(Event::SplitRoutes {
            count: routes.len(),
        });
        for server in dns {
            delivered.absorb(Event::DnsServer {
                address: server.parse().unwrap(),
            });
        }
        delivered.absorb(Event::DnsCount {
            servers: dns.len(),
            domains: 0,
        });
        delivered
    }

    fn apply(
        fixture: &Fixture,
        receipt: &mut Receipt,
        delivered: &Delivered,
        entry: &Entry,
    ) -> io::Result<()> {
        let grant = Grant::from_entry(entry).unwrap();
        fixture.network.apply(
            &fixture.guard(),
            &fixture.directory,
            receipt,
            delivered,
            &Scope {
                entry,
                grant: &grant,
                siblings: &[],
            },
            &SetupCancellation::default(),
        )
    }

    fn up(fixture: &Fixture) {
        fixture.kernel.lock().unwrap().ppp = true;
    }

    #[test]
    fn a_setup_timeout_lists_what_arrived_as_booleans_only() {
        let arrived = |delivered: &Delivered, expected: &str| {
            assert_eq!(delivered.arrived(), expected, "{delivered:?}");
        };
        let mut delivered = Delivered::default();
        arrived(&delivered, "(interface=false routes=false dns=false)");
        // A route or a server without its count line is not a complete list.
        delivered.absorb(Event::SplitRoute {
            network: "10.1.0.0".parse().unwrap(),
            prefix: 16,
        });
        delivered.absorb(Event::DnsServer {
            address: "10.1.1.1".parse().unwrap(),
        });
        arrived(&delivered, "(interface=false routes=false dns=false)");
        delivered.absorb(Event::SplitRoutes { count: 1 });
        arrived(&delivered, "(interface=false routes=true dns=false)");
        delivered.absorb(Event::DnsCount {
            servers: 1,
            domains: 0,
        });
        arrived(&delivered, "(interface=false routes=true dns=true)");
        assert!(!delivered.ready());
        delivered.absorb(Event::Interface { name: NAME.into() });
        arrived(&delivered, "(interface=true routes=true dns=true)");
        assert!(delivered.ready());
        // Each one on its own, and an invalid DNS offer counts as delivered, as
        // `ready` counts it.
        let mut interface = Delivered::default();
        interface.absorb(Event::Interface { name: NAME.into() });
        arrived(&interface, "(interface=true routes=false dns=false)");
        let mut dns = Delivered::default();
        dns.absorb(Event::DnsInvalid);
        arrived(&dns, "(interface=false routes=false dns=true)");
    }

    #[test]
    fn the_plan_picks_the_egress_and_a_free_ppp_name() {
        let fixture = Fixture::new();
        let receipt = fixture.plan();
        assert_eq!(receipt.ifname, NAME);
        assert_eq!(receipt.binding(), ("eth-fixture", 2, REMOTE));
        let reloaded = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!(reloaded.ifname, NAME);
        assert!(!reloaded.complete);
    }

    fn add_shared_ipsec_address(fixture: &mut Fixture, trusted: bool) -> SharedVip {
        let shared = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let address = json!({"ifindex": shared.ifindex, "addr_info": [
            {"family": "inet", "local": shared.address, "prefixlen": 32}
        ]});
        let alias = if trusted {
            format!("vpnt:{}", shared.generation)
        } else {
            "foreign".into()
        };
        // The link of an established IPsec sibling: its name, its index, the
        // alias of its generation and the XFRM interface id its receipt
        // reserves. An alias alone is not an XFRM interface.
        let link = json!({"ifname": shared.interface, "ifindex": shared.ifindex,
            "ifalias": alias, "flags": ["UP"],
            "linkinfo": { "info_kind": "xfrm", "info_data": { "if_id": "0x1" } }});
        let base = fixture.network.clone();
        fixture.network =
            FortinetNetwork(Arc::new(move |program, args, cancel, deadline, mode| {
                let data = (base.0)(program, args, cancel, deadline, mode)?;
                let row = match args {
                    ["-j", "-4", "addr", "show"] if program == IP => &address,
                    ["-j", "-d", "link", "show"] if program == IP => &link,
                    _ => return Ok(data),
                };
                let mut rows: Vec<Value> = decode(&data)?;
                rows.push(row.clone());
                Ok(serde_json::to_vec(&rows)?)
            }));
        fixture.kernel.lock().unwrap().foreign.push(json!({
            "dst": LOCAL, "dev": shared.interface, "table": "local", "type": "local",
            "protocol": "kernel", "scope": "host", "prefsrc": LOCAL
        }));
        shared
    }

    #[test]
    fn a_proven_shared_vip_only_exempts_its_own_local_host_route() {
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        let entry = entry(
            &[
                "10.20.0.0/16",
                "10.50.0.0/16",
                "10.99.0.0/24",
                "192.0.2.21/32",
            ],
            &[],
            &[],
        );
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.pin_shared_vip(shared.clone()).unwrap();
        let guard = fixture.guard();
        let mut receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, &grant)
            .unwrap();
        let sibling = LeaseClaim {
            name: shared.generation,
            kind: LeaseKind::Ipsec,
            scope: lease_scope(
                [(shared.address, 32), ("10.50.0.0".parse().unwrap(), 16)],
                ["192.0.2.21".parse().unwrap()],
                vec![],
            ),
        };
        let scope = Scope {
            entry: &entry,
            grant: &grant,
            siblings: &[sibling],
        };
        let cancel = SetupCancellation::default();
        up(&fixture);
        for conflicting in [("10.99.0.0", 24), ("10.50.0.0", 16), ("192.0.2.21", 32)] {
            let error = fixture
                .network
                .apply(
                    &guard,
                    &fixture.directory,
                    &mut receipt,
                    &ready(&[conflicting], &[]),
                    &scope,
                    &cancel,
                )
                .unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::AlreadyExists,
                "{conflicting:?}"
            );
            assert!(fixture.writes().is_empty());
        }

        fixture
            .network
            .apply(
                &guard,
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &scope,
                &cancel,
            )
            .unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
        let active = ActiveScope::from_proven(&receipt, &grant).unwrap();
        fixture.network.fib_clear(&receipt, &active).unwrap();
        fixture.kernel.lock().unwrap().foreign[0]["dev"] = json!("vpnti2");
        assert!(fixture.network.fib_clear(&receipt, &active).is_err());
    }

    /// The shared-range alternative keeps the approved range, so the ceiling
    /// is no longer reserved before PPP: a route the gateway really delivers
    /// is what meets the sibling. A delivered destination over the sibling's
    /// tunnel is still refused before the first write, and only the sibling's
    /// proven /32 is excused.
    #[test]
    fn a_shared_range_refuses_a_delivered_route_over_the_sibling_before_any_write() {
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        let entry = entry(
            &[
                "10.20.0.0/16",
                "10.50.0.0/16",
                "10.99.0.0/24",
                "192.0.2.21/32",
            ],
            &[],
            &[],
        );
        let mut grant = Grant::from_entry(&entry).unwrap();
        // The range stays the local scope: nothing was pinned.
        grant.share_proven_vip(shared.clone()).unwrap();
        assert_eq!(grant.fortinet_local_cidr.to_string(), "10.99.0.0/24");
        let guard = fixture.guard();
        let mut receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, &grant)
            .unwrap();
        let sibling = LeaseClaim {
            name: shared.generation.clone(),
            kind: LeaseKind::Ipsec,
            scope: lease_scope(
                [(shared.address, 32), ("10.50.0.0".parse().unwrap(), 16)],
                ["192.0.2.21".parse().unwrap()],
                vec![],
            ),
        };
        let scope = Scope {
            entry: &entry,
            grant: &grant,
            siblings: &[sibling],
        };
        let cancel = SetupCancellation::default();
        up(&fixture);
        for conflicting in [("10.50.0.0", 16), ("192.0.2.21", 32)] {
            let error = fixture
                .network
                .apply(
                    &guard,
                    &fixture.directory,
                    &mut receipt,
                    &ready(&[conflicting], &[]),
                    &scope,
                    &cancel,
                )
                .unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::AlreadyExists,
                "delivered {conflicting:?}"
            );
            assert!(fixture.writes().is_empty());
        }
        // Control: the delivered destination the sibling does not hold is
        // installed, and the sibling's own /32 stays excused.
        fixture
            .network
            .apply(
                &guard,
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &scope,
                &cancel,
            )
            .unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
        assert!(fixture.writes().iter().any(|op| op.contains("route add")));
    }

    #[test]
    fn a_shared_vip_cannot_authorize_an_unmarked_foreign_link() {
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, false);
        let mut grant = fixture.grant();
        grant.pin_shared_vip(shared).unwrap();
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host address"
        );
        assert!(local_scope_overlap(&error));
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn sharing_a_proven_address_reserves_the_range_and_leaves_the_ceiling_behind() {
        let shared = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let entry = entry(&["10.20.0.0/16"], &["198.51.100.53"], &["vpn.example"]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.share_proven_vip(shared.clone()).unwrap();
        // The evidence is attached and the approved range stays the scope:
        // no /32 narrowing happens here.
        assert!(grant.shared_vip.is_some());
        assert_eq!(grant.fortinet_local_cidr.to_string(), "10.99.0.0/24");
        // Pre-PPP the shared attempt reserves only what the client can
        // produce before the daemon reads the selection: the approved range,
        // the fixed peer, the transport and the fixed DNS. The approved
        // destinations are ceilings, so they arrive as delivered routes.
        let scope = grant.admission_scope().unwrap();
        let routes: Vec<(Ipv4Addr, u8)> = scope
            .routes
            .iter()
            .map(|route| (route.network(), route.prefix()))
            .collect();
        assert!(
            routes.contains(&("10.99.0.0".parse().unwrap(), 24)),
            "{routes:?}"
        );
        assert!(routes.contains(&(PPP_PEER, 32)), "{routes:?}");
        assert!(
            !routes.contains(&("10.20.0.0".parse().unwrap(), 16)),
            "the ceiling is not a pre-PPP effect: {routes:?}"
        );
        // Every other pre-PPP check of the initial scope survives the cut.
        let expected: [Ipv4Addr; 2] = [
            "192.0.2.20".parse().unwrap(),
            "198.51.100.53".parse().unwrap(),
        ];
        assert_eq!(scope.gateways, expected);
        assert_eq!(scope.dns_domains, ["vpn.example".to_string()]);
        // The session keeps the whole route policy: the planning projection
        // and the delivered-selection comparison still hold the ceiling.
        let active = ActiveScope::from_grant(&grant).unwrap();
        assert_eq!(
            active.route_cidrs,
            [(u32::from("10.20.0.0".parse::<Ipv4Addr>().unwrap()), 16)]
        );
        // The sibling's own proven /32 is the only prefix taken from it.
        let sibling = sibling_ipsec_reservation(LOCAL);
        assert!(!grant.conflicts_with_sibling(&grant.admission_scope().unwrap(), &sibling));
        // Any other address of the range stays a conflict of the range.
        let sibling = sibling_ipsec_reservation("10.99.0.5");
        assert!(grant.conflicts_with_sibling(&grant.admission_scope().unwrap(), &sibling));
        // An address outside the authorization is refused as itself, not
        // as a scope overlap: no pin fallback can dissolve that.
        let mut outside = shared.clone();
        outside.address = "10.50.0.9".parse().unwrap();
        let error = grant.share_proven_vip(outside).unwrap_err();
        assert_eq!(
            error.to_string(),
            "IPsec address is outside the approved Fortinet scope"
        );
        assert!(!local_scope_overlap(&error));
        assert_eq!(grant.fortinet_local_cidr.to_string(), "10.99.0.0/24");
        // The other authorized alternative — the exact pin — carries the same
        // pre-PPP cut: the /32, the peer and the protected endpoints stay, the
        // ceiling is still left for the delivered selection.
        grant.pin_shared_vip(shared).unwrap();
        let pinned = grant.admission_scope().unwrap();
        let routes: Vec<(Ipv4Addr, u8)> = pinned
            .routes
            .iter()
            .map(|route| (route.network(), route.prefix()))
            .collect();
        assert!(
            routes.contains(&("10.99.0.2".parse().unwrap(), 32)),
            "{routes:?}"
        );
        assert!(routes.contains(&(PPP_PEER, 32)), "{routes:?}");
        assert!(
            !routes.contains(&("10.20.0.0".parse().unwrap(), 16)),
            "{routes:?}"
        );
        assert_eq!(pinned.gateways, expected);
        assert_eq!(pinned.dns_domains, ["vpn.example".to_string()]);
    }

    #[test]
    fn a_protected_destination_the_sibling_route_captures_stays_a_conflict() {
        let shared = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        // The sibling's claim: the shared /32 (excused by the proof), its own
        // tunnel network, and the physical endpoint its transport uses.
        let sibling = |routes: &[(&str, u8)], endpoint: &str| LeaseClaim {
            name: shared.generation.clone(),
            kind: LeaseKind::Ipsec,
            scope: lease_scope(
                routes.iter().map(|(dst, len)| (dst.parse().unwrap(), *len)),
                [endpoint.parse().unwrap()],
                vec![],
            ),
        };
        let tunnel = [("10.99.0.2", 32), ("10.20.0.0", 16)];
        let conflicts = |grant: &Grant, claim: &LeaseClaim| {
            let scope = grant.admission_scope().unwrap();
            grant.conflicts_with_sibling(&scope, claim)
        };
        let grant_for = |server: &str, pin: bool| {
            let entry = entry(&["10.21.0.0/16"], &[server], &["vpn.example"]);
            let mut grant = Grant::from_entry(&entry).unwrap();
            if pin {
                grant.pin_shared_vip(shared.clone()).unwrap();
            } else {
                grant.share_proven_vip(shared.clone()).unwrap();
            }
            grant
        };
        for (pin, label) in [(false, "shared range"), (true, "pinned /32")] {
            // A fixed DNS server the sibling's tunnel really covers is not a
            // ceiling: cutting the ceilings does not release it, and the pin
            // cannot dissolve it either. The attempt is refused, not pinned.
            let claim = sibling(&tunnel, "192.0.2.21");
            assert!(
                conflicts(&grant_for("10.20.1.1", pin), &claim),
                "{label}: a DNS server inside the sibling's route must conflict"
            );
            // Control: the same shape with the server outside every route of
            // the sibling is the plain shared case the range keeps.
            assert!(
                !conflicts(&grant_for("10.21.1.1", pin), &claim),
                "{label}: control"
            );
        }
        // The sibling's own transport endpoint inside the approved range is
        // the same class of protection: the range captures it, so the range
        // overlaps beyond the shared address and the exact pin takes over.
        let claim = sibling(&[("10.99.0.2", 32), ("10.30.0.0", 16)], "10.99.0.1");
        let mut grant = grant_for("10.21.1.1", false);
        assert!(
            conflicts(&grant, &claim),
            "the approved range captures the sibling's endpoint"
        );
        grant.pin_shared_vip(shared).unwrap();
        assert!(
            !conflicts(&grant, &claim),
            "the pin releases the sibling's endpoint"
        );
    }

    #[test]
    fn planning_a_shared_range_exempts_only_the_live_sibling_rows() {
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.share_proven_vip(shared).unwrap();
        let receipt = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap();
        // The sibling's host rows are the only rows of the range excused;
        // the plan runs over the whole approved range, not a /32.
        assert!(receipt.local.is_none());
        assert!(fixture.writes().is_empty());
        // Without the kernel proof the sibling rows stop being exempt, and
        // the refusal names the class the pin can dissolve.
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, false);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.share_proven_vip(shared).unwrap();
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host address"
        );
        assert!(local_scope_overlap(&error));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn a_typed_scope_overlap_falls_back_to_the_pin_that_clears_it() {
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        // Another host owns one more address of the approved range.
        let row = json!({"ifindex": 2, "addr_info": [
            {"family": "inet", "local": "10.99.0.7", "prefixlen": 32}
        ]});
        let base = fixture.network.clone();
        fixture.network =
            FortinetNetwork(Arc::new(move |program, args, cancel, deadline, mode| {
                let data = (base.0)(program, args, cancel, deadline, mode)?;
                if !matches!(args, ["-j", "-4", "addr", "show"]) || program != IP {
                    return Ok(data);
                }
                let mut rows: Vec<Value> = decode(&data)?;
                rows.push(row.clone());
                Ok(serde_json::to_vec(&rows)?)
            }));
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.share_proven_vip(shared.clone()).unwrap();
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host address"
        );
        assert!(local_scope_overlap(&error));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // The exact pin dissolves the overlap: the host's other address
        // leaves the narrowed scope, and nothing was written meanwhile.
        assert!(fixture.writes().is_empty());
        grant.pin_shared_vip(shared).unwrap();
        fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap();
        assert!(fixture.writes().is_empty());
    }

    /// The reservation of an IPsec sibling established after the connection:
    /// another address of the Fortinet's approved range, its own disjoint
    /// tunnel network and its own physical gateway.
    fn sibling_ipsec_reservation(address: &str) -> LeaseClaim {
        LeaseClaim {
            name: "fedcba9876543210fedcba9876543210".into(),
            kind: LeaseKind::Ipsec,
            scope: lease_scope(
                [
                    (address.parse().unwrap(), 32),
                    ("10.30.0.0".parse().unwrap(), 16),
                ],
                ["192.0.2.21".parse().unwrap()],
                vec![],
            ),
        }
    }

    /// The kernel's host row for an address installed on a sibling's XFRM
    /// link, as the IPsec writer's session leaves it.
    fn ipsec_local_route(address: &str) -> Value {
        json!({
            "dst": address, "dev": "vpnti1", "table": "local", "type": "local",
            "protocol": "kernel", "scope": "host", "prefsrc": address, "flags": []
        })
    }

    #[test]
    fn the_published_claim_names_the_proven_address_not_the_approved_range() {
        let (_fixture, receipt, grant) = proof_fixture();
        let published = receipt.published_scope(&grant).unwrap();
        let routes: Vec<(Ipv4Addr, u8)> = published
            .routes
            .iter()
            .map(|route| (route.network(), route.prefix()))
            .collect();
        assert!(routes.contains(&(LOCAL.parse().unwrap(), 32)), "{routes:?}");
        assert!(routes.contains(&(PPP_PEER, 32)), "{routes:?}");
        assert!(
            routes.contains(&("10.20.0.0".parse().unwrap(), 16)),
            "{routes:?}"
        );
        // The approved range authorized the address: it is not itself an
        // effect of this installation.
        assert!(
            !routes.contains(&("10.99.0.0".parse().unwrap(), 24)),
            "{routes:?}"
        );
    }

    #[test]
    fn an_ipsec_reservation_with_another_address_in_the_range_coexists_after_the_connection() {
        // t7rx: the fixture is approved over a /24 and observes one of its
        // IPv4s. A reservation with another /32 of the same range, with a
        // disjoint network and egress, does not conflict with what the
        // installation really publishes after the connection — and the
        // kernel's row for that address keeps the active proof standing.
        let (fixture, receipt, grant) = proof_fixture();
        let published = receipt.published_scope(&grant).unwrap();
        let sibling = sibling_ipsec_reservation("10.99.0.5");
        assert!(
            !grant.conflicts_with_sibling(&published, &sibling),
            "the published /32 must not hold the sibling's address"
        );
        assert!(!sibling.scope.conflicts(&published));
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(ipsec_local_route("10.99.0.5"));
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
    }

    #[test]
    fn apply_admits_an_established_ipsec_reservation_with_another_address_in_the_range() {
        // The sibling established within the window between admission and
        // the write lock is rechecked against the proven effect: a /32
        // elsewhere in the approved range does not refuse this installation.
        let fixture = Fixture::new();
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let grant = Grant::from_entry(&entry).unwrap();
        let sibling = sibling_ipsec_reservation("10.99.0.5");
        let guard = fixture.guard();
        let mut receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, &grant)
            .unwrap();
        up(&fixture);
        fixture
            .network
            .apply(
                &guard,
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &Scope {
                    entry: &entry,
                    grant: &grant,
                    siblings: &[sibling],
                },
                &SetupCancellation::default(),
            )
            .unwrap();
        assert!(receipt.confirmed);
    }

    #[test]
    fn an_ipsec_reservation_equal_to_the_proven_address_still_conflicts() {
        // A possible reverse sharing of the identical IPv4 is not taken as
        // proven: without the shared-VIP proof, the reservation and the
        // kernel's row for the session's own address keep conflicting.
        let (fixture, receipt, grant) = proof_fixture();
        let published = receipt.published_scope(&grant).unwrap();
        let sibling = sibling_ipsec_reservation(LOCAL);
        assert!(grant.conflicts_with_sibling(&published, &sibling));
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(ipsec_local_route(LOCAL));
        let _guard = fixture.guard();
        let error = active_proof(&fixture, &receipt, &grant, None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
    }

    #[test]
    fn a_state_without_a_proven_address_publishes_no_scope_and_proves_nothing() {
        let fixture = Fixture::new();
        let grant = fixture.grant();
        let mut receipt = fixture.plan();
        // Before PPP the receipt holds no address: there is no effect scope.
        assert_eq!(
            receipt.published_scope(&grant).unwrap_err().to_string(),
            "published scope has no local address proven inside the approved range"
        );
        assert_eq!(
            ActiveScope::from_proven(&receipt, &grant)
                .unwrap_err()
                .to_string(),
            "published scope has no local address proven inside the approved range"
        );
        // An older receipt whose address left the authorization is refused.
        receipt.local = Some("10.98.0.1".parse().unwrap());
        assert!(receipt.published_scope(&grant).is_err());
        assert!(ActiveScope::from_proven(&receipt, &grant).is_err());
        // Control: the address proven inside the range is enough for both.
        receipt.local = Some(LOCAL.parse().unwrap());
        assert!(receipt.published_scope(&grant).is_ok());
        assert!(ActiveScope::from_proven(&receipt, &grant).is_ok());
    }

    #[test]
    fn planning_refuses_preexisting_routes_covering_the_technical_peer() {
        for (dst, table) in [
            (PEER, "local"),
            ("169.254.0.0/16", "main"),
            ("169.254.2.1/32", "100"),
        ] {
            let fixture = Fixture::new();
            let competing = external_route(dst, table);
            fixture
                .kernel
                .lock()
                .unwrap()
                .foreign
                .push(competing.clone());
            let result =
                fixture
                    .network
                    .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(!fixture.directory.join(RECEIPT).exists());
            assert!(fixture.writes().is_empty());
            let kernel = fixture.kernel.lock().unwrap();
            assert!(!kernel.ppp);
            assert_eq!(kernel.foreign, [competing]);
        }
    }

    #[test]
    fn planning_refuses_local_scope_overlapping_a_host_route() {
        let fixture = Fixture::new();
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(external_route("10.99.0.128/25", "main"));
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant())
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn planning_refuses_host_addresses_and_policy_dns_in_the_local_scope() {
        let fixture = Fixture::new();
        let mut grant = fixture.grant();
        fixture.kernel.lock().unwrap().host_address = LOCAL;
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host address"
        );

        grant.dns_servers = vec![LOCAL.parse().unwrap()];
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps protected addresses"
        );
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn apply_refuses_a_local_address_outside_the_grant_before_network_writes() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let mut grant = fixture.grant();
        grant.fortinet_local_cidr = "10.99.0.3/32".parse().unwrap();
        let entry = entry(&["10.20.0.0/15"], &[], &[]);
        let error = fixture
            .network
            .apply(
                &fixture.guard(),
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &Scope {
                    entry: &entry,
                    grant: &grant,
                    siblings: &[],
                },
                &SetupCancellation::default(),
            )
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "PPP local address is outside the approved Fortinet scope"
        );
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn apply_requires_the_fixed_peer_address_and_its_kernel_route() {
        for (peer, route) in [
            (Some("10.99.0.1"), Some("10.99.0.1")),
            (None, None),
            (Some(PEER), None),
            (Some(PEER), Some("169.254.2.0/31")),
        ] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                kernel.ppp = true;
                kernel.peer = peer;
                kernel.peer_route = route;
            }
            assert_rejected_before_writes(&fixture, &mut receipt);
        }
    }

    #[test]
    fn routes_inside_the_ceiling_are_applied_and_the_rest_refused_and_counted() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let entry = entry(&["10.20.0.0/15"], &[], &[]);
        let delivered = ready(
            &[
                ("10.20.0.0", 16),
                ("192.168.0.0", 16),
                // Host bits set: not a route at all.
                ("10.20.0.1", 16),
                ("10.20.0.0", 16),
                // Wider than the ceiling.
                ("10.0.0.0", 8),
                // The technical peer is never a policy route.
                (PEER, 32),
            ],
            &[],
        );
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
        assert_eq!(
            receipt.report(),
            Report {
                accepted_routes: 1,
                refused_routes: 4,
                dns_servers: 0,
                refused_dns: 0
            }
        );
        // No DNS without a policy domain, and none was written.
        assert!(!fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL)));
        let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!((saved.routes_intended, saved.confirmed), (1, true));
        assert_eq!(saved.ifindex, Some(9));
        assert_eq!(saved.peer, Some(PEER.parse().unwrap()));
    }

    #[test]
    fn a_gateway_dns_inside_the_accepted_routes_is_published_with_the_policy_domains() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let entry = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53", "10.21.0.53"]);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        let k = fixture.kernel.lock().unwrap();
        assert_eq!(k.dns, ["10.20.1.53"]);
        assert_eq!(k.domains, ["~corp.example"]);
        assert!(!k.dns_default_route);
        assert_eq!(receipt.report().dns_servers, 1);
        assert_eq!(receipt.report().refused_dns, 1);
        drop(k);
        let writes = fixture.writes();
        let dns: Vec<_> = writes
            .iter()
            .filter(|op| op.starts_with(RESOLVECTL))
            .collect();
        assert_eq!(
            dns,
            [
                &format!("{RESOLVECTL} revert {NAME}"),
                &format!("{RESOLVECTL} default-route {NAME} false"),
                &format!("{RESOLVECTL} domain {NAME} ~corp.example"),
                &format!("{RESOLVECTL} dns {NAME} 10.20.1.53"),
            ]
        );
        // The resolver is queried after the domain is published and before
        // any server is published; the post-publication check then still reads
        // the resolver.
        let resolvectl_ops: Vec<String> = fixture
            .ops()
            .into_iter()
            .filter(|op| op.starts_with(RESOLVECTL))
            .collect();
        assert_eq!(
            resolvectl_ops,
            [
                format!("{RESOLVECTL} revert {NAME}"),
                format!("{RESOLVECTL} default-route {NAME} false"),
                format!("{RESOLVECTL} domain {NAME} ~corp.example"),
                format!("{RESOLVECTL} default-route {NAME}"),
                format!("{RESOLVECTL} dns {NAME} 10.20.1.53"),
                format!("{RESOLVECTL} dns {NAME}"),
                format!("{RESOLVECTL} domain {NAME}"),
                format!("{RESOLVECTL} default-route {NAME}"),
            ]
        );
    }

    #[test]
    fn a_resolver_that_leaves_default_route_enabled_is_not_confirmed_and_is_reverted() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().ignore_dns_default_route = true;
        let entry = entry(&["10.20.0.0/16"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let error = apply(&fixture, &mut receipt, &delivered, &entry).unwrap_err();

        // The routing restrictions were published, the resolver was queried,
        // and no server-write was sent before the refusal.
        let resolvectl_ops: Vec<String> = fixture
            .ops()
            .into_iter()
            .filter(|op| op.starts_with(RESOLVECTL))
            .collect();
        assert!(
            !resolvectl_ops
                .iter()
                .any(|op| op.starts_with(&format!("{RESOLVECTL} dns {NAME} "))),
            "published DNS servers without proof: {resolvectl_ops:?}"
        );
        assert_eq!(error.to_string(), "DNS default route is not disabled");
        assert_eq!(
            resolvectl_ops,
            [
                format!("{RESOLVECTL} revert {NAME}"),
                format!("{RESOLVECTL} default-route {NAME} false"),
                format!("{RESOLVECTL} domain {NAME} ~corp.example"),
                format!("{RESOLVECTL} default-route {NAME}"),
            ]
        );
        // The intent receipt survives the refusal, unconfirmed.
        let guard = fixture.guard();
        let saved = Receipt::load(&fixture.directory, &guard).unwrap();
        assert!(saved.dns_intended && !saved.confirmed);

        // Cleanup recovers the configuration.
        fixture
            .network
            .clean(&guard, &fixture.directory, &saved)
            .unwrap();
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.dns.is_empty() && kernel.domains.is_empty());
    }

    #[test]
    fn a_default_route_answer_that_proves_nothing_stops_before_any_server_write() {
        for output in ["Link 9 (vpntp1): perhaps\n", "garbage\n"] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().default_route_output = Some(output.to_owned());
            let entry = entry(&["10.20.0.0/16"], &[], &["corp.example"]);
            let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
            let error = apply(&fixture, &mut receipt, &delivered, &entry).unwrap_err();
            assert_eq!(
                error.to_string(),
                "DNS default route is not disabled",
                "{output:?}"
            );
            assert!(
                !fixture
                    .ops()
                    .iter()
                    .any(|op| op.starts_with(&format!("{RESOLVECTL} dns {NAME} "))),
                "{output:?}"
            );
            let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
            assert!(saved.dns_intended && !saved.confirmed, "{output:?}");
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.dns.is_empty(), "{output:?}");
        }
    }

    #[test]
    fn a_default_route_read_error_stops_before_dns_publication() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().default_route_read_fails = true;
        let entry = entry(&["10.20.0.0/16"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let error = apply(&fixture, &mut receipt, &delivered, &entry).unwrap_err();
        assert_eq!(error.to_string(), "fixture default route read failure");
        assert!(
            !fixture
                .ops()
                .iter()
                .any(|op| op.starts_with(&format!("{RESOLVECTL} dns {NAME} "))),
            "published DNS servers despite read failure"
        );

        let guard = fixture.guard();
        let saved = Receipt::load(&fixture.directory, &guard).unwrap();
        assert!(saved.dns_intended && !saved.confirmed);
        fixture
            .network
            .clean(&guard, &fixture.directory, &saved)
            .unwrap();
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.dns.is_empty() && kernel.domains.is_empty());
    }

    #[test]
    fn policy_domains_require_a_valid_reachable_gateway_offer_when_dns_is_not_fixed() {
        let entry = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
        for (servers, invalid) in [
            (&[][..], false),
            (&["198.51.100.53", "10.21.0.53", PEER][..], false),
            (&["10.20.1.53"][..], true),
        ] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let mut delivered = ready(&[("10.20.0.0", 16)], servers);
            if invalid {
                delivered.absorb(Event::DnsInvalid);
            }
            assert_missing_policy_dns(&fixture, &mut receipt, &delivered, &entry);
        }
    }

    #[test]
    fn a_policy_that_fixes_the_servers_prevails_over_the_gateway() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(external_route("198.51.100.0/24", "main"));
        let entry = entry(
            &["10.20.0.0/15"],
            &["10.20.9.9", "10.21.0.53"],
            &["corp.example"],
        );
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().dns, ["10.20.9.9"]);
        assert_eq!(receipt.report().refused_dns, 1);
        assert!(
            Receipt::load(&fixture.directory, &fixture.guard())
                .unwrap()
                .confirmed
        );
        assert!(
            !fixture.ops().iter().any(|op| op.contains("10.20.1.53")),
            "the gateway's server was used"
        );
    }

    #[test]
    fn unreachable_fixed_dns_never_falls_back_to_gateway_dns() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let entry = entry(&["10.20.0.0/15"], &["10.21.0.53"], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        assert_missing_policy_dns(&fixture, &mut receipt, &delivered, &entry);
    }

    #[test]
    fn the_ppp_local_address_is_not_a_tunnel_dns_destination() {
        for fixed in [false, true] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let servers = [LOCAL];
            let fixed_servers = if fixed { &servers[..] } else { &[] };
            let entry = entry(&["10.99.0.0/24"], fixed_servers, &["corp.example"]);
            let delivered = ready(&[("10.99.0.0", 24)], &servers);
            assert_missing_policy_dns(&fixture, &mut receipt, &delivered, &entry);
        }
    }

    #[test]
    fn dns_needs_a_policy_domain_even_with_fixed_servers_in_the_grant() {
        // Policy canonicalization forbids servers without domains; the writer
        // still never publishes a link with servers and no domain scope.
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let entry = entry(&["10.20.0.0/15"], &["10.20.9.9"], &[]);
        let delivered = ready(&[("10.20.0.0", 16)], &[]);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert!(!fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL)));
        let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!(
            (saved.routes_intended, saved.dns_intended, saved.confirmed),
            (1, false, true)
        );
        assert_eq!(fixture.kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
    }

    #[test]
    fn a_route_over_the_transport_is_a_fatal_conflict_and_nothing_is_written() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        // The ceiling allows it, and it covers the gateway's own address.
        let entry = entry(&["192.0.0.0/8"], &[], &[]);
        let delivered = ready(&[("192.0.0.0", 8)], &[]);
        let error = apply(&fixture, &mut receipt, &delivered, &entry).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    #[test]
    fn a_generic_error_with_a_refusal_text_carries_no_typed_cause() {
        // Same text, one typed and one not: only the typed cause is classifiable.
        let typed = collision(16, Some("wlan-fixture"));
        let generic = io::Error::new(io::ErrorKind::InvalidData, typed.to_string());
        assert_eq!(generic.to_string(), typed.to_string());
        assert_eq!(route_refusal(&generic), None);
        assert_eq!(route_refusal(&typed), Some(RouteRefusal::DestinationTaken));
    }

    fn external_route(dst: &str, table: &str) -> Value {
        json!({"dst": dst, "dev": "eth-other", "type": "unicast", "table": table})
    }

    fn custom_rule() -> Value {
        json!({"priority": 100, "src": "all", "fwmark": "0x1", "table": "100"})
    }

    fn assert_rejected_before_writes(fixture: &Fixture, receipt: &mut Receipt) {
        let entry = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let result = apply(fixture, receipt, &delivered, &entry);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_no_network_effects(fixture);
    }

    fn assert_missing_policy_dns(
        fixture: &Fixture,
        receipt: &mut Receipt,
        delivered: &Delivered,
        entry: &Entry,
    ) {
        let error = apply(fixture, receipt, delivered, entry).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "no reachable DNS server for policy domains"
        );
        assert_eq!(
            (
                receipt.routes_intended,
                receipt.dns_intended,
                receipt.confirmed
            ),
            (0, false, false)
        );
        assert_no_network_effects(fixture);
    }

    fn assert_no_network_effects(fixture: &Fixture) {
        let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!(
            (saved.routes_intended, saved.dns_intended, saved.confirmed),
            (0, false, false)
        );
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &saved)
            .unwrap();
        assert!(fixture.writes().is_empty());
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.routes.is_empty() && kernel.dns.is_empty() && kernel.domains.is_empty());
    }

    #[test]
    fn the_same_destination_in_any_table_is_a_collision_naming_interface_and_length() {
        for table in ["main", "100", "local", "default"] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let mut route = external_route("10.20.0.0/16", table);
            route["dev"] = json!("docker0");
            fixture.kernel.lock().unwrap().foreign.push(route);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/15"], &[], &[]),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{table}");
            assert_eq!(
                error.to_string(),
                "VPN route /16 collides with an existing route on docker0",
                "{table}"
            );
            assert_eq!(
                route_refusal(&error),
                Some(RouteRefusal::DestinationTaken),
                "{table}"
            );
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn the_collision_names_the_colliding_route_among_several_and_one_without_a_device() {
        for (existing, message) in [
            (
                json!({"dst": "10.21.7.9", "dev": "eth-other", "type": "unicast", "table": "main"}),
                "VPN route /32 collides with an existing route on eth-other",
            ),
            (
                json!({"dst": "10.21.7.9", "type": "blackhole", "table": "main"}),
                "VPN route /32 collides with an existing route without an interface",
            ),
        ] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().foreign.push(existing);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16), ("10.21.7.9", 32)], &[]),
                &entry(&["10.20.0.0/15"], &[], &[]),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), message);
            assert_eq!(route_refusal(&error), Some(RouteRefusal::DestinationTaken));
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn a_broader_route_holding_the_local_scope_is_still_refused() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(external_route("10.0.0.0/8", "main"));
        let error = apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &entry(&["10.20.0.0/15"], &[], &[]),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
        assert_no_network_effects(&fixture);
    }

    /// The route of an OpenVPN tunnel the helper admitted, as the kernel
    /// lists what `ip route add <network> dev vpntN` left in the table.
    fn helper_route(dst: &str, dev: &str) -> Value {
        json!({
            "dst": dst, "dev": dev, "type": "unicast", "table": "main",
            "protocol": "boot", "scope": "link", "flags": []
        })
    }

    /// The tun of a helper-managed tunnel, as the kernel lists it: the
    /// helper's alias and the tun kind in the link info.
    fn helper_link(dev: &str, ifindex: u32, alias: Option<&str>, up: bool) -> Value {
        json!({
            "ifname": dev, "ifindex": ifindex, "linkinfo": {"info_kind": "tun"},
            "ifalias": alias,
            "flags": if up { vec!["NOARP", "POINTOPOINT", "UP"] } else { vec!["NOARP", "POINTOPOINT"] }
        })
    }

    fn helper_tun() -> Vec<Value> {
        vec![helper_link("vpnt3", 12, Some("vpnt-helper"), true)]
    }

    /// The established session beside one foreign route and the given link
    /// rows, then the active proof under the writer lock.
    fn active_proof_beside(route: Value, links: Vec<Value>) -> io::Result<()> {
        let (fixture, receipt, grant) = proof_fixture();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(route);
            kernel.links = links;
        }
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None)
    }

    #[test]
    fn an_openvpn_route_nesting_the_proven_local_address_is_preserved() {
        // The Serpro /8 contains the established /32 and the approved route:
        // the kernel's longest prefix keeps the host route and the tunnel
        // route on top, so the proof of the session must stand.
        let (fixture, receipt, grant) = proof_fixture();
        let mark = fixture.ops().len();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt3"));
            kernel
                .links
                .push(helper_link("vpnt3", 12, Some("vpnt-helper"), true));
        }
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
        let writes = fixture.writes_since(mark);
        assert!(writes.is_empty(), "the proof issued a write: {writes:?}");
    }

    #[test]
    fn a_helper_route_arriving_during_setup_is_preserved_through_confirmation() {
        // The observer can learn of the tunnel while this session installs:
        // the route exists between the admission and the confirmation, and
        // every read sees it beside the already-installed /32. The proof
        // never asks whether the other tunnel published its lease.
        let fixture = Fixture::new();
        let entry = entry(&["10.20.0.0/16"], &["10.20.1.53"], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let grant = Grant::from_entry(&entry).unwrap();
        let mut receipt = fixture.plan();
        up(&fixture);
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt3"));
            kernel
                .links
                .push(helper_link("vpnt3", 12, Some("vpnt-helper"), true));
        }
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert_applied(&fixture, &receipt, "10.20.0.0/16");
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
    }

    #[test]
    fn a_nested_helper_route_is_refused_unless_the_inventory_proves_the_tunnel() {
        let alter = |mut route: Value, key: &str, value: Value| {
            route[key] = value;
            route
        };
        let route = helper_route("10.0.0.0/8", "vpnt3");
        let tun = helper_link("vpnt3", 12, Some("vpnt-helper"), true);
        let mut no_kind = tun.clone();
        no_kind.as_object_mut().unwrap().remove("linkinfo");
        let mut tap = tun.clone();
        tap["linkinfo"] = json!({"info_kind": "tap"});
        for (label, route, links) in [
            (
                "foreign name",
                helper_route("10.0.0.0/8", "eth9"),
                vec![helper_link("eth9", 12, Some("vpnt-helper"), true)],
            ),
            (
                "PPP name",
                helper_route("10.0.0.0/8", "vpntp3"),
                helper_tun(),
            ),
            (
                "route with a gateway",
                alter(route.clone(), "gateway", json!("192.0.2.1")),
                helper_tun(),
            ),
            (
                "route with a metric",
                alter(route.clone(), "metric", json!(100)),
                helper_tun(),
            ),
            (
                "multipath route",
                alter(route.clone(), "nexthops", json!([{"dev": "eth-lan"}])),
                helper_tun(),
            ),
            (
                "route with a source",
                alter(route.clone(), "prefsrc", json!("10.99.0.1")),
                helper_tun(),
            ),
            (
                "route with flags",
                alter(route.clone(), "flags", json!(["onlink"])),
                helper_tun(),
            ),
            (
                "route with another protocol",
                alter(route.clone(), "protocol", json!("static")),
                helper_tun(),
            ),
            (
                "route without a protocol",
                alter(route.clone(), "protocol", Value::Null),
                helper_tun(),
            ),
            (
                "route with another scope",
                alter(route.clone(), "scope", json!("global")),
                helper_tun(),
            ),
            (
                "route without a scope",
                alter(route.clone(), "scope", Value::Null),
                helper_tun(),
            ),
            (
                "route in the local table",
                alter(route.clone(), "table", json!("local")),
                helper_tun(),
            ),
            (
                "discarded route",
                alter(route.clone(), "type", json!("blackhole")),
                helper_tun(),
            ),
            ("route over an absent link", route.clone(), vec![]),
            (
                "link with another alias",
                route.clone(),
                vec![helper_link("vpnt3", 12, Some("foreign"), true)],
            ),
            (
                "link without an alias",
                route.clone(),
                vec![helper_link("vpnt3", 12, None, true)],
            ),
            ("link that is not a tun", route.clone(), vec![no_kind]),
            ("link that is a tap", route.clone(), vec![tap]),
            (
                "link that is not up",
                route.clone(),
                vec![helper_link("vpnt3", 12, Some("vpnt-helper"), false)],
            ),
            (
                "two links under the name",
                route.clone(),
                vec![
                    tun.clone(),
                    helper_link("vpnt3", 13, Some("vpnt-helper"), true),
                ],
            ),
            (
                "index shared with the PPP link",
                route.clone(),
                vec![helper_link("vpnt3", 9, Some("vpnt-helper"), true)],
            ),
            (
                "link without an index",
                route.clone(),
                vec![helper_link("vpnt3", 0, Some("vpnt-helper"), true)],
            ),
        ] {
            let error =
                active_proof_beside(route, links).expect_err(&format!("{label} must be refused"));
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps a host route",
                "{label}"
            );
        }
    }

    #[test]
    fn a_route_equal_to_the_local_address_or_to_an_approved_one_is_refused() {
        // Equal prefixes do not nest: the helper route over the very host
        // address is a duplicate, not the kernel's longest-prefix case.
        let error = active_proof_beside(helper_route(LOCAL, "vpnt3"), helper_tun()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
        // The same destination as an approved route still collides, whoever
        // installed it.
        let error =
            active_proof_beside(helper_route("10.20.0.0/16", "vpnt3"), helper_tun()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "VPN route /16 collides with an existing route on vpnt3"
        );
        assert_eq!(route_refusal(&error), Some(RouteRefusal::DestinationTaken));
    }

    #[test]
    fn a_helper_route_capturing_the_transport_or_the_dns_server_is_refused() {
        // The path to the gateway would run into the OpenVPN tunnel: the
        // egress proof keeps the session's transport on a physical device.
        let error =
            active_proof_beside(helper_route("192.0.0.0/8", "vpnt3"), helper_tun()).unwrap_err();
        assert_eq!(error.to_string(), "egress is a VPN link");
        // A route of the tunnel that takes a published server away from the
        // approved route stays the TunnelVision refusal.
        let error =
            active_proof_beside(helper_route("10.20.1.0/24", "vpnt3"), helper_tun()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "VPN route /16 is shadowed by a non-connected route /24 on vpnt3"
        );
        assert_eq!(
            route_refusal(&error),
            Some(RouteRefusal::ShadowedNonConnected)
        );
    }

    /// The admission's authorization to nest under one corroborated helper
    /// route, as the claim and the inventory of that moment recorded it.
    fn nested_under(destination: &str, owner: &str, ifindex: u32) -> NestedRoute {
        NestedRoute {
            destination: prefix(destination).unwrap(),
            owner: owner.into(),
            ifindex,
        }
    }

    /// Plan with a grant the caller prepared (its `shared_vip` and `nested`
    /// are the admission's evidence) and save the receipt like the launcher.
    fn plan_grant(fixture: &Fixture, grant: &Grant) -> Receipt {
        let guard = fixture.guard();
        let receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, grant)
            .unwrap();
        receipt.save(&fixture.directory, &guard).unwrap();
        receipt
    }

    /// A session whose plan, apply and confirmation all ran with the helper's
    /// pushed /8 already in the table: the Serpro order the real test found.
    fn nested_setup(nested: Vec<NestedRoute>) -> (Fixture, Receipt, Grant) {
        let fixture = Fixture::new();
        let entry = entry(
            &["10.20.0.0/16", "172.20.0.0/16"],
            &["172.20.1.53"],
            &["corp.example"],
        );
        let helper = LeaseClaim {
            name: "vpnt0".into(),
            kind: LeaseKind::Openvpn,
            scope: LeaseScope {
                routes: vec![published_range("10.0.0.0/8")],
                tun_ifindex: Some(7),
                ..LeaseScope::default()
            },
        };
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.nest_helper_routes(nested);
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt0"));
            kernel
                .links
                .push(helper_link("vpnt0", 7, Some("vpnt-helper"), true));
        }
        let mut receipt = plan_grant(&fixture, &grant);
        up(&fixture);
        fixture
            .network
            .apply(
                &fixture.guard(),
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16), ("172.20.0.0", 16)], &["172.20.1.53"]),
                &Scope {
                    entry: &entry,
                    grant: &grant,
                    siblings: &[helper],
                },
                &SetupCancellation::default(),
            )
            .unwrap();
        (fixture, receipt, grant)
    }

    #[test]
    fn an_authorized_helper_route_keeps_the_plan_the_setup_and_the_tunnel_lookups() {
        // The helper's /8 covers the approved range and the delivered
        // destination before the PPP link exists. The session is planned over
        // its whole approved range, installs its own route and resolver state,
        // and the lookups the writer runs select the PPP link: the kernel's
        // longest prefix keeps the narrower rows of both tunnels on top.
        let (fixture, receipt, grant) = nested_setup(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
        assert!(receipt.confirmed);
        assert_eq!(
            fixture.kernel.lock().unwrap().routes,
            ["10.20.0.0/16", "172.20.0.0/16"]
        );
        assert_eq!(
            fixture.kernel.lock().unwrap().dns,
            ["172.20.1.53"],
            "the session publishes its own DNS beside the sibling"
        );
        // The probe address is the one the helper's /8 also covers: the lookup
        // selected the tunnel, or the apply would have refused.
        assert_eq!(probes(&fixture), ["10.20.0.0", "172.20.0.0"]);
        // The confirmed proof stands with the sibling in place, and it writes
        // nothing of its own while proving.
        let mark = fixture.ops().len();
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
        let writes = fixture.writes_since(mark);
        assert!(writes.is_empty(), "the proof issued a write: {writes:?}");
    }

    #[test]
    fn an_authorized_helper_route_cannot_replace_the_proven_local_host_route() {
        let (fixture, receipt, grant) = nested_setup(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
        fixture.kernel.lock().unwrap().local_route = false;
        let _guard = fixture.guard();

        let error = active_proof(&fixture, &receipt, &grant, None).unwrap_err();
        assert!(local_scope_overlap(&error), "{error}");
    }

    #[test]
    fn the_teardown_of_a_nested_session_touches_no_row_of_the_helper() {
        // Losing the Appliance leaves the Serpro tunnel exactly as it was: the
        // cleanup names only this session's routes, never the sibling's row or
        // link, and the sibling's route keeps its own traffic.
        let (fixture, receipt, _) = nested_setup(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
        let sibling = {
            let kernel = fixture.kernel.lock().unwrap();
            (kernel.foreign.clone(), kernel.links.clone())
        };
        let mark = fixture.ops().len();
        let guard = fixture.guard();
        fixture
            .network
            .clean(&guard, &fixture.directory, &receipt)
            .unwrap();
        let writes = fixture.writes_since(mark);
        let mut removed: Vec<String> = writes
            .iter()
            .filter(|op| op.contains(" route del "))
            .cloned()
            .collect();
        removed.sort_unstable();
        assert_eq!(
            removed,
            [
                format!(
                    "{IP} -4 route del 10.20.0.0/16 dev {NAME} table main proto boot scope link"
                ),
                format!(
                    "{IP} -4 route del 172.20.0.0/16 dev {NAME} table main proto boot scope link"
                ),
            ],
            "the teardown removed more than this session's own route: {writes:?}"
        );
        assert!(
            !writes.iter().any(|op| op.contains("vpnt0")),
            "the teardown touched the sibling: {writes:?}"
        );
        let kernel = fixture.kernel.lock().unwrap();
        assert_eq!(kernel.foreign, sibling.0);
        assert_eq!(kernel.links, sibling.1);
        assert!(kernel.routes.is_empty());
    }

    #[test]
    fn a_nested_helper_route_the_sibling_claim_does_not_publish_is_refused_before_ppp() {
        // The claim authorizes one destination; the kernel row covers another.
        // A broader route that only the live FIB shows is not covered by an
        // authorization for a different one, so the plan fails closed.
        let fixture = Fixture::new();
        let mut grant = fixture.grant();
        grant.nest_helper_routes(vec![nested_under("10.98.0.0/16", "vpnt0", 7)]);
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt0"));
            kernel
                .links
                .push(helper_link("vpnt0", 7, Some("vpnt-helper"), true));
        }
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
        assert!(local_scope_overlap(&error));
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn a_nested_helper_route_is_refused_unless_the_link_is_the_claimed_one() {
        // The device the row goes out over is the one the claim names, by name
        // and by index: a renamed, replaced or unrelated interface keeps the
        // refusal even with the claim's destination in the table.
        for (label, route, links) in [
            (
                "another interface",
                helper_route("10.0.0.0/8", "vpnt9"),
                vec![helper_link("vpnt9", 7, Some("vpnt-helper"), true)],
            ),
            (
                "another index",
                helper_route("10.0.0.0/8", "vpnt0"),
                vec![helper_link("vpnt0", 12, Some("vpnt-helper"), true)],
            ),
            (
                "the tun is gone",
                helper_route("10.0.0.0/8", "vpnt0"),
                vec![helper_link("vpnt0", 7, Some("vpnt-helper"), false)],
            ),
            (
                "an unclaimed interface",
                helper_route("10.0.0.0/8", "vpnt0"),
                vec![helper_link("vpnt0", 7, Some("other"), true)],
            ),
        ] {
            let fixture = Fixture::new();
            let mut grant = fixture.grant();
            grant.nest_helper_routes(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                kernel.foreign.push(route);
                kernel.links = links;
            }
            let error = fixture
                .network
                .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps a host route",
                "{label}"
            );
            assert!(!fixture.directory.join(RECEIPT).exists(), "{label}");
            assert!(fixture.writes().is_empty(), "{label}");
        }
    }

    #[test]
    fn an_authorized_helper_route_does_not_excuse_the_sibling_s_other_rows() {
        // Only the authorized destination nests. A second row of the very same
        // helper, narrower than the approved range, would take part of the
        // range the gateway can be assigned a local address from: no generic
        // exemption for the helper's /8 hides it.
        let fixture = Fixture::new();
        let mut grant = fixture.grant();
        grant.nest_helper_routes(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt0"));
            kernel.foreign.push(helper_route("10.99.0.128/25", "vpnt0"));
            kernel
                .links
                .push(helper_link("vpnt0", 7, Some("vpnt-helper"), true));
        }
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Fortinet local scope overlaps a host route"
        );
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn an_authorized_helper_route_still_refuses_egress_capture_and_dns_shadowing() {
        // The exception is destination precedence and nothing else: the path to
        // the gateway, the protected addresses and the path to a published DNS
        // server keep every rule they had, with the authorization in place.
        let refused = |extra: Value, message: &str| {
            let fixture = Fixture::new();
            let entry = entry(&["10.20.0.0/16"], &["10.20.1.53"], &["corp.example"]);
            let mut grant = Grant::from_entry(&entry).unwrap();
            grant.nest_helper_routes(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt0"));
                kernel.foreign.push(extra);
                kernel
                    .links
                    .push(helper_link("vpnt0", 7, Some("vpnt-helper"), true));
            }
            let planned = {
                let guard = fixture.guard();
                fixture.network.plan(&guard, GENERATION, REMOTE, &grant)
            };
            let error = match planned {
                Err(error) => error,
                Ok(mut receipt) => {
                    up(&fixture);
                    let guard = fixture.guard();
                    fixture
                        .network
                        .apply(
                            &guard,
                            &fixture.directory,
                            &mut receipt,
                            &ready(&[("10.20.0.0", 16)], &["10.20.1.53"]),
                            &Scope {
                                entry: &entry,
                                grant: &grant,
                                siblings: &[],
                            },
                            &SetupCancellation::default(),
                        )
                        .unwrap_err()
                }
            };
            assert!(error.to_string().starts_with(message), "{error}");
            assert!(fixture.writes().is_empty(), "{message}");
        };
        // The transport would run into the helper tunnel.
        refused(helper_route("192.0.0.0/8", "vpnt0"), "egress is a VPN link");
        // A published server would lose its path to the tunnel: the exception
        // on the sibling's destination does not cover a host network that
        // takes the server away from the approved route.
        refused(
            connected("10.20.1.0/24", "eth-lan"),
            "VPN DNS server is shadowed by a more specific route /24 on eth-lan",
        );
        // A hop of a sibling route inside the approved range is capture.
        refused(
            helper_route("10.99.0.0/26", "vpnt0"),
            "Fortinet local scope overlaps a host route",
        );
    }

    #[test]
    fn the_nested_authorization_reserves_the_same_scope_as_any_other_attempt() {
        // Nesting under a sibling is not a narrower reservation: the attempt
        // still stands for its approved destinations, its whole local range and
        // the technical peer, so a third writer cannot take what this session
        // is about to install.
        let entry = entry(&["10.20.0.0/16"], &["10.20.1.53"], &["corp.example"]);
        let plain = Grant::from_entry(&entry).unwrap();
        let mut nested = Grant::from_entry(&entry).unwrap();
        nested.nest_helper_routes(vec![nested_under("10.0.0.0/8", "vpnt0", 7)]);
        assert_eq!(
            plain.admission_scope().unwrap(),
            nested.admission_scope().unwrap()
        );
    }

    #[test]
    fn the_preflight_scope_beside_a_helper_drops_the_ceiling_and_nothing_else() {
        // What a session is certain to install stays reserved: the range it will
        // hold, the technical peer, its transports and its fixed DNS servers, and
        // the DNS domains. Only the approved destination ceiling leaves, because
        // that range is an authorization to select from and not an effect; the
        // selection itself is held to the ceiling and to the sibling claims in
        // the apply, before the first write.
        let entry = entry(&["10.20.0.0/16"], &["10.20.1.53"], &["corp.example"]);
        let grant = Grant::from_entry(&entry).unwrap();
        let full = grant.admission_scope().unwrap();
        let deferred = grant.admission_scope_without_destinations().unwrap();
        let routes = |scope: &LeaseScope| -> Vec<String> {
            scope
                .routes
                .iter()
                .map(|route| format!("{}/{}", route.network(), route.prefix()))
                .collect()
        };
        assert_eq!(
            routes(&full),
            ["10.20.0.0/16", "10.99.0.0/24", "169.254.2.1/32"]
        );
        assert_eq!(routes(&deferred), ["10.99.0.0/24", "169.254.2.1/32"]);
        assert_eq!(deferred.gateways, full.gateways);
        assert_eq!(deferred.dns_domains, full.dns_domains);
        assert_eq!(deferred.default_dns, full.default_dns);
    }

    /// One physical gateway of a sibling claim.
    fn endpoint(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    /// The Serpro-and-Cluster order as one flow: the plan, the PPP link, and the
    /// apply of the gateway's real selection beside the refreshed claims. The
    /// ceilings hold the destination of the helper tunnel, the corner of it the
    /// helper keeps, and the /24 the IPsec sibling already installed; the
    /// selection the gateway hands out avoids that /24 and the corner. The grant
    /// carries no nesting of its own, so any exception the install uses has to
    /// come from the claim and the snapshot. `foreign` and `links` say what the
    /// kernel holds when the install looks, which is what the negative cases
    /// change.
    fn beside_selection(
        delivered: &[(&str, u8)],
        foreign: Vec<Value>,
        links: Vec<Value>,
        siblings: &[LeaseClaim],
    ) -> (Fixture, Receipt, io::Result<()>) {
        let fixture = Fixture::new();
        let entry = entry(
            &["198.51.100.0/23", "198.51.102.0/24"],
            &["198.51.101.53"],
            &["appliance.example"],
        );
        let grant = Grant::from_entry(&entry).unwrap();
        assert!(grant.nested.is_empty(), "the admission recorded a nesting");
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign = foreign;
            kernel.links = links;
        }
        let mut receipt = plan_grant(&fixture, &grant);
        up(&fixture);
        let result = fixture.network.apply(
            &fixture.guard(),
            &fixture.directory,
            &mut receipt,
            &ready(delivered, &["198.51.101.53"]),
            &Scope {
                entry: &entry,
                grant: &grant,
                siblings,
            },
            &SetupCancellation::default(),
        );
        (fixture, receipt, result)
    }

    /// The helper claim: one broad destination covering this session's selection,
    /// a second row in a corner of the same ceiling, its own egress and its own
    /// routing domain.
    fn serpro_claim() -> LeaseClaim {
        LeaseClaim {
            name: "vpnt0".into(),
            kind: LeaseKind::Openvpn,
            scope: LeaseScope {
                routes: vec![
                    published_range("198.51.100.0/24"),
                    published_range("198.51.100.224/28"),
                ],
                gateways: vec![endpoint("203.0.113.1")],
                dns_domains: vec!["serpro.example".into()],
                tun_ifindex: Some(7),
                ..Default::default()
            },
        }
    }

    /// The IPsec sibling: a /24 one of the approved ceilings contains, a negotiated
    /// address of its own outside the approved local range, its own egress and
    /// domain.
    fn cluster_claim() -> LeaseClaim {
        LeaseClaim {
            name: "vpnt1".into(),
            kind: LeaseKind::Ipsec,
            scope: LeaseScope {
                routes: vec![
                    published_range("198.51.102.0/24"),
                    published_range("198.51.102.7/32"),
                ],
                gateways: vec![endpoint("203.0.113.2")],
                dns_domains: vec!["cluster.example".into()],
                ..LeaseScope::default()
            },
        }
    }

    /// The rows of the two siblings as the kernel holds them: the helper's broad
    /// destination, the corner of the same ceiling, the connected network of the
    /// IPsec sibling, and the up tun the helper claim names by index.
    fn helper_table() -> (Vec<Value>, Vec<Value>) {
        (
            vec![
                helper_route("198.51.100.0/24", "vpnt0"),
                helper_route("198.51.100.224/28", "vpnt0"),
                connected("198.51.102.0/24", "vpnti1"),
            ],
            vec![helper_link("vpnt0", 7, Some("vpnt-helper"), true)],
        )
    }

    /// The cluster's row alone, as the kernel holds it.
    fn cluster_table() -> (Vec<Value>, Vec<Value>) {
        (vec![connected("198.51.102.0/24", "vpnti1")], Vec::new())
    }

    /// The selection every case here delivers, except where a case says otherwise.
    const NESTED_SELECTION: [(&str, u8); 2] = [("198.51.100.0", 25), ("198.51.101.0", 24)];

    #[test]
    fn a_selection_nested_under_an_active_helper_route_installs_beside_a_distinct_address() {
        // The order the real host showed: the helper tunnel was up first, with
        // the destination this session's gateway also hands out, and the IPsec
        // sibling took an address elsewhere. The delivered /25 is strictly inside
        // the helper's /24, so the kernel's longest prefix keeps this session on
        // top of that row and the corner /28 of the same ceiling stays with the
        // helper. No nesting was authorized at the gate: the install proves the
        // row itself, in the snapshot it reads for its own check.
        let (rows, links) = helper_table();
        let expected = rows.clone();
        let siblings = [serpro_claim(), cluster_claim()];
        let (fixture, receipt, result) =
            beside_selection(&NESTED_SELECTION, rows, links, &siblings);
        result.unwrap();
        assert!(receipt.confirmed);
        {
            let kernel = fixture.kernel.lock().unwrap();
            assert_eq!(
                kernel.routes,
                ["198.51.100.0/25", "198.51.101.0/24"],
                "the install wrote more than its own selection"
            );
            assert_eq!(
                kernel.dns,
                ["198.51.101.53"],
                "the session did not publish its own resolver state"
            );
            assert_eq!(
                kernel.foreign, expected,
                "the install changed a row of a sibling"
            );
        }
        // Each destination was looked up over the tunnel, not into the helper row.
        assert_eq!(probes(&fixture), ["198.51.100.0", "198.51.101.0"]);
    }

    #[test]
    fn a_selection_outside_an_ipsec_destination_installs_beside_a_distinct_address() {
        // The order the host showed with the Cluster up alone: the sibling holds
        // a /24 that one of the approved ceilings contains and an address of its
        // own outside the approved local range, while the gateway hands out a
        // selection elsewhere in the ceilings. Nothing of the sibling is nested
        // under or shared, so the install runs on the plain comparison and writes
        // only its own routes.
        let (rows, links) = cluster_table();
        let expected = rows.clone();
        let siblings = [cluster_claim()];
        let (fixture, receipt, result) =
            beside_selection(&NESTED_SELECTION, rows, links, &siblings);
        result.unwrap();
        assert!(receipt.confirmed);
        {
            let kernel = fixture.kernel.lock().unwrap();
            assert_eq!(
                kernel.routes,
                ["198.51.100.0/25", "198.51.101.0/24"],
                "the install wrote more than its own selection"
            );
            assert_eq!(kernel.foreign, expected);
        }
    }

    #[test]
    fn a_selection_inside_an_ipsec_destination_is_refused_before_any_write() {
        // The ceiling moved the decision here, not the rule: a route the gateway
        // delivers inside the /24 the IPsec sibling installed shares a destination
        // with it, and no IPsec row can be nested under, so the install refuses
        // with the sibling present and writes nothing.
        let (rows, links) = cluster_table();
        let siblings = [cluster_claim()];
        let (fixture, _, result) = beside_selection(
            &[("198.51.102.0", 25), ("198.51.101.0", 24)],
            rows,
            links,
            &siblings,
        );
        let error = result.expect_err("a route inside the sibling must refuse the install");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    #[test]
    fn a_nested_selection_without_the_helper_row_is_refused_before_any_write() {
        // The claim still publishes the destination, but the kernel no longer
        // shows the helper's row over the tun the claim names. What the admission
        // knew cannot excuse it: the install refuses with the sibling present and
        // writes nothing. The control is the case above — same claims, same
        // selection, with the row in place.
        let (mut rows, links) = helper_table();
        rows.remove(0);
        let siblings = [serpro_claim(), cluster_claim()];
        let (fixture, _, result) = beside_selection(&NESTED_SELECTION, rows, links, &siblings);
        let error = result.expect_err("a sibling row that is gone must refuse the install");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    #[test]
    fn a_nested_selection_on_a_replaced_helper_link_is_refused_before_any_write() {
        // The row is in the table and the tun is up, but the device no longer
        // carries the helper's alias: the link the claim names is not the one the
        // kernel shows, so the row says nothing about that sibling.
        let (rows, _) = helper_table();
        let links = vec![helper_link("vpnt0", 7, Some("something-else"), true)];
        let siblings = [serpro_claim(), cluster_claim()];
        let (fixture, _, result) = beside_selection(&NESTED_SELECTION, rows, links, &siblings);
        let error = result.expect_err("a replaced link must refuse the install");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    #[test]
    fn a_nested_selection_on_a_helper_link_of_another_index_is_refused_before_any_write() {
        // The device the claim names by index is part of the proof: the row runs
        // over the claimed name with the helper's alias, but the live index is
        // another one, so the kernel holds a different link than the claim.
        let (rows, _) = helper_table();
        let links = vec![helper_link("vpnt0", 12, Some("vpnt-helper"), true)];
        let siblings = [serpro_claim(), cluster_claim()];
        let (fixture, _, result) = beside_selection(&NESTED_SELECTION, rows, links, &siblings);
        let error = result.expect_err("a replaced index must refuse the install");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    #[test]
    fn a_selection_sharing_the_helper_destination_is_refused_before_any_write() {
        // Strictly narrower is the whole rule: the gateway handing out the very
        // destination the helper already holds is a shared destination, not a
        // nesting, and the kernel row the install reads names it.
        let (mut rows, links) = helper_table();
        rows.remove(1); // the corner is not what this case is about
        let siblings = [serpro_claim(), cluster_claim()];
        let (fixture, _, result) = beside_selection(
            &[("198.51.100.0", 24), ("198.51.101.0", 24)],
            rows,
            links,
            &siblings,
        );
        let error = result.expect_err("a shared destination must refuse the install");
        assert_eq!(
            route_refusal(&error),
            Some(RouteRefusal::DestinationTaken),
            "{error}"
        );
        assert!(fixture.writes().is_empty(), "{:?}", fixture.writes());
    }

    /// One published range of a sibling claim, from its canonical text.
    fn published_range(text: &str) -> RouteRange {
        let (network, prefix) = text.split_once('/').unwrap();
        RouteRange::new(network.parse().unwrap(), prefix.parse().unwrap()).unwrap()
    }

    #[test]
    fn a_nested_route_is_authorized_only_by_a_claim_that_names_its_tunnel() {
        // The authorization is built from the claim: another kind of sibling,
        // a claim whose tun index is missing, or a route that is not strictly
        // broader than the candidate's own range gives no exception at all.
        let claim = |kind: LeaseKind, routes: &[&str], ifindex: Option<u32>| LeaseClaim {
            name: "vpnt0".into(),
            kind,
            scope: LeaseScope {
                routes: routes.iter().map(|route| published_range(route)).collect(),
                tun_ifindex: ifindex,
                ..LeaseScope::default()
            },
        };
        let candidate = published_range("10.99.0.0/24");
        let published = |text: &str| published_range(text);
        assert_eq!(
            NestedRoute::new(
                &claim(LeaseKind::Openvpn, &["10.0.0.0/8"], Some(7)),
                &published("10.0.0.0/8"),
                &candidate
            ),
            Some(NestedRoute {
                destination: prefix("10.0.0.0/8").unwrap(),
                owner: "vpnt0".into(),
                ifindex: 7
            })
        );
        for (label, claim, published) in [
            (
                "the sibling is not a helper tunnel",
                claim(LeaseKind::Ipsec, &["10.0.0.0/8"], None),
                published("10.0.0.0/8"),
            ),
            (
                "the claim names no tun",
                claim(LeaseKind::Openvpn, &["10.0.0.0/8"], None),
                published("10.0.0.0/8"),
            ),
            (
                "the sibling route is the same destination",
                claim(LeaseKind::Openvpn, &["10.99.0.0/24"], Some(7)),
                published("10.99.0.0/24"),
            ),
            (
                "the sibling route sits under the candidate",
                claim(LeaseKind::Openvpn, &["10.99.0.128/25"], Some(7)),
                published("10.99.0.128/25"),
            ),
            (
                "the sibling route is disjoint",
                claim(LeaseKind::Openvpn, &["10.98.0.0/16"], Some(7)),
                published("10.98.0.0/16"),
            ),
        ] {
            assert_eq!(
                NestedRoute::new(&claim, &published, &candidate),
                None,
                "{label}"
            );
        }
    }

    #[test]
    fn the_appliance_proof_stands_with_the_helper_route_and_with_the_cluster_gone() {
        // The Serpro tunnel is admitted last, while the Appliance is
        // established and shares its address with the Cluster. The proof of
        // the Appliance must stand with the nested route present, and it
        // must keep standing after the Cluster disconnects: the validation
        // never depends on the brother still being there.
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.pin_shared_vip(shared.clone()).unwrap();
        let guard = fixture.guard();
        let mut receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, &grant)
            .unwrap();
        let sibling = LeaseClaim {
            name: shared.generation,
            kind: LeaseKind::Ipsec,
            scope: lease_scope(
                [(shared.address, 32)],
                ["192.0.2.21".parse().unwrap()],
                vec![],
            ),
        };
        up(&fixture);
        fixture
            .network
            .apply(
                &guard,
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &Scope {
                    entry: &entry,
                    grant: &grant,
                    siblings: &[sibling],
                },
                &SetupCancellation::default(),
            )
            .unwrap();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt3"));
            kernel
                .links
                .push(helper_link("vpnt3", 12, Some("vpnt-helper"), true));
        }
        let active = ActiveScope::from_proven(&receipt, &grant).unwrap();
        fixture.network.fib_clear(&receipt, &active).unwrap();
        // The Cluster disconnects: its local route for the shared address is
        // gone from the snapshot. Only the Appliance's own proof remains.
        fixture.kernel.lock().unwrap().foreign.remove(0);
        fixture.network.fib_clear(&receipt, &active).unwrap();
    }

    #[test]
    fn a_pinned_local_address_keeps_its_proof_when_the_cluster_never_arrives() {
        // The same case for a Fortinet whose shared address is already
        // proven as /32 while no XFRM link of the Cluster is present at all.
        let fixture = Fixture::new();
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant
            .pin_shared_vip(SharedVip {
                address: LOCAL.parse().unwrap(),
                interface: "vpnti1".into(),
                ifindex: 8,
                if_id: 1,
                generation: "fedcba9876543210fedcba9876543210".into(),
            })
            .unwrap();
        let mut receipt;
        {
            let guard = fixture.guard();
            receipt = fixture
                .network
                .plan(&guard, GENERATION, REMOTE, &grant)
                .unwrap();
            up(&fixture);
            fixture
                .network
                .apply(
                    &guard,
                    &fixture.directory,
                    &mut receipt,
                    &ready(&[("10.20.0.0", 16)], &[]),
                    &Scope {
                        entry: &entry,
                        grant: &grant,
                        siblings: &[],
                    },
                    &SetupCancellation::default(),
                )
                .unwrap();
        }
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign.push(helper_route("10.0.0.0/8", "vpnt3"));
            kernel
                .links
                .push(helper_link("vpnt3", 12, Some("vpnt-helper"), true));
        }
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
    }

    /// The host state a Cluster leaves for one identity: the host row of the
    /// address it holds on its own link, the marked XFRM link, and the address
    /// row of the host inventory. What the round reads afterwards is the same
    /// state an admission reads, minus the lock it cannot take.
    fn establish_cluster(fixture: &Fixture, identity: &SharedVip, alias: &str) {
        let mut kernel = fixture.kernel.lock().unwrap();
        kernel.foreign.push(json!({
            "dst": identity.address, "dev": identity.interface, "table": "local",
            "type": "local", "protocol": "kernel", "scope": "host",
            "prefsrc": identity.address, "flags": []
        }));
        kernel.links.push(cluster_link(identity, alias));
        kernel.host_addresses.push(json!({
            "ifindex": identity.ifindex,
            "addr_info": [{ "family": "inet", "local": identity.address, "prefixlen": 32 }]
        }));
    }

    /// The marked XFRM link of a Cluster: name, index, alias of its generation
    /// and the XFRM interface id its receipt reserves.
    fn cluster_link(identity: &SharedVip, alias: &str) -> Value {
        json!({
            "ifname": identity.interface, "ifindex": identity.ifindex, "ifalias": alias,
            "flags": ["UP"], "link": "eth-fixture",
            "linkinfo": {
                "info_kind": "xfrm",
                "info_data": { "if_id": format!("0x{:x}", identity.if_id) }
            }
        })
    }

    #[test]
    fn a_live_cluster_identity_exempts_its_own_row_on_its_own_xfrm_link() {
        // The Cluster arrived after this session was admitted, so nothing was
        // shared at the admission: the row of the session's own address on the
        // sibling's link stands or falls on the identity this round brings.
        let identity = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let alias = format!("vpnt:{}", identity.generation);
        let (fixture, receipt, grant) = proof_fixture();
        establish_cluster(&fixture, &identity, &alias);
        let mark = fixture.ops().len();
        let _guard = fixture.guard();
        active_proof_with(
            &fixture,
            &receipt,
            &grant,
            SiblingAuthority::Live(Some(&identity)),
            None,
        )
        .expect("the row of the identity the round reads is that sibling's own");
        assert!(fixture.writes_since(mark).is_empty());
    }

    #[test]
    fn a_live_cluster_identity_exempts_nothing_the_kernel_cannot_confirm() {
        let identity = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let alias = format!("vpnt:{}", identity.generation);
        // Each of these is the row of an address beside a link that no longer
        // answers to the identity the record names. The alias is not enough:
        // only an XFRM interface answering to the reserved id is that sibling.
        let cases: Vec<(&str, Value)> = vec![
            (
                "a plain device wearing the alias",
                json!({"ifname": identity.interface, "ifindex": identity.ifindex,
                       "ifalias": &alias, "flags": ["UP"]}),
            ),
            (
                "a device of another kind",
                json!({"ifname": identity.interface, "ifindex": identity.ifindex,
                       "ifalias": &alias, "flags": ["UP"],
                       "linkinfo": {"info_kind": "tun"}}),
            ),
            (
                "the XFRM id of another interface",
                json!({"ifname": identity.interface, "ifindex": identity.ifindex,
                       "ifalias": &alias, "flags": ["UP"],
                       "linkinfo": {"info_kind": "xfrm", "info_data": {"if_id": "0x9"}}}),
            ),
            (
                "the alias of another generation",
                json!({"ifname": identity.interface, "ifindex": identity.ifindex,
                       "ifalias": "vpnt:00000000000000000000000000000000", "flags": ["UP"],
                       "linkinfo": {"info_kind": "xfrm", "info_data": {"if_id": "0x1"}}}),
            ),
            (
                "a link that is not up",
                json!({"ifname": identity.interface, "ifindex": identity.ifindex,
                       "ifalias": &alias, "flags": [],
                       "linkinfo": {"info_kind": "xfrm", "info_data": {"if_id": "0x1"}}}),
            ),
            (
                "the link of another index",
                json!({"ifname": identity.interface, "ifindex": 12, "ifalias": &alias,
                       "flags": ["UP"],
                       "linkinfo": {"info_kind": "xfrm", "info_data": {"if_id": "0x1"}}}),
            ),
        ];
        for (state, link) in cases {
            let (fixture, receipt, grant) = proof_fixture();
            establish_cluster(&fixture, &identity, &alias);
            let mark = fixture.ops().len();
            fixture.kernel.lock().unwrap().links = vec![link];
            let _guard = fixture.guard();
            let error = active_proof_with(
                &fixture,
                &receipt,
                &grant,
                SiblingAuthority::Live(Some(&identity)),
                None,
            )
            .unwrap_err();
            assert!(local_scope_overlap(&error), "{state}: {error}");
            assert!(fixture.writes_since(mark).is_empty(), "{state}");
        }
    }

    #[test]
    fn a_live_view_without_the_sibling_falls_back_to_nothing_and_the_row_stays_foreign() {
        // The row is there and the live view names no owner for it: the pin of
        // an earlier admission is not evidence of who installed it now.
        let mut fixture = Fixture::new();
        let shared = add_shared_ipsec_address(&mut fixture, true);
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let mut grant = Grant::from_entry(&entry).unwrap();
        grant.pin_shared_vip(shared.clone()).unwrap();
        let guard = fixture.guard();
        let mut receipt = fixture
            .network
            .plan(&guard, GENERATION, REMOTE, &grant)
            .unwrap();
        up(&fixture);
        fixture
            .network
            .apply(
                &guard,
                &fixture.directory,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &Scope {
                    entry: &entry,
                    grant: &grant,
                    siblings: &[LeaseClaim {
                        name: shared.generation.clone(),
                        kind: LeaseKind::Ipsec,
                        scope: lease_scope(
                            [(shared.address, 32)],
                            ["192.0.2.21".parse().unwrap()],
                            vec![],
                        ),
                    }],
                },
                &SetupCancellation::default(),
            )
            .unwrap();
        drop(guard);
        let active = ActiveScope::from_proven(&receipt, &grant).unwrap();
        let _guard = fixture.guard();
        let error = fixture
            .network
            .prove_active_scope(&receipt, &active, SiblingAuthority::Live(None), None, None)
            .unwrap_err();
        assert!(
            local_scope_overlap(&error),
            "a row with no live owner is a foreign row: {error}"
        );
        // The same row gone, and the round needs no exception at all: the
        // session proves itself, with or without a live view.
        let mut kernel = fixture.kernel.lock().unwrap();
        kernel.foreign.clear();
        kernel.links.clear();
        kernel.host_addresses.clear();
        drop(kernel);
        fixture
            .network
            .prove_active_scope(&receipt, &active, SiblingAuthority::Live(None), None, None)
            .expect("the session proves itself with the sibling gone");
    }

    #[test]
    fn a_live_identity_of_another_address_authorizes_no_row_of_this_one() {
        let alias = "vpnt:fedcba9876543210fedcba9876543210".to_string();
        let mut kernel_identity = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let (fixture, receipt, grant) = proof_fixture();
        establish_cluster(&fixture, &kernel_identity, &alias);
        // The same link, the same alias, another address: the exemption names
        // one address, and this session holds a different one.
        kernel_identity.address = "10.99.0.3".parse().unwrap();
        let _guard = fixture.guard();
        let error = active_proof_with(
            &fixture,
            &receipt,
            &grant,
            SiblingAuthority::Live(Some(&kernel_identity)),
            None,
        )
        .unwrap_err();
        assert!(local_scope_overlap(&error), "{error}");
    }

    #[test]
    fn a_sibling_row_outside_the_local_table_is_foreign_under_a_live_identity() {
        let identity = SharedVip {
            address: LOCAL.parse().unwrap(),
            interface: "vpnti1".into(),
            ifindex: 8,
            if_id: 1,
            generation: "fedcba9876543210fedcba9876543210".into(),
        };
        let alias = format!("vpnt:{}", identity.generation);
        let (fixture, receipt, grant) = proof_fixture();
        establish_cluster(&fixture, &identity, &alias);
        // The same destination, prefix and source in another table is not the
        // kernel's host route of that address: the exemption is for the row the
        // kernel itself installs for a local address, table included.
        fixture.kernel.lock().unwrap().foreign = vec![json!({
            "dst": identity.address, "dev": identity.interface, "table": "main",
            "type": "unicast", "protocol": "boot", "scope": "global",
            "prefsrc": identity.address, "flags": []
        })];
        let _guard = fixture.guard();
        let error = active_proof_with(
            &fixture,
            &receipt,
            &grant,
            SiblingAuthority::Live(Some(&identity)),
            None,
        )
        .unwrap_err();
        assert!(local_scope_overlap(&error), "{error}");
    }

    /// A connected network of the host, as the kernel lists it.
    fn connected(dst: &str, dev: &str) -> Value {
        json!({
            "dst": dst, "dev": dev, "type": "unicast", "table": "main",
            "protocol": "kernel", "scope": "link"
        })
    }

    /// The local table entry of a host address or of its broadcast.
    fn host_entry(dst: &str, dev: &str, kind: &str) -> Value {
        json!({
            "dst": dst, "dev": dev, "type": kind, "table": "local", "protocol": "kernel"
        })
    }

    /// Plan and apply one approved route beside the host's existing routes.
    fn apply_beside(
        approved: &str,
        existing: Vec<Value>,
        wrong_tunnel_path: bool,
    ) -> (Fixture, Receipt, io::Result<()>) {
        let fixture = Fixture::new();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.foreign = existing;
            kernel.wrong_tunnel_path = wrong_tunnel_path;
        }
        let mut receipt = fixture.plan();
        up(&fixture);
        let (network, length) = approved.split_once('/').unwrap();
        let result = apply(
            &fixture,
            &mut receipt,
            &ready(&[(network, length.parse().unwrap())], &[]),
            &entry(&[approved], &[], &[]),
        );
        (fixture, receipt, result)
    }

    /// The tunnel destinations looked up after the routes were installed.
    fn probes(fixture: &Fixture) -> Vec<String> {
        let lookup = format!("{IP} -4 -j route get ");
        fixture
            .ops()
            .iter()
            .filter_map(|op| op.strip_prefix(&lookup))
            .filter(|dst| *dst != REMOTE.to_string())
            .map(str::to_owned)
            .collect()
    }

    fn assert_applied(fixture: &Fixture, receipt: &Receipt, approved: &str) {
        assert!(receipt.confirmed);
        assert_eq!(fixture.kernel.lock().unwrap().routes, [approved]);
        assert!(!fixture.writes().iter().any(|op| op.contains(" route del ")));
    }

    #[test]
    fn a_wide_private_route_coexists_with_the_container_networks_inside_it() {
        let (fixture, receipt, result) = apply_beside(
            "172.16.0.0/12",
            vec![
                connected("172.17.0.0/16", "docker0"),
                connected("172.18.0.0/16", "br-fixture"),
                host_entry("172.17.0.1", "docker0", "local"),
                host_entry("172.17.255.255", "docker0", "broadcast"),
                host_entry("172.18.0.1", "br-fixture", "local"),
            ],
            false,
        );
        result.unwrap();
        assert_applied(&fixture, &receipt, "172.16.0.0/12");
        assert_eq!(probes(&fixture), ["172.16.0.0"]);
    }

    #[test]
    fn a_route_holding_two_lans_is_applied_and_probed_outside_them() {
        let (fixture, receipt, result) = apply_beside(
            "192.168.0.0/16",
            vec![
                connected("192.168.0.0/24", "eth-lan"),
                connected("192.168.1.0/24", "wlan-fixture"),
                host_entry("192.168.1.20", "wlan-fixture", "local"),
            ],
            false,
        );
        result.unwrap();
        assert_applied(&fixture, &receipt, "192.168.0.0/16");
        // The smallest address that no more specific route takes.
        assert_eq!(probes(&fixture), ["192.168.2.0"]);
    }

    #[test]
    fn a_broader_existing_route_coexists_with_the_approved_one() {
        let mut routed = connected("172.0.0.0/8", "eth-lan");
        routed["protocol"] = json!("static");
        routed["gateway"] = json!("192.0.2.1");
        for existing in [connected("172.0.0.0/8", "eth-lan"), routed] {
            let (fixture, receipt, result) = apply_beside("172.20.0.0/16", vec![existing], false);
            result.unwrap();
            assert_applied(&fixture, &receipt, "172.20.0.0/16");
            assert_eq!(probes(&fixture), ["172.20.0.0"]);
        }
    }

    /// Shapes of the main table that would steer part of an approved route away
    /// from the tunnel.
    fn not_connected(dst: &str, dev: &str) -> Vec<(String, Value)> {
        let mut shapes = Vec::new();
        for protocol in ["dhcp", "static", "boot"] {
            let mut route = connected(dst, dev);
            route["protocol"] = json!(protocol);
            route["gateway"] = json!("192.0.2.1");
            route["scope"] = json!("global");
            shapes.push((format!("{protocol} with a gateway"), route));
        }
        for (key, value) in [
            ("protocol", json!("dhcp")),
            ("protocol", json!("static")),
            ("protocol", Value::Null),
            ("scope", json!("global")),
            ("scope", Value::Null),
            ("gateway", json!("192.0.2.1")),
            ("nexthops", json!([{"dev": "eth-lan"}])),
            ("via", json!({"family": "inet6", "host": "fe80::1"})),
            ("encap", json!({"type": "mpls"})),
        ] {
            let mut route = connected(dst, dev);
            route[key] = value.clone();
            shapes.push((format!("{key} {value}"), route));
        }
        for kind in ["blackhole", "unreachable", "prohibit", "throw", "local"] {
            let mut route = connected(dst, dev);
            route["type"] = json!(kind);
            shapes.push((kind.to_owned(), route));
        }
        shapes
    }

    #[test]
    fn a_more_specific_main_route_that_is_not_a_connected_network_is_refused() {
        for (label, route) in not_connected("10.20.1.0/24", "wlan-fixture") {
            let (fixture, receipt, result) = apply_beside("10.20.0.0/16", vec![route], false);
            let error = result.expect_err(&label);
            assert_eq!(
                error.to_string(),
                "VPN route /16 is shadowed by a non-connected route /24 on wlan-fixture",
                "{label}"
            );
            assert_eq!(
                route_refusal(&error),
                Some(RouteRefusal::ShadowedNonConnected),
                "{label}"
            );
            assert!(!receipt.confirmed);
            assert_no_network_effects(&fixture);
        }
        // A route that discards traffic has no interface to name.
        let (fixture, _, result) = apply_beside(
            "10.20.0.0/16",
            vec![json!({"dst": "10.20.1.7", "type": "blackhole", "table": "main"})],
            false,
        );
        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "VPN route /16 is shadowed by a non-connected route /32 without an interface"
        );
        assert_eq!(
            route_refusal(&error),
            Some(RouteRefusal::ShadowedNonConnected)
        );
        assert_no_network_effects(&fixture);
    }

    #[test]
    fn a_connected_network_inside_the_route_coexists_as_the_kernel_lists_it() {
        let mut metric = connected("10.20.0.0/24", "wlan-fixture");
        metric["metric"] = json!(600);
        metric["prefsrc"] = json!("10.20.0.20");
        let mut down = connected("10.20.0.0/24", "br-fixture");
        down["flags"] = json!(["linkdown"]);
        let mut untyped = connected("10.20.0.0/24", "eth-lan");
        untyped.as_object_mut().unwrap().remove("type");
        untyped.as_object_mut().unwrap().remove("table");
        for route in [metric, down, untyped] {
            let (fixture, receipt, result) =
                apply_beside("10.20.0.0/16", vec![route.clone()], false);
            result.unwrap_or_else(|error| panic!("{route}: {error}"));
            assert_applied(&fixture, &receipt, "10.20.0.0/16");
        }
    }

    /// Plan and apply 10.20.0.0/16, publishing the policy's servers, beside the
    /// host's existing routes.
    fn apply_dns_beside(
        servers: &[&str],
        delivered: &[&str],
        existing: Vec<Value>,
    ) -> (Fixture, io::Result<()>) {
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().foreign = existing;
        let mut receipt = fixture.plan();
        up(&fixture);
        let result = apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], delivered),
            &entry(&["10.20.0.0/16"], servers, &["corp.example"]),
        );
        (fixture, result)
    }

    #[test]
    fn a_dns_server_taken_by_a_more_specific_route_is_refused_before_any_write() {
        const MESSAGE: &str = "VPN DNS server is shadowed by a more specific route";
        for (label, servers, delivered, existing, tail) in [
            (
                "fixed server in a connected network",
                &["10.20.9.9"][..],
                &[][..],
                connected("10.20.9.0/24", "eth-lan"),
                "/24 on eth-lan",
            ),
            (
                "gateway server in a connected network",
                &[][..],
                &["10.20.9.9"][..],
                connected("10.20.9.0/24", "eth-lan"),
                "/24 on eth-lan",
            ),
            (
                "second of two servers",
                &["10.20.0.53", "10.20.9.9"][..],
                &[][..],
                connected("10.20.9.0/24", "eth-lan"),
                "/24 on eth-lan",
            ),
            (
                "a host address",
                &["10.20.9.9"][..],
                &[][..],
                host_entry("10.20.9.9", "docker0", "local"),
                "/32 on docker0",
            ),
        ] {
            let (fixture, result) = apply_dns_beside(servers, delivered, vec![existing]);
            let error = result.expect_err(label);
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{label}");
            assert_eq!(error.to_string(), format!("{MESSAGE} {tail}"), "{label}");
            assert_eq!(
                route_refusal(&error),
                Some(RouteRefusal::DnsShadowed),
                "{label}"
            );
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn a_dns_server_reached_by_the_tunnel_is_published_beside_connected_networks() {
        let (fixture, result) = apply_dns_beside(
            &["10.20.9.9"],
            &[],
            vec![
                // Neither holds the server.
                connected("10.20.8.0/24", "eth-lan"),
                host_entry("10.20.9.8", "docker0", "local"),
                // A table that no rule reads takes nothing.
                external_route("10.20.9.0/24", "100"),
                // Broader than the accepted route: the tunnel wins.
                connected("10.20.0.0/15", "wlan-fixture"),
            ],
        );
        result.unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().dns, ["10.20.9.9"]);
    }

    #[test]
    fn the_longest_accepted_route_decides_whether_a_dns_server_is_taken() {
        // A connected /20 lies inside the accepted /16 and holds the server, but
        // the accepted /24 is more specific than it.
        for (existing, accepted) in [("10.20.0.0/20", true), ("10.20.9.0/28", false)] {
            let fixture = Fixture::new();
            fixture.kernel.lock().unwrap().foreign = vec![connected(existing, "eth-lan")];
            let mut receipt = fixture.plan();
            up(&fixture);
            let result = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16), ("10.20.9.0", 24)], &[]),
                &entry(&["10.20.0.0/16"], &["10.20.9.9"], &["corp.example"]),
            );
            if accepted {
                result.unwrap();
                assert_eq!(fixture.kernel.lock().unwrap().dns, ["10.20.9.9"]);
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "VPN DNS server is shadowed by a more specific route /28 on eth-lan"
                );
                assert_no_network_effects(&fixture);
            }
        }
    }

    #[test]
    fn a_covered_server_that_is_not_published_does_not_refuse_the_routes() {
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().foreign = vec![connected("10.20.9.0/24", "eth-lan")];
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &["10.20.9.9"]),
            &entry(&["10.20.0.0/16"], &[], &[]),
        )
        .unwrap();
        assert!(!fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL)));
    }

    #[test]
    fn a_network_covering_the_dns_server_during_configuration_prevents_confirmation() {
        for after_dns in [false, true] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                let route = connected("10.20.9.0/24", "eth-lan");
                if after_dns {
                    kernel.foreign_after_dns = Some(route);
                } else {
                    kernel.foreign_on_add = Some(route);
                }
            }
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/16"], &["10.20.9.9"], &["corp.example"]),
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "VPN DNS server is shadowed by a more specific route /24 on eth-lan"
            );
            assert_eq!(route_refusal(&error), Some(RouteRefusal::DnsShadowed));
            assert!(!receipt.confirmed);
            let wrote_dns = fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL));
            assert_eq!(wrote_dns, after_dns, "{:?}", fixture.ops());
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.dns.is_empty() && kernel.domains.is_empty());
        }
    }

    #[test]
    fn a_more_specific_route_outside_the_main_table_coexists() {
        // A table that no policy rule reads, and the host's own address.
        for (dst, table) in [("10.20.1.0/24", "100"), ("10.20.1.53", "local")] {
            let (fixture, receipt, result) =
                apply_beside("10.20.0.0/16", vec![external_route(dst, table)], false);
            result.unwrap_or_else(|error| panic!("{table}: {error}"));
            assert_applied(&fixture, &receipt, "10.20.0.0/16");
            assert_eq!(probes(&fixture), ["10.20.0.0"], "{table}");
        }
    }

    #[test]
    fn a_route_entirely_covered_by_local_networks_is_refused_before_any_write() {
        // Both halves are taken, so nothing approved would reach the tunnel.
        for existing in [
            vec![
                connected("10.20.0.0/17", "eth-lan"),
                connected("10.20.128.0/17", "wlan-fixture"),
            ],
            vec![
                connected("10.20.0.0/17", "eth-lan"),
                connected("10.20.128.0/18", "wlan-fixture"),
                connected("10.20.192.0/18", "br-fixture"),
            ],
        ] {
            let (fixture, receipt, result) = apply_beside("10.20.0.0/16", existing, false);
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                "VPN route /16 is entirely covered by local networks"
            );
            assert_eq!(route_refusal(&error), Some(RouteRefusal::TotalCoverage));
            assert!(!receipt.confirmed);
            assert!(probes(&fixture).is_empty());
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn a_route_covered_during_configuration_is_refused_and_cleanup_converges() {
        // With and without DNS, after the route adds and after the DNS writes.
        for (domains, after_dns) in [(true, false), (true, true), (false, false)] {
            let fixture = Fixture::new();
            let first = connected("10.20.0.0/17", "eth-lan");
            let second = connected("10.20.128.0/17", "wlan-fixture");
            fixture.kernel.lock().unwrap().foreign = vec![first.clone()];
            let mut receipt = fixture.plan();
            up(&fixture);
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                if after_dns {
                    kernel.foreign_after_dns = Some(second.clone());
                } else {
                    kernel.foreign_on_add = Some(second.clone());
                }
            }
            let (servers, names): (&[&str], &[&str]) = if domains {
                (&["10.21.0.53"], &["corp.example"])
            } else {
                (&[], &[])
            };
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16), ("10.21.0.0", 24)], &[]),
                &entry(&["10.20.0.0/15"], servers, names),
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "VPN route /16 is entirely covered by local networks",
                "domains {domains}, after DNS {after_dns}"
            );
            assert_eq!(
                route_refusal(&error),
                Some(RouteRefusal::TotalCoverage),
                "domains {domains}, after DNS {after_dns}"
            );
            assert!(!receipt.confirmed);
            let wrote_dns = fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL));
            assert_eq!(wrote_dns, after_dns);
            assert!(fixture.ops().iter().any(|op| op.contains(" route add ")));
            let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
            assert!(!saved.confirmed);
            fixture
                .network
                .clean(&fixture.guard(), &fixture.directory, &saved)
                .unwrap();
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.routes.is_empty() && kernel.dns.is_empty() && kernel.domains.is_empty());
            assert_eq!(kernel.foreign, [first, second]);
        }
    }

    #[test]
    fn a_route_leaving_by_another_interface_beside_a_lan_still_rolls_back() {
        let (fixture, receipt, result) = apply_beside(
            "10.20.0.0/16",
            vec![connected("10.20.0.0/24", "eth-lan")],
            true,
        );
        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "tunnel route lookup selected a different interface"
        );
        assert_eq!(route_refusal(&error), None);
        assert_eq!(probes(&fixture), ["10.20.1.0"]);
        assert!(!receipt.confirmed);
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.routes.is_empty());
        assert!(kernel.ops.iter().any(|op| op.contains(" route del ")));
        assert_eq!(kernel.foreign, [connected("10.20.0.0/24", "eth-lan")]);
    }

    #[test]
    fn a_routed_more_specific_route_added_during_configuration_prevents_confirmation() {
        // With and without DNS, after the route adds and after the DNS writes.
        for (domains, after_dns) in [(true, false), (true, true), (false, false)] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let mut route = connected("10.20.1.0/24", "wlan-fixture");
            route["protocol"] = json!("dhcp");
            route["scope"] = json!("global");
            route["gateway"] = json!("192.0.2.1");
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                if after_dns {
                    kernel.foreign_after_dns = Some(route);
                } else {
                    kernel.foreign_on_add = Some(route);
                }
            }
            let (servers, names): (&[&str], &[&str]) = if domains {
                (&["10.20.0.53"], &["corp.example"])
            } else {
                (&[], &[])
            };
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/15"], servers, names),
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "VPN route /16 is shadowed by a non-connected route /24 on wlan-fixture",
                "domains {domains}, after DNS {after_dns}"
            );
            assert_eq!(
                route_refusal(&error),
                Some(RouteRefusal::ShadowedNonConnected),
                "domains {domains}, after DNS {after_dns}"
            );
            assert!(!receipt.confirmed);
            let wrote_dns = fixture.ops().iter().any(|op| op.starts_with(RESOLVECTL));
            assert_eq!(wrote_dns, after_dns);
            let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
            fixture
                .network
                .clean(&fixture.guard(), &fixture.directory, &saved)
                .unwrap();
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.routes.is_empty() && kernel.dns.is_empty() && kernel.domains.is_empty());
            assert_eq!(kernel.foreign.len(), 1);
        }
    }

    #[test]
    fn a_connected_network_added_during_configuration_does_not_prevent_confirmation() {
        for after_dns in [false, true] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let route = connected("10.20.1.0/24", "eth-lan");
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                if after_dns {
                    kernel.foreign_after_dns = Some(route);
                } else {
                    kernel.foreign_on_add = Some(route);
                }
            }
            apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &["10.20.0.53"]),
                &entry(&["10.20.0.0/15"], &[], &["corp.example"]),
            )
            .unwrap();
            assert!(receipt.confirmed);
        }
    }

    #[test]
    fn nonstandard_ipv4_rules_refuse_routes_and_dns() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().rules.push(custom_rule());
        assert_rejected_before_writes(&fixture, &mut receipt);
    }

    #[test]
    fn unreadable_external_route_refuses_routes_and_dns() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(external_route("10.20.0.0/33", "main"));
        assert_rejected_before_writes(&fixture, &mut receipt);
    }

    #[test]
    fn tailscale_rules_admit_disjoint_routes_in_table_52() {
        let fixture = Fixture::new();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.rules = coexistence_tests::tailscale_rules();
            kernel.foreign.push(external_route("100.64.0.0/10", "52"));
            kernel.foreign.push(external_route("100.110.20.1", "52"));
        }
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &entry(&["10.20.0.0/15"], &[], &[]),
        )
        .unwrap();
    }

    #[test]
    fn extra_policy_tables_refuse_default_and_protected_destinations() {
        for dst in ["default", "192.0.2.20", "10.20.1.0/24", PEER, LOCAL] {
            // An established table only conflicts with the addresses the
            // session publishes: the approved range beyond the proven /32
            // belongs to whoever holds it, not to this claim.
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                kernel.rules = coexistence_tests::tailscale_rules();
                kernel.foreign.push(external_route(dst, "52"));
            }
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/15"], &[], &[]),
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("priority 5270 table 52"),
                "{error}"
            );
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn planning_checks_the_approved_route_ceiling_before_ppp_starts() {
        let fixture = Fixture::new();
        let grant = Grant::from_entry(&entry(&["10.20.0.0/15"], &[], &[])).unwrap();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.rules = coexistence_tests::tailscale_rules();
            kernel.foreign.push(external_route("10.21.1.0/24", "52"));
        }
        let result = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &grant);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("priority 5270 table 52")
        );
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());
    }

    #[test]
    fn unsupported_policy_rules_identify_priority_without_selector_addresses() {
        for rule in coexistence_tests::unsupported_rules() {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().rules.insert(1, rule);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/15"], &[], &[]),
            )
            .unwrap_err();
            assert!(error.to_string().contains("priority 500 table"), "{error}");
            assert!(!error.to_string().contains("203.0.113.0"));
            assert_no_network_effects(&fixture);
        }
    }

    #[test]
    fn distinct_defaults_are_admitted_when_the_kernel_egress_matches() {
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().default_override =
            Some(coexistence_tests::defaults("eth-fixture"));
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &entry(&["10.20.0.0/15"], &[], &[]),
        )
        .unwrap();
    }

    #[test]
    fn a_policy_lookup_outside_ppp_after_installation_rolls_back_before_dns() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().wrong_tunnel_path = true;
        let error = apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &entry(&["10.20.0.0/15"], &["10.20.0.53"], &["corp.example"]),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "tunnel route lookup selected a different interface"
        );
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.routes.is_empty());
        assert!(kernel.dns.is_empty());
        assert!(kernel.ops.iter().any(|op| op.contains(" route add ")));
        assert!(kernel.ops.iter().any(|op| op.contains(" route del ")));
        assert!(!receipt.confirmed);
    }

    #[test]
    fn ppp_rechecks_additional_tables_before_confirmation() {
        for (destination, message) in [
            (
                "10.20.1.0/24",
                "IPv4 policy rule priority 5270 table 52: route overlaps protected destinations",
            ),
            (
                "203.0.113.0/24",
                "IPv4 policy routing inventory changed during configuration",
            ),
        ] {
            let fixture = Fixture::new();
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                kernel.rules = coexistence_tests::tailscale_rules();
                kernel.foreign.push(external_route("100.64.0.0/10", "52"));
                kernel.foreign_after_dns = Some(external_route(destination, "52"));
            }
            let mut receipt = fixture.plan();
            up(&fixture);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry(&["10.20.0.0/15"], &["10.20.0.53"], &["corp.example"]),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), message);
            assert!(!receipt.confirmed);
            let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
            assert!(!saved.confirmed);
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.routes.is_empty());
            assert!(kernel.dns.is_empty() && kernel.domains.is_empty() && kernel.dns_default_route);
            assert!(kernel.foreign.contains(&external_route(destination, "52")));
        }
    }

    #[test]
    fn defaults_must_be_unicast_main_and_include_the_proved_egress() {
        let defaults = coexistence_tests::defaults;
        let mut variants = vec![vec![], defaults("eth-other")];
        for (key, value) in [
            ("type", json!("blackhole")),
            ("table", json!("default")),
            ("nhid", json!(12)),
            ("nexthops", json!([{"dev": "eth-other"}])),
            ("encap", json!({"type":"mpls"})),
            ("tos", json!("0x10")),
            ("gateway", json!("10.20.1.1")),
            ("gateway", json!(PEER)),
            ("prefsrc", json!("10.20.1.2")),
        ] {
            let mut rows = defaults("eth-fixture");
            rows[1][key] = value;
            variants.push(rows);
        }
        let mut wrong_gateway = defaults("eth-fixture");
        wrong_gateway[0]["gateway"] = json!("192.0.2.3");
        variants.push(wrong_gateway);
        for defaults in variants {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().default_override = Some(defaults);
            assert_rejected_before_writes(&fixture, &mut receipt);
        }
    }

    fn onlink_default(key: &str, address: &str) -> Vec<Value> {
        let mut default = json!({
            "dst": "default", "dev": "eth-fixture", "type": "unicast", "table": "main",
            "protocol": "dhcp", "scope": "global", "gateway": "192.0.2.1",
            "metric": 100, "flags": ["onlink"]
        });
        default[key] = json!(address);
        vec![default]
    }

    #[test]
    fn planning_refuses_a_local_scope_holding_the_default_route_next_hop_or_source() {
        for (key, address) in [
            ("gateway", "10.99.0.7"),
            ("prefsrc", "10.99.0.9"),
            // First and last address of the approved range.
            ("gateway", "10.99.0.0"),
            ("prefsrc", "10.99.0.255"),
        ] {
            let fixture = Fixture::new();
            fixture.kernel.lock().unwrap().default_override = Some(onlink_default(key, address));
            let error = fixture
                .network
                .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{key} {address}");
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps the default route"
            );
            assert!(!fixture.directory.join(RECEIPT).exists());
            assert!(fixture.writes().is_empty());
        }
    }

    #[test]
    fn apply_refuses_a_local_scope_holding_the_default_route_next_hop_or_source() {
        // The default route changes after planning: apply() sees it first.
        // The refusal now names the address the session holds: an address of
        // the approved range that the session did not get belongs to someone
        // else and may lawfully be a hop.
        for (key, address) in [("gateway", LOCAL), ("prefsrc", LOCAL)] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().default_override = Some(onlink_default(key, address));
            let entry = entry(&["10.20.0.0/15"], &[], &[]);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{key} {address}");
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps the default route"
            );
            assert_no_network_effects(&fixture);
        }
        // Control: a hop elsewhere in the approved range keeps the session.
        for (key, address) in [("gateway", "10.99.0.7"), ("prefsrc", "10.99.0.9")] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().default_override = Some(onlink_default(key, address));
            let entry = entry(&["10.20.0.0/15"], &[], &[]);
            apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry,
            )
            .unwrap();
        }
    }

    fn routed_through(key: &str, value: Value) -> Value {
        let mut route = json!({
            "dst": "10.50.0.0/16", "dev": "eth-fixture", "type": "unicast", "table": "main",
            "protocol": "static", "scope": "global", "flags": ["onlink"]
        });
        route[key] = value;
        route
    }

    #[test]
    fn a_specific_route_naming_a_local_scope_address_is_refused_by_plan_and_apply() {
        // Planning protects the whole approved range; the established session
        // is held only to the address it proved. The same shapes name, per
        // stage, the address that stage must refuse.
        for (label, key) in [
            ("gateway", "gateway"),
            ("prefsrc", "prefsrc"),
            ("multipath hop", "nexthops"),
        ] {
            let hopped = |address: &str| {
                if key == "nexthops" {
                    routed_through(
                        "nexthops",
                        json!([{"gateway": address, "dev": "eth-fixture"}]),
                    )
                } else {
                    routed_through(key, json!(address))
                }
            };
            let fixture = Fixture::new();
            fixture
                .kernel
                .lock()
                .unwrap()
                .foreign
                .push(hopped("10.99.0.9"));
            let error = fixture
                .network
                .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant())
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps a host route",
                "plan, {label}"
            );
            assert!(!fixture.directory.join(RECEIPT).exists());
            assert!(fixture.writes().is_empty());

            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture.kernel.lock().unwrap().foreign.push(hopped(LOCAL));
            let entry = entry(&["10.20.0.0/15"], &[], &[]);
            let error = apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry,
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "Fortinet local scope overlaps a host route",
                "apply, {label}"
            );
            assert_no_network_effects(&fixture);

            // Control: the same shape naming another address of the range
            // (a sibling's) no more conflicts with the proven /32.
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            fixture
                .kernel
                .lock()
                .unwrap()
                .foreign
                .push(hopped("10.99.0.9"));
            apply(
                &fixture,
                &mut receipt,
                &ready(&[("10.20.0.0", 16)], &[]),
                &entry,
            )
            .unwrap();
        }
    }

    /// A disjoint specific route that points at an unresolved next-hop object
    /// names no explicit address: previously the scope comparison passed on an
    /// empty list. With nhid the inventory is indeterminate and must refuse.
    #[test]
    fn a_specific_route_with_an_unresolved_next_hop_is_refused_before_any_effect() {
        let next_hop_only = json!({
            "dst": "10.30.0.0/24", "dev": "eth-other", "type": "unicast", "table": "main",
            "protocol": "static", "scope": "global", "flags": ["onlink"], "nhid": 7
        });
        let fixed = "Fortinet next-hop inventory is indeterminate";

        // Plan: the refusal precedes the receipt and any write.
        let fixture = Fixture::new();
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(next_hop_only.clone());
        let error = fixture
            .network
            .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant())
            .unwrap_err();
        assert_eq!(error.to_string(), fixed);
        assert!(!fixture.directory.join(RECEIPT).exists());
        assert!(fixture.writes().is_empty());

        // Apply: refused before any route or DNS effect is published.
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture
            .kernel
            .lock()
            .unwrap()
            .foreign
            .push(next_hop_only.clone());
        let approved = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let error = apply(&fixture, &mut receipt, &delivered, &approved).unwrap_err();
        assert_eq!(error.to_string(), fixed);
        assert_no_network_effects(&fixture);

        // The same inventory found later in the configuration is refused too.
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().foreign_on_add = Some(next_hop_only);
        let approved = entry(&["10.20.0.0/15"], &[], &[]);
        let error = apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &approved,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), fixed);
        assert!(!receipt.confirmed);
        let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!((saved.routes_intended, saved.confirmed), (1, false));
        let kernel = fixture.kernel.lock().unwrap();
        assert!(kernel.routes.is_empty());
        assert!(kernel.dns.is_empty() && kernel.domains.is_empty());

        // Control: the same shape without nhid and with an explicit valid
        // gateway follows through and is confirmed.
        let mut control = json!({
            "dst": "10.30.0.0/24", "dev": "eth-other", "type": "unicast", "table": "main",
            "protocol": "static", "scope": "global", "flags": ["onlink"]
        });
        control["gateway"] = json!("192.0.2.5");
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().foreign.push(control);
        let mut receipt = fixture.plan();
        up(&fixture);
        let approved = entry(&["10.20.0.0/15"], &[], &[]);
        let result = apply(
            &fixture,
            &mut receipt,
            &ready(&[("10.20.0.0", 16)], &[]),
            &approved,
        );
        result.unwrap();
        assert_applied(&fixture, &receipt, "10.20.0.0/16");
    }

    #[test]
    fn a_route_with_an_unreadable_multipath_hop_is_refused_and_one_outside_the_scope_is_not() {
        for hops in [
            json!({"gateway": "10.99.0.9"}),
            json!([{"gateway": "fe80::1"}]),
            json!([{"gateway": 7}]),
        ] {
            let fixture = Fixture::new();
            fixture
                .kernel
                .lock()
                .unwrap()
                .foreign
                .push(routed_through("nexthops", hops));
            let error = fixture
                .network
                .plan(&fixture.guard(), GENERATION, REMOTE, &fixture.grant())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        // Control: next hop and source outside the approved range.
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().foreign.extend([
            routed_through("gateway", json!("10.98.255.9")),
            routed_through(
                "nexthops",
                json!([{"gateway": "10.100.0.9", "dev": "eth-fixture"}]),
            ),
        ]);
        fixture.plan();
    }

    #[test]
    fn a_default_route_outside_the_local_scope_is_still_accepted() {
        // Control: the same shape, with the next hop and source outside the range.
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().default_override =
            Some(onlink_default("gateway", "10.98.255.254"));
        fixture.plan();
        let fixture = Fixture::new();
        fixture.kernel.lock().unwrap().default_override =
            Some(onlink_default("prefsrc", "10.100.0.1"));
        fixture.plan();
    }

    #[test]
    fn only_the_proved_ppp_kernel_shapes_are_excluded() {
        let peer = json!({
            "dst": PEER, "dev": NAME, "type": "unicast", "table": "main",
            "protocol": "kernel", "scope": "link", "prefsrc": LOCAL, "flags": []
        });
        for (key, value) in [
            ("table", json!("100")),
            ("scope", json!("global")),
            ("type", json!("blackhole")),
            ("prefsrc", json!("192.0.2.2")),
            ("tos", json!("0x10")),
        ] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            let mut route = peer.clone();
            route[key] = value;
            fixture.kernel.lock().unwrap().foreign.push(route);
            assert_rejected_before_writes(&fixture, &mut receipt);
        }
    }

    #[test]
    fn a_route_or_rule_added_during_configuration_prevents_confirmation_and_cleanup_converges() {
        let route = external_route("10.20.0.0/16", "main");
        for (foreign_on_add, rule, foreign_after_dns) in [
            (Some(route.clone()), None, None),
            (Some(external_route(PEER, "local")), None, None),
            (None, Some(custom_rule()), None),
            (None, None, Some(route)),
        ] {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            up(&fixture);
            {
                let mut k = fixture.kernel.lock().unwrap();
                k.foreign_on_add = foreign_on_add.clone();
                k.rule_on_add = rule.clone();
                k.foreign_after_dns = foreign_after_dns.clone();
            }
            let entry = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
            let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
            assert_eq!(
                apply(&fixture, &mut receipt, &delivered, &entry)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
            let dns_written = foreign_after_dns.is_some();
            assert_eq!(
                (saved.routes_intended, saved.dns_intended, saved.confirmed),
                (1, dns_written, false)
            );
            {
                let k = fixture.kernel.lock().unwrap();
                if dns_written {
                    assert!(k.routes.is_empty() && k.dns.is_empty() && k.domains.is_empty());
                } else {
                    assert_eq!(k.routes, ["10.20.0.0/16"]);
                    assert!(k.dns.is_empty() && k.domains.is_empty());
                    assert!(k.ops.iter().all(|op| !op.starts_with(RESOLVECTL)));
                }
            }
            for _ in 0..2 {
                fixture
                    .network
                    .clean(&fixture.guard(), &fixture.directory, &saved)
                    .unwrap();
                let k = fixture.kernel.lock().unwrap();
                assert!(k.routes.is_empty() && k.dns.is_empty() && k.domains.is_empty());
                let foreign = foreign_on_add.as_ref().or(foreign_after_dns.as_ref());
                assert_eq!(k.foreign.first(), foreign);
                assert_eq!(k.foreign.len(), usize::from(foreign.is_some()));
                assert_eq!(k.rules.get(3), rule.as_ref());
            }
        }
    }

    #[test]
    fn a_changed_egress_or_a_foreign_link_is_refused_before_any_write() {
        let entry = entry(&["10.20.0.0/15"], &[], &[]);
        let delivered = ready(&[("10.20.0.0", 16)], &[]);
        type Mutate = fn(&mut Kernel);
        let cases: [(&str, Mutate); 4] = [
            ("egress moved", |k| k.egress_dev = "eth-other"),
            ("link is down", |k| k.up = false),
            ("link is not ppp", |k| k.link_type = "ether"),
            ("link took the egress index", |k| k.ifindex = 2),
        ];
        for (label, mutate) in cases {
            let fixture = Fixture::new();
            let mut receipt = fixture.plan();
            {
                let mut k = fixture.kernel.lock().unwrap();
                k.ppp = true;
                if label == "egress moved" {
                    // The new egress must exist as an UP link for the lookup.
                    k.egress_dev = "eth-fixture";
                }
                mutate(&mut k);
            }
            assert!(
                apply(&fixture, &mut receipt, &delivered, &entry).is_err(),
                "{label}"
            );
            assert!(
                fixture.writes().is_empty(),
                "{label}: {:?}",
                fixture.writes()
            );
        }
    }

    #[test]
    fn another_interface_than_the_planned_one_is_not_applied() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let mut delivered = Delivered::default();
        delivered.absorb(Event::Interface {
            name: "vpntp2".into(),
        });
        delivered.absorb(Event::SplitRoutes { count: 0 });
        delivered.absorb(Event::DnsCount {
            servers: 0,
            domains: 0,
        });
        assert!(
            apply(
                &fixture,
                &mut receipt,
                &delivered,
                &entry(&["10.20.0.0/15"], &[], &[])
            )
            .is_err()
        );
        assert!(fixture.writes().is_empty());
    }

    fn applied_fixture() -> (Fixture, Receipt) {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        let entry = entry(&["10.20.0.0/15"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16), ("10.21.0.0", 16)], &["10.20.1.53"]);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert_eq!(fixture.kernel.lock().unwrap().routes.len(), 2);
        (fixture, receipt)
    }

    #[test]
    fn a_recycled_ppp_link_with_the_same_name_and_index_cannot_prove_the_probe() {
        let (fixture, mut receipt) = applied_fixture();
        let guard = fixture.guard();
        fixture
            .network
            .mark_probe_link(
                &guard,
                &fixture.directory,
                &mut receipt,
                &SetupCancellation::default(),
            )
            .unwrap();
        let saved = Receipt::load(&fixture.directory, &guard).unwrap();
        let binding = fixture.network.probe_binding(&guard, &saved, None).unwrap();
        assert_eq!(binding.ifindex().get(), 9);
        assert_eq!(binding.generation().as_str(), GENERATION);
        assert!(binding.allows("10.20.0.5".parse().unwrap()));
        assert!(!binding.allows("10.22.0.5".parse().unwrap()));
        fixture.kernel.lock().unwrap().ifalias = None;
        assert!(fixture.network.probe_binding(&guard, &saved, None).is_err());
        let writes = fixture.writes();
        assert!(
            fixture
                .network
                .clean(&guard, &fixture.directory, &saved)
                .is_err()
        );
        assert_eq!(fixture.writes(), writes);
        assert_eq!(fixture.kernel.lock().unwrap().routes.len(), 2);
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.ifindex += 1;
            kernel.ifalias = Some(saved.marker());
        }
        assert!(
            fixture
                .network
                .clean(&guard, &fixture.directory, &saved)
                .is_err()
        );
        assert_eq!(fixture.writes(), writes);
    }

    #[test]
    fn cleanup_removes_routes_and_dns_by_the_receipt_and_proves_their_absence() {
        let (fixture, receipt) = applied_fixture();
        let before = fixture.ops().len();
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &receipt)
            .unwrap();
        {
            let k = fixture.kernel.lock().unwrap();
            assert!(k.routes.is_empty());
            assert!(k.dns.is_empty() && k.domains.is_empty());
        }
        let after: Vec<_> = fixture.ops().split_off(before);
        // Last route first, then DNS, and no write beyond the receipt.
        let dels: Vec<_> = after
            .iter()
            .filter(|op| op.contains(" route del "))
            .collect();
        assert_eq!(dels.len(), 2);
        assert!(dels[0].contains("10.21.0.0/16") && dels[1].contains("10.20.0.0/16"));
        assert!(
            after
                .iter()
                .any(|op| op == &format!("{RESOLVECTL} revert {NAME}"))
        );
        // Repeating it converges and writes nothing more.
        let again = fixture.ops().len();
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &receipt)
            .unwrap();
        let repeated: Vec<_> = fixture.ops().split_off(again);
        assert!(
            repeated.iter().all(|op| !op.contains(" route del ")),
            "{repeated:?}"
        );
    }

    #[test]
    fn a_refused_delete_or_a_surviving_dns_is_an_error_not_a_pass() {
        let (fixture, receipt) = applied_fixture();
        fixture.kernel.lock().unwrap().refuse_delete = true;
        assert!(
            fixture
                .network
                .clean(&fixture.guard(), &fixture.directory, &receipt)
                .is_err()
        );
        fixture.kernel.lock().unwrap().refuse_delete = false;
        fixture.kernel.lock().unwrap().ignore_revert = true;
        let error = fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &receipt)
            .unwrap_err();
        assert!(error.to_string().contains("DNS remains"), "{error}");
    }

    #[test]
    fn a_link_that_vanished_took_its_routes_and_a_recycled_name_is_left_alone() {
        let (fixture, receipt) = applied_fixture();
        fixture.kernel.lock().unwrap().ppp = false;
        let before = fixture.ops().len();
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &receipt)
            .unwrap();
        assert!(
            fixture
                .ops()
                .split_off(before)
                .iter()
                .all(|op| !op.starts_with(RESOLVECTL) && !op.contains(" route del "))
        );

        // Same name, another identity: not ours, nothing is deleted or reverted.
        let (fixture, receipt) = applied_fixture();
        {
            let mut k = fixture.kernel.lock().unwrap();
            k.ifindex = 42;
        }
        let before = fixture.ops().len();
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &receipt)
            .unwrap();
        assert!(
            fixture
                .ops()
                .split_off(before)
                .iter()
                .all(|op| !op.starts_with(RESOLVECTL) && !op.contains(" route del "))
        );
        assert_eq!(fixture.kernel.lock().unwrap().routes.len(), 2);
    }

    #[test]
    fn a_failed_second_route_leaves_a_receipt_that_covers_exactly_what_was_attempted() {
        let fixture = Fixture::new();
        let mut receipt = fixture.plan();
        up(&fixture);
        fixture.kernel.lock().unwrap().fail_add = Some(2);
        let entry = entry(&["10.20.0.0/15"], &[], &[]);
        let delivered = ready(&[("10.20.0.0", 16), ("10.21.0.0", 16)], &[]);
        assert!(apply(&fixture, &mut receipt, &delivered, &entry).is_err());
        let saved = Receipt::load(&fixture.directory, &fixture.guard()).unwrap();
        assert_eq!((saved.routes.len(), saved.routes_intended), (2, 2));
        assert_eq!(fixture.kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
        fixture
            .network
            .clean(&fixture.guard(), &fixture.directory, &saved)
            .unwrap();
        assert!(fixture.kernel.lock().unwrap().routes.is_empty());
    }

    #[test]
    fn a_receipt_of_another_generation_or_with_loose_modes_is_not_loaded() {
        let fixture = Fixture::new();
        fixture.plan();
        let other = fixture.root.0.join("fedcba9876543210fedcba9876543210");
        fs::create_dir(&other).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(fixture.directory.join(RECEIPT), other.join(RECEIPT)).unwrap();
        assert!(Receipt::load(&other, &fixture.guard()).is_err());
        fs::set_permissions(
            fixture.directory.join(RECEIPT),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Receipt::load(&fixture.directory, &fixture.guard()).is_err());
    }

    #[test]
    fn fatal_exit_message_reports_the_instance_status() {
        for (code, signal, expected) in [
            (Some(127), None, "instance reported Exited (code=127)"),
            (None, Some(9), "instance reported Exited (signal=9)"),
            (None, None, "instance reported Exited"),
            (
                Some(42),
                Some(15),
                "instance reported Exited (code=42, signal=15)",
            ),
        ] {
            let mut delivered = Delivered::default();
            delivered.absorb(Event::Exited { code, signal });
            let fatal = delivered.fatal().expect("an exit must end the attempt");
            assert_eq!(format!("instance reported {fatal}"), expected);
        }
    }

    #[test]
    fn what_the_instance_reports_decides_whether_the_attempt_can_go_on() {
        let base = || {
            let mut delivered = Delivered::default();
            delivered.absorb(Event::Interface { name: NAME.into() });
            delivered.absorb(Event::SplitRoutes { count: 0 });
            delivered.absorb(Event::DnsCount {
                servers: 0,
                domains: 0,
            });
            delivered
        };
        assert!(base().ready() && base().fatal().is_none());
        // Not ready until every part arrived.
        for missing in 0..3 {
            let mut delivered = Delivered::default();
            if missing != 0 {
                delivered.absorb(Event::Interface { name: NAME.into() });
            }
            if missing != 1 {
                delivered.absorb(Event::SplitRoutes { count: 0 });
            }
            if missing != 2 {
                delivered.absorb(Event::DnsCount {
                    servers: 0,
                    domains: 0,
                });
            }
            assert!(!delivered.ready(), "missing part {missing}");
        }
        let fatal = |event: Event| {
            let mut delivered = base();
            delivered.absorb(event);
            delivered.fatal()
        };
        assert_eq!(
            fatal(Event::InterfaceMismatch),
            Some(Fatal::InterfaceMismatch)
        );
        assert_eq!(
            fatal(Event::Failure {
                kind: Failure::CredentialsRejected
            }),
            Some(Fatal::Failure(Failure::CredentialsRejected))
        );
        assert_eq!(
            fatal(Event::Exited {
                code: Some(1),
                signal: None
            }),
            Some(Fatal::Exited {
                code: Some(1),
                signal: None,
            })
        );
        assert_eq!(fatal(Event::SplitInvalid), Some(Fatal::Invalid));
        assert_eq!(fatal(Event::SplitRoutes { count: 0 }), Some(Fatal::Invalid));
        assert_eq!(
            fatal(Event::DnsCount {
                servers: 0,
                domains: 0
            }),
            None
        );
        // A count that disagrees with the routes seen.
        assert_eq!(
            fatal(Event::SplitRoute {
                network: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8
            }),
            Some(Fatal::Invalid)
        );
        // A mismatch is fatal even when everything else looks ready.
        let mut delivered = base();
        delivered.absorb(Event::InterfaceMismatch);
        assert!(delivered.ready() && delivered.fatal().is_some());
        // Invalid DNS alone completes the report without gateway DNS.
        let mut delivered = Delivered::default();
        delivered.absorb(Event::Interface { name: NAME.into() });
        delivered.absorb(Event::SplitRoutes { count: 0 });
        delivered.absorb(Event::DnsInvalid);
        assert!(delivered.ready());
    }

    /// The pub(super) production active-proof API the future revalidation
    /// calls, with the minimal scope kept in memory as the retained scope.
    fn active_proof(
        fixture: &Fixture,
        receipt: &Receipt,
        grant: &Grant,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        active_proof_with(
            fixture,
            receipt,
            grant,
            SiblingAuthority::Retained,
            deadline,
        )
    }

    /// The same round with the sibling authority a proof worker would bring.
    fn active_proof_with(
        fixture: &Fixture,
        receipt: &Receipt,
        grant: &Grant,
        sibling: SiblingAuthority<'_>,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let scope = ActiveScope::from_proven(receipt, grant).unwrap();
        fixture
            .network
            .prove_active_scope(receipt, &scope, sibling, deadline, None)
    }

    /// Plan, apply and return the confirmed receipt, the session's full grant
    /// and the fixture. The apply deliberately uses the production call pattern.
    fn proof_fixture() -> (Fixture, Receipt, Grant) {
        let fixture = Fixture::new();
        let entry = entry(&["10.20.0.0/16"], &[], &["corp.example"]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let grant = Grant::from_entry(&entry).unwrap();
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        (fixture, receipt, grant)
    }

    #[test]
    fn proof_fixture_records_a_link_alias_write() {
        let fixture = Fixture::new();
        let mark = fixture.ops().len();
        let alias = "ip link set dev ppp-fixture alias sample";
        fixture.kernel.lock().unwrap().ops.extend([
            "ip -j link show dev ppp-fixture".to_owned(),
            alias.to_owned(),
        ]);

        assert_eq!(
            fixture.writes_since(mark),
            [alias],
            "the proof recorder must identify an alias write"
        );
    }

    #[test]
    fn post_install_proof_passes_the_same_deadline_to_every_read() {
        let (fixture, receipt, grant) = proof_fixture();
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let deadline = Instant::now() + Duration::from_secs(60);
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, Some(deadline)).unwrap();

        let reads = fixture.reads_since(reads_mark);
        assert!(!reads.is_empty(), "the proof must issue reads");
        for (args, seen, _mode) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        let writes = fixture.writes_since(ops_mark);
        assert!(writes.is_empty(), "the proof issued a write: {writes:?}");
    }

    #[test]
    fn post_install_proof_stops_without_a_command_when_the_deadline_expires() {
        let (fixture, receipt, grant) = proof_fixture();
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let expired = Instant::now() - Duration::from_secs(1);
        let _guard = fixture.guard();
        let result = active_proof(&fixture, &receipt, &grant, Some(expired));
        let error = match result {
            Ok(_) => panic!("an expired deadline must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");

        // The proof refuses before the identity check and before any read.
        assert_eq!(fixture.reads.lock().unwrap().len(), reads_mark);
        assert_eq!(fixture.kernel.lock().unwrap().ops.len(), ops_mark);
        assert!(fixture.writes_since(ops_mark).is_empty());
    }

    #[test]
    fn post_install_proof_rejects_a_divergent_gateway_after_configuration() {
        let (fixture, receipt, grant) = proof_fixture();
        fixture.kernel.lock().unwrap().egress_gateway = Some("192.0.2.9".into());
        let _guard = fixture.guard();
        let result = active_proof(&fixture, &receipt, &grant, None);
        let error = match result {
            Ok(_) => panic!("a divergent gateway must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "network configuration confirmation failed"
        );
    }

    #[test]
    fn post_install_proof_rejects_a_divergent_dns_after_configuration() {
        for variant in ["server", "default-route"] {
            let (fixture, receipt, grant) = proof_fixture();
            {
                let mut kernel = fixture.kernel.lock().unwrap();
                if variant == "server" {
                    kernel.dns = vec!["10.20.1.99".into()];
                } else {
                    kernel.dns_default_route = true;
                }
            }
            let _guard = fixture.guard();
            let result = active_proof(&fixture, &receipt, &grant, None);
            let error = match result {
                Ok(_) => panic!("a divergent DNS must refuse the proof"),
                Err(error) => error,
            };
            assert_eq!(error.to_string(), "DNS confirmation failed", "{variant}");
        }
    }

    #[test]
    fn post_install_proof_accepts_a_legitimate_session_after_configuration() {
        let (fixture, receipt, grant) = proof_fixture();
        assert!(receipt.confirmed);
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();

        let reads = fixture.reads_since(reads_mark);
        assert!(!reads.is_empty(), "the proof must issue reads");
        let writes = fixture.writes_since(ops_mark);
        assert!(writes.is_empty(), "the proof issued a write: {writes:?}");
    }

    #[test]
    fn active_proof_refuses_a_receipt_that_is_not_confirmed() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        receipt.confirmed = false;
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "an unconfirmed receipt must refuse the proof"
        );
        receipt.confirmed = true;
        receipt.complete = true;
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a torn-down receipt must refuse the proof"
        );
        receipt.complete = false;
        receipt.routes_intended = 0;
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a receipt with a partial route set must refuse the proof"
        );
    }

    #[test]
    fn active_proof_refuses_a_receipt_whose_identity_diverges() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        let (real_netns, real_boot) = (receipt.netns, receipt.boot.clone());
        receipt.netns = (real_netns.0 ^ 1, real_netns.1);
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a divergent namespace must refuse the proof"
        );
        receipt.netns = real_netns;
        receipt.boot = "not-the-real-boot-id".into();
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a divergent boot id must refuse the proof"
        );
        receipt.boot = real_boot;
        receipt.generation = "zzzz".into();
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a divergent generation must refuse the proof"
        );
    }

    #[test]
    fn active_proof_refuses_a_divergent_or_absent_alias_when_the_marker_was_required() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        receipt.probe_marked = true;
        // The v1 fixture carries no alias: the required marker is missing.
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "an absent alias must refuse the proof when the marker was saved"
        );
        // A divergent alias is refused.
        fixture.kernel.lock().unwrap().ifalias = Some("vpnt:divergent".into());
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_err(),
            "a divergent alias must refuse the proof when the marker was saved"
        );
        // The exact generation alias accepts.
        let marker = receipt.marker();
        fixture.kernel.lock().unwrap().ifalias = Some(marker);
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_ok(),
            "the exact generation alias must accept the proof"
        );
    }

    #[test]
    fn active_proof_accepts_the_v1_path_without_alias() {
        let (fixture, receipt, grant) = proof_fixture();
        assert!(!receipt.probe_marked, "the fixture is on the v1 path");
        let _guard = fixture.guard();
        assert!(
            active_proof(&fixture, &receipt, &grant, None).is_ok(),
            "the v1 unmarked path must accept the proof"
        );
    }

    #[test]
    fn active_proof_accepts_a_policy_without_dns() {
        let fixture = Fixture::new();
        let entry = entry(&["10.20.0.0/16"], &[], &[]);
        let delivered = ready(&[("10.20.0.0", 16)], &["10.20.1.53"]);
        let grant = Grant::from_entry(&entry).unwrap();
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert!(
            receipt.dns.is_none() && !receipt.dns_intended,
            "the no-DNS policy must carry no recorded DNS"
        );
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
        let reads = fixture.reads_since(reads_mark);
        assert!(
            reads.iter().all(|(args, ..)| !args.contains("resolvectl")),
            "the no-DNS proof must not read the resolver: {reads:?}"
        );
        let writes = fixture.writes_since(ops_mark);
        assert!(writes.is_empty(), "the proof issued a write: {writes:?}");
    }

    #[test]
    fn setup_and_proof_reads_record_the_protected_and_abortable_modes() {
        let (fixture, receipt, grant) = proof_fixture();
        let setup_reads = fixture.reads.lock().unwrap().clone();
        assert!(
            !setup_reads.is_empty(),
            "the fixture must record setup operations"
        );
        assert!(
            setup_reads
                .iter()
                .all(|(_, _, mode)| *mode == RunMode::Protected),
            "a setup op lost the protected mode: {setup_reads:?}"
        );
        let reads_mark = fixture.reads.lock().unwrap().len();
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();
        let proof_reads = fixture.reads_since(reads_mark);
        assert!(!proof_reads.is_empty(), "the proof must issue reads");
        assert!(
            proof_reads
                .iter()
                .all(|(_, _, mode)| *mode == RunMode::Abortable),
            "a proof read lost the abortable mode: {proof_reads:?}"
        );
    }

    #[test]
    fn active_proof_aborts_on_real_cancellation_between_two_expected_reads() {
        let (fixture, receipt, grant) = proof_fixture();
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let cancel = Arc::new(SetupCancellation::default());
        let cancel_after_read = cancel.clone();
        let kernel = fixture.kernel.clone();
        let runtime = fixture.root.0.clone();
        let deadline = Instant::now() + Duration::from_secs(60);
        let proof_network = FortinetNetwork::fake_recording(
            move |program, args| {
                let response = kernel_mock(&kernel, Some(&runtime), program, args);
                cancel_after_read.cancel();
                response
            },
            Some(fixture.reads.clone()),
        );
        let _guard = fixture.guard();
        let scope = ActiveScope::from_proven(&receipt, &grant).unwrap();
        let error = proof_network
            .prove_active_scope(
                &receipt,
                &scope,
                SiblingAuthority::Retained,
                Some(deadline),
                Some(cancel.as_ref()),
            )
            .expect_err("cancellation after the first read must refuse the proof");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
        assert_eq!(error.to_string(), "client canceled setup");
        assert_eq!(
            fixture.reads.lock().unwrap().len(),
            reads_mark + 1,
            "the second read must not be attempted"
        );
        assert_eq!(
            fixture.kernel.lock().unwrap().ops.len(),
            ops_mark + 1,
            "the second read must not reach the kernel"
        );
        assert!(fixture.writes_since(ops_mark).is_empty());
    }

    /// An `Abortable` run of the real runner with a blocked live child: a
    /// cancellation that lands mid-wait kills and reaps the child and
    /// forwards `ConnectionAborted` instead of waiting out the child.
    #[test]
    fn abortable_run_command_aborts_a_real_child_canceled_mid_wait() {
        let started = Instant::now();
        let cancel = Arc::new(SetupCancellation::default());
        let cancel_mid_wait = Arc::clone(&cancel);
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            cancel_mid_wait.cancel();
        });
        // `run_command` clears the environment, so the program is absolute.
        let error = run_command(
            "/usr/bin/sleep",
            &["5"],
            Some(cancel.as_ref()),
            None,
            RunMode::Abortable,
        )
        .expect_err("a cancellation landing mid-wait must abort the real child");
        canceller.join().expect("the canceller thread");
        let elapsed = started.elapsed();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
        assert_eq!(error.to_string(), "client canceled setup");
        // The wait was not waited out: `sleep 5` and the 4-second command
        // cap would each have held the call far past this bound, and the
        // quick return shows the child was killed and reaped on the abort.
        assert!(
            elapsed < Duration::from_secs(2),
            "the abort must return long before the child would finish: {elapsed:?}"
        );
    }

    /// The marked-proof fixture: one canonical mark predicate (admitted by
    /// the same gate as the standard rules) plus a connected row inside the
    /// accepted scope, so the marked proof walks both a Simple candidate
    /// (the tunnel) and a fibmatch candidate (the connected network).
    fn marked_fixture_rules() -> Vec<serde_json::Value> {
        vec![
            json!({"priority": 0, "src": "all", "table": "local"}),
            json!({"priority": 5210, "src": "all", "fwmark": "0x80000", "fwmask": "0xff0000", "table": "main"}),
            json!({"priority": 5230, "src": "all", "fwmark": "0x80000", "fwmask": "0xff0000", "action": "unreachable"}),
            json!({"priority": 32766, "src": "all", "table": "main"}),
            json!({"priority": 32767, "src": "all", "table": "default"}),
        ]
    }

    /// Two classes (zero and 0x80000) and three witnesses: 10.20.0.0 and
    /// 10.20.9.0 (Simple) and 10.20.8.0 (fibmatch, the connected row).
    fn marked_fixture() -> (Fixture, Receipt, Grant) {
        let (fixture, receipt, grant) = proof_fixture();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            kernel.rules = marked_fixture_rules();
            kernel.foreign.push(json!({
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "table": "main", "protocol": "kernel", "scope": "link", "flags": []
            }));
        }
        (fixture, receipt, grant)
    }

    #[test]
    fn marked_proof_queries_ppp_and_transport_per_class() {
        let (fixture, receipt, grant) = marked_fixture();
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let deadline = Instant::now() + Duration::from_secs(60);
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, Some(deadline)).unwrap();

        let spawned = fixture.ops_since(ops_mark);
        let has = |op: &str| spawned.iter().any(|seen| seen.ends_with(op));
        // Zero class: the tunnel witnesses, with no mark argument.
        assert!(has("-j route get 10.20.0.0"), "{spawned:?}");
        assert!(has("-d route get fibmatch 10.20.8.0"), "{spawned:?}");
        assert!(has("-j route get 10.20.9.0"), "{spawned:?}");
        // Marked class: the same witnesses with the mark argument.
        assert!(has("-j route get 10.20.0.0 mark 524288"), "{spawned:?}");
        assert!(
            has("-d route get fibmatch 10.20.8.0 mark 524288"),
            "{spawned:?}"
        );
        assert!(has("-j route get 10.20.9.0 mark 524288"), "{spawned:?}");
        // The egress is read once unmarked (the zero-class admission check)
        // and once per marked class, asked in the detailed form.
        let unmarked_egress = spawned
            .iter()
            .filter(|op| op.ends_with("-j route get 192.0.2.20"))
            .count();
        assert_eq!(unmarked_egress, 1, "{spawned:?}");
        assert!(has("-d route get 192.0.2.20 mark 524288"), "{spawned:?}");
        let reads = fixture.reads_since(reads_mark);
        assert!(!reads.is_empty(), "the proof must issue reads");
        for (args, seen, _mode) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        assert!(
            fixture.writes_since(ops_mark).is_empty(),
            "the proof issued a write: {spawned:?}"
        );
    }

    #[test]
    fn marked_proof_refuses_a_divergent_marked_tunnel_response() {
        let (fixture, receipt, grant) = marked_fixture();
        fixture.kernel.lock().unwrap().wrong_marked_tunnel_path = true;
        let _guard = fixture.guard();
        let result = active_proof(&fixture, &receipt, &grant, None);
        let error = match result {
            Ok(_) => panic!("a divergent marked tunnel must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "tunnel route lookup selected a different interface",
            "{error}"
        );
    }

    #[test]
    fn marked_proof_refuses_a_divergent_marked_egress_response() {
        let (fixture, receipt, grant) = marked_fixture();
        fixture.kernel.lock().unwrap().wrong_marked_egress_dev = Some("eth-other".into());
        let _guard = fixture.guard();
        let result = active_proof(&fixture, &receipt, &grant, None);
        let error = match result {
            Ok(_) => panic!("a divergent marked egress must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked egress lost the receipt interface",
            "{error}"
        );
    }

    #[test]
    fn marked_proof_validates_the_plan_before_any_selection_query() {
        let (fixture, receipt, grant) = marked_fixture();
        {
            let mut kernel = fixture.kernel.lock().unwrap();
            // Keep these cuts clear of the fixture's already resolved DNS.
            for k in 32..=96 {
                kernel.foreign.push(json!({
                    "dst": format!("10.20.{k}.0/24"),
                    "dev": "ens3-fixture", "type": "unicast",
                    "table": "main", "protocol": "kernel", "scope": "link", "flags": []
                }));
            }
        }
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let _guard = fixture.guard();
        let result = active_proof(&fixture, &receipt, &grant, None);
        let error = match result {
            Ok(_) => panic!("an over-budget plan must refuse before the first query"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "route probe destinations: too many probes",
            "{error}"
        );
        // The FIB admission read is the only query; no selection query —
        // tunnel, fibmatch, zero-class or marked egress — ran before the
        // plan refused the round.
        let spawned = fixture.ops_since(ops_mark);
        for op in &spawned {
            assert!(!op.contains(" route get "), "a selection query ran: {op}");
        }
    }

    #[test]
    fn marked_proof_preserves_dns_without_writing() {
        let (fixture, receipt, grant) = marked_fixture();
        assert!(receipt.dns.is_some(), "the fixture records DNS");
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let deadline = Instant::now() + Duration::from_secs(60);
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, Some(deadline)).unwrap();
        let reads = fixture.reads_since(reads_mark);
        assert!(
            reads.iter().any(|(args, ..)| args.contains("resolvectl")),
            "the DNS leg must run: {reads:?}"
        );
        for (args, seen, _mode) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        assert!(
            fixture.writes_since(ops_mark).is_empty(),
            "the proof issued a write: {:?}",
            fixture.ops_since(ops_mark)
        );
    }

    #[test]
    fn marked_proof_accepts_a_receipt_without_accepted_routes() {
        let fixture = Fixture::new();
        let entry = entry(&[], &[], &[]);
        let delivered = ready(&[], &[]);
        let grant = Grant::from_entry(&entry).unwrap();
        let mut receipt = fixture.plan();
        up(&fixture);
        apply(&fixture, &mut receipt, &delivered, &entry).unwrap();
        assert!(
            receipt.routes.is_empty(),
            "the receipt carries no accepted routes"
        );
        fixture.kernel.lock().unwrap().rules = marked_fixture_rules();
        let ops_mark = fixture.kernel.lock().unwrap().ops.len();
        let _guard = fixture.guard();
        active_proof(&fixture, &receipt, &grant, None).unwrap();

        let spawned = fixture.ops_since(ops_mark);
        let tunnel_queries = spawned
            .iter()
            .filter(|op| op.contains("route get 10.") || op.contains("route get fibmatch"))
            .count();
        assert_eq!(tunnel_queries, 0, "{spawned:?}");
        let unmarked_egress = spawned
            .iter()
            .filter(|op| op.ends_with("-j route get 192.0.2.20"))
            .count();
        assert_eq!(unmarked_egress, 1, "{spawned:?}");
        let marked_egress = spawned
            .iter()
            .filter(|op| op.ends_with("-d route get 192.0.2.20 mark 524288"))
            .count();
        assert_eq!(marked_egress, 1, "{spawned:?}");
        assert!(fixture.writes_since(ops_mark).is_empty());
    }

    // The inert fixture for the initial confirmation: the whole establishment
    // composition is driven with scripted drains — the same bounded-queue
    // contract the IPsec establishment uses — while every kernel and resolver
    // operation stays fixture-answered. The reads are recorded with their
    // mode, so the alias write and the phase reads are ordered in one stream.

    fn quiet_outcome() -> DrainOutcome {
        DrainOutcome {
            frames: 0,
            loss: None,
            capped: false,
            interrupted: false,
        }
    }

    fn frames_outcome(frames: u32) -> DrainOutcome {
        DrainOutcome {
            frames,
            ..quiet_outcome()
        }
    }

    fn capacity_loss_outcome() -> DrainOutcome {
        DrainOutcome {
            loss: Some(DrainLoss::Capacity),
            ..quiet_outcome()
        }
    }

    /// A scripted queue: each `drain_once` replays one batch, and an
    /// invalidated batch bumps the sequence exactly as the real observer does.
    struct ScriptedQueue {
        script: std::collections::VecDeque<DrainOutcome>,
        generation: String,
        sequence: u64,
    }

    impl ScriptedQueue {
        fn new(script: Vec<DrainOutcome>) -> Self {
            Self {
                script: script.into(),
                generation: GENERATION.into(),
                sequence: 0,
            }
        }

        fn batches_left(&self) -> usize {
            self.script.len()
        }
    }

    impl ConfirmationQueue for ScriptedQueue {
        fn drain_once(&mut self) -> DrainOutcome {
            let outcome = self
                .script
                .pop_front()
                .expect("one explicit batch per drain");
            if outcome.invalidated() {
                self.sequence += 1;
            }
            outcome
        }

        fn generation(&self) -> &str {
            &self.generation
        }

        fn sequence(&self) -> u64 {
            self.sequence
        }
    }

    /// Proof fixture with the managed alias marked, as the managed
    /// establishment does it before the confirmation. The caller holds the
    /// guard across the mark and the confirmation, as the writer lock does.
    fn proof_with_alias(guard: &NetworkGuard, fixture: &Fixture, receipt: &mut Receipt) {
        fixture
            .network
            .mark_probe_link(
                guard,
                &fixture.directory,
                receipt,
                &SetupCancellation::default(),
            )
            .unwrap();
    }

    #[test]
    fn an_accepted_initial_confirmation_marks_the_alias_before_the_drain_and_the_proof() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let guard = fixture.guard();
        let reads_mark = fixture.reads.lock().unwrap().len();
        proof_with_alias(&guard, &fixture, &mut receipt);
        let ops_mark = fixture.ops().len();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut queue = ScriptedQueue::new(vec![quiet_outcome(), quiet_outcome()]);
        fixture
            .network
            .confirm_setup(
                &receipt,
                &grant,
                &mut queue,
                &SetupCancellation::default(),
                Some(deadline),
            )
            .unwrap();

        // The alias is marked before the drain and the proof, and the proof
        // round runs with the establishment deadline on every read.
        let reads = fixture.reads_since(reads_mark);
        let alias_pos = reads
            .iter()
            .position(|(command, ..)| command.contains(" alias "))
            .expect("the managed establishment must mark the alias");
        let first_phase_read = reads
            .iter()
            .position(|(_, _, mode)| *mode == RunMode::Abortable)
            .expect("the confirmation round must issue reads");
        assert!(
            alias_pos < first_phase_read,
            "the alias write must precede the drain and the proof"
        );
        let phase_reads: Vec<_> = reads
            .iter()
            .filter(|(_, _, mode)| *mode == RunMode::Abortable)
            .collect();
        assert!(!phase_reads.is_empty());
        for (command, seen, _mode) in phase_reads {
            assert_eq!(
                *seen,
                Some(deadline),
                "proof read lost the deadline: {command}"
            );
        }
        assert_eq!(
            queue.batches_left(),
            0,
            "the accepted proof is exactly two quiet drains"
        );
        assert!(
            fixture.writes_since(ops_mark).is_empty(),
            "the confirmation issued a write"
        );
        assert!(receipt.probe_marked);
    }

    #[test]
    fn an_expired_deadline_is_refused_before_the_first_drain() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        proof_with_alias(&_guard, &fixture, &mut receipt);
        let reads_mark = fixture.reads.lock().unwrap().len();
        let ops_mark = fixture.ops().len();
        let mut queue = ScriptedQueue::new(vec![quiet_outcome(), quiet_outcome()]);
        let result = fixture.network.confirm_setup(
            &receipt,
            &grant,
            &mut queue,
            &SetupCancellation::default(),
            Some(Instant::now() - Duration::from_secs(1)),
        );
        let error = match result {
            Ok(_) => panic!("an expired deadline must refuse the confirmation"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "installation confirmation deadline elapsed"
        );
        assert_eq!(
            error.kind(),
            io::ErrorKind::TimedOut,
            "the phase deadline must classify as TimedOut at the boundary: {error}"
        );
        assert_eq!(queue.batches_left(), 2, "no drain may run");
        assert_eq!(fixture.reads.lock().unwrap().len(), reads_mark);
        assert_eq!(fixture.ops().len(), ops_mark);
    }

    #[test]
    fn a_capacity_loss_exhausts_the_attempts_without_starting_a_round() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        proof_with_alias(&_guard, &fixture, &mut receipt);
        let reads_mark = fixture.reads.lock().unwrap().len();
        let mut queue = ScriptedQueue::new(vec![
            capacity_loss_outcome(),
            capacity_loss_outcome(),
            capacity_loss_outcome(),
        ]);
        let result = fixture.network.confirm_setup(
            &receipt,
            &grant,
            &mut queue,
            &SetupCancellation::default(),
            Some(Instant::now() + Duration::from_secs(60)),
        );
        let error = match result {
            Ok(_) => panic!("an unstabilizing queue must refuse the confirmation"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "network scope confirmation did not stabilize",
            "{error}"
        );
        assert_eq!(
            queue.batches_left(),
            0,
            "every attempt must drain one batch"
        );
        assert_eq!(
            fixture.reads.lock().unwrap().len(),
            reads_mark,
            "a lost queue never starts the round"
        );
    }

    #[test]
    fn an_already_cancelled_setup_refuses_before_the_first_drain() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        proof_with_alias(&_guard, &fixture, &mut receipt);
        let reads_mark = fixture.reads.lock().unwrap().len();
        let cancel = SetupCancellation::default();
        cancel.cancel();
        let mut queue = ScriptedQueue::new(vec![quiet_outcome(), quiet_outcome()]);
        let result = fixture.network.confirm_setup(
            &receipt,
            &grant,
            &mut queue,
            &cancel,
            Some(Instant::now() + Duration::from_secs(60)),
        );
        let error = match result {
            Ok(_) => panic!("a cancelled setup must refuse the confirmation"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
        assert_eq!(queue.batches_left(), 2, "no drain may run");
        assert_eq!(fixture.reads.lock().unwrap().len(), reads_mark);
    }

    #[test]
    fn a_refused_initial_proof_keeps_the_receipt_without_a_write() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let guard = fixture.guard();
        proof_with_alias(&guard, &fixture, &mut receipt);
        let ops_mark = fixture.ops().len();
        let reads_mark = fixture.reads.lock().unwrap().len();
        // Every attempt's post-round drain carries an event: the proof never
        // stabilizes and the receipt is kept exactly as the apply and the
        // alias mark left it — the current teardown removes it later.
        let mut queue = ScriptedQueue::new(vec![
            quiet_outcome(),
            frames_outcome(1),
            quiet_outcome(),
            quiet_outcome(),
            frames_outcome(1),
            quiet_outcome(),
            quiet_outcome(),
            frames_outcome(1),
            quiet_outcome(),
        ]);
        let result = fixture.network.confirm_setup(
            &receipt,
            &grant,
            &mut queue,
            &SetupCancellation::default(),
            Some(Instant::now() + Duration::from_secs(60)),
        );
        let error = match result {
            Ok(_) => panic!("a proof that never stabilizes must be refused"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "network scope confirmation did not stabilize",
            "{error}"
        );
        assert!(
            fixture.reads.lock().unwrap().len() > reads_mark,
            "a discarded attempt still runs the round"
        );
        assert!(
            fixture.writes_since(ops_mark).is_empty(),
            "a refused confirmation issued a write"
        );
        assert!(receipt.probe_marked, "the receipt is kept for the teardown");
        assert!(receipt.confirmed);
        assert!(!receipt.complete);
        // The refused proof leaves the receipt exactly as the apply and the
        // alias mark left it: the current teardown converges the cleanup.
        fixture
            .network
            .clean(&guard, &fixture.directory, &receipt)
            .unwrap();
        {
            let kernel = fixture.kernel.lock().unwrap();
            assert!(kernel.routes.is_empty());
            assert!(kernel.dns.is_empty() && kernel.domains.is_empty());
        }
    }

    #[test]
    fn an_event_crossing_the_round_discards_the_proof_and_accepts_a_fresh_one() {
        let (fixture, mut receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        proof_with_alias(&_guard, &fixture, &mut receipt);
        let ops_mark = fixture.ops().len();
        // Attempt 1: quiet before, the event crosses the round, the proof is
        // discarded. Attempt 2: quiet before and after — accepted.
        let mut queue = ScriptedQueue::new(vec![
            quiet_outcome(),
            frames_outcome(2),
            quiet_outcome(),
            quiet_outcome(),
            quiet_outcome(),
        ]);
        fixture
            .network
            .confirm_setup(
                &receipt,
                &grant,
                &mut queue,
                &SetupCancellation::default(),
                Some(Instant::now() + Duration::from_secs(60)),
            )
            .unwrap();
        assert_eq!(
            queue.batches_left(),
            0,
            "five drains: one before each attempt, two after the first round"
        );
        let writes = fixture.writes_since(ops_mark);
        assert!(
            writes.is_empty(),
            "the confirmation issued a write: {writes:?}"
        );
    }

    #[test]
    fn the_legacy_setup_without_alias_confirms_through_the_same_phase() {
        // The unmarked path (no managed cleanup): the round proves the
        // PPP identity without inventing a marker.
        let (fixture, receipt, grant) = proof_fixture();
        let _guard = fixture.guard();
        assert!(!receipt.probe_marked, "the fixture is on the v1 path");
        let ops_mark = fixture.ops().len();
        let mut queue = ScriptedQueue::new(vec![quiet_outcome(), quiet_outcome()]);
        fixture
            .network
            .confirm_setup(
                &receipt,
                &grant,
                &mut queue,
                &SetupCancellation::default(),
                Some(Instant::now() + Duration::from_secs(60)),
            )
            .unwrap();
        assert_eq!(queue.batches_left(), 0);
        assert!(
            fixture.writes_since(ops_mark).is_empty(),
            "the confirmation issued a write"
        );
    }
}
