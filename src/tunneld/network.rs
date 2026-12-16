//! Journaled Linux XFRM effects serialized by the shared network writer lock.
#[path = "network/mark_partition.rs"]
mod mark_partition;
#[path = "network/marked_route_proof.rs"]
mod marked_route_proof;
#[path = "network/route_probe_destinations.rs"]
mod route_probe_destinations;
#[path = "network/route_proof_inventory.rs"]
mod route_proof_inventory;
#[path = "network/route_proof_plan.rs"]
mod route_proof_plan;
use super::observer::{DrainOutcome, Observer};
use super::protocol::{CidrV4, Generation, ProbeBinding};
use crate::netlease::{LeaseClaim, LeaseKind, LeaseScope, NetworkGuard, RegistryView, RouteRange};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

// The private IPsec ownership evidence for cleanup. The admission path
// publishes it; the cleanup and recovery paths consume it under the guard.
#[path = "network/witness.rs"]
pub(super) mod witness;

pub(super) const RECEIPT: &str = "network.json";
pub(super) const MAX_IPSEC_ROUTES: usize = 64;
const MAX_REQID: u16 = 0x3fff;
// iproute2 defaults to RTPROT_BOOT for the explicit routes added by netd.
const PROTOCOL: &str = "boot";
const MAX_OUTPUT: usize = 1024 * 1024;
// A positive round may be repeated at most this many times within the one
// absolute deadline the establishment wait started: the retry does not grant
// a fresh deadline.
pub(super) const MAX_CONFIRMATION_ATTEMPTS: usize = 3;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Egress {
    dev: String,
    prefsrc: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    ifindex: u32,
}

/// Assemble the complete claim without counting repeated routes or endpoints.
pub(super) fn lease_scope(
    routes: impl IntoIterator<Item = (Ipv4Addr, u8)>,
    gateways: impl IntoIterator<Item = Ipv4Addr>,
    dns_domains: Vec<String>,
) -> LeaseScope {
    let mut seen: Vec<RouteRange> = Vec::new();
    for (address, prefix) in routes {
        // Every caller passes already-validated prefixes (1..=32).
        let range = RouteRange::new(address, prefix).expect("validated prefix");
        if !seen.contains(&range) {
            seen.push(range);
        }
    }
    let mut ports: Vec<Ipv4Addr> = Vec::new();
    for gateway in gateways {
        if !ports.contains(&gateway) {
            ports.push(gateway);
        }
    }
    LeaseScope {
        routes: seen,
        gateways: ports,
        dns_domains,
        default_dns: false,
        tun_ifindex: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    generation: String,
    boot: String,
    netns: (u64, u64),
    pub(super) reqid: u16,
    pub(super) if_id: u32,
    remote: Ipv4Addr,
    egress: Egress,
    routes: Vec<CidrV4>,
    vip: Option<Ipv4Addr>,
    creating: bool,
    ifindex: Option<u32>,
    routes_intended: usize,
    address_intended: bool,
    confirmed: bool,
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

pub(super) fn valid_generation(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The local identity an established IPsec session proves about itself from
/// its own record: enough for a reader to look for that link in the kernel, and
/// not enough to authorize anything before it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalIdentity {
    pub address: Ipv4Addr,
    pub interface: String,
    pub ifindex: u32,
    /// The XFRM interface id the receipt reserves, which only an XFRM link of
    /// this VPN's making answers to.
    pub if_id: u32,
}

impl Receipt {
    /// The receipt is provably the plan that precedes the first effect: no vip,
    /// no link creation, no link identity, no write intent and no confirmation.
    /// Plan-calculated routes may exist; they carry no write intent.
    pub(super) fn pre_effect_plan(&self) -> bool {
        self.vip.is_none()
            && !self.creating
            && self.ifindex.is_none()
            && self.routes_intended == 0
            && !self.address_intended
            && !self.confirmed
    }

    pub(super) fn select_routes(&mut self, selectors: Vec<CidrV4>) -> io::Result<()> {
        if selectors.is_empty()
            || !selectors.iter().enumerate().all(|(index, selected)| {
                !selectors[..index].contains(selected)
                    && self.routes.iter().any(|r| contains(r, selected))
            })
        {
            return Err(invalid("negotiated selectors do not match the policy"));
        }
        self.routes = selectors;
        Ok(())
    }

    pub(super) fn name(&self) -> String {
        format!("vpnti{}", self.reqid)
    }

    pub(super) fn vip(&self) -> Option<Ipv4Addr> {
        self.vip
    }

    /// The XFRM interface id this receipt reserves, which the kernel link of
    /// the session must answer to.
    pub(super) fn if_id(&self) -> u32 {
        self.if_id
    }

    /// A lease records the virtual host address alongside destination routes.
    /// Only a VIP that is exclusively local can be shared with another tunnel.
    pub(super) fn shareable_vip(&self) -> Option<Ipv4Addr> {
        self.vip.filter(|vip| {
            !self
                .routes
                .iter()
                .any(|route| overlaps(route_key(route), ((*vip).into(), 32)))
        })
    }

    fn marker(&self) -> String {
        format!("vpnt:{}", self.generation)
    }

    /// What this session proves about its own local identity once it was
    /// confirmed on a link the kernel identified, before its cleanup completed
    /// and with the address proven exclusively local: the address, the
    /// interface that holds it, that link's kernel index and the XFRM interface
    /// id the receipt reserves for it. `None` when the session cannot be the
    /// owner of an address a sibling shares. The generation, namespace and boot
    /// identity are the ones [`Receipt::load`] validated for the directory it
    /// came from, and the kernel index and interface id are what a reader must
    /// find on the live link before trusting this record for a row.
    pub(super) fn proven_local_identity(&self) -> Option<LocalIdentity> {
        if !self.confirmed || self.complete {
            return None;
        }
        Some(LocalIdentity {
            address: self.shareable_vip()?,
            interface: self.name(),
            ifindex: self.ifindex?,
            if_id: self.if_id,
        })
    }

    fn validate(&self, directory: &Path, namespace: &Namespace) -> io::Result<()> {
        if !valid_generation(&self.generation)
            || directory.file_name().and_then(|n| n.to_str()) != Some(&self.generation)
            || !(1..=MAX_REQID).contains(&self.reqid)
            || self.if_id != u32::from(self.reqid)
            || self.routes_intended > self.routes.len()
            || self.address_intended && self.vip.is_none()
            || self.netns != namespace.id
            || self.boot != namespace.boot
        {
            return Err(invalid(
                "receipt identity does not match generation and namespace",
            ));
        }
        Ok(())
    }

    /// A writer's load of the record. The guard is the proof that the caller
    /// holds the network lock, which is a discipline the read does not consume.
    pub(super) fn load(directory: &Path, _guard: &NetworkGuard) -> io::Result<Self> {
        Self::load_at(directory)
    }

    /// The same record read by a reader that cannot mutate anything: the
    /// view is the reader's proof that the registry was read under the shared
    /// lock, and it names no effect.
    pub(super) fn read_under(directory: &Path, _view: &RegistryView<'_>) -> io::Result<Self> {
        Self::load_at(directory)
    }

    fn load_at(directory: &Path) -> io::Result<Self> {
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
        let temp = directory.join("network.tmp");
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
}

/// Order cancellation with the start of admission effects. Polling can
/// observe the flag without waiting for the current effect to start.
#[derive(Default)]
pub(super) struct SetupCancellation {
    cancelled: Arc<AtomicBool>,
    effects: Mutex<()>,
}

impl SetupCancellation {
    pub(super) fn cancel(&self) {
        let _effects = self.effects.lock().expect("setup effects");
        self.cancelled.store(true, Ordering::Release);
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if self.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "client canceled setup",
            ));
        }
        Ok(())
    }

    pub(super) fn start<T>(&self, start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let _effects = self.effects.lock().expect("setup effects");
        self.check()?;
        start()
    }
}

type Run = dyn Fn(&str, &[&str], Option<&SetupCancellation>, Option<Instant>) -> io::Result<Vec<u8>>
    + Send
    + Sync;

/// One recorded read attempt of the test fixtures: command and deadline.
#[cfg(test)]
type RecordedRead = (String, Option<Instant>);
/// The recorder shared with the fake runners in tests.
#[cfg(test)]
type RecordedReads = Arc<Mutex<Vec<RecordedRead>>>;
/// A fake-runner command executed by the read-only fixture network.
#[cfg(test)]
type FixtureRun = dyn Fn(&str, &[&str]) -> io::Result<Vec<u8>> + Send + Sync;

pub(super) struct Network(Box<Run>);

impl Default for Network {
    fn default() -> Self {
        Self(Box::new(run_command))
    }
}

#[derive(Deserialize)]
struct Link {
    ifname: String,
    ifindex: u32,
    link: Option<String>,
    ifalias: Option<String>,
    flags: Vec<String>,
    #[serde(default)]
    link_type: Option<String>,
    linkinfo: Option<LinkInfo>,
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: String,
    info_data: Option<serde_json::Value>,
}

impl Link {
    fn xfrm_id(&self) -> io::Result<Option<u32>> {
        let Some(info) = self
            .linkinfo
            .as_ref()
            .filter(|info| info.info_kind == "xfrm")
        else {
            return Ok(None);
        };
        let id = info
            .info_data
            .as_ref()
            .and_then(|data| data.get("if_id"))
            .and_then(|id| id.as_str())
            .ok_or_else(|| invalid("unrecognized XFRM link ID"))?;
        number(id).map(Some)
    }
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
    gateway: Option<std::net::IpAddr>,
    nhid: Option<u32>,
    metric: Option<u32>,
    prefsrc: Option<std::net::IpAddr>,
    encap: Option<serde_json::Value>,
    via: Option<serde_json::Value>,
    #[serde(default)]
    flags: Vec<String>,
}

impl Route {
    fn main_table(&self) -> bool {
        self.table.as_deref().is_none_or(|table| table == "main")
    }

    /// The row names no next hop, no encapsulation, no metric and no flag:
    /// it reaches its destination directly, so nothing behind it can hold an
    /// address the inventory does not already list.
    fn direct(&self) -> bool {
        self.gateway.is_none()
            && self.metric.is_none()
            && self.nhid.is_none()
            && self.nexthops.is_none()
            && self.encap.is_none()
            && self.via.is_none()
            && self.flags.is_empty()
    }

    /// The destination of the row, when it names one: `default` and
    /// `0.0.0.0/0` name none and are never a sibling's row.
    fn destination(&self) -> io::Result<Option<(u32, u8)>> {
        if matches!(self.dst.as_str(), "default" | "0.0.0.0/0") {
            return Ok(None);
        }
        fib_destination(&self.dst).map(Some)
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
    prefixlen: u8,
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    if bytes.len() > MAX_OUTPUT {
        return Err(invalid("network response exceeds limit"));
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid network JSON response"))
}

/// A kernel identifier: decimal or `0x`-prefixed hexadecimal.
pub(super) fn number(s: &str) -> io::Result<u32> {
    s.strip_prefix("0x")
        .map_or_else(|| s.parse(), |hex| u32::from_str_radix(hex, 16))
        .map_err(|_| invalid("invalid XFRM identifier"))
}

fn xfrm_mark(text: &str) -> io::Result<(u32, u32)> {
    let (value, mask) = text
        .split_once('/')
        .ok_or_else(|| invalid("missing XFRM mark mask"))?;
    Ok((number(value)?, number(mask)?))
}

#[derive(PartialEq, Eq)]
struct EspState {
    src: IpAddr,
    dst: IpAddr,
    spi: u32,
    reqid: u32,
    if_id: Option<u32>,
    mark: Option<(u32, u32)>,
    tunnel: bool,
}

fn esp_states(text: &str) -> io::Result<Vec<EspState>> {
    let mut lines = text.lines().filter(|line| !line.is_empty()).peekable();
    let mut states = Vec::new();
    while let Some(header) = lines.next() {
        let fields: Vec<_> = header.split_ascii_whitespace().collect();
        let ["src", src, "dst", dst] = fields.as_slice() else {
            return Err(invalid("unrecognized XFRM state header"));
        };
        let mut identity = None;
        let mut if_id = None;
        let mut mark = None;
        for line in std::iter::from_fn(|| lines.next_if(|line| line.starts_with('\t'))) {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            match fields.as_slice() {
                ["proto", _, ..] if identity.is_none() => identity = Some(fields),
                ["proto", ..] => return Err(invalid("ambiguous XFRM state protocol")),
                ["if_id", value] if if_id.is_none() => if_id = Some(number(value)?),
                ["if_id", ..] => return Err(invalid("invalid XFRM state if_id")),
                ["mark", value, ..] if mark.is_none() => mark = Some(xfrm_mark(value)?),
                ["mark", ..] => return Err(invalid("invalid XFRM state mark")),
                _ => {}
            }
        }
        let fields = identity.ok_or_else(|| invalid("missing XFRM state protocol"))?;
        if fields[1] != "esp" {
            continue;
        }
        let field = |name| {
            fields
                .windows(2)
                .find(|pair| pair[0] == name)
                .ok_or_else(|| invalid("incomplete ESP state key"))
                .and_then(|pair| number(pair[1]))
        };
        let src: IpAddr = src
            .parse()
            .map_err(|_| invalid("invalid ESP source address"))?;
        let dst: IpAddr = dst
            .parse()
            .map_err(|_| invalid("invalid ESP destination address"))?;
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(invalid("inconsistent ESP address family"));
        }
        states.push(EspState {
            src,
            dst,
            spi: field("spi")?,
            reqid: field("reqid")?,
            if_id,
            mark,
            tunnel: fields.windows(2).any(|pair| pair == ["mode", "tunnel"]),
        });
    }
    Ok(states)
}

struct XfrmPolicyKey<'a> {
    index: u32,
    direction: &'a str,
    if_id: u32,
    policy_type: Option<&'a str>,
}

/// Keys whose selectors the plan already admitted. A validated witness may
/// only narrow the gate, never widen it; the identity and kernel checks stay
/// with the receipt.
fn xfrm_policy_keys<'a>(
    text: &'a str,
    receipt: &Receipt,
    evidence: Option<&witness::Witness>,
) -> io::Result<Vec<XfrmPolicyKey<'a>>> {
    // The gate is formed in this exact precedence:
    //
    // 1. The durable receipt governs alone whenever it carries effect
    //    signals: it is the later intact record and the witness is never
    //    consulted for it. Its routes are already the accepted selection,
    //    so it is never widened or narrowed by the evidence.
    // 2. A pre-effect plan without a VIP takes the VIP and the already
    //    validated selectors from the evidence of the same generation: the
    //    accepted selection narrows the gate, never widens it. The VIP is
    //    never copied into the receipt from the evidence.
    // 3. No usable proof: the early return stays. A receipt without a VIP
    //    and without evidence is the compatible path and deletes nothing.
    let (vip, selectors) = match (receipt.vip, evidence) {
        (Some(vip), _) => (vip, receipt.routes.clone()),
        (None, Some(witness)) => (witness.vip(), witness.selectors().to_vec()),
        (None, None) => return Ok(Vec::new()),
    };
    let vip = (u32::from(vip), 32);
    let mut lines = text.lines().filter(|line| !line.is_empty()).peekable();
    let mut keys = Vec::new();
    while let Some(header) = lines.next() {
        if !header.starts_with("src ") {
            return Err(invalid("unrecognized XFRM policy dump"));
        }
        let mut direction = None;
        let mut mark = None;
        let mut if_id = None;
        let mut templates = 0;
        let mut owned_template = false;
        while let Some(line) = lines.next_if(|line| line.starts_with('\t')) {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            match fields.as_slice() {
                ["tmpl", "src", src, "dst", dst] => {
                    templates += 1;
                    let details = lines
                        .next_if(|line| line.starts_with("\t\t"))
                        .unwrap_or_default();
                    let details: Vec<_> = details.split_ascii_whitespace().collect();
                    owned_template = details.starts_with(&["proto", "esp"])
                        && details.windows(2).any(|pair| pair == ["mode", "tunnel"])
                        && src
                            .parse()
                            .ok()
                            .zip(dst.parse().ok())
                            .is_some_and(|(src, dst)| matches_transport(receipt, src, dst));
                }
                ["tmpl", ..] => templates += 1,
                ["if_id", value] if if_id.is_none() => if_id = Some(number(value)?),
                ["if_id", ..] => return Err(invalid("invalid XFRM policy if_id")),
                ["dir", ..] if direction.is_none() => direction = Some(fields),
                ["dir", ..] => return Err(invalid("ambiguous XFRM policy direction")),
                ["mark", value, ..] if mark.is_none() => mark = Some(xfrm_mark(value)?),
                ["mark", ..] => return Err(invalid("invalid XFRM policy mark")),
                _ => {}
            }
        }
        let Some(if_id) = if_id.filter(|if_id| *if_id == receipt.if_id) else {
            continue;
        };
        if mark.unwrap_or_default() != (0, 0) || templates != 1 || !owned_template {
            continue;
        }
        let header_fields: Vec<_> = header.split_ascii_whitespace().collect();
        let (src, dst) = match header_fields.as_slice() {
            ["src", src, "dst", dst] => (*src, *dst),
            ["src", src, "dst", dst, "uid", uid] if uid.parse::<u32>().is_ok() => (*src, *dst),
            _ => continue,
        };
        let (Ok(src), Ok(dst)) = (prefix(src), prefix(dst)) else {
            continue;
        };
        if !selectors
            .iter()
            .map(route_key)
            .any(|route| (src == vip && dst == route) || (dst == vip && src == route))
        {
            continue;
        }
        let Some(fields) = direction else {
            return Err(invalid("missing XFRM policy direction"));
        };
        let ["dir", direction @ ("out" | "in" | "fwd"), ..] = fields.as_slice() else {
            return Err(invalid("invalid XFRM policy direction"));
        };
        let field = |name| {
            fields
                .windows(2)
                .find(|pair| pair[0] == name)
                .map(|pair| pair[1])
        };
        let index = field("index")
            .map(number)
            .transpose()?
            .filter(|index| *index != 0)
            .ok_or_else(|| invalid("missing XFRM policy index"))?;
        let policy_type = field("ptype");
        if !matches!(policy_type, None | Some("main" | "sub")) {
            return Err(invalid("invalid XFRM policy type"));
        }
        keys.push(XfrmPolicyKey {
            index,
            direction,
            if_id,
            policy_type,
        });
    }
    Ok(keys)
}

fn matches_transport(receipt: &Receipt, src: IpAddr, dst: IpAddr) -> bool {
    let local = IpAddr::V4(receipt.egress.prefsrc);
    let remote = IpAddr::V4(receipt.remote);
    (src == local && dst == remote) || (src == remote && dst == local)
}

pub(super) fn cidr_text(cidr: &CidrV4) -> String {
    format!("{}/{}", cidr.network(), cidr.prefix())
}

pub(super) fn prefix(text: &str) -> io::Result<(u32, u8)> {
    let (address, length) = text.split_once('/').unwrap_or((text, "32"));
    let addr = address
        .parse::<Ipv4Addr>()
        .map_err(|_| invalid("invalid FIB address"))?;
    let bits = length
        .parse::<u8>()
        .ok()
        .filter(|n| *n <= 32)
        .ok_or_else(|| invalid("invalid FIB prefix"))?;
    Ok((u32::from(addr), bits))
}

pub(super) fn parse_cidr(text: &str) -> io::Result<CidrV4> {
    let (base, length) = prefix(text)?;
    CidrV4::new(base.into(), length).map_err(|_| invalid("invalid policy route"))
}

pub(super) fn overlaps(a: (u32, u8), b: (u32, u8)) -> bool {
    let shift = 32 - a.1.min(b.1);
    shift == 32 || (a.0 >> shift) == (b.0 >> shift)
}

pub(super) fn route_key(route: &CidrV4) -> (u32, u8) {
    (route.network().into(), route.prefix())
}

/// A non-default FIB destination in canonical form, so that it can be compared
/// by key with an approved route.
pub(super) fn fib_destination(text: &str) -> io::Result<(u32, u8)> {
    let (base, length) = prefix(text)?;
    if length == 0 || base.trailing_zeros() < u32::from(32 - length) {
        return Err(invalid("invalid FIB destination"));
    }
    Ok((base, length))
}

/// Where a refused route goes out, for a message that never names an address.
pub(super) fn holder(dev: Option<&str>) -> String {
    dev.map_or_else(|| "without an interface".into(), |dev| format!("on {dev}"))
}

/// The four refusals the Fortinet boundary classifies. The internal message
/// stays as it was; only the category travels typed, so a generic error with
/// the same text cannot be read as a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteRefusal {
    /// An existing route holds the very destination the tunnel needs.
    DestinationTaken,
    /// A more specific main-table route is not a directly connected network.
    ShadowedNonConnected,
    /// The approved route is taken whole by the local networks.
    TotalCoverage,
    /// A more specific route holds a DNS server to publish.
    DnsShadowed,
}

#[derive(Debug)]
struct TypedRefusal(RouteRefusal, String);

impl std::fmt::Display for TypedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for TypedRefusal {}

pub(super) fn refusal_error(kind: RouteRefusal, message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, TypedRefusal(kind, message))
}

/// The refusal category an error carries, if it carries one.
pub(super) fn route_refusal(error: &io::Error) -> Option<RouteRefusal> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TypedRefusal>())
        .map(|inner| inner.0)
}

/// An existing route holds the very destination the tunnel needs. Names the
/// interface and the prefix length, never the address.
pub(super) fn collision(length: u8, dev: Option<&str>) -> io::Error {
    refusal_error(
        RouteRefusal::DestinationTaken,
        format!(
            "VPN route /{length} collides with an existing route {}",
            holder(dev)
        ),
    )
}

/// A network the host is attached to, as the kernel lists it. `forwarded` says
/// that the route names a next hop or an encapsulation.
pub(super) fn is_connected_network(
    kind: Option<&str>,
    protocol: Option<&str>,
    scope: Option<&str>,
    forwarded: bool,
) -> bool {
    kind.is_none_or(|kind| kind == "unicast")
        && protocol == Some("kernel")
        && scope == Some("link")
        && !forwarded
}

/// A main table route more specific than an approved one takes its addresses
/// from the tunnel, which is accepted only of a connected network: anything
/// else could steer approved traffic away, as a route pushed by DHCP does.
pub(super) fn check_shadow(
    approved: impl Iterator<Item = (u32, u8)>,
    destination: (u32, u8),
    dev: Option<&str>,
    connected: bool,
) -> io::Result<()> {
    let shadowed = approved
        .filter(|&route| destination.1 > route.1 && overlaps(route, destination))
        .map(|route| route.1)
        .max();
    match shadowed {
        Some(length) if !connected => Err(refusal_error(
            RouteRefusal::ShadowedNonConnected,
            format!(
                "VPN route /{length} is shadowed by a non-connected route /{} {}",
                destination.1,
                holder(dev)
            ),
        )),
        _ => Ok(()),
    }
}

/// The alias the network helper puts on every TUN it owns.
const HELPER_ALIAS: &str = "vpnt-helper";

/// The one local host row of an established sibling this session may share:
/// the address, the interface that holds it and the generation that owns that
/// interface. The sibling's own receipt and READY claim declare it, and every
/// field is rechecked against the kernel under the writer lock before the
/// first effect of this session: an address that merely equals one is not a
/// reason to skip a collision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SiblingLocal {
    pub(super) address: Ipv4Addr,
    pub(super) interface: String,
    pub(super) ifindex: u32,
    pub(super) generation: String,
}

pub(super) struct InstallScope<'a> {
    pub(super) vip: Ipv4Addr,
    pub(super) approved: &'a [Ipv4Addr],
    pub(super) shared: Option<&'a SiblingLocal>,
}

impl SiblingLocal {
    /// The kernel alias that marks the sibling's own link.
    fn marker(&self) -> String {
        format!("vpnt:{}", self.generation)
    }

    /// The kernel's own host row for the shared address on the sibling's
    /// interface: a `local` route in the `local` table, of the kernel
    /// protocol, host scope, direct, sourced from that address. A row of
    /// another type, in another table, on another interface, or naming a next
    /// hop, is not the sibling's row: it stays a collision.
    fn owns_local_route(&self, row: &Route) -> bool {
        row.dev.as_deref() == Some(self.interface.as_str())
            && row.table.as_deref() == Some("local")
            && row.kind.as_deref() == Some("local")
            && row.scope.as_deref() == Some("host")
            && row.protocol.as_deref() == Some("kernel")
            && row.prefsrc == Some(IpAddr::V4(self.address))
            && row.direct()
            && fib_destination(&row.dst).ok() == Some((self.address.into(), 32))
    }

    /// The link that must carry the row now: exactly one link answers to the
    /// sibling's name and exactly one to its index, both of them the same PPP
    /// link, marked with the sibling's generation and up. A renamed, replaced,
    /// duplicated or down link proves nothing about the address.
    fn link_is_live(&self, links: &[Link]) -> bool {
        let marker = self.marker();
        let mut possible = links
            .iter()
            .filter(|link| link.ifname == self.interface || link.ifindex == self.ifindex);
        let Some(link) = possible.next() else {
            return false;
        };
        link.ifname == self.interface
            && link.ifindex == self.ifindex
            && link.ifalias.as_deref() == Some(marker.as_str())
            && link.link_type.as_deref() == Some("ppp")
            && link.flags.iter().any(|flag| flag == "UP")
            && possible.next().is_none()
    }
}

/// Whether one row of the snapshot is the helper's own route over the
/// corroborated TUN of a sibling: the shape `ip route add <network> dev
/// vpnt<n>` leaves in the kernel — unicast in the main table, direct, link
/// scope, no preferred source, the protocol of the routes the writers add —
/// over a unique link the current inventory proves to be a helper-owned tun
/// that is up. The connected range of that TUN carries the kernel protocol and
/// a source address, so it can never be excused by this predicate.
fn helper_broad_route(row: &Route, name: &str, ifindex: u32, links: &[Link]) -> bool {
    row.dev.as_deref() == Some(name)
        && row.main_table()
        && row.kind.as_deref() == Some("unicast")
        && row.protocol.as_deref() == Some(PROTOCOL)
        && row.scope.as_deref() == Some("link")
        && row.direct()
        && row.prefsrc.is_none()
        && ifindex != 0
        && {
            let mut named = links.iter().filter(|link| link.ifname == name);
            let Some(link) = named.next() else {
                return false;
            };
            named.next().is_none()
                && link.ifindex == ifindex
                && link
                    .linkinfo
                    .as_ref()
                    .is_some_and(|info| info.info_kind == "tun")
                && link.ifalias.as_deref() == Some(HELPER_ALIAS)
                && link.flags.iter().any(|flag| flag == "UP")
        }
}

/// The smallest address of `route` that none of the more specific destinations
/// takes, or `None` when together they take all of it.
fn probe_address(route: (u32, u8), others: &[(u32, u8)]) -> Option<Ipv4Addr> {
    let last = |key: (u32, u8)| u64::from(key.0) | (u64::from(u32::MAX) >> key.1);
    let mut inside: Vec<_> = others
        .iter()
        .copied()
        .filter(|&other| other.1 > route.1 && overlaps(route, other))
        .collect();
    inside.sort_unstable();
    let mut free = u64::from(route.0);
    for other in inside {
        if u64::from(other.0) > free {
            break;
        }
        free = free.max(last(other) + 1);
    }
    u32::try_from(free)
        .ok()
        .filter(|_| free <= last(route))
        .map(Ipv4Addr::from)
}

/// The address to look up for each approved route. A route that the more
/// specific destinations take whole would never reach the tunnel: refused.
pub(super) fn probe_addresses(
    routes: impl Iterator<Item = (u32, u8)>,
    others: &[(u32, u8)],
) -> io::Result<Vec<Ipv4Addr>> {
    routes
        .map(|route| {
            probe_address(route, others).ok_or_else(|| {
                refusal_error(
                    RouteRefusal::TotalCoverage,
                    format!(
                        "VPN route /{} is entirely covered by local networks",
                        route.1
                    ),
                )
            })
        })
        .collect()
}

fn contains(route: &CidrV4, selected: &CidrV4) -> bool {
    route.prefix() <= selected.prefix() && overlaps(route_key(route), route_key(selected))
}

fn rule_word(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| number(value.as_str()?).ok())
}

#[derive(PartialEq)]
pub(super) struct PolicyInventory {
    rules: Vec<Value>,
    additional_tables: BTreeMap<String, Vec<Value>>,
    marked_rules: Vec<(u32, u32)>,
}

impl PolicyInventory {
    pub(super) fn require_unchanged(&self, current: &Self) -> io::Result<()> {
        if self != current {
            return Err(invalid(
                "IPv4 policy routing inventory changed during configuration",
            ));
        }
        Ok(())
    }

    /// The (mask, value) pairs of the admitted marked rules, in admission
    /// order. Lookup and terminal rules alike; the projection deliberately
    /// carries no action.
    #[allow(dead_code)]
    pub(super) fn marked_rules(&self) -> &[(u32, u32)] {
        &self.marked_rules
    }
}

pub(super) fn check_ipv4_rules(
    read_ip: impl Fn(&[&str]) -> io::Result<Vec<u8>>,
    protected: &[(u32, u8)],
) -> io::Result<PolicyInventory> {
    let rules: Vec<Value> = decode(&read_ip(&["-4", "-j", "rule", "show"])?)?;
    let standard = [(0, "local"), (32766, "main"), (32767, "default")];
    let mut seen = [false; 3];
    let mut additional_tables = BTreeMap::new();
    let mut marked_rules: Vec<(u32, u32)> = Vec::new();
    for rule in &rules {
        let priority = rule.get("priority").and_then(Value::as_u64);
        let table = rule.get("table").and_then(Value::as_str).filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                && name.as_bytes()[0].is_ascii_alphanumeric()
        });
        let reject = |reason| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "IPv4 policy rule priority {} table {}: {reason}",
                    priority.map_or_else(|| "unknown".into(), |n| n.to_string()),
                    table.unwrap_or("-")
                ),
            )
        };
        let Some(fields) = rule.as_object() else {
            return Err(reject("invalid rule"));
        };
        if !priority.is_some_and(|n| u32::try_from(n).is_ok())
            || rule["src"] != "all"
            || rule.get("dst").is_some_and(|dst| dst != "all")
        {
            return Err(reject("unsupported selector"));
        }
        if fields.len() == 3
            && let Some(index) = standard
                .iter()
                .position(|&(pref, name)| priority == Some(pref) && table == Some(name))
        {
            if std::mem::replace(&mut seen[index], true) {
                return Err(reject("duplicate standard rule"));
            }
            continue;
        }

        let plain = |key: &str| matches!(key, "priority" | "src" | "dst" | "table");
        if let Some(mark) = rule.get("fwmark") {
            // iproute2 omits the mask for an exact mark match. The effective
            // mark must exclude zero, and the rule must not negate the match.
            let mask = rule.get("fwmask").map_or(Some(u32::MAX), rule_word);
            let predicate = rule_word(mark)
                .zip(mask)
                .filter(|(value, mask)| value & mask != 0);
            let has_table = rule.get("table").is_some();
            let has_action = rule.get("action").is_some();
            let lookup = !has_action && matches!(table, Some("main" | "default" | "254" | "253"));
            let terminal = !has_table
                && matches!(
                    rule["action"].as_str(),
                    Some("unreachable" | "blackhole" | "prohibit")
                );
            if let Some((value, mask)) = predicate
                && (lookup || terminal)
                && fields
                    .keys()
                    .all(|key| plain(key) || matches!(key.as_str(), "fwmark" | "fwmask" | "action"))
            {
                // Admitted by the same gate: carry the (mask, value) pair
                // for the route proof's mark partition.
                marked_rules.push((mask, value));
                continue;
            }
            return Err(reject("unsupported marked rule"));
        }

        let Some(table) = table.filter(|name| {
            !matches!(*name, "local" | "main" | "default" | "all" | "unspec")
                && !matches!(name.parse::<u32>(), Ok(0 | 253..=255))
        }) else {
            return Err(reject("unsupported table"));
        };
        if !fields.keys().all(|key| plain(key)) {
            return Err(reject("unsupported rule fields"));
        }
        if let Entry::Vacant(entry) = additional_tables.entry(table.to_owned()) {
            let routes: Vec<Value> = read_ip(&["-4", "-j", "route", "show", "table", table])
                .and_then(|bytes| decode(&bytes))
                .map_err(|_| reject("could not read the routing table"))?;
            for route in &routes {
                let dst = route["dst"]
                    .as_str()
                    .ok_or_else(|| reject("could not read the routing table"))?;
                if dst == "default" {
                    return Err(reject("default route in an additional table"));
                }
                let dst = prefix(dst).map_err(|_| reject("invalid route destination"))?;
                if dst.1 == 0 {
                    return Err(reject("default route in an additional table"));
                }
                if protected.iter().any(|scope| overlaps(*scope, dst)) {
                    return Err(reject("route overlaps protected destinations"));
                }
            }
            entry.insert(routes);
        }
    }
    if let Some(index) = seen.iter().position(|present| !present) {
        let (priority, table) = standard[index];
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing IPv4 policy rule priority {priority} table {table}"),
        ));
    }
    Ok(PolicyInventory {
        rules,
        additional_tables,
        marked_rules,
    })
}

/// Prove that the kernel selects the tunnel for the approved routes. A more
/// specific route of the local table, or of the main table on another
/// interface, wins by longest prefix, so each lookup uses the smallest address
/// none of them takes. The same listing refuses a route taken whole, and a main
/// table route that is more specific and not a connected network, so one that
/// appeared during the configuration is seen; one added after the listing is
/// not. Returns how many routes connected networks cover in part.
pub(super) fn verify_tunnel_routes(
    read_ip: impl Fn(&[&str]) -> io::Result<Vec<u8>>,
    routes: &[CidrV4],
    interface: &str,
) -> io::Result<usize> {
    #[derive(Deserialize)]
    struct SelectedDevice {
        dev: String,
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    let listed: Vec<Route> = decode(&read_ip(&[
        "-4", "-j", "-d", "route", "show", "table", "all",
    ])?)?;
    let mut others = Vec::new();
    // Destinations of the main table on other interfaces.
    let mut attached = Vec::new();
    for row in &listed {
        let foreign_main = row.main_table() && row.dev.as_deref() != Some(interface);
        let local = row.table.as_deref() == Some("local");
        if !(foreign_main || local) || row.dst == "default" {
            continue;
        }
        let destination = prefix(&row.dst)?;
        if foreign_main {
            check_shadow(
                routes.iter().map(route_key),
                destination,
                row.dev.as_deref(),
                row.connected_network(),
            )?;
            attached.push(destination);
        }
        others.push(destination);
    }
    let probes = probe_addresses(routes.iter().map(route_key), &others)?;
    // The more specific ones among them passed as connected networks.
    let partly_covered = routes
        .iter()
        .map(route_key)
        .filter(|&route| {
            attached
                .iter()
                .any(|&network: &(u32, u8)| network.1 > route.1 && overlaps(route, network))
        })
        .count();
    if partly_covered > 0 {
        eprintln!(
            "vpnt-tunneld: {partly_covered} approved routes partly covered by connected networks"
        );
    }
    for probe in probes {
        let selected: Vec<SelectedDevice> =
            decode(&read_ip(&["-4", "-j", "route", "get", &probe.to_string()])?)?;
        let [selected] = selected.as_slice() else {
            return Err(invalid("ambiguous tunnel route lookup"));
        };
        if selected.dev != interface
            || selected
                .kind
                .as_deref()
                .is_some_and(|kind| kind != "unicast")
        {
            return Err(invalid(
                "tunnel route lookup selected a different interface",
            ));
        }
    }
    Ok(partly_covered)
}

/// The generation and sequence recorded after the queue was observed quiet.
/// One fresh stamp per attempt: after an event, the sequence diverges in
/// every later attempt even with a new proof, and an old stamp would never
/// match again.
#[derive(Debug, PartialEq, Eq)]
struct ProofStamp {
    generation: String,
    sequence: u64,
}

impl ProofStamp {
    fn record(generation: &str, sequence: u64) -> Self {
        Self {
            generation: generation.to_owned(),
            sequence,
        }
    }

    fn holds(&self, generation: &str, sequence: u64) -> bool {
        self.generation == generation && self.sequence == sequence
    }
}

/// The acceptance rule of one confirmation attempt. A proof authorizes only
/// when the queue was observed quiet before and after the positive round and
/// the fresh stamp still holds: an event, loss, cap or interruption crossing
/// the round discards the result.
fn confirmation_accepts(before: &DrainOutcome, stamp_holds: bool, after: &DrainOutcome) -> bool {
    before.quiet() && stamp_holds && after.quiet()
}

/// The slice of the confirmation queue the bounded confirmation phase reads:
/// one drain pass, and the stamp identity. The live observer implements it;
/// the fixture tests in this module drive the same phase with a scripted
/// queue, with no netlink involved.
pub(super) trait ConfirmationQueue {
    fn drain_once(&mut self) -> DrainOutcome;
    fn generation(&self) -> &str;
    fn sequence(&self) -> u64;
}

impl ConfirmationQueue for Observer {
    fn drain_once(&mut self) -> DrainOutcome {
        self.drain()
    }

    fn generation(&self) -> &str {
        self.generation()
    }

    fn sequence(&self) -> u64 {
        self.sequence()
    }
}

/// Maximum batches one bounded pass may absorb before the queue is declared
/// not quiet. Sized so that absorbing a full own-write batch never exhausts
/// the bound in practice.
const DRAIN_MAX_BATCHES: usize = 32;

/// Drain one bounded pass of the queue. Stops as soon as the queue is
/// observed quiet, lost or interrupted — and never re-reads past that stop —
/// and absorbs frames until one quiet batch is observed or the bound is
/// reached. The returned outcome's quiet-ness is the pass's verdict.
fn drain_bounded(
    queue: &mut impl ConfirmationQueue,
    cancel: &SetupCancellation,
) -> io::Result<DrainOutcome> {
    let mut outcome = DrainOutcome {
        frames: 0,
        loss: None,
        capped: false,
        interrupted: false,
    };
    for _ in 0..DRAIN_MAX_BATCHES {
        cancel.check()?;
        outcome = queue.drain_once();
        if outcome.quiet() || outcome.loss.is_some() || outcome.capped || outcome.interrupted {
            return Ok(outcome);
        }
        // Frames were absorbed: keep draining until the queue is observed quiet.
    }
    Ok(outcome)
}

/// The bounded confirmation phase shared by the IPsec and Fortinet
/// establishments: one fresh stamp per attempt, one drain bounded until the
/// queue is observed quiet before and after the read-only round, and no
/// event, loss, cap or interruption crossing a round — a loss or cap during
/// a round discards the proof. Retries start from the drain and new
/// stamps, share the establishment deadline and the aggregate attempt
/// limit, and never reset their count on an event. Cancellation errors
/// propagate exactly as they do on the installation path.
///
/// Each consumer supplies the phase deadline's error kind. The IPsec rollback
/// removes the link through
/// the receipt domain; the Fortinet error path keeps the receipt and lets
/// the current teardown remove exactly what the attempt applied.
pub(super) fn bounded_confirmation<Q: ConfirmationQueue, R: FnMut(io::Error) -> io::Error>(
    queue: &mut Q,
    round: &mut dyn FnMut() -> io::Result<()>,
    cancel: &SetupCancellation,
    deadline: Option<Instant>,
    max_attempts: usize,
    deadline_kind: io::ErrorKind,
    mut rollback: R,
) -> io::Result<()> {
    let mut attempts = 0;
    loop {
        cancel.check()?;
        check_deadline(deadline).map_err(|_| {
            rollback(io::Error::new(
                deadline_kind,
                "installation confirmation deadline elapsed",
            ))
        })?;
        let before = drain_bounded(queue, cancel)?;
        if !before.quiet() {
            attempts += 1;
            if attempts >= max_attempts {
                return Err(rollback(invalid(
                    "network scope confirmation did not stabilize",
                )));
            }
            continue;
        }
        // Record the fresh stamp only after the queue was observed quiet.
        let stamp = ProofStamp::record(queue.generation(), queue.sequence());
        round().map_err(&mut rollback)?;
        let after = drain_bounded(queue, cancel)?;
        if confirmation_accepts(
            &before,
            stamp.holds(queue.generation(), queue.sequence()),
            &after,
        ) {
            return Ok(());
        }
        attempts += 1;
        if attempts >= max_attempts {
            return Err(rollback(invalid(
                "network scope confirmation did not stabilize",
            )));
        }
    }
}

pub(super) fn rollback_error(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => io::Error::new(
            error.kind(),
            format!("{error}; network rollback failed: {cleanup}"),
        ),
    }
}

/// A validated marked route proof based on a caller's one admitted FIB dump.
/// Callers prove the unmarked transport before executing the plan.
pub(super) struct MarkedRouteProof {
    dump: Vec<Route>,
    plan: route_proof_plan::RouteProofPlan,
}

impl MarkedRouteProof {
    pub(super) fn from_dump(
        dump: &[u8],
        requested: &[(u32, u8)],
        inventory: &PolicyInventory,
        remote: Ipv4Addr,
    ) -> io::Result<Self> {
        let dump: Vec<Route> = decode(dump)?;
        let projection = route_proof_inventory::route_proof_inventory(&dump)?;
        let plan = route_proof_plan::RouteProofPlan::new(
            requested,
            &projection,
            inventory.marked_rules(),
            Some(remote),
        )?;
        Ok(Self { dump, plan })
    }

    pub(super) fn run(
        &self,
        tunnel_interface: &str,
        egress_interface: &str,
        egress_prefsrc: Ipv4Addr,
        egress_gateway: Option<Ipv4Addr>,
        read: impl FnMut(&[&str]) -> io::Result<Vec<u8>>,
    ) -> io::Result<()> {
        marked_route_proof::run_marked_plan(
            &self.plan,
            &self.dump,
            tunnel_interface,
            egress_interface,
            egress_prefsrc,
            egress_gateway,
            read,
        )
    }
}

impl Network {
    #[cfg(test)]
    pub(super) fn fake(
        run: impl Fn(&str, &[&str]) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self(Box::new(move |program, args, cancel, deadline| {
            check_deadline(deadline)?;
            match cancel {
                Some(cancel) => cancel.start(|| run(program, args)),
                None => run(program, args),
            }
        }))
    }

    fn ip(&self, args: &[&str]) -> io::Result<Vec<u8>> {
        self.run_ip(args, None)
    }

    fn run_ip(&self, args: &[&str], cancel: Option<&SetupCancellation>) -> io::Result<Vec<u8>> {
        (self.0)("/usr/bin/ip", args, cancel, None)
    }

    fn json_until<T: DeserializeOwned>(
        &self,
        args: &[&str],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<T> {
        decode(&(self.0)("/usr/bin/ip", args, cancel, deadline)?)
    }

    fn ip_until(
        &self,
        args: &[&str],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Vec<u8>> {
        (self.0)("/usr/bin/ip", args, cancel, deadline)
    }

    pub(super) fn resolve(&self, hostname: &str, approved: &[Ipv4Addr]) -> io::Result<Ipv4Addr> {
        if let Ok(address) = hostname.parse() {
            return approved
                .contains(&address)
                .then_some(address)
                .ok_or_else(|| invalid("literal transport is outside policy"));
        }
        type ResolveAddress = (i32, i32, [u8; 4]);
        #[derive(Deserialize)]
        struct Resolved {
            data: (Vec<ResolveAddress>, String, u64),
        }
        let reply: Resolved = decode(&(self.0)(
            "/usr/bin/busctl",
            &[
                "--system",
                "--json=short",
                "--timeout=3s",
                "call",
                "org.freedesktop.resolve1",
                "/org/freedesktop/resolve1",
                "org.freedesktop.resolve1.Manager",
                "ResolveHostname",
                "isit",
                "0",
                hostname,
                "2",
                "1",
            ],
            None,
            None,
        )?)?;
        if reply
            .data
            .0
            .iter()
            .any(|(_, family, _)| *family != libc::AF_INET)
        {
            return Err(invalid("resolver returned a non-IPv4 record"));
        }
        reply
            .data
            .0
            .into_iter()
            .map(|(_, _, bytes)| Ipv4Addr::from(bytes))
            .filter(|ip| approved.contains(ip))
            .min()
            .ok_or_else(|| invalid("no resolved transport is authorized"))
    }

    fn links(
        &self,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Vec<Link>> {
        self.json_until(&["-j", "-d", "link", "show"], deadline, cancel)
    }

    fn routes(&self, family: &str) -> io::Result<Vec<Route>> {
        self.routes_until(family, None, None)
    }

    fn routes_until(
        &self,
        family: &str,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Vec<Route>> {
        self.json_until(
            &[family, "-j", "-d", "route", "show", "table", "all"],
            deadline,
            cancel,
        )
    }

    /// The candidate scope a new IPsec admission must show before any effect:
    /// the policy routes it will protect and the physical endpoints its
    /// egress will use, so an established claim capturing the transport or a
    /// destination is refused before the first write. Read-only: the probe is
    /// the same route lookup the plan performs later under the same lock.
    pub(super) fn admission_scope(
        &self,
        remote: Ipv4Addr,
        approved: &[Ipv4Addr],
        routes: &[CidrV4],
    ) -> io::Result<LeaseScope> {
        let egress = self.egress(remote)?;
        Ok(lease_scope(
            routes.iter().map(|route| (route.network(), route.prefix())),
            [Some(remote), Some(egress.prefsrc), egress.gateway]
                .into_iter()
                .flatten()
                .chain(approved.iter().copied()),
            Vec::new(),
        ))
    }

    /// The exact effect scope of this installation: the accepted selection,
    /// the virtual IPv4 and the proved physical endpoints. The published
    /// claim names exactly this scope, nothing more: attempted-but-uninstalled
    /// routes never entered `receipt.routes` before installation completed.
    pub(super) fn effect_scope(
        &self,
        receipt: &Receipt,
        vip: Ipv4Addr,
        approved: &[Ipv4Addr],
    ) -> io::Result<LeaseScope> {
        Ok(lease_scope(
            receipt
                .routes
                .iter()
                .map(|route| (route.network(), route.prefix()))
                .chain([(vip, 32)]),
            [
                Some(receipt.remote),
                Some(receipt.egress.prefsrc),
                receipt.egress.gateway,
            ]
            .into_iter()
            .flatten()
            .chain(approved.iter().copied()),
            Vec::new(),
        ))
    }

    fn egress(&self, remote: Ipv4Addr) -> io::Result<Egress> {
        self.egress_until(remote, None, None)
    }

    fn egress_until(
        &self,
        remote: Ipv4Addr,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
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
        )?;
        let [route] = routes.as_slice() else {
            return Err(invalid("ambiguous egress lookup"));
        };
        let links = self.links(deadline, cancel)?;
        let link = links
            .iter()
            .find(|link| link.ifname == route.dev && link.flags.iter().any(|flag| flag == "UP"))
            .ok_or_else(|| invalid("egress link unavailable"))?;
        if link.ifindex == 0 || link.ifname.starts_with("vpnt") || link.xfrm_id()?.is_some() {
            return Err(invalid("egress is a VPN link"));
        }
        Ok(Egress {
            dev: route.dev.clone(),
            prefsrc: route.prefsrc,
            gateway: route.gateway,
            ifindex: link.ifindex,
        })
    }

    fn xfrm_ids(&self) -> io::Result<(Vec<u32>, Vec<u32>)> {
        let mut ids = (Vec::new(), Vec::new());
        for args in [
            &["xfrm", "state", "list", "nokeys"][..],
            &["xfrm", "policy", "list"][..],
        ] {
            let bytes = self.ip(args)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid XFRM dump"))?;
            // iproute2 prints XFRM inventories as text, even in JSON mode.
            for line in text.lines() {
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                match fields.as_slice() {
                    ["if_id", value] => ids.0.push(number(value)?),
                    ["if_id", ..] => return Err(invalid("invalid XFRM if_id field")),
                    ["proto", ..] => {
                        let reqid = fields
                            .windows(2)
                            .find(|pair| pair[0] == "reqid")
                            .ok_or_else(|| invalid("missing XFRM reqid field"))?;
                        ids.1.push(number(reqid[1])?);
                    }
                    _ if line.starts_with('\t') || line.starts_with("src ") || line.is_empty() => {}
                    _ => return Err(invalid("unrecognized XFRM dump")),
                }
            }
        }
        Ok(ids)
    }

    fn policy_inventory(
        &self,
        requested: &[(u32, u8)],
        vip: Option<Ipv4Addr>,
        approved: &[Ipv4Addr],
        remote: Ipv4Addr,
        egress: &Egress,
    ) -> io::Result<PolicyInventory> {
        self.policy_inventory_until(requested, vip, approved, remote, egress, None, None)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the inventory threads deadline and cancellation to its reads; the policy inputs stay explicit at each call site"
    )]
    fn policy_inventory_until(
        &self,
        requested: &[(u32, u8)],
        vip: Option<Ipv4Addr>,
        approved: &[Ipv4Addr],
        remote: Ipv4Addr,
        egress: &Egress,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<PolicyInventory> {
        let protected = approved
            .iter()
            .copied()
            .chain([remote, egress.prefsrc])
            .chain(egress.gateway);
        if protected
            .clone()
            .any(|ip| requested.iter().any(|r| overlaps(*r, (ip.into(), 32))) || vip == Some(ip))
        {
            return Err(invalid("VPN scope conflicts with protected transport"));
        }
        let mut policy_scope = requested.to_vec();
        policy_scope.extend(protected.chain(vip).map(|ip| (ip.into(), 32)));
        check_ipv4_rules(|args| self.ip_until(args, deadline, cancel), &policy_scope)
    }

    /// Prove a sibling's shared host row in the kernel as it stands now: the
    /// row of the exact address on the exact interface, and the single live
    /// link that carries it. Two bounded reads under the caller's lock; the
    /// row and the link must agree, and nothing here writes.
    pub(super) fn sibling_local_is_proven(
        &self,
        shared: &SiblingLocal,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<bool> {
        if !self
            .routes_until("-4", deadline, cancel)?
            .iter()
            .any(|row| shared.owns_local_route(row))
        {
            return Ok(false);
        }
        Ok(shared.link_is_live(&self.links(deadline, cancel)?))
    }

    /// Whether one IPsec candidate scope may be installed beside every sibling
    /// claim, each judged on its own and never through another sibling. Two
    /// overlaps can be excused, and only these:
    /// - the sibling's proven local `/32` of `shared`, against this session's
    ///   own `/32` at the same address, and only for the sibling that owns it;
    /// - a strictly broader route of a corroborated OpenVPN sibling, when this
    ///   snapshot holds the row of exactly that destination in the shape the
    ///   helper leaves, over the helper TUN the claim names.
    ///
    /// Equal destinations, next hops, the sibling's connected range, its
    /// transport capture and DNS always keep the refusal. Read-only, under the
    /// caller's lock; the kernel is read only when a broader helper route is
    /// the reason to look.
    pub(super) fn ipsec_beside_is_clear(
        &self,
        candidate: &LeaseScope,
        siblings: &[&LeaseClaim],
        shared: Option<&SiblingLocal>,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<bool> {
        let mut rows: Option<Vec<Route>> = None;
        let mut links: Option<Vec<Link>> = None;
        for sibling in siblings {
            let helper = sibling.kind == LeaseKind::Openvpn
                && sibling.scope.tun_ifindex.is_some_and(|index| index != 0);
            if helper
                && candidate.routes.iter().any(|ours| {
                    sibling
                        .scope
                        .routes
                        .iter()
                        .any(|theirs| theirs.prefix() < ours.prefix() && theirs.overlaps(ours))
                })
                && rows.is_none()
            {
                rows = Some(self.routes_until("-4", deadline, cancel)?);
                links = Some(self.links(deadline, cancel)?);
            }
            let rows = rows.as_deref().unwrap_or_default();
            let links = links.as_deref().unwrap_or_default();
            let tun = sibling
                .scope
                .tun_ifindex
                .filter(|_| sibling.kind == LeaseKind::Openvpn);
            let name = sibling.name.as_str();
            if candidate.conflicts_except_routes(&sibling.scope, |ours, theirs| {
                if shared.is_some_and(|shared| {
                    sibling.name == shared.generation
                        && ours.prefix() == 32
                        && theirs.prefix() == 32
                        && ours.network() == shared.address
                        && theirs.network() == shared.address
                }) {
                    return true;
                }
                tun.is_some_and(|ifindex| {
                    theirs.prefix() < ours.prefix()
                        && rows.iter().any(|row| {
                            row.destination().ok().flatten()
                                == Some((theirs.network().into(), theirs.prefix()))
                                && helper_broad_route(row, name, ifindex, links)
                        })
                })
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn fib_clear(
        &self,
        requested: &[(u32, u8)],
        vip: Option<Ipv4Addr>,
        approved: &[Ipv4Addr],
        remote: Ipv4Addr,
        egress: &Egress,
        shared: Option<&SiblingLocal>,
    ) -> io::Result<PolicyInventory> {
        let inventory = self.policy_inventory(requested, vip, approved, remote, egress)?;
        let mut default_count = 0;
        let mut has_egress_device = false;
        let mut has_egress_default = false;
        let mut others = Vec::new();
        let existing = self.routes("-4")?;
        // A shared sibling row is only exempt while the kernel still shows
        // that row and the live link that carries it. A proof the caller
        // brought that the snapshot no longer backs refuses the install.
        let shared = shared
            .map(|shared| {
                existing
                    .iter()
                    .any(|row| shared.owns_local_route(row))
                    .then_some(shared)
                    .ok_or_else(|| invalid("sibling host route is not proven"))
            })
            .transpose()?;
        let shared_links;
        let shared = match shared {
            Some(shared) => {
                shared_links = self.links(None, None)?;
                if !shared.link_is_live(&shared_links) {
                    return Err(invalid("sibling link is not live"));
                }
                Some(shared)
            }
            None => None,
        };
        for existing in &existing {
            if matches!(existing.dst.as_str(), "default" | "0.0.0.0/0") {
                if existing.kind.as_deref() != Some("unicast")
                    || existing.dev.as_deref().is_none_or(str::is_empty)
                    || existing.nexthops.is_some()
                    || existing.nhid.is_some()
                    || existing.encap.is_some()
                    || existing.via.is_some()
                    || existing
                        .table
                        .as_deref()
                        .is_some_and(|table| table != "main")
                {
                    return Err(invalid("nonstandard default route"));
                }
                for address in existing.gateway.into_iter().chain(existing.prefsrc) {
                    let std::net::IpAddr::V4(ip) = address else {
                        return Err(invalid("nonstandard default route"));
                    };
                    if requested
                        .iter()
                        .any(|route| overlaps(*route, (ip.into(), 32)))
                        || vip == Some(ip)
                    {
                        return Err(invalid("VPN scope conflicts with protected transport"));
                    }
                }
                default_count += 1;
                let same_device = existing.dev.as_deref() == Some(&egress.dev);
                has_egress_device |= same_device;
                has_egress_default |= same_device
                    && existing.gateway == egress.gateway.map(Into::into)
                    && existing
                        .prefsrc
                        .is_none_or(|src| src == std::net::IpAddr::V4(egress.prefsrc));
                continue;
            }
            // Broader routes coexist by longest prefix; the same destination
            // cannot be shared, and narrower ones are checked by their shape.
            let destination = fib_destination(&existing.dst)?;
            if requested
                .iter()
                .copied()
                .chain(vip.map(|ip| (ip.into(), 32)))
                .any(|wanted| wanted == destination)
                && !(shared.is_some_and(|shared| shared.owns_local_route(existing)))
            {
                return Err(collision(destination.1, existing.dev.as_deref()));
            }
            if existing.main_table() {
                check_shadow(
                    requested.iter().copied(),
                    destination,
                    existing.dev.as_deref(),
                    existing.connected_network(),
                )?;
            }
            if existing.main_table() || existing.table.as_deref() == Some("local") {
                others.push(destination);
            }
        }
        // Preserve the direct/no-default cases; with competing defaults the
        // full egress must identify one of the default paths.
        if default_count > 0 && (!has_egress_device || default_count > 1 && !has_egress_default) {
            return Err(invalid("default routes do not match the proved egress"));
        }
        probe_addresses(requested.iter().copied(), &others)?;
        Ok(inventory)
    }

    /// Read-only proof that the configured session is already in place: the
    /// link exists under the reserved name, is up and holds the exact address
    /// and the applied routes. Plain errors, as in the original block.
    fn prove_configured(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<()> {
        let current = self
            .owned_link_until(receipt, deadline, cancel)?
            .ok_or_else(|| invalid("XFRM link missing after configuration"))?;
        if !current.flags.iter().any(|flag| flag == "UP")
            || !self.address_present_until(receipt, &current, deadline, cancel)?
            || self.applied_routes_until(receipt, deadline, cancel)?.len() != receipt.routes.len()
        {
            return Err(invalid("network configuration confirmation failed"));
        }
        Ok(())
    }

    /// Active proof for one proof round: the namespace is unchanged and the
    /// owned XFRM link is present under the reserved name with the expected
    /// index and the configured address, the exact route set the receipt
    /// intends is applied, and the effective-scope verification passes.
    /// Read-only: the worker passes the same absolute deadline and
    /// cancellation as the round and the caller owns no writes (no guard).
    pub(super) fn prove_active_scope(
        &self,
        receipt: &Receipt,
        vip: Ipv4Addr,
        approved: &[Ipv4Addr],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<()> {
        check_deadline(deadline)?;
        let namespace = Namespace::current()?;
        if namespace.id != receipt.netns || namespace.boot != receipt.boot {
            return Err(invalid("active proof namespace does not match the receipt"));
        }
        let link = self
            .owned_link_until(receipt, deadline, cancel)?
            .ok_or_else(|| invalid("active proof link is missing"))?;
        if receipt.ifindex.is_some_and(|index| index != link.ifindex) {
            return Err(invalid("active proof link index changed"));
        }
        // The setup's configured proof covers the reserved link (present, up),
        // the exact address and the exact route set, with the setup's
        // messages; the active proof adds only the namespace and ifindex
        // guards above.
        self.prove_configured(receipt, deadline, cancel)?;
        self.revalidate_scope(receipt, vip, approved, deadline, cancel)
            .map(|_| ())
    }

    /// Read-only revalidation of the protected scope after the routes and
    /// the interface exist: the initial egress, the effective unicast routes
    /// for the approved destinations and a fresh proof of inventory. Returns
    /// the fresh inventory; the caller keeps the admission comparison and any
    /// rollback decision.
    pub(super) fn revalidate_scope(
        &self,
        receipt: &Receipt,
        vip: Ipv4Addr,
        approved: &[Ipv4Addr],
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<PolicyInventory> {
        // No route get before the plan is validated: the protected domain
        // is formed from the egress the receipt already proved.
        let dump = self.routes_until("-4", deadline, cancel)?;
        let requested: Vec<_> = receipt.routes.iter().map(route_key).collect();
        let inventory = self.policy_inventory_until(
            &requested,
            Some(vip),
            approved,
            receipt.remote,
            &receipt.egress,
            deadline,
            cancel,
        )?;
        let interface = receipt.name();
        let (others, attached) =
            marked_route_proof::protected_others(&dump, &receipt.routes, &interface)?;
        probe_addresses(receipt.routes.iter().map(route_key), &others)?;
        let partly_covered = receipt
            .routes
            .iter()
            .map(route_key)
            .filter(|&route| {
                attached
                    .iter()
                    .any(|&network: &(u32, u8)| network.1 > route.1 && overlaps(route, network))
            })
            .count();
        if partly_covered > 0 {
            eprintln!(
                "vpnt-tunneld: {partly_covered} approved routes partly covered by connected networks"
            );
        }
        // The plan is built before the first selection query: the aggregate
        // budget — 130 inclusive of egress — is validated here. On accepted
        // output, the unmarked egress read is the zero-class egress proof:
        // it preserves the identity-by-index contract (interface, source and
        // gateway) without a per-class re-read of the links.
        let projection = route_proof_inventory::route_proof_inventory(&dump)?;
        let plan = route_proof_plan::RouteProofPlan::new(
            &requested,
            &projection,
            inventory.marked_rules(),
            Some(receipt.remote),
        )?;
        let egress = self.egress_until(receipt.remote, deadline, cancel)?;
        if egress != receipt.egress {
            return Err(invalid("network configuration confirmation failed"));
        }
        // The shared execution of the plan: the caller passes the same
        // deadline and cancellation it carried for the round and a readonly
        // callback; the runner owns the iteration, the query shapes, the
        // decodification and the interpretation. The unmarked egress read
        // above already proved the zero-class egress — the runner skips only
        // that class; the zero-class tunnel proof runs as usual.
        marked_route_proof::run_marked_plan(
            &plan,
            &dump,
            &interface,
            &receipt.egress.dev,
            receipt.egress.prefsrc,
            receipt.egress.gateway,
            |args| self.ip_until(args, deadline, cancel),
        )?;
        Ok(inventory)
    }

    pub(super) fn plan(
        &self,
        _guard: &NetworkGuard,
        generation: &str,
        remote: Ipv4Addr,
        approved: &[Ipv4Addr],
        routes: Vec<CidrV4>,
    ) -> io::Result<Receipt> {
        let namespace = Namespace::current()?;
        let egress = self.egress(remote)?;
        let requested: Vec<_> = routes.iter().map(route_key).collect();
        self.fib_clear(&requested, None, approved, remote, &egress, None)?;
        let links = self.links(None, None)?;
        let ids = self.xfrm_ids()?;
        let link_ids: Vec<_> = links.iter().map(Link::xfrm_id).collect::<io::Result<_>>()?;
        let reqid = (1..=MAX_REQID)
            .find(|n| {
                let id = u32::from(*n);
                !ids.0.contains(&id)
                    && !ids.1.contains(&id)
                    && !link_ids.contains(&Some(id))
                    && !links.iter().any(|link| link.ifname == format!("vpnti{n}"))
            })
            .ok_or_else(|| invalid("no XFRM identifier is available"))?;
        Ok(Receipt {
            generation: generation.into(),
            boot: namespace.boot,
            netns: namespace.id,
            reqid,
            if_id: reqid.into(),
            remote,
            egress,
            routes,
            vip: None,
            creating: false,
            ifindex: None,
            routes_intended: 0,
            address_intended: false,
            confirmed: false,
            complete: false,
        })
    }

    #[cfg(test)]
    pub(super) fn install(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        receipt: &mut Receipt,
        vip: Ipv4Addr,
        approved: &[Ipv4Addr],
    ) -> io::Result<()> {
        self.install_checked(
            guard,
            directory,
            receipt,
            InstallScope {
                vip,
                approved,
                shared: None,
            },
            &SetupCancellation::default(),
            None,
        )
        .map(|_| ())
    }

    pub(super) fn install_checked(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        receipt: &mut Receipt,
        scope: InstallScope<'_>,
        cancel: &SetupCancellation,
        deadline: Option<Instant>,
    ) -> io::Result<Option<Observer>> {
        let InstallScope {
            vip,
            approved,
            shared,
        } = scope;
        cancel.check()?;
        let namespace = Namespace::current()?;
        receipt.validate(directory, &namespace)?;
        // Arm the passive observer for the validated namespace before the
        // first installation read: every later write below is observed.
        let mut observer = Observer::arm(namespace.id, &receipt.generation)?;
        CidrV4::new(vip, 32).map_err(|_| invalid("invalid virtual IPv4"))?;
        if self.egress(receipt.remote)? != receipt.egress {
            return Err(invalid("egress changed between start and establishment"));
        }
        let requested: Vec<_> = receipt.routes.iter().map(route_key).collect();
        let inventory = self.fib_clear(
            &requested,
            Some(vip),
            approved,
            receipt.remote,
            &receipt.egress,
            shared,
        )?;
        let name = receipt.name();
        if self.link(receipt)?.is_some() {
            return Err(invalid("reserved interface name is already in use"));
        }
        receipt.vip = Some(vip);
        // Record the link intent first, then advance the same receipt before
        // each address or route write. Unattempted keys cannot be removed.
        receipt.creating = true;
        receipt.save(directory, guard)?;
        // Keep add and ownership marking in the same cancellation scope.
        // Cleanup can only delete a marked link, and ip link add does not
        // install the alias on a newly created XFRM link.
        receipt.ifindex = Some(cancel.start(|| {
            self.ip(&[
                "link",
                "add",
                "name",
                &name,
                "type",
                "xfrm",
                "dev",
                &receipt.egress.dev,
                "if_id",
                &receipt.if_id.to_string(),
            ])?;
            let link = self
                .link(receipt)?
                .ok_or_else(|| invalid("XFRM link missing after add"))?;
            if link.ifalias.is_some() {
                return Err(invalid("new XFRM link unexpectedly marked"));
            }
            self.ip(&["link", "set", "dev", &name, "alias", &receipt.marker()])?;
            Ok(link.ifindex)
        })?);
        self.owned_link(receipt)?
            .ok_or_else(|| invalid("XFRM link missing after marking"))?;
        receipt.save(directory, guard)?;
        self.run_ip(
            &["link", "set", "dev", &name, "addrgenmode", "none"],
            Some(cancel),
        )?;
        receipt.address_intended = true;
        receipt.save(directory, guard)?;
        self.run_ip(
            &[
                "-4",
                "addr",
                "add",
                &format!("{vip}/32"),
                "dev",
                &name,
                "noprefixroute",
            ],
            Some(cancel),
        )?;
        self.run_ip(&["link", "set", "dev", &name, "up"], Some(cancel))?;
        for (index, route) in receipt.routes.iter().enumerate() {
            receipt.routes_intended = index + 1;
            receipt.save(directory, guard)?;
            self.route_change("add", route, &name, Some(cancel))?;
        }
        // Own writes have been observed. Drain bounded until the queue is
        // observed quiet, and record one stamp per attempt: after an event,
        // the sequence diverges in every later attempt even with a fresh
        // proof, so an old stamp must never match again. Every round must be
        // followed by a re-drain of the queue; the result authorizes only
        // when the queue was observed quiet before and after the round, with
        // no new invalidation crossing it. Loss, cap or interruption in any
        // drain discards the attempt; the retry starts from the drain with a
        // fresh stamp, sharing the one establishment deadline and the
        // aggregate attempt limit — the count never resets on an event.
        let mut round = || {
            self.prove_configured(receipt, deadline, None)?;
            let current_inventory =
                self.revalidate_scope(receipt, vip, approved, deadline, Some(cancel))?;
            inventory.require_unchanged(&current_inventory)
        };
        self.confirmation_phase(
            receipt,
            &mut observer,
            &mut round,
            cancel,
            deadline,
            MAX_CONFIRMATION_ATTEMPTS,
        )?;
        cancel.check()?;
        receipt.confirmed = true;
        receipt.save(directory, guard)?;
        Ok(Some(observer))
    }

    /// The bounded confirmation phase for a freshly installed session.
    ///
    /// One fresh stamp per attempt, one drain bounded until the queue is
    /// observed quiet before and after the read-only round, and no event,
    /// loss, cap or interruption crossing a round — a loss or cap during a
    /// round discards the proof. Retries start from the drain and new
    /// stamps, share the establishment deadline and the aggregate attempt
    /// limit, and never reset their count on an event. Cancellation errors
    /// propagate exactly as they do on the installation path; every failure
    /// that means the proof never stabilized rolls the receipt back through
    /// the same receipt domain.
    fn confirmation_phase<Q: ConfirmationQueue>(
        &self,
        receipt: &Receipt,
        queue: &mut Q,
        round: &mut dyn FnMut() -> io::Result<()>,
        cancel: &SetupCancellation,
        deadline: Option<Instant>,
        max_attempts: usize,
    ) -> io::Result<()> {
        let rollback = |error| rollback_error(error, self.clean_link(receipt));
        bounded_confirmation(
            queue,
            round,
            cancel,
            deadline,
            max_attempts,
            io::ErrorKind::InvalidData,
            rollback,
        )
    }

    fn link(&self, receipt: &Receipt) -> io::Result<Option<Link>> {
        self.link_until(receipt, None, None)
    }

    fn link_until(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Option<Link>> {
        let name = receipt.name();
        let mut owned = None;
        for link in self.links(deadline, cancel)? {
            if link.ifname == name {
                if owned.is_some()
                    || link.ifindex == 0
                    || link.xfrm_id()? != Some(receipt.if_id)
                    || link.link.as_deref() != Some(&receipt.egress.dev)
                {
                    return Err(invalid("reserved XFRM link identity changed"));
                }
                owned = Some(link);
            } else if link.ifalias.as_deref() == Some(&receipt.marker())
                || link.xfrm_id()? == Some(receipt.if_id)
                || receipt.ifindex == Some(link.ifindex)
            {
                return Err(invalid("XFRM link identity found under a different name"));
            }
        }
        Ok(owned)
    }

    fn owned_link(&self, receipt: &Receipt) -> io::Result<Option<Link>> {
        self.owned_link_until(receipt, None, None)
    }

    fn owned_link_until(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Option<Link>> {
        let link = self.link_until(receipt, deadline, cancel)?;
        if link.as_ref().is_some_and(|link| {
            link.ifalias.as_deref() != Some(&receipt.marker())
                || receipt.ifindex.is_some_and(|index| index != link.ifindex)
        }) {
            return Err(invalid("XFRM link ownership cannot be proven"));
        }
        Ok(link)
    }

    /// A fresh identity observation for the already confirmed receipt.
    pub(super) fn probe_binding(
        &self,
        _guard: &NetworkGuard,
        receipt: &Receipt,
        deadline: Instant,
    ) -> io::Result<ProbeBinding> {
        if !receipt.confirmed || receipt.complete || receipt.routes_intended != receipt.routes.len()
        {
            return Err(invalid("XFRM probe scope is unconfirmed"));
        }
        let link = self
            .owned_link_until(receipt, Some(deadline), None)?
            .filter(|link| {
                receipt.ifindex == Some(link.ifindex) && link.flags.iter().any(|flag| flag == "UP")
            })
            .ok_or_else(|| invalid("XFRM probe link is unproven"))?;
        if !self.address_present_until(receipt, &link, Some(deadline), None)? {
            return Err(invalid("XFRM probe address is unproven"));
        }
        let generation = Generation::parse(receipt.generation.clone())
            .ok_or_else(|| invalid("invalid probe generation"))?;
        let local = receipt
            .vip
            .ok_or_else(|| invalid("missing probe address"))?;
        ProbeBinding::new(generation, link.ifindex, local, receipt.routes.clone())
            .ok_or_else(|| invalid("invalid XFRM probe scope"))
    }

    fn route_change(
        &self,
        op: &str,
        route: &CidrV4,
        name: &str,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<()> {
        self.run_ip(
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
        )?;
        Ok(())
    }

    fn applied_routes(&self, receipt: &Receipt) -> io::Result<Vec<CidrV4>> {
        self.applied_routes_until(receipt, None, None)
    }

    fn applied_routes_until(
        &self,
        receipt: &Receipt,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<Vec<CidrV4>> {
        let name = receipt.name();
        let mut applied: Vec<CidrV4> = Vec::new();
        for existing in self
            .routes_until("-4", deadline, cancel)?
            .into_iter()
            .filter(|r| r.dev.as_deref() == Some(&name))
        {
            let dst = prefix(&existing.dst)?;
            if existing.table.as_deref() == Some("local")
                && existing.kind.as_deref() == Some("local")
                && existing.protocol.as_deref() == Some("kernel")
                && receipt.address_intended
                && receipt.vip.is_some_and(|vip| dst == (vip.into(), 32))
            {
                continue;
            }
            let route = receipt.routes[..receipt.routes_intended]
                .iter()
                .find(|r| route_key(r) == dst)
                .filter(|r| !applied.contains(r))
                .filter(|_| {
                    existing.table.as_deref().is_none_or(|t| t == "main")
                        && existing.kind.as_deref() == Some("unicast")
                        && existing.protocol.as_deref() == Some(PROTOCOL)
                        && existing.scope.as_deref() == Some("link")
                        && existing.gateway.is_none()
                        && existing.metric.is_none()
                        && existing.nhid.is_none()
                        && existing.nexthops.is_none()
                        && existing.prefsrc.is_none()
                        && existing.encap.is_none()
                        && existing.via.is_none()
                })
                .ok_or_else(|| invalid("unexpected IPv4 route on XFRM link"))?;
            applied.push(*route);
        }
        if self.routes_until("-6", deadline, cancel)?.iter().any(|r| {
            r.dev.as_deref() == Some(&name)
                && !(r.dst == "ff00::/8"
                    && r.kind.as_deref() == Some("multicast")
                    && r.table.as_deref() == Some("local")
                    && r.protocol.as_deref() == Some("kernel"))
        }) {
            return Err(invalid("unexpected IPv6 route on XFRM link"));
        }
        Ok(applied)
    }

    fn address_present(&self, receipt: &Receipt, link: &Link) -> io::Result<bool> {
        self.address_present_until(receipt, link, None, None)
    }

    fn address_present_until(
        &self,
        receipt: &Receipt,
        link: &Link,
        deadline: Option<Instant>,
        cancel: Option<&SetupCancellation>,
    ) -> io::Result<bool> {
        let result: Vec<AddressList> = self.json_until(
            &["-j", "addr", "show", "dev", &link.ifname],
            deadline,
            cancel,
        )?;
        let [row] = result.as_slice() else {
            return Err(invalid("ambiguous address inventory"));
        };
        if row.ifindex != link.ifindex {
            return Err(invalid("address inventory link changed"));
        }
        match row.addr_info.as_slice() {
            [] => Ok(false),
            [addr]
                if receipt.address_intended
                    && addr.family == "inet"
                    && addr.prefixlen == 32
                    && Some(addr.local) == receipt.vip =>
            {
                Ok(true)
            }
            _ => Err(invalid("unexpected address on XFRM link")),
        }
    }

    pub(super) fn clean(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        receipt: &Receipt,
        evidence: Option<&witness::Witness>,
    ) -> io::Result<()> {
        self.clean_interface(guard, directory, receipt)?;
        self.clean_stopped_xfrm(guard, receipt, evidence)
    }

    pub(super) fn clean_interface(
        &self,
        _guard: &NetworkGuard,
        directory: &Path,
        receipt: &Receipt,
    ) -> io::Result<()> {
        let namespace = Namespace::current()?;
        receipt.validate(directory, &namespace)?;
        self.clean_link(receipt)
    }

    // State and policies belong to the still-running instance. The immediate
    // rollback only removes the link, address and routes owned by this writer.
    fn clean_link(&self, receipt: &Receipt) -> io::Result<()> {
        if receipt.creating {
            if let Some(link) = self.owned_link(receipt)? {
                let routes = self.applied_routes(receipt)?;
                let has_address = self.address_present(receipt, &link)?;
                for route in receipt.routes.iter().rev().filter(|r| routes.contains(r)) {
                    self.route_change("del", route, &link.ifname, None)?;
                }
                if has_address {
                    let vip = receipt
                        .vip
                        .ok_or_else(|| invalid("missing virtual address in receipt"))?;
                    self.ip(&[
                        "-4",
                        "addr",
                        "del",
                        &format!("{vip}/32"),
                        "dev",
                        &link.ifname,
                    ])?;
                }
                let current = self
                    .owned_link(receipt)?
                    .ok_or_else(|| invalid("XFRM link disappeared during cleanup"))?;
                if self.address_present(receipt, &current)?
                    || !self.applied_routes(receipt)?.is_empty()
                {
                    return Err(invalid("address or route remains after deletion"));
                }
                self.ip(&["link", "del", "dev", &link.ifname])?;
            }
            if self.link(receipt)?.is_some()
                || self
                    .routes("-4")?
                    .iter()
                    .any(|r| r.dev.as_deref() == Some(&receipt.name()))
                || self
                    .routes("-6")?
                    .iter()
                    .any(|r| r.dev.as_deref() == Some(&receipt.name()))
            {
                return Err(invalid("XFRM interface or route remains after deletion"));
            }
        }
        Ok(())
    }

    pub(super) fn verify_xfrm_clear(&self, receipt: &Receipt) -> io::Result<()> {
        Self::verify_xfrm_ids(receipt, self.xfrm_ids()?)
    }

    fn verify_xfrm_ids(
        receipt: &Receipt,
        (if_ids, reqids): (Vec<u32>, Vec<u32>),
    ) -> io::Result<()> {
        if if_ids.contains(&receipt.if_id) || reqids.contains(&u32::from(receipt.reqid)) {
            return Err(invalid("XFRM state or policy still occupies reserved IDs"));
        }
        Ok(())
    }

    /// The producer's unit has stopped and the writer lock is held.
    pub(super) fn clean_stopped_xfrm(
        &self,
        _guard: &NetworkGuard,
        receipt: &Receipt,
        evidence: Option<&witness::Witness>,
    ) -> io::Result<()> {
        let ids = self.xfrm_ids()?;
        if !ids.0.contains(&receipt.if_id) {
            return Self::verify_xfrm_ids(receipt, ids);
        }
        self.delete_orphaned_esp(receipt)?;
        let bytes = self.ip(&["-s", "xfrm", "policy", "list", "nosock"])?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid XFRM policy dump"))?;
        for key in xfrm_policy_keys(text, receipt, evidence)? {
            // The kernel matches if_id under its policy lock, even if the
            // policy disappeared or its index was reused after the dump.
            let index = key.index.to_string();
            let if_id = key.if_id.to_string();
            let mut args = vec![
                "xfrm",
                "policy",
                "delete",
                "index",
                &index,
                "dir",
                key.direction,
                "if_id",
                &if_id,
            ];
            if let Some(policy_type) = key.policy_type {
                args.extend(["ptype", policy_type]);
            }
            if let Err(error) = self.ip(&args)
                && !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
            {
                return Err(io::Error::new(
                    error.kind(),
                    format!("delete XFRM policy {index} {}: {error}", key.direction),
                ));
            }
        }
        self.verify_xfrm_clear(receipt)
    }

    fn esp_inventory(&self) -> io::Result<Vec<EspState>> {
        let bytes = self.ip(&["xfrm", "state", "list", "nokeys"])?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid XFRM state dump"))?;
        esp_states(text)
    }

    fn delete_orphaned_esp(&self, receipt: &Receipt) -> io::Result<()> {
        let owned = |state: &EspState| {
            state.reqid == u32::from(receipt.reqid)
                && state.if_id == Some(receipt.if_id)
                && state.tunnel
                && state.mark.unwrap_or_default() == (0, 0)
                && matches_transport(receipt, state.src, state.dst)
        };
        for state in self.esp_inventory()?.into_iter().filter(owned) {
            if state.spi == 0 {
                return Err(invalid("ESP state key is not representable by iproute2"));
            }
            let fresh = self.esp_inventory()?;
            if !fresh
                .iter()
                .any(|current| current == &state && owned(current))
            {
                continue;
            }
            if fresh
                .iter()
                .filter(|other| {
                    other.dst == state.dst
                        && other.spi == state.spi
                        && other.mark.unwrap_or_default().0 == 0
                })
                .count()
                > 1
            {
                return Err(invalid("ambiguous ESP state deletion key"));
            }
            // The fresh dump narrows the window. Kernel key replacement and
            // a privileged XFRM_MSG_MIGRATE can still race the deletion.
            let src = state.src.to_string();
            let dst = state.dst.to_string();
            let spi = format!("{:#x}", state.spi);
            let args = [
                "xfrm", "state", "delete", "src", &src, "dst", &dst, "proto", "esp", "spi", &spi,
            ];
            if let Err(error) = self.ip(&args)
                && !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
            {
                return Err(io::Error::new(
                    error.kind(),
                    format!("delete XFRM ESP state SPI {spi}: {error}"),
                ));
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

pub(super) fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn run_command(
    program: &str,
    args: &[&str],
    cancel: Option<&SetupCancellation>,
    deadline: Option<Instant>,
) -> io::Result<Vec<u8>> {
    let ordinary_deadline = Instant::now() + Duration::from_secs(4);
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
            if cancellation_flag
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
                    if program == "/usr/bin/ip"
                        && matches!(args, ["xfrm", "policy" | "state", "delete", ..])
                        && status.code() == Some(2)
                    {
                        match diagnostics.as_slice() {
                            b"RTNETLINK answers: No such file or directory\n" => {
                                return Err(io::Error::from_raw_os_error(libc::ENOENT));
                            }
                            b"RTNETLINK answers: No such process\n" => {
                                return Err(io::Error::from_raw_os_error(libc::ESRCH));
                            }
                            _ => {}
                        }
                    }
                    return Err(io::Error::other(format!("{program} exited with {status}")));
                }
                // iproute2 can print an interrupted-dump warning with a zero exit.
                if !diagnostics.is_empty() {
                    return Err(invalid("network command reported diagnostics"));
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

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::sync::{TryLockError, mpsc};

    #[test]
    fn cancellation_during_a_running_child_aborts_and_reaps_it() {
        let fixture = super::post_install_proof_tests::FixtureRoot::new();
        let started = fixture.0.join("child-pid");
        let path = started.to_str().unwrap();
        let cancel = SetupCancellation::default();
        let deadline = Instant::now() + Duration::from_secs(4);

        let (result, pid) = thread::scope(|scope| {
            let cancelling = scope.spawn(|| {
                loop {
                    // A PID written by the child proves spawn has returned.
                    if let Ok(value) = fs::read_to_string(&started)
                        && let Ok(pid) = value.trim().parse::<u32>()
                    {
                        cancel.cancel();
                        break pid;
                    }
                    assert!(Instant::now() < deadline, "the fixture child did not start");
                    thread::sleep(Duration::from_millis(5));
                }
            });
            let result = run_command(
                "/bin/sh",
                &[
                    "-c",
                    r#"printf '%s\n' "$$" > "$1"; exec /bin/sleep 30"#,
                    "vpnt-cancellation-fixture",
                    path,
                ],
                Some(&cancel),
                Some(deadline),
            );
            (result, cancelling.join().unwrap())
        });
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted,
            "a running child must observe cancellation"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the runner must reap the fixture child before returning"
        );
    }

    #[test]
    fn cancel_orders_with_the_start_of_network_effects() {
        let cancel = SetupCancellation::default();
        let (entered, executing) = mpsc::channel();
        let (resume, release) = mpsc::channel();
        let release = Mutex::new(release);
        let network = Network::fake(move |_, args| {
            assert_eq!(args, ["first"]);
            entered.send(()).unwrap();
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Ok(Vec::new())
        });

        thread::scope(|scope| {
            let effect = scope.spawn(|| network.run_ip(&["first"], Some(&cancel)));
            executing.recv_timeout(Duration::from_secs(5)).unwrap();

            // This competing thread probes the gate while the executor is
            // still paused, then attempts to record cancellation.
            let (probe, contended) = mpsc::sync_channel(0);
            let gate = &cancel;
            let cancelling = scope.spawn(move || {
                probe
                    .send(matches!(
                        gate.effects.try_lock(),
                        Err(TryLockError::WouldBlock)
                    ))
                    .unwrap();
                gate.cancel();
            });
            let gate_held_at_start = contended.recv().unwrap();
            resume.send(()).unwrap();
            effect.join().unwrap().unwrap();
            cancelling.join().unwrap();

            assert!(
                gate_held_at_start,
                "effect began outside the cancellation gate"
            );
            assert_eq!(
                network
                    .run_ip(&["second"], Some(&cancel))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::ConnectionAborted
            );
        });
    }
}

#[cfg(test)]
pub(super) mod coexistence_tests {
    use super::*;
    use crate::netlease::NetworkLock;
    use serde_json::{Value, json};

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const APPROVED: &[Ipv4Addr] = &[REMOTE, Ipv4Addr::new(192, 0, 2, 21)];

    #[test]
    fn lease_scope_keeps_every_protected_address_from_a_full_policy() {
        let gateways: Vec<_> = (1..=23)
            .map(|host| Ipv4Addr::new(192, 0, 2, host))
            .collect();
        let scope = lease_scope([], gateways.iter().copied(), Vec::new());
        let conflicting = lease_scope([(gateways[22], 32)], [], Vec::new());

        assert!(scope.conflicts(&conflicting));
        assert_eq!(scope.gateways, gateways);
    }

    pub(super) fn standard_rules() -> Vec<Value> {
        vec![
            json!({"priority":0,"src":"all","table":"local"}),
            json!({"priority":32766,"src":"all","table":"main"}),
            json!({"priority":32767,"src":"all","table":"default"}),
        ]
    }

    pub(crate) fn tailscale_rules() -> Vec<Value> {
        let mut rules = standard_rules();
        rules.splice(1..1, [
            json!({"priority":5210,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"main"}),
            json!({"priority":5230,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"default"}),
            json!({"priority":5250,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","action":"unreachable"}),
            json!({"priority":5270,"src":"all","table":"52"}),
        ]);
        rules
    }

    pub(crate) fn unsupported_rules() -> Vec<Value> {
        vec![
            json!({"priority":500,"src":"all","table":"52","iif":"eth-other"}),
            json!({"priority":500,"src":"all","table":"52","oif":"eth-other"}),
            json!({"priority":500,"src":"all","table":"52","uid_start":1000,"uid_end":1000}),
            json!({"priority":500,"src":"all","goto":32766}),
            json!({"priority":500,"src":"203.0.113.0/24","table":"main"}),
            json!({"priority":500,"src":"all","dst":"203.0.113.0/24","table":"main"}),
            json!({"priority":500,"src":"all","table":"52","suppress_prefixlen":0}),
            json!({"priority":500,"src":"all","table":"52","protocol":"static"}),
            json!({"priority":500,"src":"all","l3mdev":null}),
            json!({"priority":500,"src":"all","nop":null}),
            json!({"priority":500,"src":"all","table":"main","fwmark":"0x0"}),
            json!({"priority":500,"src":"all","table":"main","fwmark":"0x80000","fwmask":"0x0"}),
            json!({"priority":500,"src":"all","table":"main","fwmark":"0x80000","not":null}),
        ]
    }

    pub(crate) fn defaults(dev: &str) -> Vec<Value> {
        vec![
            json!({"dst":"default","type":"unicast","table":"main","dev":dev,"gateway":"192.0.2.1","metric":100}),
            json!({"dst":"default","type":"unicast","table":"main","dev":"wlan-fixture","gateway":"198.51.100.1","metric":600}),
        ]
    }

    struct Root(std::path::PathBuf);

    impl Root {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "vpnt-xfrm-coexistence-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn guard(&self) -> NetworkGuard {
            NetworkLock::acquire_test(&self.0, Instant::now() + Duration::from_secs(2)).unwrap()
        }
    }

    fn plan(rules: Vec<Value>, extra: Vec<Value>, defaults: Vec<Value>) -> io::Result<Receipt> {
        plan_route("10.20.0.0/16", rules, extra, defaults)
    }

    fn plan_route(
        approved: &str,
        rules: Vec<Value>,
        extra: Vec<Value>,
        defaults: Vec<Value>,
    ) -> io::Result<Receipt> {
        let root = Root::new();
        let network = Network::fake(move |_, args| {
            let data = match args {
                ["-4", "-j", "route", "get", "192.0.2.20"] => json!([
                    {"dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}
                ]),
                ["-j", "-d", "link", "show"] => {
                    json!([{"ifname":"eth-fixture","ifindex":2,"flags":["UP"]}])
                }
                ["-4", "-j", "rule", "show"] => json!(rules),
                ["-4", "-j", "route", "show", "table", "52"] => json!(extra),
                ["-4", "-j", "-d", "route", "show", "table", "all"] => {
                    json!(defaults.iter().chain(&extra).collect::<Vec<_>>())
                }
                ["xfrm", "state", "list", "nokeys"] | ["xfrm", "policy", "list"] => {
                    return Ok(vec![]);
                }
                _ => panic!("unexpected command: {args:?}"),
            };
            Ok(serde_json::to_vec(&data).unwrap())
        });
        network.plan(
            &root.guard(),
            GENERATION,
            REMOTE,
            APPROVED,
            vec![parse_cidr(approved).unwrap()],
        )
    }

    /// A connected network of the host, as the kernel lists it.
    fn connected(dst: &str, dev: &str) -> Value {
        json!({
            "dst": dst, "dev": dev, "type": "unicast", "table": "main",
            "protocol": "kernel", "scope": "link"
        })
    }

    fn plan_beside(approved: &str, existing: Vec<Value>) -> io::Result<Receipt> {
        plan_route(
            approved,
            standard_rules(),
            existing,
            defaults("eth-fixture")[..1].to_vec(),
        )
    }

    // ---- sharing an established sibling: the install's own proof ----------

    const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
    const PPP: &str = "vpntp1";
    const HELPER: &str = "vpnt0";
    const HELPER_INDEX: u32 = 11;
    const PPP_INDEX: u32 = 9;

    /// The egress every fixture here proves.
    fn egress() -> Egress {
        Egress {
            dev: "eth-fixture".into(),
            prefsrc: Ipv4Addr::new(192, 0, 2, 2),
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ifindex: 2,
        }
    }

    /// The host row of an address installed on a sibling's link, as the kernel
    /// lists it. `dev` and `table` vary to break that identity.
    fn sibling_row(address: &str, dev: &str, table: &str) -> Value {
        json!({"dst":address,"dev":dev,"type":"local","table":table,
               "protocol":"kernel","scope":"host","prefsrc":address,"flags":[]})
    }

    /// The same row with a next hop: the kernel's host row reaches the address
    /// directly, so this one is somebody else's route to it.
    fn sibling_row_via(address: &str) -> Value {
        json!({"dst":address,"dev":PPP,"type":"local","table":"local",
               "protocol":"kernel","scope":"host","prefsrc":address,
               "gateway":"169.254.2.1","flags":[]})
    }

    /// The sibling's PPP link, marked with the generation that owns it.
    fn ppp_link(ifindex: u32, generation: &str, up: bool) -> Value {
        json!({"ifname":PPP,"ifindex":ifindex,"link_type":"ppp",
               "flags":if up { vec!["UP"] } else { vec![] },
               "ifalias":format!("vpnt:{generation}"),
               "linkinfo":{"info_kind":"ppp"}})
    }

    /// The helper's own TUN, as the corroboration of an OpenVPN claim needs it.
    fn helper_tun(ifindex: u32) -> Value {
        json!({"ifname":HELPER,"ifindex":ifindex,"flags":["UP"],
               "ifalias":"vpnt-helper","linkinfo":{"info_kind":"tun"}})
    }

    /// A route the helper put over its TUN. `ip route add` leaves the first
    /// shape; the connected range of the same link carries the kernel protocol
    /// and a preferred source.
    fn helper_row(dst: &str, connected: bool) -> Value {
        if connected {
            json!({"dst":dst,"dev":HELPER,"type":"unicast","table":"main",
                   "protocol":"kernel","scope":"link","prefsrc":"10.88.0.2","flags":[]})
        } else {
            json!({"dst":dst,"dev":HELPER,"type":"unicast","table":"main",
                   "protocol":"boot","scope":"link","flags":[]})
        }
    }

    fn egress_link() -> Value {
        json!({"ifname":"eth-fixture","ifindex":2,"flags":["UP"]})
    }

    /// The identity a sibling's receipt proved for its local address.
    fn sibling_local(generation: &str) -> SiblingLocal {
        SiblingLocal {
            address: VIP,
            interface: PPP.into(),
            ifindex: PPP_INDEX,
            generation: generation.into(),
        }
    }

    /// A scope over the given routes, with one physical next hop of its own.
    fn scope_of(routes: &[(&str, u8)], tun: Option<u32>) -> LeaseScope {
        LeaseScope {
            routes: routes
                .iter()
                .map(|&(dst, prefix)| RouteRange::new(dst.parse().unwrap(), prefix).unwrap())
                .collect(),
            gateways: vec![Ipv4Addr::new(192, 168, 9, 1)],
            dns_domains: Vec::new(),
            default_dns: false,
            tun_ifindex: tun,
        }
    }

    /// A sibling's published claim.
    fn claim(name: &str, kind: LeaseKind, routes: &[(&str, u8)], tun: Option<u32>) -> LeaseClaim {
        LeaseClaim {
            name: name.into(),
            kind,
            scope: scope_of(routes, tun),
        }
    }

    /// This session's own scope: the tunnel routes it is about to install, and
    /// the transport it is bound to.
    fn candidate(routes: &[(&str, u8)]) -> LeaseScope {
        LeaseScope {
            tun_ifindex: None,
            ..scope_of(routes, None)
        }
    }

    /// The install's FIB check for a session that takes the virtual address
    /// `VIP` over the route `10.20.0.0/16`, against the rows and links the
    /// kernel answers now and the sibling identity the caller brought.
    fn fib_check(
        rows: Vec<Value>,
        links: Vec<Value>,
        shared: Option<&SiblingLocal>,
    ) -> io::Result<()> {
        let rules = standard_rules();
        let network = Network::fake(move |_, args| {
            let data = match args {
                ["-4", "-j", "rule", "show"] => json!(rules),
                ["-4", "-j", "-d", "route", "show", "table", "all"] => json!(rows),
                ["-j", "-d", "link", "show"] => json!(links),
                ["xfrm", "state", "list", "nokeys"] | ["xfrm", "policy", "list"] => {
                    return Ok(vec![]);
                }
                _ => panic!("unexpected command: {args:?}"),
            };
            Ok(serde_json::to_vec(&data).unwrap())
        });
        network
            .fib_clear(
                &[prefix("10.20.0.0/16").unwrap()],
                Some(VIP),
                APPROVED,
                REMOTE,
                &egress(),
                shared,
            )
            .map(|_| ())
    }

    /// The claim comparison of an IPsec install, which may read nothing but the
    /// FIB dump and the link inventory.
    fn beside_is_clear(
        candidate: &LeaseScope,
        siblings: &[&LeaseClaim],
        rows: Vec<Value>,
        links: Vec<Value>,
        shared: Option<&SiblingLocal>,
    ) -> io::Result<bool> {
        let network = Network::fake(move |_, args| {
            let data = match args {
                ["-4", "-j", "-d", "route", "show", "table", "all"] => json!(rows),
                ["-j", "-d", "link", "show"] => json!(links),
                _ => panic!("unexpected command: {args:?}"),
            };
            Ok(serde_json::to_vec(&data).unwrap())
        });
        network.ipsec_beside_is_clear(candidate, siblings, shared, None, None)
    }

    #[test]
    fn the_shared_host_row_is_only_the_sibling_own_row() {
        let proved = sibling_local(GENERATION);
        let live = vec![egress_link(), ppp_link(PPP_INDEX, GENERATION, true)];
        let clear = fib_check(
            vec![sibling_row("10.99.0.2", PPP, "local")],
            live.clone(),
            Some(&proved),
        );
        assert!(clear.is_ok(), "{}", clear.unwrap_err());
        // Every other row of the same address stays a row to refuse: the host
        // row of that address on that link is one shape, and a proof that the
        // snapshot no longer backs refuses the install instead of ignoring it.
        for (label, rows) in [
            ("absent row", vec![]),
            (
                "row of another interface",
                vec![sibling_row("10.99.0.2", "veth9", "local")],
            ),
            (
                "row of the main table",
                vec![sibling_row("10.99.0.2", PPP, "main")],
            ),
            ("row with a next hop", vec![sibling_row_via("10.99.0.2")]),
            (
                "row of another address",
                vec![sibling_row("10.99.0.7", PPP, "local")],
            ),
        ] {
            let error = fib_check(rows, live.clone(), Some(&proved)).unwrap_err();
            assert_eq!(
                route_refusal(&error),
                None,
                "{label}: refused as a route rule: {error}"
            );
            assert!(
                error.to_string().contains("sibling host route"),
                "{label}: {error}"
            );
        }
    }

    #[test]
    fn a_shared_host_row_without_a_live_sibling_link_refuses_the_install() {
        let proved = sibling_local(GENERATION);
        let row = vec![sibling_row("10.99.0.2", PPP, "local")];
        // The link is down, carries another generation, answers to no marker at
        // all, or is not unique for that index: none of them proves that the
        // sibling still holds the address.
        for (label, links) in [
            (
                "down",
                vec![egress_link(), ppp_link(PPP_INDEX, GENERATION, false)],
            ),
            (
                "another generation",
                vec![
                    egress_link(),
                    ppp_link(PPP_INDEX, "fedcba9876543210fedcba9876543210", true),
                ],
            ),
            (
                "no marker",
                vec![
                    egress_link(),
                    json!({"ifname":PPP,"ifindex":PPP_INDEX,
                           "link_type":"ppp","flags":["UP"]}),
                ],
            ),
            (
                "duplicate index",
                vec![
                    egress_link(),
                    ppp_link(PPP_INDEX, GENERATION, true),
                    ppp_link(PPP_INDEX, GENERATION, true),
                ],
            ),
            ("no link at all", vec![egress_link()]),
        ] {
            let error = fib_check(row.clone(), links, Some(&proved)).unwrap_err();
            assert!(
                error.to_string().contains("sibling link"),
                "{label}: {error}"
            );
        }
    }

    #[test]
    fn an_unproven_sibling_still_holds_the_address_as_a_collision() {
        // Without the proof of an established sibling, the very same row is a
        // destination the tunnel cannot take: the exception never reaches it.
        let error = fib_check(
            vec![sibling_row("10.99.0.2", PPP, "local")],
            vec![egress_link()],
            None,
        )
        .unwrap_err();
        assert_eq!(route_refusal(&error), Some(RouteRefusal::DestinationTaken));
        // And a proof of another sibling's identity does not excuse it: the row
        // is only shared with the generation that owns the link holding it.
        let other = fib_check(
            vec![sibling_row("10.99.0.2", PPP, "local")],
            vec![egress_link(), ppp_link(PPP_INDEX, GENERATION, true)],
            Some(&sibling_local("fedcba9876543210fedcba9876543210")),
        )
        .unwrap_err();
        assert!(other.to_string().contains("sibling link"), "{other}");
    }

    #[test]
    fn a_broader_helper_route_yields_to_the_narrower_tunnel_only_on_its_own_proof() {
        let live = vec![egress_link(), helper_tun(HELPER_INDEX)];
        let ours = candidate(&[("10.20.0.0", 16)]);
        let broad = claim(
            HELPER,
            LeaseKind::Openvpn,
            &[("10.0.0.0", 8), ("10.88.0.0", 24)],
            Some(HELPER_INDEX),
        );
        let siblings: Vec<&LeaseClaim> = vec![&broad];
        assert!(
            beside_is_clear(
                &ours,
                &siblings,
                vec![
                    helper_row("10.0.0.0/8", false),
                    helper_row("10.88.0.0/24", true)
                ],
                live.clone(),
                None,
            )
            .unwrap(),
            "the helper's own superprefix must not keep the narrower tunnel out"
        );
        // The same claim stands again when that row is missing, is the
        // connected range rather than the route the helper added, or runs over
        // a link the kernel does not show as the helper's own.
        for (label, rows, links) in [
            ("no rows", vec![], live.clone()),
            (
                "connected form",
                vec![helper_row("10.0.0.0/8", true)],
                live.clone(),
            ),
            (
                "row of a link that is not the helper's",
                vec![helper_row("10.0.0.0/8", false)],
                vec![egress_link()],
            ),
            (
                "helper link down",
                vec![helper_row("10.0.0.0/8", false)],
                vec![
                    egress_link(),
                    json!({"ifname":HELPER,"ifindex":HELPER_INDEX,
                                          "flags":[],"ifalias":"vpnt-helper",
                                          "linkinfo":{"info_kind":"tun"}}),
                ],
            ),
        ] {
            assert!(
                !beside_is_clear(&ours, &siblings, rows, links, None).unwrap(),
                "{label}: the broader route was excused anyway"
            );
        }
        // A claim route that is not broader than the tunnel's — the very same
        // destination, or a block inside it — is never excused: the longest
        // prefix only favours the tunnel against a route above it.
        for (label, route) in [
            ("the very same destination", "10.20.0.0/16"),
            ("narrower than the tunnel", "10.20.10.0/24"),
        ] {
            let (network, length) = route.split_once('/').unwrap();
            let other = claim(
                HELPER,
                LeaseKind::Openvpn,
                &[(network, length.parse::<u8>().unwrap())],
                Some(HELPER_INDEX),
            );
            let others: Vec<&LeaseClaim> = vec![&other];
            assert!(
                !beside_is_clear(
                    &ours,
                    &others,
                    vec![helper_row(route, false)],
                    live.clone(),
                    None,
                )
                .unwrap(),
                "{label}: a route that is not broader was excused"
            );
        }
    }

    #[test]
    fn a_sibling_local_address_is_shared_only_with_the_session_own_generation() {
        let fortinet = claim(
            GENERATION,
            LeaseKind::Fortinet,
            &[("10.30.0.0", 16), ("10.99.0.2", 32)],
            None,
        );
        let ours = candidate(&[("10.20.0.0", 16), ("10.99.0.2", 32)]);
        let siblings: Vec<&LeaseClaim> = vec![&fortinet];
        let clear = beside_is_clear(
            &ours,
            &siblings,
            vec![],
            vec![egress_link(), ppp_link(PPP_INDEX, GENERATION, true)],
            Some(&sibling_local(GENERATION)),
        )
        .unwrap();
        assert!(clear, "the sibling's own /32 is shared on its proof");
        // Another sibling's proof, or no proof at all, never excuses it.
        let stranger = sibling_local("fedcba9876543210fedcba9876543210");
        for (label, shared) in [
            ("wrong sibling", Some(&stranger as &SiblingLocal)),
            ("no proof", None),
        ] {
            let clear =
                beside_is_clear(&ours, &siblings, vec![], vec![egress_link()], shared).unwrap();
            assert!(!clear, "{label}: the /32 collision was excused");
        }
        // The sibling's other routes still stand in the way: the exception
        // covers one host address, not the range that claim holds.
        let overlapping = candidate(&[("10.30.0.0", 16), ("10.99.0.2", 32)]);
        assert!(
            !beside_is_clear(
                &overlapping,
                &siblings,
                vec![],
                vec![egress_link()],
                Some(&sibling_local(GENERATION))
            )
            .unwrap(),
            "a delivered range is shared by nothing"
        );
    }

    /// The exception is the one shared local `/32` and nothing else. A session
    /// that also asks for the transport capture the sibling protects, or for
    /// DNS the sibling already holds, keeps the refusal with that `/32` fully
    /// proven: sharing an address never widens the other comparisons.
    #[test]
    fn the_shared_address_excuses_no_transport_capture_and_no_dns() {
        const TRANSPORT: (&str, u8) = ("169.254.2.1", 32);
        let proved = sibling_local(GENERATION);
        let live = vec![egress_link(), ppp_link(PPP_INDEX, GENERATION, true)];
        let sibling = claim(
            GENERATION,
            LeaseKind::Fortinet,
            &[("10.99.0.2", 32), TRANSPORT],
            None,
        );
        let rows = vec![sibling_row("10.99.0.2", PPP, "local")];
        let control = candidate(&[("10.20.0.0", 16), ("10.99.0.2", 32)]);
        let siblings: Vec<&LeaseClaim> = vec![&sibling];
        assert!(
            beside_is_clear(
                &control,
                &siblings,
                rows.clone(),
                live.clone(),
                Some(&proved)
            )
            .unwrap(),
            "the control lost the shared address"
        );
        let wants_transport = candidate(&[("10.20.0.0", 16), ("10.99.0.2", 32), TRANSPORT]);
        assert!(
            !beside_is_clear(
                &wants_transport,
                &siblings,
                rows.clone(),
                live.clone(),
                Some(&proved)
            )
            .unwrap(),
            "the sibling's protected transport is not the shared /32"
        );
        // The same session, with DNS of its own over the sibling's domain.
        let mut ours = control.clone();
        ours.dns_domains = vec!["example.com".into()];
        let mut holding = sibling.clone();
        holding.scope.dns_domains = vec!["example.com".into()];
        let siblings: Vec<&LeaseClaim> = vec![&holding];
        assert!(
            !beside_is_clear(&ours, &siblings, rows, live, Some(&proved)).unwrap(),
            "the shared address excused a DNS conflict"
        );
    }

    #[test]
    fn the_probe_address_is_the_smallest_one_no_more_specific_route_takes() {
        let probe = |approved: &str, others: &[&str]| {
            let others: Vec<_> = others.iter().map(|dst| prefix(dst).unwrap()).collect();
            probe_address(prefix(approved).unwrap(), &others).map(|ip| ip.to_string())
        };
        let some = |address: &str| Some(address.to_owned());
        assert_eq!(probe("10.20.0.0/16", &[]), some("10.20.0.0"));
        // Broader, equal and outside destinations take nothing from the route.
        assert_eq!(
            probe(
                "10.20.0.0/16",
                &["10.0.0.0/8", "10.20.0.0/16", "10.21.0.0/24", "10.19.0.0/17"]
            ),
            some("10.20.0.0")
        );
        // Hosts, nested and adjacent blocks, listed out of order.
        assert_eq!(
            probe(
                "10.20.0.0/16",
                &["10.20.1.0", "10.20.0.0/25", "10.20.0.0/24", "10.20.0.7"]
            ),
            some("10.20.1.1")
        );
        // A hole before the next block is the answer.
        assert_eq!(
            probe("10.20.0.0/16", &["10.20.0.0", "10.20.0.2"]),
            some("10.20.0.1")
        );
        // Only the last address is free.
        assert_eq!(
            probe("10.20.0.0/30", &["10.20.0.0/31", "10.20.0.2"]),
            some("10.20.0.3")
        );
        assert_eq!(
            probe("10.20.0.0/16", &["10.20.128.0/17", "10.20.0.0/17"]),
            None
        );
        assert_eq!(probe("10.20.0.0/31", &["10.20.0.1", "10.20.0.0"]), None);
        assert_eq!(probe("10.20.0.9", &["10.20.0.9"]), some("10.20.0.9"));
        // Covering the top of the address space does not wrap around.
        assert_eq!(
            probe(
                "255.255.255.254/31",
                &["255.255.255.254", "255.255.255.255"]
            ),
            None
        );
    }

    #[test]
    fn only_the_tables_that_precede_the_tunnel_route_take_probe_addresses() {
        let routes = [
            parse_cidr("10.20.0.0/16").unwrap(),
            parse_cidr("10.30.0.0/24").unwrap(),
            parse_cidr("10.40.0.0/24").unwrap(),
        ];
        let looked_up = Mutex::new(Vec::new());
        let partly_covered = verify_tunnel_routes(
            |args| {
                let data = match args {
                    ["-4", "-j", "-d", "route", "show", "table", "all"] => json!([
                        {"dst":"default","dev":"eth-fixture"},
                        // Without a table name, iproute2 means the main table.
                        {"dst":"10.20.0.0","dev":"eth-lan","protocol":"kernel","scope":"link"},
                        // The tunnel's own routes and address.
                        {"dst":"10.20.0.0/20","dev":"vpnti1","table":"main"},
                        {"dst":"10.20.0.1","dev":"vpnti1","table":"local","type":"local"},
                        // Tables that no standard lookup reaches before the main one.
                        {"dst":"10.20.0.2","dev":"eth-lan","table":"100"},
                        {"dst":"10.20.0.2","dev":"eth-lan","table":"default"},
                        {"dst":"10.30.0.0/25","dev":"eth-lan","table":"main",
                         "protocol":"kernel","scope":"link"},
                        // A host address alone is not a connected network.
                        {"dst":"10.40.0.0","dev":"eth-lan","table":"local","type":"local"},
                    ]),
                    ["-4", "-j", "route", "get", dst] => {
                        looked_up.lock().unwrap().push((*dst).to_owned());
                        json!([{"dev":"vpnti1"}])
                    }
                    _ => panic!("unexpected command: {args:?}"),
                };
                Ok(serde_json::to_vec(&data).unwrap())
            },
            &routes,
            "vpnti1",
        )
        .unwrap();
        // 10.20.0.0/16 and 10.30.0.0/24; 10.40.0.0/24 only holds an address.
        assert_eq!(partly_covered, 2);
        assert_eq!(
            *looked_up.lock().unwrap(),
            ["10.20.0.2", "10.30.0.128", "10.40.0.1"]
        );
    }

    #[test]
    fn a_route_taken_whole_fails_the_tunnel_lookup_before_any_probe() {
        let connected = |dst: &str| {
            json!({
                "dst": dst, "dev": "eth-lan", "table": "main",
                "protocol": "kernel", "scope": "link"
            })
        };
        let host = |dst: &str| json!({"dst":dst,"dev":"eth-lan","table":"local","type":"local"});
        for (listing, length) in [
            (
                vec![connected("10.30.0.0/25"), connected("10.30.0.128/25")],
                24,
            ),
            (vec![connected("10.30.0.0/25"), host("10.30.0.128/25")], 24),
        ] {
            let result = verify_tunnel_routes(
                |args| match args {
                    ["-4", "-j", "-d", "route", "show", "table", "all"] => {
                        Ok(serde_json::to_vec(&listing).unwrap())
                    }
                    // Nothing is looked up, not even the route that is free.
                    _ => panic!("unexpected command: {args:?}"),
                },
                &[
                    parse_cidr("10.40.0.0/24").unwrap(),
                    parse_cidr("10.30.0.0/24").unwrap(),
                ],
                "vpnti1",
            );
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("VPN route /{length} is entirely covered by local networks")
            );
        }
    }

    #[test]
    fn an_unreadable_route_listing_fails_the_tunnel_lookup() {
        for listing in [json!({}), json!([{"dst":"10.20.0.0/33"}]), json!([{}])] {
            let result = verify_tunnel_routes(
                |args| match args {
                    ["-4", "-j", "-d", "route", "show", "table", "all"] => {
                        Ok(serde_json::to_vec(&listing).unwrap())
                    }
                    _ => panic!("unexpected command: {args:?}"),
                },
                &[parse_cidr("10.20.0.0/16").unwrap()],
                "vpnti1",
            );
            assert_eq!(
                result.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{listing}"
            );
        }
    }

    #[test]
    fn wide_private_routes_coexist_with_the_narrower_networks_inside_them() {
        plan_beside(
            "172.16.0.0/12",
            vec![
                connected("172.17.0.0/16", "docker0"),
                connected("172.18.0.0/16", "br-fixture"),
                json!({"dst":"172.17.0.1","dev":"docker0","type":"local","table":"local"}),
                json!({"dst":"172.17.255.255","dev":"docker0","type":"broadcast","table":"local"}),
            ],
        )
        .unwrap();
        plan_beside(
            "192.168.0.0/16",
            vec![
                connected("192.168.0.0/24", "eth-lan"),
                connected("192.168.1.0/24", "wlan-fixture"),
            ],
        )
        .unwrap();
    }

    #[test]
    fn the_xfrm_plan_refuses_a_route_entirely_covered_by_local_networks() {
        let error = plan_beside(
            "10.20.0.0/16",
            vec![
                connected("10.20.0.0/17", "eth-lan"),
                connected("10.20.128.0/17", "wlan-fixture"),
            ],
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "VPN route /16 is entirely covered by local networks"
        );
        // Control: one half left to the tunnel.
        plan_beside("10.20.0.0/16", vec![connected("10.20.0.0/17", "eth-lan")]).unwrap();
    }

    #[test]
    fn a_broader_existing_route_coexists_with_an_xfrm_route() {
        plan_beside("172.20.0.0/16", vec![connected("172.0.0.0/8", "eth-lan")]).unwrap();
    }

    #[test]
    fn the_same_xfrm_destination_is_a_collision_naming_interface_and_length() {
        for (existing, message) in [
            (
                connected("172.16.0.0/12", "docker0"),
                "VPN route /12 collides with an existing route on docker0",
            ),
            (
                json!({"dst":"172.16.0.0/12","dev":"tun-other","table":"100"}),
                "VPN route /12 collides with an existing route on tun-other",
            ),
            (
                json!({"dst":"172.16.0.0/12","type":"unreachable","table":"main"}),
                "VPN route /12 collides with an existing route without an interface",
            ),
        ] {
            let error = plan_beside("172.16.0.0/12", vec![existing]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), message);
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
            ("nhid", json!(7)),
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
    fn a_more_specific_xfrm_route_that_is_not_a_connected_network_is_refused() {
        for (label, route) in not_connected("172.17.0.0/16", "wlan-fixture") {
            let error = plan_beside("172.16.0.0/12", vec![route]).expect_err(&label);
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{label}");
            assert_eq!(
                error.to_string(),
                "VPN route /12 is shadowed by a non-connected route /16 on wlan-fixture",
                "{label}"
            );
        }
        let error = plan_beside(
            "172.16.0.0/12",
            vec![json!({"dst":"172.17.0.9","type":"unreachable"})],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "VPN route /12 is shadowed by a non-connected route /32 without an interface"
        );
        // Controls: a connected network without a type, a routed broader route
        // and a routed route of a table that no rule reads.
        let mut untyped = connected("172.17.0.0/16", "docker0");
        untyped.as_object_mut().unwrap().remove("type");
        let mut broader = connected("172.0.0.0/8", "eth-lan");
        broader["gateway"] = json!("192.0.2.1");
        let mut elsewhere = connected("172.17.0.0/16", "tun-other");
        elsewhere["gateway"] = json!("192.0.2.1");
        elsewhere["table"] = json!("100");
        for route in [untyped, broader, elsewhere] {
            plan_beside("172.16.0.0/12", vec![route]).unwrap();
        }
    }

    #[test]
    fn xfrm_refuses_a_routed_more_specific_route_that_appears_during_configuration() {
        // Away from the probe address, so that only the listing can show it.
        let mut routed = connected("10.20.5.0/24", "wlan-fixture");
        routed["protocol"] = json!("dhcp");
        routed["gateway"] = json!("192.0.2.1");
        let (result, ops) = install_appearing("vpnti1", None, vec![], Some(routed));
        assert_eq!(
            result.unwrap_err().to_string(),
            "VPN route /16 is shadowed by a non-connected route /24 on wlan-fixture"
        );
        assert!(ops.iter().any(|op| op.starts_with("-4 route del ")));
        // Control: a connected network that appears is only probed around.
        let (result, ops) = install_appearing(
            "vpnti1",
            None,
            vec![],
            Some(connected("10.20.0.0/24", "eth-lan")),
        );
        result.unwrap();
        assert_eq!(probes(&ops), ["10.20.1.0", "10.20.1.0 mark 524288"]);
    }

    #[test]
    fn a_noncanonical_fib_destination_is_refused_and_not_compared() {
        for dst in ["172.16.0.1/12", "172.16.0.0/0", "198.51.100.7/24"] {
            let error = plan_beside("172.16.0.0/12", vec![connected(dst, "eth-lan")]).unwrap_err();
            assert_eq!(error.to_string(), "invalid FIB destination", "{dst}");
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn tailscale_rules_admit_disjoint_routes_in_table_52() {
        assert!(
            plan(
                tailscale_rules(),
                vec![
                    json!({"dst":"100.64.0.0/10","dev":"tailscale0","table":"52"}),
                    json!({"dst":"100.110.20.1","dev":"tailscale0","table":"52"}),
                ],
                defaults("eth-fixture")[..1].to_vec()
            )
            .is_ok()
        );
    }

    #[test]
    fn extra_policy_tables_refuse_default_and_protected_destinations() {
        for (dst, kind) in [
            ("default", "unicast"),
            ("0.0.0.0/0", "throw"),
            ("192.0.2.1", "unicast"),
            ("192.0.2.20", "unicast"),
            ("192.0.2.21", "unreachable"),
            ("10.20.1.0/24", "throw"),
        ] {
            let error = plan(
                tailscale_rules(),
                vec![json!({"dst":dst,"type":kind,"table":"52"})],
                defaults("eth-fixture")[..1].to_vec(),
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("priority 5270 table 52"),
                "{error}"
            );
            if dst != "default" {
                assert!(!error.to_string().contains(dst));
            }
        }
    }

    #[test]
    fn unsupported_policy_rules_identify_priority_without_selector_addresses() {
        for rule in unsupported_rules() {
            let mut rules = standard_rules();
            rules.insert(1, rule);
            let error = plan(rules, vec![], defaults("eth-fixture")).unwrap_err();
            assert!(error.to_string().contains("priority 500 table"), "{error}");
            assert!(!error.to_string().contains("203.0.113.0"));
        }
    }

    #[test]
    fn distinct_defaults_are_admitted_when_the_kernel_egress_matches() {
        plan(standard_rules(), vec![], defaults("eth-fixture")).unwrap();
    }

    fn check_xfrm_confirmation(
        tunnel_device: &str,
        late_destination: Option<&str>,
        expected_error: Option<&str>,
    ) {
        let (result, ops) = install_beside(tunnel_device, late_destination, vec![]);
        match expected_error {
            Some(message) => assert_eq!(result.unwrap_err().to_string(), message),
            None => result.unwrap(),
        }
        assert!(ops.iter().any(|op| op.starts_with("-4 route add ")));
        assert_eq!(
            ops.iter().any(|op| op.starts_with("-4 route del ")),
            expected_error.is_some()
        );
    }

    /// The additional table routes the scenario serves: the fixture boundary
    /// and the late destination that appears with the route add.
    fn scenario_extra_routes(late_destination: Option<&str>) -> Vec<Value> {
        [Some("100.64.0.0/10"), late_destination]
            .into_iter()
            .flatten()
            .map(|dst| json!({"dst":dst,"table":"52","dev":"tailscale0"}))
            .collect()
    }

    /// The rows the scenario serves in the table-all dump: the single
    /// default, the additional table routes, the existing rows, the appearing
    /// route (once the route has been added) and the runtime tunnel route.
    fn scenario_rows(
        existing: &[Value],
        appearing: Option<&Value>,
        late_destination: Option<&str>,
        route_added: bool,
        route_present: bool,
    ) -> Vec<Value> {
        let mut rows = defaults("eth-fixture");
        rows.truncate(1);
        rows.extend(scenario_extra_routes(late_destination));
        rows.extend(existing.iter().cloned());
        if route_added {
            rows.extend(appearing.cloned());
        }
        if route_present {
            rows.push(json!({
                "dst":"10.20.0.0/16","dev":"vpnti1","type":"unicast","table":"main",
                "scope":"link","protocol":"boot"
            }));
        }
        rows
    }

    /// The simple tunnel answer: the longest-prefix route the scenario proves
    /// for the destination, or the tunnel device when none does. Strict on the
    /// candidate set: a query for a connected, local-host or broadcast
    /// candidate is answered by the fibmatch form, so it panics here.
    fn tunnel_answer(rows: &[Value], existing: &[Value], tunnel_device: &str, dst: &str) -> Value {
        let address: Ipv4Addr = dst.parse().unwrap();
        let decoded: Vec<Route> = rows
            .iter()
            .map(|row| serde_json::from_value(row.clone()).unwrap())
            .collect();
        let Some((_, kind)) = marked_route_proof::candidate_for(&decoded, address) else {
            panic!("no candidate for simple route get {dst}");
        };
        if kind != marked_route_proof::CandidateKind::Other {
            panic!("simple route get {dst}: candidate is not a plain route");
        }
        // The longest prefix wins, as the kernel picks.
        let address_key = (u32::from(address), 32);
        let other = existing
            .iter()
            .map(|row| (prefix(row["dst"].as_str().unwrap()).unwrap(), row))
            .filter(|(key, _)| key.1 >= 16 && overlaps(*key, address_key))
            .max_by_key(|(key, _)| key.1);
        match other {
            Some((_, row)) => json!([{"dev":row["dev"]}]),
            None => json!([{"dev":tunnel_device}]),
        }
    }

    /// The fibmatch answer: the raw binding the kernel lists for the
    /// connected, local-host and broadcast candidates the scenario's rows
    /// prove. Any other candidate is not answered — the scenario has no
    /// local or connected prefix for the query.
    fn fibmatch_answer(rows: &[Value], dst: &str) -> Value {
        let address: Ipv4Addr = dst.parse().unwrap();
        let decoded: Vec<Route> = rows
            .iter()
            .map(|row| serde_json::from_value(row.clone()).unwrap())
            .collect();
        let Some((candidate, kind)) = marked_route_proof::candidate_for(&decoded, address) else {
            panic!("no candidate for fibmatch {dst}");
        };
        if !matches!(
            kind,
            marked_route_proof::CandidateKind::Connected
                | marked_route_proof::CandidateKind::LocalHost
                | marked_route_proof::CandidateKind::Broadcast
        ) {
            panic!("fibmatch {dst}: candidate is not a local or connected route");
        }
        json!([{
            "dst": candidate.dst,
            "dev": candidate.dev,
            "type": candidate.kind,
            "protocol": candidate.protocol,
            "scope": candidate.scope,
            "table": candidate.table,
        }])
    }

    /// Plan and install 10.20.0.0/16 beside the host's existing routes, and
    /// prove that the receipt and the kernel agree with the outcome.
    fn install_beside(
        tunnel_device: &str,
        late_destination: Option<&str>,
        existing: Vec<Value>,
    ) -> (io::Result<()>, Vec<String>) {
        install_appearing(tunnel_device, late_destination, existing, None)
    }

    /// The same, with a main table route that appears with the route add.
    fn install_appearing(
        tunnel_device: &str,
        late_destination: Option<&str>,
        existing: Vec<Value>,
        appearing: Option<Value>,
    ) -> (io::Result<()>, Vec<String>) {
        #[derive(Default)]
        struct Kernel {
            alias: Option<String>,
            link: bool,
            address: bool,
            route: bool,
            late_destination: Option<String>,
            ops: Vec<String>,
        }

        let root = Root::new();
        let directory = root.0.join(GENERATION);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let guard = root.guard();
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let state = kernel.clone();
        let tunnel_device = tunnel_device.to_owned();
        let destination_on_add = late_destination.map(str::to_owned);
        let network = Network::fake(move |_, args| {
            let mut state = state.lock().unwrap();
            state.ops.push(args.join(" "));
            // The rows the scenario serves, whichever arm asks for them. The
            // appearing route stays listed after the rollback removes the
            // tunnel route, exactly as the dump arm has always listed it.
            let rows = scenario_rows(
                &existing,
                appearing.as_ref(),
                state.late_destination.as_deref(),
                state.ops.iter().any(|op| op.starts_with("-4 route add ")),
                state.route,
            );
            let extra_routes = scenario_extra_routes(state.late_destination.as_deref());
            let data = match args {
                ["-4", "-j", "route", "get", "192.0.2.20"] => json!([
                    {"dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}
                ]),
                [
                    "-4",
                    "-j",
                    "-d",
                    "route",
                    "get",
                    "192.0.2.20",
                    "mark",
                    _mark,
                ] => json!([
                    {"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}
                ]),
                ["-4", "-j", "route", "get", dst] if state.route && dst.starts_with("10.20.") => {
                    tunnel_answer(&rows, &existing, &tunnel_device, dst)
                }
                ["-4", "-j", "route", "get", dst, "mark", _mark]
                    if state.route && dst.starts_with("10.20.") =>
                {
                    tunnel_answer(&rows, &existing, &tunnel_device, dst)
                }
                ["-4", "-j", "-d", "route", "get", "fibmatch", dst] if state.route => {
                    fibmatch_answer(&rows, dst)
                }
                [
                    "-4",
                    "-j",
                    "-d",
                    "route",
                    "get",
                    "fibmatch",
                    dst,
                    "mark",
                    _mark,
                ] if state.route => fibmatch_answer(&rows, dst),
                ["-j", "-d", "link", "show"] => {
                    let mut links =
                        vec![json!({"ifname":"eth-fixture","ifindex":2,"flags":["UP"]})];
                    if state.link {
                        links.push(json!({
                            "ifname":"vpnti1","ifindex":3,"flags":["UP"],"link":"eth-fixture",
                            "ifalias":state.alias,"linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x1"}}
                        }));
                    }
                    json!(links)
                }
                ["-4", "-j", "rule", "show"] => json!(tailscale_rules()),
                ["-4", "-j", "route", "show", "table", "52"] => json!(extra_routes),
                ["-4", "-j", "-d", "route", "show", "table", "all"] => json!(rows),
                ["-6", "-j", "-d", "route", "show", "table", "all"] => json!([]),
                ["-j", "addr", "show", "dev", "vpnti1"] => {
                    let addresses = if state.address {
                        vec![json!({"family":"inet","local":"10.99.0.2","prefixlen":32})]
                    } else {
                        vec![]
                    };
                    json!([{"ifindex":3,"addr_info":addresses}])
                }
                ["xfrm", "state", "list", "nokeys"] | ["xfrm", "policy", "list"] => {
                    return Ok(vec![]);
                }
                [
                    "link",
                    "add",
                    "name",
                    "vpnti1",
                    "type",
                    "xfrm",
                    "dev",
                    "eth-fixture",
                    "if_id",
                    "1",
                ] => {
                    state.link = true;
                    return Ok(vec![]);
                }
                ["link", "set", "dev", "vpnti1", "alias", alias] => {
                    state.alias = Some((*alias).into());
                    return Ok(vec![]);
                }
                ["link", "set", "dev", "vpnti1", "addrgenmode", "none"]
                | ["link", "set", "dev", "vpnti1", "up"] => return Ok(vec![]),
                [
                    "-4",
                    "addr",
                    "add",
                    "10.99.0.2/32",
                    "dev",
                    "vpnti1",
                    "noprefixroute",
                ] => {
                    state.address = true;
                    return Ok(vec![]);
                }
                ["-4", "addr", "del", "10.99.0.2/32", "dev", "vpnti1"] => {
                    state.address = false;
                    return Ok(vec![]);
                }
                [
                    "-4",
                    "route",
                    "add",
                    "10.20.0.0/16",
                    "dev",
                    "vpnti1",
                    "table",
                    "main",
                    "proto",
                    "boot",
                    "scope",
                    "link",
                ] => {
                    state.route = true;
                    state.late_destination.clone_from(&destination_on_add);
                    return Ok(vec![]);
                }
                [
                    "-4",
                    "route",
                    "del",
                    "10.20.0.0/16",
                    "dev",
                    "vpnti1",
                    "table",
                    "main",
                    "proto",
                    "boot",
                    "scope",
                    "link",
                ] => {
                    state.route = false;
                    return Ok(vec![]);
                }
                ["link", "del", "dev", "vpnti1"] if !state.route && !state.address => {
                    state.link = false;
                    return Ok(vec![]);
                }
                _ => panic!("unexpected command: {args:?}"),
            };
            Ok(serde_json::to_vec(&data).unwrap())
        });
        let mut receipt = network
            .plan(
                &guard,
                GENERATION,
                REMOTE,
                APPROVED,
                vec![parse_cidr("10.20.0.0/16").unwrap()],
            )
            .unwrap();
        let result = network.install(
            &guard,
            &directory,
            &mut receipt,
            "10.99.0.2".parse().unwrap(),
            APPROVED,
        );
        let confirmed = result.is_ok();
        assert_eq!(receipt.confirmed, confirmed);
        // A refusal before the first write leaves no receipt to load.
        if directory.join(RECEIPT).exists() {
            let persisted = Receipt::load(&directory, &guard).unwrap();
            assert_eq!(persisted.confirmed, confirmed);
        } else {
            assert!(!confirmed);
        }
        let state = kernel.lock().unwrap();
        assert_eq!(state.late_destination.as_deref(), late_destination);
        assert_eq!(
            (state.link, state.route, state.address),
            (confirmed, confirmed, confirmed)
        );
        (result, state.ops.clone())
    }

    /// The simple tunnel lookups taken after the routes were installed — the
    /// tunnel destinations with the mark suffix kept; fibmatch lookups and the
    /// egress (zero or marked) are not tunnel probes.
    fn probes(ops: &[String]) -> Vec<&str> {
        ops.iter()
            .filter_map(|op| op.strip_prefix("-4 -j route get "))
            .filter(|dst| dst.split_whitespace().next() != Some("192.0.2.20"))
            .collect()
    }

    #[test]
    fn xfrm_probes_the_smallest_address_outside_the_more_specific_networks() {
        let (result, ops) = install_beside(
            "vpnti1",
            None,
            vec![
                connected("10.20.0.0/24", "eth-lan"),
                connected("10.20.1.0/24", "wlan-fixture"),
            ],
        );
        result.unwrap();
        assert_eq!(probes(&ops), ["10.20.2.0", "10.20.2.0 mark 524288"]);
    }

    #[test]
    fn xfrm_refuses_and_rolls_back_a_route_covered_during_configuration() {
        let (result, ops) = install_appearing(
            "vpnti1",
            None,
            vec![connected("10.20.0.0/17", "eth-lan")],
            Some(connected("10.20.128.0/17", "wlan-fixture")),
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "VPN route /16 is entirely covered by local networks"
        );
        assert!(probes(&ops).is_empty(), "{ops:?}");
        assert!(ops.iter().any(|op| op.starts_with("-4 route del ")));
        assert!(ops.iter().any(|op| op.starts_with("link del ")));
    }

    #[test]
    fn xfrm_still_rolls_back_a_route_leaving_by_another_interface_beside_a_lan() {
        let (result, ops) = install_beside(
            "eth-other",
            None,
            vec![connected("10.20.0.0/24", "eth-lan")],
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "tunnel route lookup selected a different interface"
        );
        assert_eq!(probes(&ops), ["10.20.1.0"]);
        assert!(ops.iter().any(|op| op.starts_with("-4 route del ")));
    }

    #[test]
    fn an_existing_route_to_the_virtual_address_is_a_collision_before_any_write() {
        for (existing, accepted) in [
            (connected("10.99.0.2/32", "eth-lan"), false),
            // A broader route that only holds the address coexists.
            (connected("10.99.0.0/24", "eth-lan"), true),
        ] {
            let (result, ops) = install_beside("vpnti1", None, vec![existing]);
            if accepted {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "VPN route /32 collides with an existing route on eth-lan"
                );
                assert!(!ops.iter().any(|op| op.starts_with("link add ")), "{ops:?}");
            }
        }
    }

    #[test]
    fn a_policy_lookup_outside_xfrm_after_installation_rolls_back() {
        check_xfrm_confirmation(
            "eth-other",
            None,
            Some("tunnel route lookup selected a different interface"),
        );
    }

    #[test]
    fn xfrm_rechecks_additional_tables_before_confirmation() {
        for (destination, error) in [
            (None, None),
            (
                Some("10.20.1.0/24"),
                Some(
                    "IPv4 policy rule priority 5270 table 52: route overlaps protected destinations",
                ),
            ),
            (
                Some("203.0.113.0/24"),
                Some("IPv4 policy routing inventory changed during configuration"),
            ),
        ] {
            check_xfrm_confirmation("vpnti1", destination, error);
        }
    }

    #[test]
    fn every_default_must_be_simple_and_its_addresses_clear_of_the_tunnel_scope() {
        for (field, value) in [
            ("nhid", json!(8)),
            ("nexthops", json!([{"dev":"wlan-fixture"}])),
            ("encap", json!({"type":"mpls"})),
            ("table", json!("52")),
            ("gateway", json!("10.20.1.1")),
            ("prefsrc", json!("10.20.1.2")),
        ] {
            let mut rows = defaults("eth-fixture");
            rows[1][field] = value;
            assert!(plan(standard_rules(), vec![], rows).is_err(), "{field}");
        }
        assert!(plan(standard_rules(), vec![], defaults("other-device")).is_err());
    }
}

#[cfg(test)]
mod post_install_proof_tests {
    use super::coexistence_tests::{defaults, tailscale_rules};
    use super::*;
    use crate::netlease::NetworkLock;
    use serde_json::{Value, json};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::mpsc;

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const APPROVED: &[Ipv4Addr] = &[REMOTE, Ipv4Addr::new(192, 0, 2, 21)];
    const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

    /// Holds the temporary root so a failed install never leaks the fixture.
    pub(super) struct FixtureRoot(pub(super) PathBuf);

    impl FixtureRoot {
        pub(super) fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "vpnt-post-install-proof-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[derive(Default)]
    struct SessionKernel {
        alias: Option<String>,
        link: bool,
        address: bool,
        route: bool,
        route_protocol: Option<&'static str>,
        egress_override: Option<Value>,
        tunnel_dev_override: Option<String>,
    }

    /// A fully installed session and a fake runner that records every read
    /// attempt and every command that actually ran, so the proof cannot hide a
    /// read outside the deadline.
    struct SessionFixture {
        network: Network,
        receipt: Receipt,
        _guard: NetworkGuard,
        _root: FixtureRoot,
        kernel: Arc<Mutex<SessionKernel>>,
        reads: RecordedReads,
        spawned: Arc<Mutex<Vec<String>>>,
        cancels: Arc<Mutex<Vec<bool>>>,
        blocked: Arc<AtomicBool>,
        entered_rx: mpsc::Receiver<()>,
    }

    impl SessionFixture {
        fn new() -> Self {
            let root = FixtureRoot::new();
            let directory = root.0.join(GENERATION);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            let guard = NetworkLock::acquire_test(&root.0, Instant::now() + Duration::from_secs(2))
                .unwrap();
            let kernel = Arc::new(Mutex::new(SessionKernel::default()));
            let reads = Arc::new(Mutex::new(Vec::new()));
            let spawned = Arc::new(Mutex::new(Vec::new()));
            let cancels = Arc::new(Mutex::new(Vec::new()));
            let blocked = Arc::new(AtomicBool::new(false));
            let (entered_tx, entered_rx) = mpsc::channel::<()>();
            let state = kernel.clone();
            let recorded = reads.clone();
            let out = spawned.clone();
            let recorded_cancels = cancels.clone();
            let blocked_for_run = blocked.clone();
            let entered_for_run = entered_tx.clone();
            let network = Network(Box::new(move |_, args, cancel, deadline| {
                recorded.lock().unwrap().push((args.join(" "), deadline));
                recorded_cancels.lock().unwrap().push(cancel.is_some());
                check_deadline(deadline)?;
                out.lock().unwrap().push(args.join(" "));
                if blocked_for_run.load(Ordering::SeqCst)
                    && matches!(args, ["-j", "-d", "link", "show"])
                {
                    // Wait in flight, the way the real `ip` command does under
                    // a cancellation; the caller cancels from the test.
                    let _ = entered_for_run.send(());
                    let bound = Instant::now() + Duration::from_secs(10);
                    loop {
                        if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "client canceled setup",
                            ));
                        }
                        if Instant::now() >= bound {
                            panic!("cancel was not honored within the bound");
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
                let run = || {
                    let mut kernel = state.lock().unwrap();
                    let data = match args {
                        ["-4", "-j", "route", "get", "192.0.2.20"] => kernel
                            .egress_override
                            .clone()
                            .unwrap_or_else(|| {
                                json!([
                                    {"dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}
                                ])
                            }),
                        ["-4", "-j", "-d", "route", "get", "192.0.2.20", "mark", _] => kernel
                            .egress_override
                            .clone()
                            .unwrap_or_else(|| {
                                json!([
                                    {"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}
                                ])
                            }),
                        ["-4", "-j", "route", "get", dst] if kernel.route && dst.starts_with("10.20.") => {
                            let dev = kernel.tunnel_dev_override.as_deref().unwrap_or("vpnti1");
                            json!([{"dev":dev}])
                        }
                        ["-4", "-j", "route", "get", dst, "mark", _] if kernel.route && dst.starts_with("10.20.") => {
                            let dev = kernel.tunnel_dev_override.as_deref().unwrap_or("vpnti1");
                            json!([{"dev":dev}])
                        }
                        ["-j", "-d", "link", "show"] => {
                            let mut links =
                                vec![json!({"ifname":"eth-fixture","ifindex":2,"flags":["UP"]})];
                            if kernel.link {
                                links.push(json!({
                                    "ifname":"vpnti1","ifindex":3,"flags":["UP"],"link":"eth-fixture",
                                    "ifalias":kernel.alias,
                                    "linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x1"}}
                                }));
                            }
                            json!(links)
                        }
                        ["-4", "-j", "rule", "show"] => json!(tailscale_rules()),
                        ["-4", "-j", "route", "show", "table", "52"] => json!([]),
                        ["-4", "-j", "-d", "route", "show", "table", "all"] => {
                            let mut rows = defaults("eth-fixture");
                            rows.truncate(1);
                            if kernel.route {
                                rows.push(json!({
                                    "dst":"10.20.0.0/16","dev":"vpnti1","type":"unicast","table":"main",
                                    "scope":"link","protocol":kernel.route_protocol.unwrap_or(PROTOCOL)
                                }));
                            }
                            json!(rows)
                        }
                        ["-6", "-j", "-d", "route", "show", "table", "all"] => json!([]),
                        ["-j", "addr", "show", "dev", "vpnti1"] => {
                            let addresses = if kernel.address {
                                vec![json!({"family":"inet","local":"10.99.0.2","prefixlen":32})]
                            } else {
                                vec![]
                            };
                            json!([{"ifindex":3,"addr_info":addresses}])
                        }
                        ["xfrm", "state", "list", "nokeys"] | ["xfrm", "policy", "list"] => {
                            return Ok(vec![]);
                        }
                        [
                            "link", "add", "name", "vpnti1", "type", "xfrm", "dev", "eth-fixture",
                            "if_id", "1",
                        ] => {
                            kernel.link = true;
                            return Ok(vec![]);
                        }
                        ["link", "set", "dev", "vpnti1", "alias", alias] => {
                            kernel.alias = Some((*alias).into());
                            return Ok(vec![]);
                        }
                        ["link", "set", "dev", "vpnti1", "addrgenmode", "none"]
                        | ["link", "set", "dev", "vpnti1", "up"] => return Ok(vec![]),
                        [
                            "-4", "addr", "add", "10.99.0.2/32", "dev", "vpnti1", "noprefixroute",
                        ] => {
                            kernel.address = true;
                            return Ok(vec![]);
                        }
                        [
                            "-4", "route", "add", "10.20.0.0/16", "dev", "vpnti1", "table", "main",
                            "proto", "boot", "scope", "link",
                        ] => {
                            kernel.route = true;
                            return Ok(vec![]);
                        }
                        ["link", "del", "dev", "vpnti1"] if !kernel.route && !kernel.address => {
                            kernel.link = false;
                            return Ok(vec![]);
                        }
                        _ => panic!("unexpected command: {args:?}"),
                    };
                    Ok(serde_json::to_vec(&data).unwrap())
                };
                match cancel {
                    Some(cancel) => cancel.start(run),
                    None => run(),
                }
            }));
            let mut receipt = network
                .plan(
                    &guard,
                    GENERATION,
                    REMOTE,
                    APPROVED,
                    vec![parse_cidr("10.20.0.0/16").unwrap()],
                )
                .unwrap();
            network
                .install(&guard, &directory, &mut receipt, VIP, APPROVED)
                .unwrap();
            assert!(receipt.confirmed);
            Self {
                network,
                receipt,
                _guard: guard,
                _root: root,
                kernel,
                reads,
                spawned,
                cancels,
                blocked,
                entered_rx,
            }
        }

        /// Reads the proof issued since `mark`, pairs of (command, deadline).
        fn reads_since(&self, mark: usize) -> Vec<(String, Option<Instant>)> {
            self.reads.lock().unwrap()[mark..].to_vec()
        }

        /// Commands that actually left the runner since `mark`.
        fn spawned_since(&self, mark: usize) -> Vec<String> {
            self.spawned.lock().unwrap()[mark..].to_vec()
        }

        /// Whether each read issued since `mark` carried the cancellation.
        fn cancels_since(&self, mark: usize) -> Vec<bool> {
            self.cancels.lock().unwrap()[mark..].to_vec()
        }
    }

    fn mark_and_spawned(fixture: &SessionFixture) -> (usize, usize) {
        (
            fixture.reads.lock().unwrap().len(),
            fixture.spawned.lock().unwrap().len(),
        )
    }

    /// The composed read-only proof the future revalidation passes deadline.
    fn revalidate(
        fixture: &SessionFixture,
        deadline: Option<Instant>,
    ) -> io::Result<PolicyInventory> {
        fixture
            .network
            .prove_configured(&fixture.receipt, deadline, None)?;
        fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, deadline, None)
    }

    fn assert_only_reads(spawned: &[String]) {
        for op in spawned {
            for verb in [
                " link add ",
                " link del ",
                " link set ",
                " alias ",
                " addr add ",
                " addr del ",
                " route add ",
                " route del ",
                " xfrm policy ",
                " xfrm state ",
            ] {
                assert!(!op.contains(verb), "{op} is a write, not a read");
            }
        }
    }

    #[test]
    fn post_install_proof_passes_the_same_deadline_to_every_read() {
        let fixture = SessionFixture::new();
        let marks = mark_and_spawned(&fixture);
        let deadline = Instant::now() + Duration::from_secs(60);
        let inventory = revalidate(&fixture, Some(deadline)).unwrap();

        let reads = fixture.reads_since(marks.0);
        assert!(!reads.is_empty(), "the proof must issue reads");
        for (args, seen) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        let spawned = fixture.spawned_since(marks.1);
        assert_only_reads(&spawned);

        // The accepted inventory is the same one the admission compared.
        let admission = fixture
            .network
            .policy_inventory(
                &fixture
                    .receipt
                    .routes
                    .iter()
                    .map(route_key)
                    .collect::<Vec<_>>(),
                Some(VIP),
                APPROVED,
                REMOTE,
                &fixture.receipt.egress,
            )
            .unwrap();
        inventory.require_unchanged(&admission).unwrap();
    }

    #[test]
    fn post_install_proof_stops_without_a_command_when_the_deadline_expires() {
        let fixture = SessionFixture::new();
        let marks = mark_and_spawned(&fixture);
        let expired = Instant::now() - Duration::from_secs(1);
        let result = revalidate(&fixture, Some(expired));
        let error = match result {
            Ok(_) => panic!("an expired deadline must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");

        // The first read is attempted and refused inside the runner contract;
        // no command leaves the runner and no spawned command accompanies it.
        assert_eq!(fixture.reads.lock().unwrap().len(), marks.0 + 1);
        assert_eq!(fixture.spawned.lock().unwrap().len(), marks.1);
        assert!(fixture.spawned_since(marks.1).is_empty());
    }

    #[test]
    fn post_install_proof_rejects_egress_conflict_after_configuration() {
        let fixture = SessionFixture::new();
        fixture.kernel.lock().unwrap().egress_override = Some(json!([
            {"dev":"eth-fixture","gateway":"192.0.2.9","prefsrc":"192.0.2.2"}
        ]));
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("egress conflict must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "network configuration confirmation failed"
        );
    }

    #[test]
    fn post_install_proof_rejects_a_conflicting_effective_route() {
        let fixture = SessionFixture::new();
        fixture.kernel.lock().unwrap().tunnel_dev_override = Some("eth-other".into());
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("effective route conflict must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "tunnel route lookup selected a different interface"
        );
    }

    #[test]
    fn post_install_proof_accepts_a_legitimate_inventory_after_configuration() {
        let fixture = SessionFixture::new();
        let marks = mark_and_spawned(&fixture);
        let deadline = Instant::now() + Duration::from_secs(60);
        let inventory = revalidate(&fixture, Some(deadline)).unwrap();

        for (args, seen) in fixture.reads_since(marks.0) {
            assert_eq!(seen, Some(deadline), "read {args} lost the deadline");
        }
        assert_only_reads(&fixture.spawned_since(marks.1));
        assert!(!inventory.rules.is_empty());
        assert!(inventory.additional_tables.contains_key("52"));
    }

    #[test]
    fn active_proof_threads_deadline_and_cancel_into_every_read() {
        let fixture = SessionFixture::new();
        let marks = mark_and_spawned(&fixture);
        let cancel = SetupCancellation::default();
        let deadline = Instant::now() + Duration::from_secs(60);
        fixture
            .network
            .prove_active_scope(
                &fixture.receipt,
                VIP,
                APPROVED,
                Some(deadline),
                Some(&cancel),
            )
            .unwrap();
        let reads = fixture.reads_since(marks.0);
        assert!(!reads.is_empty(), "the active proof must issue reads");
        for (args, seen) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        let cancels = fixture.cancels_since(marks.0);
        assert_eq!(
            cancels.len(),
            reads.len(),
            "every read must carry the cancellation"
        );
        for (args, cancelled) in reads.iter().zip(&cancels) {
            assert!(*cancelled, "read {} lost the cancellation", args.0);
        }
        assert_only_reads(&fixture.spawned_since(marks.1));
    }

    #[test]
    fn active_proof_aborts_promptly_when_cancel_fires_during_a_read() {
        let fixture = SessionFixture::new();
        let marks = mark_and_spawned(&fixture);
        fixture.blocked.store(true, Ordering::SeqCst);
        let cancel = Arc::new(SetupCancellation::default());
        let deadline = Instant::now() + Duration::from_secs(60);
        let error = thread::scope(|scope| {
            let handle = scope.spawn(|| {
                fixture.network.prove_active_scope(
                    &fixture.receipt,
                    VIP,
                    APPROVED,
                    Some(deadline),
                    Some(cancel.as_ref()),
                )
            });
            // The first link read starts before the cancel fires.
            fixture
                .entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the first read must start");
            cancel.cancel();
            handle.join().unwrap().unwrap_err()
        });
        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionAborted,
            "a cancel during a read must abort the proof promptly: {error}"
        );
        let spawned = fixture.spawned_since(marks.1);
        assert_only_reads(&spawned);
    }

    #[test]
    fn active_proof_refuses_a_route_with_the_wrong_installation_protocol() {
        let fixture = SessionFixture::new();
        // The effective lookup still selects the expected interface, but the
        // installed row no longer has the protocol recorded by the writer.
        fixture.kernel.lock().unwrap().route_protocol = Some("static");
        let marks = mark_and_spawned(&fixture);
        let error = fixture
            .network
            .prove_active_scope(&fixture.receipt, VIP, APPROVED, None, None)
            .expect_err("the active proof must refuse a route outside its recorded ownership");
        assert_eq!(error.to_string(), "unexpected IPv4 route on XFRM link");
        // Nothing in the proof may write: the recorded runner calls are reads.
        let spawned = fixture.spawned_since(marks.1);
        assert!(!spawned.is_empty(), "the proof must issue reads");
        assert_only_reads(&spawned);
        assert!(
            fixture
                .spawned_since(marks.1)
                .iter()
                .all(|op| !op.contains("route del") && !op.contains("route add")),
            "the proof must never touch the route table: {spawned:?}"
        );
    }
}

#[cfg(test)]
pub(super) struct Admissible {
    pub(super) receipt: Receipt,
    /// The live namespace identity the fixture-created observers carry. The
    /// receipt's own identity is a different (coherent) value: the refuted
    /// twin diverges from it on purpose.
    pub(super) netns: (u64, u64),
}

/// The positive fixture receipt for the active-proof path. The namespace
/// identity is read from the live process so the production namespace guard
/// compares two real identities; the routes, address, egress, link shape and
/// all flags are synthetic in-memory data, coherent with a fully installed
/// session. The live namespace is read, never created or mutated.
#[cfg(test)]
pub(super) fn admissible_fixture(
    generation: &str,
    remote: Ipv4Addr,
    vip: Ipv4Addr,
) -> io::Result<Admissible> {
    let namespace = Namespace::current()?;
    let routes = vec![
        CidrV4::new(Ipv4Addr::new(10, 20, 0, 0), 16).expect("the fixture route is admissible"),
    ];
    Ok(Admissible {
        receipt: Receipt {
            generation: generation.to_owned(),
            boot: namespace.boot,
            netns: namespace.id,
            reqid: 1,
            if_id: 1,
            remote,
            egress: Egress {
                dev: "eth-fixture".to_owned(),
                prefsrc: Ipv4Addr::new(192, 0, 2, 2),
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                ifindex: 2,
            },
            routes: routes.clone(),
            vip: Some(vip),
            creating: false,
            ifindex: Some(7),
            routes_intended: routes.len(),
            address_intended: true,
            confirmed: true,
            complete: false,
        },
        netns: namespace.id,
    })
}

/// The refuted twin of `admissible_fixture`. The boot id stays identical to
/// the live process, so exactly the namespace identity comparison is
/// divergent: the production guard refuses the round on that comparison and
/// the test can discriminate it from the boot check.
#[cfg(test)]
pub(super) fn refuted_fixture(
    generation: &str,
    remote: Ipv4Addr,
    vip: Ipv4Addr,
) -> io::Result<Admissible> {
    let mut fixture = admissible_fixture(generation, remote, vip)?;
    fixture.receipt.netns = (
        fixture.receipt.netns.0,
        fixture.receipt.netns.1.wrapping_add(1),
    );
    Ok(fixture)
}

#[cfg(test)]
pub(super) struct FixtureNetwork {
    pub(super) run: Arc<FixtureRun>,
    pub(super) calls: Arc<Mutex<Vec<String>>>,
}

/// The read-only fixture network for one active-proof round. It answers
/// exactly the active-proof's read-only calls, records every call so the test
/// can assert the production guards ran, and never issues a write. A
/// `missing_link` drops the XFRM link from the inventory so the round fails.
#[cfg(test)]
pub(super) fn fixture_network(receipt: &Receipt, missing_link: bool) -> FixtureNetwork {
    let name = receipt.name();
    let marker = receipt.marker();
    let remote = receipt.remote.to_string();
    let vip = receipt
        .vip
        .expect("the fixture receipt carries the virtual address");
    let vip_string = vip.to_string();
    let egress_json = serde_json::json!([{
        "dev": receipt.egress.dev.as_str(),
        "prefsrc": receipt.egress.prefsrc.to_string(),
        "gateway": receipt.egress.gateway.map(|gateway| gateway.to_string()),
    }])
    .to_string()
    .into_bytes();
    let route_keys: Vec<(u32, u8)> = receipt.routes.iter().map(route_key).collect();
    let route_rows = serde_json::json!(
        receipt
            .routes
            .iter()
            .map(|route| {
                serde_json::json!({
                    "dst": cidr_text(route),
                    "dev": name.as_str(),
                    "type": "unicast",
                    "table": "main",
                    "scope": "link",
                    "protocol": "boot",
                })
            })
            .collect::<Vec<_>>()
    )
    .to_string()
    .into_bytes();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let recorded = calls.clone();
    let run = Arc::new(move |_program: &str, args: &[&str]| {
        recorded.lock().unwrap().push(args.join(" "));
        let data = match args {
            ["-4", "-j", "route", "get", dst] if *dst == remote.as_str() => egress_json.clone(),
            ["-4", "-j", "route", "get", dst] => {
                let probe: Ipv4Addr = dst
                    .parse()
                    .map_err(|_| io::Error::other("fixture network: route probe"))?;
                let key = (u32::from(probe), 32);
                if route_keys.iter().any(|&route| overlaps(route, key)) {
                    serde_json::json!([{"dev": name.as_str(), "type": "unicast"}])
                        .to_string()
                        .into_bytes()
                } else {
                    return Err(io::Error::other(
                        "fixture network: probe outside the tunnel scope",
                    ));
                }
            }
            ["-4", "-j", "-d", "route", "show", "table", "all"] => route_rows.clone(),
            ["-6", "-j", "-d", "route", "show", "table", "all"] => br#"[]"#.to_vec(),
            ["-j", "-d", "link", "show"] => {
                let mut links = vec![serde_json::json!({
                    "ifname": "eth-fixture",
                    "ifindex": 2,
                    "flags": ["UP"],
                })];
                if !missing_link {
                    links.push(serde_json::json!({
                        "ifname": name.as_str(),
                        "ifindex": 7,
                        "flags": ["UP"],
                        "link": "eth-fixture",
                        "ifalias": marker.as_str(),
                        "linkinfo": {
                            "info_kind": "xfrm",
                            "info_data": {"if_id": "0x1"},
                        },
                    }));
                }
                serde_json::json!(links).to_string().into_bytes()
            }
            ["-j", "addr", "show", "dev", other] if *other == name.as_str() => {
                serde_json::json!([{
                    "ifindex": 7,
                    "addr_info": [{"family": "inet", "local": vip_string.as_str(), "prefixlen": 32}],
                }])
                .to_string()
                .into_bytes()
            }
            ["-4", "-j", "rule", "show"] => {
                br#"[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},{"priority":32767,"src":"all","table":"default"}]"#
                    .to_vec()
            }
            args => {
                return Err(io::Error::other(format!(
                    "fixture network: unexpected call {args:?}"
                )));
            }
        };
        Ok(data)
    });
    FixtureNetwork { run, calls }
}

#[cfg(test)]
mod confirmation_phase_tests {
    use super::*;
    use std::collections::VecDeque;

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    /// A receipt that never created anything: the cleanup domain is a no-op
    /// and the confirmation errors stay observable.
    fn fixture_receipt() -> Receipt {
        Receipt {
            generation: GENERATION.into(),
            boot: "fixture-boot".into(),
            netns: (1, 2),
            reqid: 1,
            if_id: 1,
            remote: REMOTE,
            egress: Egress {
                dev: "eth-fixture".into(),
                prefsrc: Ipv4Addr::new(192, 0, 2, 2),
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                ifindex: 2,
            },
            routes: vec![],
            vip: None,
            creating: false,
            ifindex: None,
            routes_intended: 0,
            address_intended: false,
            confirmed: false,
            complete: false,
        }
    }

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

    fn eintr_outcome() -> DrainOutcome {
        DrainOutcome {
            interrupted: true,
            ..quiet_outcome()
        }
    }

    /// A scripted queue: each `drain_once` replays one batch, and an
    /// invalidated batch bumps the sequence exactly as the real observer does.
    struct ScriptedQueue {
        script: VecDeque<DrainOutcome>,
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

    fn fixture_network() -> Network {
        Network::fake(|_, _| Ok(Vec::new()))
    }

    #[test]
    fn an_event_crossing_the_first_round_allows_the_second_under_a_new_stamp() {
        let network = fixture_network();
        let receipt = fixture_receipt();
        let mut queue = ScriptedQueue::new(vec![
            // Attempt 1: quiet before the round; the event crosses the round
            // and the post-round drain reports frames.
            quiet_outcome(),
            frames_outcome(3),
            quiet_outcome(),
            // Attempt 2: quiet again — a fresh stamp, a fresh round, accepted.
            quiet_outcome(),
            quiet_outcome(),
        ]);
        let mut rounds = 0;
        let mut round = || {
            rounds += 1;
            Ok(())
        };
        let result = network.confirmation_phase(
            &receipt,
            &mut queue,
            &mut round,
            &SetupCancellation::default(),
            None,
            3,
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            rounds, 2,
            "the round must run once per attempt, fresh stamp per attempt"
        );
    }

    #[test]
    fn a_sequence_that_never_stabilizes_fails_at_the_aggregate_cap() {
        let network = fixture_network();
        let receipt = fixture_receipt();
        // Every round is crossed by an invalidating event, so every stamp is
        // discarded and the sequence never stabilizes.
        let mut queue = ScriptedQueue::new(
            (0..3)
                .flat_map(|_| [quiet_outcome(), frames_outcome(1), quiet_outcome()])
                .collect(),
        );
        let mut rounds = 0;
        let mut round = || {
            rounds += 1;
            Ok(())
        };
        let result = network.confirmation_phase(
            &receipt,
            &mut queue,
            &mut round,
            &SetupCancellation::default(),
            None,
            3,
        );
        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "network scope confirmation did not stabilize"
        );
        assert_eq!(
            rounds, 3,
            "every discarded attempt keeps its own round before the cap"
        );
    }

    #[test]
    fn eintr_crosses_a_pass_and_never_becomes_quiet() {
        let network = fixture_network();
        let receipt = fixture_receipt();
        let mut queue = ScriptedQueue::new(vec![
            // Attempt 1: the pre-round drain is interruption-crossed; the
            // pass is invalid and never authorizes — no round may start.
            eintr_outcome(),
            // Attempt 2: quiet before and after, accepted.
            quiet_outcome(),
            quiet_outcome(),
        ]);
        let mut rounds = 0;
        let mut round = || {
            rounds += 1;
            Ok(())
        };
        let result = network.confirmation_phase(
            &receipt,
            &mut queue,
            &mut round,
            &SetupCancellation::default(),
            None,
            3,
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            rounds, 1,
            "the EINTR-crossed attempt never starts its round"
        );
    }

    #[test]
    fn a_round_failure_is_not_retried() {
        let network = fixture_network();
        let receipt = fixture_receipt();
        let mut queue = ScriptedQueue::new(vec![quiet_outcome()]);
        let mut rounds = 0;
        let mut round = || -> io::Result<()> {
            rounds += 1;
            Err(invalid("fixture round failure"))
        };
        let result = network.confirmation_phase(
            &receipt,
            &mut queue,
            &mut round,
            &SetupCancellation::default(),
            None,
            3,
        );
        let error = result.unwrap_err();
        assert_eq!(error.to_string(), "fixture round failure");
        assert_eq!(rounds, 1, "a round failure is not retried");
    }

    #[test]
    fn an_expired_deadline_is_refused_before_the_first_drain() {
        let network = fixture_network();
        let receipt = fixture_receipt();
        let mut queue = ScriptedQueue::new(Vec::new());
        let mut rounds = 0;
        let mut round = || {
            rounds += 1;
            Ok(())
        };
        let result = network.confirmation_phase(
            &receipt,
            &mut queue,
            &mut round,
            &SetupCancellation::default(),
            Some(Instant::now() - Duration::from_secs(1)),
            3,
        );
        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "installation confirmation deadline elapsed"
        );
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "the IPsec establishment keeps the baseline classification of the phase deadline"
        );
        assert_eq!(rounds, 0, "an expired deadline is refused before the drain");
    }
}

#[cfg(test)]
mod marked_route_proof_tests {
    use super::coexistence_tests::{standard_rules, tailscale_rules};
    use super::*;
    use serde_json::{Value, json};

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const APPROVED: &[Ipv4Addr] = &[REMOTE, Ipv4Addr::new(192, 0, 2, 21)];
    const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

    #[derive(Clone)]
    struct ProofKernel {
        rules: Vec<Value>,
        dump: Vec<Value>,
        table52: Vec<Value>,
        egress_get: Value,
        egress_marked: Value,
        tunnel_zero: Value,
        tunnel_marked: Value,
        /// Keyed by the exact looked-up destination.
        raw: std::collections::HashMap<String, Value>,
        tunnel_route: String,
    }

    fn proof_kernel() -> ProofKernel {
        let mut raw = std::collections::HashMap::new();
        raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "link", "table": "main", "flags": []
            }]),
        );
        raw.insert(
            "10.20.8.7".into(),
            json!([{
                "dst": "10.20.8.7", "dev": "ens3-fixture", "type": "local",
                "protocol": "kernel", "scope": "host", "table": "local", "flags": []
            }]),
        );
        raw.insert(
            "10.20.8.8".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "link", "table": "main", "flags": []
            }]),
        );
        ProofKernel {
            rules: tailscale_rules(),
            dump: vec![
                json!({"dst":"default","type":"unicast","table":"main","dev":"eth-fixture","gateway":"192.0.2.1","metric":100}),
                json!({"dst":"10.20.0.0/16","dev":"vpnti1","type":"unicast","table":"main","scope":"link","protocol":"boot"}),
            ],
            table52: vec![],
            egress_get: json!([{"dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}]),
            egress_marked: json!([{"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}]),
            tunnel_zero: json!([{"dev":"vpnti1"}]),
            tunnel_marked: json!([{"dev":"vpnti1"}]),
            raw,
            tunnel_route: "10.20.0.0/16".into(),
        }
    }

    struct ProofFixture {
        network: Network,
        receipt: Receipt,
        reads: RecordedReads,
        spawned: Arc<Mutex<Vec<String>>>,
    }

    impl ProofFixture {
        fn new(kernel: ProofKernel) -> Self {
            let kernel = Arc::new(Mutex::new(kernel));
            let reads = Arc::new(Mutex::new(Vec::new()));
            let spawned = Arc::new(Mutex::new(Vec::new()));
            let state = kernel.clone();
            let recorded = reads.clone();
            let out = spawned.clone();
            let network = Network(Box::new(move |_, args, cancel, deadline| {
                recorded.lock().unwrap().push((args.join(" "), deadline));
                check_deadline(deadline)?;
                out.lock().unwrap().push(args.join(" "));
                let run = || {
                    let kernel = state.lock().unwrap();
                    let data = match args {
                        ["-4", "-j", "route", "get", "192.0.2.20"] => kernel.egress_get.clone(),
                        ["-4", "-j", "-d", "route", "get", "192.0.2.20", "mark", _] => {
                            kernel.egress_marked.clone()
                        }
                        ["-4", "-j", "route", "get", dst] if dst.starts_with("10.20.") => {
                            kernel.tunnel_zero.clone()
                        }
                        ["-4", "-j", "route", "get", dst, "mark", _]
                            if dst.starts_with("10.20.") =>
                        {
                            kernel.tunnel_marked.clone()
                        }
                        ["-4", "-j", "-d", "route", "get", "fibmatch", dst] => kernel
                            .raw
                            .get(*dst)
                            .cloned()
                            .unwrap_or_else(|| panic!("no fibmatch response for {dst}")),
                        ["-4", "-j", "-d", "route", "get", "fibmatch", dst, "mark", _] => kernel
                            .raw
                            .get(*dst)
                            .cloned()
                            .unwrap_or_else(|| panic!("no fibmatch response for {dst}")),
                        ["-4", "-j", "rule", "show"] => json!(kernel.rules.clone()),
                        ["-4", "-j", "route", "show", "table", "52"] => {
                            json!(kernel.table52.clone())
                        }
                        ["-4", "-j", "-d", "route", "show", "table", "all"] => {
                            json!(kernel.dump.clone())
                        }
                        ["-j", "-d", "link", "show"] => json!([
                            {"ifname":"eth-fixture","ifindex":2,"flags":["UP"]},
                            {"ifname":"vpnti1","ifindex":3,"flags":["UP"],"link":"eth-fixture",
                             "linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x1"}}}
                        ]),
                        _ => panic!("unexpected command: {args:?}"),
                    };
                    Ok(serde_json::to_vec(&data).unwrap())
                };
                match cancel {
                    Some(cancel) => cancel.start(run),
                    None => run(),
                }
            }));
            let tunnel_route = kernel.lock().unwrap().tunnel_route.clone();
            let receipt = Receipt {
                generation: GENERATION.into(),
                boot: "fixture-boot".into(),
                netns: (1, 2),
                reqid: 1,
                if_id: 1,
                remote: REMOTE,
                egress: Egress {
                    dev: "eth-fixture".into(),
                    prefsrc: Ipv4Addr::new(192, 0, 2, 2),
                    gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                    ifindex: 2,
                },
                routes: vec![parse_cidr(&tunnel_route).unwrap()],
                vip: Some(VIP),
                creating: false,
                ifindex: Some(3),
                routes_intended: 1,
                address_intended: true,
                confirmed: true,
                complete: false,
            };
            Self {
                network,
                receipt,
                reads,
                spawned,
            }
        }

        fn reads_since(&self, mark: usize) -> Vec<(String, Option<Instant>)> {
            self.reads.lock().unwrap()[mark..].to_vec()
        }

        fn spawned_since(&self, mark: usize) -> Vec<String> {
            self.spawned.lock().unwrap()[mark..].to_vec()
        }
    }

    fn mark_and_spawned(fixture: &ProofFixture) -> (usize, usize) {
        (
            fixture.reads.lock().unwrap().len(),
            fixture.spawned.lock().unwrap().len(),
        )
    }

    fn assert_read_only(spawned: &[String]) {
        for op in spawned {
            for verb in [
                " link add ",
                " link del ",
                " link set ",
                " alias ",
                " addr add ",
                " addr del ",
                " route add ",
                " route del ",
                " xfrm policy ",
                " xfrm state ",
            ] {
                assert!(!op.contains(verb), "{op} is a write, not a read");
            }
        }
    }

    fn connected_row(dst: &str, dev: &str) -> Value {
        json!({"dst":dst,"dev":dev,"type":"unicast","table":"main","protocol":"kernel","scope":"link"})
    }

    fn local_host_row(dst: &str, dev: &str) -> Value {
        json!({"dst":dst,"dev":dev,"type":"local","table":"local","protocol":"kernel","scope":"host"})
    }

    #[test]
    fn marked_proof_accepts_a_multi_class_multi_destination_fixture() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        let fixture = ProofFixture::new(kernel);
        let deadline = Instant::now() + Duration::from_secs(60);
        let marks = mark_and_spawned(&fixture);
        let inventory = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, Some(deadline), None)
            .unwrap();
        assert_eq!(inventory.marked_rules().len(), 3);
        assert!(
            inventory
                .marked_rules()
                .iter()
                .all(|&(mask, value)| mask == 0xff0000 && value == 0x80000)
        );
        let spawned = fixture.spawned_since(marks.1);
        // Tunnel witnesses on the boot route take the simple lookup; the
        // connected candidate takes fibmatch.
        assert!(
            spawned.iter().any(|op| op == "-4 -j route get 10.20.0.0"),
            "{spawned:?}"
        );
        assert!(
            spawned.iter().any(|op| op == "-4 -j route get 10.20.9.0"),
            "{spawned:?}"
        );
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j -d route get fibmatch 10.20.8.0"),
            "{spawned:?}"
        );
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j route get 10.20.0.0 mark 524288"),
            "{spawned:?}"
        );
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j -d route get fibmatch 10.20.8.0 mark 524288"),
            "{spawned:?}"
        );
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j route get 10.20.9.0 mark 524288"),
            "{spawned:?}"
        );
        // Marked egress: same receipt, one query per class, asked in the
        // detailed form so the kernel reports the type.
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j -d route get 192.0.2.20 mark 524288"),
            "{spawned:?}"
        );
        // Unmarked egress exactly once — the zero-class admission check.
        assert_eq!(
            fixture
                .spawned_since(marks.1)
                .iter()
                .filter(|op| *op == "-4 -j route get 192.0.2.20")
                .count(),
            1,
            "{spawned:?}"
        );
        assert_read_only(&spawned);
        let reads = fixture.reads_since(marks.0);
        assert!(!reads.is_empty());
        for (args, seen) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
    }

    #[test]
    fn marked_proof_proves_a_local_host_candidate_by_fibmatch() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel
            .dump
            .push(local_host_row("10.20.8.7", "ens3-fixture"));
        let fixture = ProofFixture::new(kernel);
        let marks = mark_and_spawned(&fixture);
        let deadline = Instant::now() + Duration::from_secs(60);
        fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, Some(deadline), None)
            .unwrap();
        let spawned = fixture.spawned_since(marks.1);
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j -d route get fibmatch 10.20.8.7"),
            "{spawned:?}"
        );
        assert!(
            spawned
                .iter()
                .any(|op| op == "-4 -j -d route get fibmatch 10.20.8.7 mark 524288"),
            "{spawned:?}"
        );
    }

    #[test]
    fn marked_proof_refuses_a_terminal_class() {
        let mut rules = standard_rules();
        rules.push(json!({"priority":100,"src":"all","fwmark":"0x10000","fwmask":"0x10000","action":"unreachable"}));
        let mut kernel = proof_kernel();
        kernel.rules = rules;
        kernel.tunnel_marked = json!([{
            "type": "unicast", "dst": "10.20.0.0", "dev": "lo", "table": "main",
            "flags": [], "cache": ["local"], "mark": 65536, "uid": 0
        }]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a terminal class must refuse the tunnel"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "tunnel route lookup selected a different interface"
        );
    }

    #[test]
    fn marked_proof_refuses_a_forwarded_tunnel_path() {
        let mut kernel = proof_kernel();
        kernel.tunnel_zero = json!([{"dev":"vpnti1","gateway":"192.0.2.1"}]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a gateway on the tunnel path must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "tunnel route lookup carries a forwarding form"
        );
    }

    #[test]
    fn marked_proof_refuses_a_divergent_marked_egress() {
        let mut kernel = proof_kernel();
        kernel.egress_marked = json!([{"type":"unicast","dev":"eth-other","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a divergent marked egress must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked egress lost the receipt interface"
        );
    }

    #[test]
    fn marked_proof_refuses_a_route_entirely_covered() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.0.0/25", "ens3-fixture"));
        kernel
            .dump
            .push(connected_row("10.20.0.128/25", "ens3-fixture"));
        kernel.tunnel_route = "10.20.0.0/24".into();
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a route taken whole must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "VPN route /24 is entirely covered by local networks"
        );
    }

    #[test]
    fn marked_proof_refuses_before_the_first_query_when_the_budget_is_blown() {
        let mut kernel = proof_kernel();
        kernel.tunnel_route = "10.20.0.0/16".into();
        for k in 0..=64 {
            kernel
                .dump
                .push(connected_row(&format!("10.20.{k}.0/24"), "ens3-fixture"));
        }
        let fixture = ProofFixture::new(kernel);
        let marks = mark_and_spawned(&fixture);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => {
                panic!("an over-budget plan must refuse before the first query")
            }
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "route probe destinations: too many probes"
        );
        // The admission reads are the only queries; no route get — tunnel,
        // fibmatch, the zero-class egress or any marked egress — ran before
        // the plan refused the round.
        let spawned = fixture.spawned_since(marks.1);
        for op in &spawned {
            assert!(!op.contains("route get 10.20."), "a tunnel query ran: {op}");
            assert!(
                !op.contains("route get fibmatch"),
                "a fibmatch query ran: {op}"
            );
            assert!(
                !op.contains("route get 192.0.2.20"),
                "an egress query ran: {op}"
            );
        }
    }

    #[test]
    fn marked_proof_refuses_an_expired_deadline_and_cancellation() {
        let fixture = ProofFixture::new(proof_kernel());
        let expired = Instant::now() - Duration::from_secs(1);
        let result =
            fixture
                .network
                .revalidate_scope(&fixture.receipt, VIP, APPROVED, Some(expired), None);
        let error = match result {
            Ok(_) => panic!("an expired deadline must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        let cancel = SetupCancellation::default();
        cancel.cancel();
        let result =
            fixture
                .network
                .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, Some(&cancel));
        let error = match result {
            Ok(_) => panic!("a canceled setup must refuse the proof"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), "client canceled setup");
    }

    #[test]
    fn marked_proof_refuses_an_absent_or_ambiguous_tunnel_answer() {
        let mut kernel = proof_kernel();
        kernel.tunnel_zero = json!([]);
        let fixture = ProofFixture::new(kernel.clone());
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("an absent tunnel answer must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "ambiguous tunnel route lookup");

        kernel.tunnel_zero = json!([{"dev":"vpnti1"},{"dev":"vpnti1"}]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("an ambiguous tunnel answer must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "ambiguous tunnel route lookup");
    }

    #[test]
    fn marked_proof_preserves_egress_identity_source_and_gateway_without_renewing_the_deadline() {
        let fixture = ProofFixture::new(proof_kernel());
        let deadline = Instant::now() + Duration::from_secs(60);
        let marks = mark_and_spawned(&fixture);
        fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, Some(deadline), None)
            .unwrap();
        let spawned = fixture.spawned_since(marks.1);
        let egress_marked: Vec<_> = spawned
            .iter()
            .filter(|op| op.starts_with("-4 -j -d route get 192.0.2.20 mark "))
            .collect();
        let reads = fixture.reads_since(marks.0);
        assert!(!reads.is_empty());
        for (args, seen) in &reads {
            assert_eq!(*seen, Some(deadline), "read {args} lost the deadline");
        }
        assert_eq!(
            egress_marked.len(),
            1,
            "one marked egress query, no renewal"
        );
        assert!(
            spawned.iter().any(|op| op == "-4 -j route get 192.0.2.20"),
            "the unmarked admission check ran once"
        );
    }

    #[test]
    fn marked_route_proof_rejects_an_insufficient_local_or_broadcast_line() {
        let address = Ipv4Addr::new(10, 20, 8, 7);
        use super::marked_route_proof::candidate_for;

        // Eligible local shapes remain the candidate.
        let eligible = json!({"dst":"10.20.8.7","dev":"ens3-fixture","table":"local","type":"local","protocol":"kernel","scope":"host"});
        let rows: Vec<Route> = vec![serde_json::from_value::<Route>(eligible).unwrap()];
        let (row, kind) =
            candidate_for(&rows, address).expect("an eligible local line is a candidate");
        assert_eq!(row.dst, "10.20.8.7");
        assert_eq!(kind, super::marked_route_proof::CandidateKind::LocalHost);

        // Empty device, wrong kernel scope, a non-host prefix for a local
        // route and a forwarding form are all ineligible.
        let ineligible = [
            json!({"dst":"10.20.8.7","dev":"","table":"local","type":"local","protocol":"kernel","scope":"host"}),
            json!({"dst":"10.20.8.7","dev":"ens3-fixture","table":"local","type":"local","protocol":"kernel","scope":"link"}),
            json!({"dst":"10.20.8.0/24","dev":"ens3-fixture","table":"local","type":"local","protocol":"kernel","scope":"host"}),
            json!({"dst":"10.20.8.7","dev":"ens3-fixture","table":"local","type":"local","protocol":"kernel","scope":"host","gateway":"192.0.2.1"}),
            json!({"dst":"10.20.8.7","dev":"ens3-fixture","table":"local","type":"local","protocol":"other","scope":"host"}),
        ];
        for row in ineligible {
            let rows: Vec<Route> = vec![serde_json::from_value::<Route>(row.clone()).unwrap()];
            assert!(
                candidate_for(&rows, address).is_none(),
                "an insufficient local line is not a candidate: {row}"
            );
        }

        // A broadcast row of the expected kernel form stays a candidate; an
        // empty device, a wrong scope, a forwarding form, or a missing
        // kernel protocol is not eligible.
        let broadcast = json!({"dst":"10.20.8.255","dev":"ens3-fixture","table":"local","type":"broadcast","protocol":"kernel","scope":"link"});
        let rows: Vec<Route> = vec![serde_json::from_value::<Route>(broadcast).unwrap()];
        let (row, kind) = candidate_for(&rows, Ipv4Addr::new(10, 20, 8, 255))
            .expect("an eligible broadcast line is a candidate");
        assert_eq!(row.dst, "10.20.8.255");
        assert_eq!(kind, super::marked_route_proof::CandidateKind::Broadcast);

        let ineligible = [
            json!({"dst":"10.20.8.255","dev":"","table":"local","type":"broadcast","protocol":"kernel","scope":"link"}),
            json!({"dst":"10.20.8.255","dev":"ens3-fixture","table":"local","type":"broadcast","protocol":"kernel","scope":"host"}),
            json!({"dst":"10.20.8.255","dev":"ens3-fixture","table":"local","type":"broadcast","protocol":"kernel","scope":"link","gateway":"192.0.2.1"}),
            json!({"dst":"10.20.8.255","dev":"ens3-fixture","table":"local","type":"broadcast","protocol":"boot","scope":"link"}),
        ];
        for row in ineligible {
            let rows: Vec<Route> = vec![serde_json::from_value::<Route>(row.clone()).unwrap()];
            assert!(
                candidate_for(&rows, Ipv4Addr::new(10, 20, 8, 255)).is_none(),
                "an insufficient broadcast line is not a candidate: {row}"
            );
        }
    }

    #[test]
    fn marked_proof_refuses_an_ineligible_local_candidate_in_the_round() {
        let mut kernel = proof_kernel();
        kernel.dump = vec![json!({
            "dst":"10.20.8.7","dev":"","table":"local","type":"local",
            "protocol":"kernel","scope":"host"
        })];
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("an ineligible local candidate must refuse the round"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route proof: no candidate covers the witness"
        );
    }

    #[test]
    fn marked_proof_accepts_a_fibmatch_response_with_an_unexpected_table_field() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel
            .dump
            .push(local_host_row("10.20.8.7", "ens3-fixture"));
        // The raw response reports the table the route took — the row the
        // kernel listed is in the local table; the fibmatch response is
        // not allowed to deduce the table.
        kernel.raw.insert(
            "10.20.8.7".into(),
            json!([{
                "dst": "10.20.8.7", "dev": "ens3-fixture", "type": "local",
                "protocol": "kernel", "scope": "host", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let deadline = Instant::now() + Duration::from_secs(60);
        fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, Some(deadline), None)
            .unwrap();
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_on_a_different_device() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "eth-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "link", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup on another device must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup selected a different device"
        );
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_with_an_inconsistent_type() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "broadcast",
                "protocol": "kernel", "scope": "link", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup of another type must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup has inconsistent type"
        );
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_with_an_inconsistent_protocol() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "boot", "scope": "link", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup of another protocol must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup has inconsistent protocol"
        );
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_with_an_inconsistent_scope() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "host", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup in another scope must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup has inconsistent scope"
        );
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_with_a_different_prefix() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/25", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "link", "table": "main", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup of another prefix must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup has a different prefix"
        );
    }

    #[test]
    fn marked_proof_refuses_a_raw_lookup_carrying_a_forwarding_form() {
        let mut kernel = proof_kernel();
        kernel
            .dump
            .push(connected_row("10.20.8.0/24", "ens3-fixture"));
        kernel.raw.insert(
            "10.20.8.0".into(),
            json!([{
                "dst": "10.20.8.0/24", "dev": "ens3-fixture", "type": "unicast",
                "protocol": "kernel", "scope": "link", "table": "main",
                "gateway": "10.20.8.1", "flags": []
            }]),
        );
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a raw lookup with a gateway must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "marked route lookup carries a forwarding form"
        );
    }

    #[test]
    fn expect_raw_refuses_a_local_route_of_another_address() {
        use super::marked_route_proof::{RawLookup, expect_raw};

        // The round cannot reach this divergence through revalidate_scope:
        // a local-host candidate is a /32 row covering the witness, and the
        // prefix guard already ties the response to the row, so a fibmatch
        // answer of "local" type always carries the very witness address.
        // The guard is the defense behind that selection, so it is held at
        // its own boundary, with the accepted pairing as control.
        let row: Route =
            serde_json::from_value(local_host_row("10.20.8.7", "ens3-fixture")).unwrap();
        let selected: RawLookup = serde_json::from_value(json!({
            "dst": "10.20.8.7", "dev": "ens3-fixture", "type": "local",
            "protocol": "kernel", "scope": "host", "table": "local", "flags": []
        }))
        .unwrap();
        expect_raw(&selected, &row, Ipv4Addr::new(10, 20, 8, 7))
            .expect("the local route of the very witness must be accepted");
        let error = expect_raw(&selected, &row, Ipv4Addr::new(10, 20, 8, 8))
            .expect_err("a local route of another address must refuse");
        assert_eq!(
            error.to_string(),
            "marked local route has a different address"
        );
    }

    #[test]
    fn marked_proof_refuses_a_multipath_or_non_unicast_marked_egress_answer() {
        let cases = [
            (
                json!([{"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2","nhid":3}]),
                "marked egress carries a forwarding form",
            ),
            (
                json!([{"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2","nexthops":[{"nexthop":"192.0.2.1"}]}]),
                "marked egress carries a forwarding form",
            ),
            (
                json!([{"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2","via":"192.0.2.1"}]),
                "marked egress carries a forwarding form",
            ),
            (
                json!([{"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2","encap":{"typ":"vxlan"}}]),
                "marked egress carries a forwarding form",
            ),
            (
                json!([{"dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}]),
                "marked egress is not a unicast path",
            ),
            (
                json!([{"type":"not-unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.2"}]),
                "marked egress is not a unicast path",
            ),
        ];
        for (case, (shape, message)) in cases.into_iter().enumerate() {
            let mut kernel = proof_kernel();
            kernel.egress_marked = shape;
            let fixture = ProofFixture::new(kernel);
            let result =
                fixture
                    .network
                    .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
            let error = match result {
                Ok(_) => panic!("a multipath or non-unicast marked egress must refuse"),
                Err(error) => error,
            };
            assert_eq!(error.to_string(), message, "egress fixture case {case}");
        }
    }

    #[test]
    fn marked_proof_refuses_a_non_ipv4_marked_egress_source() {
        let mut kernel = proof_kernel();
        kernel.egress_marked = json!([
            {"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"fe80::1"}
        ]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("an IPv6 marked egress source must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "marked egress source is not IPv4");
    }

    #[test]
    fn marked_proof_refuses_a_marked_egress_without_the_receipt_source() {
        let mut kernel = proof_kernel();
        kernel.egress_marked = json!([
            {"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.1","prefsrc":"192.0.2.99"}
        ]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a marked egress of another source must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "marked egress lost the receipt source");
    }

    #[test]
    fn marked_proof_refuses_a_non_ipv4_marked_egress_gateway() {
        let mut kernel = proof_kernel();
        kernel.egress_marked = json!([
            {"type":"unicast","dev":"eth-fixture","gateway":"fe80::2","prefsrc":"192.0.2.2"}
        ]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("an IPv6 marked egress gateway must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "marked egress gateway is not IPv4");
    }

    #[test]
    fn marked_proof_refuses_a_marked_egress_without_the_receipt_gateway() {
        let mut kernel = proof_kernel();
        kernel.egress_marked = json!([
            {"type":"unicast","dev":"eth-fixture","gateway":"192.0.2.99","prefsrc":"192.0.2.2"}
        ]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a marked egress through another gateway must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "marked egress lost the receipt gateway");
    }

    #[test]
    fn marked_proof_refuses_an_nhid_on_the_tunnel_path() {
        let mut kernel = proof_kernel();
        kernel.tunnel_marked = json!([{"type":"unicast","dev":"vpnti1","nhid":3}]);
        let fixture = ProofFixture::new(kernel);
        let result = fixture
            .network
            .revalidate_scope(&fixture.receipt, VIP, APPROVED, None, None);
        let error = match result {
            Ok(_) => panic!("a tunnel path with nhid must refuse"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "tunnel route lookup carries a forwarding form"
        );
    }

    #[test]
    fn marked_route_proof_normalizes_main_local_aliases_identically() {
        use super::marked_route_proof::{CandidateKind, candidate_for, protected_others};

        let interface = "vpnti1";
        let routes = [parse_cidr("10.20.0.0/16").unwrap()];
        let route_path: &[CidrV4] = &routes;

        // Named "main" and numeric "254" are the same decision: a foreign
        // main-table row that shadows the approved route and is not a
        // connected network refuses identically.
        let named_rows = vec![
            serde_json::from_value::<Route>(json!({
                "table":"main","dst":"10.20.8.0/24","dev":"ens3-fixture",
                "type":"unicast","protocol":"static","scope":"link"
            }))
            .unwrap(),
        ];
        let numeric_rows = vec![
            serde_json::from_value::<Route>(json!({
                "table":"254","dst":"10.20.8.0/24","dev":"ens3-fixture",
                "type":"unicast","protocol":"static","scope":"link"
            }))
            .unwrap(),
        ];
        let error_main = match protected_others(&named_rows, route_path, interface) {
            Err(error) => error,
            Ok(_) => panic!("named main must refuse the non-connected shadow"),
        };
        let error_numeric = match protected_others(&numeric_rows, route_path, interface) {
            Err(error) => error,
            Ok(_) => panic!("numeric 254 must refuse the non-connected shadow"),
        };
        assert_eq!(error_main.to_string(), error_numeric.to_string());

        // A connected pair (named/numeric) passes the same shadow check.
        let connected_named = vec![
            serde_json::from_value::<Route>(json!({
                "table":"main","dst":"10.20.8.0/24","dev":"ens3-fixture",
                "type":"unicast","protocol":"kernel","scope":"link"
            }))
            .unwrap(),
        ];
        let connected_numeric = vec![
            serde_json::from_value::<Route>(json!({
                "table":"254","dst":"10.20.8.0/24","dev":"ens3-fixture",
                "type":"unicast","protocol":"kernel","scope":"link"
            }))
            .unwrap(),
        ];
        assert!(
            protected_others(&connected_named, route_path, interface).is_ok(),
            "named main connected row must pass"
        );
        assert!(
            protected_others(&connected_numeric, route_path, interface).is_ok(),
            "numeric 254 connected row must pass"
        );

        // Named "local" and numeric "255" land in the same `others` list
        // and never in `attached`.
        let local_named = vec![
            serde_json::from_value::<Route>(json!({
                "table":"local","dst":"10.20.8.7","dev":"ens3-fixture",
                "type":"local","protocol":"kernel","scope":"host"
            }))
            .unwrap(),
        ];
        let local_numeric = vec![
            serde_json::from_value::<Route>(json!({
                "table":"255","dst":"10.20.8.7","dev":"ens3-fixture",
                "type":"local","protocol":"kernel","scope":"host"
            }))
            .unwrap(),
        ];
        let (others_local, attached_local) =
            protected_others(&local_named, route_path, interface).unwrap();
        let (others_numeric, attached_numeric) =
            protected_others(&local_numeric, route_path, interface).unwrap();
        assert_eq!(others_local, others_numeric);
        assert_eq!(attached_local, attached_numeric);
        assert_eq!(
            others_local,
            vec![(u32::from(Ipv4Addr::new(10, 20, 8, 7)), 32)]
        );
        assert!(attached_local.is_empty());

        // The two default forms are the projection border: neither enters
        // the protected domain.
        for shape in [
            json!({"table":"default","dst":"default","dev":"ens3-fixture","type":"unicast","protocol":"kernel","scope":"none"}),
            json!({"table":"253","dst":"0.0.0.0/0","dev":"ens3-fixture","type":"unicast","protocol":"kernel","scope":"none"}),
        ] {
            let rows: Vec<Route> = vec![serde_json::from_value::<Route>(shape).unwrap()];
            let (others, attached) = protected_others(&rows, route_path, interface).unwrap();
            assert!(others.is_empty(), "a default-form row is never protected");
            assert!(attached.is_empty(), "a default-form row is never attached");
        }

        // Table 253 gains no exception: it is neither a foreign main route
        // nor a local route, and it is no exceptions candidate.
        let rows_253 = vec![
            serde_json::from_value::<Route>(json!({
                "table":"253","dst":"10.20.8.7","dev":"ens3-fixture",
                "type":"local","protocol":"kernel","scope":"host"
            }))
            .unwrap(),
        ];
        let (others_253, attached_253) =
            protected_others(&rows_253, route_path, interface).unwrap();
        assert!(others_253.is_empty());
        assert!(attached_253.is_empty());
        let (row, kind) = candidate_for(&rows_253, Ipv4Addr::new(10, 20, 8, 7))
            .expect("a 253 candidate must be selected");
        assert_eq!(kind, CandidateKind::Other);
        assert_eq!(row.dst, "10.20.8.7");
    }
}

#[cfg(test)]
mod evidence_gate_tests {
    //! Pure controls for the XFRM delete gate: the pre-effect evidence
    //! narrows the gate, the compatible path deletes nothing, and the
    //! durable receipt governs alone once it carries effect signals.
    use super::*;

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

    fn fixture(routes: Vec<CidrV4>) -> Receipt {
        let namespace = Namespace::current().unwrap();
        Receipt {
            generation: GENERATION.into(),
            boot: namespace.boot.clone(),
            netns: namespace.id,
            reqid: 1,
            if_id: 1,
            remote: REMOTE,
            egress: Egress {
                dev: "eth-fixture".into(),
                prefsrc: LOCAL,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
                ifindex: 2,
            },
            routes,
            vip: None,
            creating: false,
            ifindex: None,
            routes_intended: 0,
            address_intended: false,
            confirmed: false,
            complete: false,
        }
    }

    /// The pre-effect plan is wider than the selection the instance accepted:
    /// the receipt keeps 10.20.0.0/15, the witness narrows to 10.20.0.0/24.
    const PLAN_ROUTE: &str = "10.20.0.0/15";
    const ACCEPTED_ROUTE: &str = "10.20.0.0/24";

    /// A synthetic XFRM policy dump: one policy for the accepted selector,
    /// one for the wider route the receipt keeps apart from it, and one
    /// independent policy bound to another generation's if_id.
    const DUMP: &str = "src 10.99.0.2/32 dst 10.20.0.0/24\n\tdir out priority 1 index 11\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\nsrc 10.99.0.2/32 dst 10.20.0.0/15\n\tdir out priority 1 index 15\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\nsrc 10.99.0.2/32 dst 10.20.0.0/24\n\tdir out priority 1 index 99\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x2\n";

    #[test]
    fn evidence_narrows_the_gate_and_the_receipt_governs_alone() {
        let plan = vec![parse_cidr(PLAN_ROUTE).unwrap()];
        let accepted = vec![parse_cidr(ACCEPTED_ROUTE).unwrap()];
        let wide = fixture(plan);
        let accepted_receipt = fixture(accepted);
        let evidence = witness::build(&accepted_receipt, VIP).unwrap();
        assert_eq!(evidence.vip(), VIP);
        assert_eq!(
            evidence.selectors(),
            accepted_receipt.routes.as_slice(),
            "the evidence carries exactly the accepted selection"
        );

        // Pre-effect receipt without VIP plus evidence: only the accepted
        // selector is authorized. If the evidence were ignored, the wider
        // plan route would be the gate and the accepted-selector policy
        // would be preserved.
        let keys = xfrm_policy_keys(DUMP, &wide, Some(&evidence)).unwrap();
        assert_eq!(keys.len(), 1, "the evidence narrows the gate");
        assert_eq!(keys[0].index, 11);
        assert_eq!(keys[0].direction, "out");
        assert_eq!(keys[0].if_id, 1);

        // The same fixture without usable proof: the compatible path deletes
        // nothing, so the wider route cannot widen the gate by itself.
        assert!(xfrm_policy_keys(DUMP, &wide, None).unwrap().is_empty());

        // The durable receipt governs alone whenever it carries effect
        // signals: the evidence is never consulted, so the wider route is
        // authorized and the narrow accepted-selector policy is preserved.
        let mut durable = fixture(vec![parse_cidr(PLAN_ROUTE).unwrap()]);
        durable.vip = Some(VIP);
        durable.creating = true;
        let keys = xfrm_policy_keys(DUMP, &durable, Some(&evidence)).unwrap();
        assert_eq!(keys.len(), 1, "the receipt governs alone");
        assert_eq!(keys[0].index, 15);
        assert_eq!(keys[0].direction, "out");
        assert_eq!(keys[0].if_id, 1);
    }
}

#[cfg(test)]
#[path = "network/witness_tests.rs"]
mod witness_tests;
