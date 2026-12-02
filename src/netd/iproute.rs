//! Fixed-path iproute2/resolved backend. Each command has a separate deadline.
use super::protocol::{Config, TunName};
use crate::netlease::{LeaseClaim, LeaseKind, RouteRange};
use serde::Deserialize;
use std::{
    error::Error,
    fmt,
    io::{self, Read},
    net::Ipv4Addr,
    num::NonZeroU32,
    os::fd::AsRawFd,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub trait Backend: Send + Sync {
    fn create_tun(&self, name: &TunName, owner: u32) -> io::Result<()>;
    fn configure(&self, config: &Config) -> io::Result<()>;
    fn delete_tun(&self, name: &TunName) -> io::Result<()>;
    fn existing(&self) -> io::Result<Vec<Existing>>;
    /// Bounded read-only kernel route lookup proving the egress for one
    /// destination. `Ok(None)` means the kernel proved nothing usable (no
    /// route); a real command failure surfaces so the caller can keep it
    /// apart from an absent proof. The default proves nothing, so a backend
    /// that never opted in can only ever keep the singleton path.
    fn transport_egress(&self, _destination: Ipv4Addr) -> io::Result<Option<Egress>> {
        Ok(None)
    }
    /// Prove the narrower destinations already installed by this tunneld
    /// generation before granting them precedence over a new OpenVPN route.
    fn proves_partner_routes(
        &self,
        _partner: &LeaseClaim,
        _routes: &[RouteRange],
    ) -> io::Result<bool> {
        Ok(false)
    }
    fn retry_wait(&self) -> Duration {
        Duration::from_secs(5)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Existing {
    pub name: TunName,
    pub owned: bool,
    pub ifindex: NonZeroU32,
    pub is_tun: bool,
}

/// The egress a read-only kernel route lookup proved for a destination:
/// the egress interface name, the IPv4 next hop when the route names one,
/// and the IPv4 preferred source the kernel will use. Metadata for an
/// admission decision; never an authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    pub dev: String,
    pub via: Option<Ipv4Addr>,
    pub src: Option<Ipv4Addr>,
}

#[derive(Debug)]
pub(super) struct PartialCreate {
    pub(super) ifindex: NonZeroU32,
    pub(super) alias: io::Error,
    pub(super) rollback: io::Error,
}
impl fmt::Display for PartialCreate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ip: tun alias and rollback failed ({}, {})",
            self.alias.kind(),
            self.rollback.kind()
        )
    }
}
impl Error for PartialCreate {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.alias)
    }
}

pub struct IpRoute {
    ip: PathBuf,
    resolvectl: PathBuf,
    deadline: Duration,
}
impl IpRoute {
    pub fn system() -> Self {
        Self::with_paths(
            "/usr/bin/ip".into(),
            "/usr/bin/resolvectl".into(),
            Duration::from_secs(5),
        )
    }
    #[doc(hidden)]
    pub fn with_paths(ip: PathBuf, resolvectl: PathBuf, deadline: Duration) -> Self {
        Self {
            ip,
            resolvectl,
            deadline,
        }
    }
    fn run(&self, dns: bool, args: &[String]) -> io::Result<Vec<u8>> {
        let (path, label) = if dns {
            (&self.resolvectl, "resolvectl")
        } else {
            (&self.ip, "ip")
        };
        let mut child = Command::new(path)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| command_error(label, e.kind(), "spawn failed"))?;
        let result = (|| {
            let mut stdout = child.stdout.take().expect("piped stdout");
            let mut stderr = child.stderr.take().expect("piped stderr");
            nonblocking(&stdout)?;
            nonblocking(&stderr)?;
            let start = Instant::now();
            let mut output = Vec::new();
            let mut overflow = false;
            loop {
                drain(&mut stdout, Some(&mut output), &mut overflow)?;
                drain(&mut stderr, None, &mut overflow)?;
                if let Some(status) = child.try_wait()? {
                    // The direct child is gone; consume the remaining pipe data without
                    // waiting for EOF (a descendant could retain an inherited descriptor).
                    drain(&mut stdout, Some(&mut output), &mut overflow)?;
                    drain(&mut stderr, None, &mut overflow)?;
                    if !status.success() {
                        return Err(command_error(
                            label,
                            io::ErrorKind::Other,
                            &format!("status {status}"),
                        ));
                    }
                    if overflow {
                        return Err(command_error(
                            label,
                            io::ErrorKind::InvalidData,
                            "output limit",
                        ));
                    }
                    return Ok(output);
                }
                if start.elapsed() >= self.deadline {
                    return Err(command_error(
                        label,
                        io::ErrorKind::TimedOut,
                        "deadline exceeded",
                    ));
                }
                thread::sleep(
                    Duration::from_millis(5).min(self.deadline.saturating_sub(start.elapsed())),
                );
            }
        })();
        // Always reap the process, including read/try_wait errors and deadline expiry.
        if result.is_err() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        result.map_err(|e| {
            if e.get_ref()
                .is_some_and(|inner| inner.is::<CommandFailure>())
            {
                e
            } else {
                io::Error::new(
                    e.kind(),
                    CommandFailure {
                        label,
                        detail: e.to_string(),
                        source: Some(e),
                    },
                )
            }
        })
    }
}
#[derive(Debug)]
struct CommandFailure {
    label: &'static str,
    detail: String,
    source: Option<io::Error>,
}
impl fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Retain the cause; bound only the presentation, at a UTF-8 boundary.
        let message = format!("{}: {}", self.label, self.detail);
        let mut end = message.len().min(256);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        f.write_str(&message[..end])
    }
}
impl Error for CommandFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_ref().map(|e| e as &(dyn Error + 'static))
    }
}
fn command_error(label: &'static str, kind: io::ErrorKind, detail: &str) -> io::Error {
    // No client arguments or stderr are included in a diagnostic.
    io::Error::new(
        kind,
        CommandFailure {
            label,
            detail: detail.to_owned(),
            source: None,
        },
    )
}
fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: fcntl operates on a live, owned pipe descriptor without retaining it.
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same live descriptor; preserve flags while adding nonblocking reads.
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn drain(
    pipe: &mut impl Read,
    mut output: Option<&mut Vec<u8>>,
    overflow: &mut bool,
) -> io::Result<()> {
    // Bound each drain so a continuously writing command cannot defeat its deadline.
    let mut buffer = [0; 8192];
    for _ in 0..128 {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(bytes) = output.as_deref_mut() {
                    if bytes.len() + n > 1_048_576 {
                        *overflow = true;
                    } else {
                        bytes.extend_from_slice(&buffer[..n]);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}
fn create_args(name: &TunName, owner: u32) -> Vec<String> {
    strings(&[
        "tuntap",
        "add",
        "dev",
        name.as_str(),
        "mode",
        "tun",
        "user",
        &owner.to_string(),
    ])
}
fn delete_args(name: &TunName) -> Vec<String> {
    strings(&["link", "del", "dev", name.as_str()])
}
fn existing_args() -> Vec<String> {
    strings(&["-j", "-d", "link", "show"])
}
fn alias_args(name: &TunName) -> Vec<String> {
    strings(&["link", "set", "dev", name.as_str(), "alias", "vpnt-helper"])
}
fn exact_route_args(prefix: &str) -> Vec<String> {
    strings(&["-j", "route", "show", "exact", prefix, "table", "main"])
}
fn route_get_args(destination: Ipv4Addr) -> Vec<String> {
    strings(&["-j", "-4", "route", "get", &destination.to_string()])
}
/// A failing `ip` run carries its exit status in the bounded diagnostic. A
/// route lookup with no matching route fails this way (for example
/// `Network is unreachable`); it proves absence, not a broken backend.
fn is_no_route(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<CommandFailure>())
        .is_some_and(|failure| failure.detail.starts_with("status "))
}
fn parse_route_get(bytes: &[u8]) -> io::Result<Option<Egress>> {
    #[derive(Deserialize)]
    struct RouteGet {
        dev: Option<String>,
        // iproute2 spelled the next hop `via` in older releases and
        // `gateway` in current JSON; accept both, trust neither alone.
        via: Option<String>,
        gateway: Option<String>,
        prefsrc: Option<String>,
    }
    let routes: Vec<RouteGet> = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ip: invalid route JSON"))?;
    // More than one answer (for example multipath) is an ambiguous
    // observation: it can never authorize sharing.
    let Ok(route) = <[RouteGet; 1]>::try_from(routes) else {
        return Ok(None);
    };
    let route = route.into_iter().next().expect("one entry");
    let Some(dev) = route.dev.filter(|dev| !dev.is_empty()) else {
        return Ok(None);
    };
    let parse = |text: &str, what: &str| {
        text.parse::<Ipv4Addr>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("ip: invalid {what}")))
    };
    let via = route
        .via
        .as_deref()
        .or(route.gateway.as_deref())
        .map(|via| parse(via, "route gateway"))
        .transpose()?;
    let src = route
        .prefsrc
        .as_deref()
        .map(|src| parse(src, "route source"))
        .transpose()?;
    Ok(Some(Egress { dev, via, src }))
}
struct NetworkCommand {
    dns: bool,
    args: Vec<String>,
    exact_route: Option<String>,
}
impl NetworkCommand {
    fn ip(args: &[&str]) -> Self {
        Self {
            dns: false,
            args: strings(args),
            exact_route: None,
        }
    }
    fn dns(args: Vec<String>) -> Self {
        Self {
            dns: true,
            args,
            exact_route: None,
        }
    }
}
fn configure_commands(config: &Config) -> Vec<NetworkCommand> {
    let name = config.name.as_str();
    let mut commands = vec![
        NetworkCommand::ip(&["addr", "flush", "dev", name]),
        NetworkCommand::ip(&["route", "flush", "dev", name]),
        NetworkCommand::ip(&[
            "link",
            "set",
            "dev",
            name,
            "mtu",
            &config.mtu.to_string(),
            "up",
        ]),
        NetworkCommand::ip(&[
            "addr",
            "add",
            &format!("{}/{}", config.address, config.prefix),
            "dev",
            name,
        ]),
    ];
    for route in &config.routes {
        let prefix = format!("{}/{}", route.network, route.prefix);
        let mut command = NetworkCommand::ip(&["route", "add", &prefix, "dev", name]);
        command.exact_route = Some(prefix);
        commands.push(command);
    }
    // Revert first so that nothing from the previous configure survives: a
    // replacement without domains must not keep the old routing domains.
    commands.push(NetworkCommand::dns(strings(&["revert", name])));
    if !config.dns.servers.is_empty() {
        let mut args = strings(&["dns", name]);
        args.extend(config.dns.servers.iter().map(ToString::to_string));
        commands.push(NetworkCommand::dns(args));
        if !config.dns.domains.is_empty() {
            let mut args = strings(&["domain", name]);
            args.extend(config.dns.domains.iter().map(|d| format!("~{d}")));
            commands.push(NetworkCommand::dns(args));
        }
        commands.push(NetworkCommand::dns(strings(&[
            "default-route",
            name,
            if config.dns.domains.is_empty() {
                "true"
            } else {
                "false"
            },
        ])));
    }
    commands
}
fn parse_existing(bytes: &[u8]) -> io::Result<Vec<Existing>> {
    #[derive(Deserialize)]
    struct Link {
        ifname: String,
        ifindex: NonZeroU32,
        ifalias: Option<String>,
        linkinfo: Option<LinkInfo>,
    }
    #[derive(Deserialize)]
    struct LinkInfo {
        info_kind: Option<String>,
    }
    let links: Vec<Link> = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ip: invalid link JSON"))?;
    Ok(links
        .into_iter()
        .filter_map(|link| {
            let name = TunName::parse(&link.ifname).ok()?;
            let is_tun = link.linkinfo.and_then(|info| info.info_kind).as_deref() == Some("tun");
            let owned = is_tun && link.ifalias.as_deref() == Some("vpnt-helper");
            Some(Existing {
                name,
                owned,
                ifindex: link.ifindex,
                is_tun,
            })
        })
        .collect())
}

#[derive(Deserialize)]
struct PartnerLink {
    ifname: String,
    ifindex: NonZeroU32,
    ifalias: Option<String>,
    flags: Vec<String>,
    link_type: Option<String>,
    linkinfo: Option<PartnerLinkInfo>,
}

#[derive(Deserialize)]
struct PartnerLinkInfo {
    info_kind: Option<String>,
}

#[derive(Deserialize)]
struct PartnerRoute {
    dst: String,
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    protocol: Option<String>,
    scope: Option<String>,
    table: Option<String>,
    prefsrc: Option<Ipv4Addr>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(flatten)]
    other: std::collections::BTreeMap<String, serde_json::Value>,
}

fn partner_routes_match(
    links: &[PartnerLink],
    routes: &[PartnerRoute],
    partner: &LeaseClaim,
    expected: &[RouteRange],
) -> bool {
    if partner.name.len() != 32
        || !partner
            .name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let marker = format!("vpnt:{}", partner.name);
    let mut matching = links
        .iter()
        .filter(|link| link.ifalias.as_deref() == Some(marker.as_str()));
    let Some(link) = matching.next() else {
        return false;
    };
    if matching.next().is_some()
        || links
            .iter()
            .filter(|item| item.ifindex == link.ifindex || item.ifname == link.ifname)
            .count()
            != 1
        || !link.flags.iter().any(|flag| flag == "UP")
    {
        return false;
    }
    let family = match partner.kind {
        LeaseKind::Ipsec
            if link
                .linkinfo
                .as_ref()
                .and_then(|info| info.info_kind.as_deref())
                == Some("xfrm") =>
        {
            "vpnti"
        }
        LeaseKind::Fortinet if link.link_type.as_deref() == Some("ppp") => "vpntp",
        _ => return false,
    };
    if !link.ifname.strip_prefix(family).is_some_and(|ordinal| {
        ordinal
            .parse::<u16>()
            .is_ok_and(|value| value != 0 && value.to_string() == ordinal)
    }) {
        return false;
    }
    expected.iter().all(|range| {
        let cidr = format!("{}/{}", range.network(), range.prefix());
        let address = range.network().to_string();
        let same_destination = |route: &PartnerRoute| {
            route.dst == cidr || range.prefix() == 32 && route.dst == address
        };
        let mut matching = routes.iter().filter(|route| {
            route.dev.as_deref() == Some(link.ifname.as_str()) && same_destination(route)
        });
        let Some(route) = matching.next() else {
            return false;
        };
        matching.next().is_none()
            && route.flags.is_empty()
            && route.other.is_empty()
            && match (
                route.table.as_deref(),
                route.kind.as_deref(),
                route.protocol.as_deref(),
                route.scope.as_deref(),
            ) {
                (Some("main"), Some("unicast"), Some("boot"), Some("link")) => {
                    route.prefsrc.is_none()
                        && !routes.iter().any(|row| {
                            row.table.as_deref() == Some("main")
                                && row.dev != route.dev
                                && same_destination(row)
                        })
                }
                (Some("local"), Some("local"), Some("kernel"), Some("host")) => {
                    range.prefix() == 32 && route.prefsrc == Some(range.network())
                }
                _ => false,
            }
    })
}

impl Backend for IpRoute {
    fn create_tun(&self, name: &TunName, owner: u32) -> io::Result<()> {
        self.run(false, &create_args(name, owner))?;
        let ifindex = match self.created_ifindex(name) {
            Ok(ifindex) => ifindex,
            Err(error) => {
                // No identity was established. Compensate the successful create,
                // but never grant an unmarked link retry authority without a proof.
                // Accepted limit: if this rollback fails too (three consecutive ip
                // failures), the unconfigured tun stays as a foreign, reserved name
                // until it is removed by hand or the machine restarts. It carries no
                // address, route or DNS, so the network is unaffected.
                if self.run(false, &delete_args(name)).is_err() {
                    return Err(command_error(
                        "ip",
                        error.kind(),
                        "tun identity lookup and rollback failed",
                    ));
                }
                return Err(error);
            }
        };
        if let Err(alias) = self.run(false, &alias_args(name)) {
            return match self.run(false, &delete_args(name)) {
                Ok(_) => Err(alias),
                Err(rollback) => Err(io::Error::other(PartialCreate {
                    ifindex,
                    alias,
                    rollback,
                })),
            };
        }
        Ok(())
    }
    fn configure(&self, config: &Config) -> io::Result<()> {
        config.validate().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid network configuration")
        })?;
        for command in configure_commands(config) {
            if let Some(prefix) = &command.exact_route {
                if self.route_exists_on(prefix, &config.name)? {
                    continue;
                }
                if let Err(add_error) = self.run(false, &command.args) {
                    // The kernel's add is exclusive. Requery to classify a concurrent addition.
                    match self.route_exists_on(prefix, &config.name) {
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                            return Err(error);
                        }
                        Ok(true) => continue,
                        _ => return Err(add_error),
                    }
                }
            } else {
                self.run(command.dns, &command.args)?;
            }
        }
        Ok(())
    }
    fn delete_tun(&self, name: &TunName) -> io::Result<()> {
        let _ = self.run(true, &strings(&["revert", name.as_str()]));
        self.run(false, &delete_args(name)).map(|_| ())
    }
    fn existing(&self) -> io::Result<Vec<Existing>> {
        parse_existing(&self.run(false, &existing_args())?)
    }
    fn transport_egress(&self, destination: Ipv4Addr) -> io::Result<Option<Egress>> {
        match self.run(false, &route_get_args(destination)) {
            Ok(output) => parse_route_get(&output),
            Err(error) if is_no_route(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn proves_partner_routes(
        &self,
        partner: &LeaseClaim,
        expected: &[RouteRange],
    ) -> io::Result<bool> {
        let links = self.run(false, &strings(&["-j", "-d", "link", "show"]))?;
        let routes = self.run(
            false,
            &strings(&["-4", "-j", "-d", "route", "show", "table", "all"]),
        )?;
        let links = serde_json::from_slice::<Vec<PartnerLink>>(&links)?;
        let routes = serde_json::from_slice::<Vec<PartnerRoute>>(&routes)?;
        Ok(partner_routes_match(&links, &routes, partner, expected))
    }
    fn retry_wait(&self) -> Duration {
        self.deadline
    }
}
impl IpRoute {
    fn created_ifindex(&self, name: &TunName) -> io::Result<NonZeroU32> {
        let bytes = self.run(
            false,
            &strings(&["-j", "-d", "link", "show", "dev", name.as_str()]),
        )?;
        let entries = parse_existing(&bytes)?;
        match entries.as_slice() {
            [entry] if &entry.name == name && entry.is_tun => Ok(entry.ifindex),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ip: unexpected created link",
            )),
        }
    }
    fn route_exists_on(&self, prefix: &str, name: &TunName) -> io::Result<bool> {
        #[derive(Deserialize)]
        struct RouteDevice {
            dev: Option<String>,
        }
        let routes: Vec<RouteDevice> =
            serde_json::from_slice(&self.run(false, &exact_route_args(prefix))?).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ip: invalid route JSON")
            })?;
        if routes
            .iter()
            .any(|route| route.dev.as_deref() != Some(name.as_str()))
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "route conflict",
            ));
        }
        Ok(!routes.is_empty())
    }
}
#[cfg(test)]
#[path = "iproute_tests.rs"]
mod tests;
