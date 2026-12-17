//! Validation of the network settings received from OpenVPN.
use std::{collections::BTreeMap, fmt, net::Ipv4Addr};

#[derive(Clone, Eq, PartialEq)]
pub struct NetworkConfig {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mtu: Option<u16>,
    pub routes: Vec<Route>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    pub server: Option<Ipv4Addr>,
    /// Device name from the UP environment; absent on profiles that do not
    /// push one. Identity only: this module never configures the interface.
    pub device: Option<String>,
}
impl fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkError {
    Malformed,
    MissingAddress,
    UnsupportedTopology,
    InvalidAddress,
    InvalidRoute,
    DefaultRoute,
    RouteCoversServer,
    InvalidDns,
    TooLarge,
}
impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed environment",
            Self::MissingAddress => "missing address",
            Self::UnsupportedTopology => "unsupported topology",
            Self::InvalidAddress => "invalid address",
            Self::InvalidRoute => "invalid route",
            Self::DefaultRoute => "default route",
            Self::RouteCoversServer => "route covers server",
            Self::InvalidDns => "invalid DNS",
            Self::TooLarge => "network configuration too large",
        })
    }
}
impl std::error::Error for NetworkError {}
fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && ip.octets()[0] != 0
}
fn mask_prefix(mask: &str) -> Option<u8> {
    let n = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    let p = n.leading_ones() as u8;
    (n == u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0)).then_some(p)
}
fn domain(s: &str) -> Option<String> {
    let s = s.to_ascii_lowercase();
    if s.len() > 253
        || !s.is_ascii()
        || s.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        None
    } else {
        Some(s)
    }
}
/// OpenVPN's `dev` is a short interface name, not a path: the macOS
/// controller uses it as identity for the interface it will own.
fn device(value: &str) -> Result<String, NetworkError> {
    if value.is_empty()
        || value.len() > 15
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(NetworkError::Malformed);
    }
    Ok(value.to_owned())
}
fn index(s: &str) -> Result<Option<usize>, NetworkError> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Ok(None);
    }
    let n = s.parse::<usize>().map_err(|_| NetworkError::TooLarge)?;
    if n > 256 {
        return Err(NetworkError::TooLarge);
    }
    Ok(Some(n))
}
/// The fields of an UP environment that explain its network, for the log:
/// one line per UP block, on the refused and the accepted path alike
/// (`session.rs` records both). The server and tunnel address come first,
/// then the pushed routes paired by index (`route_N=network/netmask`) in
/// numeric order. It reads the block the way `from_env` does (the last
/// duplicate wins, index 0 and non-digit indexes are skipped) and prints a
/// value only when it is an IPv4 address, `invalid` otherwise, so peer text
/// never reaches the journal. Every other key (identity, certificate, user
/// fields) is left out; only the route list is capped, so the server never
/// falls off a long line.
pub fn up_summary(pairs: &[(String, String)]) -> String {
    const KEYS: [&str; 3] = ["trusted_ip", "ifconfig_local", "ifconfig_netmask"];
    const ROUTES: usize = 64;
    let shown = |value: Option<&str>| match value {
        None => "?".to_owned(),
        Some(v) => v
            .parse::<Ipv4Addr>()
            .map_or_else(|_| "invalid".to_owned(), |ip| ip.to_string()),
    };
    let mut vars = BTreeMap::new();
    for (k, v) in pairs {
        vars.insert(k.as_str(), v.as_str());
    }
    let mut parts = Vec::new();
    for key in KEYS {
        if let Some(value) = vars.get(key) {
            parts.push(format!("{key}={}", shown(Some(value))));
        }
    }
    let mut routes = BTreeMap::<usize, (Option<&str>, Option<&str>)>::new();
    let mut out_of_range = false;
    for (&key, &value) in &vars {
        let (n, network) = if let Some(n) = key.strip_prefix("route_network_") {
            (n, true)
        } else if let Some(n) = key.strip_prefix("route_netmask_") {
            (n, false)
        } else {
            continue;
        };
        match index(n) {
            Ok(Some(0)) | Ok(None) => continue,
            Ok(Some(n)) => {
                let entry = routes.entry(n).or_default();
                if network {
                    entry.0 = Some(value);
                } else {
                    entry.1 = Some(value);
                }
            }
            Err(_) => out_of_range = true,
        }
    }
    let total = routes.len();
    for (n, (network, mask)) in routes.into_iter().take(ROUTES) {
        parts.push(format!("route_{n}={}/{}", shown(network), shown(mask)));
    }
    if total > ROUTES {
        parts.push(format!("+{} more routes", total - ROUTES));
    }
    if out_of_range {
        parts.push("route_index_out_of_range".to_owned());
    }
    parts.join(" ")
}

pub fn from_env(pairs: &[(String, String)]) -> Result<NetworkConfig, NetworkError> {
    use NetworkError::*;
    if pairs.len() > 1024 {
        return Err(TooLarge);
    }
    let mut vars = BTreeMap::new();
    for (k, v) in pairs {
        vars.insert(k.as_str(), v.as_str());
    }
    let address = vars
        .get("ifconfig_local")
        .ok_or(MissingAddress)?
        .parse::<Ipv4Addr>()
        .map_err(|_| InvalidAddress)?;
    if !unicast(address) {
        return Err(InvalidAddress);
    }
    let mask = match vars.get("ifconfig_netmask") {
        Some(mask) => *mask,
        None if vars.contains_key("ifconfig_remote") => return Err(UnsupportedTopology),
        None => return Err(InvalidAddress),
    };
    let prefix = mask_prefix(mask).filter(|p| *p > 0).ok_or(InvalidAddress)?;
    let mtu = vars
        .get("tun_mtu")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|v| (576..=9000).contains(v));
    let server = vars
        .get("trusted_ip")
        .and_then(|v| v.parse::<Ipv4Addr>().ok());
    // A missing `dev` is normal and must never reject the UP block; a present
    // but invalid one is as malformed as any other bad field here.
    let device = vars.get("dev").map(|value| device(value)).transpose()?;
    let mut indexed = BTreeMap::<usize, (&str, Option<&str>)>::new();
    for (&key, &value) in &vars {
        if let Some(n) = key
            .strip_prefix("route_network_")
            .or_else(|| key.strip_prefix("route_netmask_"))
        {
            let Some(n) = index(n)? else { continue };
            if n == 0 {
                continue;
            }
            let e = indexed.entry(n).or_insert(("", None));
            if key.starts_with("route_network_") {
                e.0 = value;
            } else {
                e.1 = Some(value);
            }
        }
    }
    let mut routes = Vec::new();
    for (_, (net, mask)) in indexed {
        let ip = net.parse::<Ipv4Addr>().map_err(|_| InvalidRoute)?;
        let p = mask_prefix(mask.ok_or(InvalidRoute)?).ok_or(InvalidRoute)?;
        if p < 8 {
            return Err(DefaultRoute);
        }
        // The same network address rules hold the OpenVPN profile's extra
        // networks; they live in the portable model, not in a platform module.
        if !crate::model::valid_route_network(ip, p) {
            return Err(InvalidRoute);
        }
        let bits = u32::from(ip);
        let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
        if server.is_some_and(|s| u32::from(s) & mask == bits) {
            return Err(RouteCoversServer);
        }
        let route = Route {
            network: ip,
            prefix: p,
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    let mut dns_servers = Vec::new();
    let mut dns_domains = Vec::new();
    let mut foreign = Vec::new();
    for (&key, &value) in &vars {
        if let Some(suffix) = key.strip_prefix("foreign_option_")
            && let Some(n) = index(suffix)?
        {
            foreign.push((n, value));
        }
    }
    foreign.sort_by_key(|entry| entry.0);
    for (_, value) in foreign {
        let mut fields = value.split_whitespace();
        if fields.next() != Some("dhcp-option") {
            continue;
        }
        match fields.next() {
            Some("DNS") => {
                let ip = fields
                    .next()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    .filter(|ip| unicast(*ip))
                    .ok_or(InvalidDns)?;
                if fields.next().is_some() || dns_servers.len() == 4 {
                    return Err(InvalidDns);
                }
                dns_servers.push(ip);
            }
            Some("DOMAIN" | "DOMAIN-SEARCH") => {
                let d = fields.next().and_then(domain).ok_or(InvalidDns)?;
                if fields.next().is_some() || dns_domains.len() == 16 {
                    return Err(InvalidDns);
                }
                dns_domains.push(d);
            }
            _ => {}
        }
    }
    Ok(NetworkConfig {
        address,
        prefix,
        mtu,
        routes,
        dns_servers,
        dns_domains,
        server,
        device,
    })
}
#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
