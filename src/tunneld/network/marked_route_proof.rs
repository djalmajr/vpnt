//! The C2 marked route proof: query shapes, expected responses and the
//! shared execution of a validated plan.
//!
//! This module isolates the pure decisions of the marked route proof — the
//! query form a candidate takes, the expected responses and the
//! coverage/shadow facts — and the single shared runner both consumers
//! (IPsec and Fortinet) compose: the iteration of a validated
//! `route_proof_plan::RouteProofPlan` and the interpretation of its Tunnel
//! and Egress responses. It never queries, changes or interprets the kernel
//! itself: the caller owns the reads, the budget and the deadlines, and hands
//! the runner a readonly callback with the separated arguments. The facts
//! are the same ones the Fortinet consumer relies on.

use super::route_proof_plan::{PlanItem, RouteProofPlan};
use super::{CidrV4, Route, check_shadow, fib_destination, invalid, prefix, route_key};
use std::io;
use std::net::{IpAddr, Ipv4Addr};

/// The query a plan item takes, chosen by the nature of the candidate the
/// dump proves. `Simple` is the plain selection lookup — the zero class and
/// tunnel candidates. `FibMatch` is the raw-route lookup — the connected,
/// local-host and broadcast candidates, where the selection lookup answers
/// with the loopback device for local addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueryForm {
    Simple,
    FibMatch,
}

/// The nature of a candidate proved by the dump line, used to pick the query
/// form. The nature comes from the dump line and the effective form — never
/// from the prefix alone — and a route of the default table never gains the
/// exception by its name or a similar prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CandidateKind {
    Connected,
    LocalHost,
    Broadcast,
    /// A tunnel, default or otherwise unproven route.
    Other,
}

fn forwarded(route: &Route) -> bool {
    route.gateway.is_some()
        || route.nhid.is_some()
        || route.nexthops.is_some()
        || route.via.is_some()
        || route.encap.is_some()
}

/// A kernel-eligible line for the candidate family: the expected type and
/// scope, a kernel protocol, a non-empty device and no forwarding form.
/// Equality of the response with an arbitrary line does not prove this —
/// the row itself must be eligible.
fn eligible_kernel_line(route: &Route, expected_kind: &str, expected_scope: &str) -> bool {
    route.kind.as_deref() == Some(expected_kind)
        && route.protocol.as_deref() == Some("kernel")
        && route.scope.as_deref() == Some(expected_scope)
        && route.dev.as_deref().is_some_and(|dev| !dev.is_empty())
        && !forwarded(route)
}

/// A local-host candidate carries a host prefix — the same property the
/// admitted inventory linkage carries for a local route.
fn host_prefix(route: &Route) -> bool {
    carried_prefix(route).is_some_and(|(_, length)| length == 32)
}

/// The nature of the candidate, proved from the dump line itself: a route of
/// the default table — or the default form — never gains the exception. A
/// connected network is a unicast kernel route on a link scope, a local-host
/// route is a local kernel host route, a broadcast route is a broadcast
/// kernel link route — each with a non-empty device, a kernel protocol and
/// no forwarding form. A row that claims local or broadcast but is not
/// eligible for its claimed kind is not a candidate at all.
fn candidate_kind(route: &Route) -> Option<CandidateKind> {
    if matches!(route.table.as_deref(), Some("default" | "253")) {
        return Some(CandidateKind::Other);
    }
    if matches!(route.dst.as_str(), "default" | "0.0.0.0/0") {
        return Some(CandidateKind::Other);
    }
    match route.kind.as_deref() {
        Some("local") => {
            if eligible_kernel_line(route, "local", "host") && host_prefix(route) {
                Some(CandidateKind::LocalHost)
            } else {
                None
            }
        }
        Some("broadcast") => {
            if eligible_kernel_line(route, "broadcast", "link") {
                Some(CandidateKind::Broadcast)
            } else {
                None
            }
        }
        _ => {
            if eligible_kernel_line(route, "unicast", "link") {
                Some(CandidateKind::Connected)
            } else {
                Some(CandidateKind::Other)
            }
        }
    }
}

/// The canonical prefix of a standard-table route, mirroring the inventory
/// projection: the default forms are the same (0, 0) border prefix.
fn carried_prefix(route: &Route) -> Option<(u32, u8)> {
    let dst = route.dst.as_str();
    if dst == "default" || dst == "0.0.0.0/0" {
        return Some((0, 0));
    }
    fib_destination(dst).ok()
}

fn carried(route: &Route) -> bool {
    matches!(
        route.table.as_deref(),
        None | Some("main" | "254" | "local" | "255" | "default" | "253")
    )
}

/// Whether the route covers `address`. The default border prefix covers
/// everything; otherwise the canonical prefix must contain the address.
fn covers(route: &Route, address: Ipv4Addr) -> bool {
    let Some((network, length)) = carried_prefix(route) else {
        return false;
    };
    if length == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - length);
    (network & mask) == (u32::from(address) & mask)
}

/// The separate arguments of one lookup — never a shell string — with the
/// representative mark as its own argument for the non-zero classes, and the
/// raw route form for the connected, local-host and broadcast candidates.
/// `detailed` asks iproute2 for the detailed output and is asked only for the
/// marked egress selection query — the plain selection lookup reports no
/// `type`, and the proof's unicast validation depends on it. Tunnel queries
/// keep the simple form; fibmatch is always detailed.
pub(super) fn lookup_args(
    form: QueryForm,
    address: Ipv4Addr,
    mark: u32,
    detailed: bool,
) -> Vec<String> {
    // The simple selection lookup keeps the Fortinet consumer's exact form;
    // fibmatch keeps the dynamic fields the shapes report proved.
    let mut args = vec!["-4".into(), "-j".into()];
    if form == QueryForm::FibMatch || detailed {
        args.push("-d".into());
    }
    args.push("route".into());
    args.push("get".into());
    if form == QueryForm::FibMatch {
        args.push("fibmatch".into());
    }
    args.push(address.to_string());
    if mark != 0 {
        args.push("mark".into());
        args.push(mark.to_string());
    }
    args
}

/// The most specific standard-table route that covers `address`, proved by
/// the dump line. The nature comes from the dump line, never from the prefix
/// alone; a default-table row of any kind never gains the exception, and a
/// row claiming local or broadcast kind is not a candidate unless the
/// kernel-eligibility check proves the line.
pub(super) fn candidate_for(dump: &[Route], address: Ipv4Addr) -> Option<(&Route, CandidateKind)> {
    let mut best: Option<(&Route, CandidateKind, u8)> = None;
    for route in dump {
        if !carried(route) || !covers(route, address) {
            continue;
        }
        let Some(kind) = candidate_kind(route) else {
            continue;
        };
        let Some((_, length)) = carried_prefix(route) else {
            continue;
        };
        let current_length = best.map(|(_, _, length)| length).unwrap_or(0);
        if best.is_none() || length > current_length {
            best = Some((route, kind, length));
        }
    }
    best.map(|(route, kind, _)| (route, kind))
}

/// One protected-prefix list (the `others` facts or the `attached` ones).
pub(super) type ProtectedPrefixes = Vec<(u32, u8)>;

/// The query form of a candidate, from its nature in the dump.
pub(super) fn form_for(kind: CandidateKind) -> QueryForm {
    match kind {
        CandidateKind::Connected | CandidateKind::LocalHost | CandidateKind::Broadcast => {
            QueryForm::FibMatch
        }
        CandidateKind::Other => QueryForm::Simple,
    }
}

/// Standard main-table forms, the same rules the C2c.1 projection carries:
/// absent or `main` by name, or the numeric alias `254`.
fn main_table(route: &Route) -> bool {
    matches!(route.table.as_deref(), None | Some("main") | Some("254"))
}

/// Standard local-table forms: named `local` or the numeric alias `255`.
fn local_table(route: &Route) -> bool {
    matches!(route.table.as_deref(), Some("local") | Some("255"))
}

/// The facts the Fortinet consumer relies on, shared with the marked proof:
/// the prefixes of every foreign main-table and local-table route (the
/// `others` for coverage), the foreign main-table ones (the `attached`
/// shadow-check list). A non-connected shadowing route refuses, exactly as in
/// the Fortinet consumer. The two default forms — `default` and `0.0.0.0/0` —
/// are the projection border: never the protected domain, and never a
/// connected route. Auxiliary and default-table rows alike are not the
/// protected domain.
pub(super) fn protected_others(
    dump: &[Route],
    routes: &[CidrV4],
    interface: &str,
) -> io::Result<(ProtectedPrefixes, ProtectedPrefixes)> {
    let mut others = Vec::new();
    let mut attached = Vec::new();
    for row in dump {
        // The two default forms are the projection border: never a
        // connected route, never the protected domain.
        if matches!(row.dst.as_str(), "default" | "0.0.0.0/0") {
            continue;
        }
        let foreign_main = main_table(row) && row.dev.as_deref() != Some(interface);
        let local = local_table(row);
        if !(foreign_main || local) {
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
    Ok((others, attached))
}

// ---- expected responses -------------------------------------------------

/// The simple selection lookup: what the kernel returns for one address.
#[derive(Debug, serde::Deserialize)]
pub(super) struct SimpleLookup {
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    gateway: Option<IpAddr>,
    prefsrc: Option<IpAddr>,
    nexthops: Option<serde_json::Value>,
    via: Option<serde_json::Value>,
    encap: Option<serde_json::Value>,
    nhid: Option<u32>,
}

/// The raw route from fibmatch: the binding exactly as the dump lists it.
#[derive(Debug, serde::Deserialize)]
pub(super) struct RawLookup {
    dst: String,
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    protocol: Option<String>,
    scope: Option<String>,
    gateway: Option<IpAddr>,
    nhid: Option<u32>,
    nexthops: Option<serde_json::Value>,
    via: Option<serde_json::Value>,
    encap: Option<serde_json::Value>,
}

/// The expected answer of a tunnel candidate: a unicast path to the expected
/// interface, without a forwarding form — gateway, multipath, via, encap or
/// nhid — the dump does not prove.
pub(super) fn expect_tunnel_simple(selected: &SimpleLookup, interface: &str) -> io::Result<()> {
    if selected.dev.as_deref() != Some(interface) {
        return Err(invalid(
            "tunnel route lookup selected a different interface",
        ));
    }
    if selected
        .kind
        .as_deref()
        .is_some_and(|kind| kind != "unicast")
    {
        return Err(invalid("tunnel route lookup is not a unicast path"));
    }
    if selected.gateway.is_some()
        || selected.nexthops.is_some()
        || selected.via.is_some()
        || selected.encap.is_some()
        || selected.nhid.is_some()
    {
        return Err(invalid("tunnel route lookup carries a forwarding form"));
    }
    Ok(())
}

/// The expected answer of a connected, local-host or broadcast candidate: the
/// raw route of the dump, with device, type, protocol, scope, prefix and the
/// absence of forwarding. The table field is not checked — fibmatch reports
/// main even for routes listed in local.
pub(super) fn expect_raw(selected: &RawLookup, row: &Route, address: Ipv4Addr) -> io::Result<()> {
    if selected.dev.as_deref() != row.dev.as_deref() {
        return Err(invalid("marked route lookup selected a different device"));
    }
    if selected.kind != row.kind {
        return Err(invalid("marked route lookup has inconsistent type"));
    }
    if selected.protocol != row.protocol {
        return Err(invalid("marked route lookup has inconsistent protocol"));
    }
    if selected.scope != row.scope {
        return Err(invalid("marked route lookup has inconsistent scope"));
    }
    let raw = fib_destination(&selected.dst)?;
    let row_prefix = fib_destination(&row.dst)?;
    if raw != row_prefix {
        return Err(invalid("marked route lookup has a different prefix"));
    }
    if selected.gateway.is_some()
        || selected.nexthops.is_some()
        || selected.via.is_some()
        || selected.encap.is_some()
        || selected.nhid.is_some()
    {
        return Err(invalid("marked route lookup carries a forwarding form"));
    }
    if selected.kind.as_deref() == Some("local") && raw != (u32::from(address), 32) {
        return Err(invalid("marked local route has a different address"));
    }
    Ok(())
}

/// The expected answer of the egress proof: a unicast path through the same
/// interface, preferred source and gateway the caller proved, without any
/// multipath, via or encap form — and without renewing the deadline. The
/// identity by index is established by the unmarked admission check upstream.
/// The expected identity is passed as minimal parameters, never as the
/// receipt type or a persisted format, so a second consumer can reach the
/// same expectation.
pub(super) fn expect_egress(
    selected: &SimpleLookup,
    expected_interface: &str,
    expected_prefsrc: Ipv4Addr,
    expected_gateway: Option<Ipv4Addr>,
) -> io::Result<()> {
    if selected.kind.as_deref() != Some("unicast") {
        return Err(invalid("marked egress is not a unicast path"));
    }
    if selected.nexthops.is_some()
        || selected.via.is_some()
        || selected.encap.is_some()
        || selected.nhid.is_some()
    {
        return Err(invalid("marked egress carries a forwarding form"));
    }
    if selected.dev.as_deref() != Some(expected_interface) {
        return Err(invalid("marked egress lost the receipt interface"));
    }
    let prefsrc = selected
        .prefsrc
        .map(|addr| match addr {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(_) => Err(invalid("marked egress source is not IPv4")),
        })
        .transpose()?;
    if prefsrc != Some(expected_prefsrc) {
        return Err(invalid("marked egress lost the receipt source"));
    }
    let gateway = selected
        .gateway
        .map(|addr| match addr {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(_) => Err(invalid("marked egress gateway is not IPv4")),
        })
        .transpose()?;
    if gateway != expected_gateway {
        return Err(invalid("marked egress lost the receipt gateway"));
    }
    Ok(())
}

/// The shared execution of a validated marked plan: iterate the items, choose
/// the query form and the arguments, decode the response and interpret it.
/// The caller owns the read — `read` is a readonly callback that performs the
/// lookup and returns the raw response bytes, carrying the same deadline and
/// cancellation the round carries — and the backend owns the budget, the
/// plan construction and the unmarked zero-class egress proof. The runner
/// passes the separated arguments through unchanged and decodes per the form;
/// it never renews the deadline and never reads beyond the plan. The zero
/// class of egress is the one item skipped (the caller proved it); the
/// zero-class tunnel proof is preserved.
pub(super) fn run_marked_plan<F>(
    plan: &RouteProofPlan,
    dump: &[Route],
    tunnel_interface: &str,
    egress_interface: &str,
    egress_prefsrc: Ipv4Addr,
    egress_gateway: Option<Ipv4Addr>,
    mut read: F,
) -> io::Result<()>
where
    F: FnMut(&[&str]) -> io::Result<Vec<u8>>,
{
    for item in plan.iter() {
        match item {
            PlanItem::Tunnel { address, mark } => {
                let Some((candidate, kind)) = candidate_for(dump, address) else {
                    return Err(invalid(
                        "marked route proof: no candidate covers the witness",
                    ));
                };
                let form = form_for(kind);
                let args = lookup_args(form, address, mark, false);
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                match form {
                    QueryForm::Simple => {
                        let selected: Vec<SimpleLookup> = super::decode(&read(args.as_slice())?)?;
                        let [selected] = selected.as_slice() else {
                            return Err(invalid("ambiguous tunnel route lookup"));
                        };
                        expect_tunnel_simple(selected, tunnel_interface)?;
                    }
                    QueryForm::FibMatch => {
                        let selected: Vec<RawLookup> = super::decode(&read(args.as_slice())?)?;
                        let [selected] = selected.as_slice() else {
                            return Err(invalid("ambiguous tunnel route lookup"));
                        };
                        expect_raw(selected, candidate, address)?;
                    }
                }
            }
            PlanItem::Egress { address, mark } => {
                if mark == 0 {
                    continue;
                }
                // The marked egress selection is asked for detailed output so
                // the kernel reports the type; the mark is its own argument.
                let args = lookup_args(QueryForm::Simple, address, mark, true);
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let selected: Vec<SimpleLookup> = super::decode(&read(args.as_slice())?)?;
                let [selected] = selected.as_slice() else {
                    return Err(invalid("ambiguous egress lookup"));
                };
                expect_egress(selected, egress_interface, egress_prefsrc, egress_gateway)?;
            }
        }
    }
    Ok(())
}
