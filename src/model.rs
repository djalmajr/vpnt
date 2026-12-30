use crate::helper::protocol::{ErrorCode, FailureNote, Step};
use crate::preferences::Preferences;
use crate::session::ConnectionState;
use crate::update::UpdateView;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Component, Path},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnKind {
    Ipsec,
    Ssl,
    Ovpn,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OvpnTls {
    #[default]
    Pkcs1Only,
    Any,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OvpnSettings {
    pub certificate_id: String,
    pub module: String,
    #[serde(default)]
    pub tls: OvpnTls,
}

impl OvpnSettings {
    fn is_valid(&self) -> bool {
        (2..=128).contains(&self.certificate_id.len())
            && self.certificate_id.len().is_multiple_of(2)
            && self
                .certificate_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && valid_module_path(&self.module)
    }
}

pub(crate) fn valid_module_path(path: &str) -> bool {
    let module = Path::new(path);
    path.len() <= 4096
        && !path.chars().any(char::is_control)
        && (path.ends_with(".so") || path.ends_with(".dylib"))
        && module.is_absolute()
        && !module.components().any(|part| part == Component::ParentDir)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub kind: VpnKind,
    pub gateway: String,
    pub username: String,
    pub networks: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_dns_domains"
    )]
    pub dns_domains: Vec<String>,
    pub port: u16,
    pub certificate: String,
    pub probe_host: String,
    pub probe_port: u16,
    pub probe_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovpn: Option<OvpnSettings>,
}

impl Profile {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_profile_id(&self.id) {
            return Err("invalid_profile");
        }
        if self.name.trim().is_empty()
            || self.name.len() > 120
            || self.name.chars().any(char::is_control)
        {
            return Err("invalid_name");
        }
        if !valid_host(&self.gateway) || self.port == 0 {
            return Err("invalid_gateway");
        }
        match (self.kind, &self.ovpn) {
            (VpnKind::Ovpn, None) => return Err("invalid_profile"),
            (VpnKind::Ovpn, Some(settings)) => {
                if !settings.is_valid() || !self.username.is_empty() || !self.certificate.is_empty()
                {
                    return Err("invalid_profile");
                }
            }
            (_, Some(_)) => return Err("invalid_profile"),
            (_, None) => {}
        }
        let username_limit = if self.kind == VpnKind::Ssl { 64 } else { 200 };
        if self.username.len() > username_limit || self.username.chars().any(char::is_control) {
            return Err("invalid_profile");
        }
        if self.networks.len() > 64
            || self.networks.iter().any(|network| !valid_network(network))
            || (self.kind == VpnKind::Ovpn
                && self
                    .networks
                    .iter()
                    .any(|network| !valid_ovpn_network(network)))
        {
            return Err("invalid_network");
        }
        if (!matches!(self.kind, VpnKind::Ssl | VpnKind::Ovpn) && !self.dns_domains.is_empty())
            || self.dns_domains.len() > 8
            || self.dns_domains.iter().any(|domain| {
                !valid_dns_domain(domain) || (self.kind == VpnKind::Ssl && !domain.contains('.'))
            })
            || self
                .dns_domains
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.dns_domains.len()
        {
            return Err("invalid_profile");
        }
        if !valid_host(&self.probe_host)
            || self.probe_port == 0
            || self.probe_port == 22
            || !matches!(self.probe_method.as_str(), "ping_tcp" | "tcp")
        {
            return Err("invalid_probe");
        }
        if self.certificate.len() > 128
            || self.certificate.chars().any(char::is_control)
            || (self.kind == VpnKind::Ssl
                && !self.certificate.is_empty()
                && (self.certificate.len() != 64
                    || !self
                        .certificate
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit())))
        {
            return Err("invalid_profile");
        }
        Ok(())
    }
}

fn deserialize_dns_domains<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    Ok(Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|domain| domain.to_ascii_lowercase())
        .collect())
}

fn valid_dns_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn valid_profile_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_host(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_network(value: &str) -> bool {
    if value.len() > 49 {
        return false;
    }
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    match (address.parse::<IpAddr>(), prefix.parse::<u8>()) {
        (Ok(IpAddr::V4(_)), Ok(number)) => number <= 32 && prefix == number.to_string(),
        (Ok(IpAddr::V6(_)), Ok(number)) => number <= 128 && prefix == number.to_string(),
        _ => false,
    }
}

/// The network address rules a route in an UP block must satisfy: a prefix
/// from /8 to /32, a canonical network address without host bits, and no
/// 0/8, loopback or multicast range. The OpenVPN profile's extra networks
/// are held to the same bar; this stays in the portable model so neither
/// platform's modules are a dependency.
pub(crate) fn valid_route_network(ip: Ipv4Addr, prefix: u8) -> bool {
    if !(8..=32).contains(&prefix) {
        return false;
    }
    let bits = u32::from(ip);
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    bits & !mask == 0 && ip.octets()[0] != 0 && !ip.is_loopback() && !ip.is_multicast()
}

/// An OpenVPN profile's extra network: an IPv4 CIDR in the UP route range,
/// with canonical address and prefix text.
fn valid_ovpn_network(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let (Ok(IpAddr::V4(ip)), Ok(number)) = (address.parse(), prefix.parse::<u8>()) else {
        return false;
    };
    prefix == number.to_string() && valid_route_network(ip, number)
}

/// `FailureView` in `ui/src/model.ts`: the helper's note on a failed attempt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FailureView {
    pub code: ErrorCode,
    pub step: Step,
    /// The refused `{address, interface}` pair, only for the address refusal
    /// and only from a v3-negotiated helper; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<AddressConflictView>,
}

/// `AddressConflictView` in `ui/src/model.ts` (slice B reads it at
/// `vpn.failure.conflict.address` / `.interface`), camelCase like the rest
/// of the snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressConflictView {
    pub address: String,
    pub interface: String,
}
impl From<FailureNote> for FailureView {
    fn from(note: FailureNote) -> Self {
        Self {
            code: note.code,
            step: note.step,
            // The pair crossed a trust boundary: re-check its shape here
            // and drop it (not the note) when it fails.
            conflict: note
                .conflict
                .as_ref()
                .and_then(|conflict| conflict.validated())
                .map(|conflict| AddressConflictView {
                    address: conflict.address,
                    interface: conflict.interface,
                }),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnView {
    pub cleaning: bool,
    pub cleanup_verifying: bool,
    pub profile: Profile,
    /// The number of this profile's current attempt (VPT-138): a new attempt
    /// or a disconnect raises it, and a request the helper refuses puts the
    /// previous one back. Per profile, always sent; the host stamps it when
    /// it builds the snapshot.
    pub attempt: u64,
    pub state: ConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureView>,
    /// Host-stamped shared dismissal verdict (VPT-83): true only when the
    /// host's dismissal entry still matches this view. Serialized only when
    /// true, mirroring `failure`; builders emit false and the host
    /// overwrites whatever arrives.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_dismissed: bool,
    /// Unix seconds of the next automatic attempt, while the app waits to
    /// bring a dropped VPN back. Absent when nothing is waiting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<u64>,
    /// The tunnel test the person asked for: running, or its result for a
    /// short time. Absent when the component cannot report one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<TunnelTest>,
    pub has_password: bool,
    pub has_psk: bool,
    pub log: Vec<LogEntry>,
}

/// A tunnel test the person asked for. A log entry never holds `Running`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelTest {
    Running,
    Passed,
    NoResponse,
}

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub timestamp: u64,
    pub state: ConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureView>,
    /// The entry a refusal wrote when it put the previous state back: it
    /// records the restoration, not a new period of the state. Serialized
    /// only when true, mirroring `failure`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restored: bool,
    /// The result of a test the person asked for; `state` is the state the
    /// tunnel had then, not a change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<TunnelTest>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    /// The version of the app.
    pub version: &'static str,
    /// The version of the component this app carries, and so the installed one
    /// whenever `helper` is `installed`.
    pub component_version: &'static str,
    pub demo: bool,
    pub helper: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component_operation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<Enrollment>,
    pub preferences: Preferences,
    pub vpns: Vec<VpnView>,
    /// Linux-only OpenVPN route diagnostics, decided by the broker: the UI
    /// never infers support from the interface name, the profile or the
    /// browser. Absent means unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ovpn_route_diagnostics_available: Option<bool>,
    /// Boxed so one optional diagnostic does not widen every `Reply` the UI
    /// event carries; serde serializes the inner value unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ovpn_route_diagnostic: Option<Box<OvpnRouteDiagnostic>>,
    /// What is known about a new version. The actor fills it from the update
    /// service; absent when the app runs without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateView>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Enrollment {
    Required,
    Pending,
}

/// `OvpnRouteDiagnostic` in `ui/src/model.ts`: the broker's answer to one
/// explicit Linux OpenVPN route inspection. It carries only the requested
/// IPv4, a protocol-validated interface name and the helper's closed
/// classifications; never a route list, a path or raw output.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OvpnRouteDiagnostic {
    pub profile_id: String,
    pub destination: String,
    pub status: OvpnRouteStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<OvpnRouteCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<OvpnRouteConfiguration>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OvpnRouteStatus {
    Pending,
    Ready,
    Unavailable,
}

/// `RouteCoverage` of `src/helper/protocol.rs`, as the UI names it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OvpnRouteCoverage {
    Unknown,
    NotObserved,
    Covered,
    NotCovered,
}

/// `RouteConfiguration` of `src/helper/protocol.rs`, as the UI names it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OvpnRouteConfiguration {
    Unknown,
    NotAttempted,
    ParserRejected,
    LocalRejected,
    HelperRejected,
    Applied,
    Withdrawn,
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    fn profile() -> Profile {
        serde_json::from_value(serde_json::json!({"id":"one","name":"Example","kind":"ssl","gateway":"vpn.example.com","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap()
    }
    fn ovpn_profile() -> Profile {
        serde_json::from_str(concat!(
            r#"{"id":"one","name":"Example","kind":"ovpn","gateway":"vpn.example.com","username":"","networks":[],"dnsDomains":["corp"],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp","#,
            r#""ovpn":{"certificateId":"01ab","module":"/opt/pkcs11/token.so","tls":"any"}}"#
        )).unwrap()
    }

    #[test]
    fn ovpn_round_trip_and_tls_wire_defaults() {
        let profile = ovpn_profile();
        assert_eq!(profile.validate(), Ok(()));
        assert_eq!(profile.kind, VpnKind::Ovpn);
        assert_eq!(profile.ovpn.as_ref().unwrap().tls, OvpnTls::Any);
        let wire = serde_json::to_string(&profile).unwrap();
        assert_eq!(serde_json::from_str::<Profile>(&wire).unwrap(), profile);
        let mut value: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(value["kind"], "ovpn");
        assert_eq!(value["ovpn"]["certificateId"], "01ab");
        assert_eq!(value["ovpn"]["module"], "/opt/pkcs11/token.so");
        assert_eq!(value["ovpn"]["tls"], "any");
        value["ovpn"].as_object_mut().unwrap().remove("tls");
        let defaulted: Profile = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(defaulted.ovpn.as_ref().unwrap().tls, OvpnTls::Pkcs1Only);
        assert_eq!(
            serde_json::to_value(defaulted).unwrap()["ovpn"]["tls"],
            "pkcs1_only"
        );
        value["ovpn"]["unknown"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<Profile>(value).is_err());
    }

    #[test]
    fn legacy_profile_serialization_bytes_are_unchanged() {
        for wire in [
            r#"{"id":"one","name":"Example","kind":"ipsec","gateway":"vpn.example.com","username":"fictional","networks":["10.20.0.0/24"],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"}"#,
            r#"{"id":"one","name":"Example","kind":"ssl","gateway":"vpn.example.com","username":"fictional","networks":[],"dnsDomains":["example.com"],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"}"#,
        ] {
            let profile: Profile = serde_json::from_str(wire).unwrap();
            assert_eq!(profile.validate(), Ok(()));
            assert!(profile.ovpn.is_none());
            assert_eq!(serde_json::to_vec(&profile).unwrap(), wire.as_bytes());
        }
    }

    #[test]
    fn ovpn_requires_settings_and_legacy_kinds_reject_them() {
        let mut missing = ovpn_profile();
        missing.ovpn = None;
        assert_eq!(missing.validate(), Err("invalid_profile"));

        let settings = ovpn_profile().ovpn;
        let mut legacy = profile();
        for kind in [VpnKind::Ssl, VpnKind::Ipsec] {
            legacy.kind = kind;
            assert_eq!(legacy.validate(), Ok(()));
            legacy.ovpn.clone_from(&settings);
            assert_eq!(legacy.validate(), Err("invalid_profile"));
            legacy.ovpn = None;
        }
    }

    #[test]
    fn ovpn_certificate_id_and_module_validation() {
        for invalid in [
            "123".into(),
            "AF".into(),
            "0g".into(),
            "".into(),
            "a".repeat(130),
        ] {
            let mut profile = ovpn_profile();
            profile.ovpn.as_mut().unwrap().certificate_id = invalid;
            assert_eq!(profile.validate(), Err("invalid_profile"));
        }
        for valid in ["01".into(), "a".repeat(128)] {
            let mut profile = ovpn_profile();
            profile.ovpn.as_mut().unwrap().certificate_id = valid;
            assert_eq!(profile.validate(), Ok(()));
        }
        for invalid in [
            "opt/token.so".into(),
            "/opt/../token.so".into(),
            "/opt/token.dll".into(),
            "/opt/token\n.so".into(),
            format!("/{}.so", "é".repeat(2047)),
        ] {
            let mut profile = ovpn_profile();
            profile.ovpn.as_mut().unwrap().module = invalid;
            assert_eq!(profile.validate(), Err("invalid_profile"));
        }
        let mut boundary = ovpn_profile();
        boundary.ovpn.as_mut().unwrap().module = format!("/{}.so", "x".repeat(4092));
        assert_eq!(boundary.validate(), Ok(()));
    }

    #[test]
    fn ovpn_rejects_legacy_fields_without_relaxing_gateway_or_probe() {
        // `networks` is no longer a legacy-only field for OpenVPN: canonical
        // IPv4 CIDRs are admitted and a malformed one is reported as
        // `invalid_network` by ovpn_networks_admit_only_canonical_ipv4_route_ranges.
        for (field, value) in [
            ("username", serde_json::json!("unused")),
            ("certificate", serde_json::json!("unused")),
        ] {
            let mut wire = serde_json::to_value(ovpn_profile()).unwrap();
            wire[field] = value;
            let profile: Profile = serde_json::from_value(wire).unwrap();
            assert_eq!(profile.validate(), Err("invalid_profile"));
        }
        let mut profile = ovpn_profile();
        profile.gateway = "not a host".into();
        assert_eq!(profile.validate(), Err("invalid_gateway"));
        let mut profile = ovpn_profile();
        profile.probe_port = 22;
        assert_eq!(profile.validate(), Err("invalid_probe"));
    }

    #[test]
    fn ovpn_networks_admit_only_canonical_ipv4_route_ranges() {
        // An empty list keeps today's behavior.
        assert_eq!(ovpn_profile().validate(), Ok(()));
        // Up to 64 canonical entries; the /8 and /32 bounds are inside.
        let mut boundary = ovpn_profile();
        boundary.networks = (0..64).map(|i| format!("192.0.2.{}/30", i * 4)).collect();
        assert_eq!(boundary.validate(), Ok(()));
        let mut ranged = ovpn_profile();
        ranged.networks = ["8.0.0.0/8", "192.0.2.0/24", "203.0.113.7/32"]
            .map(String::from)
            .to_vec();
        assert_eq!(ranged.validate(), Ok(()));
        let mut overflow = ovpn_profile();
        overflow.networks = boundary.networks.clone();
        overflow.networks.push("198.51.100.0/30".into());
        assert_eq!(overflow.validate(), Err("invalid_network"));
        for invalid in [
            "192.0.2.0/0",   // wider than /8
            "192.0.2.0/7",   // wider than /8
            "fd00::/8",      // IPv6
            "2001:db8::/64", // IPv6
            "192.0.2.5/29",  // host bits
            "192.0.2.0/33",  // beyond /32
            "192.0.2.0/08",  // non-canonical prefix
            "0.1.0.0/24",    // the 0/8 range
            "127.0.0.0/8",   // loopback
            "224.0.1.0/24",  // multicast
            "not-a-network", //
            "192.0.2.0",     // no prefix
        ] {
            let mut profile = ovpn_profile();
            profile.networks = vec![invalid.into()];
            assert_eq!(profile.validate(), Err("invalid_network"), "{invalid}");
        }
        // The stricter range stays specific to OpenVPN: the other kinds keep
        // the legacy network rules, host bits and IPv6 included.
        for kind in [VpnKind::Ipsec, VpnKind::Ssl] {
            let mut legacy = profile();
            legacy.kind = kind;
            legacy.networks = vec!["192.0.2.5/29".into(), "2001:db8::/64".into()];
            assert_eq!(legacy.validate(), Ok(()), "{kind:?}");
        }
    }

    #[test]
    fn ovpn_dns_accepts_a_single_label_but_ssl_requires_a_dot() {
        assert_eq!(ovpn_profile().validate(), Ok(()));
        let mut ssl = profile();
        ssl.dns_domains = vec!["corp".into()];
        assert_eq!(ssl.validate(), Err("invalid_profile"));
        ssl.dns_domains = vec!["corp.example".into()];
        assert_eq!(ssl.validate(), Ok(()));

        for domains in [
            vec!["corp".into(), "corp".into()],
            vec!["-corp".into()],
            vec!["corp.".into()],
            (0..9).map(|i| format!("domain{i}")).collect(),
        ] {
            let mut profile = ovpn_profile();
            profile.dns_domains = domains;
            assert_eq!(profile.validate(), Err("invalid_profile"));
        }
        let mut boundary = ovpn_profile();
        boundary.dns_domains = (0..8).map(|i| format!("domain{i}")).collect();
        assert_eq!(boundary.validate(), Ok(()));
    }

    fn view(failure: Option<FailureView>) -> VpnView {
        VpnView {
            cleaning: false,
            cleanup_verifying: false,
            profile: profile(),
            attempt: 3,
            state: ConnectionState::Dropped,
            failure: failure.clone(),
            notice_dismissed: false,
            retry_at: None,
            test: None,
            has_password: true,
            has_psk: false,
            log: vec![LogEntry {
                timestamp: 7,
                state: ConnectionState::Dropped,
                failure,
                restored: false,
                test: None,
            }],
        }
    }

    // `ui/src/model.ts`: `failure?: FailureView` on the card and on each log
    // line, with `code` and `step` as snake_case strings, absent when empty.
    #[test]
    fn view_and_log_entry_match_the_ui_failure_contract() {
        let noted = serde_json::to_value(view(Some(FailureView {
            code: ErrorCode::BackendFailure,
            step: Step::Routes,
            conflict: None,
        })))
        .unwrap();
        let expected = serde_json::json!({"code":"backend_failure","step":"routes"});
        assert_eq!(noted["failure"], expected);
        assert_eq!(noted["log"][0]["failure"], expected);
        assert_eq!(
            noted["log"][0],
            serde_json::json!({"timestamp":7,"state":"dropped","failure":expected})
        );
        for (code, wire) in [
            (
                ErrorCode::PolicyReapprovalRequired,
                "policy_reapproval_required",
            ),
            (
                ErrorCode::FortinetLocalAddressDenied,
                "fortinet_local_address_denied",
            ),
            (ErrorCode::TunnelLeasePresent, "tunnel_lease_present"),
            (ErrorCode::FortinetRouteConflict, "fortinet_route_conflict"),
            (ErrorCode::VpnPathConflict, "vpn_path_conflict"),
        ] {
            let noted = serde_json::to_value(view(Some(FailureView {
                code,
                step: Step::Tunnel,
                conflict: None,
            })))
            .unwrap();
            let expected = serde_json::json!({"code":wire,"step":"tunnel"});
            assert_eq!(noted["failure"], expected);
            assert_eq!(noted["log"][0]["failure"], expected);
            assert_eq!(
                noted["log"][0],
                serde_json::json!({"timestamp":7,"state":"dropped","failure":expected})
            );
        }
        let plain = serde_json::to_value(view(None)).unwrap();
        assert!(plain.as_object().unwrap().get("failure").is_none());
        // VPT-83: `noticeDismissed` is absent when false (and the key is
        // present with true when the host verdict is true).
        assert!(plain.as_object().unwrap().get("noticeDismissed").is_none());
        let mut dismissed = view(None);
        dismissed.notice_dismissed = true;
        let stamped = serde_json::to_value(dismissed).unwrap();
        assert_eq!(stamped["noticeDismissed"], serde_json::json!(true));
        assert_eq!(
            plain["log"][0],
            serde_json::json!({"timestamp":7,"state":"dropped"})
        );
        assert_eq!(plain["attempt"], serde_json::json!(3));
        // Every key the UI reads stays camelCase next to the new field.
        for key in ["cleanupVerifying", "hasPassword", "hasPsk"] {
            assert!(plain.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn a_malformed_wire_conflict_is_dropped_and_the_note_kept() {
        let note = |address: &str, interface: &str| FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(crate::helper::protocol::AddressConflict {
                address: address.to_owned(),
                interface: interface.to_owned(),
            }),
        };
        let long = "a".repeat(16);
        for (address, interface) in [
            ("192.0.2.2", "utun 6"),
            ("192.0.2.2", ""),
            ("192.0.2.2", long.as_str()),
            ("192.0.2.2", "ütun6"),
            ("192.0.2.2", "en0<b>"),
            ("not-an-ip", "en0"),
            ("192.0.2.2/32", "en0"),
        ] {
            let view = FailureView::from(note(address, interface));
            assert_eq!(view.conflict, None, "{address:?} on {interface:?}");
            assert_eq!(view.code, ErrorCode::BackendFailure);
            assert_eq!(view.step, Step::Tunnel);
        }
        let kept = FailureView::from(note("192.0.2.2", "en0.5_a-b"));
        assert_eq!(
            kept.conflict,
            Some(AddressConflictView {
                address: "192.0.2.2".to_owned(),
                interface: "en0.5_a-b".to_owned(),
            })
        );
    }

    #[test]
    fn conflict_serializes_camel_case_and_is_absent_without_one() {
        let conflicted = view(Some(FailureView {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(AddressConflictView {
                address: "192.0.2.2".to_owned(),
                interface: "en0".to_owned(),
            }),
        }));
        let noted = serde_json::to_value(&conflicted).unwrap();
        let expected = serde_json::json!({
            "code": "backend_failure",
            "step": "tunnel",
            "conflict": {"address": "192.0.2.2", "interface": "en0"}
        });
        assert_eq!(noted["failure"], expected);
        assert_eq!(noted["log"][0]["failure"], expected);
        // The wire note maps in whole, conflict included.
        let note = FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(crate::helper::protocol::AddressConflict {
                address: "2001:db8::10".to_owned(),
                interface: "utun6".to_owned(),
            }),
        };
        assert_eq!(
            FailureView::from(note).conflict,
            Some(AddressConflictView {
                address: "2001:db8::10".to_owned(),
                interface: "utun6".to_owned(),
            })
        );
    }

    #[test]
    fn every_step_serializes_as_the_ui_step_name() {
        let names: Vec<_> = [
            Step::Profile,
            Step::Runtime,
            Step::Egress,
            Step::Spawn,
            Step::Tunnel,
            Step::Routes,
            Step::Dns,
            Step::Verify,
            Step::Health,
        ]
        .into_iter()
        .map(|step| serde_json::to_value(step).unwrap())
        .collect();
        assert_eq!(
            names,
            [
                "profile", "runtime", "egress", "spawn", "tunnel", "routes", "dns", "verify",
                "health"
            ]
        );
    }
}

#[cfg(test)]
mod route_evidence_tests {
    use super::*;

    // `ui/src/model.ts`: `OvpnRouteDiagnostic` with camelCase fields, the
    // snake_case status and the closed helper classifications; optional
    // fields are absent, never null.
    #[test]
    fn the_route_diagnostic_matches_the_ui_contract() {
        let ready = OvpnRouteDiagnostic {
            profile_id: "one".into(),
            destination: "192.0.2.50".into(),
            status: OvpnRouteStatus::Ready,
            interface: Some("vpnt3".into()),
            coverage: Some(OvpnRouteCoverage::NotCovered),
            configuration: Some(OvpnRouteConfiguration::HelperRejected),
        };
        assert_eq!(
            serde_json::to_value(&ready).unwrap(),
            serde_json::json!({
                "profileId": "one",
                "destination": "192.0.2.50",
                "status": "ready",
                "interface": "vpnt3",
                "coverage": "not_covered",
                "configuration": "helper_rejected",
            })
        );
        let pending = OvpnRouteDiagnostic {
            profile_id: "one".into(),
            destination: "192.0.2.50".into(),
            status: OvpnRouteStatus::Pending,
            interface: None,
            coverage: None,
            configuration: None,
        };
        assert_eq!(
            serde_json::to_value(&pending).unwrap(),
            serde_json::json!({
                "profileId": "one",
                "destination": "192.0.2.50",
                "status": "pending",
            })
        );
        assert_eq!(
            serde_json::to_value(OvpnRouteStatus::Unavailable).unwrap(),
            "unavailable"
        );
        for (value, name) in [
            (OvpnRouteCoverage::Unknown, "unknown"),
            (OvpnRouteCoverage::NotObserved, "not_observed"),
            (OvpnRouteCoverage::Covered, "covered"),
        ] {
            assert_eq!(serde_json::to_value(value).unwrap(), name);
        }
        for (value, name) in [
            (OvpnRouteConfiguration::Unknown, "unknown"),
            (OvpnRouteConfiguration::NotAttempted, "not_attempted"),
            (OvpnRouteConfiguration::ParserRejected, "parser_rejected"),
            (OvpnRouteConfiguration::LocalRejected, "local_rejected"),
            (OvpnRouteConfiguration::Applied, "applied"),
            (OvpnRouteConfiguration::Withdrawn, "withdrawn"),
        ] {
            assert_eq!(serde_json::to_value(value).unwrap(), name);
        }
    }
}

#[cfg(test)]
mod module_path_tests {
    use super::valid_module_path;
    #[test]
    fn accepts_only_absolute_module_paths_without_parent_components() {
        for path in ["/opt/lib.so", "/opt/lib.dylib"] {
            assert!(valid_module_path(path), "{path}");
        }
        for path in [
            "opt/lib.so",
            "/opt/lib",
            "/opt/../lib.so",
            "/opt/../lib.dylib",
            "/opt/lib.so\n",
        ] {
            assert!(!valid_module_path(path), "{path}");
        }
    }
}
