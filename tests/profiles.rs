use vpnt::model::Profile;

#[test]
fn malformed_networks_cannot_expand_the_root_configuration_or_inject_client_options() {
    let mut profile: Profile = serde_json::from_value(serde_json::json!({
        "id":"a","name":"Example","kind":"ipsec","gateway":"vpn.example.com",
        "username":"fictional","networks":[],"port":443,"certificate":"",
        "probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"
    }))
    .unwrap();
    for invalid in [
        "10.20.0.0/33".to_string(),
        "10.20.0.0/+24".into(),
        "10.20.0.0/024".into(),
        format!("10.20.0.0/{}24", "0".repeat(60_000)),
        "10.20.0.0/24\n--updown=/tmp/script".into(),
    ] {
        profile.networks = vec![invalid];
        assert_eq!(profile.validate(), Err("invalid_network"));
    }
    profile.networks = vec![
        "10.20.0.0/24".into(),
        "::/0".into(),
        "2001:db8::/128".into(),
    ];
    assert!(profile.validate().is_ok());
}

#[test]
fn openvpn_additional_routes_survive_profile_serialization() {
    let legacy = serde_json::json!({
        "id": "ovpn",
        "name": "Example",
        "kind": "ovpn",
        "gateway": "vpn.example.com",
        "username": "",
        "networks": [],
        "port": 1194,
        "certificate": "",
        "probeHost": "192.0.2.2",
        "probePort": 443,
        "probeMethod": "tcp",
        "ovpn": {
            "module": "/example/libtoken.so",
            "certificateId": "00"
        }
    });
    let mut profile: Profile = serde_json::from_value(legacy).unwrap();
    assert!(profile.networks.is_empty());
    profile.validate().unwrap();
    let empty = serde_json::to_vec(&profile).unwrap();
    assert_eq!(serde_json::from_slice::<Profile>(&empty).unwrap(), profile);

    let routes = ["198.51.100.0/24", "203.0.113.5/32"];
    profile.networks = routes.map(str::to_owned).into();
    profile.validate().unwrap();
    let saved = serde_json::to_vec(&profile).unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(stored["networks"], serde_json::json!(routes));
    assert_eq!(serde_json::from_slice::<Profile>(&saved).unwrap(), profile);

    let mut invalid = stored;
    invalid["networks"] = serde_json::json!(["198.51.100.1/24"]);
    assert_eq!(
        serde_json::from_value::<Profile>(invalid)
            .unwrap()
            .validate(),
        Err("invalid_network")
    );
}

#[test]
fn ssl_profile_rejects_native_username_truncation_and_invalid_fingerprints() {
    let mut profile: Profile = serde_json::from_value(serde_json::json!({
        "id":"a","name":"Example","kind":"ssl","gateway":"vpn.example.com",
        "username":"user","networks":[],"port":443,"certificate":"",
        "probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"
    }))
    .unwrap();
    for username in ["a".repeat(65), "é".repeat(33)] {
        profile.username = username;
        assert!(profile.validate().is_err());
    }
    profile.username = "é".repeat(32);
    assert!(profile.validate().is_ok());
    for certificate in ["0".repeat(63), "g".repeat(64), "../file".into()] {
        profile.certificate = certificate;
        assert!(profile.validate().is_err());
    }
    profile.certificate = "A1".repeat(32);
    assert!(profile.validate().is_ok());
}

#[test]
fn dns_domains_round_trip_validation_and_ipsec_rejection() {
    let old = serde_json::json!({"id":"a","name":"Example","kind":"ssl","gateway":"vpn.example.com", "username":"user","networks":[],"port":443,"certificate":"", "probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"});
    let profile: Profile = serde_json::from_value(old.clone()).unwrap();
    assert!(profile.dns_domains.is_empty());
    assert_eq!(serde_json::to_value(&profile).unwrap(), old);
    let mut value = old.clone();
    value["dnsDomains"] = serde_json::json!(["CORP.Example.Com", "other.example"]);
    let profile: Profile = serde_json::from_value(value).unwrap();
    assert_eq!(profile.dns_domains, ["corp.example.com", "other.example"]);
    profile.validate().unwrap();
    let saved = serde_json::to_value(&profile).unwrap();
    assert_eq!(
        saved["dnsDomains"],
        serde_json::json!(["corp.example.com", "other.example"])
    );
    assert_eq!(serde_json::from_value::<Profile>(saved).unwrap(), profile);
    let mut bad = profile.clone();
    for domains in [
        vec!["".into()],
        vec!["single".into()],
        vec!["a..b".into()],
        vec!["a.b.".into()],
        vec!["-a.b".into()],
        vec!["a-.b".into()],
        vec!["a_b.example".into()],
        vec!["é.example".into()],
        vec![format!("{}.com", "a".repeat(64))],
        vec![format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        )],
        vec!["a.b".into(), "a.b".into()],
    ] {
        bad.dns_domains = domains;
        assert_eq!(
            bad.validate(),
            Err("invalid_profile"),
            "{:?}",
            bad.dns_domains
        );
    }
    bad.dns_domains = (0..8).map(|i| format!("host{i}.example.net")).collect();
    assert_eq!(bad.validate(), Ok(()));
    bad.dns_domains.push("host8.example.net".into());
    assert_eq!(bad.validate(), Err("invalid_profile"));
    let mut ipsec = old;
    ipsec["kind"] = serde_json::json!("ipsec");
    ipsec["dnsDomains"] = serde_json::json!(["a.b"]);
    assert_eq!(
        serde_json::from_value::<Profile>(ipsec).unwrap().validate(),
        Err("invalid_profile")
    );
}

/// The kind and field pairs the form edits. `tests/fixtures/profile-cases.json`
/// has cases for these and no others; `ui/src/profileCases.test.tsx` holds the
/// same list.
const CASE_PAIRS: [(&str, &str); 15] = [
    ("ipsec", "gateway"),
    ("ipsec", "port"),
    ("ipsec", "networks"),
    ("ipsec", "probeHost"),
    ("ipsec", "probePort"),
    ("ssl", "gateway"),
    ("ssl", "port"),
    ("ssl", "networks"),
    ("ssl", "dnsDomains"),
    ("ssl", "probeHost"),
    ("ssl", "probePort"),
    ("ovpn", "networks"),
    ("ovpn", "dnsDomains"),
    ("ovpn", "probeHost"),
    ("ovpn", "probePort"),
];

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    kind: String,
    field: String,
    value: serde_json::Value,
    accepted: Option<bool>,
    difference: Option<Difference>,
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Difference {
    form: bool,
    core: bool,
    reason: String,
}

fn shared_cases() -> Vec<Case> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/profile-cases.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect(path)).expect(path)
}

/// What makes the list unfit to compare the two sides; empty when it is fit.
fn case_list_problems(cases: &[Case]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for case in cases {
        let id = &case.id;
        if !ids.insert(id) {
            problems.push(format!("duplicate id: {id}"));
        }
        if !CASE_PAIRS.contains(&(&case.kind, &case.field)) {
            problems.push(format!("unknown pair: {id}"));
        }
        let one_result = match (&case.accepted, &case.difference) {
            (Some(_), None) => true,
            (None, Some(sides)) => sides.form != sides.core && !sides.reason.trim().is_empty(),
            _ => false,
        };
        if !one_result {
            problems.push(format!("unclear result: {id}"));
        }
    }
    for (kind, field) in CASE_PAIRS {
        for accepted in [true, false] {
            if !cases.iter().any(|case| {
                case.kind == kind && case.field == field && case.accepted == Some(accepted)
            }) {
                problems.push(format!("no accepted={accepted} case: {kind} {field}"));
            }
        }
    }
    problems
}

fn base_profile(kind: &str) -> serde_json::Value {
    let mut profile = serde_json::json!({
        "id": "profile-cases", "name": "Example", "kind": kind,
        "gateway": "vpn.example.test", "username": "", "networks": ["10.0.0.0/8"],
        "port": 443, "certificate": "", "probeHost": "192.0.2.1",
        "probePort": 8443, "probeMethod": "tcp"
    });
    if kind == "ovpn" {
        profile["ovpn"] = serde_json::json!({
            "module": "/example/libtoken.so", "certificateId": "00af"
        });
    }
    profile
}

fn core_accepts(profile: serde_json::Value) -> bool {
    serde_json::from_value::<Profile>(profile).is_ok_and(|profile| profile.validate().is_ok())
}

#[test]
fn shared_profile_cases_match_the_core() {
    let cases = shared_cases();
    assert_eq!(case_list_problems(&cases), Vec::<String>::new());
    for kind in ["ipsec", "ssl", "ovpn"] {
        assert!(core_accepts(base_profile(kind)), "base profile: {kind}");
    }
    let mut wrong = Vec::new();
    for case in cases {
        let expected = case
            .difference
            .map_or(case.accepted, |sides| Some(sides.core));
        let mut profile = base_profile(&case.kind);
        profile[&case.field] = case.value;
        let accepted = core_accepts(profile);
        if Some(accepted) != expected {
            wrong.push(format!("{}: accepted={accepted}", case.id));
        }
    }
    assert!(wrong.is_empty(), "the core disagrees with: {wrong:#?}");
}

#[test]
fn shared_profile_case_list_is_refused_when_incomplete() {
    let cases = shared_cases();
    assert_eq!(case_list_problems(&[]).len(), 2 * CASE_PAIRS.len());
    for (kind, field) in CASE_PAIRS {
        for accepted in [true, false] {
            let mut partial = cases.clone();
            partial.retain(|case| {
                case.kind != kind || case.field != field || case.accepted != Some(accepted)
            });
            assert_eq!(
                case_list_problems(&partial),
                [format!("no accepted={accepted} case: {kind} {field}")]
            );
        }
    }
    let first = cases[0].clone();
    let with = |extra: Case| case_list_problems(&[cases.clone(), vec![extra]].concat());
    assert_eq!(with(first.clone()), [format!("duplicate id: {}", first.id)]);
    for (kind, field) in [
        ("other", "gateway"),
        ("ipsec", "other"),
        ("ipsec", "dnsDomains"),
    ] {
        let extra = Case {
            id: "extra".into(),
            kind: kind.into(),
            field: field.into(),
            ..first.clone()
        };
        assert_eq!(with(extra), ["unknown pair: extra"]);
    }
    let sides = |form, core, reason: &str| {
        Some(Difference {
            form,
            core,
            reason: reason.into(),
        })
    };
    for (accepted, difference, clear) in [
        (None, sides(true, false, "example"), true),
        (None, None, false),
        (Some(true), sides(true, false, "example"), false),
        (None, sides(true, true, "example"), false),
        (None, sides(true, false, " "), false),
    ] {
        let extra = Case {
            id: "extra".into(),
            accepted,
            difference,
            ..first.clone()
        };
        assert_eq!(with(extra).is_empty(), clear);
    }
}
