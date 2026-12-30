use super::*;
use serde_json::{Value, json};

fn valid() -> Value {
    json!({"op":"configure","ifname":"vpnt0","address":"10.1.2.3","prefix":18,
        "mtu":1500,"routes":[{"network":"10.0.0.0","prefix":8}],
        "dns":{"servers":["10.200.0.1"],"domains":["corp"]}})
}
fn parse(value: &Value) -> Result<Request, ErrorCode> {
    parse_request(format!("{value}\n").as_bytes())
}
fn checked(value: &Value) -> Result<Config, ErrorCode> {
    match parse(value)? {
        Request::Configure(c) => c.validate(),
        _ => panic!("expected configure"),
    }
}
/// The properties below use the constant, so the number itself is fixed here.
#[test]
fn line_limit_is_64_kib() {
    assert_eq!(MAX_LINE, 65_536);
}
#[test]
fn requests_round_trip_and_default_mtu() {
    for value in [
        json!({"op":"hello","version":1}),
        json!({"op":"open_tun"}),
        valid(),
        json!({"op":"close_tun","ifname":"vpnt0"}),
    ] {
        assert_eq!(serde_json::to_value(parse(&value).unwrap()).unwrap(), value);
    }
    let mut v = valid();
    v.as_object_mut().unwrap().remove("mtu");
    assert_eq!(checked(&v).unwrap().mtu, 1500);
    for name in ["vpnt0", "vpnt1", "vpnt9", "vpnt10", "vpnt99"] {
        assert_eq!(TunName::parse(name).unwrap().to_string(), name);
    }
}
#[test]
fn responses_exact_wire() {
    for (response, expected) in [
        (Response::Ok, "{\"ok\":true}\n"),
        (Response::Version(1), "{\"ok\":true,\"version\":1}\n"),
        (
            Response::Opened(TunName::parse("vpnt0").unwrap()),
            "{\"ok\":true,\"ifname\":\"vpnt0\"}\n",
        ),
        (
            Response::Error(ErrorCode::Backend),
            "{\"ok\":false,\"error\":\"backend\"}\n",
        ),
    ] {
        assert_eq!(encode_response(&response), expected.as_bytes());
    }
    for (code, name) in [
        (ErrorCode::BadRequest, "bad_request"),
        (ErrorCode::UnsupportedVersion, "unsupported_version"),
        (ErrorCode::NotOwned, "not_owned"),
        (ErrorCode::Limit, "limit"),
        (ErrorCode::InvalidAddress, "invalid_address"),
        (ErrorCode::InvalidRoute, "invalid_route"),
        (ErrorCode::RouteConflict, "route_conflict"),
        (ErrorCode::InvalidDns, "invalid_dns"),
        (ErrorCode::Backend, "backend"),
    ] {
        assert_eq!(
            encode_response(&Response::Error(code)),
            format!("{{\"ok\":false,\"error\":\"{name}\"}}\n").as_bytes()
        );
    }
}
#[test]
fn hello_version_range_is_negotiable() {
    for version in [VERSION, MAX_VERSION] {
        assert!(
            matches!(
                parse(&json!({"op":"hello","version":version})),
                Ok(Request::Hello { version: offered }) if offered == version
            ),
            "version {version}"
        );
    }
    for version in [0, MAX_VERSION + 1, u32::MAX] {
        assert_eq!(
            parse(&json!({"op":"hello","version":version})).unwrap_err(),
            ErrorCode::UnsupportedVersion,
            "version {version}"
        );
    }
}

#[test]
fn framing_and_unknown_fields() {
    let mut line = b"{\"op\":\"open_tun\"}".to_vec();
    line.resize(MAX_LINE - 1, b' ');
    line.push(b'\n');
    assert!(parse_request(&line).is_ok());
    line.insert(0, b' ');
    assert_eq!(parse_request(&line).unwrap_err(), ErrorCode::BadRequest);
    for bytes in [
        b"\xff\n".as_slice(),
        b"{}\n",
        b"{\"op\":\"open_tun\"}",
        b"{\"op\":\"open_tun\"}\n{}\n",
        b"{\"op\":\"open_tun\",\"extra\":0}\n",
    ] {
        assert_eq!(parse_request(bytes).unwrap_err(), ErrorCode::BadRequest);
    }
    // Version two (the optional scope-metadata schema) is inside the
    // accepted range; only versions outside 1..=2 are refused.
    assert!(matches!(
        parse(&json!({"op":"hello","version":2})),
        Ok(Request::Hello { version: 2 })
    ));
    for path in ["/extra", "/routes/0/extra", "/dns/extra"] {
        let mut v = valid();
        let (parent, _) = path.rsplit_once('/').unwrap();
        v.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(0));
        assert_eq!(parse(&v).unwrap_err(), ErrorCode::BadRequest);
    }
    for name in [
        "vpnt00", "vpnt01", "vpnt123", "vpnt", "vpnt-1", "vpnt١", "vpnt1\n", "vpnt1;id",
    ] {
        assert_eq!(TunName::parse(name).unwrap_err(), ErrorCode::BadRequest);
        assert_eq!(
            parse(&json!({"op":"close_tun","ifname":name})).unwrap_err(),
            ErrorCode::BadRequest
        );
    }
}
#[test]
fn address_and_mtu_rules() {
    for address in [
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "224.0.0.1",
        "239.1.1.1",
        "127.0.0.1",
        "::1",
        "garbage",
    ] {
        let mut v = valid();
        v["address"] = json!(address);
        assert_eq!(
            checked(&v).unwrap_err(),
            ErrorCode::InvalidAddress,
            "{address}"
        );
    }
    for (key, values) in [("prefix", vec![0, 33]), ("mtu", vec![575, 9001])] {
        for value in values {
            let mut v = valid();
            v[key] = json!(value);
            assert_eq!(
                checked(&v).unwrap_err(),
                ErrorCode::InvalidAddress,
                "{key}={value}"
            );
        }
    }
    for (mtu, prefix) in [(576, 1), (9000, 32)] {
        let mut v = valid();
        v["mtu"] = json!(mtu);
        v["prefix"] = json!(prefix);
        assert!(checked(&v).is_ok());
    }
}
#[test]
fn route_rules() {
    for route in [
        json!({"network":"10.0.0.0","prefix":7}),
        json!({"network":"10.0.0.0","prefix":33}),
        json!({"network":"10.0.0.1","prefix":8}),
        json!({"network":"0.0.0.0","prefix":8}),
        json!({"network":"127.0.0.0","prefix":8}),
        json!({"network":"224.0.0.0","prefix":8}),
        json!({"network":"::1","prefix":32}),
        json!({"network":"bad","prefix":8}),
    ] {
        let mut v = valid();
        v["routes"] = json!([route]);
        assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidRoute, "{v}");
    }
    let mut v = valid();
    v["routes"] = json!([v["routes"][0].clone(), v["routes"][0].clone()]);
    assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidRoute);
    v["routes"] = json!(
        (0..257)
            .map(|i| json!({"network":format!("10.{}.{}.0",i/256,i%256),"prefix":24}))
            .collect::<Vec<_>>()
    );
    assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidRoute);
    v["routes"].as_array_mut().unwrap().pop();
    assert_eq!(checked(&v).unwrap().routes.len(), 256);
}
#[test]
fn dns_rules() {
    for domain in [
        "~corp", "Corp", "-corp", "corp-", ".corp", "corp.", "a..b", "", "a_b", "é",
    ] {
        let mut v = valid();
        v["dns"]["domains"] = json!([domain]);
        assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidDns, "{domain}");
    }
    for domains in [
        vec!["a".repeat(64)],
        vec!["a".into(), "a".into()],
        vec!["a".repeat(63); 4],
        (0..17).map(|i| format!("d{i}")).collect(),
    ] {
        let mut v = valid();
        v["dns"]["domains"] = json!(domains);
        assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidDns);
    }
    for server in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "bad",
    ] {
        let mut v = valid();
        v["dns"]["servers"] = json!([server]);
        assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidDns);
    }
    let mut v = valid();
    v["dns"]["servers"] = json!(vec!["1.1.1.1"; 5]);
    assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidDns);
    v["dns"]["servers"] = json!([]);
    assert_eq!(checked(&v).unwrap_err(), ErrorCode::InvalidDns);
    v["dns"]["domains"] = json!([]);
    assert!(checked(&v).is_ok());
    v["dns"]["servers"] = json!(vec!["1.1.1.1"; 4]);
    v["dns"]["domains"] = json!((0..16).map(|i| format!("d{i}")).collect::<Vec<_>>());
    assert!(checked(&v).is_ok());
    v["dns"]["domains"] = json!([format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    )]);
    assert!(checked(&v).is_ok());
}

#[test]
fn transport_metadata_is_optional_typed_and_shape_preserved() {
    const LEGACY: &str = r#"{"ifname":"vpnt0","address":"10.1.2.3","prefix":18,"mtu":1500,"routes":[{"network":"10.0.0.0","prefix":8}],"dns":{"servers":["10.200.0.1"],"domains":["corp"]}}"#;
    const EXTENDED: &str = r#"{"ifname":"vpnt0","address":"10.1.2.3","prefix":18,"mtu":1500,"routes":[{"network":"10.0.0.0","prefix":8}],"dns":{"servers":["10.200.0.1"],"domains":["corp"]},"transport":"203.0.113.7"}"#;
    // Legacy configure inputs stay accepted and carry no metadata.
    assert_eq!(checked(&valid()).unwrap().transport, None);
    let Request::Configure(legacy) = parse(&valid()).unwrap() else {
        panic!("expected configure")
    };
    assert_eq!(serde_json::to_string(&legacy).unwrap(), LEGACY);
    // A valid IPv4 round-trips as typed metadata on the wire and through
    // the Config/Configure conversion.
    let mut v = valid();
    v["transport"] = json!("203.0.113.7");
    let config = checked(&v).unwrap();
    assert_eq!(config.transport, Some("203.0.113.7".parse().unwrap()));
    assert_eq!(serde_json::to_value(parse(&v).unwrap()).unwrap(), v);
    let Request::Configure(extended) = parse(&v).unwrap() else {
        panic!("expected configure")
    };
    assert_eq!(serde_json::to_string(&extended).unwrap(), EXTENDED);
    assert_eq!(
        serde_json::to_string(&Configure::from(&config)).unwrap(),
        EXTENDED
    );
    // A malformed or not-a-literal IPv4 wire field is rejected at the
    // boundary; nothing reaches the backend as a raw string.
    for raw in [
        "",
        "garbage",
        "256.1.1.1",
        "10.1.2",
        "::1",
        "2001:db8::1",
        "10.1.2.3 ",
        " 10.1.2.3",
        "10.1.2.3\n",
        "010.1.2.3",
        "10.1.2.3; rm -rf /",
        "10.1.2.3:443",
        "0x0a010203",
    ] {
        let mut v = valid();
        v["transport"] = json!(raw);
        assert_eq!(
            checked(&v).unwrap_err(),
            ErrorCode::InvalidAddress,
            "{raw:?}"
        );
    }
    // Non-unicast observations are unsupported on the wire and rejected.
    for raw in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.9.9.9",
        "224.0.0.1",
        "239.1.1.1",
        "255.255.255.255",
    ] {
        let mut v = valid();
        v["transport"] = json!(raw);
        assert_eq!(
            checked(&v).unwrap_err(),
            ErrorCode::InvalidAddress,
            "{raw:?}"
        );
    }
    // Usable transport addresses are kept: link-local, private and public.
    for raw in ["169.254.5.5", "10.20.30.40", "8.8.8.8", "192.0.2.1"] {
        let mut v = valid();
        v["transport"] = json!(raw);
        assert_eq!(
            checked(&v).unwrap().transport,
            Some(raw.parse().unwrap()),
            "{raw:?}"
        );
    }
    // An explicit null is absent metadata; a non-string or a new unknown
    // sibling field is rejected by the shape.
    let mut v = valid();
    v["transport"] = json!(null);
    assert_eq!(checked(&v).unwrap().transport, None);
    for bad in [json!(5), json!(true), json!(["203.0.113.7"])] {
        let mut v = valid();
        v["transport"] = bad;
        assert_eq!(parse(&v).unwrap_err(), ErrorCode::BadRequest);
    }
    let mut v = valid();
    v["transport2"] = json!("203.0.113.7");
    assert_eq!(parse(&v).unwrap_err(), ErrorCode::BadRequest);
}

#[test]
fn transport_encoders_round_trip_and_reject_inconsistent_responses() {
    for request in [
        json!({"op":"hello","version":1}),
        json!({"op":"open_tun"}),
        valid(),
        json!({"op":"close_tun","ifname":"vpnt0"}),
    ] {
        let bytes = encode_request(&parse(&request).unwrap());
        assert_eq!(
            serde_json::to_value(parse_request(&bytes).unwrap()).unwrap(),
            request
        );
    }
    for response in [
        Response::Ok,
        Response::Version(1),
        Response::Opened(TunName::parse("vpnt0").unwrap()),
        Response::Error(ErrorCode::NotOwned),
        Response::Error(ErrorCode::RouteConflict),
    ] {
        let bytes = encode_response(&response);
        assert_eq!(encode_response(&decode_response(&bytes).unwrap()), bytes);
    }
    for bad in [
        "{\"ok\":true,\"error\":\"limit\"}\n",
        "{\"ok\":false}\n",
        "{\"ok\":true,\"ifname\":\"vpnt00\"}\n",
        "{\"ok\":true,\"version\":1,\"extra\":0}\n",
        "{\"ok\":true}",
        "{\"ok\":true,\"ok\":false}\n",
    ] {
        assert_eq!(
            decode_response(bad.as_bytes()).unwrap_err(),
            ErrorCode::BadRequest
        );
    }
}

/// VPT-148: generated input against the readers. See `src/tear_protocols.md`.
mod tear {
    use super::super::*;
    use crate::tear_support::*;
    use tear_pbt::prelude::*;

    /// A valid request in plain values: `Request` is neither `Clone` nor
    /// comparable, and the generated values are what the reader must return.
    #[derive(Clone, Debug)]
    enum Spec {
        Hello(u32),
        OpenTun,
        Configure(Tunnel),
        CloseTun(u8),
    }

    #[derive(Clone, Debug)]
    struct Tunnel {
        index: u8,
        host: u8,
        prefix: u8,
        mtu: u16,
        routes: Vec<(u8, u8)>,
        servers: Vec<u8>,
        domains: Vec<&'static str>,
        transport: Option<u8>,
    }

    impl Tunnel {
        fn config(&self) -> Config {
            Config {
                name: TunName::parse(&format!("vpnt{}", self.index)).unwrap(),
                address: Ipv4Addr::new(10, 1, 2, self.host),
                prefix: self.prefix,
                mtu: self.mtu,
                routes: self
                    .routes
                    .iter()
                    .map(|&(net, prefix)| Route {
                        network: Ipv4Addr::new(10, net, 0, 0),
                        prefix,
                    })
                    .collect(),
                dns: Dns {
                    servers: self
                        .servers
                        .iter()
                        .map(|&host| Ipv4Addr::new(192, 0, 2, host))
                        .collect(),
                    domains: self.domains.iter().map(ToString::to_string).collect(),
                },
                transport: self.transport.map(|host| Ipv4Addr::new(198, 51, 100, host)),
            }
        }
    }

    impl Spec {
        fn label(&self) -> &'static str {
            match self {
                Self::Hello(_) => "hello",
                Self::OpenTun => "open_tun",
                Self::Configure(_) => "configure",
                Self::CloseTun(_) => "close_tun",
            }
        }

        fn encode(&self) -> Vec<u8> {
            encode_request(&match self {
                Self::Hello(version) => Request::Hello { version: *version },
                Self::OpenTun => Request::OpenTun,
                Self::Configure(tunnel) => Request::Configure(Configure::from(&tunnel.config())),
                Self::CloseTun(index) => Request::CloseTun {
                    ifname: format!("vpnt{index}"),
                },
            })
        }

        /// Every decoded field against the generated value.
        fn check(&self, request: &Request) {
            match (self, request) {
                (Self::Hello(sent), Request::Hello { version }) => {
                    prop_assert_eq!(version, sent, "round-trip-version");
                }
                (Self::OpenTun, Request::OpenTun) => {}
                (Self::CloseTun(index), Request::CloseTun { ifname }) => {
                    prop_assert_eq!(ifname, &format!("vpnt{index}"), "round-trip-ifname");
                }
                (Self::Configure(tunnel), Request::Configure(configure)) => {
                    let sent = tunnel.config();
                    let got = configure.validate();
                    prop_assert!(got.is_ok(), "round-trip-valid: {got:?}");
                    let got = got.unwrap();
                    prop_assert_eq!(got.name, sent.name, "round-trip-name");
                    prop_assert_eq!(got.address, sent.address, "round-trip-address");
                    prop_assert_eq!(got.prefix, sent.prefix, "round-trip-prefix");
                    prop_assert_eq!(got.mtu, sent.mtu, "round-trip-mtu");
                    prop_assert_eq!(got.routes, sent.routes, "round-trip-routes");
                    prop_assert_eq!(got.dns.servers, sent.dns.servers, "round-trip-servers");
                    prop_assert_eq!(got.dns.domains, sent.dns.domains, "round-trip-domains");
                    prop_assert_eq!(got.transport, sent.transport, "round-trip-transport");
                }
                _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {request:?}"),
            }
        }
    }

    fn specs() -> Gen<Spec> {
        // Domains without a server are invalid, so the pair is drawn together.
        let dns = gens::one_of([
            gens::constant((vec![], vec![])),
            gens::tuple((
                gens::unique_vec(gens::u8_range(1..=9), 1..=3),
                gens::unique_vec(
                    gens::constant_from(["corp", "a.example", "x-1.test"]),
                    0..=2,
                ),
            )),
        ]);
        let route = gens::tuple((gens::u8_range(0..=5), gens::u8_range(16..=18)));
        let tunnel = gens::tuple((
            gens::u8_range(0..=99),
            gens::u8_range(1..=254),
            gens::u8_range(1..=32),
            gens::u16_range(576..=9000),
            gens::unique_vec(route, 0..=3),
            dns,
            gens::option(gens::u8_range(1..=254)),
        ))
        .map(|(index, host, prefix, mtu, routes, dns, transport)| {
            Spec::Configure(Tunnel {
                index,
                host,
                prefix,
                mtu,
                routes,
                servers: dns.0,
                domains: dns.1,
                transport,
            })
        });
        gens::frequency([
            (1, gens::u32_range(1..=2).map(Spec::Hello)),
            (1, gens::constant(Spec::OpenTun)),
            (4, tunnel),
            (1, gens::u8_range(0..=99).map(Spec::CloseTun)),
        ])
    }

    /// What each input form must give. `read` returns the second encoding of
    /// an accepted value; `version` says whether a refusal may be about it.
    fn check_reader<S>(
        cx: &mut PropCx,
        input: &Input<S>,
        encode: impl Fn(&S) -> Vec<u8>,
        read: impl Fn(&[u8]) -> Result<Vec<u8>, ErrorCode>,
        version: bool,
    ) {
        let bytes = input.bytes(MAX_LINE, &encode);
        let result = read(&bytes);
        let side = if result.is_ok() {
            "accepted"
        } else {
            "refused"
        };
        cx.collect(format!("{}: {side}", input.label()));
        if let Input::Padded { from, over } = input {
            if *over > 0 {
                prop_assert_eq!(result, Err(ErrorCode::BadRequest), "size-refused");
            } else {
                prop_assert_eq!(result, Ok(encode(from)), "size-accepted");
            }
            return;
        }
        if !bytes.ends_with(b"\n") {
            prop_assert_eq!(result, Err(ErrorCode::BadRequest), "unterminated-refused");
            return;
        }
        match result {
            // Whatever is accepted can be said again by the encoder.
            Ok(again) => prop_assert_eq!(read(&again), Ok(again), "accepted-is-stable"),
            // An edited digit can leave a well-formed hello, so a request has
            // two valid refusals; a response has only one.
            Err(code) => prop_assert!(
                code == ErrorCode::BadRequest || (version && code == ErrorCode::UnsupportedVersion),
                "refusal-code: {code:?}"
            ),
        }
    }

    #[tear_pbt::test]
    fn tear_netd_request_reader_takes_any_bytes() {
        property(inputs(specs(), 400), |cx, input| {
            let read = |bytes: &[u8]| parse_request(bytes).map(|request| encode_request(&request));
            check_reader(cx, &input, Spec::encode, read, true);
        })
        // Caught `parse_request` without its `MAX_LINE` check.
        .example(Input::Padded {
            from: Spec::OpenTun,
            over: 1,
        })
        .check();
    }

    /// A valid response in plain values: `Response` is neither `Clone` nor
    /// comparable, and the generated values are what the decoder must return.
    #[derive(Clone, Debug)]
    enum Reply {
        Ok,
        Version(u32),
        Opened(u8),
        Error(ErrorCode),
    }

    const REPLY_CODES: [ErrorCode; 9] = [
        ErrorCode::BadRequest,
        ErrorCode::UnsupportedVersion,
        ErrorCode::NotOwned,
        ErrorCode::Limit,
        ErrorCode::InvalidAddress,
        ErrorCode::InvalidRoute,
        ErrorCode::RouteConflict,
        ErrorCode::InvalidDns,
        ErrorCode::Backend,
    ];

    impl Reply {
        fn label(&self) -> String {
            match self {
                Self::Ok => "ok".to_owned(),
                Self::Version(_) => "version".to_owned(),
                Self::Opened(_) => "opened".to_owned(),
                Self::Error(code) => format!("error:{code:?}"),
            }
        }

        fn encode(&self) -> Vec<u8> {
            encode_response(&match self {
                Self::Ok => Response::Ok,
                Self::Version(version) => Response::Version(*version),
                Self::Opened(index) => {
                    Response::Opened(TunName::parse(&format!("vpnt{index}")).unwrap())
                }
                Self::Error(code) => Response::Error(*code),
            })
        }

        /// Every decoded field against the generated value.
        fn check(&self, response: &Response) {
            match (self, response) {
                (Self::Ok, Response::Ok) => {}
                (Self::Version(sent), Response::Version(got)) => {
                    prop_assert_eq!(got, sent, "round-trip-version");
                }
                (Self::Opened(index), Response::Opened(name)) => {
                    prop_assert_eq!(name.as_str(), &format!("vpnt{index}"), "round-trip-ifname");
                }
                (Self::Error(sent), Response::Error(got)) => {
                    prop_assert_eq!(got, sent, "round-trip-error");
                }
                _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {response:?}"),
            }
        }
    }

    fn replies() -> Gen<Reply> {
        gens::frequency([
            (1, gens::constant(Reply::Ok)),
            (1, gens::u32_range(0..=u32::MAX).map(Reply::Version)),
            (1, gens::u8_range(0..=99).map(Reply::Opened)),
            (1, gens::constant_from(REPLY_CODES).map(Reply::Error)),
        ])
    }

    #[tear_pbt::test]
    fn tear_netd_response_reader_takes_any_bytes() {
        property(inputs(replies(), 400), |cx, input| {
            let read = |bytes: &[u8]| decode_response(bytes).map(|reply| encode_response(&reply));
            check_reader(cx, &input, Reply::encode, read, false);
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_netd_response_round_trips() {
        property(replies(), |cx, reply| {
            cx.collect(reply.label());
            let line = reply.encode();
            let response = decode_response(&line);
            prop_assert!(response.is_ok(), "round-trip-accepted: {response:?}");
            let response = response.unwrap();
            reply.check(&response);
            prop_assert_eq!(encode_response(&response), line, "round-trip-bytes");
        })
        .cover("ok", 0.0)
        .cover("version", 0.0)
        .cover("opened", 0.0)
        .cover("error:BadRequest", 0.0)
        .cover("error:UnsupportedVersion", 0.0)
        .cover("error:NotOwned", 0.0)
        .cover("error:Limit", 0.0)
        .cover("error:InvalidAddress", 0.0)
        .cover("error:InvalidRoute", 0.0)
        .cover("error:RouteConflict", 0.0)
        .cover("error:InvalidDns", 0.0)
        .cover("error:Backend", 0.0)
        .check();
    }

    #[tear_pbt::test]
    fn tear_netd_response_form_is_closed() {
        property((replies(), unknown_values()), |cx, (reply, value)| {
            cx.collect(reply.label());
            let line = reply.encode();
            prop_assert!(decode_response(&line).is_ok(), "closed-form-control");
            let text = std::str::from_utf8(&line).unwrap().trim_end();
            let result = decode_response(text.as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "missing-lf: {text}");
            // A blank for JSON, so only the framing rule can refuse it.
            let result = decode_response(format!("{{\n{}\n", &text[1..]).as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "inner-lf: {text}");
            // An object replaced by a list, and text after the object.
            let array = format!("[{}]", &text[1..text.len() - 1]);
            let result = decode_response(format!("{array}\n").as_bytes()).err();
            prop_assert_eq!(
                result,
                Some(ErrorCode::BadRequest),
                "array-not-object: {array}"
            );
            let result = decode_response(format!("{text} x\n").as_bytes()).err();
            prop_assert_eq!(
                result,
                Some(ErrorCode::BadRequest),
                "text-after-object: {text}"
            );
            for (rule, text) in opened_forms(text, value) {
                let result = decode_response(format!("{text}\n").as_bytes()).err();
                prop_assert_eq!(result, Some(ErrorCode::BadRequest), "{rule}: {text}");
            }
        })
        .check();
    }

    /// A response frame, then the bytes that follow it on the same stream.
    #[tear_pbt::test]
    fn tear_netd_response_frame_survives_chunks() {
        let frame = gens::frequency([
            (1, replies().map(|from| Input::Padded { from, over: 0 })),
            (3, inputs(replies(), 400)),
        ]);
        let tail = gens::vec(gens::u8_range(0..=255), 0..=8);
        fn read_frame<R: std::io::BufRead>(reader: &mut R) -> Result<Vec<u8>, ErrorCode> {
            let line = read_line(reader).map_err(|_| ErrorCode::BadRequest)?;
            decode_response(&line).map(|response| encode_response(&response))
        }
        property((frame, tail, sizes()), |cx, (input, tail, sizes)| {
            let mut stream = input.bytes(MAX_LINE, Reply::encode);
            stream.extend(&tail);
            let mut left = &stream[..];
            let whole = read_frame(&mut left);
            let mut chunks = std::io::BufReader::with_capacity(32, Chunks::new(&stream, sizes));
            let chunked = read_frame(&mut chunks);
            prop_assert_eq!(chunked, whole, "chunks-same-result");
            let end = stream.iter().position(|&byte| byte == b'\n');
            if let Some(end) = end.filter(|&end| end < MAX_LINE) {
                prop_assert_eq!(left, &stream[end + 1..], "bytes-after-lf-stay");
            }
            cx.collect(match whole {
                Ok(_) => "accepted",
                Err(_) => "refused",
            });
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_netd_request_round_trips() {
        property(specs(), |cx, spec| {
            cx.collect(spec.label());
            let line = spec.encode();
            let request = parse_request(&line);
            prop_assert!(request.is_ok(), "round-trip-accepted: {request:?}");
            let request = request.unwrap();
            spec.check(&request);
            prop_assert_eq!(encode_request(&request), line, "round-trip-bytes");
            if let Spec::Configure(tunnel) = &spec {
                // The encoder always writes the MTU, so it is cut from the text.
                let text = String::from_utf8(line).unwrap();
                let absent = text.replacen(&format!("\"mtu\":{},", tunnel.mtu), "", 1);
                prop_assert!(!absent.contains("mtu"), "absent-mtu-control: {absent}");
                let request = parse_request(absent.as_bytes());
                prop_assert!(request.is_ok(), "absent-mtu-accepted: {request:?}");
                let expected = Tunnel {
                    mtu: 1500,
                    ..tunnel.clone()
                };
                Spec::Configure(expected).check(&request.unwrap());
            }
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_netd_request_form_is_closed() {
        property((specs(), unknown_values()), |cx, (spec, value)| {
            cx.collect(spec.label());
            let line = spec.encode();
            prop_assert!(parse_request(&line).is_ok(), "closed-form-control");
            let text = std::str::from_utf8(&line).unwrap().trim_end();
            let result = parse_request(text.as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "missing-lf: {text}");
            // A blank for JSON, so only the framing rule can refuse it.
            let result = parse_request(format!("{{\n{}\n", &text[1..]).as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "inner-lf: {text}");
            for (rule, text) in opened_forms(text, value) {
                let result = parse_request(format!("{text}\n").as_bytes()).err();
                prop_assert_eq!(result, Some(ErrorCode::BadRequest), "{rule}: {text}");
            }
        })
        .check();
    }
}
