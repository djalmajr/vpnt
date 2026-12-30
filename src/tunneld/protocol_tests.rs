use super::*;
use std::{
    io::Write,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

const HELLO: &[u8] = b"{\"op\":\"hello\",\"version\":1}\n";
const STATUS: &[u8] = b"{\"op\":\"status\"}\n";
const STOP: &[u8] = b"{\"op\":\"stop\"}\n";
const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn ipsec(host: &str, port: u32, username: &str, networks: serde_json::Value) -> Vec<u8> {
    let mut json = serde_json::to_vec(&serde_json::json!({
        "op": "prepare_ipsec", "endpoint": {"host": host, "port": port},
        "username": username, "networks": networks,
    }))
    .unwrap();
    json.push(b'\n');
    json
}

fn fortinet(username: &str, pin: &str) -> Vec<u8> {
    let mut json = serde_json::to_vec(&serde_json::json!({
        "op": "prepare_fortinet", "endpoint": {"host": "vpn.example", "port": 443},
        "username": username, "certificate_sha256": pin,
    }))
    .unwrap();
    json.push(b'\n');
    json
}

fn networks(cidr: &[(&str, u8)]) -> serde_json::Value {
    serde_json::Value::Array(
        cidr.iter()
            .map(|(network, prefix)| serde_json::json!({"network": network, "prefix": prefix}))
            .collect(),
    )
}

/// The properties below use the constant, so the number itself is fixed here.
#[test]
fn line_limit_is_16_kib() {
    assert_eq!(MAX_LINE, 16_384);
}

#[test]
fn validates_host_port_and_user_limits() {
    let routes = networks(&[("10.8.0.0", 16)]);
    for host in ["vpn-1.example", "192.0.2.1", "a", &"a".repeat(63)] {
        assert!(
            decode_request(&ipsec(host, 65535, &"é".repeat(100), routes.clone())).is_ok(),
            "{host}"
        );
    }
    for host in [
        "",
        "1.2.3.004",
        "127.1",
        "0.1.2.3",
        "127.0.0.1",
        "169.254.0.1",
        "224.0.0.1",
        "240.1.2.3",
        "255.255.255.255",
        "a.",
        "-foo",
        "bar-",
        "A",
        "a..b",
        "a_b",
        "a:443",
        "https://a",
        "a\n",
        "a\0",
        "é",
        &"a".repeat(64),
    ] {
        assert_eq!(
            decode_request(&ipsec(host, 500, "user", routes.clone())).unwrap_err(),
            ErrorCode::BadRequest,
            "{host:?}"
        );
    }
    let max_host = [63, 63, 63, 61].map(|length| "a".repeat(length)).join(".");
    assert!(decode_request(&ipsec(&max_host, 1, "user", routes.clone())).is_ok());
    assert!(decode_request(&ipsec(&(max_host + "a"), 1, "user", routes.clone())).is_err());
    for port in [0, 65536] {
        assert!(decode_request(&ipsec("vpn.example", port, "user", routes.clone())).is_err());
    }
    for username in [
        "",
        "line\n",
        "cr\r",
        "user\0",
        "user\u{0085}",
        &"é".repeat(101),
    ] {
        assert!(decode_request(&ipsec("vpn.example", 500, username, routes.clone())).is_err());
    }
    assert!(decode_request(&fortinet(&"é".repeat(32), PIN)).is_ok());
    assert!(decode_request(&fortinet(&"é".repeat(33), PIN)).is_err());
}

#[test]
fn validates_canonical_non_overlapping_routes_and_pin() {
    assert!(
        decode_request(&ipsec(
            "vpn.example",
            500,
            "u",
            networks(&[("10.0.0.0", 8), ("192.0.2.1", 32)])
        ))
        .is_ok()
    );
    for routes in [
        vec![],
        vec![("10.1.0.0", 8)],
        vec![("10.0.0.0", 7)],
        vec![("10.0.0.0", 33)],
        vec![("10.0.0.0", 8), ("10.0.0.0", 8)],
        vec![("10.1.0.0", 16), ("10.0.0.0", 8)],
        vec![("0.0.0.0", 8)],
        vec![("127.0.0.0", 8)],
        vec![("169.0.0.0", 8)],
        vec![("169.254.0.0", 16)],
        vec![("224.0.0.0", 8)],
        vec![("240.0.0.0", 8)],
        vec![("255.255.255.255", 32)],
        vec![("192.000.2.1", 32)],
    ] {
        assert!(
            decode_request(&ipsec("vpn.example", 500, "u", networks(&routes))).is_err(),
            "{routes:?}"
        );
    }
    let many: Vec<_> = (1..=65).map(|n| format!("192.0.2.{n}")).collect();
    let routes: Vec<_> = many.iter().map(|n| (n.as_str(), 32)).collect();
    assert!(decode_request(&ipsec("vpn.example", 500, "u", networks(&routes[..64]))).is_ok());
    assert!(decode_request(&ipsec("vpn.example", 500, "u", networks(&routes))).is_err());

    let Request::PrepareFortinet(prepared) = decode_request(&fortinet("u", PIN)).unwrap() else {
        panic!("expected Fortinet preparation");
    };
    assert_eq!(&prepared.certificate_sha256()[..4], &[1, 35, 69, 103]);
    for invalid in [
        "",
        &PIN[..63],
        &format!("{PIN}a"),
        &PIN.to_uppercase(),
        &PIN.replace('f', "g"),
    ] {
        assert!(decode_request(&fortinet("u", invalid)).is_err());
    }
}

#[test]
fn json_frames_are_closed_and_bounded() {
    assert!(matches!(
        decode_request(HELLO),
        Ok(Request::Hello { version: VERSION })
    ));
    assert_eq!(
        decode_request(b"{\"op\":\"hello\",\"version\":3}\n").unwrap_err(),
        ErrorCode::UnsupportedVersion
    );
    for line in [
        b"{\n".as_slice(), &HELLO[..HELLO.len() - 1],
        b"{\"op\":\"hello\",\"version\":1,\"version\":1}\n",
        b"{\"op\":\"hello\",\"op\":\"hello\",\"version\":1}\n",
        b"{\"op\":\"status\",\"extra\":true}\n", b"{\"op\":\"stop\",\"extra\":true}\n",
        b"{\"op\":\"restart\"}\n", b"{\"op\":\"hello\",\"version\":\"1\"}\n",
        b"{\"op\":\"status\"}\n{\"op\":\"stop\"}\n", b"\xff\n",
        b"{\"op\":\"prepare_ipsec\",\"endpoint\":{\"host\":\"example\",\"port\":1,\"port\":1},\"username\":\"u\",\"networks\":[{\"network\":\"10.0.0.0\",\"prefix\":8}]}\n",
        b"{\"op\":\"prepare_ipsec\",\"endpoint\":{\"host\":\"example\",\"port\":1},\"username\":\"u\",\"networks\":[{\"network\":\"10.0.0.0\",\"prefix\":8,\"extra\":1}]}\n",
    ] {
        assert_eq!(decode_request(line).unwrap_err(), ErrorCode::BadRequest, "{line:?}");
    }
    let mut line = STATUS[..STATUS.len() - 1].to_vec();
    line.resize(MAX_LINE - 1, b' ');
    line.push(b'\n');
    assert!(matches!(decode_request(&line), Ok(Request::Status {})));
    line.insert(line.len() - 1, b' ');
    assert!(decode_request(&line).is_err());
    for line in [
        b"{\"op\":\"prepared\",\"text\":\"no\"}\n".as_slice(),
        b"{\"op\":\"status\",\"state\":\"unknown\"}\n",
        b"{\"op\":\"error\",\"code\":\"unknown\"}\n",
        b"{\"op\":\"version\",\"version\":1,\"version\":1}\n",
    ] {
        assert!(decode_response(line).is_err(), "{line:?}");
    }
    assert!(matches!(
        decode_response(b"{\"op\":\"error\",\"code\":\"busy\"}\n"),
        Ok(Response::Error {
            code: ErrorCode::Busy
        })
    ));
}

#[test]
fn tunnel_lease_present_is_a_fixed_category_on_the_wire() {
    let bytes = serde_json::to_vec(&Response::Error {
        code: ErrorCode::TunnelLeasePresent,
    })
    .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text, r#"{"op":"error","code":"tunnel_lease_present"}"#);
    let mut line = text.into_bytes();
    line.push(b'\n');
    let response = decode_response(&line).unwrap();
    assert!(matches!(
        response,
        Response::Error {
            code: ErrorCode::TunnelLeasePresent
        }
    ));
}

#[test]
fn fortinet_route_conflict_is_a_fixed_category_on_the_wire() {
    let bytes = serde_json::to_vec(&Response::Error {
        code: ErrorCode::FortinetRouteConflict,
    })
    .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text, r#"{"op":"error","code":"fortinet_route_conflict"}"#);
    let mut line = text.into_bytes();
    line.push(b'\n');
    let response = decode_response(&line).unwrap();
    assert!(matches!(
        response,
        Response::Error {
            code: ErrorCode::FortinetRouteConflict
        }
    ));
}

#[test]
fn credentials_rejected_is_a_fixed_category_on_the_wire() {
    let bytes = serde_json::to_vec(&Response::Error {
        code: ErrorCode::CredentialsRejected,
    })
    .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text, r#"{"op":"error","code":"credentials_rejected"}"#);
    let mut line = text.into_bytes();
    line.push(b'\n');
    let response = decode_response(&line).unwrap();
    assert!(matches!(
        response,
        Response::Error {
            code: ErrorCode::CredentialsRejected
        }
    ));
}

#[test]
fn fortinet_login_interrupted_is_a_fixed_category_on_the_wire() {
    let bytes = serde_json::to_vec(&Response::Error {
        code: ErrorCode::FortinetLoginInterrupted,
    })
    .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(
        text,
        r#"{"op":"error","code":"fortinet_login_interrupted"}"#
    );
    let mut line = text.into_bytes();
    line.push(b'\n');
    let response = decode_response(&line).unwrap();
    assert!(matches!(
        response,
        Response::Error {
            code: ErrorCode::FortinetLoginInterrupted
        }
    ));
}

fn assert_named_object<T: serde::de::DeserializeOwned>(
    fields: &str,
    sequence: &str,
    duplicate: &str,
) {
    assert!(serde_json::from_str::<T>(&format!("{{{fields}}}")).is_ok());
    for invalid in [
        sequence.to_owned(),
        format!("{{{fields},{duplicate}}}"),
        format!(r#"{{{fields},"extra":1}}"#),
    ] {
        assert!(serde_json::from_str::<T>(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn endpoint_requires_named_fields() {
    assert_named_object::<Endpoint>(
        r#""host":"vpn.example","port":443"#,
        r#"["vpn.example",443]"#,
        r#""port":443"#,
    );
}

#[test]
fn cidr_requires_named_fields() {
    assert_named_object::<CidrV4>(
        r#""network":"10.0.0.0","prefix":8"#,
        r#"["10.0.0.0",8]"#,
        r#""prefix":8"#,
    );
}

#[test]
fn ipsec_preparation_requires_named_fields() {
    let endpoint = r#"{"host":"vpn.example","port":500}"#;
    let routes = r#"[{"network":"10.0.0.0","prefix":8}]"#;
    assert_named_object::<IpsecRequest>(
        &format!(r#""endpoint":{endpoint},"username":"u","networks":{routes}"#),
        &format!(r#"[{endpoint},"u",{routes}]"#),
        r#""username":"u""#,
    );
}

#[test]
fn fortinet_preparation_requires_named_fields() {
    let endpoint = r#"{"host":"vpn.example","port":443}"#;
    assert_named_object::<FortinetRequest>(
        &format!(r#""endpoint":{endpoint},"username":"u","certificate_sha256":"{PIN}""#),
        &format!(r#"[{endpoint},"u","{PIN}"]"#),
        r#""username":"u""#,
    );
}

#[test]
fn request_rejects_sequences_in_nested_objects() {
    let routes = networks(&[("10.0.0.0", 8), ("192.0.2.1", 32)]);
    let request = ipsec("vpn.example", 500, "u", routes.clone());
    assert!(decode_request(&request).is_ok());
    for index in 0..2 {
        let mut routes = routes.clone();
        routes[index] = serde_json::json!([routes[index]["network"], routes[index]["prefix"]]);
        let request = ipsec("vpn.example", 500, "u", routes);
        assert_eq!(decode_request(&request).unwrap_err(), ErrorCode::BadRequest);
    }
    for request in [request, fortinet("u", PIN)] {
        assert!(decode_request(&request).is_ok());
        let mut request: serde_json::Value = serde_json::from_slice(&request).unwrap();
        request["endpoint"] = serde_json::json!(["vpn.example", request["endpoint"]["port"]]);
        assert_eq!(
            decode_request(format!("{request}\n").as_bytes()).unwrap_err(),
            ErrorCode::BadRequest
        );
    }
}

#[test]
fn control_requests_require_named_fields() {
    assert_named_object::<Request>(
        r#""op":"hello","version":1"#,
        r#"["hello",1]"#,
        r#""version":1"#,
    );
    assert!(decode_request(STATUS).is_ok());
    assert!(decode_request(b"[\"status\"]\n").is_err());
}

#[test]
fn control_responses_require_named_fields() {
    assert_named_object::<Response>(
        r#""op":"version","version":1"#,
        r#"["version",1]"#,
        r#""version":1"#,
    );
    assert!(decode_response(b"{\"op\":\"prepared\"}\n").is_ok());
    assert!(decode_response(b"[\"prepared\"]\n").is_err());
}

fn begin(request: &[u8]) -> (UnixStream, ServerDecoder) {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    let mut decoder = ServerDecoder::new(reader);
    writer.write_all(&[HELLO, request].concat()).unwrap();
    decoder.hello(deadline()).unwrap();
    decoder.prepare(deadline()).unwrap();
    (writer, decoder)
}

#[test]
fn rejects_frames_outside_the_current_phase() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    let mut decoder = ServerDecoder::new(reader);
    writer.write_all(STATUS).unwrap();
    assert!(matches!(
        decoder.hello(deadline()),
        Err(FrameError::Protocol(ErrorCode::BadRequest))
    ));

    let request = fortinet("u", PIN);
    let (mut writer, mut decoder) = begin(&request);
    writer.write_all(b"\0\x01p").unwrap();
    assert!(decoder.credentials(deadline()).is_err());

    let (mut writer, mut decoder) = begin(&request);
    writer.write_all(b"\0\x01p").unwrap();
    assert!(matches!(
        decoder.prepared(deadline()),
        Err(FrameError::Protocol(ErrorCode::BadRequest))
    ));
    assert!(decoder.credentials(deadline()).is_err());

    let (mut writer, mut decoder) = begin(&request);
    writer.write_all(&request).unwrap();
    assert!(matches!(
        decoder.prepared(deadline()),
        Err(FrameError::Protocol(ErrorCode::BadRequest))
    ));

    let (mut writer, mut decoder) = begin(&request);
    decoder.prepared(deadline()).unwrap();
    writer
        .write_all(&[b"\0\x01p".as_slice(), &request].concat())
        .unwrap();
    let _credentials = decoder.credentials(deadline()).unwrap();
    assert!(decoder.command(deadline()).is_err());
}

#[test]
fn rejects_malformed_credentials() {
    let request = fortinet("u", PIN);
    for frame in [
        b"".as_slice(),
        b"\0",
        b"\0\x02p",
        b"\0\0",
        b"\x01\x01",
        b"\0\x01\r",
        b"\0\x01\n",
        b"\0\x01\0",
        b"\0\x01\xff",
        STATUS,
    ] {
        let (mut writer, mut decoder) = begin(&request);
        decoder.prepared(deadline()).unwrap();
        writer.write_all(frame).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(decoder.credentials(deadline()).is_err(), "{frame:?}");
    }
    let request_ipsec = ipsec("vpn.example", 500, "u", networks(&[("10.0.0.0", 8)]));
    for frame in [b"\0\x01p".as_slice(), b"\0\x01p\x10\x01", b"\x10\x01"] {
        let (mut writer, mut decoder) = begin(&request_ipsec);
        decoder.prepared(deadline()).unwrap();
        writer.write_all(frame).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(decoder.credentials(deadline()).is_err(), "{frame:?}");
    }
}

#[test]
fn rejects_followup_bytes_at_command_for_both_write_patterns() {
    let request = fortinet("u", PIN);
    let frame = b"\0\x01p";
    for extra in [b"!".as_slice(), b"\0\x01q"] {
        let invalid_command = [extra, STATUS].concat();
        for coalesced in [false, true] {
            let (mut writer, mut decoder) = begin(&request);
            decoder.prepared(deadline()).unwrap();
            if coalesced {
                writer
                    .write_all(&[frame, &invalid_command[..]].concat())
                    .unwrap();
            } else {
                for byte in frame {
                    writer.write_all(&[*byte]).unwrap();
                }
            }
            let credentials = decoder.credentials(deadline()).unwrap();
            assert_eq!(credentials.password(), "p");
            assert_eq!(credentials.psk(), None);
            if !coalesced {
                for byte in &invalid_command {
                    writer.write_all(&[*byte]).unwrap();
                }
            }
            assert_eq!(
                decoder.command(deadline()).unwrap_err(),
                FrameError::Protocol(ErrorCode::BadRequest)
            );
        }
    }
}

#[test]
fn handles_coalesced_and_byte_fragmented_frames() {
    for request in [
        fortinet("u", PIN),
        ipsec("vpn.example", 500, "u", networks(&[("10.0.0.0", 8)])),
    ] {
        let (mut writer, mut decoder) = begin(&request);
        decoder.prepared(deadline()).unwrap();
        let is_ipsec = matches!(decode_request(&request), Ok(Request::PrepareIpsec(_)));
        let mut wire = b"\0\x01p".to_vec();
        if is_ipsec {
            wire.extend_from_slice(b"\0\x01q");
        }
        wire.extend_from_slice(STATUS);
        wire.extend_from_slice(STOP);
        std::thread::scope(|scope| {
            let sender = scope.spawn(move || {
                if is_ipsec {
                    for byte in wire {
                        writer.write_all(&[byte]).unwrap();
                    }
                } else {
                    writer.write_all(&wire).unwrap();
                }
            });
            let credentials = decoder.credentials(deadline()).unwrap();
            assert_eq!(credentials.password(), "p");
            assert_eq!(credentials.psk(), is_ipsec.then_some("q"));
            let debug = format!("{credentials:?}");
            assert_eq!(debug, "Credentials([redacted])");
            assert_eq!(decoder.command(deadline()).unwrap(), Command::Status);
            assert_eq!(decoder.command(deadline()).unwrap(), Command::Stop);
            sender.join().unwrap();
        });
    }
}

#[test]
fn deadline_expires_after_partial_read() {
    for credential in [false, true] {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let mut decoder = ServerDecoder::new(reader);
        if credential {
            writer
                .write_all(&[HELLO, &fortinet("u", PIN)].concat())
                .unwrap();
            decoder.hello(deadline()).unwrap();
            decoder.prepare(deadline()).unwrap();
            decoder.prepared(deadline()).unwrap();
        }
        writer
            .write_all(if credential { b"\0\x04p" } else { b"{\"op\":" })
            .unwrap();
        let expires = Instant::now() + Duration::from_millis(30);
        let error = if credential {
            decoder.credentials(expires).unwrap_err()
        } else {
            decoder.hello(expires).unwrap_err()
        };
        assert!(
            matches!(error, FrameError::Io(std::io::ErrorKind::TimedOut)),
            "{error:?}"
        );
        assert!(Instant::now() >= expires);
    }
}

#[test]
fn accepts_credential_limits_and_reports_partial_write() {
    for (credentials, backend) in [
        (
            Credentials::ipsec(&"é".repeat(2048), &"s".repeat(4096)).unwrap(),
            Backend::Ipsec,
        ),
        (
            Credentials::fortinet(&"é".repeat(128)).unwrap(),
            Backend::Fortinet,
        ),
    ] {
        let mut writer = Zeroizing::new(Vec::new());
        credentials.write(&mut *writer).unwrap();
        let decoded = Credentials::read(&mut writer.as_slice(), backend).unwrap();
        assert_eq!(decoded.password(), credentials.password());
        assert_eq!(decoded.psk(), credentials.psk());

        // A bounded writer accepts the header and part of the password,
        // then returns WriteZero. No subsequent field can be sent.
        let mut space = Zeroizing::new([0; 3]);
        let mut remaining = space.as_mut_slice();
        assert_eq!(
            credentials.write(&mut remaining),
            Err(FrameError::Io(io::ErrorKind::WriteZero))
        );
        assert_eq!(space[2], 0xc3);
    }
    assert!(Credentials::ipsec(&"p".repeat(4097), "s").is_err());
    assert!(Credentials::ipsec("p", &"s".repeat(4097)).is_err());
    assert!(Credentials::fortinet(&"p".repeat(257)).is_err());
    for value in ["", "\r", "\n", "\0"] {
        assert!(Credentials::ipsec(value, "s").is_err());
        assert!(Credentials::ipsec("p", value).is_err());
        assert!(Credentials::fortinet(value).is_err());
    }
}

#[test]
fn version_two_hello_and_cleanup_status_are_strict() {
    assert!(decode_request(b"{\"op\":\"hello\",\"version\":2}\n").is_ok());
    assert!(
        decode_request(
            b"{\"op\":\"cleanup_status\",\"generation\":\"0123456789abcdef0123456789abcdef\"}\n"
        )
        .is_ok()
    );
    for invalid in ["../generation", "0123456789ABCDEF0123456789ABCDEF", "", "0"] {
        let request = format!("{{\"op\":\"cleanup_status\",\"generation\":\"{invalid}\"}}\n");
        assert_eq!(
            decode_request(request.as_bytes()).unwrap_err(),
            ErrorCode::BadRequest
        );
    }
    for malformed in [
        b"{\"op\":\"cleanup_status\",\"generation\":[]}\n".as_slice(),
        b"{\"op\":\"cleanup_status\"}\n",
        b"{\"op\":\"cleanup_status\",\"generation\":\"0123456789abcdef0123456789abcdef\",\"path\":\"/run\"}\n",
    ] {
        assert_eq!(decode_request(malformed).unwrap_err(), ErrorCode::BadRequest);
    }
    let mut prepared = Vec::new();
    write_control(&mut prepared, &Response::Prepared { generation: None }).unwrap();
    assert_eq!(prepared, b"{\"op\":\"prepared\"}\n");
    assert!(decode_response(b"{\"op\":\"prepared\",\"generation\":null}\n").is_err());
}

#[test]
fn confirm_is_an_active_v2_command_and_preserves_v1_status_and_stop() {
    for version in [VERSION, CLEANUP_VERSION] {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let mut decoder = ServerDecoder::new(reader);
        write_control(&mut writer, &Request::Hello { version }).unwrap();
        decoder.hello(deadline()).unwrap();
        writer.write_all(&fortinet("u", PIN)).unwrap();
        decoder.prepare(deadline()).unwrap();
        let generation = (version == CLEANUP_VERSION)
            .then(|| Generation::parse("0123456789abcdef0123456789abcdef".into()).unwrap());
        decoder.acknowledge(generation, deadline()).unwrap();
        Credentials::fortinet("fixture")
            .unwrap()
            .write(&mut writer)
            .unwrap();
        decoder.credentials(deadline()).unwrap();
        writer.write_all(STATUS).unwrap();
        assert_eq!(decoder.command(deadline()).unwrap(), Command::Status);
        if version == VERSION {
            writer.write_all(STOP).unwrap();
            assert_eq!(decoder.command(deadline()).unwrap(), Command::Stop);
        }
        write_control(&mut writer, &Request::Confirm { expires_ms: 42 }).unwrap();
        if version == CLEANUP_VERSION {
            assert_eq!(decoder.command(deadline()).unwrap(), Command::Confirm(42));
        } else {
            assert_eq!(
                decoder.command(deadline()),
                Err(ErrorCode::BadRequest.into())
            );
        }
    }
}

#[test]
fn v2_ready_binding_has_a_generation_nonzero_index_and_bounded_ipv4_scope() {
    let frame = |ifindex, local: &str, routes: serde_json::Value| {
        let value = serde_json::json!({
            "op": "network_ready",
            "binding": {
                "generation": "0123456789abcdef0123456789abcdef",
                "ifindex": ifindex,
                "local": local,
                "routes": routes,
            }
        });
        format!("{value}\n")
    };
    let scope = serde_json::json!([{"network": "10.20.0.0", "prefix": 16}]);
    let routes = |count| {
        serde_json::Value::Array(
            (0..count)
                .map(|i| serde_json::json!({"network": format!("10.20.0.{i}"), "prefix": 32}))
                .collect(),
        )
    };
    let largest = frame(7, "10.99.0.2", routes(64));
    assert!(largest.len() <= MAX_LINE);
    assert!(decode_response(largest.as_bytes()).is_ok());
    let mut legacy = Vec::new();
    write_control(
        &mut legacy,
        &Response::Status {
            state: State::NetworkReady,
        },
    )
    .unwrap();
    assert_eq!(legacy, b"{\"op\":\"status\",\"state\":\"network_ready\"}\n");
    assert!(decode_response(frame(7, "10.99.0.2", scope.clone()).as_bytes()).is_ok());
    for invalid in [
        frame(0, "10.99.0.2", scope.clone()),
        frame(7, "::1", scope.clone()),
        frame(7, "0.0.0.0", scope.clone()),
        frame(
            7,
            "10.99.0.2",
            serde_json::json!([{"network":"169.254.2.1", "prefix":32}]),
        ),
        frame(7, "10.99.0.2", routes(65)),
    ] {
        assert!(decode_response(invalid.as_bytes()).is_err());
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
        Ipsec(Target, Vec<(u8, u8)>),
        Fortinet(Target, u8),
        Status,
        Confirm(u64),
        Stop,
        CleanupStatus(u8),
    }

    #[derive(Clone, Debug)]
    struct Target {
        host: &'static str,
        port: u16,
        username: String,
    }

    impl Target {
        fn endpoint(&self) -> Endpoint {
            Endpoint::new(self.host.to_owned(), self.port).unwrap()
        }

        fn check(&self, endpoint: &Endpoint, username: &str) {
            prop_assert_eq!(endpoint.host(), self.host, "round-trip-host");
            prop_assert_eq!(endpoint.port(), self.port, "round-trip-port");
            prop_assert_eq!(username, self.username, "round-trip-username");
        }
    }

    fn generation(byte: u8) -> Generation {
        Generation::parse(format!("{byte:02x}").repeat(16)).unwrap()
    }

    fn cidrs(networks: &[(u8, u8)]) -> Vec<CidrV4> {
        networks
            .iter()
            .map(|&(net, prefix)| CidrV4::new(Ipv4Addr::new(10, net, 0, 0), prefix).unwrap())
            .collect()
    }

    fn control(message: &impl Serialize) -> Vec<u8> {
        let mut line = Vec::new();
        write_control(&mut line, message).unwrap();
        line
    }

    impl Spec {
        fn label(&self) -> &'static str {
            match self {
                Self::Hello(_) => "hello",
                Self::Ipsec(..) => "prepare_ipsec",
                Self::Fortinet(..) => "prepare_fortinet",
                Self::Status => "status",
                Self::Confirm(_) => "confirm",
                Self::Stop => "stop",
                Self::CleanupStatus(_) => "cleanup_status",
            }
        }

        fn encode(&self) -> Vec<u8> {
            control(&match self {
                Self::Hello(version) => Request::Hello { version: *version },
                Self::Ipsec(target, networks) => Request::PrepareIpsec(
                    IpsecRequest::new(target.endpoint(), target.username.clone(), cidrs(networks))
                        .unwrap(),
                ),
                Self::Fortinet(target, pin) => Request::PrepareFortinet(
                    FortinetRequest::new(target.endpoint(), target.username.clone(), [*pin; 32])
                        .unwrap(),
                ),
                Self::Status => Request::Status {},
                Self::Confirm(expires_ms) => Request::Confirm {
                    expires_ms: *expires_ms,
                },
                Self::Stop => Request::Stop {},
                Self::CleanupStatus(byte) => Request::CleanupStatus {
                    generation: generation(*byte),
                },
            })
        }

        /// Every decoded field against the generated value.
        fn check(&self, request: &Request) {
            match (self, request) {
                (Self::Hello(sent), Request::Hello { version }) => {
                    prop_assert_eq!(version, sent, "round-trip-version");
                }
                (Self::Ipsec(target, networks), Request::PrepareIpsec(request)) => {
                    target.check(request.endpoint(), request.username());
                    prop_assert_eq!(request.networks(), cidrs(networks), "round-trip-networks");
                }
                (Self::Fortinet(target, pin), Request::PrepareFortinet(request)) => {
                    target.check(request.endpoint(), request.username());
                    prop_assert_eq!(request.certificate_sha256(), &[*pin; 32], "round-trip-pin");
                }
                (Self::Confirm(sent), Request::Confirm { expires_ms }) => {
                    prop_assert_eq!(expires_ms, sent, "round-trip-expires");
                }
                (Self::CleanupStatus(byte), Request::CleanupStatus { generation: got }) => {
                    prop_assert_eq!(got, &generation(*byte), "round-trip-generation");
                }
                (Self::Status, Request::Status {}) | (Self::Stop, Request::Stop {}) => {}
                _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {request:?}"),
            }
        }
    }

    /// Unique `10.<n>.0.0/16..=18` networks, which never overlap.
    fn networks(minimum: usize) -> Gen<Vec<(u8, u8)>> {
        let network = gens::tuple((gens::u8_range(0..=5), gens::u8_range(16..=18)));
        gens::unique_vec_by(network, minimum..=3, |network: &(u8, u8)| network.0)
    }

    fn specs() -> Gen<Spec> {
        let target = || {
            gens::tuple((
                gens::constant_from(["vpn.example", "192.0.2.1", "a-1.test"]),
                gens::u16_range(1..=u16::MAX),
                gens::string_of(
                    gens::constant_from(['a', '"', '\\', 'é', '{', '}', ',', ':', ' ']),
                    1..=8,
                ),
            ))
            .map(|(host, port, username)| Target {
                host,
                port,
                username,
            })
        };
        gens::frequency([
            (1, gens::u32_range(1..=2).map(Spec::Hello)),
            (
                3,
                gens::tuple((target(), networks(1)))
                    .map(|(target, nets)| Spec::Ipsec(target, nets)),
            ),
            (
                3,
                gens::tuple((target(), gens::u8_range(0..=255)))
                    .map(|(target, pin)| Spec::Fortinet(target, pin)),
            ),
            (1, gens::constant(Spec::Status)),
            (1, gens::u64_range(0..=u64::MAX).map(Spec::Confirm)),
            (1, gens::constant(Spec::Stop)),
            (1, gens::u8_range(0..=255).map(Spec::CleanupStatus)),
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
    fn tear_tunneld_request_reader_takes_any_bytes() {
        property(inputs(specs(), 400), |cx, input| {
            let read = |bytes: &[u8]| decode_request(bytes).map(|request| control(&request));
            check_reader(cx, &input, Spec::encode, read, true);
        })
        .check();
    }

    /// A valid response in plain values: `Response` is neither `Clone` nor
    /// comparable, and the generated values are what the decoder must return.
    /// `Prepared` carries a generation on the v2 shape and none on v1.
    #[derive(Clone, Debug)]
    enum Reply {
        Version(u32),
        Prepared(Option<u8>),
        CleanupStatus(CleanupState),
        NetworkReady(u8, u32, Vec<(u8, u8)>),
        Status(State),
        Error(ErrorCode),
    }

    const REPLY_CODES: [ErrorCode; 14] = [
        ErrorCode::BadRequest,
        ErrorCode::UnsupportedVersion,
        ErrorCode::PermissionDenied,
        ErrorCode::Busy,
        ErrorCode::MissingProgram,
        ErrorCode::Timeout,
        ErrorCode::Backend,
        ErrorCode::CleanupPending,
        ErrorCode::PolicyReapprovalRequired,
        ErrorCode::FortinetLocalAddressDenied,
        ErrorCode::FortinetRouteConflict,
        ErrorCode::TunnelLeasePresent,
        ErrorCode::CredentialsRejected,
        ErrorCode::FortinetLoginInterrupted,
    ];

    fn probe_binding(byte: u8, ifindex: u32, routes: &[(u8, u8)]) -> ProbeBinding {
        let local = Ipv4Addr::new(10, 9, 0, 2);
        ProbeBinding::new(generation(byte), ifindex, local, cidrs(routes)).unwrap()
    }

    impl Reply {
        fn label(&self) -> String {
            match self {
                Self::Version(_) => "version".to_owned(),
                Self::Prepared(Some(_)) => "prepared:present".to_owned(),
                Self::Prepared(None) => "prepared:absent".to_owned(),
                Self::CleanupStatus(state) => format!("cleanup:{state:?}"),
                Self::NetworkReady(..) => "network_ready".to_owned(),
                Self::Status(state) => format!("status:{state:?}"),
                Self::Error(code) => format!("error:{code:?}"),
            }
        }

        fn encode(&self) -> Vec<u8> {
            control(&match self {
                Self::Version(version) => Response::Version { version: *version },
                Self::Prepared(byte) => Response::Prepared {
                    generation: byte.map(generation),
                },
                Self::CleanupStatus(state) => Response::CleanupStatus { state: *state },
                Self::NetworkReady(byte, ifindex, routes) => Response::NetworkReady {
                    binding: probe_binding(*byte, *ifindex, routes),
                },
                Self::Status(state) => Response::Status { state: *state },
                Self::Error(code) => Response::Error { code: *code },
            })
        }

        /// Every decoded field against the generated value. The binding is
        /// compared whole, with one that never went through the encoder: a
        /// route lost in both directions still re-encodes to the same bytes.
        fn check(&self, response: &Response) {
            match (self, response) {
                (Self::Version(sent), Response::Version { version }) => {
                    prop_assert_eq!(version, sent, "round-trip-version");
                }
                (
                    Self::Prepared(Some(byte)),
                    Response::Prepared {
                        generation: Some(got),
                    },
                ) => prop_assert_eq!(got, &generation(*byte), "round-trip-generation"),
                (Self::Prepared(None), Response::Prepared { generation: None }) => {}
                (Self::CleanupStatus(sent), Response::CleanupStatus { state }) => {
                    prop_assert_eq!(state, sent, "round-trip-state")
                }
                (Self::NetworkReady(byte, ifindex, routes), Response::NetworkReady { binding }) => {
                    prop_assert_eq!(
                        binding,
                        &probe_binding(*byte, *ifindex, routes),
                        "round-trip-binding"
                    );
                }
                (Self::Status(sent), Response::Status { state }) => {
                    prop_assert_eq!(state, sent, "round-trip-state");
                }
                (Self::Error(sent), Response::Error { code }) => {
                    prop_assert_eq!(code, sent, "round-trip-error");
                }
                _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {response:?}"),
            }
        }
    }

    fn replies() -> Gen<Reply> {
        gens::frequency([
            (1, gens::u32_range(0..=u32::MAX).map(Reply::Version)),
            (
                1,
                gens::option(gens::u8_range(0..=255)).map(Reply::Prepared),
            ),
            (
                1,
                gens::constant_from([
                    CleanupState::Pending,
                    CleanupState::Stopped,
                    CleanupState::Unknown,
                ])
                .map(Reply::CleanupStatus),
            ),
            (
                1,
                gens::tuple((
                    gens::u8_range(0..=255),
                    gens::u32_range(1..=u32::MAX),
                    networks(0),
                ))
                .map(|(byte, ifindex, routes)| Reply::NetworkReady(byte, ifindex, routes)),
            ),
            (
                1,
                gens::constant_from([
                    State::Prepared,
                    State::Starting,
                    State::NetworkReady,
                    State::Stopping,
                    State::Stopped,
                    State::CleanupPending,
                ])
                .map(Reply::Status),
            ),
            (1, gens::constant_from(REPLY_CODES).map(Reply::Error)),
        ])
    }

    #[tear_pbt::test]
    fn tear_tunneld_response_reader_takes_any_bytes() {
        property(inputs(replies(), 400), |cx, input| {
            let read = |bytes: &[u8]| decode_response(bytes).map(|reply| control(&reply));
            check_reader(cx, &input, Reply::encode, read, false);
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_tunneld_response_round_trips() {
        property(replies(), |cx, reply| {
            cx.collect(reply.label());
            let line = reply.encode();
            let response = decode_response(&line);
            prop_assert!(response.is_ok(), "round-trip-accepted: {response:?}");
            let response = response.unwrap();
            reply.check(&response);
            prop_assert_eq!(control(&response), line, "round-trip-bytes");
        })
        .cover("version", 0.0)
        .cover("prepared:present", 0.0)
        .cover("prepared:absent", 0.0)
        .cover("cleanup:Pending", 0.0)
        .cover("cleanup:Stopped", 0.0)
        .cover("cleanup:Unknown", 0.0)
        .cover("network_ready", 0.0)
        .cover("status:Prepared", 0.0)
        .cover("status:Starting", 0.0)
        .cover("status:NetworkReady", 0.0)
        .cover("status:Stopping", 0.0)
        .cover("status:Stopped", 0.0)
        .cover("status:CleanupPending", 0.0)
        .cover("error:BadRequest", 0.0)
        .cover("error:UnsupportedVersion", 0.0)
        .cover("error:PermissionDenied", 0.0)
        .cover("error:Busy", 0.0)
        .cover("error:MissingProgram", 0.0)
        .cover("error:Timeout", 0.0)
        .cover("error:Backend", 0.0)
        .cover("error:CleanupPending", 0.0)
        .cover("error:PolicyReapprovalRequired", 0.0)
        .cover("error:FortinetLocalAddressDenied", 0.0)
        .cover("error:FortinetRouteConflict", 0.0)
        .cover("error:TunnelLeasePresent", 0.0)
        .cover("error:CredentialsRejected", 0.0)
        .cover("error:FortinetLoginInterrupted", 0.0)
        .check();
    }

    #[tear_pbt::test]
    fn tear_tunneld_response_form_is_closed() {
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
    fn tear_tunneld_response_frame_survives_chunks() {
        let frame = gens::frequency([
            (1, replies().map(|from| Input::Padded { from, over: 0 })),
            (3, inputs(replies(), 400)),
        ]);
        let tail = gens::vec(gens::u8_range(0..=255), 0..=8);
        property((frame, tail, sizes()), |cx, (input, tail, sizes)| {
            let mut stream = input.bytes(MAX_LINE, Reply::encode);
            stream.extend(&tail);
            let read = |reader: &mut dyn Read| {
                read_control(&mut { reader }, decode_response).map(|response| control(&response))
            };
            let mut left = &stream[..];
            let whole = read(&mut left);
            let mut chunks = Chunks::new(&stream, sizes);
            let chunked = read(&mut chunks);
            prop_assert_eq!(chunked, whole, "chunks-same-result");
            prop_assert_eq!(chunks.left, left, "chunks-same-position");

            let end = stream.iter().position(|&byte| byte == b'\n');
            let (label, expected) = match end {
                Some(end) if end < MAX_LINE => {
                    prop_assert_eq!(left, &stream[end + 1..], "bytes-after-lf-stay");
                    let line = &stream[..=end];
                    let direct = decode_response(line).map(|response| control(&response));
                    let label = if direct.is_ok() {
                        "accepted"
                    } else {
                        "refused"
                    };
                    (label, direct.map_err(FrameError::from))
                }
                None if stream.len() < MAX_LINE => {
                    ("no LF", Err(FrameError::Io(io::ErrorKind::UnexpectedEof)))
                }
                _ => ("too long", Err(ErrorCode::BadRequest.into())),
            };
            cx.collect(label);
            prop_assert_eq!(whole, expected, "frame-result");
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_tunneld_request_round_trips() {
        property(specs(), |cx, spec| {
            cx.collect(spec.label());
            let line = spec.encode();
            let request = decode_request(&line);
            prop_assert!(request.is_ok(), "round-trip-accepted: {request:?}");
            let request = request.unwrap();
            spec.check(&request);
            prop_assert_eq!(control(&request), line, "round-trip-bytes");
        })
        .check();
    }

    #[tear_pbt::test]
    fn tear_tunneld_request_form_is_closed() {
        property((specs(), unknown_values()), |cx, (spec, value)| {
            cx.collect(spec.label());
            let line = spec.encode();
            prop_assert!(decode_request(&line).is_ok(), "closed-form-control");
            let text = std::str::from_utf8(&line).unwrap().trim_end();
            let result = decode_request(text.as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "missing-lf: {text}");
            // A blank for JSON, so only the framing rule can refuse it.
            let result = decode_request(format!("{{\n{}\n", &text[1..]).as_bytes()).err();
            prop_assert_eq!(result, Some(ErrorCode::BadRequest), "inner-lf: {text}");
            for (rule, text) in opened_forms(text, value) {
                let result = decode_request(format!("{text}\n").as_bytes()).err();
                prop_assert_eq!(result, Some(ErrorCode::BadRequest), "{rule}: {text}");
            }
        })
        .check();
    }

    /// A frame, then the bytes that follow it on the same stream.
    #[tear_pbt::test]
    fn tear_tunneld_control_frame_survives_chunks() {
        let frame = gens::frequency([
            (1, specs().map(|from| Input::Padded { from, over: 0 })),
            (3, inputs(specs(), 400)),
        ]);
        let tail = gens::vec(gens::u8_range(0..=255), 0..=8);
        property((frame, tail, sizes()), |cx, (input, tail, sizes)| {
            let mut stream = input.bytes(MAX_LINE, Spec::encode);
            stream.extend(&tail);
            let read = |reader: &mut dyn Read| {
                read_control(&mut { reader }, decode_request).map(|request| control(&request))
            };
            let mut left = &stream[..];
            let whole = read(&mut left);
            let mut chunks = Chunks::new(&stream, sizes);
            let chunked = read(&mut chunks);
            prop_assert_eq!(chunked, whole, "chunks-same-result");
            prop_assert_eq!(chunks.left, left, "chunks-same-position");

            let end = stream.iter().position(|&byte| byte == b'\n');
            let (label, expected) = match end {
                Some(end) if end < MAX_LINE => {
                    prop_assert_eq!(left, &stream[end + 1..], "bytes-after-lf-stay");
                    let line = &stream[..=end];
                    let direct = decode_request(line).map(|request| control(&request));
                    let label = if direct.is_ok() {
                        "accepted"
                    } else {
                        "refused"
                    };
                    (label, direct.map_err(FrameError::from))
                }
                None if stream.len() < MAX_LINE => {
                    ("no LF", Err(FrameError::Io(io::ErrorKind::UnexpectedEof)))
                }
                _ => ("too long", Err(ErrorCode::BadRequest.into())),
            };
            cx.collect(label);
            prop_assert_eq!(whole, expected, "frame-result");
        })
        // Caught `read_control` taking one byte past the LF.
        .example((
            Input::Padded {
                from: Spec::Hello(1),
                over: 0,
            },
            vec![0],
            vec![1],
        ))
        .check();
    }
}
