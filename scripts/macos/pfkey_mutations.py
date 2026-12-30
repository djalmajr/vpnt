#!/usr/bin/env python3
"""Defect table for check-pfkey.py, kept apart from the campaign's setup.

The campaign and check_mutation_anchors.py read this same table. Reading
it needs no archive, no download and no build: each defect is a
``(label, file, mutate, expected-test)`` entry for the test-driven cases
and a ``(label, file, mutate)`` entry for the native NAT-T cases.
"""
def replace(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after)


def mutations():
    prefix = 'connection::ipsec::pfkey::tests::'
    sa = prefix + 'sdk_sa_records_preserve_mixed_endianness_lifetimes_and_scoped_ipv6_without_key_payloads'
    policy = prefix + 'sdk_policies_preserve_requests_selectors_ranges_and_explicit_errors'
    frames = prefix + 'invalid::malformed_envelopes_and_extensions_never_publish_metadata'
    addresses = prefix + 'invalid::selectors_and_scopes_are_validated_without_normalizing_away_ambiguity'
    requests = prefix + 'invalid::malformed_policy_requests_are_rejected_as_a_whole'
    limits = prefix + 'invalid::unknown_metadata_is_marked_and_limits_do_not_drop_a_valid_prefix'
    entry = 'src/connection/ipsec/pfkey/entry.rs'
    address = 'src/connection/ipsec/pfkey/address.rs'
    wire = 'src/connection/ipsec/pfkey/wire.rs'
    cases = [
        ('wrong-pfkey-version', wire, lambda s: replace(s, 'bytes[0] != 2', 'false'), frames),
        ('message-length-unchecked', wire, lambda s: replace(s, 'usize::from(u16_at(bytes, 4)?) * 8 != bytes.len()', 'false'), frames),
        ('wrong-sad-satype', wire, lambda s: replace(s, '![2, 3, 9].contains(&bytes[3])', 'false'), frames),
        ('wrong-spd-satype', wire, lambda s: replace(s, 'kind == Kind::Spd && bytes[3] != 0', 'false'), frames),
        ('duplicate-extension-admitted', wire, lambda s: replace(s, 'map.insert(kind, ext).is_some()', '{ map.insert(kind, ext); false }'), frames),
        ('unknown-extension-type-lost', wire, lambda s: replace(s, '.filter(|k| !known.contains(k))', '.filter(|k| false && !known.contains(k))'), limits),
        ('extension-count-unbounded', wire, lambda s: replace(s, 'map.len() >= 64', 'false'), limits),
        ('current-lifetime-size-unchecked', wire, lambda s: replace(s, '2..=4 if len != 32', '2..=4 if false'), frames),
        ('malformed-key-shape-admitted', wire, lambda s: replace(s, '(8 + key_bytes).div_ceil(8) * 8 != len', 'false'), frames),
        ('reserved-refcount-rejected', wire, lambda s: replace(s, '        let kind = match bytes[1] {', '        if u16_at(bytes, 6)? != 0 { return Err(Error::Invalid); }\n        let kind = match bytes[1] {'), sa),
        ('spi-native-endian', entry, lambda s: replace(s, 'spi: wire::net32(sa, 4)?', 'spi: wire::u32_at(sa, 4)?'), sa),
        ('reqid-truncated-to-16-bits', entry, lambda s: replace(s, 'reqid: wire::u32_at(sa2, 12)?', 'reqid: u32::from(wire::u16_at(sa2, 12)?)'), sa),
        ('sa-size-unchecked', entry, lambda s: replace(s, '![16, 24].contains(&sa.len())', 'false'), frames),
        ('sa2-size-unchecked', entry, lambda s: replace(s, 'sa2.len() != 16', 'false'), frames),
        ('sa-state-unchecked', entry, lambda s: replace(s, 'sa[9] > 3', 'false'), frames),
        ('sa-mode-unchecked', entry, lambda s: replace(s, 'sa2[4] > 2', 'false'), frames),
        ('policy-extension-in-sad', entry, lambda s: replace(s, 'ext.optional(18).is_some()', 'false'), frames),
        ('sa-extension-in-spd', entry, lambda s: replace(s, '[1, 8, 9, 19].iter().any(|k| ext.optional(*k).is_some())', 'false'), frames),
        ('sockaddr-port-native-endian', address, lambda s: replace(s, 'port: wire::net16(value, 2)?', 'port: wire::u16_at(value, 2)?'), sa),
        ('sockaddr-padding-unchecked', address, lambda s: replace(s, 'bytes.len() != 8 + n.div_ceil(8) * 8', 'false'), addresses),
        ('scope-conflict-admitted', address, lambda s: replace(s, 'embedded != 0 && embedded != zone', 'false'), addresses),
        ('embedded-scope-not-cleared', address, lambda s: replace(s, '                ip[2] = 0;\n                ip[3] = 0;\n', ''), sa),
        ('range-alias-admitted', address, lambda s: replace(s, 'ext.optional(first).is_some() || ext.optional(last).is_some()', 'false'), addresses),
        ('range-protocol-unchecked', address, lambda s: replace(s, 'start.protocol != end.protocol', 'false'), addresses),
        ('range-prefix-unchecked', address, lambda s: replace(s, 'start.prefix != end.prefix', 'false'), addresses),
        ('range-order-unchecked', address, lambda s: replace(s, '(start.start.address.ip, start.start.port) > (end.start.address.ip, end.start.port)', 'false'), addresses),
        ('range-end-discarded', address, lambda s: replace(s, 'start.end = Some(end.start);', 'start.end = None;'), policy),
        ('sa-endpoint-family-unchecked', entry, lambda s: replace(s, 'source.address.ip.is_ipv4() != destination.address.ip.is_ipv4()', 'false'), addresses),
        ('selector-protocol-unchecked', entry, lambda s: replace(s, 'source.protocol != destination.protocol', 'false'), addresses),
        ('selector-family-unchecked', entry, lambda s: replace(s, 'source.start.address.ip.is_ipv4() != destination.start.address.ip.is_ipv4()', 'false'), addresses),
        ('request-length-in-words', entry, lambda s: replace(s, 'usize::from(wire::u16_at(remaining, 0)?)', 'usize::from(wire::u16_at(remaining, 0)?) * 8'), policy),
        ('request-count-unbounded', entry, lambda s: replace(s, 'requests.len() >= 64', 'false'), limits),
        ('request-protocol-unchecked', entry, lambda s: replace(s, '![50, 51, 108].contains(&protocol)', 'false'), requests),
        ('request-mode-unchecked', entry, lambda s: replace(s, '![1, 2].contains(&r[4])', 'false'), requests),
        ('request-level-unchecked', entry, lambda s: replace(s, 'r[5] > 3', 'false'), requests),
        ('transport-with-tunnel-addresses', entry, lambda s: replace(s, 'if r[4] != 2 {', 'if false {'), requests),
        ('non-ipsec-with-requests', entry, lambda s: replace(s, '(kind != 2 && value.len() != 16)', 'false'), requests),
        ('policy-kind-unchecked', entry, lambda s: replace(s, 'kind > 5', 'false'), requests),
        ('policy-direction-unchecked', entry, lambda s: replace(s, 'direction > 2', 'false'), requests),
        ('errno-payload-ignored', 'src/connection/ipsec/pfkey.rs', lambda s: replace(s, 'if bytes.len() != 16 {', 'if false {'), frames),
    ]
    native = [
        ('natt-port-network-endian', entry, lambda s: replace(s, 'Some(wire::u16_at(sa, 16)?)', 'Some(wire::net16(sa, 16)?)')),
        ('natt-flag-lost', entry, lambda s: replace(s, 'if flags & 2 != 0 {', 'if flags & 4 != 0 {')),
    ]
    return cases, native
