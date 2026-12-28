#!/usr/bin/env python3
"""Verify helper admission/transport in a disposable unprivileged source copy."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "output/fixtures/helper-channel-oracles"
spec = importlib.util.spec_from_file_location("rust_build_inputs", Path(__file__).with_name("rust_build_inputs.py"))
build_inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_inputs)


def replace(source, before, after, count=1):
    if source.count(before) != count:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after)


def run(copy, label, selector, failed=None):
    command = ["cargo", "test", "--locked", "--offline", "--no-default-features", *selector]
    # The first baseline compiles the fresh copy from scratch, so the limit
    # covers a cold build on a loaded runner, as in check-broker.py.
    result = subprocess.run(command, cwd=copy, capture_output=True, timeout=240)
    log = result.stdout + result.stderr
    (REPORTS / f"{label}.log").write_bytes(log)
    expected = 101 if failed else 0
    if result.returncode != expected:
        raise RuntimeError(f"{label}: expected {expected}, got {result.returncode}")
    if failed and (f"test {failed} ... FAILED".encode() not in log or b"panicked at" not in log or b"test result: FAILED." not in log):
        raise RuntimeError(f"{label}: expected executed assertion, not compilation or an unrelated failure")
    print(f"{label}: exit {result.returncode}", flush=True)
    return {"command": command, "exit": result.returncode, "assertion": failed}


def main():
    if sys.platform != "darwin" or os.getuid() == 0 or os.geteuid() == 0:
        raise SystemExit("Run on macOS as an ordinary user; no elevation or system VPN resources")
    REPORTS.mkdir(parents=True, exist_ok=True)
    server = "src/helper/server.rs"
    caller = "src/helper/server/caller.rs"
    io = "src/helper/server/io.rs"
    tests = "helper::server::tests::"
    modes = tests + "only_closed_modes_and_connected_unix_stream_capabilities_are_admitted"
    admin = tests + "half_closed_administration_waits_for_eof_and_never_mutates_on_a_second_document"
    # The enrollment reply and receipt are bound to the kernel peer in the
    # installation channel; its socket fixture lives in the engine tests.
    enrollment = "install::engine::tests::channel::enrollment_channel_binds_reply_and_receipt_to_the_kernel_peer"
    mutations = [
        ("admin-readiness-omitted", server, lambda s: replace(s, "    send(\n        &mut stream,\n        &Message::AdminReady {\n            protocol_version: protocol::VERSION,\n            version: crate::identifiers::COMPONENT_VERSION.into(),\n        },\n    )?;\n", ""), tests + "admin_announces_readiness_before_receiving_an_operation"),
        ("extra-mode-arguments-accepted", server, lambda s: replace(replace(s, '[arg] if arg == "runtime"', '[arg, ..] if arg == "runtime"'), '[arg] if arg == "admin"', '[arg, ..] if arg == "admin"'), modes),
        ("extra-enroll-mode-arguments-accepted", server, lambda s: replace(s, '[arg] if arg == "enroll"', '[arg, ..] if arg == "enroll"'), tests + "enrollment_mode_requires_one_exact_argument"),
        # On Darwin, getpeereid also rejects datagrams. Omitting SO_TYPE alone
        # is equivalent in these consumers; do not count it as a killed mutation.
        ("named-service-capability-accepted", caller, lambda s: replace(s, "!address.sun_path.iter().any(|byte| *byte != 0)", "true"), modes),
        ("capability-leaks-through-exec", caller, lambda s: replace(s, "libc::F_SETFD, libc::FD_CLOEXEC", "libc::F_SETFD, 0"), modes),
        ("enroll-caller-uid-substituted", "src/install/engine/access/channel.rs", lambda s: replace(s, "let uid = caller.uid;", "let uid = 0;"), enrollment),
        ("caller-uid-substituted", server, lambda s: replace(s, "run(caller.uid, receive, output.clone())", "run(caller.uid + 1, receive, output.clone())"), tests + "runtime_carries_fragmented_requests_and_replies_and_closes_on_injection"),
        ("admin-eof-not-required", "src/helper/protocol.rs", lambda s: replace(s, "if read_frame(reader, MAX_REQUEST_BYTES)?.is_some()", "if false"), admin),
        # macOS shares the administrative store path with Linux; mutate the branch
        # this target compiles, not the fallback for other systems.
        ("admin-save-silently-accepted", server, lambda s: replace(s, "store\n                        .save_admin_profile(profile, normalized.as_deref())", "{ let _ = (profile, normalized); Ok::<(), StoreError>(()) }"), admin),
        ("admin-remove-silently-accepted", server, lambda s: replace(s, "let result = store.remove_admin_profile(&id);", "let result = { let _ = &id; Ok::<(), StoreError>(()) };"), admin),
        ("admin-profile-reservation-not-validated", "src/storage/reservation.rs", lambda s: s[:s.index("    pub fn validate(&self) -> Result<(), StoreError> {")]+"    pub fn validate(&self) -> Result<(), StoreError> { Ok(()) }\n}\n", admin),
        ("admission-result-ignored", server, lambda s: replace(s, "    verify_sudo_uid_for_mode(mode, caller.uid, sudo_uid.as_deref())?;\n", "    let _ = verify_sudo_uid_for_mode(mode, caller.uid, sudo_uid.as_deref());\n"), tests + "admin_and_runtime_admission_refuses_before_opening"),
        ("admission-call-deleted", server, lambda s: replace(s, "    verify_sudo_uid_for_mode(mode, caller.uid, sudo_uid.as_deref())?;\n", ""), tests + "admin_and_runtime_admission_refuses_before_opening"),
        ("admission-after-open", server, lambda s: replace(s, "    verify_sudo_uid_for_mode(mode, caller.uid, sudo_uid.as_deref())?;\n    let (caller, opened) = open(caller)?;\n", "    let (caller, opened) = open(caller)?;\n    verify_sudo_uid_for_mode(mode, caller.uid, sudo_uid.as_deref())?;\n"), tests + "admin_and_runtime_admission_refuses_before_opening"),
        ("enroll-sudo-uid-dropped", server, lambda s: replace(s, "enroll(caller, sudo_uid).map_err", "enroll(caller, None).map_err"), tests + "enroll_admission_delegates_sudo_uid_unchanged_without_opening"),
        ("admin-takes-network-lock", server, lambda s: replace(s, "if mode == Mode::Admin {", "if false {"), tests + "admin_does_not_take_the_network_lock_but_runtime_must"),
        ("partial-reader-not-canceled", server, lambda s: replace(s, "self.0.store(true, Ordering::Release);", "// incorrectly kept an idle/partial reader alive"), tests + "early_controller_failure_cancels_a_buffered_partial_request_without_waiting_for_eof"),
        ("admin-silence-deadline-extended", io, lambda s: replace(s, "const DEADLINE: Duration = Duration::from_secs(5)", "const DEADLINE: Duration = Duration::from_secs(30)"), tests + "an_admin_channel_kept_open_in_silence_expires_without_applying_an_operation"),
        ("consumed-password-bytes-retained", io, lambda s: replace(s, "self.buffer[self.head..end].zeroize();", "let _ = &self.buffer[self.head..end];"), "helper::server::io::tests::consumed_secret_bytes_are_erased_without_corrupting_the_next_buffered_frame"),
    ]
    source = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for base in ["src", "tests", "ui/src/locales"] for p in sorted((ROOT / base).rglob("*")) if p.is_file()}
    for key, digest in build_inputs.source_hashes(ROOT).items():
        if key in source and source[key] != digest:
            raise RuntimeError(f"conflicting build input hash: {key}")
        source[key] = digest
    receipt = {"sourceSha256": dict(sorted(source.items()))}
    try:
        with tempfile.TemporaryDirectory(prefix="copy-", dir=REPORTS) as temporary:
            copy = Path(temporary)
            for file in ["Cargo.toml", "Cargo.lock"]:
                shutil.copy2(ROOT / file, copy / file)
            for folder in ["src", "tests", "scripts/macos/patches", "ui/src/locales"]:
                shutil.copytree(ROOT / folder, copy / folder)
            build_inputs.copy_into(ROOT, copy)
            baselines = [("transport", ["--lib", "helper::server"]), ("controller", ["--lib", "inherited_helper_channel"]), ("entrypoint", ["--test", "helper_entrypoint"]), ("enrollment", ["--lib", enrollment])]
            for label, selector in baselines:
                receipt["baseline-" + label] = run(copy, "baseline-" + label, selector)
            for label, file, mutate, expected in mutations:
                path = copy / file
                original = path.read_text()
                try:
                    path.write_text(mutate(original))
                    selector = ["--lib", "helper::server"] if expected.startswith("helper::server::") else ["--lib", expected]
                    receipt[label] = run(copy, label, selector, expected)
                finally:
                    path.write_text(original)
            for label, selector in baselines:
                receipt["restored-" + label] = run(copy, "restored-" + label, selector)
    finally:
        (REPORTS / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Killed {len(mutations)} helper-channel mutations; {2 * len(baselines)} baselines/restorations passed; source/build copy removed")


if __name__ == "__main__":
    main()
