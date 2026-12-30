#!/usr/bin/env python3
"""Defect table for check-ppp-supervisor-mutations.py, kept apart from setup.

The campaign and check_mutation_anchors.py read this same table. Reading
it needs no archive, no build and no prior check-ppp-supervisor run:
each defect is a ``(label, file, mutate)`` entry applied to the
repository file it names.
"""
def replace_once(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after, 1)


def early_receipt(source):
    source = replace_once(source, "    let result = loop {", '    raw::write(fd, &raw::frame(*b"VPF1", child_pid), raw::deadline()?)?;\n    let result = loop {')
    return replace_once(source, "    finish(fd, child_pid, result)\n", "    result\n")


supervisor = "src/helper/ppp_supervisor.rs"
MUTATIONS = [
    ("supervisor-permission-skipped", supervisor, lambda s: replace_once(s, '    raw::exchange(fd, raw::frame(*b"VPS1", pid), *b"VPA1", pid)?;\n', "")),
    ("child-permission-skipped", supervisor, lambda s: replace_once(s, '            raw::exchange(fd, raw::frame(*b"VPB1", child), *b"VPC1", child)?;\n', "")),
    ("permission-pid-ignored", "src/helper/ppp_supervisor/raw.rs", lambda s: replace_once(s, "if reply != frame(magic, pid)", "if reply[..4] != magic")),
    ("supervision-fd-leaks-through-exec", supervisor, lambda s: replace_once(s, "if unsafe { libc::fcntl(INHERITED_FD, libc::F_SETFD, libc::FD_CLOEXEC) } < 0", "if false")),
    ("password-capability-reaches-ppp", supervisor, lambda s: replace_once(s, "        libc::close(3);", "        // password capability was incorrectly retained")),
    ("hup-terminates-parent-without-wait", supervisor, lambda s: replace_once(s, "    let _signals = signals::Guard::install()?;\n", "")),
    ("final-receipt-before-child-wait", supervisor, early_receipt),
    ("ppp-stdio-replaced-with-pipes", "src/helper/process.rs", lambda s: replace_once(s, "Self::spawn_configured(command, Environment::System, true)", "Self::spawn_configured(command, Environment::System, false)")),
    ("extra-ppp-options-accepted", supervisor, lambda s: replace_once(s, "arguments.len() == ARGUMENTS.len()", "arguments.len() >= ARGUMENTS.len()")),
    ("private-system-options-omitted", supervisor, lambda s: replace_once(s, "command.args(ARGUMENTS).args(SYSTEM_OPTIONS);", "command.args(ARGUMENTS);")),
    ("handshake-timeout-extended", "src/helper/ppp_supervisor/raw.rs", lambda s: replace_once(s, "const TIMEOUT_MS: i64 = 5_000;", "const TIMEOUT_MS: i64 = 30_000;")),
    ("ambient-postoptions-accepted", "src/helper/ppp_config.rs", lambda s: replace_once(s, 'b"postoptions",', 'b"unused-postoptions",')),
    ("ambient-tty-options-accepted", "src/helper/ppp_config.rs", lambda s: replace_once(s, 'AMBIENT.contains(&name) || name.starts_with(b"options.")', 'AMBIENT.contains(&name)')),
    ("root-home-policy-accepted", "src/helper/ppp_config.rs", lambda s: replace_once(s, '    absent(&home.join(".ppprc"))?;', '    // incorrectly ignored root home policy')),
    ("host-foreign-parent-accepted", "src/connection/macos/ppp_control.rs", lambda s: replace_once(s, "(parent != 0 && value.parent != parent)", "false")),
    ("host-eof-substitutes-child-exit", "src/connection/macos/ppp_control.rs", lambda s: replace_once(s, "self.proof.as_ref().map_or(Ok(true), |proof| proof.exited())", "Ok(true)")),
]
