#!/usr/bin/env python3
"""Exercise transactional installation in private fixtures; never install/elevate."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / 'output/fixtures/installation-engine-oracles'
spec = importlib.util.spec_from_file_location('payload_oracles', Path(__file__).with_name('check-installation.py'))
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
shared.REPORTS = REPORTS
replace = shared.replace
run = shared.run
spec = importlib.util.spec_from_file_location('rust_build_inputs', Path(__file__).with_name('rust_build_inputs.py'))
build_inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_inputs)


def operation(source, name, before, after):
    start = source.index(f'    fn {name}(')
    end = source.index('\n    fn ', start + 1)
    return source[:start] + replace(source[start:end], before, after) + source[end:]


def exposed_ipsec_directory(source):
    before = 'payload::files::directory(&path, tree.owner, true)?;'
    if source.count(before) != 2:
        raise RuntimeError('Changed private-directory admission anchors')
    return source.replace(before, 'payload::files::directory(&path, tree.owner, false)?;')


def mutations():
    base = 'src/install/engine'
    prefix = 'install::engine::tests::'
    invariant = prefix + 'invariants::'
    journal = prefix + 'journal::'
    persistence = prefix + 'install_repeat_and_remove_preserve_profiles_and_the_controller_lock_inode'
    empty_runtime = prefix + 'removing_the_last_user_removes_empty_runtime_directories_and_keeps_state'
    staging_activation = prefix + 'activating_an_update_sweeps_retired_staging_and_keeps_the_active_payload'
    staging_empty = prefix + 'activating_an_update_removes_only_the_empty_stage_retired_by_the_receipt'
    staging_nonprivate = prefix + 'activating_an_update_preserves_an_empty_retired_stage_with_nonprivate_mode'
    staging_removal = prefix + 'removing_the_last_user_sweeps_staging_and_preserves_unknown_and_runtime_content'
    staging_gate = '        let preserved = Some(name.as_str()) == keep_build || Some(name.as_str()) != retired_build;'
    empty_stage_guard = 'payload::files::directory(&candidate, tree.owner, true).is_ok()'
    staging_activation_call = '        outcome.cleanup_pending |=\n            cleanup_obsolete_staging(&self.tree, Some(&payload.summary().id), retired);'
    staging_removal_call = '            outcome.cleanup_pending |=\n                cleanup_obsolete_staging(&self.tree, None, Some(old.build.as_str()));'
    staging_unsafe = prefix + 'unsafe_malformed_and_foreign_staging_entries_are_preserved_without_a_pendencia'
    active = invariant + 'active_controller_unknown_files_and_corrupted_receipts_refuse_mutation'
    foreign = invariant + 'observed_foreign_changes_and_a_policy_that_is_not_included_are_never_silently_adopted'
    inventory = invariant + 'installed_receipts_require_a_complete_canonical_inventory_and_matching_modes'
    links = invariant + 'destination_links_and_unsafe_permissions_are_rejected_before_mutation'
    namespace = invariant + 'no_key_in_a_payload_receipt_or_journal_can_address_a_profile_lock_or_arbitrary_path'
    damaged = journal + 'damaged_or_missing_backups_never_allow_partial_restoration'
    recovery = prefix + 'recovery::recovery_restores_interrupted_updates_but_never_overwrites_an_unrecognized_image'
    crashes = prefix + 'crash::abrupt_process_exit_is_recovered_under_the_persistent_lock'
    channel = prefix + 'channel::removal_channel_uses_kernel_identity_and_refuses_an_extra_uid_or_second_document'
    pending = prefix + 'pending::claims_without_a_controller_block_activation_removal_and_journal_recovery_in_every_phase'
    untrusted = prefix + 'pending::untrusted_ipsec_roots_are_refused_and_opaque_entries_cannot_be_interpreted_as_empty'
    admission = 'let _guard = self.tree.bootstrap_wait(CONTROLLER_WAIT)?;\n        pending::clear(&self.tree, &_guard)?;'
    gate = '        pending::clear(&self.tree, &_guard)?;\n'
    enrollment = prefix + 'enrollment::'
    enroll_receipt_gate = '        if !Journal::pending(&self.tree)?\n            && matches!(\n                fs::symlink_metadata(self.tree.resolve("receipt")?),\n                Err(error) if error.kind() == std::io::ErrorKind::NotFound\n            )\n        {\n            return Err(Error::Conflict);\n        }\n'
    enroll_exe = '    if std::env::current_exe().map_err(|_| Error::UntrustedPath)? != Path::new(paths::HELPER) {'
    enroll_root = '    admitted_root()?;\n' + enroll_exe
    lookup = '        let pruned = self.pruned_accounts()?;\n'
    recover = '        Journal::recover(&self.tree)?;\n'
    recovery_order = gate + lookup + recover
    lifecycle = prefix + 'lifecycle::'
    prune_recovery = lifecycle + 'recover_rejects_pruning_uid_'
    invalid_pruning_tests = [prune_recovery + suffix for suffix in (
        'without_policy_entry', 'with_policy_after_image', 'without_policy_before_image',
    )]
    prune_guard = '''        for uid in &doc.pruned_users {
            if !doc.entries.iter().any(|entry| {
                entry.key == format!("policy/{uid}")
                    && entry.before.is_some()
                    && entry.after.is_none()
            }) {
                return Err(Error::RecoveryRequired);
            }
        }
'''
    prune_conditions = '                    && entry.before.is_some()\n                    && entry.after.is_none()'
    all_policy_removals = '''            for uid in journal.entries.iter().filter_map(|entry| {
                if entry.before.is_some() && entry.after.is_none() {
                    entry.key.strip_prefix("policy/")?.parse::<u32>().ok()
                } else {
                    None
                }
            }) {'''
    cases = [
        ('activation-lock-released-early', base + '.rs', lambda s: operation(s, 'activate', admission, admission + '\n        drop(_guard);'), crashes),
        ('activation-lock-skipped', base + '.rs', lambda s: operation(s, 'activate', admission, 'let _guard = ();'), active),
        ('activation-ignores-pending-ipsec', base + '.rs', lambda s: operation(s, 'activate', gate, ''), pending),
        ('removal-ignores-pending-ipsec', base + '.rs', lambda s: operation(s, 'remove', gate, ''), pending),
        ('activation-recovers-before-ipsec-admission', base + '.rs', lambda s: operation(s, 'activate', recovery_order, recover + gate + lookup), pending),
        ('removal-recovers-before-ipsec-admission', base + '.rs', lambda s: operation(s, 'remove', recovery_order, recover + gate + lookup), pending),
        ('ipsec-state-exposed', base + '/pending.rs', exposed_ipsec_directory, untrusted),
        ('nonregular-ipsec-entry-ignored', base + '/pending.rs', lambda s: replace(s, '        entry.map_err(|_| Error::Io)?;\n        return Err(Error::Busy);', '        let entry = entry.map_err(|_| Error::Io)?;\n        if entry.file_type().map_err(|_| Error::Io)?.is_file() { return Err(Error::Busy); }\n        return Ok(());'), untrusted),
        ('missing-ipsec-tree-blocks-installation', base + '/pending.rs', lambda s: replace(s, '=> return validate(),', '=> return Err(Error::Busy),'), pending),
        ('empty-ipsec-tree-blocks-installation', base + '/pending.rs', lambda s: replace(s, '    unchanged()\n}', '    Err(Error::Busy)\n}'), pending),
        ('unchanged-policy-replaced', base + '/plan.rs', lambda s: replace(s, 'if !changed {', 'if false {'), persistence),
        ('empty-runtime-kept', base + '.rs', lambda s: operation(s, 'remove', 'outcome.cleanup_pending |= cleanup_empty_runtime(&self.tree, old.app_version.as_str());', 'outcome.cleanup_pending |= false;'), empty_runtime),
        ('staging-obsolescence-gate-bypassed', base + '.rs', lambda s: replace(s, staging_gate, '        let preserved = true;'), staging_activation),
        ('staging-obsolescence-gate-reversed', base + '.rs', lambda s: replace(s, staging_gate, '        let preserved = false;'), staging_activation),
        ('staging-empty-retired-kept', base + '.rs', lambda s: replace(s, empty_stage_guard, 'false'), staging_empty),
        ('staging-nonprivate-empty-retired-removed', base + '.rs', lambda s: replace(s, empty_stage_guard, 'payload::files::directory(&candidate, tree.owner, false).is_ok()'), staging_nonprivate),
        ('staging-sweep-skipped-on-activation', base + '.rs', lambda s: operation(s, 'activate', staging_activation_call, 'outcome.cleanup_pending |= false;'), staging_activation),
        ('staging-sweep-skipped-on-removal', base + '.rs', lambda s: operation(s, 'remove', staging_removal_call, 'outcome.cleanup_pending |= false;'), staging_removal),
        ('staging-own-build-unretired-on-removal', base + '.rs', lambda s: replace(s, staging_removal_call, '            outcome.cleanup_pending |= cleanup_obsolete_staging(&self.tree, None, None);'), staging_removal),
        ('staging-root-sweep-skipped', base + '.rs', lambda s: replace(s, '    if keep_build.is_none() {', '    if false {'), staging_removal),
        ('staging-declared-files-unchecked', 'src/install/payload.rs', lambda s: replace(s, 'if actual != all || actual_dirs != dirs {', 'if false {'), staging_unsafe),
        ('staging-declared-digests-unchecked', 'src/install/payload.rs', lambda s: replace(s, 'for (name, expected) in &manifest.files {', 'for (name, expected) in std::iter::empty::<(String, String)>() {'), staging_unsafe),
        ('staging-manifest-name-unbound', 'src/install/payload.rs', lambda s: replace(s, 'if hash(&bytes) != expected_hash {', 'if false {'), staging_unsafe),
        ('foreign-destination-adopted', base + '/plan.rs', lambda s: replace(s, 'return Err(Error::Conflict);', '{}'), active),
        ('installed-digest-not-checked', base + '/receipt.rs', lambda s: replace(s, 'if !image::same(image::snapshot(tree, &key)?.as_ref(), Some(&stamp)) {', 'if false {'), foreign),
        ('zero-user-receipt-skips-inventory', base + '/receipt.rs', lambda s: replace(s, 'if !receipt.files.is_empty() {', 'if !receipt.users.is_empty() {'), inventory),
        ('enroll-policy-not-installed', base + '/plan.rs', lambda s: replace(s, 'for (name, bytes) in &data {', 'for (name, bytes) in data.iter().filter(|(name, _)| name.as_str() != "policy/enroll") {'), prefix + 'fresh_activation_installs_enrollment_policy_and_no_users'),
        ('activation-adds-user', base + '/plan.rs', lambda s: replace(s, 'if users.len() > 64 {', 'users.insert(601); if users.len() > 64 {'), prefix + 'fresh_activation_installs_enrollment_policy_and_no_users'),
        ('activation-drops-carried-user', base + '/plan.rs', lambda s: replace(s, 'r.users.keys().copied().collect::<BTreeSet<_>>()', 'r.users.keys().copied().take(1).collect::<BTreeSet<_>>()'), invariant + 'update_refreshes_digests_for_registered_users_and_removing_one_preserves_the_other'),
        ('missing-adapter-in-receipt', base + '/receipt.rs', lambda s: replace(s, 'if !receipt.files.contains_key(&key) {', 'if false {'), inventory),
        ('receipt-modes-unchecked', base + '/receipt.rs', lambda s: replace(s, '|| stamp.mode != tree::mode(key)', '|| false'), inventory),
        ('noncanonical-receipt-accepted', base + '/receipt.rs', lambda s: replace(s, 'serde_json::to_vec(&receipt).map_err(|_| Error::Io)? != image.bytes', 'false'), inventory),
        ('hardlink-destination-accepted', base + '/image.rs', lambda s: replace(s, '        || metadata.nlink() != 1\n', ''), links),
        ('symlink-destination-followed', base + '/image.rs', lambda s: replace(s, '.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)', '.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)'), links),
        ('unsafe-destination-mode-accepted', base + '/image.rs', lambda s: replace(s, '        || metadata.mode() & 0o7022 != 0\n', ''), links),
        ('sticky-tools-directory-rejected', base + '/tree.rs', lambda s: replace(s, '(existing != mode && !(mode == 0o755 && existing == 0o1755))', 'existing != mode'), invariant + 'a_sticky_public_tools_directory_traverses_install_update_rollback_and_remove_unchanged'),
        ('runtime-path-escape', base + '/tree.rs', lambda s: replace(s, 'if !version_ok(version) || (name != "manifest.json" && !runtime::valid_name(name)) {', 'if false {'), namespace),
        ('policy-preservation-ignored', base + '.rs', lambda s: replace(s, '                [0, 1, 2]\n', '                [2, 0, 1]\n'), crashes),
        ('enroll-policy-not-generated', base + '/plan.rs', lambda s: replace(s, '\n                .chain(std::iter::once(uid))', ''), prefix + 'enrollment::enrollment_commits_policy_receipt_and_directory_once'),
        ('enroll-receipt-written-before-policy', base + '.rs', lambda s: replace(s, '                [0, 2, 1]\n', '                [0, 1, 2]\n'), prefix + 'crash::enrollment_writes_receipt_after_policies_and_recovers_each_crash_prefix'),
        ('enroll-already-enrolled-overwritten', base + '/plan.rs', lambda s: replace(s, 'if old.users.contains_key(&uid) {', 'if false {'), enrollment + 'enrollment_commits_policy_receipt_and_directory_once'),
        ('enroll-without-receipt', base + '.rs', lambda s: operation(s, 'enroll', enroll_receipt_gate, ''), enrollment + 'enrollment_refuses_without_a_receipt_before_waiting_for_the_controller'),
        ('enroll-uid-not-account-checked-range', base + '.rs', lambda s: operation(s, 'enroll', '        policy::account(uid)?;\n', ''), enrollment + 'enrollment_checks_the_numeric_account_range_before_any_state'),
        ('enroll-uid-not-account-checked-passwd', base + '.rs', lambda s: operation(s, 'enroll', '        if !self.tree.account_exists(uid)? {\n            return Err(Error::InvalidManifest);\n        }\n', ''), enrollment + 'enrollment_refuses_missing_receipt_inactive_component_and_invalid_accounts'),
        ('enroll-uid-not-account-checked-passwd-lookup', base + '/access.rs', lambda s: replace(s, '(0, Some(found)) if found == uid => Ok(true),', '(0, Some(_)) => { let _ = uid; Ok(true) },'), enrollment + 'account_lookup_requires_a_passwd_entry_for_the_exact_uid'),
        ('enroll-visudo-current-policies-skipped', base + '.rs', lambda s: operation(s, 'enroll', '        self.checks.installed(&old.policy_paths(&self.tree)?)?;\n', ''), enrollment + 'enrollment_refuses_before_writing_when_visudo_does_not_report_a_current_policy'),
        ('enroll-visudo-installed-skipped', base + '.rs', lambda s: replace(s, '            self.checks.installed(&policy_paths)\n        })();', '            if plan.receipt_last { Ok(()) } else { self.checks.installed(&policy_paths) }\n        })();'), enrollment + 'enrollment_rolls_back_when_visudo_does_not_report_the_new_policy'),
        ('enroll-visudo-skipped', base + '.rs', lambda s: replace(s, '                self.checks.syntax_image(next)?;', '                if !plan.receipt_last { self.checks.syntax_image(next)?; }'), enrollment + 'enrollment_checks_the_syntax_of_new_policies_before_writing'),
        ('enroll-installed-path-not-checked', base + '/access.rs', lambda s: replace(s, enroll_exe, '    if false {'), prefix + 'channel::enrollment_entrypoint_refuses_an_executable_other_than_the_installed_helper'),
        ('enroll-rule-not-compared', base + '.rs', lambda s: operation(s, 'enroll', 'image.bytes == canonical.as_bytes()', '!canonical.is_empty()'), enrollment + 'enrollment_refuses_noncanonical_and_missing_approval_rules'),
        ('enroll-not-root', base + '/access.rs', lambda s: replace(s, enroll_root, enroll_exe), prefix + 'channel::enrollment_entrypoint_refuses_an_ordinary_user_before_answering'),
        ('rollback-skipped', base + '.rs', lambda s: replace(s, '.rollback(&self.tree)', '.verify(&self.tree, false)'), prefix + 'recovery::every_injected_install_update_and_remove_failure_restores_the_previous_file_images'),
        ('foreign-recovery-overwritten', base + '/journal.rs', lambda s: replace(s, '// Refuse all restoration if any target has an unrecognized image.\n        for entry in &self.entries {', '// Mutant: skip recognized-image admission.\n        for entry in self.entries.iter().take(0) {'), recovery),
        ('backup-digest-ignored', base + '/journal.rs', lambda s: replace(s, 'if hash(&bytes) != stamp.hash {', 'if false {'), damaged),
        ('backup-preflight-skipped', base + '/journal.rs', lambda s: replace(s, 'for (index, entry) in self.entries.iter().enumerate() {\n            if entry.before.is_some()', 'for (index, entry) in self.entries.iter().enumerate().take(0) {\n            if entry.before.is_some()'), damaged),
        ('intact-before-state-not-recognized', base + '/journal.rs', lambda s: replace(s, 'if self.verify(tree, false).is_ok() {', 'if false {'), journal + 'incomplete_backup_preparation_is_discarded_only_when_live_images_are_unchanged'),
        ('committed-state-rolled-back', base + '/journal/settlement.rs', lambda s: replace(s, 'b"after\\n" => Ok(Some(true)),', 'b"after\\n" => Ok(None),'), journal + 'durable_commit_is_finalized_and_an_inconsistent_commit_marker_is_preserved'),
        ('committed-state-unverified', base + '/journal/settlement.rs', lambda s: replace(replace(s, 'journal.verify(tree, after)?;', 'let _ = after;'), 'self.verify(tree, after)?;', 'let _ = after;'), journal + 'durable_commit_is_finalized_and_an_inconsistent_commit_marker_is_preserved'),
        ('unknown-garbage-collected', base + '/journal/settlement.rs', lambda s: replace(s, 'return Err(Error::RecoveryRequired);\n            }\n            fs::remove_dir(&root)', 'fs::remove_dir_all(&root).map_err(|_| Error::RecoveryRequired)?;\n                return Ok(());\n            }\n            fs::remove_dir(&root)'), journal + 'interrupted_collection_accepts_only_recorded_terminal_contents'),
        ('prune-list-collects-unrelated', base + '/journal/settlement.rs', lambda s: replace(s, '            for &uid in &journal.pruned_users {', all_policy_removals), lifecycle + 'recover_finishes_data_cleanup_after_the_prune_commit_marker'),
        ('prune-list-key-unchecked', base + '/journal.rs', lambda s: replace(s, 'entry.key == format!("policy/{uid}")', 'entry.key.starts_with("policy/")'), invalid_pruning_tests[0]),
        ('prune-list-after-image-accepted', base + '/journal.rs', lambda s: replace(s, prune_conditions, '                    && entry.before.is_some()'), invalid_pruning_tests[1]),
        ('prune-list-before-image-unchecked', base + '/journal.rs', lambda s: replace(s, prune_conditions, '                    && entry.after.is_none()'), invalid_pruning_tests[2]),
        ('pruned-uid-in-receipt-collected', base + '/journal/settlement.rs', lambda s: replace(s, '.any(|uid| receipt.users.contains_key(uid))', '.any(|_| false)'), lifecycle + 'committed_collection_keeps_data_while_the_receipt_still_lists_the_uid'),
        ('pruned-collection-unverified', base + '/journal/settlement.rs', lambda s: replace(s, '            journal.verify(tree, true)?;\n', ''), lifecycle + 'committed_collection_rechecks_live_images_before_deleting_data'),
        ('journal-directory-not-private', base + '/journal.rs', lambda s: replace(s, 'payload::files::directory(&root, tree.owner, true)', 'payload::files::directory(&root, tree.owner, false)'), lifecycle + 'recovery_refuses_a_pruning_journal_directory_that_is_not_private'),
        ('retired-directory-not-private', base + '/journal/settlement.rs', lambda s: replace(s, 'payload::files::directory(&root, tree.owner, true)', 'payload::files::directory(&root, tree.owner, false)'), lifecycle + 'collection_refuses_a_retired_marker_directory_that_is_not_private'),
        ('ipc-unknown-fields-accepted', 'src/install/protocol.rs', lambda s: replace(s, '#[serde(deny_unknown_fields)]\n', ''), channel),
        ('deleted-account-admitted', base + '/access.rs', lambda s: replace(s, '    if !tree.account_exists(uid)? {\n        return Err(Error::PermissionDenied);\n    }', '    let _ = tree.account_exists(uid)?;'), lifecycle + 'deleted_account_is_refused_by_admission'),
        ('deleted-account-not-pruned', base + '.rs', lambda s: replace(s, 'pruned.insert(uid);', 'pruned.remove(&uid);'), lifecycle + 'lifecycle_operations_prune_deleted_accounts'),
        ('unavailable-directory-pruned', base + '.rs', lambda s: operation(s, 'pruned_accounts', 'self.tree.account_exists(uid)?', 'self.tree.account_exists(uid).unwrap_or(false)'), lifecycle + 'lifecycle_operations_refuse_unavailable_directory_without_writing'),
        ('remove-one-drops-other-user', base + '/plan.rs', lambda s: replace(s, 'result.users.remove(&uid);', 'result.users.clear();'), lifecycle + 'remove_one_keeps_the_other_users_policy_and_data'),
        ('unregistered-user-admitted', base + '/access.rs', lambda s: replace(s, '|| !receipt.users.contains_key(&uid)', '|| false'), inventory),
        ('enroll-sudo-identity-not-compared', 'src/helper/server/caller.rs', lambda s: replace(s, 'sudo_uid == Some(OsStr::new(&peer_uid.to_string()))', 'cfg!(test) || sudo_uid == Some(OsStr::new(&peer_uid.to_string()))'), prefix + 'channel::enrollment_channel_binds_reply_and_receipt_to_the_kernel_peer'),
        ('remove-sudo-identity-not-compared', base + '/access/channel.rs', lambda s: replace(s, 'Action::Remove { sudo_uid } | Action::Enroll { sudo_uid } => {', 'Action::Remove { .. } => true,\n                Action::Enroll { sudo_uid } => {'), prefix + 'channel::removal_channel_refuses_a_sudo_uid_that_is_not_the_kernel_peer'),
        ('admin-runtime-sudo-identity-not-compared', 'src/helper/server.rs', lambda s: replace(s, 'if mode == Mode::Enroll || caller::sudo_uid_matches_peer(peer_uid, sudo_uid) {', 'if true || caller::sudo_uid_matches_peer(peer_uid, sudo_uid) {'), 'helper::server::tests::admin_and_runtime_require_sudo_uid_to_name_the_kernel_peer'),
        ('sudo-uid-read-key-changed', 'src/helper/server/caller.rs', lambda s: replace(s, 'read("SUDO_UID")', 'read("SUDO_USER")'), 'helper::server::tests::sudo_uid_from_reads_only_the_sudo_uid_key_once_and_unchanged'),
    ]
    return [(label, file, mutate, ['--lib', test], [test]) for label, file, mutate, test in cases] + [
        ('prune-list-unvalidated', base + '/journal.rs', lambda s: replace(s, prune_guard, ''), ['--lib', prune_recovery], invalid_pruning_tests),
        ('root-admission-skipped', base + '.rs', lambda s: replace(s, 'libc::getuid() != 0 || libc::geteuid() != 0', 'false'), ['--test', 'install_preparation', 'read_only_preparation_has_no_environment_or_argument_switch_to_activation'], ['read_only_preparation_has_no_environment_or_argument_switch_to_activation']),
    ]


def run_mutation(copy, label, selector, expected):
    result = run(copy, label, selector, expected[0])
    if len(expected) > 1:
        log = (REPORTS / (label + '.log')).read_bytes()
        for test in expected[1:]:
            if f'test {test} ... FAILED'.encode() not in log:
                raise RuntimeError(f'{label}: expected failed test {test}')
        result['assertions'] = expected
    return result


def main():
    if sys.platform != 'darwin' or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit('Run on macOS as an ordinary user; no installation, sudo or VPN')
    REPORTS.mkdir(parents=True, exist_ok=True)
    mutants = mutations()
    for label, file, mutate, _, _ in mutants:
        original = (ROOT / file).read_text()
        if mutate(original) == original:
            raise RuntimeError(f'{label}: mutation changed nothing')
    inputs = [p for folder in ['src', 'tests', 'ui/src/locales'] for p in sorted((ROOT / folder).rglob('*')) if p.is_file()]
    inputs += [ROOT / 'scripts/macos' / name for name in ['check-installation-engine.py', 'check-installation.py', 'prepare-installation.py']]
    inputs += build_inputs.source_files(ROOT)
    unique, seen = [], set()
    for path in sorted(inputs, key=lambda p: str(p.relative_to(ROOT))):
        key = str(path.relative_to(ROOT))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    inputs = unique
    receipt = {'sourceSha256': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}, 'limits': 'Same executor and native visudo, ordinary-user private filesystem/socket fixtures, owned child crash and recovery. No root activation, effective sudo policy, installation or VPN.'}
    baselines = [('engine', ['--lib', 'install::engine::tests']), ('preparation', ['--test', 'install_preparation'])]
    try:
        with tempfile.TemporaryDirectory(prefix='vpnt-copy-', dir=REPORTS) as temporary:
            copy = Path(temporary)
            for name in ['Cargo.toml', 'Cargo.lock']: shutil.copy2(ROOT / name, copy / name)
            for name in ['src', 'tests', 'scripts/macos/patches', 'ui/src/locales']: shutil.copytree(ROOT / name, copy / name)
            shutil.copy2(ROOT / 'scripts/macos/prepare-installation.py', copy / 'scripts/macos/prepare-installation.py')
            shutil.copy2(ROOT / 'scripts/macos/identifiers.py', copy / 'scripts/macos/identifiers.py')
            build_inputs.copy_into(ROOT, copy)
            for label, selector in baselines: receipt['baseline-' + label] = run(copy, 'baseline-' + label, selector)
            for label, file, mutate, selector, expected in mutants:
                source = copy / file
                original = source.read_text()
                try:
                    source.write_text(mutate(original))
                    receipt[label] = run_mutation(copy, label, selector, expected)
                finally: source.write_text(original)
            for label, selector in baselines: receipt['restored-' + label] = run(copy, 'restored-' + label, selector)
    finally:
        (REPORTS / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'Killed {len(mutants)} executor mutations; four baselines/restorations passed; copy removed')


if __name__ == '__main__': main()
