use super::{Error, payload, policy, valid_hash};
use payload::Payload;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
mod checks;
mod image;
mod journal;
mod pending;
mod plan;
mod receipt;
mod tree;
use checks::Checks;
use image::{Image, Stamp, hash};
use journal::Journal;
use receipt::Receipt;
use tree::Tree;

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub users: Vec<u32>,
    pub files: usize,
    pub cleanup_pending: bool,
}
#[cfg(not(test))]
const CONTROLLER_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(test)]
const CONTROLLER_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

struct Executor {
    tree: Tree,
    checks: Checks,
    #[cfg(test)]
    fault: Option<tests::Fault>,
}
impl Executor {
    fn activate(&mut self, payload: &Payload) -> Result<Outcome, Error> {
        // Finish admission before creating even the protected bootstrap tree.
        payload.revalidate()?;
        if payload.owner() != self.tree.owner {
            return Err(Error::PermissionDenied);
        }
        let _guard = self.tree.bootstrap_wait(CONTROLLER_WAIT)?;
        pending::clear(&self.tree, &_guard)?;
        Journal::recover(&self.tree)?;
        self.checks.installed(&[])?;
        let old = Receipt::load(&self.tree)?;
        if let Some(old) = &old {
            old.verify(&self.tree)?;
        }
        let plan = plan::Plan::activate(&self.tree, old.as_ref(), payload)?;
        self.tree.user(payload.summary().uid)?;
        let mut outcome = self.apply(plan)?;
        // Only a settled transaction retires staging copies. The sweep runs
        // under the same lock, keeps the directory named by the confirmed
        // receipt build (the payload this activation runs from), and retires
        // exactly the build named by the previous verified receipt — by
        // causality, even when the two builds share one app version; age alone
        // never retires, because an older complete copy that no receipt names
        // may belong to a concurrent PackageKit transaction still uploading
        // it. Obsolescence is then proved per entry against its own manifest.
        let retired = old
            .as_ref()
            .filter(|receipt| receipt.build != payload.summary().id)
            .map(|receipt| receipt.build.as_str());
        outcome.cleanup_pending |=
            cleanup_obsolete_staging(&self.tree, Some(&payload.summary().id), retired);
        // The same settled transaction retires the empty runtime branches of
        // the prior app version the verified receipt named: the update just
        // replaced every receipt-owned file that lived under it, so a leftover
        // empty dir there is residue of this very transaction. The argument is
        // only ever that verified version — never an enumeration of guesses —
        // and only when it differs from the version just installed, so a
        // same-version or repeated activation never sweeps the active runtime.
        // cleanup_empty_runtime re-validates every ancestor, enters `lib` only
        // after proving it a directory, and lets the atomic `rmdir` prove
        // emptiness, so foreign content, links and versions no receipt names
        // stand, and a swept branch that resists records a pendência instead
        // of claiming a cleanup that did not happen.
        if let Some(prior) = old
            .as_ref()
            .filter(|receipt| receipt.app_version != payload.summary().app_version)
        {
            outcome.cleanup_pending |= cleanup_empty_runtime(&self.tree, &prior.app_version);
        }
        Ok(outcome)
    }
    fn remove(&mut self, uid: u32) -> Result<Outcome, Error> {
        policy::account(uid)?;
        let _guard = self.tree.bootstrap_wait(CONTROLLER_WAIT)?;
        pending::clear(&self.tree, &_guard)?;
        Journal::recover(&self.tree)?;
        self.checks.installed(&[])?;
        let old = Receipt::load(&self.tree)?.ok_or(Error::Conflict)?;
        old.verify(&self.tree)?;
        let plan = plan::Plan::remove(&self.tree, &old, uid)?;
        let mut outcome = self.apply(plan)?;
        // The sweep runs once, under the same lock, and only after the
        // transaction is confirmed: the JSON Outcome reports zero users. The
        // version comes from `old`, which was loaded and verified above.
        if outcome.users.is_empty() {
            outcome.cleanup_pending |= cleanup_empty_runtime(&self.tree, old.app_version.as_str());
            // Teardown retires the receipt's own build by the same causal
            // rule: the removal channel is only served by the installed
            // executable, which remove_inherited proved from its own path
            // before this executor ran, so no staged payload serves the
            // execution. Copies no receipt names still stand.
            outcome.cleanup_pending |=
                cleanup_obsolete_staging(&self.tree, None, Some(old.build.as_str()));
        }
        Ok(outcome)
    }
    fn apply(&mut self, plan: plan::Plan) -> Result<Outcome, Error> {
        let policy_paths = plan
            .result
            .users
            .keys()
            .map(|uid| self.tree.resolve(&format!("policy/{uid}")))
            .collect::<Result<Vec<_>, _>>()?;
        if plan.wanted.is_empty() {
            self.checks.installed(&policy_paths)?;
            return Ok(outcome(&plan.result, false));
        }
        for (key, next) in &plan.wanted {
            if key.starts_with("policy/")
                && let Some(next) = next
            {
                self.checks.syntax_image(next)?;
            }
        }
        let journal = Journal::prepare(&self.tree, &plan.wanted, &plan.before)?;
        let result = (|| {
            for entry in journal
                .entries
                .iter()
                .filter(|e| e.key.starts_with("policy/"))
            {
                if let Some(current) = image::snapshot(&self.tree, &entry.key)? {
                    if !image::same(Some(&current), entry.before.as_ref()) {
                        return Err(Error::Conflict);
                    }
                    image::set(&self.tree, &entry.key, entry.before.as_ref(), None)?;
                    self.step()?;
                }
            }
            for phase in [0, 1, 2] {
                for (key, next) in plan.wanted.iter().filter(|(key, _)| rank(key) == phase) {
                    let before = if key.starts_with("policy/") {
                        None
                    } else {
                        plan.before[key].as_ref()
                    };
                    image::set(&self.tree, key, before, next.as_ref())?;
                    self.step()?;
                }
            }
            journal.verify(&self.tree, true)?;
            plan.result.verify(&self.tree)?;
            self.checks.installed(&policy_paths)
        })();
        if let Err(error) = result {
            journal
                .rollback(&self.tree)
                .map_err(|_| Error::RecoveryRequired)?;
            let previous = Receipt::load(&self.tree)?;
            let old_policies = previous
                .as_ref()
                .map(|r| {
                    r.users
                        .keys()
                        .map(|uid| self.tree.resolve(&format!("policy/{uid}")))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            self.checks
                .installed(&old_policies)
                .map_err(|_| Error::RecoveryRequired)?;
            journal
                .settle(&self.tree, false)
                .map_err(|_| Error::RecoveryRequired)?;
            return Err(error);
        }
        let cleanup_pending = journal
            .settle(&self.tree, true)
            .map_err(|_| Error::RecoveryRequired)?;
        Ok(outcome(&plan.result, cleanup_pending))
    }
    fn step(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if let Some(fault) = &mut self.fault {
            fault.step(&self.tree)?;
        }
        Ok(())
    }
}
fn rank(key: &str) -> u8 {
    if key.starts_with("policy/") {
        2
    } else if key == "receipt" {
        1
    } else {
        0
    }
}
/// Sweep the empty, provably-owned runtime branches of one channel and one
/// version after a settled removal. The channel root and the version dir are
/// validated before any access inside the runtime. `lib` is never entered, not
/// even for inspection, until it is proved a normal directory. `rmdir` is the
/// atomic proof of emptiness: occupied dirs are preserved on `DirectoryNotEmpty`,
/// missing dirs are idempotent on `NotFound`, and everything else records a
/// sweep pendência without blocking the remaining valid branches. Only empty
/// directories with validated ancestors are removed, bottom-up, each accepted
/// removal followed by a sync of the parent.
fn cleanup_empty_runtime(tree: &Tree, version: &str) -> bool {
    let root = tree.tools.join(crate::identifiers::RUNTIME);
    match fs::symlink_metadata(&root) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }
    if payload::files::directory(&root, tree.owner, false).is_err() {
        return true;
    }
    let mut pending = false;
    let version_dir = root.join(version);
    match fs::symlink_metadata(&version_dir) {
        Ok(_) => {
            if payload::files::directory(&version_dir, tree.owner, false).is_err() {
                pending = true;
            } else {
                // `lib` is the only branch entered after an extra probe: it is
                // proved a valid directory before `lib/ossl-modules` is touched.
                let lib = version_dir.join("lib");
                match fs::symlink_metadata(&lib) {
                    Ok(_) => {
                        if payload::files::directory(&lib, tree.owner, false).is_err() {
                            pending = true;
                        } else {
                            attempt_empty_runtime_branch(
                                tree,
                                &lib.join("ossl-modules"),
                                &mut pending,
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        pending = true;
                    }
                }
                attempt_empty_runtime_branch(tree, &version_dir.join("bin"), &mut pending);
                attempt_empty_runtime_branch(tree, &version_dir.join("certs"), &mut pending);
                attempt_empty_runtime_branch(tree, &version_dir.join("licenses"), &mut pending);
                attempt_empty_runtime_branch(tree, &version_dir.join("run"), &mut pending);
                attempt_empty_runtime_branch(tree, &lib, &mut pending);
                attempt_empty_runtime_branch(tree, &version_dir, &mut pending);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            pending = true;
        }
    }
    // The channel root only leaves once every version-known branch is gone;
    // rmdir keeps empty parents and preserves anything occupied, including
    // branches of other versions or other channels.
    attempt_empty_runtime_branch(tree, &root, &mut pending);
    pending
}
fn attempt_empty_runtime_branch(tree: &Tree, candidate: &std::path::Path, pending: &mut bool) {
    match fs::symlink_metadata(candidate) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            *pending = true;
            return;
        }
    }
    if payload::files::directory(candidate, tree.owner, false).is_err() {
        *pending = true;
        return;
    }
    match fs::remove_dir(candidate) {
        Ok(()) => {
            if tree.sync(candidate.parent().unwrap()).is_err() {
                *pending = true;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            *pending = true;
        }
    }
}
/// Sweep the provably-retired per-build staging copies of this channel after a
/// settled transaction. The root is derived from the approved installer tree,
/// so a fixture never reaches another channel's sibling path. Obsolescence is
/// causal: only `retired_build` — the build a verified receipt named before
/// this transaction — is ever a candidate, even when both builds share one app
/// version; age alone never retires, because a complete older copy that no
/// receipt identifies may belong to a concurrent PackageKit transaction still
/// uploading it. Being named is not enough: the entry is removed only after
/// `payload::staged_complete` proves the full staging contract on disk — the
/// directory is a trusted chain named by the sha256 of its own `payload.json`,
/// the manifest is format 1 with a `version_ok` app version, and the tree
/// holds exactly the declared inventory (no missing files, no foreign entries,
/// no tampered digests, no links, bounded and owner-trusted) through
/// `payload::staged_complete`. A manifest that arrived before its files, a
/// tampered payload, a foreign entry or an unsafe directory therefore survives
/// even when its build was just retired: the manifest's own valid hash says
/// nothing about the declared files.
/// `keep_build` (the payload an active activation runs from) is preserved
/// first; on last-user removal it is `None`, because `remove_inherited` proved
/// the caller is the installed executable before the executor ran, and that
/// site also retires an emptied staging root with plain `rmdir`. Foreign or
/// non-hash names, links and unfinished payloads from any transaction stay in
/// place. Missing paths are idempotent, `remove_dir_all` is confined to the
/// proven inventory, each accepted sweep syncs the staging root, and any
/// failure after the proof records a sweep pendência without blocking the
/// remaining candidates.
fn cleanup_obsolete_staging(
    tree: &Tree,
    keep_build: Option<&str>,
    retired_build: Option<&str>,
) -> bool {
    let root = tree.tools.join(
        Path::new(crate::helper::paths::STAGING)
            .file_name()
            .expect("the compiled staging path has a file name"),
    );
    match fs::symlink_metadata(&root) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    }
    if payload::files::directory(&root, tree.owner, false).is_err() {
        return true;
    }
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(_) => return true,
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if let Ok(name) = entry.file_name().into_string() {
                    names.insert(name);
                }
            }
            Err(_) => return true,
        }
    }
    let mut pending = false;
    for name in names {
        if !valid_hash(&name) {
            continue;
        }
        let candidate = root.join(&name);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                pending = true;
                continue;
            }
        }
        let preserved = Some(name.as_str()) == keep_build || Some(name.as_str()) != retired_build;
        if preserved {
            continue;
        }
        let app_version = match payload::staged_complete(&candidate, tree.owner, &name) {
            Ok(app_version) => app_version,
            Err(_) => continue,
        };
        if !tree::version_ok(&app_version) {
            continue;
        }
        match fs::remove_dir_all(&candidate) {
            Ok(()) => {
                if tree.sync(&root).is_err() {
                    pending = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                pending = true;
            }
        }
    }
    // The last removal (the one site with no active staged payload) also
    // retires the staging root once nothing else lives in it. Plain `rmdir`
    // proves emptiness: an unknown or unfinished payload keeps the directory
    // standing, exactly like the entry loop above.
    if keep_build.is_none() {
        match fs::remove_dir(&root) {
            Ok(()) => {
                if tree.sync(&tree.tools).is_err() {
                    pending = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                pending = true;
            }
        }
    }
    pending
}
fn outcome(receipt: &Receipt, cleanup_pending: bool) -> Outcome {
    Outcome {
        users: receipt.users.keys().copied().collect(),
        files: receipt.files.len(),
        cleanup_pending,
    }
}

mod access;
pub(crate) use access::admit_uid;
pub use access::{activate_staged, remove_inherited};

fn system() -> Executor {
    Executor {
        tree: Tree::system(),
        checks: Checks {
            global: "/private/etc/sudoers".into(),
        },
        #[cfg(test)]
        fault: None,
    }
}
fn root() -> Result<(), Error> {
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        Err(Error::PermissionDenied)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
