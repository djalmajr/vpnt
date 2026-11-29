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
        self.apply(plan)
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
