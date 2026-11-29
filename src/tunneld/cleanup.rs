//! Private, generation-scoped cleanup receipts for the v2 control protocol.
use super::protocol::{CleanupState, Generation};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
};

const RETENTION_SECONDS: u64 = 5 * 60;
const MAX_RECORDS: usize = 256;
const MAX_UID_RECORDS: usize = 16;
const MAX_BYTES: u64 = 4096;

#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Namespace {
    boot: String,
    netns: (u64, u64),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    Prepared,
    PreparingNetwork,
    Pending,
    Proved { at: u64 },
    Stopped { at: u64 },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    generation: Generation,
    uid: u32,
    namespace: Namespace,
    phase: Phase,
}

pub(super) struct Store {
    directory: PathBuf,
    namespace: Namespace,
    owner: u32,
    access: Mutex<Vec<Publication>>,
    clock: fn() -> io::Result<u64>,
    #[cfg(test)]
    fail_terminal_write: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
struct Publication {
    generation: Generation,
    uid: u32,
    at: u64,
    /// Set on the retry path: the observer of this generation's confirmation.
    /// Marked true only after the durable Stopped write succeeds.
    confirmation: Option<Arc<AtomicBool>>,
}

/// The narrow, typed outcome of a durable cleanup publication after the network
/// proof already closed: whether the final Stopped write succeeded or is
/// deferred with a retry registered in the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PublicationOutcome {
    /// Stopped was written durably (or there was nothing to publish).
    Published,
    /// The final write is pending and the retry is registered in the queue.
    Deferred,
}

pub(super) struct Reservation<'a> {
    store: &'a Store,
    generation: Generation,
    uid: u32,
    armed: bool,
}

fn now() -> io::Result<u64> {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the timespec is writable and CLOCK_BOOTTIME takes no other inputs.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timestamp) } != 0 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(timestamp.tv_sec).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn fresh(at: u64, now: u64) -> bool {
    now.checked_sub(at)
        .is_some_and(|age| age < RETENTION_SECONDS)
}

impl Store {
    pub(super) fn open(runtime: &Path) -> io::Result<Self> {
        // SAFETY: geteuid has no preconditions.
        let owner = unsafe { libc::geteuid() };
        let parent = fs::symlink_metadata(runtime)?;
        if !parent.is_dir() || parent.uid() != owner || parent.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = runtime.join("tunneld-cleanup");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => File::open(runtime)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let meta = fs::symlink_metadata(&directory)?;
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let netns = fs::metadata("/proc/self/ns/net")?;
        Ok(Self {
            directory,
            namespace: Namespace {
                boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                    .trim()
                    .to_owned(),
                netns: (netns.dev(), netns.ino()),
            },
            owner,
            access: Mutex::default(),
            clock: now,
            #[cfg(test)]
            fail_terminal_write: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn read(&self, generation: &Generation) -> io::Result<Receipt> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join(generation.as_str()))?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != self.owner || meta.mode() & 0o7777 != 0o600 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        if receipt.generation != *generation
            || receipt.namespace != self.namespace
            || receipt.uid == 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(receipt)
    }

    fn save(&self, receipt: &Receipt) -> io::Result<()> {
        #[cfg(test)]
        if matches!(receipt.phase, Phase::Stopped { .. })
            && self
                .fail_terminal_write
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let temp = self.directory.join(".tmp");
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&serde_json::to_vec(receipt)?)?;
        file.sync_all()?;
        fs::rename(temp, self.directory.join(receipt.generation.as_str()))?;
        File::open(&self.directory)?.sync_all()
    }

    fn entries(&self) -> io::Result<Vec<Option<Generation>>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            if name == ".tmp" {
                continue;
            }
            if entries.len() == MAX_RECORDS {
                return Err(io::ErrorKind::StorageFull.into());
            }
            entries.push(name.into_string().ok().and_then(Generation::parse));
        }
        Ok(entries)
    }

    pub(super) fn reserve(&self, uid: u32) -> io::Result<Reservation<'_>> {
        let _access = self.access.lock().expect("cleanup receipt store");
        let time = (self.clock)()?;
        let mut used = 0;
        let mut uid_used = 0;
        for generation in self.entries()? {
            let generation = generation.ok_or(io::ErrorKind::InvalidData)?;
            let receipt = self.read(&generation)?;
            if let Phase::Stopped { at } = receipt.phase
                && time
                    .checked_sub(at)
                    .is_some_and(|age| age >= RETENTION_SECONDS)
            {
                fs::remove_file(self.directory.join(generation.as_str()))?;
                continue;
            }
            uid_used += usize::from(receipt.uid == uid);
            used += 1;
        }
        if used >= MAX_RECORDS || uid_used >= MAX_UID_RECORDS {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let generation = Generation::parse(super::backend::generation()?)
            .expect("kernel-generated generation is valid");
        let instances = self
            .directory
            .with_file_name(super::backend::INSTANCE_DIRECTORY);
        for path in [
            self.directory.join(generation.as_str()),
            instances.join(generation.as_str()),
        ] {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
                Err(error) => return Err(error),
            }
        }
        self.save(&Receipt {
            generation: generation.clone(),
            uid,
            namespace: Namespace {
                boot: self.namespace.boot.clone(),
                netns: self.namespace.netns,
            },
            phase: Phase::Prepared,
        })?;
        Ok(Reservation {
            store: self,
            generation,
            uid,
            armed: false,
        })
    }

    pub(super) fn status(&self, uid: u32, generation: &Generation) -> CleanupState {
        // Atomic replacement lets readers observe either complete receipt without
        // waiting for fsync, a network lock, or a backend teardown.
        match self.read(generation) {
            Ok(receipt) if receipt.uid == uid => match receipt.phase {
                Phase::Prepared
                | Phase::PreparingNetwork
                | Phase::Pending
                | Phase::Proved { .. } => CleanupState::Pending,
                Phase::Stopped { at } if (self.clock)().is_ok_and(|now| fresh(at, now)) => {
                    CleanupState::Stopped
                }
                Phase::Stopped { .. } => CleanupState::Unknown,
            },
            _ => CleanupState::Unknown,
        }
    }

    fn transition(
        &self,
        generation: &Generation,
        uid: u32,
        expected: Phase,
        next: Phase,
    ) -> io::Result<()> {
        let _access = self.access.lock().expect("cleanup receipt store");
        let mut receipt = self.read(generation)?;
        if receipt.uid != uid || receipt.phase != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        receipt.phase = next;
        self.save(&receipt)
    }

    /// Before arming, a network receipt can describe a staged plan.
    pub(super) fn preparing_network(&self, generation: &str) -> io::Result<bool> {
        let generation =
            Generation::parse(generation.to_owned()).expect("validated receipt directory");
        match self.read(&generation) {
            Ok(receipt) => Ok(receipt.phase == Phase::PreparingNetwork),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The caller has proved teardown or that it never armed this generation.
    /// Persist that proof separately so a failed final write can be resumed.
    fn publish(&self, mut receipt: Receipt, at: u64) -> io::Result<()> {
        let at = match receipt.phase {
            Phase::Stopped { .. } => return Ok(()),
            Phase::Proved { at } => at,
            Phase::Prepared | Phase::PreparingNetwork | Phase::Pending => {
                receipt.phase = Phase::Proved { at };
                self.save(&receipt)?;
                at
            }
        };
        receipt.phase = Phase::Stopped { at };
        self.save(&receipt)
    }

    /// Load the record a publication is meant to publish. The preconditions
    /// are contract errors — a missing or identity-divergent record is never
    /// deferred.
    fn prepare_publication(&self, publication: &Publication) -> io::Result<Receipt> {
        let receipt = self.read(&publication.generation)?;
        if receipt.uid != publication.uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(receipt)
    }

    /// The terminal write: the only deferrable step. Only the durable Stopped
    /// write marks the observer.
    fn write_publication(&self, publication: &Publication, receipt: Receipt) -> io::Result<()> {
        self.publish(receipt, publication.at)?;
        // Only the durable Stopped write marks the observer: a deferred
        // publication leaves it false. The caller holds the store's lock, so
        // the mark is atomic with the phase transition.
        if let Some(confirmation) = &publication.confirmation {
            confirmation.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn publish_deferred(&self, publication: &Publication) -> io::Result<()> {
        let receipt = self.prepare_publication(publication)?;
        self.write_publication(publication, receipt)
    }

    /// The old call sites (`Reservation::stopped` and the Drop path): a failed
    /// durable publish stays an error with the retry registered, never a
    /// silent Deferred.
    fn stopped(&self, generation: &Generation, uid: u32) -> io::Result<()> {
        let mut deferred = self.access.lock().expect("cleanup receipt store");
        self.publish_or_defer(&mut deferred, generation, uid, None, false)?;
        Ok(())
    }

    /// Publish the receipt durably. A write failure leaves the retry registered
    /// (a fresh publication is pushed, a registered one stays in place) and —
    /// when deferred — the caller gets `Deferred`. Precondition failures
    /// (missing or identity-divergent record, capacity, clock) always stay
    /// errors.
    fn publish_or_defer(
        &self,
        deferred: &mut Vec<Publication>,
        generation: &Generation,
        uid: u32,
        confirmation: Option<&Arc<AtomicBool>>,
        defer_on_write_error: bool,
    ) -> io::Result<PublicationOutcome> {
        let (publication, registered) = if let Some(index) = deferred
            .iter()
            .position(|entry| entry.generation == *generation)
        {
            // A retry of the same generation keeps its registered observer,
            // but only when the registered identity matches the record at hand.
            if deferred[index].uid != uid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if confirmation.is_some() && deferred[index].confirmation.is_none() {
                deferred[index].confirmation = confirmation.map(Arc::clone);
            }
            (deferred[index].clone(), true)
        } else {
            if deferred.len() >= MAX_RECORDS {
                return Err(io::ErrorKind::StorageFull.into());
            }
            (
                Publication {
                    generation: generation.clone(),
                    uid,
                    at: (self.clock)()?,
                    confirmation: confirmation.map(Arc::clone),
                },
                false,
            )
        };
        let receipt = self.prepare_publication(&publication)?;
        if let Err(error) = self.publish(receipt, publication.at) {
            // A fresh publication is pushed, a registered one stays in place:
            // the retry stays known.
            if !registered {
                deferred.push(publication);
            }
            if !defer_on_write_error {
                return Err(error);
            }
            return Ok(PublicationOutcome::Deferred);
        }
        // Only the durable Stopped write marks the observer (the caller holds
        // the store's lock, so the mark is atomic with the phase transition).
        if let Some(confirmation) = &publication.confirmation {
            confirmation.store(true, Ordering::Release);
        }
        if registered {
            let index = deferred
                .iter()
                .position(|entry| entry.generation == publication.generation)
                .expect("a registered publication is present");
            deferred.swap_remove(index);
        }
        Ok(PublicationOutcome::Published)
    }

    /// Test-only observation of the pending publication queue: the observed
    /// names only, never the entries themselves. The production `access`
    /// field and its mutex stay private.
    #[cfg(test)]
    pub(super) fn pending_generations(&self) -> Vec<String> {
        let deferred = self.access.lock().expect("cleanup receipt store");
        deferred
            .iter()
            .map(|publication| publication.generation.as_str().to_owned())
            .collect()
    }

    pub(super) fn republish(&self) -> io::Result<()> {
        let mut deferred = self.access.lock().expect("cleanup receipt store");
        let mut first_error = None;
        deferred.retain(|publication| match self.publish_deferred(publication) {
            Ok(()) => false,
            Err(error) => {
                first_error.get_or_insert(error);
                true
            }
        });
        first_error.map_or(Ok(()), Err)
    }

    /// The backend has proved cleanup and withdrawn this specific lease.
    /// Returns the narrow outcome of the durable publish; a deferred retry is
    /// registered and leaves the confirmation false. When `expect_record` is
    /// set, a missing or invalid record is an error, never a Published
    /// outcome: only a v1 generation — or a startup pass that cannot tell the
    /// two apart — may publish by absence.
    pub(super) fn recovered(
        &self,
        generation: &str,
        confirmation: Option<&Arc<AtomicBool>>,
        expect_record: bool,
    ) -> io::Result<PublicationOutcome> {
        let mut deferred = self.access.lock().expect("cleanup receipt store");
        let generation =
            Generation::parse(generation.to_owned()).expect("validated receipt directory");
        match self.read(&generation) {
            Ok(receipt) => {
                self.publish_or_defer(&mut deferred, &generation, receipt.uid, confirmation, true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && !expect_record => {
                Ok(PublicationOutcome::Published)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether a network receipt of this generation may be pruned. Call while
    /// the caller still holds the network writer lock: the decision needs the
    /// store's existing lock, never the reverse. A durable `Stopped` record is
    /// allowed; an absent record with no pending publication is allowed; every
    /// other phase, a read failure, or a deferred publication is preserved.
    pub(super) fn pruning_eligible(&self, generation: &str) -> io::Result<bool> {
        let generation =
            Generation::parse(generation.to_owned()).expect("validated receipt directory");
        let deferred = self.access.lock().expect("cleanup receipt store");
        if deferred
            .iter()
            .any(|publication| publication.generation == generation)
        {
            return Ok(false);
        }
        match self.read(&generation) {
            Ok(receipt) => Ok(matches!(receipt.phase, Phase::Stopped { .. })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Called at startup while admissions are closed. An armed receipt
    /// without a completed network receipt or saved proof remains uncertain.
    pub(super) fn finish_recovery(
        &self,
        lease_present: impl Fn(&Generation) -> io::Result<bool>,
    ) -> io::Result<()> {
        let _access = self.access.lock().expect("cleanup receipt store");
        let mut first_error = None;
        for generation in self.entries()? {
            let result = (|| {
                let generation = generation.ok_or(io::ErrorKind::InvalidData)?;
                let receipt = self.read(&generation)?;
                match receipt.phase {
                    Phase::Pending => Err(missing_proof()),
                    Phase::Stopped { .. } => Ok(()),
                    Phase::Prepared | Phase::PreparingNetwork => {
                        if lease_present(&generation)? {
                            return Err(missing_proof());
                        }
                        self.publish(receipt, (self.clock)()?)
                    }
                    Phase::Proved { .. } => self.publish(receipt, (self.clock)()?),
                }
            })();
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn missing_proof() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "cleanup lacks proof for a generation",
    )
}

impl Reservation<'_> {
    pub(super) fn generation(&self) -> &Generation {
        &self.generation
    }

    pub(super) fn begin_network(&self) -> io::Result<()> {
        self.store.transition(
            &self.generation,
            self.uid,
            Phase::Prepared,
            Phase::PreparingNetwork,
        )
    }

    pub(super) fn arm(&mut self) -> io::Result<()> {
        self.store.transition(
            &self.generation,
            self.uid,
            Phase::PreparingNetwork,
            Phase::Pending,
        )?;
        self.armed = true;
        Ok(())
    }

    pub(super) fn stopped(&self) -> io::Result<()> {
        self.store.stopped(&self.generation, self.uid)
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.armed
            && let Err(error) = self.stopped()
        {
            eprintln!("vpnt-tunneld: could not record unused preparation: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vpnt-cleanup-{}",
                super::super::backend::generation().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn store(&self) -> Store {
            let mut store = Store::open(&self.0).unwrap();
            store.clock = || Ok(600);
            store
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove this fixture's private root");
        }
    }

    #[test]
    fn cleanup_proof_requires_current_owner_boot_namespace_and_a_valid_record() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let record = store.reserve(1000).unwrap();
        let id = record.generation().clone();
        assert_eq!(store.status(1000, &id), CleanupState::Pending);
        assert_eq!(store.status(1001, &id), CleanupState::Unknown);
        drop(record);
        assert_eq!(store.status(1000, &id), CleanupState::Stopped);
        assert_eq!(store.status(1001, &id), CleanupState::Unknown);

        let mut wrong = fixture.store();
        wrong.namespace.boot.push_str("-other");
        assert_eq!(wrong.status(1000, &id), CleanupState::Unknown);
        wrong.namespace.boot.clone_from(&store.namespace.boot);
        wrong.namespace.netns.1 ^= 1;
        assert_eq!(wrong.status(1000, &id), CleanupState::Unknown);

        let path = store.directory.join(id.as_str());
        let valid: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut malformed = valid.clone();
        malformed["phase"]["stopped"]["extra"] = true.into();
        fs::write(&path, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert_eq!(store.status(1000, &id), CleanupState::Unknown);
        fs::write(&path, serde_json::to_vec(&valid).unwrap()).unwrap();
        assert_eq!(store.status(1000, &id), CleanupState::Stopped);
        fs::remove_file(path).unwrap();
        assert_eq!(store.status(1000, &id), CleanupState::Unknown);
    }

    #[test]
    fn one_uid_cannot_exhaust_another_uids_receipt_capacity() {
        let fixture = Fixture::new();
        let store = fixture.store();
        for _ in 0..MAX_UID_RECORDS {
            drop(store.reserve(1000).unwrap());
        }
        assert!(matches!(store.reserve(1000), Err(e) if e.kind() == io::ErrorKind::StorageFull));
        let other = store.reserve(1001).unwrap();
        assert_eq!(
            store.status(1001, other.generation()),
            CleanupState::Pending
        );
    }

    #[test]
    fn malformed_pre_effect_records_cannot_publish_a_terminal_result() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        let id = record.generation().clone();
        // Leave the committed file as startup would find it after writer loss.
        std::mem::forget(record);
        let path = store.directory.join(id.as_str());
        let valid = fs::read(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&valid).unwrap();

        let mut unknown = parsed.clone();
        unknown["phase"] = serde_json::json!("unknown_phase");
        let mut wrong_generation = parsed.clone();
        wrong_generation["generation"] =
            serde_json::json!(super::super::backend::generation().unwrap());
        let mut invalid_uid = parsed;
        invalid_uid["uid"] = serde_json::json!(0);
        for (case, bytes) in [
            ("unknown phase", serde_json::to_vec(&unknown).unwrap()),
            (
                "different generation",
                serde_json::to_vec(&wrong_generation).unwrap(),
            ),
            ("invalid UID", serde_json::to_vec(&invalid_uid).unwrap()),
            ("truncated JSON", valid[..valid.len() - 1].to_vec()),
        ] {
            fs::write(&path, &bytes).unwrap();
            assert!(store.finish_recovery(|_| Ok(false)).is_err(), "{case}");
            assert_eq!(store.status(1000, &id), CleanupState::Unknown, "{case}");
            assert_eq!(fs::read(&path).unwrap(), bytes, "{case}");
        }
        fs::write(path, valid).unwrap();
        store.finish_recovery(|_| Ok(false)).unwrap();
        assert_eq!(store.status(1000, &id), CleanupState::Stopped);
        assert_eq!(store.status(1001, &id), CleanupState::Unknown);
    }

    #[test]
    fn an_interrupted_arm_does_not_make_a_temporary_record_authoritative() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        let id = record.generation().clone();
        assert!(
            store
                .transition(&id, 1001, Phase::PreparingNetwork, Phase::Pending)
                .is_err()
        );

        let staging = store.directory.join(".tmp");
        fs::create_dir(&staging).unwrap();
        assert_eq!(
            record.arm().unwrap_err().kind(),
            io::ErrorKind::IsADirectory
        );
        assert_eq!(store.read(&id).unwrap().phase, Phase::PreparingNetwork);
        std::mem::forget(record);
        fs::remove_dir(&staging).unwrap();
        fs::write(&staging, b"{").unwrap();
        drop(store);

        let reopened = fixture.store();
        let error = reopened
            .finish_recovery(|generation| Ok(*generation == id))
            .unwrap_err();
        assert_eq!(error.to_string(), "cleanup lacks proof for a generation");
        assert_eq!(reopened.status(1000, &id), CleanupState::Pending);
        reopened.finish_recovery(|_| Ok(false)).unwrap();
        assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
    }

    #[test]
    fn a_first_proof_write_failure_is_retried_while_the_writer_lives() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        record.arm().unwrap();
        let generation = record.generation().clone();
        let staging = store.directory.join(".tmp");
        fs::create_dir(&staging).unwrap();

        // The old stop path keeps the durable-proof-failure semantics: the
        // error propagates and the retry stays registered.
        let error = record.stopped().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
        assert_eq!(store.status(1000, &generation), CleanupState::Pending);
        assert!(matches!(
            store.read(&generation).unwrap().phase,
            Phase::Pending
        ));
        assert!(store.republish().is_err());

        fs::remove_dir(staging).unwrap();
        store.republish().unwrap();
        assert!(store.access.lock().unwrap().is_empty());
        assert_eq!(store.status(1000, &generation), CleanupState::Stopped);
    }

    #[test]
    fn recovery_publication_is_retried_by_the_background_store_worker() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        record.arm().unwrap();
        let generation = record.generation();
        let confirmation = Arc::new(AtomicBool::new(false));
        store
            .fail_terminal_write
            .store(true, std::sync::atomic::Ordering::Relaxed);

        assert_eq!(
            store
                .recovered(generation.as_str(), Some(&confirmation), true)
                .unwrap(),
            PublicationOutcome::Deferred
        );
        assert!(
            !confirmation.load(Ordering::Acquire),
            "confirmation must not be marked before Stopped is durable"
        );
        assert_eq!(store.status(1000, generation), CleanupState::Pending);
        assert_eq!(
            store.republish().unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        store
            .fail_terminal_write
            .store(false, std::sync::atomic::Ordering::Relaxed);
        store.republish().unwrap();
        assert_eq!(store.status(1000, generation), CleanupState::Stopped);
        assert!(store.access.lock().unwrap().is_empty());
        assert!(
            confirmation.load(Ordering::Acquire),
            "confirmation is marked once Stopped is durable"
        );
    }

    #[test]
    fn a_persisted_proof_survives_restart_without_extending_expiry() {
        let fixture = Fixture::new();
        let generation = {
            let store = fixture.store();
            let mut record = store.reserve(1000).unwrap();
            record.begin_network().unwrap();
            record.arm().unwrap();
            store
                .fail_terminal_write
                .store(true, std::sync::atomic::Ordering::Relaxed);
            // The old stop path keeps the durable-proof-failure contract.
            let error = record.stopped().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            let generation = record.generation().clone();
            assert_eq!(store.status(1000, &generation), CleanupState::Pending);
            assert!(matches!(
                store.read(&generation).unwrap().phase,
                Phase::Proved { at: 600 }
            ));
            generation
        };
        let mut recovered = fixture.store();
        recovered.clock = || Ok(899);
        recovered.finish_recovery(|_| Ok(false)).unwrap();
        assert_eq!(recovered.status(1000, &generation), CleanupState::Stopped);
        recovered.clock = || Ok(900);
        assert_eq!(recovered.status(1000, &generation), CleanupState::Unknown);
    }

    #[test]
    fn pressure_reclaims_only_expired_terminal_records_and_retains_pending() {
        let fixture = Fixture::new();
        let store = fixture.store();
        for index in 0..MAX_RECORDS {
            store
                .save(&Receipt {
                    generation: Generation::parse(format!("{index:032x}")).unwrap(),
                    uid: 1000 + (index / MAX_UID_RECORDS) as u32,
                    namespace: Namespace {
                        boot: store.namespace.boot.clone(),
                        netns: store.namespace.netns,
                    },
                    phase: if index == 0 {
                        Phase::Pending
                    } else {
                        Phase::Stopped { at: 301 }
                    },
                })
                .unwrap();
        }
        let pending = Generation::parse(format!("{:032x}", 0)).unwrap();
        let terminal = Generation::parse(format!("{:032x}", 1)).unwrap();
        assert_eq!(store.status(1000, &terminal), CleanupState::Stopped);
        assert!(matches!(store.reserve(1000), Err(e) if e.kind() == io::ErrorKind::StorageFull));
        let mut expired = store.read(&terminal).unwrap();
        expired.phase = Phase::Stopped { at: 300 };
        store.save(&expired).unwrap();
        assert_eq!(store.status(1000, &terminal), CleanupState::Unknown);
        assert!(store.reserve(1000).is_ok());
        assert!(!store.directory.join(terminal.as_str()).exists());
        assert_eq!(store.status(1000, &pending), CleanupState::Pending);
    }

    #[test]
    fn a_deferred_publication_marks_confirmation_only_after_durable_stopped() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        record.arm().unwrap();
        let generation = record.generation().clone();
        let confirmation = Arc::new(AtomicBool::new(false));
        store
            .fail_terminal_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            store
                .recovered(generation.as_str(), Some(&confirmation), true)
                .unwrap(),
            PublicationOutcome::Deferred
        );
        assert!(
            !confirmation.load(Ordering::Acquire),
            "confirmation must not be marked before Stopped is durable"
        );
        store
            .fail_terminal_write
            .store(false, std::sync::atomic::Ordering::Relaxed);
        store.republish().unwrap();
        assert_eq!(store.status(1000, &generation), CleanupState::Stopped);
        assert!(store.access.lock().unwrap().is_empty());
        assert!(
            confirmation.load(Ordering::Acquire),
            "confirmation is marked once Stopped is durable"
        );
    }

    #[test]
    fn a_retry_of_a_registered_publication_marks_confirmation_once_the_write_succeeds() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        record.arm().unwrap();
        let generation = record.generation().clone();
        let confirmation = Arc::new(AtomicBool::new(false));
        store
            .fail_terminal_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            store
                .recovered(generation.as_str(), Some(&confirmation), true)
                .unwrap(),
            PublicationOutcome::Deferred
        );
        assert!(!confirmation.load(Ordering::Acquire));
        store
            .fail_terminal_write
            .store(false, std::sync::atomic::Ordering::Relaxed);
        // The second attempt on the same generation attaches the observer to
        // the registered entry and completes it.
        assert_eq!(
            store
                .recovered(generation.as_str(), Some(&confirmation), true)
                .unwrap(),
            PublicationOutcome::Published
        );
        assert!(confirmation.load(Ordering::Acquire));
        assert!(store.access.lock().unwrap().is_empty());
    }

    #[test]
    fn a_deferred_or_persisted_proved_publication_blocks_pruning_until_stopped() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let mut record = store.reserve(1000).unwrap();
        record.begin_network().unwrap();
        record.arm().unwrap();
        let generation = record.generation().clone();
        store
            .fail_terminal_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let error = record.stopped().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        // While the publication is deferred in memory and the record is
        // persisted as Proved, the generation is not eligible for pruning.
        assert!(
            !store.pruning_eligible(generation.as_str()).unwrap(),
            "a deferred publication must block pruning"
        );
        assert!(matches!(
            store.read(&generation).unwrap().phase,
            Phase::Proved { at: 600 }
        ));
        // A fresh store sees the persisted Proved with no in-memory deferred
        // publication, and it blocks pruning just the same.
        let reopened = fixture.store();
        assert!(
            !reopened.pruning_eligible(generation.as_str()).unwrap(),
            "a persisted Proved must block pruning"
        );
        // Publish Stopped: the deferred publication retries and the record
        // reaches the terminal state.
        store
            .fail_terminal_write
            .store(false, std::sync::atomic::Ordering::Relaxed);
        store.republish().unwrap();
        assert!(
            store.pruning_eligible(generation.as_str()).unwrap(),
            "a Stopped record must be eligible for pruning"
        );
        assert_eq!(store.status(1000, &generation), CleanupState::Stopped);
    }
}
