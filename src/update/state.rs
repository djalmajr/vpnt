//! What is known about updates and when to ask again. Time comes in with each
//! call, so nothing here waits or reads a clock.
use super::{Failed, Mode, Package, Record, Release, Status, UpdateView, Version};
use std::time::{Duration, Instant};

const FIRST_CHECK: Duration = Duration::from_secs(30);
const AFTER_SUCCESS: Duration = Duration::from_secs(60 * 60);
const AFTER_FAILURE: Duration = Duration::from_secs(10 * 60);

/// The one check that is waiting for its thread or running on it.
#[derive(Clone, Copy, Debug)]
struct Check {
    /// Somebody asked for it, so its failure is shown.
    explicit: bool,
    started: bool,
}

#[derive(Clone, Debug)]
pub struct State {
    current: Version,
    record: Record,
    latest: Option<Version>,
    /// Of `latest`, when its release has a valid one.
    package: Option<Package>,
    checked_at: Option<u64>,
    /// The status while no explicit check is running.
    settled: Status,
    check: Option<Check>,
    /// The next automatic check; `None` with the mode `off`.
    due: Option<Instant>,
}

impl State {
    pub fn new(current: Version, record: Record, now: Instant) -> Self {
        Self {
            current,
            record,
            latest: None,
            package: None,
            checked_at: None,
            settled: Status::Idle,
            check: None,
            due: (record.mode == Mode::Notify).then(|| now + FIRST_CHECK),
        }
    }

    /// Asks for a check, or joins the one already there.
    pub fn request_check(&mut self) {
        match &mut self.check {
            Some(check) => check.explicit = true,
            None => {
                self.check = Some(Check {
                    explicit: true,
                    started: false,
                });
            }
        }
    }

    /// Whether the caller must make one request now and report it to
    /// [`Self::finish`]. It is never true again before that report.
    pub fn begin(&mut self, now: Instant) -> bool {
        match &mut self.check {
            Some(check) => !std::mem::replace(&mut check.started, true),
            None if self.due.is_some_and(|due| now >= due) => {
                self.check = Some(Check {
                    explicit: false,
                    started: true,
                });
                true
            }
            None => false,
        }
    }

    /// When [`Self::begin`] is worth calling again without another command.
    pub fn wake_at(&self) -> Option<Instant> {
        self.due
    }

    /// [`Self::answered`] for a release without a package.
    pub fn finish(&mut self, now: Instant, unix: u64, outcome: Result<Version, Failed>) {
        let release = outcome.map(|version| Release {
            version,
            package: None,
        });
        self.answered(now, unix, release);
    }

    pub fn answered(&mut self, now: Instant, unix: u64, outcome: Result<Release, Failed>) {
        let explicit = self.check.take().is_some_and(|check| check.explicit);
        let pause = match outcome {
            Ok(release) => {
                let release = Some(release).filter(|release| release.version > self.current);
                self.latest = release.as_ref().map(|release| release.version);
                self.package = release.and_then(|release| release.package);
                self.settled = match self.latest {
                    Some(_) => Status::Available,
                    None => Status::Current,
                };
                self.checked_at = Some(unix);
                AFTER_SUCCESS
            }
            Err(Failed) => {
                if explicit {
                    self.settled = Status::Failed;
                }
                AFTER_FAILURE
            }
        };
        self.due = (self.record.mode == Mode::Notify).then(|| now + pause);
    }

    pub fn set_mode(&mut self, mode: Mode, now: Instant) {
        if mode == self.record.mode {
            return;
        }
        self.record.mode = mode;
        self.due = (mode == Mode::Notify).then_some(now);
    }

    /// Hides the present `latest`, and no other version, until a higher one.
    pub fn snooze(&mut self, version: &str) -> Result<(), Failed> {
        let latest = self.latest.ok_or(Failed)?;
        if Version::parse(version) != Some(latest) {
            return Err(Failed);
        }
        self.record.snoozed = self.record.snoozed.max(Some(latest));
        Ok(())
    }

    pub fn record(&self) -> Record {
        self.record
    }

    pub fn current(&self) -> Version {
        self.current
    }

    pub fn latest(&self) -> Option<Version> {
        self.latest
    }

    /// The package of the present `latest`.
    pub fn package(&self) -> Option<&Package> {
        self.package.as_ref()
    }

    /// The page of the present `latest`.
    pub fn page(&self) -> Option<String> {
        self.latest.map(Version::page)
    }

    pub fn view(&self) -> UpdateView {
        UpdateView {
            mode: self.record.mode,
            // An automatic check is silent: only one somebody asked for shows.
            status: match self.check {
                Some(Check { explicit: true, .. }) => Status::Checking,
                _ => self.settled,
            },
            latest: self.latest.map(|latest| latest.to_string()),
            checked_at: self.checked_at,
            notice: self.record.mode == Mode::Notify
                && self.latest.is_some()
                && self.latest > self.record.snoozed,
            installable: false,
            install: None,
        }
    }
}
