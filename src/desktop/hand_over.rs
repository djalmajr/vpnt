//! The passage from this app to the new one, already in its place: this app
//! gives way, opens the new one and leaves only when the new one answers. When
//! that does not happen, the new one is ended and this one comes back.
//!
//! It runs on the thread of the installation. What belongs to the main loop is
//! asked through [`Host`], and the main loop never waits for this thread.
mod launched;
#[cfg(test)]
mod tests;

use crate::{
    ctl::{
        Listener,
        client::{Found, running_version},
    },
    diagnostic_sink::{BROKER, Sink},
    update::{HandOver, Installed, Opened, Version},
};
use launched::Launched;
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Sender},
    time::{Duration, Instant},
};
#[cfg(test)]
pub(super) use tests::NoHost;

/// How long the main loop has to answer.
const HOST_LIMIT: Duration = Duration::from_secs(5);
/// From the request to open the new app to its first snapshot.
const UP_LIMIT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// What the passage needs from the main loop of this app.
pub(crate) trait Host: Send {
    /// Stops the control socket, closes the panel and hides the tray icon.
    /// False when the main loop did not answer.
    fn give_way(&mut self) -> bool;
    /// Undoes it. Harmless when nothing was done.
    fn come_back(&mut self);
}

/// The same requests, as the main loop gets them.
pub(super) enum Request {
    /// The answer carries the socket, which takes a while to stop: that is not
    /// for the main loop.
    GiveWay(Sender<Option<Listener>>),
    ComeBack(Sender<()>),
}

/// The real main loop, behind the function that sends an event to it.
pub(super) struct MainLoop<F>(pub F);

impl<F: Fn(Request) -> bool + Send> Host for MainLoop<F> {
    fn give_way(&mut self) -> bool {
        let (answer, answers) = mpsc::channel();
        if !(self.0)(Request::GiveWay(answer)) {
            return false;
        }
        // Dropping the listener stops it.
        answers.recv_timeout(HOST_LIMIT).map(drop).is_ok()
    }

    fn come_back(&mut self) {
        let (answer, answers) = mpsc::channel();
        if (self.0)(Request::ComeBack(answer)) {
            let _ = answers.recv_timeout(HOST_LIMIT);
        }
    }
}

type Open = fn(&Path, Instant) -> Result<Launched, &'static str>;
type Log = Box<dyn FnMut(String) + Send>;

pub(super) struct Passage<H> {
    /// The place of the app, where the new one already is.
    app: PathBuf,
    socket: PathBuf,
    host: H,
    /// Asks macOS to open the app.
    open: Open,
    log: Log,
    /// The version of the record.
    to: Option<Version>,
}

impl<H: Host> Passage<H> {
    /// For the running app. `None` when it is not in a bundle or has no place
    /// for the control socket.
    pub fn current(host: H) -> Option<Self> {
        let executable = std::env::current_exe().ok()?.canonicalize().ok()?;
        // <name>.app/Contents/MacOS/<executable>
        let app = executable.ancestors().nth(3)?.to_owned();
        let socket = crate::ctl::socket_path().ok()?;
        let log = Box::new(|line| (&BROKER).record(line));
        Some(Self::new(app, socket, host, log))
    }

    fn new(app: PathBuf, socket: PathBuf, host: H, log: Log) -> Self {
        Self {
            app,
            socket,
            host,
            open: launched::open,
            log,
            to: None,
        }
    }

    fn step(&mut self, what: &str) {
        (self.log)(format!("vpnt: update: step={what}"));
    }

    /// The reason, when the new app is not up. It does not run any more then.
    fn pass(&mut self) -> Result<(), String> {
        let to = self.to.take().ok_or("version")?;
        if !self.host.give_way() {
            // The main loop may still obey later: the next request undoes it.
            self.host.come_back();
            return Err("host".into());
        }
        self.step("gave_way");
        let outcome = self.open_and_prove(to);
        if outcome.is_err() {
            self.host.come_back();
        }
        outcome
    }

    fn open_and_prove(&mut self, to: Version) -> Result<(), String> {
        let until = Instant::now() + UP_LIMIT;
        let new = (self.open)(&self.app, until)?;
        self.step("opened");
        let Err(reason) = self.prove(&new, to, until) else {
            return Ok(());
        };
        let left = if new.end() { "" } else { " process=left" };
        Err(format!("{reason}{left}"))
    }

    /// Waits until the process that was opened, and no other, answers with the
    /// version of the record.
    fn prove(&self, new: &Launched, to: Version, until: Instant) -> Result<(), &'static str> {
        let mut reason = "silent";
        loop {
            if !new.is_running() {
                return Err("ended");
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(reason);
            }
            match running_version(&self.socket, left, |stream| new.is_behind(stream)) {
                Found::Version(version) if Version::parse(&version) == Some(to) => return Ok(()),
                Found::Version(_) => return Err("another_version"),
                Found::Refused => reason = "another_process",
                Found::Nothing => {}
            }
            std::thread::sleep(POLL_INTERVAL.min(left));
        }
    }
}

impl<H: Host> HandOver for Passage<H> {
    fn expect(&mut self, version: Version) {
        self.to = Some(version);
    }

    fn open(&mut self, _: &Installed) -> Opened {
        self.run()
    }
}

impl<H: Host> Passage<H> {
    fn run(&mut self) -> Opened {
        match self.pass() {
            Ok(()) => {
                self.step("up");
                Opened::Up
            }
            Err(reason) => {
                self.step(&format!("did_not_open reason={reason}"));
                Opened::DidNotOpen
            }
        }
    }
}
