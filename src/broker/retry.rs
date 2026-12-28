use crate::helper::client::{Client, Error};
use std::time::{Duration, Instant};

/// Says when the first attempt may be made.
pub type Hold = Box<dyn FnMut() -> bool + Send>;

pub(super) struct Retry {
    connect: Box<dyn FnMut() -> Result<Client, Error> + Send>,
    next: Instant,
    delay: Duration,
    minimum: Duration,
    hold: Option<Hold>,
}
impl Retry {
    pub(super) fn runtime() -> Self {
        Self::new(Client::runtime, Duration::from_secs(1))
    }
    fn new(
        connect: impl FnMut() -> Result<Client, Error> + Send + 'static,
        minimum: Duration,
    ) -> Self {
        Self {
            connect: Box::new(connect),
            next: Instant::now(),
            delay: minimum,
            minimum,
            hold: None,
        }
    }
    pub(super) fn held(self, hold: Option<Hold>) -> Self {
        Self { hold, ..self }
    }
    /// The first attempt still waits for its moment.
    pub(super) fn is_held(&self) -> bool {
        self.hold.is_some()
    }
    #[cfg(test)]
    pub(super) fn fixture(connect: impl FnMut() -> Result<Client, Error> + Send + 'static) -> Self {
        Self::new(connect, Duration::from_millis(20))
    }
    pub(super) fn attempt(&mut self, previous: Option<&Client>) -> Option<Result<Client, Error>> {
        if Instant::now() < self.next || previous.is_some_and(|c| !c.finished()) {
            return None;
        }
        if self.hold.as_mut().is_some_and(|may_start| !may_start()) {
            return None;
        }
        self.hold = None;
        let result = (self.connect)();
        if result.is_err() {
            self.defer();
        }
        Some(result)
    }
    pub(super) fn defer(&mut self) {
        self.next = Instant::now() + self.delay;
        self.delay = (self.delay * 2).min(Duration::from_secs(30));
    }
    pub(super) fn ready(&mut self) {
        self.delay = self.minimum;
    }
    #[cfg(target_os = "macos")]
    pub(super) fn wake(&mut self) {
        self.next = Instant::now();
        self.delay = self.minimum;
    }
}
