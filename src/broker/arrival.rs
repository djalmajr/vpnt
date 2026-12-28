//! The first minutes of the app after an update: the administrator component,
//! when the new version brings another one, and the VPNs that the former app
//! turned off.
use super::{update::Return, *};
use crate::{
    model::Profile,
    update::{Swap, returns},
};

/// After this long nothing is asked and nothing is turned on.
const LIMIT: Duration = Duration::from_secs(15 * 60);
/// How long the password question waits for the language of the window.
#[cfg(target_os = "macos")]
const LANGUAGE_LIMIT: Duration = Duration::from_secs(10);
/// As the ones that the person asks for.
#[cfg(target_os = "macos")]
const COMPONENT_LIMIT: Duration = Duration::from_secs(599);

pub(super) struct Arrival {
    /// The component still has to be asked for.
    component: bool,
    /// The helper said that it cannot serve this app as it is.
    #[cfg(target_os = "macos")]
    unusable: bool,
    language_known: bool,
    /// How many identifiers the record has.
    listed: usize,
    /// The VPNs to turn on, with the profile each one had when the component
    /// was first ready.
    again: BTreeMap<String, Option<Profile>>,
    checked: bool,
    turned_on: usize,
    started: Duration,
}

/// Time since the start of the system, with the time it slept: a computer that
/// wakes up hours later turns nothing on.
fn awake_or_asleep() -> Duration {
    // SAFETY: an all-zero timespec is valid, and the call only writes to it.
    unsafe {
        let mut now: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
        Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
    }
}

impl<S: SecretStore> Broker<S> {
    fn arrival_now(&self) -> Duration {
        #[cfg(test)]
        if let Some(now) = self.test_arrival_now {
            return now;
        }
        awake_or_asleep()
    }

    /// The build of the component that this app brings.
    #[cfg(test)]
    pub(crate) fn expecting_build(mut self, build: &str) -> Self {
        self.expected_build = Some(build.into());
        self
    }

    /// Goes on from where the former app stopped, by the record it left.
    pub fn arriving(mut self, swap: Option<Swap>) -> Self {
        self.arrival = swap.map(|swap| Arrival {
            // On Linux there is no component to ask for: the record's flag
            // is ignored, as the package restart takes care of the helper.
            component: swap.component && cfg!(target_os = "macos"),
            #[cfg(target_os = "macos")]
            unusable: false,
            language_known: false,
            listed: swap.again.len(),
            again: swap.again.into_iter().map(|id| (id, None)).collect(),
            checked: false,
            turned_on: 0,
            started: self.arrival_now(),
        });
        self
    }

    pub(crate) fn is_arriving(&self, id: &str) -> bool {
        let arrival = self.arrival.as_ref();
        arrival.is_some_and(|arrival| arrival.again.contains_key(id))
    }

    pub(crate) fn drop_arrival(&mut self) {
        self.arrival = None;
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn take_component_result(
        &mut self,
    ) -> Option<(u64, Result<crate::model::Snapshot, &'static str>)> {
        None
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn wake_for_test(&mut self) {}

    pub(super) fn observe_arrival_language(&mut self) {
        if let Some(arrival) = &mut self.arrival {
            arrival.language_known = true;
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn observe_arrival_failure(&mut self, error: Error) {
        if let Some(arrival) = &mut self.arrival {
            // The other errors pass by themselves.
            arrival.unusable = matches!(
                error,
                Error::Missing | Error::Untrusted | Error::EnrollmentRequired | Error::Incompatible
            );
        }
    }

    /// What the person decides about a VPN or the component is theirs from then
    /// on.
    pub(super) fn observe_arrival_command(&mut self, command: &Command) {
        let Some(arrival) = &mut self.arrival else {
            return;
        };
        match command {
            Command::Connect { id }
            | Command::Disconnect { id }
            | Command::Toggle { id }
            | Command::Reconnect { id }
            | Command::RemoveProfile { id } => {
                arrival.again.remove(id);
            }
            Command::DisconnectAll {} => arrival.again.clear(),
            Command::InstallHelper {} | Command::EnrollHelper {} => arrival.component = false,
            Command::RemoveHelper {} | Command::Quit {} => self.arrival = None,
            _ => {}
        }
    }

    /// One step, when there is one to take. Nothing here waits.
    pub(crate) fn continue_arrival(&mut self) {
        let now = self.arrival_now();
        let Some(arrival) = &self.arrival else {
            return;
        };
        let over = now.saturating_sub(arrival.started) >= LIMIT;
        if over || (!arrival.component && arrival.again.is_empty()) {
            if arrival.listed > 0 {
                let count = arrival.turned_on;
                self.record_arrival(&format!("step=vpns_on count={count}"));
            }
            self.arrival = None;
            return;
        }
        if self.component.busy() || self.administration.busy() {
            return;
        }
        #[cfg(target_os = "macos")]
        self.ask_for_component(now);
        self.turn_on_next();
    }

    fn record_arrival(&mut self, what: &str) {
        self.diagnostic_output
            .record(format!("vpnt: update: {what}"));
    }

    /// Asks for the installation once, as the button of the screen does.
    #[cfg(target_os = "macos")]
    fn ask_for_component(&mut self, now: Duration) {
        let is_ready = self.is_component_ready();
        let Some(arrival) = self.arrival.as_mut().filter(|arrival| arrival.component) else {
            return;
        };
        if is_ready {
            arrival.component = false;
            return;
        }
        let needed = self.helper == "outdated" || (self.helper == "missing" && arrival.unusable);
        let can_speak =
            arrival.language_known || now.saturating_sub(arrival.started) >= LANGUAGE_LIMIT;
        if !needed || !can_speak {
            return;
        }
        arrival.component = false;
        let expires = Instant::now() + COMPONENT_LIMIT;
        let asked = self.begin_component(Command::InstallHelper {}, self.locale, expires);
        self.record_arrival(match asked {
            Ok(_) => "step=component_asked",
            Err(_) => "step=component_refused",
        });
    }

    #[cfg(target_os = "macos")]
    fn enrollment_clear(&self) -> bool {
        self.component.enrollment().is_none()
    }

    #[cfg(target_os = "linux")]
    fn enrollment_clear(&self) -> bool {
        true
    }

    fn is_component_ready(&self) -> bool {
        self.ready
            && self.helper == "installed"
            && !self.component.busy()
            && self.enrollment_clear()
    }

    /// Turns on one VPN by the command of the person. It leaves the list before
    /// that, so it is turned on at most once.
    fn turn_on_next(&mut self) {
        if !self.is_component_ready() {
            return;
        }
        let Some(arrival) = &mut self.arrival else {
            return;
        };
        if !arrival.checked {
            arrival.checked = true;
            if arrival.listed > self.connections.len() {
                self.arrival = None;
                self.record_arrival("record=refused reason=profiles");
                return;
            }
        }
        let connections = &self.connections;
        arrival.again.retain(|id, known| {
            let Some(connection) = connections.get(id) else {
                return false;
            };
            let view = &connection.view;
            let same = *known.get_or_insert_with(|| view.profile.clone()) == view.profile;
            same && returns(view) && !view.state.active()
        });
        let teardowns = self.pending_teardowns();
        let next = self.arrival.as_ref().and_then(|arrival| {
            let mut waiting = arrival.again.keys();
            waiting
                .find(|id| !self.editing(id) && teardowns.iter().all(|(other, _)| other != *id))
                .cloned()
        });
        let Some(id) = next else {
            return;
        };
        let known = self.arrival.as_mut().and_then(|a| a.again.remove(&id));
        let result = self.turn_on_again(&id);
        if let Some(arrival) = &mut self.arrival {
            match result {
                Return::Sent => arrival.turned_on += 1,
                Return::Refused => {}
                Return::Lost => {
                    arrival.again.insert(id, known.flatten());
                }
            }
        }
    }
}
