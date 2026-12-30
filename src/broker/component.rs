use super::*;
use crate::{
    install::client::{Error as ComponentError, Kind, Operation, Receipt},
    localization::Locale,
    model::Enrollment,
};
type Connector =
    Box<dyn FnMut(Kind, String, Locale, Instant) -> Result<Operation, ComponentError> + Send>;
pub(super) struct Flow {
    pub(super) connect: Connector,
    current: Option<Pending>,
    completion: Option<(u64, Result<(), &'static str>)>,
    disabled: bool,
    closed: bool,
    enrollment_required: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Admitting,
    Quiescing,
    Running,
    /// The component is in place: does this account reach it?
    Verifying,
    /// The new component refused this account, which has to be enrolled.
    Refused,
}
struct Pending {
    token: u64,
    kind: Kind,
    locale: Locale,
    client: Operation,
    expires: Instant,
    epoch: u64,
    phase: Phase,
    result: Option<Result<Receipt, ComponentError>>,
    reported: bool,
    verification_failed: bool,
}
impl Flow {
    pub fn new() -> Self {
        Self {
            connect: Box::new(Operation::start),
            current: None,
            completion: None,
            disabled: false,
            closed: false,
            enrollment_required: false,
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.current.is_some() || self.completion.is_some()
    }
    pub(super) fn status(&self) -> Option<&'static str> {
        self.current.as_ref().map(|p| {
            if p.reported {
                "settling"
            } else {
                match p.kind {
                    Kind::Install if p.client.updating() => "updating",
                    Kind::Install => "installing",
                    Kind::Remove => "removing",
                    Kind::Enroll => "enrolling",
                }
            }
        })
    }
    pub(super) fn blocks_retry(&self) -> bool {
        self.closed
            || self.disabled
            || self
                .current
                .as_ref()
                .is_some_and(|p| p.phase != Phase::Verifying)
            || (self.enrollment_required && self.current.is_none())
    }
    pub(super) fn enrollment(&self) -> Option<Enrollment> {
        if self
            .current
            .as_ref()
            .is_some_and(|p| p.kind == Kind::Enroll && !p.reported)
        {
            Some(Enrollment::Pending)
        } else if self.enrollment_required {
            Some(Enrollment::Required)
        } else {
            None
        }
    }
    pub(super) fn probe_refused(&mut self) {
        self.enrollment_required = true;
        if let Some(op) = &mut self.current
            && op.kind == Kind::Install
            && op.phase == Phase::Verifying
        {
            op.phase = Phase::Refused;
        }
    }
    pub(super) fn runtime_failed(&mut self) {
        if let Some(op) = &mut self.current
            && matches!(op.kind, Kind::Install | Kind::Enroll)
            && op.phase == Phase::Verifying
        {
            op.verification_failed = true;
        }
    }
    pub(super) fn close(&mut self) {
        self.closed = true;
        if let Some(p) = &mut self.current {
            p.client.close();
        }
    }
}
impl<S: SecretStore> Broker<S> {
    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn component_fixture(
        client: Client,
        secrets: S,
        connect: impl FnMut(Kind, String, Locale, Instant) -> Result<Operation, ComponentError>
        + Send
        + 'static,
        reconnect: impl FnMut() -> Result<Client, Error> + Send + 'static,
    ) -> Self {
        let mut broker = Self::new(Some(client), secrets);
        broker.component.connect = Box::new(connect);
        broker.retry = Some(retry::Retry::fixture(reconnect));
        broker
    }
    /// Refuse admission in actor tests without opening an installer/remover.
    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn refuse_components(mut self) -> Self {
        self.component.connect =
            Box::new(|_, _, _, _| Err(ComponentError::Rejected(crate::install::Error::Busy)));
        self
    }
    pub fn begin_component(
        &mut self,
        command: Command,
        locale: Locale,
        expires: Instant,
    ) -> Result<u64, &'static str> {
        self.poll();
        if self.component.closed {
            return Err("backend_unavailable");
        }
        if self.helper == "previous_session_finishing" {
            return Err("previous_session_finishing");
        }
        if self.component.busy() || self.administration.busy() {
            return Err("component_busy");
        }
        let kind = match command {
            Command::InstallHelper {} => Kind::Install,
            Command::RemoveHelper {} => Kind::Remove,
            Command::EnrollHelper {} if self.component.enrollment_required => Kind::Enroll,
            _ => return Err("invalid_request"),
        };
        if Instant::now() >= expires {
            return Err(operation_error(kind, ComponentError::Expired));
        }
        if kind == Kind::Install && (self.component_connections_busy() || self.cleanup_unanswered())
        {
            return Err("component_busy");
        }
        if kind == Kind::Remove {
            if self.component_cleanup_unconfirmed() {
                return Err("component_cleanup_unconfirmed");
            }
            if self.cleanup_unanswered() {
                return Err("component_busy");
            }
        }
        let token = self.next.checked_add(1).ok_or("backend_unavailable")?;
        let client = (self.component.connect)(kind, format!("component-{token}"), locale, expires)
            .map_err(|error| operation_error(kind, error))?;
        self.next = token;
        self.component.current = Some(Pending {
            token,
            kind,
            locale,
            client,
            expires,
            epoch: self.epoch,
            phase: Phase::Admitting,
            result: None,
            reported: false,
            verification_failed: false,
        });
        Ok(token)
    }
    fn component_connections_busy(&self) -> bool {
        self.connections.values().any(|connection| {
            connection.view.state.active()
                || connection.view.state == State::Disconnecting
                || connection.view.cleaning
        })
    }
    fn component_cleanup_unconfirmed(&self) -> bool {
        self.connections
            .values()
            .any(|connection| connection.view.state == State::CleanupUnconfirmed)
    }
    pub fn take_component_result(&mut self) -> Option<(u64, Result<Snapshot, &'static str>)> {
        let (token, result) = self.component.completion.take()?;
        Some((token, result.map(|()| self.snapshot())))
    }
    pub fn component_busy(&self) -> bool {
        self.component.busy()
    }
    pub(super) fn poll_component(&mut self) {
        let Some(mut op) = self.component.current.take() else {
            return;
        };
        if op.result.is_none() {
            op.result = op.client.poll();
        }
        // An update keeps the accounts that already had access, so the
        // password is asked again only when the new component refused this one.
        if op.phase == Phase::Refused
            && !op.reported
            && !self.component.closed
            && Instant::now() < op.expires
        {
            match (self.component.connect)(
                Kind::Enroll,
                format!("enroll-{}", op.token),
                op.locale,
                op.expires,
            ) {
                Ok(client) => {
                    op.kind = Kind::Enroll;
                    op.client = client;
                    op.phase = Phase::Admitting;
                    op.result = None;
                }
                Err(error) => {
                    self.component.completion =
                        Some((op.token, Err(operation_error(Kind::Enroll, error))));
                    return;
                }
            }
        }
        if self.component.closed || Instant::now() >= op.expires || op.verification_failed {
            op.client.close();
            if !op.reported {
                let code = if op.phase == Phase::Verifying {
                    "enroll_unconfirmed"
                } else if self.component.closed {
                    operation_error(op.kind, ComponentError::Canceled)
                } else {
                    operation_error(op.kind, ComponentError::Expired)
                };
                self.component.completion = Some((op.token, Err(code)));
                op.reported = true;
                if op.phase == Phase::Verifying {
                    self.lost(self.helper == "outdated");
                }
            }
        }
        if let Some(Err(error)) = op.result
            && !op.reported
        {
            self.component.completion = Some((op.token, Err(operation_error(op.kind, error))));
            op.reported = true;
        }
        if !op.reported && op.phase == Phase::Admitting {
            let refusal = match op.kind {
                Kind::Install => (self.component_connections_busy() || self.cleanup_unanswered())
                    .then_some("component_busy"),
                Kind::Remove => {
                    if self.component_cleanup_unconfirmed() {
                        Some("component_cleanup_unconfirmed")
                    } else if self.cleanup_unanswered() {
                        Some("component_busy")
                    } else {
                        None
                    }
                }
                Kind::Enroll => None,
            };
            if let Some(code) = refusal {
                op.client.close();
                self.component.completion = Some((op.token, Err(code)));
                op.reported = true;
            }
        }
        if op.reported {
            if op.client.finished() {
                if op.kind == Kind::Install
                    && matches!(op.phase, Phase::Running | Phase::Verifying | Phase::Refused)
                {
                    self.component.disabled = false;
                    self.enable_runtime();
                } else if !self.component.disabled {
                    self.wake_runtime();
                }
                return;
            }
        } else {
            if op.phase == Phase::Admitting && op.client.prepared() {
                self.lost(false);
                op.phase = Phase::Quiescing;
            }
            if op.phase == Phase::Quiescing && self.client.as_ref().is_none_or(Client::finished) {
                op.client.proceed();
                op.phase = Phase::Running;
            }
            if op.phase == Phase::Running && op.client.finished() {
                match (&op.kind, &op.result) {
                    (Kind::Install, Some(Ok(Receipt::Installed { .. })))
                    | (Kind::Enroll, Some(Ok(Receipt::Enrolled))) => {
                        self.component.disabled = false;
                        self.enable_runtime();
                        op.epoch = self.epoch;
                        op.phase = Phase::Verifying;
                    }
                    (Kind::Remove, Some(Ok(Receipt::Removed { .. }))) => {
                        self.component.disabled = true;
                        self.component.enrollment_required = false;
                        self.client = None;
                        self.dead = true;
                        self.ready = false;
                        self.helper = "missing";
                        self.component.completion = Some((op.token, Ok(())));
                        return;
                    }
                    (_, Some(Ok(_))) => {
                        self.component.completion = Some((
                            op.token,
                            Err(operation_error(op.kind, ComponentError::InvalidReply)),
                        ));
                        self.wake_runtime();
                        return;
                    }
                    _ => {}
                }
            }
            if op.phase == Phase::Verifying
                && self.ready
                && self.helper == "installed"
                && self.epoch > op.epoch
            {
                self.component.enrollment_required = false;
                self.component.completion = Some((op.token, Ok(())));
                return;
            }
        }
        self.component.current = Some(op);
    }
    /// The next attempt to reach the helper does not wait.
    #[cfg(all(test, feature = "desktop"))]
    pub(super) fn wake_for_test(&mut self) {
        self.wake_runtime();
    }
    fn enable_runtime(&mut self) {
        if self.component.closed {
            return;
        }
        if self.retry.is_none() {
            self.retry = Some(retry::Retry::runtime());
        }
        self.wake_runtime();
    }
    fn wake_runtime(&mut self) {
        if let Some(retry) = &mut self.retry {
            retry.wake();
        }
    }
}
fn operation_error(kind: Kind, error: ComponentError) -> &'static str {
    if kind != Kind::Enroll {
        return map_error(error);
    }
    match error {
        ComponentError::Expired => "enroll_expired",
        ComponentError::Canceled => "enroll_canceled",
        ComponentError::Untrusted | ComponentError::Incompatible => "enroll_incompatible",
        _ => "enroll_unconfirmed",
    }
}
fn map_error(error: ComponentError) -> &'static str {
    match error {
        ComponentError::Expired => "component_expired",
        ComponentError::Canceled => "component_canceled",
        ComponentError::Untrusted | ComponentError::Incompatible => "component_incompatible",
        ComponentError::Rejected(crate::install::Error::Busy) => "component_busy",
        ComponentError::Rejected(crate::install::Error::PreviousSessionFinishing) => {
            "previous_session_finishing"
        }
        _ => "component_unconfirmed",
    }
}
#[cfg(test)]
mod tests;
