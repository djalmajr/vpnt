use super::*;

impl<S: SecretStore> Broker<S> {
    /// The shared finalization both the legacy Quit and the typed
    /// `RequestQuit` path execute once the broker proves the teardown is
    /// done: close the component, drop the retry loop, mark the helper lost,
    /// and read the resulting snapshot.
    ///
    /// The legacy Quit returns its snapshot straight from here; the typed
    /// path calls it once `poll_quit` reports the conclusion, with no new
    /// `poll()` between the proof and the finalization.
    pub(crate) fn finalize_quit(&mut self) -> Snapshot {
        // The typed quit never passed through `interrupt_automatic`.
        self.interrupt_automatic(&Command::Quit {});
        self.component.close();
        self.retry = None;
        self.lost(false);
        self.refresh_actions();
        self.snapshot()
    }

    /// True while an admin operation is running. The actor refuses a new
    /// quit with the existing admin-busy code while one is in flight.
    /// Only compiled with the configurations that mount the normal actor: its
    /// sole caller is the desktop actor.
    #[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
    pub(crate) fn admin_in_progress(&self) -> bool {
        self.administration.busy()
    }

    pub fn dispatch(
        &mut self,
        command: Command,
        expires: Instant,
    ) -> Result<Snapshot, &'static str> {
        #[cfg(target_os = "linux")]
        if matches!(
            &command,
            Command::InstallHelper {} | Command::RemoveHelper {} | Command::EnrollHelper {}
        ) {
            return Err("unsupported");
        }
        self.poll();
        // Direct Broker callers carry the same manual intent as the actor.
        // Interrupt after poll so newly observed reconnect work is covered too.
        if matches!(
            &command,
            Command::Connect { .. } | Command::Disconnect { .. } | Command::DisconnectAll {}
        ) {
            self.interrupt_automatic(&command);
        }
        // Taken before any refusal: it belongs to this request only.
        let waiting = std::mem::take(&mut self.disconnect_all_waiting);
        if Instant::now() >= expires {
            return Err("backend_unavailable");
        }
        if self.component.busy()
            && !matches!(
                command,
                Command::GetSnapshot {}
                    | Command::Resize { .. }
                    | Command::Dismiss { .. }
                    | Command::Hide {}
                    | Command::OpenProject {}
                    | Command::Quit {}
            )
        {
            return Err("component_busy");
        }
        #[cfg(target_os = "macos")]
        if self.component.enrollment().is_some()
            && matches!(
                command,
                Command::Connect { .. }
                    | Command::Toggle { .. }
                    | Command::Reconnect { .. }
                    | Command::SaveSecrets { .. }
            )
        {
            return Err("backend_unavailable");
        }
        match command {
            // The actor answers `SetDraft` before the broker sees it; a
            // direct dispatch has nothing to do with it.
            Command::SetDraft { .. } => return Err("unavailable"),
            Command::GetSnapshot {}
            | Command::Resize { .. }
            | Command::Dismiss { .. }
            | Command::Hide {}
            | Command::OpenProject {} => {}
            Command::Quit {} => return Ok(self.finalize_quit()),
            Command::Connect { id } => {
                let state = self.connections.get(&id).ok_or("not_found")?.view.state;
                if !self.ready {
                    return Err("backend_unavailable");
                }
                if self.editing(&id) {
                    return Err("admin_busy");
                }
                if state == State::Disconnecting {
                    return Err("unavailable");
                }
                if !state.active() {
                    self.connect(&id, false, expires)?;
                }
            }
            Command::Disconnect { id } => {
                self.connections.get(&id).ok_or("not_found")?;
                if !self.ready {
                    return Err("backend_unavailable");
                }
                if self.editing(&id) {
                    return Err("admin_busy");
                }
                self.disconnect(&id)?;
            }
            Command::Toggle { id } => {
                let state = self.connections.get(&id).ok_or("not_found")?.view.state;
                if state.active() {
                    self.disconnect(&id)?;
                } else {
                    self.connect(&id, false, expires)?;
                }
            }
            Command::Reconnect { id } => self.connect(&id, true, expires)?,
            Command::DisconnectAll {} => {
                // The interruption already forgot the waits, so `waiting`
                // says who had one. A dropped VPN without a wait and an off
                // one get no new generation. The ones that are up go first:
                // a full request queue refuses the rest.
                let mut ids: Vec<_> = self
                    .connections
                    .iter()
                    .filter(|(id, c)| c.view.state.active() || waiting.contains(id))
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.sort_by_key(|id| waiting.contains(id));
                for id in ids {
                    self.disconnect(&id)?;
                }
            }
            Command::Probe { id } => {
                let c = self.connections.get(&id).ok_or("not_found")?;
                if c.view.state == State::CleanupUnconfirmed {
                    self.verify_cleanup(&id)?;
                    self.refresh_actions();
                    return Ok(self.snapshot());
                }
                if !matches!(
                    c.view.state,
                    State::Connected | State::Verifying | State::Unresponsive
                ) {
                    return Err("unavailable");
                }
                let generation = c.generation;
                self.submit(
                    &id,
                    generation,
                    protocol::Command::Probe {
                        id: id.clone(),
                        generation,
                    },
                    None,
                )?;
                // Only a V4-confirmed helper can report a result, so only
                // then does the card show the test in progress.
                if self.test_capable {
                    let now = self.now();
                    if let Some(c) = self.connections.get_mut(&id)
                        && matches!(
                            c.view.state,
                            State::Connected | State::Verifying | State::Unresponsive
                        )
                    {
                        c.view.test = Some(crate::model::TunnelTest::Running);
                        c.test_since = Some(now);
                    }
                }
            }
            Command::SaveSecrets { id, password, psk } => {
                if self.editing(&id) {
                    return Err("admin_busy");
                }
                let c = self.connections.get_mut(&id).ok_or("not_found")?;
                let credentials = Credentials { password, psk };
                credentials
                    .validate(c.view.profile.kind)
                    .map_err(|_| "invalid_secret")?;
                if needs_credentials(c.view.profile.kind) {
                    self.secrets
                        .save(&id, c.view.profile.kind, &credentials)
                        .map_err(|_| "backend_unavailable")?;
                    c.view.has_password = true;
                    c.view.has_psk = c.view.profile.kind == VpnKind::Ipsec;
                    if c.view.state == State::MissingSecret {
                        set_state(c, State::Off);
                    }
                }
            }
            Command::SetPreferences { preferences } => {
                match self.preferences_host.apply(preferences, expires) {
                    Ok(observed) => self.preferences = observed,
                    Err(failure) => {
                        self.preferences = failure.observed;
                        self.refresh_actions();
                        return Err(failure.error.code());
                    }
                }
            }
            Command::SetDemoState { .. } => return Err("invalid_request"),
            // The actor intercepts the typed contract before dispatch; the
            // bridge must never route it here. The arm keeps the enum's
            // exhaustiveness honest.
            Command::RequestQuit { .. } => return Err("invalid_request"),
            // The host/actor answers the closed-dialog report before the
            // broker; reaching dispatch means the routing missed it.
            Command::QuitDialogClosed {} => return Err("invalid_request"),
            // The actor answers the update commands before the broker.
            Command::CheckUpdate {}
            | Command::SnoozeUpdate { .. }
            | Command::SetUpdateMode { .. }
            | Command::OpenRelease {}
            | Command::InstallUpdate { .. }
            | Command::ConfirmUpdate { .. }
            | Command::CancelUpdate {} => return Err("invalid_request"),
            #[cfg(target_os = "linux")]
            Command::InspectOvpnRoute { id, destination } => {
                self.inspect_ovpn_route(&id, &destination, expires)?;
            }
            Command::InspectOvpn { .. } | Command::ListCertificates { .. } => {
                return Err("unsupported");
            }
            Command::SaveProfile { .. }
            | Command::RemoveProfile { .. }
            | Command::InstallHelper {}
            | Command::EnrollHelper {}
            | Command::RemoveHelper {} => return Err("not_implemented"),
            // The Linux host answers the internal show-panel request before
            // the actor; the broker never sees it.
            #[cfg(target_os = "linux")]
            Command::ShowPanel {} => return Err("not_implemented"),
        }
        self.refresh_actions();
        Ok(self.snapshot())
    }
    fn connect(&mut self, id: &str, reconnect: bool, expires: Instant) -> Result<(), &'static str> {
        // Every caller is a user command: it may arrive after a note that the
        // interruption before the dispatch did not see.
        if let Some(c) = self.connections.get_mut(id) {
            c.policy.redial.forget();
        }
        self.connect_guarded(id, reconnect, expires, &|| true)
    }
    fn verify_cleanup(&mut self, id: &str) -> Result<(), &'static str> {
        if !self.ready || !self.cleanup_capable {
            return Err("unavailable");
        }
        if self.cleanup_verify.is_some() {
            return Err("profile_busy");
        }
        let next = self.next.checked_add(1).ok_or("unavailable")?;
        let request = format!("cleanup-{next}");
        let observed = self
            .connections
            .iter()
            .map(|(id, connection)| (id.clone(), connection.generation))
            .collect();
        self.client
            .as_ref()
            .ok_or("backend_unavailable")?
            .send(Request {
                id: request.clone(),
                command: protocol::Command::VerifyCleanup { profile: id.into() },
            })
            .map_err(|_| "backend_unavailable")?;
        self.next = next;
        self.cleanup_verify = Some(CleanupVerify {
            request,
            profile: id.into(),
            observed,
        });
        Ok(())
    }
    pub(super) fn connect_guarded(
        &mut self,
        id: &str,
        reconnect: bool,
        expires: Instant,
        current: &dyn Fn() -> bool,
    ) -> Result<(), &'static str> {
        if !current() {
            return Err("operation_canceled");
        }
        if !self.ready {
            return Err("backend_unavailable");
        }
        if self.component.busy() {
            return Err("component_busy");
        }
        if self.editing(id) {
            return Err("admin_busy");
        }
        let c = self.connections.get_mut(id).ok_or("not_found")?;
        if c.view.state == State::CleanupUnconfirmed {
            return Err("profile_busy");
        }
        let credentials = if needs_credentials(c.view.profile.kind) {
            match self.secrets.load(id, c.view.profile.kind) {
                Ok(credentials) => credentials,
                Err(crate::secrets::SecretError::Missing) => {
                    c.view.has_password = false;
                    c.view.has_psk = false;
                    set_state(c, State::MissingSecret);
                    return Ok(());
                }
                Err(crate::secrets::SecretError::Denied) => {
                    // The store refused the read (macOS keychain: interaction
                    // not allowed, auth failed, user canceled). Log one line
                    // with the profile id only, and surface the distinct code
                    // so the UI can ask for access instead of blaming the
                    // backend. Secret values never reach the log.
                    self.diagnostic_output.record(format!(
                        "vpnt: broker: command=connect event=secret_denied id={id}"
                    ));
                    return Err("secret_denied");
                }
                Err(_) => return Err("backend_unavailable"),
            }
        } else {
            Credentials {
                password: "".into(),
                psk: "".into(),
            }
        };
        if !current() {
            return Err("operation_canceled");
        }
        if self.component.busy() {
            return Err("component_busy");
        }
        credentials
            .validate(c.view.profile.kind)
            .map_err(|_| "invalid_secret")?;
        if Instant::now() >= expires {
            return Err("backend_unavailable");
        }
        let generation = c.generation.checked_add(1).ok_or("unavailable")?;
        self.submit(
            id,
            generation,
            protocol::Command::Connect {
                id: id.into(),
                generation,
                credentials,
                interval: self.preferences.interval,
            },
            Some(if reconnect {
                State::Reconnecting
            } else {
                State::Connecting
            }),
        )
    }
    pub(super) fn disconnect(&mut self, id: &str) -> Result<(), &'static str> {
        let c = self.connections.get_mut(id).ok_or("not_found")?;
        c.policy.redial.forget();
        let generation = c.generation.checked_add(1).ok_or("unavailable")?;
        self.submit(
            id,
            generation,
            protocol::Command::Disconnect {
                id: id.into(),
                generation,
            },
            Some(State::Disconnecting),
        )
    }
    pub(super) fn submit(
        &mut self,
        id: &str,
        generation: u64,
        command: protocol::Command,
        state: Option<State>,
    ) -> Result<(), &'static str> {
        self.submit_with_send(id, generation, command, state, Client::send)
    }

    pub(super) fn submit_with_send(
        &mut self,
        id: &str,
        generation: u64,
        command: protocol::Command,
        state: Option<State>,
        send: impl FnOnce(&Client, Request) -> Result<(), Error>,
    ) -> Result<(), &'static str> {
        if !self.ready {
            return Err("backend_unavailable");
        }
        let next = self.next.checked_add(1).ok_or("unavailable")?;
        let request = format!("operation-{next}");
        let connecting = matches!(command, protocol::Command::Connect { .. });
        let disconnecting = matches!(command, protocol::Command::Disconnect { .. });
        let client = self.client.as_ref().ok_or("backend_unavailable")?;
        let replacing = connecting
            && self
                .connections
                .get(id)
                .is_some_and(|c| c.generation != generation);
        let paused = if disconnecting || replacing {
            self.signing.pause_pending_for_send(id)
        } else {
            None
        };
        let sent = send(
            client,
            Request {
                id: request.clone(),
                command,
            },
        );
        if sent.is_err() {
            if let Some(canceled) = paused {
                canceled.resume_after_failed_send();
            }
            return Err("backend_unavailable");
        }
        self.next = next;
        let c = self.connections.get_mut(id).ok_or("not_found")?;
        let diagnostic_command = if connecting {
            Some("connect")
        } else if disconnecting {
            Some("disconnect")
        } else {
            None
        };
        if let Some(command) = diagnostic_command {
            self.diagnostic_output.record(format!(
                "vpnt: broker: command={command} event=submitted id={id} generation={generation}"
            ));
        }
        // A request replaced while still unanswered joins the queue behind
        // the new one, so its refusal still restores the state from before
        // the first request of the chain. An accepted request is not
        // queued: the service already moved to its state.
        let superseded = match c.pending.take() {
            Some(mut old) if !old.accepted => {
                let mut chain = std::mem::take(&mut old.superseded);
                chain.push(old);
                chain
            }
            Some(old) => old.superseded,
            None => Vec::new(),
        };
        c.pending = Some(Pending {
            id: request,
            diagnostic_command,
            previous: (c.generation, c.view.state, c.view.failure.clone()),
            accepted: false,
            superseded,
            #[cfg(feature = "desktop")]
            is_return: false,
        });
        // The stored reason carries its generation; the comparison in
        // `apply_token_module_reason` keeps it from naming a new attempt,
        // so advancing the generation does not clear it.
        c.generation = generation;
        if let Some(state) = state {
            set_state(c, state);
        }
        if connecting {
            self.register_signing_connect(id);
        }
        if connecting || disconnecting {
            self.reconcile_signing();
        }
        Ok(())
    }
}
