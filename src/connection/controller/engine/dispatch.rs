#[cfg(target_os = "linux")]
use super::super::ovpn_route_evidence;
use super::*;
use crate::diagnostic_sink::{self, Sink};
#[cfg(target_os = "linux")]
use crate::{
    helper::protocol::{RouteConfiguration, RouteCoverage},
    netd::protocol::supported_transport,
};

#[cfg(target_os = "macos")]
pub(super) fn dispatch_sign_reply(
    request: Request,
    signers: Option<&RemoteSigners>,
    output: &mut VecDeque<Message>,
) -> Option<Request> {
    let Command::SignReply {
        id,
        profile,
        generation,
        epoch,
        result,
    } = request.command
    else {
        return Some(request);
    };
    let accepted = valid_profile_id(&request.id)
        && signers.is_some_and(|signers| signers.deliver(id, &profile, generation, epoch, result));
    output.push_back(if accepted {
        Message::Accepted { id: request.id }
    } else {
        Message::Failed {
            id: request.id,
            error: ErrorCode::InvalidRequest,
        }
    });
    None
}

#[allow(
    clippy::too_many_arguments,
    reason = "the capabilities travel with the request they gate"
)]
pub(super) fn dispatch<F: Factory>(
    request: Request,
    factory: &F,
    slots: &mut BTreeMap<String, Slot<'_>>,
    output: &mut VecDeque<Message>,
    interval: &ProbeClock,
    cleanup_capable: bool,
    note_level: FailureNoteLevel,
    route_evidence_capable: bool,
) {
    dispatch_with_diagnostics(
        request,
        factory,
        slots,
        output,
        interval,
        cleanup_capable,
        note_level,
        route_evidence_capable,
        &mut &diagnostic_sink::ENGINE,
    );
}

#[allow(
    clippy::too_many_arguments,
    reason = "the diagnostic sink is independent of protocol output"
)]
pub(super) fn dispatch_with_diagnostics<F: Factory>(
    request: Request,
    factory: &F,
    slots: &mut BTreeMap<String, Slot<'_>>,
    output: &mut VecDeque<Message>,
    interval: &ProbeClock,
    cleanup_capable: bool,
    note_level: FailureNoteLevel,
    route_evidence_capable: bool,
    diagnostics: &mut impl Sink,
) {
    #[cfg(not(target_os = "linux"))]
    let _ = route_evidence_capable;

    let fail = |output: &mut VecDeque<_>, error| {
        output.push_back(Message::Failed {
            id: request.id.clone(),
            error: note_level.project_error(error),
        })
    };
    if !valid_profile_id(&request.id) {
        fail(output, ErrorCode::InvalidRequest);
        return;
    }
    if let Command::VerifyCleanup { profile } = &request.command {
        if !cleanup_capable {
            fail(output, ErrorCode::Unavailable);
            return;
        }
        let Some(slot) = slots.get(profile) else {
            fail(output, ErrorCode::ProfileNotFound);
            return;
        };
        // A queued or live attempt owns its own inventory. Recovery may only
        // examine this profile after its worker has finished and been joined.
        if slot.worker.is_some() || slot.pending.is_some() {
            fail(output, ErrorCode::ProfileBusy);
            return;
        }
        let _ = factory.verify_cleanup(&slot.profile);
        output.push_back(snapshot(request.id, factory, slots, true, note_level));
        return;
    }
    // A global cadence preference: no profile/slot lookup, no credential or
    // network authority. The handler only replaces shared durations in place.
    if let Command::SetProbeInterval {
        interval: requested,
    } = &request.command
    {
        interval.set(requested.duration());
        for slot in slots.values_mut() {
            slot.interval.set(requested.duration());
        }
        output.push_back(Message::Accepted { id: request.id });
        return;
    }
    // A private read-only query: it starts no attempt, changes no route and
    // probes no TCP. Only the negotiated Linux capability admits it, and only
    // the queried generation's own OpenVPN attempt answers.
    #[cfg(target_os = "linux")]
    if let Command::OvpnRouteEvidence {
        profile,
        generation,
        destination,
    } = &request.command
    {
        if !route_evidence_capable {
            fail(output, ErrorCode::Unavailable);
            return;
        }
        if !valid_profile_id(profile) || !supported_transport(*destination) {
            fail(output, ErrorCode::InvalidRequest);
            return;
        }
        let Some(slot) = slots.get(profile.as_str()) else {
            fail(output, ErrorCode::ProfileNotFound);
            return;
        };
        if *generation == 0 {
            fail(output, ErrorCode::InvalidRequest);
            return;
        }
        // Any mismatch yields unknown evidence without data of another
        // generation or kind. The live worker answers only for its own
        // generation; a generation whose worker is gone keeps only the
        // terminal classification of its failed attempt, tagged with the
        // generation.
        let (interface, coverage, configuration) =
            if slot.profile.kind != VpnKind::Ovpn || *generation != slot.generation {
                (None, RouteCoverage::Unknown, RouteConfiguration::Unknown)
            } else if let Some(worker) = slot
                .worker
                .as_ref()
                .filter(|worker| worker.generation == *generation)
            {
                match worker.evidence.get() {
                    Some(observation) => {
                        let observed = observation
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        let coverage = match observed.covers(*destination) {
                            Some(true) => RouteCoverage::Covered,
                            Some(false) => RouteCoverage::NotCovered,
                            None => RouteCoverage::NotObserved,
                        };
                        (
                            observed.interface.clone(),
                            coverage,
                            wire_configuration(observed.configuration),
                        )
                    }
                    // An empty cell is unknown data, never another attempt's.
                    None => (None, RouteCoverage::Unknown, RouteConfiguration::Unknown),
                }
            } else {
                match slot.evidence_terminal {
                    Some((terminal, configuration)) if terminal == *generation => (
                        None,
                        RouteCoverage::NotObserved,
                        wire_configuration(configuration),
                    ),
                    _ => (None, RouteCoverage::Unknown, RouteConfiguration::Unknown),
                }
            };
        output.push_back(Message::OvpnRouteEvidence {
            id: request.id.clone(),
            profile: profile.clone(),
            generation: *generation,
            destination: *destination,
            interface,
            coverage,
            configuration,
        });
        return;
    }
    let (command, id, generation) = match &request.command {
        Command::Diagnostics {} => {
            // The authenticated helper handles this before forwarding requests.
            fail(output, ErrorCode::Unavailable);
            return;
        }
        Command::Snapshot {} => {
            output.push_back(snapshot(
                request.id,
                factory,
                slots,
                cleanup_capable,
                note_level,
            ));
            return;
        }
        #[cfg(unix)]
        Command::SignReply { .. } => {
            // Platforms without a remote signer reject replies.
            fail(output, ErrorCode::InvalidRequest);
            return;
        }
        Command::Connect { id, generation, .. } => ("connect", id, *generation),
        Command::Disconnect { id, generation } => ("disconnect", id, *generation),
        Command::Probe { id, generation } => ("probe", id, *generation),
        #[cfg(target_os = "linux")]
        Command::OvpnRouteEvidence { .. } => unreachable!(),
        Command::SetProbeInterval { .. } | Command::VerifyCleanup { .. } => unreachable!(),
    };
    let diagnostic_id = if valid_profile_id(id) {
        id.as_str()
    } else {
        "<invalid>"
    };
    let mut reject = |output: &mut VecDeque<_>, slot_generation: Option<u64>, error| {
        fail(output, error);
        let slot_generation =
            slot_generation.map_or_else(|| "none".into(), |value| value.to_string());
        diagnostics.record(format!(
            "vpnt-helper: engine: command={command} event=failed id={diagnostic_id} generation={generation} slot_generation={slot_generation} error={error:?}"
        ));
    };
    let Some(slot) = slots.get_mut(id) else {
        reject(output, None, ErrorCode::ProfileNotFound);
        return;
    };
    if generation == 0
        || match request.command {
            Command::Probe { .. } => generation != slot.generation,
            _ => generation <= slot.generation,
        }
    {
        reject(output, Some(slot.generation), ErrorCode::InvalidRequest);
        return;
    }
    match request.command {
        Command::Connect {
            interval: requested,
            credentials,
            ..
        } => {
            if factory.cleanup_blocked(&slot.profile) {
                fail(output, ErrorCode::ProfileBusy);
                return;
            }
            if !factory.supports(slot.profile.kind) {
                fail(output, ErrorCode::MissingProgram);
                return;
            }
            if credentials.validate(slot.profile.kind).is_err() {
                fail(output, ErrorCode::InvalidSecret);
                return;
            }
            let replacing = slot.worker.is_some();
            slot.cancel();
            // This generation's cadence; a later `SetProbeInterval` replaces it.
            slot.interval.set(requested.duration());
            slot.pending = Some(Pending {
                request: request.id.clone(),
                credentials,
            });
            slot.generation = generation;
            slot.failures = 0;
            slot.cleaning = false;
            // A new attempt clears the previous attempt's note.
            slot.failure = None;
            // A generation change discards an unsent test result.
            slot.test = None;
            // The generation moved: no observation of it may survive.
            #[cfg(target_os = "linux")]
            {
                slot.evidence_terminal = None;
            }
            slot.state = if replacing {
                ConnectionState::Reconnecting
            } else {
                ConnectionState::Connecting
            };
        }
        Command::Disconnect { .. } => {
            let worker = slot.worker.is_some();
            slot.cancel();
            slot.pending = None;
            slot.generation = generation;
            slot.failures = 0;
            slot.cleaning = false;
            slot.failure = None;
            // A generation change discards an unsent test result.
            slot.test = None;
            // The generation moved: no observation of it may survive.
            #[cfg(target_os = "linux")]
            {
                slot.evidence_terminal = None;
            }
            slot.state = if worker {
                ConnectionState::Disconnecting
            } else {
                ConnectionState::Off
            };
            diagnostics.record(format!(
                "vpnt-helper: engine: command=disconnect event=accepted id={diagnostic_id} generation={generation} worker={worker}"
            ));
        }
        Command::Probe { .. } => {
            if let Some(worker) = &slot.worker
                && worker.generation == generation
                && matches!(
                    slot.state,
                    ConnectionState::Verifying
                        | ConnectionState::Connected
                        | ConnectionState::Unresponsive
                )
            {
                worker.signals.probe.store(true, Ordering::Release);
            } else {
                fail(output, ErrorCode::ProfileBusy);
                return;
            }
        }
        #[cfg(unix)]
        Command::SignReply { .. } => unreachable!(),
        #[cfg(target_os = "linux")]
        Command::OvpnRouteEvidence { .. } => unreachable!(),
        Command::Snapshot {}
        | Command::Diagnostics {}
        | Command::SetProbeInterval { .. }
        | Command::VerifyCleanup { .. } => {
            unreachable!()
        }
    }
    output.push_back(Message::Accepted { id: request.id });
    output.push_back(slot.changed(note_level));
}

fn snapshot<F: Factory>(
    id: String,
    factory: &F,
    slots: &BTreeMap<String, Slot<'_>>,
    cleanup_capable: bool,
    note_level: FailureNoteLevel,
) -> Message {
    Message::Snapshot {
        id,
        protocol_version: VERSION,
        version: crate::identifiers::COMPONENT_VERSION.into(),
        build: None,
        profiles: slots.values().map(|slot| slot.profile.clone()).collect(),
        connections: slots
            .values()
            .map(|slot| {
                let blocked = cleanup_capable && factory.cleanup_blocked(&slot.profile);
                TunnelStatus {
                    id: slot.profile.id.clone(),
                    generation: slot.generation,
                    state: if blocked {
                        ConnectionState::CleanupUnconfirmed
                    } else {
                        slot.state
                    },
                    failures: if blocked { 0 } else { slot.failures },
                    cleaning: if blocked { false } else { slot.cleaning },
                    failure: slot
                        .failure
                        .clone()
                        .filter(|_| !blocked)
                        .and_then(|note| note_level.project_note(note)),
                }
            })
            .collect(),
    }
}

/// The internal classification maps one-to-one onto the closed wire enum.
#[cfg(target_os = "linux")]
fn wire_configuration(configuration: ovpn_route_evidence::Configuration) -> RouteConfiguration {
    use ovpn_route_evidence::Configuration;
    match configuration {
        Configuration::Unknown => RouteConfiguration::Unknown,
        Configuration::NotAttempted => RouteConfiguration::NotAttempted,
        Configuration::ParserRejected => RouteConfiguration::ParserRejected,
        Configuration::LocalRejected => RouteConfiguration::LocalRejected,
        Configuration::HelperRejected => RouteConfiguration::HelperRejected,
        Configuration::Applied => RouteConfiguration::Applied,
        Configuration::Withdrawn => RouteConfiguration::Withdrawn,
    }
}
