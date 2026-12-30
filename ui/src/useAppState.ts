import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke, invokeQuit } from "./bridge";
import {
  commandFlow,
  type ErrorIdentity,
  sameErrorIdentity,
} from "./commandFlow";
import type { T } from "./components/common";
import { type MessageKey, resolveLocale, translate } from "./i18n";
import {
  active,
  type Command,
  type QuitTarget,
  type Snapshot,
  type UpdateMode,
} from "./model";
import type { Route } from "./navigation";
import { observePanelHeight } from "./panelSizing";
import { createPreferencesFlow } from "./preferencesFlow";
import {
  defaultPreferences,
  loadSettings,
  preferencesDiff,
  type Settings,
  saveSettings,
} from "./settings";

/**
 * Only the automatic first-use screen is derived from an earlier snapshot; a
 * later authoritative `installed` confirmation leaves it stale (it keeps
 * offering Install after a late successful installation). Every explicit route
 * is the user's intent and must never be taken over by a snapshot: only
 * `onboarding` is reconciled, and only from a real (non-demo) snapshot that
 * confirms installation or reports that an earlier session is still finishing.
 */
export function reconcileRoute(previous: Route, snapshot: Snapshot): Route {
  if (
    snapshot.demo ||
    snapshot.enrollment ||
    (snapshot.helper !== "installed" &&
      snapshot.helper !== "previous_session_finishing")
  )
    return previous;
  return previous.page === "onboarding" ? { page: "panel" } : previous;
}

export function reconcileComponentError(
  error: MessageKey | undefined,
  snapshot: Snapshot,
): MessageKey | undefined {
  if (
    !snapshot.demo &&
    snapshot.helper === "installed" &&
    !snapshot.enrollment &&
    (error === "componentExpired" ||
      error === "componentUnconfirmed" ||
      error === "enrollFailed")
  ) {
    return undefined;
  }
  return error;
}

/** One page error. Errors stack: the newest shows, and closing it reveals
 * the former one that nobody closed. `identity` is the command that caused
 * it; only closing or retrying that same command for the same VPN retires
 * it. Two errors with the same text but different identities are different
 * errors. */
export type PageError = {
  seq: number;
  key: MessageKey;
  identity?: ErrorIdentity;
};

export function clearMatchingPageErrors(
  errors: PageError[],
  identity: ErrorIdentity,
): PageError[] {
  return errors.filter((entry) => !sameErrorIdentity(entry.identity, identity));
}

/** Commands about an update. A change of step retires only their errors. */
export const UPDATE_COMMAND_TYPES = new Set([
  "install_update",
  "confirm_update",
  "cancel_update",
  "open_release",
]);

/** What the update dialog shows: the errors of its own commands, and that the
 * app does not answer, or its steps would stop without a reason. Any other
 * error waits on the page behind. */
export function updateErrorFrom(errors: PageError[]): MessageKey | undefined {
  return errors
    .filter(
      ({ identity }) =>
        identity?.type === "get_snapshot" ||
        UPDATE_COMMAND_TYPES.has(identity?.type ?? ""),
    )
    .at(-1)?.key;
}

/** The one way an error joins the stack: a read error replaces the read
 * error it supersedes; other errors stack. `seq` is taken by the caller
 * before the state updater runs. */
export function appendPageError(
  errors: PageError[],
  key: MessageKey,
  identity: ErrorIdentity | undefined,
  seq: number,
): PageError[] {
  const kept =
    identity?.type === "get_snapshot"
      ? errors.filter((entry) => !sameErrorIdentity(entry.identity, identity))
      : errors;
  return [...kept, { seq, key, identity }];
}

export type InstallSource = "panel" | "onboarding" | "preferences";

/** Maps broker action error codes to their catalog key; an unknown code
 * falls back to the generic `error` banner. */
export const actionErrorKeys: Record<string, MessageKey> = {
  not_implemented: "notImplemented",
  invalid_name: "invalidName",
  invalid_gateway: "invalidGateway",
  invalid_network: "invalidNetwork",
  invalid_probe: "invalidProbe",
  // The host refuses the whole profile with one code for the fields the form
  // cannot point at (id, username, internal domains, certificate).
  invalid_profile: "invalidProfile",
  ovpnTooLarge: "ovpnTooLarge",
  backend_unavailable: "backendUnavailable",
  secret_denied: "secretDenied",
  invalid_secret: "invalidSecret",
  admin_busy: "adminBusy",
  profile_busy: "profileBusy",
  preferences_unavailable: "preferencesUnavailable",
  startup_requires_approval: "startupRequiresApproval",
  startup_unavailable: "startupUnavailable",
  admin_expired: "adminExpired",
  admin_canceled: "adminUnconfirmed",
  admin_unconfirmed: "adminUnconfirmed",
  admin_incompatible: "adminIncompatible",
  secret_cleanup_failed: "secretCleanupFailed",
  component_busy: "componentBusy",
  component_cleanup_unconfirmed: "componentCleanupUnconfirmed",
  previous_session_finishing: "previousSessionFinishing",
  component_expired: "componentExpired",
  component_canceled: "componentUnconfirmed",
  component_unconfirmed: "componentUnconfirmed",
  component_incompatible: "componentIncompatible",
  enroll_expired: "enrollFailed",
  enroll_canceled: "enrollFailed",
  enroll_unconfirmed: "enrollFailed",
  enroll_incompatible: "enrollFailed",
};
export type InstallAttempt = {
  source: InstallSource;
  updating: boolean;
  enrolling: boolean;
};

export function componentBlocked(snapshot: Snapshot): boolean {
  return (
    snapshot.helper === "previous_session_finishing" ||
    (!snapshot.enrollment &&
      snapshot.vpns.some(
        (vpn) =>
          active(vpn.state) || vpn.state === "disconnecting" || vpn.cleaning,
      ))
  );
}

export function useAppState() {
  const [local, setLocal] = useState(loadSettings);
  const locale = resolveLocale(local.locale, navigator.languages);
  const t: T = useCallback(
    (key, values) => translate(locale, key, values),
    [locale],
  );
  const [systemDark, setSystemDark] = useState(
    () => matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const receivedSnapshot = useRef<Snapshot | undefined>(undefined);
  const liveRef = useRef(true);
  const preferencesRef = useRef<
    ReturnType<typeof createPreferencesFlow> | undefined
  >(undefined);
  const [preferencesPending, setPreferencesPending] = useState(false);
  const [route, navigate] = useState<Route>({ page: "panel" });
  const [pageErrors, setPageErrors] = useState<PageError[]>([]);
  const errorSeq = useRef(0);
  const error = pageErrors.at(-1)?.key;
  /** Pushes an error on top of the stack. */
  const reportPageError = useCallback(
    (key: MessageKey, identity?: ErrorIdentity) => {
      const seq = ++errorSeq.current;
      setPageErrors((previous) =>
        appendPageError(previous, key, identity, seq),
      );
    },
    [],
  );
  const retirePageErrors = useCallback((identity: ErrorIdentity) => {
    setPageErrors((previous) => clearMatchingPageErrors(previous, identity));
  }, []);
  /** Closes the error that the person saw, and not one that came since. */
  const dismissError = useCallback((seq: number) => {
    setPageErrors((previous) => previous.filter((entry) => entry.seq !== seq));
  }, []);
  /** Retires the errors of one command and adds the new one in their place. */
  const replacePageError = useCallback(
    (key: MessageKey, identity: ErrorIdentity) => {
      const seq = ++errorSeq.current;
      setPageErrors((previous) =>
        appendPageError(
          clearMatchingPageErrors(previous, identity),
          key,
          identity,
          seq,
        ),
      );
    },
    [],
  );
  /** Retires only the errors of the update dialog's commands. */
  const retireUpdateErrors = useCallback(() => {
    setPageErrors((previous) =>
      previous.filter(
        (entry) => !UPDATE_COMMAND_TYPES.has(entry.identity?.type ?? ""),
      ),
    );
  }, []);
  const [componentAction, setComponentAction] = useState<"remove">();
  const [componentPending, setComponentPending] = useState(false);
  const [installAttempt, setInstallAttempt] = useState<InstallAttempt>();
  const [installFailure, setInstallFailure] = useState<InstallSource>();
  const installLock = useRef(false);
  const [modal, setModal] = useState<{
    type: "secrets" | "remove";
    id: string;
    connect?: boolean;
  }>();
  const firstSnapshot = useRef(true);
  const receive = useCallback((snapshot: Snapshot) => {
    receivedSnapshot.current = snapshot;
    if (snapshot.helper === "previous_session_finishing" || snapshot.enrollment)
      setComponentAction(undefined);
    if (snapshot.enrollment) setModal(undefined);
    if (
      !snapshot.demo &&
      snapshot.helper === "installed" &&
      !snapshot.enrollment
    )
      setInstallFailure(undefined);
    setPageErrors((previous) =>
      previous.filter(
        (entry) => reconcileComponentError(entry.key, snapshot) !== undefined,
      ),
    );
    setSnapshot((previous) =>
      JSON.stringify(previous) === JSON.stringify(snapshot)
        ? previous
        : snapshot,
    );
    if (firstSnapshot.current) {
      firstSnapshot.current = false;
      if (
        !snapshot.demo &&
        (snapshot.helper === "missing" || snapshot.helper === "outdated") &&
        !snapshot.vpns.length
      )
        navigate({ page: "onboarding" });
    }
    // A successful in-flight install reconciles its own origin below. Capture
    // this before scheduling the updater: the lock may be released before React
    // runs it, and an automatic onboarding redirect would lose that origin.
    const installing = installLock.current;
    navigate((previous) =>
      installing && snapshot.helper !== "previous_session_finishing"
        ? previous
        : reconcileRoute(previous, snapshot),
    );
    // Fresh authoritative state: flush preference intent that was waiting for
    // one (first snapshot, or a reply that could not be reconciled in place).
    void preferencesRef.current?.sync();
  }, []);
  const flow = useMemo(
    () =>
      commandFlow(
        invoke,
        receive,
        (code, identity) => {
          // The dialog that asked shows the new list and says it changed.
          if (code === "update_changed") return;
          if (!code) {
            // A command starting (or a read that worked) retires only the
            // errors of the same command for the same VPN.
            if (identity)
              setPageErrors((previous) =>
                clearMatchingPageErrors(previous, identity),
              );
            return;
          }
          reportPageError(actionErrorKeys[code] ?? "error", identity);
        },
        setComponentPending,
      ),
    [receive, reportPageError],
  );
  const installComponent = useCallback(
    async (source: InstallSource) => {
      const current = receivedSnapshot.current;
      if (
        !current ||
        current.demo ||
        (current.helper === "installed" && !current.enrollment) ||
        current.enrollment === "pending" ||
        current.componentOperation ||
        componentBlocked(current) ||
        installLock.current
      )
        return;
      const enrolling = current.enrollment === "required";
      installLock.current = true;
      setInstallAttempt({
        source,
        updating: current.helper === "outdated",
        enrolling,
      });
      setInstallFailure(undefined);
      try {
        const ok = await flow.run({
          type: enrolling ? "enroll_helper" : "install_helper",
        });
        if (!liveRef.current) return;
        if (ok) {
          const destination: Route = {
            page:
              enrolling || receivedSnapshot.current?.vpns.length
                ? "panel"
                : "new",
          };
          navigate((previous) =>
            previous.page === source ? destination : previous,
          );
        } else {
          setInstallFailure(source);
        }
      } finally {
        installLock.current = false;
        if (liveRef.current) setInstallAttempt(undefined);
      }
    },
    [flow],
  );
  const canWritePreferences = useCallback(
    () =>
      !flow.componentBusy() && !receivedSnapshot.current?.componentOperation,
    [flow],
  );
  const nativePreferencesBusy =
    componentPending || !!snapshot?.componentOperation;
  const preferences = useMemo(
    () =>
      createPreferencesFlow({
        authoritative: () => receivedSnapshot.current?.preferences,
        send: async (preferences) => {
          const result = await flow.dispatch({
            type: "set_preferences",
            preferences,
          });
          // A write timeout/expiry is not "vpnt is unreachable": the panel is
          // reachable and the host may still apply it.
          if (!result.ok && result.code === "backend_unavailable")
            replacePageError("preferencesNotConfirmed", {
              type: "set_preferences",
            });
          return result;
        },
        refresh: () =>
          liveRef.current
            ? flow.poll(() => liveRef.current)
            : Promise.resolve(false),
        onPendingChange: setPreferencesPending,
        canSend: canWritePreferences,
      }),
    [flow, canWritePreferences, replacePageError],
  );
  preferencesRef.current = preferences;
  const [updateModeBusy, setUpdateModeBusy] = useState(false);
  const setUpdateMode = useCallback(
    async (mode: UpdateMode) => {
      setUpdateModeBusy(true);
      const result = await flow.dispatch({ type: "set_update_mode", mode });
      if (!liveRef.current) return;
      // Like the other preferences: the host may still apply a late write.
      if (!result.ok && result.code === "backend_unavailable")
        replacePageError("preferencesNotConfirmed", {
          type: "set_update_mode",
        });
      setUpdateModeBusy(false);
    },
    [flow, replacePageError],
  );
  /** Sends the confirmation of an update. True when the list of VPNs is not the
   * confirmed one any more; the snapshot already has the new list then. */
  const confirmUpdate = useCallback(
    async (command: Extract<Command, { type: "confirm_update" }>) => {
      const result = await flow.dispatch(command);
      if (result.ok || result.code !== "update_changed") return false;
      await flow.poll(() => liveRef.current);
      return true;
    },
    [flow],
  );
  /** Opens the page of the release and leaves the failure that offered it. The
   * answer may be late: another installation is not this one to cancel. */
  const downloadManually = useCallback(
    async (version: string) => {
      const result = await flow.dispatch({ type: "open_release" });
      if (!result.ok || !liveRef.current) return;
      const install = result.snapshot.update?.install;
      if (install?.phase === "failed" && install.version === version)
        await flow.dispatch({ type: "cancel_update" });
    },
    [flow],
  );
  /** A command whose error belongs to the dialog that sent it, not to the page.
   * Resolves to the message of that error, or to nothing when it was done, also
   * when a newer command took over the snapshot meanwhile. */
  const runInDialog = useCallback(
    async (command: Command): Promise<MessageKey | undefined> => {
      // The dialog shows the failure. Trying again still retires the error
      // that the same command left on the page.
      const result = await flow.dispatch(command, (code, identity) => {
        if (!code && identity) retirePageErrors(identity);
      });
      if (result.ok || result.code === undefined) return undefined;
      return actionErrorKeys[result.code] ?? "error";
    },
    [flow, retirePageErrors],
  );
  // Live only while the screen is mounted: the cleanup discards queued changes
  // and the setup revives the same instance (React StrictMode re-runs both).
  useEffect(() => {
    liveRef.current = true;
    preferences.setLive(true);
    return () => {
      liveRef.current = false;
      preferences.setLive(false);
    };
  }, [preferences]);
  // The snapshot owns the four native values (required by the shared model);
  // the defaults apply only before the first snapshot arrives. Locale/theme
  // stay local; `preferencesPending` is transient rendering state.
  const settings: Settings & { preferencesPending: boolean } = {
    ...local,
    ...(snapshot?.preferences ?? defaultPreferences),
    preferencesPending,
  };
  const rendered = useRef(settings);
  rendered.current = settings;
  const updateSettings = useCallback(
    (next: Settings) => {
      const current = rendered.current;
      if (next.locale !== current.locale || next.theme !== current.theme)
        setLocal((previous) => ({
          ...previous,
          locale: next.locale,
          theme: next.theme,
        }));
      const change = preferencesDiff(current, next);
      if (Object.keys(change).length && canWritePreferences())
        void preferences.update(change);
    },
    [preferences, canWritePreferences],
  );
  useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      if (flow.componentBusy()) await flow.pollComponent(() => !disposed);
      else await flow.poll(() => !disposed);
      if (!disposed) timer = setTimeout(() => void poll(), 500);
    };
    void poll();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [flow]);
  useEffect(() => {
    saveSettings(local);
    document.documentElement.lang = locale;
  }, [local, locale]);
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: dark)");
    const changed = () => setSystemDark(media.matches);
    media.addEventListener("change", changed);
    return () => media.removeEventListener("change", changed);
  }, []);
  const dark =
    settings.theme === "dark" || (settings.theme === "system" && systemDark);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);
  useEffect(() => {
    const onEscape = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      // Modal Escape belongs to the dialog; it must not hide the native panel.
      if (document.querySelector("dialog[open]")) return;
      if (window.ipc) {
        void invoke({ type: "hide" }).catch(() => {});
      }
    };
    document.addEventListener("keydown", onEscape);
    return () => document.removeEventListener("keydown", onEscape);
  }, []);
  // Reports the panel height, temporarily raised while the Options menu needs
  // room (see `panelSizing`); the cleanup releases the observer and the marker.
  useEffect(() => {
    if (!window.ipc) return;
    return observePanelHeight((height) => {
      void invoke({ type: "resize", height }).catch(() => {});
    });
  }, []);
  // Quit dialog: the actor owns the selection and the finalization. The app
  // shows the confirm dialog, sends exactly the ids it displayed on confirm,
  // and never derives success from a snapshot change. `quitBusy` is the
  // synchronous re-send guard: it blocks the click that precedes the next
  // render, before any state can re-enable the button.
  const [quit, setQuit] = useState<
    | { phase: "closed" }
    | { phase: "confirm"; targets: QuitTarget[] }
    | { phase: "waiting"; targets: QuitTarget[] }
    | { phase: "error" }
  >({ phase: "closed" });
  const quitBusy = useRef(false);
  const receiveQuitSnapshot = useCallback(
    (snapshot: Snapshot) => {
      // Same mounted guard as every other reply path: never apply a pending
      // reply after the screen unmounts.
      if (!liveRef.current) return;
      receive(snapshot);
    },
    [receive],
  );
  // Closing without exiting (cancel, the dialog's X/Esc, the error notice)
  // tells the host the confirmation is gone, so the Linux tray menu stops
  // gating the items it disables while the dialog is up (VPT-88). The
  // local close never waits on the send, and a failed send changes
  // nothing: the dialog is already closed here. Confirming the exit never
  // passes through here — `confirmQuit` closes on the exit reply itself.
  const closeQuit = useCallback(() => {
    setQuit({ phase: "closed" });
    void invoke({ type: "quit_dialog_closed" }).catch(() => {});
  }, []);
  const requestQuit = useCallback(async () => {
    if (quitBusy.current) return;
    quitBusy.current = true;
    try {
      const { snapshot, quit: result } = await invokeQuit();
      if (!liveRef.current) return;
      receiveQuitSnapshot(snapshot);
      setQuit(
        result.type === "exit"
          ? { phase: "closed" }
          : { phase: "confirm", targets: result.targets },
      );
    } catch {
      if (!liveRef.current) return;
      setQuit({ phase: "error" });
    } finally {
      quitBusy.current = false;
    }
  }, [receiveQuitSnapshot]);
  const confirmQuit = useCallback(async () => {
    if (quitBusy.current) return;
    const targets = quit.phase === "confirm" ? quit.targets : undefined;
    if (!targets?.length) return;
    quitBusy.current = true;
    setQuit({ phase: "waiting", targets });
    try {
      const { snapshot, quit: result } = await invokeQuit(
        targets.map((target) => target.id),
      );
      if (!liveRef.current) return;
      receiveQuitSnapshot(snapshot);
      setQuit(
        result.type === "exit"
          ? { phase: "closed" }
          : { phase: "confirm", targets: result.targets },
      );
    } catch {
      if (!liveRef.current) return;
      setQuit({ phase: "error" });
    } finally {
      quitBusy.current = false;
    }
  }, [quit, receiveQuitSnapshot]);
  const selected = useMemo(
    () =>
      route.page === "profile"
        ? snapshot?.vpns.find((vpn) => vpn.profile.id === route.id)
        : undefined,
    [route, snapshot],
  );
  const modalVpn = snapshot?.vpns.find((vpn) => vpn.profile.id === modal?.id);
  return {
    settings,
    updateSettings,
    nativePreferencesBusy,
    updateModeBusy,
    setUpdateMode,
    confirmUpdate,
    downloadManually,
    locale,
    t,
    snapshot,
    route,
    navigate,
    error,
    pageErrors,
    dismissError,
    reportPageError,
    retireUpdateErrors,
    modal,
    setModal,
    selected,
    modalVpn,
    componentAction,
    setComponentAction,
    installAttempt,
    installFailure,
    installComponent,
    run: flow.run,
    runInDialog,
    quit,
    requestQuit,
    confirmQuit,
    closeQuit,
  };
}
