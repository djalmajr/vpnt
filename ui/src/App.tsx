import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { invoke } from "./bridge";
import {
  ComponentDialog,
  ComponentStatus,
  InstallButton,
} from "./components/ComponentDialog";
import { Dialog, Group, Header, Icon, Notice } from "./components/common";
import { Footer } from "./components/Footer";
import { RemoveDialog } from "./components/RemoveDialog";
import { SecretsDialog } from "./components/SecretsDialog";
import {
  noticedVersion,
  UpdateDialog,
  UpdateNotice,
} from "./components/Updates";
import { VpnCard } from "./components/VpnCard";
import { DraftProvider } from "./draft";
import { states } from "./model";
import {
  type Navigate,
  type NavigationGuard,
  profileOriginRoute,
} from "./navigation";
import { Log } from "./screens/Log";
import { Onboarding } from "./screens/Onboarding";
import { Preferences } from "./screens/Preferences";
import { Profile } from "./screens/Profile";
import { componentBlocked, updateErrorFrom, useAppState } from "./useAppState";

export function App() {
  return (
    <DraftProvider>
      <AppInner />
    </DraftProvider>
  );
}

function AppInner() {
  const {
    settings,
    updateSettings,
    locale,
    t,
    snapshot,
    route,
    navigate: commitNavigation,
    pageErrors,
    dismissError,
    reportPageError,
    retireUpdateErrors,
    modal,
    setModal,
    selected,
    modalVpn,
    run,
    runInDialog,
    quit,
    requestQuit,
    confirmQuit,
    closeQuit,
    componentAction,
    setComponentAction,
    installAttempt,
    installFailure,
    installComponent,
    nativePreferencesBusy,
    updateModeBusy,
    setUpdateMode,
    confirmUpdate,
    downloadManually,
  } = useAppState();
  const panelRef = useRef<HTMLElement>(null);
  const focusFirstControl = useCallback(() => {
    const firstControl = panelRef.current?.querySelector<HTMLElement>(
      "button:not(:disabled):not(.notice-dismiss), select:not(:disabled), input:not(:disabled), a[href]",
    );
    (firstControl ?? panelRef.current)?.focus({ preventScroll: true });
  }, []);
  const newVersion = noticedVersion(snapshot);
  const install = snapshot?.update?.install;
  const shownError = pageErrors.at(-1);
  const quitCancelRef = useRef<HTMLButtonElement>(null);
  const quitCloseRef = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    // Prefira foco inicial em Cancelar; no erro, o foco vai ao botão visível de fechar o aviso.
    if (quit.phase === "confirm") quitCancelRef.current?.focus();
    else if (quit.phase === "error") quitCloseRef.current?.focus();
  }, [quit.phase]);
  // O menu nativo envia este evento fixo, sem payload: dispara exatamente o
  // mesmo requestQuit do rodapé (sem argumentos, nunca ids confirmados, nunca
  // fechamento). O listener e o cleanup ficam aqui, no App, desmontando junto
  // com o componente. Um layout effect instala o listener antes da primeira
  // pintura: o host só arma o gesto do menu depois do primeiro GetSnapshot,
  // então o gesto nunca dispara sem o listener montado.
  useLayoutEffect(() => {
    const onMenuQuit = () => void requestQuit();
    window.addEventListener("vpnt:quit", onMenuQuit);
    return () => window.removeEventListener("vpnt:quit", onMenuQuit);
  }, [requestQuit]);
  const [dismissedNotices, setDismissedNotices] = useState<
    Record<string, { state: string; identity: string }>
  >({});
  useEffect(() => {
    if (!snapshot) return;
    setDismissedNotices((previous) => {
      const current = new Map(
        snapshot.vpns.map((vpn) => [vpn.profile.id, vpn.state]),
      );
      const entries = Object.entries(previous).filter(
        ([id, notice]) => current.get(id) === notice.state,
      );
      return entries.length === Object.keys(previous).length
        ? previous
        : Object.fromEntries(entries);
    });
  }, [snapshot]);
  const installBusy = !!installAttempt || !!snapshot?.componentOperation;
  const installBlocked = snapshot ? componentBlocked(snapshot) : false;
  const enrollment = snapshot?.demo ? undefined : snapshot?.enrollment;
  const enrollPending = enrollment === "pending";
  const profileRoute = route.page === "new" || route.page === "profile";
  const updating = installAttempt?.updating ?? snapshot?.helper === "outdated";
  const [navigationGuard, registerNavigationGuard] =
    useState<NavigationGuard>();
  // The control that opened a screen, by its stable `data-focus-key`.
  // A capture `click` listener on the panel root records it before the
  // bubble handler navigates, so a pointer click that gives no focus in
  // WebKit (and Space/Enter, which also fire `click`) still names the
  // opener. Back buttons carry no key, so they never become an origin.
  // Menu items live in a portal outside the root, and the keyboard opens
  // the menu without a click: the footer names the Options button itself.
  const pendingOriginRef = useRef<string | undefined>(undefined);
  const pendingBackRef = useRef(false);
  const arrivalOriginRef = useRef<{
    has: boolean;
    key?: string;
    back: boolean;
  }>({ has: false, back: false });
  const focusStackRef = useRef<{ key: string; originKey?: string }[]>([]);
  useLayoutEffect(() => {
    const panel = panelRef.current;
    if (!panel) return;
    const onClick = (event: Event) => {
      const element = event.target as HTMLElement | null;
      const keyed = element?.closest?.("[data-focus-key]");
      if (keyed) {
        pendingOriginRef.current =
          keyed.getAttribute("data-focus-key") ?? undefined;
        pendingBackRef.current = false;
      } else if (element?.closest?.(".header button")) {
        // A Back click: never an origin, but a return.
        pendingOriginRef.current = undefined;
        pendingBackRef.current = true;
      }
    };
    panel.addEventListener("click", onClick, true);
    return () => panel.removeEventListener("click", onClick, true);
  }, []);
  const navigate: Navigate = useCallback(
    (destination) => {
      // Read now: the guard may ask about unsaved edits first, and a new
      // snapshot clears the marks while the question is open.
      const arrival = {
        has: true,
        key: pendingOriginRef.current,
        back: pendingBackRef.current,
      };
      pendingOriginRef.current = undefined;
      pendingBackRef.current = false;
      const proceed = () => {
        arrivalOriginRef.current = arrival;
        commitNavigation(destination);
      };
      if (navigationGuard) navigationGuard.request(proceed);
      else proceed();
    },
    [commitNavigation, navigationGuard],
  );
  const previousRouteRef = useRef<typeof route | undefined>(undefined);
  useLayoutEffect(() => {
    const previous = previousRouteRef.current;
    previousRouteRef.current = route;
    if (!previous || !snapshot) return;
    const arrival = arrivalOriginRef.current;
    arrivalOriginRef.current = { has: false, back: false };
    pendingOriginRef.current = undefined;
    pendingBackRef.current = false;
    if (
      previous.page === route.page &&
      (previous as { id?: string }).id === (route as { id?: string }).id &&
      (previous as { kind?: string }).kind === (route as { kind?: string }).kind
    )
      return;
    // Onboarding (first use) keeps its own focus behaviour.
    if (route.page === "onboarding") return;
    const keyOf = (value: typeof route) => JSON.stringify(value);
    const stack = focusStackRef.current;
    const usable = (element: HTMLElement | undefined) =>
      element?.isConnected &&
      !("disabled" in element && (element as HTMLButtonElement).disabled);
    const focusByKey = (originKey: string | undefined) => {
      if (!originKey) return false;
      const target = [
        ...(panelRef.current?.querySelectorAll<HTMLElement>(
          "[data-focus-key]",
        ) ?? []),
      ].find(
        (element) =>
          usable(element) &&
          element.getAttribute("data-focus-key") === originKey,
      );
      if (!target) return false;
      target.focus({ preventScroll: true });
      return true;
    };
    const focusHeader = () =>
      panelRef.current
        ?.querySelector<HTMLElement>(".header button")
        ?.focus({ preventScroll: true });
    const focusHost = (originKey: string | undefined) => {
      if (focusByKey(originKey)) return;
      if (route.page === "panel") focusFirstControl();
      else focusHeader();
    };
    // Returning to a screen already in the stack: pop down to it and
    // give the focus to the control that opened the screen above it.
    let found = -1;
    for (let index = stack.length - 1; index >= 0; index -= 1) {
      if (stack[index]?.key === keyOf(route)) {
        found = index;
        break;
      }
    }
    if (found >= 0 && (arrival.back || !arrival.has)) {
      const entry = stack[found];
      stack.length = found;
      if (
        route.page === "panel" ||
        route.page === "preferences" ||
        route.page === "new"
      ) {
        focusHost(entry?.originKey);
      } else {
        focusHeader();
      }
      return;
    }
    if (route.page === "panel") {
      // A non-return arrival at the panel (saved profile, install flow,
      // tray round-trip) leaves no old entry behind.
      stack.length = 0;
      focusFirstControl();
      return;
    }
    if (
      found >= 0 ||
      !["panel", "preferences", "new"].includes(previous.page)
    ) {
      // The Options menu or the tray left an inner screen without going back.
      // The Back of the destination goes to the panel: only the Options
      // button is there to take the focus; the tray has no opener.
      stack.length = 0;
      stack.push({ key: keyOf({ page: "panel" }), originKey: arrival.key });
    } else {
      stack.push({ key: keyOf(previous), originKey: arrival.key });
    }
    // Opening a screen focuses its Back button, pointer or keyboard.
    focusHeader();
  }, [route, snapshot, focusFirstControl]);
  // O menu nativo da bandeja (Linux) envia este evento fixo, sem payload:
  // abre exatamente a mesma navegação do botão de preferências do
  // cabeçalho, pelas mesmas guardas do `navigate` acima — um perfil em
  // edição pede a confirmação de descarte e um salvamento em curso recusa
  // em silêncio. Qualquer `detail` é ignorado. Antes do primeiro snapshot
  // a rota fica registrada e a tela aparece quando ele chega
  // (`reconcileRoute` preserva rotas explícitas).
  useLayoutEffect(() => {
    const onTrayPreferences = () => {
      // No control of the panel opened it, not even one clicked before.
      pendingOriginRef.current = undefined;
      pendingBackRef.current = false;
      navigate({ page: "preferences" });
    };
    window.addEventListener("vpnt:preferences", onTrayPreferences);
    return () =>
      window.removeEventListener("vpnt:preferences", onTrayPreferences);
  }, [navigate]);
  return (
    <main id="panel" className="panel" ref={panelRef} tabIndex={-1}>
      <div className="panel-content">
        {snapshot?.demo && (
          <aside className="demo-label" title={t("demoHint")}>
            {t("demo")}
          </aside>
        )}
        {/* Behind the update dialog nobody could read it: that dialog shows it. */}
        {shownError && !install && (
          <Notice
            tone="error"
            t={t}
            onDismiss={() => {
              dismissError(shownError.seq);
              focusFirstControl();
            }}
          >
            {/* Two errors may have the same text. A new alert says each one,
                and the button keeps the focus. */}
            <p key={shownError.seq} role="alert">
              {t(shownError.key)}
            </p>
          </Notice>
        )}
        {!snapshot ? (
          <>
            <Header title={t("appName")} t={t} />
            <p className="hint">{t("loading")}</p>
          </>
        ) : (
          <>
            <ComponentStatus
              snapshot={snapshot}
              installing={!!installAttempt}
              updating={installAttempt?.updating}
              enrolling={installAttempt?.enrolling}
              t={t}
            />
            {route.page === "panel" && (
              <>
                <Header
                  title={t("vpns")}
                  action={
                    <button
                      type="button"
                      className="icon-button"
                      data-focus-key="header-preferences"
                      aria-label={t("preferences")}
                      onClick={() => navigate({ page: "preferences" })}
                    >
                      <Icon name="settings" />
                    </button>
                  }
                  t={t}
                />
                {newVersion && (
                  <UpdateNotice
                    version={newVersion}
                    installable={!!snapshot.update?.installable}
                    run={run}
                    focusPanel={focusFirstControl}
                    t={t}
                  />
                )}
                {snapshot.helper === "previous_session_finishing" ? (
                  <Notice>
                    <p role="status">
                      <Icon name="loader" /> {t("helperPreviousSession")}
                    </p>
                  </Notice>
                ) : (
                  (enrollment ||
                    snapshot.helper !== "installed" ||
                    installAttempt?.source === "panel") && (
                    <Notice>
                      <p>
                        {t(
                          enrollment
                            ? "enrollBanner"
                            : updating
                              ? "helperOutdated"
                              : "helperBanner",
                        )}
                      </p>
                      {installBlocked && (
                        <small>
                          {t(
                            updating
                              ? "componentUpdateBlocked"
                              : "componentInstallBlocked",
                          )}
                        </small>
                      )}
                      <InstallButton
                        className="primary"
                        install={() => void installComponent("panel")}
                        pending={
                          enrollPending || installAttempt?.source === "panel"
                        }
                        disabled={installBusy || installBlocked}
                        updating={updating}
                        enrolling={!!enrollment}
                        failed={installFailure === "panel"}
                        t={t}
                      />
                    </Notice>
                  )
                )}
                {snapshot.vpns.length ? (
                  snapshot.vpns.map((vpn) => (
                    <VpnCard
                      key={vpn.profile.id}
                      vpn={vpn}
                      enrollmentBlocked={!!enrollment}
                      dismissed={
                        vpn.noticeDismissed === true ||
                        dismissedNotices[vpn.profile.id]?.identity ===
                          JSON.stringify([
                            vpn.state,
                            vpn.log.at(-1)?.timestamp ?? null,
                            vpn.log.length,
                          ])
                      }
                      dismiss={() => {
                        setDismissedNotices((previous) => ({
                          ...previous,
                          [vpn.profile.id]: {
                            state: vpn.state,
                            identity: JSON.stringify([
                              vpn.state,
                              vpn.log.at(-1)?.timestamp ?? null,
                              vpn.log.length,
                            ]),
                          },
                        }));
                        // The app keeps the close for the tray and the card;
                        // the local state hides the card at once.
                        void invoke({
                          type: "dismiss",
                          id: vpn.profile.id,
                          state: vpn.state,
                          log_len: vpn.log.length,
                          last_timestamp: vpn.log.at(-1)?.timestamp ?? null,
                        }).catch(() => {});
                      }}
                      t={t}
                      run={run}
                      navigate={navigate}
                      secrets={() =>
                        vpn.profile.kind !== "ovpn" &&
                        setModal({
                          type: "secrets",
                          id: vpn.profile.id,
                          connect: true,
                        })
                      }
                    />
                  ))
                ) : (
                  <div className="empty">
                    <Icon name="shield" large />
                    <strong>{t("emptyTitle")}</strong>
                    <p>{t("emptyHint")}</p>
                    <button
                      type="button"
                      className="primary block"
                      data-focus-key="panel-add-vpn"
                      disabled={!!enrollment}
                      onClick={() => navigate({ page: "new", origin: "home" })}
                    >
                      {t("addVpn")}
                    </button>
                  </div>
                )}
              </>
            )}
            {route.page === "preferences" && (
              <Preferences
                snapshot={snapshot}
                settings={settings}
                nativePreferencesBusy={nativePreferencesBusy}
                update={updateSettings}
                updateModeBusy={updateModeBusy}
                setUpdateMode={(mode) => void setUpdateMode(mode)}
                run={run}
                navigate={navigate}
                removeComponent={() => setComponentAction("remove")}
                install={() => void installComponent("preferences")}
                installPending={
                  enrollPending || installAttempt?.source === "preferences"
                }
                installBusy={installBusy}
                installBlocked={installBlocked}
                updating={updating}
                installFailed={installFailure === "preferences"}
                t={t}
              />
            )}
            {enrollment && profileRoute && (
              <>
                <Header
                  title={t("vpns")}
                  back={() => navigate(profileOriginRoute(route.origin))}
                  t={t}
                />
                <Notice>
                  <p>{t("enrollBanner")}</p>
                  <InstallButton
                    className="primary"
                    install={() => void installComponent("panel")}
                    pending={enrollPending || !!installAttempt}
                    disabled={installBusy || installBlocked}
                    updating={false}
                    enrolling
                    failed={installFailure === "panel"}
                    t={t}
                  />
                </Notice>
              </>
            )}
            {!enrollment && route.page === "new" && (
              <>
                <Header
                  title={t("newVpn")}
                  back={() => navigate(profileOriginRoute(route.origin))}
                  t={t}
                />
                <h2 className="section-title">{t("chooseType")}</h2>
                {(["ipsec", "ssl", "ovpn"] as const).map((kind) => (
                  <Group key={kind}>
                    <button
                      type="button"
                      className="profile-row"
                      data-focus-key={`new:${kind}`}
                      onClick={() =>
                        navigate({
                          page: "profile",
                          kind,
                          origin: route.origin,
                        })
                      }
                    >
                      <span>
                        {t(kind)}
                        <small>{t(`${kind}Hint`)}</small>
                      </span>
                      <Icon name="chevron" />
                    </button>
                  </Group>
                ))}
                <p className="hint">{t("programsHint")}</p>
              </>
            )}
            {!enrollment && route.page === "profile" && (
              <Profile
                key={route.id ?? route.kind}
                vpn={selected}
                kind={route.kind}
                origin={route.origin}
                demo={snapshot.demo}
                navigate={navigate}
                registerNavigationGuard={registerNavigationGuard}
                saved={() => commitNavigation(profileOriginRoute(route.origin))}
                run={run}
                t={t}
                secrets={() =>
                  selected &&
                  selected.profile.kind !== "ovpn" &&
                  setModal({ type: "secrets", id: selected.profile.id })
                }
                remove={() =>
                  selected &&
                  setModal({ type: "remove", id: selected.profile.id })
                }
              />
            )}
            {route.page === "log" && (
              <Log
                snapshot={snapshot}
                id={route.id}
                navigate={navigate}
                run={run}
                t={t}
                locale={locale}
              />
            )}
            {route.page === "onboarding" && (
              <Onboarding
                navigate={navigate}
                install={() => void installComponent("onboarding")}
                pending={
                  enrollPending || installAttempt?.source === "onboarding"
                }
                busy={installBusy}
                blocked={installBlocked}
                outdated={updating}
                enrolling={!!enrollment}
                failed={installFailure === "onboarding"}
                t={t}
              />
            )}
            {route.page === "about" && (
              <>
                <Header
                  title={t("about")}
                  back={() => navigate({ page: "panel" })}
                  t={t}
                />
                <div className="empty">
                  <span className="primary-text">
                    <Icon name="shield" large />
                  </span>
                  <strong>{t("version", { version: snapshot.version })}</strong>
                  <p>{t("aboutText")}</p>
                  <a
                    className="button"
                    href="https://github.com/djalmajr/vpnt"
                    target="_blank"
                    rel="noreferrer"
                    onClick={(event) => {
                      if (window.ipc) {
                        event.preventDefault();
                        void run({ type: "open_project" });
                      }
                    }}
                  >
                    {t("projectPage")}
                  </a>
                </div>
              </>
            )}
            {snapshot.demo && route.page === "panel" && (
              <details className="demo-controls">
                <summary>{t("demoState")}</summary>
                <p className="hint">{t("demoHint")}</p>
                {snapshot.vpns.map((vpn) => (
                  <label className="field" key={vpn.profile.id}>
                    <span>{vpn.profile.name}</span>
                    <select
                      aria-label={`${vpn.profile.name}: ${t("demoState")}`}
                      value={vpn.state}
                      onChange={(event) =>
                        void run({
                          type: "set_demo_state",
                          id: vpn.profile.id,
                          state: event.target.value as (typeof states)[number],
                        })
                      }
                    >
                      {states
                        .filter(
                          (state) =>
                            state !== "awaiting_approval" ||
                            vpn.profile.kind === "ovpn",
                        )
                        .map((state) => (
                          <option key={state} value={state}>
                            {t(`state.${state}`)}
                          </option>
                        ))}
                    </select>
                  </label>
                ))}
              </details>
            )}
            {modal &&
              modalVpn &&
              (modal.type === "secrets" ? (
                modalVpn.profile.kind !== "ovpn" && (
                  <SecretsDialog
                    vpn={modalVpn}
                    connect={!!modal.connect}
                    run={runInDialog}
                    reportPageError={reportPageError}
                    close={() => setModal(undefined)}
                    t={t}
                  />
                )
              ) : (
                <RemoveDialog
                  vpn={modalVpn}
                  run={runInDialog}
                  reportPageError={reportPageError}
                  demo={snapshot.demo}
                  close={() => setModal(undefined)}
                  removed={() => {
                    setModal(undefined);
                    commitNavigation(
                      profileOriginRoute(
                        route.page === "profile" ? route.origin : undefined,
                      ),
                    );
                  }}
                  t={t}
                />
              ))}
            {componentAction && (
              <ComponentDialog
                run={runInDialog}
                reportPageError={(key) =>
                  reportPageError(key, { type: "remove_helper" })
                }
                close={() => setComponentAction(undefined)}
                leftovers={snapshot.vpns.some(
                  (vpn) => vpn.state === "cleanup_unconfirmed",
                )}
                t={t}
              />
            )}
            {install && (
              <UpdateDialog
                install={install}
                vpns={snapshot.vpns}
                current={snapshot.version}
                error={updateErrorFrom(pageErrors)}
                retireUpdateErrors={retireUpdateErrors}
                run={run}
                confirm={confirmUpdate}
                downloadManually={downloadManually}
                focusPanel={focusFirstControl}
                locale={locale}
                t={t}
              />
            )}
            {quit.phase !== "closed" && (
              <Dialog
                title={t("quit")}
                close={closeQuit}
                noWayOut={quit.phase === "waiting"}
                t={t}
              >
                {quit.phase === "error" ? (
                  <>
                    <p role="alert">{t("quitError")}</p>
                    <div className="actions end">
                      <button
                        type="button"
                        ref={quitCloseRef}
                        onClick={closeQuit}
                      >
                        {t("quitErrorClose")}
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <p role="status">
                      {quit.phase === "waiting"
                        ? t("quitWaiting")
                        : t(
                            quit.targets.length === 1
                              ? "quitConfirmOne"
                              : "quitConfirmMany",
                            { count: quit.targets.length },
                          )}
                    </p>
                    <ul
                      // biome-ignore lint/a11y/noRedundantRoles: WebKit hides list semantics when markers are removed.
                      role="list"
                      style={{
                        margin: 0,
                        paddingInlineStart: "var(--space-lg)",
                        listStyle: "none",
                        display: "flex",
                        flexDirection: "column",
                        gap: "var(--space-xs)",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {quit.targets.map((target) => (
                        <li key={target.id}>{target.name}</li>
                      ))}
                    </ul>
                    <div className="actions end">
                      <button
                        type="button"
                        ref={quitCancelRef}
                        disabled={quit.phase === "waiting"}
                        onClick={closeQuit}
                      >
                        {t("cancel")}
                      </button>
                      <button
                        type="button"
                        className="danger-fill"
                        disabled={quit.phase === "waiting"}
                        aria-busy={quit.phase === "waiting" || undefined}
                        onClick={() => void confirmQuit()}
                      >
                        {quit.phase === "waiting" && <Icon name="loader" />}
                        {t("disconnectAndQuit")}
                      </button>
                    </div>
                  </>
                )}
              </Dialog>
            )}
          </>
        )}
      </div>
      {snapshot && (
        <Footer
          snapshot={snapshot}
          navigate={(destination) => {
            pendingOriginRef.current = "options";
            pendingBackRef.current = false;
            navigate(destination);
          }}
          navigationBlocked={navigationGuard?.blocked}
          run={run}
          quit={requestQuit}
          t={t}
        />
      )}
      {/* Always mounted, on every screen: a live region that arrives with its
          text may stay silent, and one that comes back with the panel would
          speak again. */}
      <p className="sr-only" role="status">
        {newVersion && t("updateAvailableTitle", { version: newVersion })}
      </p>
    </main>
  );
}
