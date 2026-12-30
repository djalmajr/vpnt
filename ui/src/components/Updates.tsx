import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Locale, MessageKey } from "../i18n";
import type {
  Command,
  InstallFailure,
  InstallView,
  Snapshot,
  UpdateMode,
  UpdateView,
  VpnView,
} from "../model";
import type { Run } from "../navigation";
import { Dialog, Group, Icon, Notice, Row, Select, type T } from "./common";

const SECOND = 1000;

/** The version the notice is about; the host alone decides when it shows. */
export function noticedVersion(snapshot?: Snapshot): string | undefined {
  return snapshot?.update?.notice ? snapshot.update.latest : undefined;
}

/** One command at a time: a second click before the answer does nothing. The
 * ref refuses a click that comes before the next render. */
function useOneAtATime() {
  const running = useRef(false);
  const [pending, setPending] = useState(false);
  const once = async (action: () => Promise<unknown>) => {
    if (running.current) return;
    running.current = true;
    setPending(true);
    try {
      await action();
    } finally {
      running.current = false;
      setPending(false);
    }
  };
  return { pending, once };
}

export function UpdateNotice({
  version,
  installable,
  run,
  focusPanel,
  t,
}: {
  version: string;
  /** Without it the way is the page of the release. */
  installable: boolean;
  run: Run;
  /** Takes the focus when the notice leaves the page holding it. */
  focusPanel: () => void;
  t: T;
}) {
  const actions = useRef<HTMLDivElement>(null);
  const { once } = useOneAtATime();
  useLayoutEffect(() => {
    const element = actions.current?.closest(".notice");
    // The cleanup runs while the buttons are still in the page.
    return () => {
      if (element?.contains(document.activeElement)) focusPanel();
    };
  }, [focusPanel]);
  return (
    <Notice>
      <strong>{t("updateAvailableTitle", { version })}</strong>
      {installable && (
        <button
          type="button"
          className="link"
          onClick={() => void once(() => run({ type: "open_release" }))}
        >
          {t("updateWhatsNew")}
        </button>
      )}
      <div className="actions" ref={actions}>
        <button
          type="button"
          className="primary"
          onClick={() =>
            void once(() =>
              run(
                installable
                  ? { type: "install_update", version }
                  : { type: "open_release" },
              ),
            )
          }
        >
          {t(installable ? "update" : "viewRelease")}
        </button>
        <button
          type="button"
          onClick={() =>
            void once(() => run({ type: "snooze_update", version }))
          }
        >
          {t("later")}
        </button>
      </div>
    </Notice>
  );
}

const MEGABYTE = 1_000_000;
const megabytes = (bytes: number) => Math.round(bytes / MEGABYTE);

/** Mounted only during one download, so the next one counts from zero. */
function Downloading({ install, t }: { install: InstallView; t: T }) {
  const size = megabytes(install.size);
  const now = Math.min(megabytes(install.received), size);
  const [received, setReceived] = useState(now);
  if (now > received) setReceived(now);
  // The size may be missing: then there is no number worth showing.
  return size > 0
    ? t("updateDownloadingSize", { received: Math.max(now, received), size })
    : t("updateDownloading");
}

type Failure = {
  text: MessageKey;
  retry: boolean;
  /** It happens after the VPNs were asked to disconnect. */
  vpnsReturn?: boolean;
};
/** Whether trying again helps, as the contract with the host says. */
const FAILURES: Record<InstallFailure, Failure> = {
  download: { text: "updateFailure.download", retry: true },
  damaged: { text: "updateFailure.damaged", retry: true },
  untrusted: { text: "updateFailure.untrusted", retry: false },
  system: { text: "updateFailure.system", retry: false },
  location: { text: "updateFailure.location", retry: false },
  space: { text: "updateFailure.space", retry: true },
  install: { text: "updateFailure.install", retry: true, vpnsReturn: true },
  vpn: { text: "updateFailure.vpn", retry: true, vpnsReturn: true },
  restart: { text: "updateFailure.restart", retry: false, vpnsReturn: true },
  canceled: { text: "updateFailure.canceled", retry: true, vpnsReturn: true },
  denied: { text: "updateFailure.denied", retry: true, vpnsReturn: true },
  dependency: {
    text: "updateFailure.dependency",
    retry: true,
    vpnsReturn: true,
  },
  busy: { text: "updateFailure.busy", retry: true, vpnsReturn: true },
};
const UNKNOWN_FAILURE: Failure = { text: "updateFailure.other", retry: false };

function failure(reason: string | undefined): Failure {
  return reason !== undefined && Object.hasOwn(FAILURES, reason)
    ? FAILURES[reason as InstallFailure]
    : UNKNOWN_FAILURE;
}

/** What the confirmation says, a paragraph for each thing that applies. */
function consequences(
  install: InstallView,
  vpns: VpnView[],
  locale: Locale,
  t: T,
): string[] {
  const list = new Intl.ListFormat(locale, { type: "conjunction" });
  const targets = install.targets ?? [];
  const back = targets.filter((target) => target.returns);
  // Only OpenVPN asks for an approval on the phone. For the others the host
  // gives no reason, and neither does the text.
  const ovpn = new Set(
    vpns
      .filter(({ profile }) => profile.kind === "ovpn")
      .map(({ profile }) => profile.id),
  );
  const stay = targets.filter((target) => !target.returns);
  const phone = stay.filter((target) => ovpn.has(target.id));
  const other = stay.filter((target) => !ovpn.has(target.id));
  const say = (some: typeof targets, one: MessageKey, many: MessageKey) =>
    t(some.length === 1 ? one : many, {
      names: list.format(some.map((target) => target.name)),
    });
  const texts: string[] = [];
  if (back.length) texts.push(say(back, "updateReturnOne", "updateReturnMany"));
  if (phone.length)
    texts.push(
      back.length
        ? say(phone, "updateStayAlsoOne", "updateStayAlsoMany")
        : say(phone, "updateStayOne", "updateStayMany"),
    );
  if (other.length)
    texts.push(say(other, "updateStayOtherOne", "updateStayOtherMany"));
  if (install.component)
    texts.push(t("updateComponent"), t("updateComponentFirst"));
  if (install.password) texts.push(t("updatePassword"));
  return texts.length ? texts : [t("updateReopens")];
}

const WAITING: Partial<Record<InstallView["phase"], MessageKey>> = {
  downloading: "updateDownloading",
  checking: "updateVerifying",
  disconnecting: "updateDisconnecting",
  installing: "updateInstalling",
};

/** How long the main action waits on a screen that just changed: a click aimed
 * at what was there before must not confirm what came in its place. */
const HOLD = 600;

/** True once the same screen was in sight for `HOLD`. The app keeps the page
 * while the panel is closed, so a panel that opens again starts over. */
function useSteady(screen: string): boolean {
  const [steady, setSteady] = useState<string>();
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const begin = () => {
      clearTimeout(timer);
      setSteady(undefined);
      if (!document.hidden) timer = setTimeout(() => setSteady(screen), HOLD);
    };
    begin();
    document.addEventListener("visibilitychange", begin);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", begin);
    };
  }, [screen]);
  return steady === screen;
}

/** The installation, from the download to the new app. The snapshot alone says
 * which step it is, so the panel may close and open at any moment. */
export function UpdateDialog({
  install,
  vpns,
  current,
  error,
  retireUpdateErrors,
  run,
  confirm,
  downloadManually,
  focusPanel,
  locale,
  t,
}: {
  install: InstallView;
  /** Says which targets are OpenVPN. */
  vpns: VpnView[];
  /** The version that keeps working after a failure. */
  current: string;
  /** An error of this dialog, or that the app does not answer. Any other one
   * stays on the page behind and is there when the dialog closes. */
  error?: MessageKey;
  /** Retires only the errors of this dialog's own commands. */
  retireUpdateErrors: () => void;
  run: Run;
  /** True when the list of VPNs is not the confirmed one any more. */
  confirm: (
    command: Extract<Command, { type: "confirm_update" }>,
  ) => Promise<boolean>;
  /** Opens the page of the release and leaves this failure. */
  downloadManually: (version: string) => Promise<void>;
  focusPanel: () => void;
  locale: Locale;
  t: T;
}) {
  const { version, phase } = install;
  const step = `${phase} ${version}`;
  const targets = install.targets ?? [];
  // The same VPNs in another order are the same question.
  const list = JSON.stringify(
    targets
      .map(({ id, name, returns }) => [id, name, returns] as const)
      .sort(([a], [b]) => (a < b ? -1 : 1)),
  );
  const screen = `${step} ${install.reason} ${list}`;
  const steady = useSteady(screen);
  /** Where a press that begins now counts: nowhere while the screen is new. */
  const began = steady ? screen : "";
  const pointer = useRef<{ began: string; down: boolean }>(undefined);
  const space = useRef<string>(undefined);
  useEffect(() => {
    // The release may be anywhere, and only sometimes becomes a click.
    const release = () => {
      if (pointer.current) pointer.current.down = false;
    };
    window.addEventListener("pointerup", release);
    window.addEventListener("pointercancel", release);
    return () => {
      window.removeEventListener("pointerup", release);
      window.removeEventListener("pointercancel", release);
    };
  }, []);
  const actions = useRef<HTMLDivElement>(null);
  const { pending, once } = useOneAtATime();
  const [changedIn, setChangedIn] = useState<string>();
  const [seen, setSeen] = useState({ step, list });
  if (seen.step !== step || seen.list !== list) {
    setSeen({ step, list });
    setChangedIn(seen.step === step ? step : undefined);
  }
  const [spoken, setSpoken] = useState("");
  const final = phase === "disconnecting" || phase === "installing";
  const waiting =
    phase === "installing" && install.password
      ? "updateInstallingPassword"
      : WAITING[phase];
  const failed = phase === "failed" ? failure(install.reason) : undefined;
  const title = failed
    ? t("updateInstallFailed")
    : t(waiting ? "updateRunningTitle" : "updateReadyTitle", { version });
  const texts = failed
    ? [
        `${t(failed.text)} ${t("updateKeepsWorking", { version: current })}`,
        ...(failed.vpnsReturn ? [t("updateVpnsReturn")] : []),
      ]
    : waiting
      ? []
      : consequences(install, vpns, locale, t);
  const announcement = waiting
    ? t(waiting)
    : [failed ? `${title}.` : title, ...texts].join(" ");
  // The region is in the page before its text: one that arrives with the text
  // may stay silent.
  useEffect(() => setSpoken(announcement), [announcement]);
  // A change of step retires only the errors of this dialog's own commands.
  // Opening is not a change: an error of this dialog stays to be read.
  const previousStep = useRef(step);
  useEffect(() => {
    if (previousStep.current === step) return;
    previousStep.current = step;
    retireUpdateErrors();
  }, [step, retireUpdateErrors]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new step may take away the button that had the focus.
  useLayoutEffect(() => {
    // A dialog that opens gives the focus to its first control, which in a
    // failure may be the link and not an action.
    if (!actions.current?.contains(document.activeElement))
      actions.current?.querySelector("button")?.focus();
  }, [step]);
  const cancel = () => void once(() => run({ type: "cancel_update" }));
  const openPage = () => downloadManually(version);
  const main = (label: MessageKey, action: () => Promise<unknown>) => (
    <button
      // One button for the question: its label may change under the focus.
      key={phase === "ready" ? phase : label}
      type="button"
      className="primary"
      aria-disabled={pending || !steady || undefined}
      onPointerDown={() => {
        pointer.current = { began, down: true };
      }}
      onKeyDown={(event) => {
        // A key held down since another screen is not a new press.
        if (event.repeat) event.preventDefault();
        // Space clicks at its release; Enter clicks at once.
        else if (event.key === " ") space.current = began;
      }}
      onBlur={() => {
        space.current = undefined;
      }}
      onClick={(event) => {
        // Assistive technology may click without a press, and such a click has
        // no `detail`: a press that ended elsewhere says nothing about it.
        const press =
          event.detail > 0 || pointer.current?.down
            ? pointer.current?.began
            : undefined;
        const from = space.current ?? press ?? screen;
        space.current = undefined;
        if (event.detail > 0) pointer.current = undefined;
        if (steady && from === screen) void once(action);
      }}
    >
      {t(label)}
    </button>
  );
  return (
    <Dialog
      title={title}
      close={cancel}
      noWayOut={final}
      focusFallback={focusPanel}
      showsClose={!!failed}
      t={t}
    >
      <p className="sr-only" role="status">
        {spoken}
      </p>
      {waiting && (
        <p className="progress-line">
          <Icon name="loader" />
          <span>
            {phase === "downloading" ? (
              <Downloading key={version} install={install} t={t} />
            ) : (
              t(waiting)
            )}
          </span>
        </p>
      )}
      {texts.map((text) => (
        <p key={text}>{text}</p>
      ))}
      {failed?.retry && (
        <button
          type="button"
          className="link"
          aria-disabled={pending || undefined}
          onClick={() => void once(openPage)}
        >
          {t("updateManual")}
        </button>
      )}
      {phase === "ready" && changedIn === step && (
        <p role="alert">{t("updateListChanged")}</p>
      )}
      {error && !final && <p role="alert">{t(error)}</p>}
      {!final && (
        <div className="actions end" ref={actions}>
          <button
            type="button"
            aria-disabled={pending || undefined}
            onClick={cancel}
          >
            {t(failed ? "close" : "cancel")}
          </button>
          {failed &&
            (failed.retry
              ? main("tryAgain", () => run({ type: "install_update", version }))
              : main("updateManual", openPage))}
          {phase === "ready" &&
            main(targets.length ? "updateConfirm" : "update", async () => {
              setChangedIn(undefined);
              const changed = await confirm({
                type: "confirm_update",
                version,
                confirmed_ids: targets.map((target) => target.id),
              });
              if (changed) setChangedIn(step);
            })}
        </div>
      )}
    </Dialog>
  );
}

function elapsed(seconds: number, t: T): string {
  if (seconds < 60) return t("seconds", { count: seconds });
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return t("minutes", { count: minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t("hours", { count: hours });
  return t("days", { count: Math.floor(hours / 24) });
}

/** Snapshots that did not change render nothing, so the age has its own tick. */
function CheckedAgo({ at, t }: { at: number; t: T }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), SECOND);
    return () => clearInterval(timer);
  }, []);
  const seconds = Math.max(0, Math.floor(now / SECOND) - at);
  return t("updateCurrent", { time: elapsed(seconds, t) });
}

function Status({ update, t }: { update: UpdateView; t: T }) {
  switch (update.status) {
    case "idle":
      return t("updateIdle");
    case "checking":
      return t("updateChecking");
    case "current":
      return update.checkedAt === undefined ? (
        t("updateIdle")
      ) : (
        <CheckedAgo at={update.checkedAt} t={t} />
      );
    case "available":
      return t("updateAvailable", { version: update.latest ?? "" });
    case "failed":
      return t("updateFailed");
  }
}

export function UpdateGroup({
  update,
  version,
  busy,
  setMode,
  run,
  t,
}: {
  update: UpdateView;
  version: string;
  busy: boolean;
  setMode: (mode: UpdateMode) => void;
  run: Run;
  t: T;
}) {
  // The same action as the notice.
  const [label, action]: [MessageKey, Command] =
    update.status !== "available"
      ? ["checkNow", { type: "check_update" }]
      : update.installable && update.latest
        ? ["update", { type: "install_update", version: update.latest }]
        : ["viewRelease", { type: "open_release" }];
  const { once } = useOneAtATime();
  // While something is saved, a newer command would drop its answer.
  const held = update.status === "checking" || busy;
  // The auto option only exists when this installation can go quietly;
  // a saved `auto` stays shown even when `automatic` is false, so the
  // screen never shows a mode that is not the one saved.
  const showAuto = update.automatic === true || update.mode === "auto";
  // A check the person asked for is announced once, when its result
  // lands. Automatic checks never set the flag, and `available` is
  // already announced by the notice in App, so neither speaks here.
  const manualCheckRef = useRef(false);
  const previousRef = useRef({
    status: update.status,
    checkedAt: update.checkedAt,
  });
  const [announced, setAnnounced] = useState("");
  useEffect(() => {
    const previous = previousRef.current;
    previousRef.current = {
      status: update.status,
      checkedAt: update.checkedAt,
    };
    // The demo goes straight to the result: only the time changes.
    if (
      (previous.status === update.status &&
        previous.checkedAt === update.checkedAt) ||
      !manualCheckRef.current
    )
      return;
    if (update.status === "checking") {
      // Empty the region at the start, so a second check with the same
      // result still changes the text and is announced again.
      setAnnounced("");
      return;
    }
    manualCheckRef.current = false;
    if (update.status === "failed") setAnnounced(t("updateFailed"));
    else if (update.status === "current")
      setAnnounced(
        update.checkedAt === undefined
          ? t("updateIdle")
          : t("updateCurrent", {
              time: elapsed(
                Math.max(0, Math.floor(Date.now() / SECOND) - update.checkedAt),
                t,
              ),
            }),
      );
  }, [update.status, update.checkedAt, t]);
  return (
    <>
      <p className="sr-only" role="status">
        {announced}
      </p>
      <h2 className="section-title">{t("updates")}</h2>
      <Group>
        <Row
          label={t("updateMode")}
          hint={update.mode === "auto" ? t("updateModeAutoHint") : undefined}
          help={showAuto ? t("updateModeHelp") : undefined}
        >
          <Select
            aria-label={t("updateMode")}
            value={update.mode}
            busy={busy}
            onChange={(event) => setMode(event.target.value as UpdateMode)}
          >
            <option value="notify">{t("updateModeNotify")}</option>
            {showAuto && <option value="auto">{t("updateModeAuto")}</option>}
            <option value="off">{t("updateModeOff")}</option>
          </Select>
        </Row>
        <Row
          label={t("appVersion", { version })}
          hint={<Status update={update} t={t} />}
        >
          {/* aria-disabled, not disabled: a disabled button would drop the
              keyboard focus to the document when the check starts. */}
          <button
            type="button"
            aria-disabled={held || undefined}
            onClick={() => {
              if (held) return;
              if (action.type === "check_update") manualCheckRef.current = true;
              void once(async () => {
                try {
                  if (!(await run(action))) {
                    // Refused or failed without reaching `checking`: the
                    // error banner speaks, and a later automatic check
                    // must stay silent.
                    manualCheckRef.current = false;
                  }
                } catch {
                  manualCheckRef.current = false;
                }
              });
            }}
          >
            {t(label)}
          </button>
        </Row>
      </Group>
    </>
  );
}
