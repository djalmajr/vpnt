import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Locale, MessageKey } from "../i18n";
import type {
  Command,
  InstallFailure,
  InstallView,
  Snapshot,
  UpdateMode,
  UpdateView,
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

/** Whether trying again helps, as the contract with the host says. */
const FAILURES: Record<InstallFailure, { text: MessageKey; retry: boolean }> = {
  download: { text: "updateFailure.download", retry: true },
  damaged: { text: "updateFailure.damaged", retry: true },
  untrusted: { text: "updateFailure.untrusted", retry: false },
  system: { text: "updateFailure.system", retry: false },
  location: { text: "updateFailure.location", retry: false },
  space: { text: "updateFailure.space", retry: true },
  install: { text: "updateFailure.install", retry: true },
  vpn: { text: "updateFailure.vpn", retry: true },
  restart: { text: "updateFailure.restart", retry: false },
};
const UNKNOWN_FAILURE = {
  text: "updateFailure.other",
  retry: false,
} as const satisfies { text: MessageKey; retry: boolean };

function failure(reason: string | undefined) {
  return reason !== undefined && Object.hasOwn(FAILURES, reason)
    ? FAILURES[reason as InstallFailure]
    : UNKNOWN_FAILURE;
}

/** What the confirmation says, a paragraph for each thing that applies. */
function consequences(install: InstallView, locale: Locale, t: T): string[] {
  const list = new Intl.ListFormat(locale, { type: "conjunction" });
  const targets = install.targets ?? [];
  const back = targets.filter((target) => target.returns);
  const stay = targets.filter((target) => !target.returns);
  const say = (some: typeof targets, one: MessageKey, many: MessageKey) =>
    t(some.length === 1 ? one : many, {
      names: list.format(some.map((target) => target.name)),
    });
  const texts: string[] = [];
  if (back.length) texts.push(say(back, "updateReturnOne", "updateReturnMany"));
  if (stay.length)
    texts.push(
      back.length
        ? say(stay, "updateStayAlsoOne", "updateStayAlsoMany")
        : say(stay, "updateStayOne", "updateStayMany"),
    );
  if (install.component) {
    texts.push(t("updateComponent"));
    if (back.length) texts.push(t("updateComponentFirst"));
  }
  return texts.length ? texts : [t("updateReopens")];
}

const WAITING: Partial<Record<InstallView["phase"], MessageKey>> = {
  downloading: "updateDownloading",
  checking: "updateVerifying",
  disconnecting: "updateDisconnecting",
  installing: "updateInstalling",
};

/** The installation, from the download to the new app. The snapshot alone says
 * which step it is, so the panel may close and open at any moment. */
export function UpdateDialog({
  install,
  current,
  error,
  clearError,
  run,
  confirm,
  downloadManually,
  focusPanel,
  locale,
  t,
}: {
  install: InstallView;
  /** The version that keeps working after a failure. */
  current: string;
  error?: MessageKey;
  clearError: () => void;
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
  const actions = useRef<HTMLDivElement>(null);
  const { pending, once } = useOneAtATime();
  const [changedIn, setChangedIn] = useState<string>();
  const [spoken, setSpoken] = useState("");
  const final = phase === "disconnecting" || phase === "installing";
  const waiting = WAITING[phase];
  const failed = phase === "failed" ? failure(install.reason) : undefined;
  const title = failed
    ? t("updateInstallFailed")
    : t(waiting ? "updateRunningTitle" : "updateReadyTitle", { version });
  const texts = failed
    ? [`${t(failed.text)} ${t("updateKeepsWorking", { version: current })}`]
    : waiting
      ? []
      : consequences(install, locale, t);
  const announcement = waiting
    ? t(waiting)
    : [failed ? `${title}.` : title, ...texts].join(" ");
  // The region is in the page before its text: one that arrives with the text
  // may stay silent.
  useEffect(() => setSpoken(announcement), [announcement]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new step drops the message about the one before.
  useEffect(clearError, [step, clearError]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new step may take away the button that had the focus.
  useLayoutEffect(() => {
    // A dialog that opens gives the focus to its first control, which in a
    // failure may be the link and not an action.
    if (!actions.current?.contains(document.activeElement))
      actions.current?.querySelector("button")?.focus();
  }, [step]);
  const cancel = () => void once(() => run({ type: "cancel_update" }));
  const targets = install.targets ?? [];
  const manual = (className: string) => (
    <button
      key="manual"
      type="button"
      className={className}
      aria-disabled={pending || undefined}
      onClick={() => void once(() => downloadManually(version))}
    >
      {t("updateManual")}
    </button>
  );
  return (
    <Dialog
      title={title}
      close={cancel}
      busy={final}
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
      {failed?.retry && manual("link")}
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
          {failed && !failed.retry && manual("primary")}
          {failed?.retry && (
            <button
              key="retry"
              type="button"
              className="primary"
              aria-disabled={pending || undefined}
              onClick={() =>
                void once(() => run({ type: "install_update", version }))
              }
            >
              {t("tryAgain")}
            </button>
          )}
          {phase === "ready" && (
            <button
              key="confirm"
              type="button"
              className="primary"
              aria-disabled={pending || undefined}
              onClick={() =>
                void once(async () => {
                  setChangedIn(undefined);
                  const changed = await confirm({
                    type: "confirm_update",
                    version,
                    confirmed_ids: targets.map((target) => target.id),
                  });
                  if (changed) setChangedIn(step);
                })
              }
            >
              {t(targets.length ? "updateConfirm" : "update")}
            </button>
          )}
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
  return (
    <>
      <h2 className="section-title">{t("updates")}</h2>
      <Group>
        <Row label={t("updateMode")}>
          <Select
            aria-label={t("updateMode")}
            value={update.mode}
            busy={busy}
            onChange={(event) => setMode(event.target.value as UpdateMode)}
          >
            <option value="notify">{t("updateModeNotify")}</option>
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
              void once(() => run(action));
            }}
          >
            {t(label)}
          </button>
        </Row>
      </Group>
    </>
  );
}
