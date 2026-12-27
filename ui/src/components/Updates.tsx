import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Snapshot, UpdateMode, UpdateView } from "../model";
import type { Run } from "../navigation";
import { Group, Notice, Row, Select, type T } from "./common";

const SECOND = 1000;

/** The version the notice is about; the host alone decides when it shows. */
export function noticedVersion(snapshot?: Snapshot): string | undefined {
  return snapshot?.update?.notice ? snapshot.update.latest : undefined;
}

export function UpdateNotice({
  version,
  run,
  focusPanel,
  t,
}: {
  version: string;
  run: Run;
  /** Takes the focus when the notice leaves the page holding it. */
  focusPanel: () => void;
  t: T;
}) {
  const actions = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const element = actions.current;
    // The cleanup runs while the buttons are still in the page.
    return () => {
      if (element?.contains(document.activeElement)) focusPanel();
    };
  }, [focusPanel]);
  return (
    <Notice>
      <strong>{t("updateAvailableTitle", { version })}</strong>
      <div className="actions" ref={actions}>
        <button
          type="button"
          className="primary"
          onClick={() => void run({ type: "open_release" })}
        >
          {t("viewRelease")}
        </button>
        <button
          type="button"
          onClick={() => void run({ type: "snooze_update", version })}
        >
          {t("later")}
        </button>
      </div>
    </Notice>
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
  const available = update.status === "available";
  const checking = update.status === "checking";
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
            aria-disabled={checking || undefined}
            onClick={() => {
              if (!checking)
                void run({ type: available ? "open_release" : "check_update" });
            }}
          >
            {t(available ? "viewRelease" : "checkNow")}
          </button>
        </Row>
      </Group>
    </>
  );
}
