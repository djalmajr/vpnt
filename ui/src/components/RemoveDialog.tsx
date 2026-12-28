import { useLayoutEffect, useRef, useState } from "react";
import type { ErrorIdentity } from "../commandFlow";
import type { MessageKey } from "../i18n";
import type { VpnView } from "../model";
import { isLinuxPlatform } from "../platform";
import { Dialog, Icon, Notice, type T } from "./common";

/* Pure body so SSR tests cover the saving paint without a renderer: while
   the profile removal is in flight, the spinner sits inside the danger
   button, before its label, and the wait text carries no spinner. */
export function RemoveDialogBody({
  saving,
  confirm,
  close,
  t,
  demo = false,
  error,
}: {
  saving: boolean;
  confirm: () => void;
  close: () => void;
  t: T;
  /** Snapshot demo flag: the demo removes without any authorization, so an
   * in-flight removal shows the plain pending text instead of the macOS
   * authorization text. Optional so callers without a snapshot keep the
   * real-app behavior. */
  demo?: boolean;
  /** A refusal of the removal, shown inside the dialog. */
  error?: MessageKey;
}) {
  const linux = isLinuxPlatform();
  return (
    <>
      <p role="status">
        {t(
          saving
            ? linux || demo
              ? "removePending"
              : "adminPending"
            : "removeHint",
        )}
      </p>
      {error && (
        <Notice tone="error">
          <p role="alert">{t(error)}</p>
        </Notice>
      )}
      <div className="actions end">
        <button type="button" onClick={close} disabled={saving}>
          {t("cancel")}
        </button>
        <button
          type="button"
          className="danger-fill"
          disabled={saving}
          aria-busy={saving || undefined}
          onClick={confirm}
        >
          {saving && <Icon name="loader" />}
          {t("remove")}
        </button>
      </div>
    </>
  );
}

export function RemoveDialog({
  vpn,
  run,
  reportPageError,
  close,
  removed,
  t,
  demo = false,
}: {
  vpn: VpnView;
  /** Resolves to the message of a failure, or to nothing when it was done. */
  run: (command: {
    type: "remove_profile";
    id: string;
  }) => Promise<MessageKey | undefined>;
  reportPageError: (key: MessageKey, identity: ErrorIdentity) => void;
  close: () => void;
  removed: () => void;
  t: T;
  demo?: boolean;
}) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<MessageKey>();
  // Each opening is a new instance, so a late answer never takes the dialog of
  // now, even of the same VPN, for its own.
  const open = useRef(false);
  useLayoutEffect(() => {
    open.current = true;
    return () => {
      open.current = false;
    };
  }, []);
  return (
    <Dialog
      title={t("removeTitle", { name: vpn.profile.name })}
      close={close}
      noWayOut={saving}
      t={t}
    >
      <RemoveDialogBody
        saving={saving}
        close={close}
        t={t}
        demo={demo}
        error={error}
        confirm={() => {
          setSaving(true);
          setError(undefined);
          void run({ type: "remove_profile", id: vpn.profile.id }).then(
            (failure) => {
              if (!open.current) {
                if (failure)
                  reportPageError(failure, {
                    type: "remove_profile",
                    id: vpn.profile.id,
                  });
                return;
              }
              setSaving(false);
              if (failure) setError(failure);
              else removed();
            },
          );
        }}
      />
    </Dialog>
  );
}
