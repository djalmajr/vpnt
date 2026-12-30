import { useLayoutEffect, useRef, useState } from "react";
import type { MessageKey } from "../i18n";
import type { Snapshot } from "../model";
import { Dialog, Icon, Notice, type T } from "./common";

export function ComponentStatus({
  snapshot,
  installing,
  updating = false,
  enrolling = false,
  t,
}: {
  snapshot: Snapshot;
  installing: boolean;
  /** The request changes a component that was already there. Until the snapshot
   *  names the operation, nobody knows which window macOS opens. */
  updating?: boolean;
  enrolling?: boolean;
  t: T;
}) {
  const state = snapshot.componentOperation;
  if (!installing && !enrolling && !state) return null;
  const pendingEnrollment =
    state === "enrolling" || snapshot.enrollment === "pending" || enrolling;
  return (
    <Notice tone="warn">
      <p role="status">
        {t(
          state === "settling"
            ? "componentSettling"
            : pendingEnrollment
              ? "enrollPending"
              : state === "updating"
                ? "componentUpdatePending"
                : !state && updating
                  ? "componentUpdateStarting"
                  : state === "installing" || installing
                    ? "componentInstallPending"
                    : "componentRemovePending",
        )}
      </p>
    </Notice>
  );
}

export function InstallButton({
  install,
  pending,
  disabled,
  updating,
  enrolling = false,
  failed,
  className,
  t,
}: {
  install: () => void;
  pending: boolean;
  disabled: boolean;
  updating: boolean;
  enrolling?: boolean;
  failed: boolean;
  className: string;
  t: T;
}) {
  return (
    <button
      type="button"
      className={className}
      disabled={disabled || pending}
      aria-busy={pending || undefined}
      onClick={install}
    >
      {pending && <Icon name="loader" />}
      {t(
        failed && !pending
          ? "tryAgain"
          : enrolling
            ? "enroll"
            : updating
              ? "update"
              : "install",
      )}
    </button>
  );
}

/* Removal still requires confirmation. Cancel remains unavailable while the
   privileged operation is settling. */
export function ComponentDialogBody({
  pending,
  confirm,
  close,
  t,
  error,
  leftovers,
}: {
  pending: boolean;
  confirm: () => void;
  close: () => void;
  t: T;
  /** A refusal of the removal, shown inside the dialog. */
  error?: MessageKey;
  /** A VPN has a cleanup that was not confirmed; without the component,
      only a restart of the Mac clears the routes and the DNS it left. */
  leftovers?: boolean;
}) {
  return (
    <>
      <p role="status">
        {t(pending ? "componentRemovePending" : "componentRemoveHint")}
      </p>
      {leftovers && (
        <Notice tone="warn">
          <p role="status">{t("componentRemoveLeftovers")}</p>
        </Notice>
      )}
      {error && (
        <Notice tone="error">
          <p role="alert">{t(error)}</p>
        </Notice>
      )}
      <div className="actions end">
        <button type="button" onClick={close} disabled={pending}>
          {t("cancel")}
        </button>
        <button
          type="button"
          className="danger-fill"
          disabled={pending}
          aria-busy={pending || undefined}
          onClick={confirm}
        >
          {pending && <Icon name="loader" />}
          {t("remove")}
        </button>
      </div>
    </>
  );
}

export function ComponentDialog({
  run,
  reportPageError,
  close,
  leftovers,
  t,
}: {
  leftovers: boolean;
  /** Resolves to the message of a failure, or to nothing when it was done. */
  run: (command: { type: "remove_helper" }) => Promise<MessageKey | undefined>;
  /** Reports a late failure on the page if the dialog closed first. */
  reportPageError?: (key: MessageKey) => void;
  close: () => void;
  t: T;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<MessageKey>();
  const open = useRef(false);
  useLayoutEffect(() => {
    open.current = true;
    return () => {
      open.current = false;
    };
  }, []);
  return (
    <Dialog
      title={t("componentRemoveTitle")}
      close={close}
      noWayOut={pending}
      t={t}
    >
      <ComponentDialogBody
        pending={pending}
        close={close}
        t={t}
        error={error}
        leftovers={leftovers}
        confirm={() => {
          setPending(true);
          setError(undefined);
          void run({ type: "remove_helper" }).then((failure) => {
            if (!open.current) {
              if (failure) reportPageError?.(failure);
              return;
            }
            setPending(false);
            if (failure) setError(failure);
            else close();
          });
        }}
      />
    </Dialog>
  );
}
