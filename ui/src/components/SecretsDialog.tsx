import { type FormEvent, useLayoutEffect, useRef, useState } from "react";
import type { ErrorIdentity } from "../commandFlow";
import { useDraft } from "../draft";
import type { MessageKey } from "../i18n";
import type { Command, VpnView } from "../model";
import { hasShellExpression } from "../shellExpression";
import { Dialog, Notice, type T } from "./common";

export function SecretsDialog({
  vpn,
  connect,
  run,
  reportPageError,
  close,
  t,
}: {
  vpn: VpnView;
  connect: boolean;
  /** Resolves to the message of a failure, or to nothing when it was done. */
  run: (command: Command) => Promise<MessageKey | undefined>;
  /** Reports a late failure on the page, with its command identity. */
  reportPageError: (key: MessageKey, identity: ErrorIdentity) => void;
  close: () => void;
  t: T;
}) {
  const [password, setPassword] = useState("");
  const [psk, setPsk] = useState("");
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
  // While it is open, the typed secrets are unsaved work.
  useDraft(true);
  if (vpn.profile.kind === "ovpn") return null;
  const ipsec = vpn.profile.kind === "ipsec";
  const { id } = vpn.profile;
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(undefined);
    let failure: MessageKey | undefined;
    let failed: ErrorIdentity | undefined;
    failure = await run({ type: "save_secrets", id, password, psk });
    if (failure) failed = { type: "save_secrets", id };
    if (!failure && connect && open.current)
      failure = await run({ type: "connect", id });
    if (failure && !failed) failed = { type: "connect", id };
    if (!open.current) {
      if (failure && failed) reportPageError(failure, failed);
      return;
    }
    setSaving(false);
    if (failure) setError(failure);
    else close();
  };
  return (
    <Dialog
      title={t("secretsTitle", { name: vpn.profile.name })}
      close={close}
      t={t}
    >
      <p>{t("secretsHint")}</p>
      <form className="secret-form" onSubmit={(event) => void submit(event)}>
        <input
          type="hidden"
          name="username"
          value={vpn.profile.username}
          autoComplete="username"
        />
        {ipsec && (
          <label className="field">
            <span>{t("psk")}</span>
            <input
              type="password"
              required
              value={psk}
              maxLength={4096}
              onChange={(event) => {
                setPsk(event.target.value);
                setError(undefined);
              }}
              autoComplete="new-password"
            />
          </label>
        )}
        <label className="field">
          <span>{t("password")}</span>
          <input
            type="password"
            required
            value={password}
            maxLength={4096}
            onChange={(event) => {
              setPassword(event.target.value);
              setError(undefined);
            }}
            autoComplete="new-password"
          />
        </label>
        {(hasShellExpression(password) ||
          (ipsec && hasShellExpression(psk))) && (
          <Notice tone="warn">
            <p role="status">{t("secretShellWarning")}</p>
          </Notice>
        )}
        {error && (
          <Notice tone="error">
            <p role="alert">{t(error)}</p>
          </Notice>
        )}
        <div className="actions end">
          <button type="button" onClick={close}>
            {t("cancel")}
          </button>
          <button
            type="submit"
            className="primary"
            disabled={saving || !password || (ipsec && !psk)}
          >
            {t(connect ? "storeConnect" : "store")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
