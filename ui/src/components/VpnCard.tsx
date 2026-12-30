import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import type { MessageKey } from "../i18n";
import { active, type VpnView } from "../model";
import type { Navigate, Run } from "../navigation";
import { Help, Icon, Notice, type T } from "./common";

// Failure codes reported for a dropped attempt; in dropped state they
// replace the generic reason and keep everything else.
const SPECIFIC_DROPPED_CODES = new Set([
  "policy_reapproval_required",
  "fortinet_local_address_denied",
  "tunnel_lease_present",
  "fortinet_route_conflict",
  "vpn_path_conflict",
  "fortinet_login_interrupted",
]);

function VerifyCleanup({
  id,
  t,
  run,
  cleaning,
  cleanupVerifying,
}: {
  id: string;
  t: T;
  run: Run;
  cleaning: boolean;
  cleanupVerifying: boolean;
}) {
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const busy = pending || cleanupVerifying;
  const verify = async () => {
    if (cleaning || cleanupVerifying || inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    try {
      await run({ type: "probe", id });
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };
  // aria-disabled, not disabled: a native disable drops the keyboard
  // focus when the check starts. `verify` refuses while held.
  return (
    <button
      type="button"
      className="primary"
      aria-disabled={cleaning || busy || undefined}
      aria-busy={busy || undefined}
      onClick={() => void verify()}
    >
      {busy && <Icon name="loader" />}
      {t("checkAgain")}
    </button>
  );
}

export type VpnCardProps = {
  vpn: VpnView;
  t: T;
  run: Run;
  navigate: Navigate;
  secrets: () => void;
  enrollmentBlocked?: boolean;
  dismissed?: boolean;
  dismiss?: () => void;
};

/**
 * Hook-free render of one card, so the manual-intent suite can execute it as
 * a pure function. During an OpenVPN approval wait the card stays neutral:
 * the status line and the switch name keep the `state.connecting` label, and
 * the approval guidance is only the passive `Help` on the status line, which
 * the reader opens by focus or pointer.
 */
export function VpnCardBody({
  vpn,
  t,
  run,
  navigate,
  secrets,
  enrollmentBlocked = false,
  dismissed = false,
  dismiss,
}: VpnCardProps) {
  const { profile, cleaning } = vpn;
  const isOvpn = profile.kind === "ovpn";
  const state = isOvpn && vpn.state === "missing_secret" ? "off" : vpn.state;
  const dismissible = [
    "dropped",
    "credentials_rejected",
    "gateway_timeout",
    "missing_program",
  ].includes(state);
  // A closed notice reads as off: neutral text and color, the Notice stays
  // hidden and the log is untouched.
  const neutralized = dismissible && dismissed;
  const statusState = neutralized ? "off" : state;
  // Without proof that a phone request was delivered, the OpenVPN protocol
  // state must not rewrite the card: the status line and the accessible name
  // of the switch stay on `state.connecting` for the whole approval wait.
  // Any other protocol reaching this state keeps its existing label.
  const approvalWait = isOvpn && state === "awaiting_approval";
  const shownState = approvalWait ? "connecting" : statusState;
  const cleanupId = `cleanup-${profile.id}`;
  // While cleaning, the Notice action stays focusable (aria-disabled, inert
  // click) so the keyboard reaches it and hears why it is unavailable.
  const pending = cleaning
    ? { "aria-disabled": true as const, "aria-describedby": cleanupId }
    : {};
  // A test the person asked for, in progress on a connected or verifying
  // tunnel, dims the switch like `verifying` without disabling it.
  const testRunning =
    vpn.test === "running" && (state === "connected" || state === "verifying");
  const busy =
    [
      "connecting",
      "awaiting_approval",
      "reconnecting",
      "disconnecting",
      "verifying",
    ].includes(state) || testRunning;
  const disabled =
    enrollmentBlocked ||
    cleaning ||
    [
      "offline",
      "helper_missing",
      "missing_program",
      "disconnecting",
      "cleanup_unconfirmed",
    ].includes(state);
  const cancelable =
    state === "connecting" ||
    state === "awaiting_approval" ||
    state === "reconnecting";
  const missingSecret = state === "missing_secret";
  const on = active(state);
  const warning = [
    "unresponsive",
    "dropped",
    "missing_secret",
    "missing_program",
    "cleanup_unconfirmed",
  ].includes(state);
  const danger = ["credentials_rejected", "gateway_timeout"].includes(state);
  const testable = state === "connected" || state === "verifying";
  const color = neutralized
    ? "muted"
    : testable && vpn.test === "no_response"
      ? "warning-text"
      : danger
        ? "danger-text"
        : warning
          ? "warning-text"
          : state === "connected" || state === "verifying"
            ? "success-text"
            : state === "connecting" ||
                state === "awaiting_approval" ||
                state === "reconnecting"
              ? "primary-text"
              : "muted";
  // The status line shows the test while it runs or for a short time after
  // it ends, on a connected or verifying tunnel; the switch keeps the
  // state name above.
  const statusLabel =
    testable && vpn.test === "running"
      ? t("state.verifying")
      : testable && vpn.test === "passed"
        ? t("testPassed")
        : testable && vpn.test === "no_response"
          ? t("testNoResponse")
          : t(`state.${shownState}`);
  const specificCode =
    state === "dropped" &&
    vpn.failure &&
    SPECIFIC_DROPPED_CODES.has(vpn.failure.code)
      ? vpn.failure.code
      : undefined;
  // The address the backend reports as already in use on another interface,
  // only for a dropped attempt that failed before the health check; the
  // specific codes above keep their own hints first.
  const addressConflict =
    state === "dropped" && vpn.failure && vpn.failure.step !== "health"
      ? vpn.failure.conflict
      : undefined;
  // Only the app writes this pair, when the system denied the saved password
  // of a VPN that had to come back after an update.
  const secretDenied =
    state === "dropped" &&
    vpn.failure?.code === "permission_denied" &&
    vpn.failure.step === "profile";
  // The approval terminal is the producer's credentials_rejected attempt
  // with its own native catalog title/body, not the generic credential
  // reason.
  const approvalNotReceived =
    state === "credentials_rejected" &&
    vpn.failure?.code === "approval_not_received";
  // The token module failed to load: the dropped tunnel failure keeps its
  // actions and gains only the reason the app recorded for this attempt.
  const tokenModule: MessageKey | null =
    state === "dropped" && vpn.failure?.code === "token_module_missing"
      ? "tokenModuleMissing"
      : state === "dropped" && vpn.failure?.code === "token_module_refused"
        ? "tokenModuleRefused"
        : null;
  const hint: MessageKey | null =
    specificCode === "policy_reapproval_required"
      ? "reaprovalHint"
      : specificCode === "fortinet_local_address_denied"
        ? "addressDeniedHint"
        : specificCode === "tunnel_lease_present"
          ? "leaseHint"
          : specificCode === "fortinet_route_conflict"
            ? "routeConflictHint"
            : specificCode === "vpn_path_conflict"
              ? "vpnPathConflictHint"
              : specificCode === "fortinet_login_interrupted"
                ? "fortinetLoginInterrupted"
                : state === "cleanup_unconfirmed"
                  ? "cleanupUnconfirmedHint"
                  : state === "unresponsive"
                    ? "staleHint"
                    : approvalNotReceived
                      ? "approvalTerminalBody"
                      : state === "dropped"
                        ? vpn.failure && vpn.failure.step !== "health"
                          ? tokenModule
                            ? tokenModule
                            : addressConflict
                              ? "addressInUseHint"
                              : secretDenied
                                ? "secretDenied"
                                : "failedAtHint"
                          : "droppedHint"
                        : state === "credentials_rejected"
                          ? isOvpn
                            ? "ovpnRejected"
                            : "credentialsHint"
                          : state === "gateway_timeout"
                            ? "timeoutHint"
                            : state === "missing_program"
                              ? "programHint"
                              : null;
  const hintValues: Record<string, string | number> = approvalNotReceived
    ? { profile: profile.name }
    : tokenModule
      ? {}
      : specificCode
        ? {}
        : addressConflict
          ? {
              address: addressConflict.address,
              interface: addressConflict.interface,
            }
          : vpn.failure
            ? { step: t(`step.${vpn.failure.step}`) }
            : {};
  // The broker only sends `retryAt` while an automatic attempt is waiting.
  const retryTime =
    vpn.retryAt !== undefined &&
    (state === "dropped" || state === "gateway_timeout" || state === "offline")
      ? new Date(vpn.retryAt * 1000)
          .toLocaleTimeString(
            typeof document !== "undefined"
              ? document.documentElement.lang || undefined
              : undefined,
            { hour: "numeric", minute: "2-digit" },
          )
          .replace(/ ([AP]M)$/, " $1")
      : null;
  // The hour passed and the cleanup still holds the attempt: naming an hour
  // would be a promise the app is not keeping.
  const retryHeld =
    cleaning && vpn.retryAt !== undefined && vpn.retryAt * 1000 <= Date.now();
  const retryLine = retryTime !== null && dismissible && dismissed;
  const noticeRetry =
    retryTime !== null && (state === "dropped" || state === "gateway_timeout");
  const stopTrying = (event?: { currentTarget: Element }) => {
    void run({ type: "disconnect", id: profile.id });
    // The button disappears with the next snapshot: keep the focus on the
    // switch of this card, as the X of the notice already does.
    event?.currentTarget
      .closest(".vpn-card")
      ?.querySelector<HTMLButtonElement>(".switch")
      ?.focus();
  };
  const toggle = () => {
    if (enrollmentBlocked || disabled || cancelable) return;
    if (missingSecret) {
      secrets();
      return;
    }
    // Preserve the direction shown by this snapshot, even if the host has
    // already changed state by the time it receives the command.
    void run({ type: on ? "disconnect" : "connect", id: profile.id });
  };
  return (
    // Only the chevron icon-button navigates: the body is not clickable and
    // carries no keyboard or pointer affordance of its own.
    <article className="vpn-card" data-testid={`vpn-card-${profile.id}`}>
      <div className="card-body">
        <span className="card-heading">
          <span className="identity">
            <strong>{profile.name}</strong>
            <small>
              {t(profile.kind)} ·{" "}
              {profile.networks.length
                ? profile.networks.join(", ")
                : t(profile.kind === "ipsec" ? "fullTunnel" : "gatewayRoutes")}
            </small>
          </span>
          <span className="card-controls">
            {/* aria-disabled, not disabled: a native disable drops the
                keyboard focus when connecting or disconnecting starts.
                `toggle` refuses while unavailable, and the `dim` class
                keeps the same appearance. */}
            <button
              type="button"
              onClick={toggle}
              aria-disabled={
                enrollmentBlocked ||
                ((disabled || cancelable) &&
                  (!(dismissed && dismissible) || disabled))
                  ? true
                  : undefined
              }
              aria-label={`${profile.name}: ${t(`state.${shownState}`)}`}
              aria-pressed={on}
              className={`switch ${on ? "on" : ""} ${busy || disabled ? "dim" : ""}`}
            >
              <span />
            </button>
            <button
              type="button"
              className="icon-button"
              data-focus-key={`profile:${profile.id}`}
              aria-label={t("profileDetails", { name: profile.name })}
              title={t("profileDetails", { name: profile.name })}
              disabled={enrollmentBlocked}
              onClick={() =>
                navigate({ page: "profile", id: profile.id, origin: "home" })
              }
            >
              <Icon name="chevron" />
            </button>
          </span>
        </span>
        {(!hint || (dismissible && dismissed)) && (
          <span className="card-state">
            <span className="status-line">
              <span className={color}>
                <span className="dot" />
              </span>
              <span>
                {retryLine
                  ? retryHeld
                    ? t(`state.${state}`)
                    : t("retryLine", { time: retryTime })
                  : statusLabel}
              </span>
              {approvalWait && <Help text={t("ovpnApprovalHint")} />}
            </span>
            {retryTime !== null && (retryLine || state === "offline") && (
              <button
                type="button"
                className="card-cancel"
                onClick={stopTrying}
              >
                {t("stopTrying")}
              </button>
            )}
            {cancelable && (
              <button
                type="button"
                className="card-cancel"
                onClick={() => void run({ type: "disconnect", id: profile.id })}
                aria-label={t("cancel")}
              >
                <Icon name="loader" />
                {t("cancel")}
              </button>
            )}
          </span>
        )}
      </div>
      {hint && !(dismissible && dismissed) && (
        <Notice
          tone={danger ? "error" : "warn"}
          t={t}
          onDismiss={
            dismissible && dismiss
              ? (event) => {
                  const card = event.currentTarget.closest(".vpn-card");
                  flushSync(dismiss);
                  card?.querySelector<HTMLButtonElement>(".switch")?.focus();
                }
              : undefined
          }
        >
          {state === "cleanup_unconfirmed" && (
            <strong>{t("state.cleanup_unconfirmed")}</strong>
          )}
          {approvalNotReceived && <strong>{t("approvalTerminalTitle")}</strong>}
          <p>
            {t(hint, hintValues)}
            {noticeRetry && !retryHeld && (
              <> {t("retryNotice", { time: retryTime })}</>
            )}
            {specificCode === "policy_reapproval_required" && (
              <>
                <br />
                <code>
                  {t(
                    profile.kind === "ipsec"
                      ? "reaprovalCommandIpsec"
                      : "reaprovalCommand",
                  )}
                </code>
              </>
            )}
          </p>
          {cleaning && (
            <p id={cleanupId} role="status">
              {t("cleanupHint")}
            </p>
          )}
          <div className="actions">
            {state === "cleanup_unconfirmed" ? (
              <VerifyCleanup
                id={profile.id}
                t={t}
                run={run}
                cleaning={cleaning}
                cleanupVerifying={vpn.cleanupVerifying}
              />
            ) : state === "missing_program" ? (
              <button
                type="button"
                {...pending}
                onClick={() => {
                  if (!cleaning) void run({ type: "probe", id: profile.id });
                }}
              >
                {t("refresh")}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className="primary"
                  disabled={noticeRetry ? undefined : enrollmentBlocked}
                  aria-disabled={
                    cleaning || (noticeRetry && enrollmentBlocked) || undefined
                  }
                  aria-describedby={cleaning ? cleanupId : undefined}
                  onClick={() => {
                    if (!cleaning && !enrollmentBlocked)
                      void run({ type: "reconnect", id: profile.id });
                  }}
                >
                  {t(
                    noticeRetry
                      ? "tryNow"
                      : state === "credentials_rejected" ||
                          state === "gateway_timeout" ||
                          approvalNotReceived
                        ? "tryAgain"
                        : "reconnect",
                  )}
                </button>
                {noticeRetry ? (
                  <button type="button" onClick={stopTrying}>
                    {t("stopTrying")}
                  </button>
                ) : state === "unresponsive" ? (
                  <button
                    type="button"
                    onClick={() =>
                      void run({ type: "disconnect", id: profile.id })
                    }
                  >
                    {t("disconnect")}
                  </button>
                ) : state === "credentials_rejected" && !isOvpn ? (
                  <button
                    type="button"
                    disabled={enrollmentBlocked}
                    onClick={secrets}
                  >
                    {t("changePassword")}
                  </button>
                ) : (
                  <button
                    type="button"
                    data-focus-key={`log:${profile.id}`}
                    onClick={() => navigate({ page: "log", id: profile.id })}
                  >
                    {t("viewLog")}
                  </button>
                )}
              </>
            )}
          </div>
        </Notice>
      )}
    </article>
  );
}

// The connected component: the card now follows the snapshot alone, so this
// stays a plain render of the pure body above (no timers, no local state).
export function VpnCard(props: VpnCardProps) {
  return VpnCardBody(props);
}
