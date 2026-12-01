import { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import type { MessageKey } from "../i18n";
import { active, type VpnView } from "../model";
import type { Navigate, Run } from "../navigation";
import { Icon, Notice, type T } from "./common";

// Failure codes the Linux backend reports for a dropped attempt; in dropped
// state they replace the generic reason and keep everything else.
const LINUX_DROPPED_CODES = new Set([
  "policy_reapproval_required",
  "fortinet_local_address_denied",
  "tunnel_lease_present",
  "fortinet_route_conflict",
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
  return (
    <button
      type="button"
      className="primary"
      disabled={cleaning || busy}
      aria-busy={busy || undefined}
      onClick={() => void verify()}
    >
      {busy && <Icon name="loader" />}
      {t("checkAgain")}
    </button>
  );
}

// Most OpenVPN signatures come back right away, so the approval guidance only
// arrives once the card has stayed in awaiting_approval continuously for this
// long. The clock follows the profile's wait only: republications, the profile
// name and the translator never rearm it; entering the wait arms it, leaving
// the state or unmounting the card clears it, and a new entry starts fresh.
const APPROVAL_HOLD_MS = 2000;

export type VpnCardProps = {
  vpn: VpnView;
  t: T;
  run: Run;
  navigate: Navigate;
  secrets: () => void;
  dismissed?: boolean;
  dismiss?: () => void;
  // Name of the one other IPsec/SSL profile connected in this snapshot;
  // renders only when a single candidate proves the identity of the other VPN.
  otherConnectedName?: string;
};

/**
 * Hook-free render of one card, so the manual-intent suite can execute it as
 * a pure function. `approvalVisible` says whether this card's approval wait
 * has already passed the presentation threshold; while it has not, the status
 * line and the switch name keep the neutral `state.connecting` label.
 */
export function VpnCardBody({
  vpn,
  t,
  run,
  navigate,
  secrets,
  dismissed = false,
  dismiss,
  otherConnectedName,
  approvalVisible,
}: VpnCardProps & { approvalVisible: boolean }) {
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
  // Before the threshold the whole card reads as plain connecting: the status
  // line and the accessible name of the switch agree on `state.connecting`.
  const shownState =
    state === "awaiting_approval" && !approvalVisible
      ? "connecting"
      : statusState;
  const cleanupId = `cleanup-${profile.id}`;
  // While cleaning, the Notice action stays focusable (aria-disabled, inert
  // click) so the keyboard reaches it and hears why it is unavailable.
  const pending = cleaning
    ? { "aria-disabled": true as const, "aria-describedby": cleanupId }
    : {};
  const busy = [
    "connecting",
    "awaiting_approval",
    "reconnecting",
    "disconnecting",
    "verifying",
  ].includes(state);
  const disabled =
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
  const color = neutralized
    ? "muted"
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
  const linuxCode =
    state === "dropped" &&
    vpn.failure &&
    LINUX_DROPPED_CODES.has(vpn.failure.code)
      ? vpn.failure.code
      : undefined;
  const hint: MessageKey | null =
    linuxCode === "policy_reapproval_required"
      ? "reaprovalHint"
      : linuxCode === "fortinet_local_address_denied"
        ? "addressDeniedHint"
        : linuxCode === "tunnel_lease_present"
          ? otherConnectedName
            ? "leaseConnectedHint"
            : "leaseHint"
          : linuxCode === "fortinet_route_conflict"
            ? "routeConflictHint"
            : state === "cleanup_unconfirmed"
              ? "cleanupUnconfirmedHint"
              : state === "unresponsive"
                ? "staleHint"
                : state === "dropped"
                  ? vpn.failure && vpn.failure.step !== "health"
                    ? "failedAtHint"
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
  const hintValues: Record<string, string | number> =
    linuxCode === "tunnel_lease_present" && otherConnectedName
      ? { name: otherConnectedName }
      : linuxCode
        ? {}
        : vpn.failure
          ? { step: t(`step.${vpn.failure.step}`) }
          : {};
  const toggle = () => {
    if (disabled || cancelable) return;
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
            <button
              type="button"
              onClick={toggle}
              disabled={
                (!!disabled || cancelable) && !(dismissed && dismissible)
              }
              aria-disabled={
                dismissed && dismissible && disabled ? true : undefined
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
              aria-label={t("profileDetails", { name: profile.name })}
              title={t("profileDetails", { name: profile.name })}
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
              <span>{t(`state.${shownState}`)}</span>
            </span>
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
        {state === "awaiting_approval" && approvalVisible && (
          <small>{t("ovpnApprovalHint")}</small>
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
          <p>
            {t(hint, hintValues)}
            {linuxCode === "policy_reapproval_required" && (
              <>
                <br />
                <code>{t("reaprovalCommand")}</code>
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
                  {...pending}
                  onClick={() => {
                    if (!cleaning)
                      void run({ type: "reconnect", id: profile.id });
                  }}
                >
                  {t(
                    state === "credentials_rejected" ||
                      state === "gateway_timeout"
                      ? "tryAgain"
                      : "reconnect",
                  )}
                </button>
                {state === "unresponsive" ? (
                  <button
                    type="button"
                    onClick={() =>
                      void run({ type: "disconnect", id: profile.id })
                    }
                  >
                    {t("disconnect")}
                  </button>
                ) : state === "credentials_rejected" && !isOvpn ? (
                  <button type="button" onClick={secrets}>
                    {t("changePassword")}
                  </button>
                ) : (
                  <button
                    type="button"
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

// The connected component: it owns only the approval-wait timer, keyed to the
// profile and the entry into the wait, and renders the pure body above.
export function VpnCard(props: VpnCardProps) {
  const awaiting = props.vpn.state === "awaiting_approval";
  const profileId = props.vpn.profile.id;
  const [readyProfileId, setReadyProfileId] = useState<string>();
  useEffect(() => {
    setReadyProfileId(undefined);
    if (!awaiting) return;
    const timer = setTimeout(
      () => setReadyProfileId(profileId),
      APPROVAL_HOLD_MS,
    );
    return () => clearTimeout(timer);
  }, [awaiting, profileId]);
  return VpnCardBody({
    ...props,
    approvalVisible: awaiting && readyProfileId === profileId,
  });
}
