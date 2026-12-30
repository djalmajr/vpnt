import { useId, useRef, useState } from "react";
import { Group, Header, Icon, Row, type T } from "../components/common";
import { useDraft } from "../draft";
import type { OvpnRouteDiagnostic, Snapshot } from "../model";
import type { Navigate, Run } from "../navigation";

/** One explicit route check the user asked for. `seq` retires the answer of a
 * superseded or failed submit even when its promise settles late. */
type RouteRequest = { seq: number; id: string; destination: string };

function routeCoverageText(
  coverage: OvpnRouteDiagnostic["coverage"],
  t: T,
): string {
  switch (coverage) {
    case "not_observed":
      return t("ovpnRouteCoverageNotObserved");
    case "covered":
      return t("ovpnRouteCoverageCovered");
    case "not_covered":
      return t("ovpnRouteCoverageNotCovered");
    default:
      return t("ovpnRouteUnknown");
  }
}

function routeConfigurationText(
  configuration: OvpnRouteDiagnostic["configuration"],
  t: T,
): string {
  switch (configuration) {
    case "not_attempted":
      return t("ovpnRouteConfigurationNotAttempted");
    case "parser_rejected":
      return t("ovpnRouteConfigurationParserRejected");
    case "local_rejected":
      return t("ovpnRouteConfigurationLocalRejected");
    case "helper_rejected":
      return t("ovpnRouteConfigurationHelperRejected");
    case "applied":
      return t("ovpnRouteConfigurationApplied");
    case "withdrawn":
      return t("ovpnRouteConfigurationWithdrawn");
    default:
      return t("ovpnRouteUnknown");
  }
}

export function Log({
  snapshot,
  id,
  navigate,
  run,
  t,
  locale,
}: {
  snapshot: Snapshot;
  id?: string;
  navigate: Navigate;
  run: Run;
  t: T;
  locale: string;
}) {
  const [selected, setSelected] = useState(id ?? snapshot.vpns[0]?.profile.id);
  const [copied, setCopied] = useState(false);
  const [destination, setDestination] = useState("");
  const [request, setRequest] = useState<RouteRequest | null>(null);
  // A typed destination is unsaved work until it is sent; the one already
  // checked stays in the field and must not hold the app.
  const typed = destination.trim();
  useDraft(typed !== "" && typed !== request?.destination);
  const [inFlight, setInFlight] = useState(false);
  const requestSeq = useRef(0);
  const panelId = useId();
  const vpn =
    snapshot.vpns.find((vpn) => vpn.profile.id === selected) ??
    snapshot.vpns[0];
  const selectedId = vpn?.profile.id;
  const tabId = (id: string) => `${panelId}-${id}`;
  const lines =
    vpn?.log.map((line) => {
      // A test entry shows only its time and the test text, never the state.
      if (line.test) {
        return `${new Date(line.timestamp * 1000).toLocaleTimeString(locale)} ${t(line.test === "passed" ? "logTestPassed" : "logTestNoResponse")}`;
      }
      const failureHint =
        line.failure?.code === "token_module_missing"
          ? "tokenModuleMissing"
          : line.failure?.code === "token_module_refused"
            ? "tokenModuleRefused"
            : line.failure?.code === "vpn_path_conflict"
              ? "vpnPathConflictHint"
              : line.failure?.code === "fortinet_login_interrupted"
                ? "fortinetLoginInterrupted"
                : null;
      return `${new Date(line.timestamp * 1000).toLocaleTimeString(locale)} ${t(`state.${line.state}`)}${line.failure ? ` · ${t(`step.${line.failure.step}`)}` : ""}${failureHint ? ` · ${t(failureHint)}` : ""}`;
    }) ?? [];
  // The diagnostics belong to the OpenVPN profile being viewed, and only the
  // broker's snapshot capability decides: never the interface name, the
  // profile or the browser.
  const routeDiagnostics =
    vpn?.profile.kind === "ovpn" &&
    snapshot.ovpnRouteDiagnosticsAvailable === true &&
    snapshot.demo === false;
  const diagnostic = snapshot.ovpnRouteDiagnostic;
  // Only the answer of the request being made is shown: it must answer to the
  // selected profile and to the destination asked for, and the current text
  // must still be that destination. A tab switch, a new request, a text
  // change or a failure retires any older evidence for good.
  const current =
    !inFlight &&
    request !== null &&
    diagnostic !== undefined &&
    diagnostic.profileId === request.id &&
    diagnostic.profileId === selectedId &&
    diagnostic.destination === request.destination &&
    destination.trim() === request.destination
      ? diagnostic
      : null;
  const readyDiagnostic =
    current !== null && current.status === "ready" ? current : null;
  const pendingDiagnostic = current !== null && current.status === "pending";
  const unavailable = current !== null && current.status === "unavailable";
  const waiting = inFlight || pendingDiagnostic;
  const submitRouteCheck = () => {
    // An empty field sends nothing; the broker validates IPv4 unicast.
    const trimmed = destination.trim();
    if (!selectedId || !trimmed || waiting) return;
    const seq = ++requestSeq.current;
    setRequest({ seq, id: selectedId, destination: trimmed });
    setInFlight(true);
    const settle = (failed: boolean) => {
      setInFlight(false);
      if (failed)
        setRequest((current) => (current?.seq === seq ? null : current));
    };
    void run({
      type: "inspect_ovpn_route",
      id: selectedId,
      destination: trimmed,
    }).then(
      (ok) => settle(!ok),
      () => settle(true),
    );
  };
  return (
    <>
      <Header
        title={t("log")}
        back={() => navigate({ page: "panel" })}
        action={
          <button
            type="button"
            className="icon-button"
            aria-label={t("refresh")}
            onClick={() => void run({ type: "get_snapshot" })}
          >
            <Icon name="refresh" />
          </button>
        }
        t={t}
      />
      <div className="log-heading">
        {vpn ? (
          <div className="tabs" role="tablist" aria-label={t("vpns")}>
            {snapshot.vpns.map((vpn) => (
              <button
                type="button"
                key={vpn.profile.id}
                role="tab"
                id={tabId(vpn.profile.id)}
                aria-controls={panelId}
                aria-selected={vpn.profile.id === selectedId}
                tabIndex={vpn.profile.id === selectedId ? 0 : -1}
                title={vpn.profile.name}
                onKeyDown={(event) => {
                  const tabs = Array.from(
                    event.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>(
                      "[role=tab]",
                    ) ?? [],
                  );
                  const index = tabs.indexOf(event.currentTarget);
                  const next =
                    event.key === "ArrowRight"
                      ? (index + 1) % tabs.length
                      : event.key === "ArrowLeft"
                        ? (index - 1 + tabs.length) % tabs.length
                        : event.key === "Home"
                          ? 0
                          : event.key === "End"
                            ? tabs.length - 1
                            : -1;
                  if (next < 0) return;
                  event.preventDefault();
                  tabs[next]?.focus();
                  tabs[next]?.click();
                }}
                onClick={() => {
                  setSelected(vpn.profile.id);
                  setCopied(false);
                  // A tab switch retires the previous profile's evidence.
                  setRequest(null);
                }}
              >
                {vpn.profile.name}
              </button>
            ))}
          </div>
        ) : null}
        {!!lines.length && (
          <button
            type="button"
            className="icon-button"
            aria-label={t(copied ? "copied" : "copy")}
            title={t(copied ? "copied" : "copy")}
            onClick={() => {
              void navigator.clipboard
                .writeText(lines.join("\n"))
                .then(() => setCopied(true))
                .catch(() => setCopied(false));
            }}
          >
            <Icon name={copied ? "check" : "copy"} />
          </button>
        )}
      </div>
      <div
        id={panelId}
        role="tabpanel"
        aria-labelledby={vpn ? tabId(vpn.profile.id) : undefined}
        aria-label={vpn ? undefined : t("log")}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: Static log panels need keyboard focus for scrolling (ARIA APG tabs pattern).
        tabIndex={0}
      >
        {lines.length ? (
          <pre className="log-lines">{lines.join("\n")}</pre>
        ) : (
          <div className="empty">
            <Icon name="shield" large />
            <strong>{t("noLog")}</strong>
            <p>{t("noLogHint")}</p>
          </div>
        )}
        {routeDiagnostics && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              submitRouteCheck();
            }}
          >
            <Group>
              <h2 className="section-title">{t("ovpnRouteDiagnostics")}</h2>
              <label className="field">
                <span>{t("ovpnRouteDestination")}</span>
                <input
                  type="text"
                  value={destination}
                  placeholder="192.0.2.1"
                  onChange={(event) => {
                    const next = event.target.value;
                    setDestination(next);
                    // A text change retires the current evidence for good:
                    // only a fresh submit may present an answer again.
                    if (request !== null && next.trim() !== request.destination)
                      setRequest(null);
                  }}
                />
              </label>
              <button
                type="submit"
                disabled={waiting}
                aria-busy={waiting || undefined}
              >
                {t("ovpnRouteInspect")}
              </button>
              {waiting && (
                <p className="hint" role="status">
                  {t("loading")}
                </p>
              )}
              {unavailable && (
                <p className="hint" role="status">
                  {t("ovpnRouteUnavailable")}
                </p>
              )}
              {readyDiagnostic && (
                <>
                  <Row
                    label={t("ovpnRouteInterface")}
                    hint={
                      readyDiagnostic.interface || t("ovpnRouteUnavailable")
                    }
                  />
                  <Row
                    label={t("ovpnRouteCoverage")}
                    hint={routeCoverageText(readyDiagnostic.coverage, t)}
                  />
                  <Row
                    label={t("ovpnRouteConfiguration")}
                    hint={routeConfigurationText(
                      readyDiagnostic.configuration,
                      t,
                    )}
                  />
                </>
              )}
            </Group>
          </form>
        )}
      </div>
      {!!lines.length && (
        <div className="spread">
          <small>{t("lastLines")}</small>
        </div>
      )}
    </>
  );
}
