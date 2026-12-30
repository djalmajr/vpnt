import { InstallButton } from "../components/ComponentDialog";
import {
  Group,
  Header,
  Help,
  Icon,
  Notice,
  Row,
  Select,
  type T,
  Toggle,
} from "../components/common";
import { UpdateGroup } from "../components/Updates";
import type { NativePreferences, Snapshot, UpdateMode } from "../model";
import type { Navigate, Run } from "../navigation";
import type { Settings } from "../settings";

export function Preferences({
  snapshot,
  settings,
  nativePreferencesBusy,
  update,
  updateModeBusy,
  setUpdateMode,
  run,
  navigate,
  removeComponent,
  install,
  installPending,
  installBusy,
  installBlocked,
  updating,
  installFailed,
  t,
}: {
  snapshot: Snapshot;
  settings: Settings & { preferencesPending: boolean };
  nativePreferencesBusy: boolean;
  update: (settings: Settings) => void;
  updateModeBusy: boolean;
  setUpdateMode: (mode: UpdateMode) => void;
  run: Run;
  navigate: Navigate;
  removeComponent: () => void;
  install: () => void;
  installPending: boolean;
  installBusy: boolean;
  installBlocked: boolean;
  updating: boolean;
  installFailed: boolean;
  t: T;
}) {
  // One save at a time: a newer command would drop the answer of the first, and
  // with it the message of a refusal.
  const saving =
    settings.preferencesPending || nativePreferencesBusy || updateModeBusy;
  const enrollment = snapshot.demo ? undefined : snapshot.enrollment;
  const installed =
    snapshot.helper === "installed" && !installPending && !enrollment;
  const finishing = snapshot.helper === "previous_session_finishing";
  const set = <K extends keyof Settings>(key: K, value: Settings[K]) =>
    update({ ...settings, [key]: value });
  return (
    <>
      <Header
        title={t("preferences")}
        back={() => navigate({ page: "panel" })}
        t={t}
      />
      <h2 className="section-title">{t("general")}</h2>
      <Group>
        <Row label={t("startAtLogin")}>
          <Toggle
            label={t("startAtLogin")}
            checked={settings.startup}
            busy={saving}
            onChange={(value) => set("startup", value)}
          />
        </Row>
        <Row label={t("language")}>
          <Select
            aria-label={t("language")}
            value={settings.locale}
            onChange={(event) =>
              set("locale", event.target.value as Settings["locale"])
            }
          >
            <option value="system">{t("system")}</option>
            <option value="pt-BR">Português (Brasil)</option>
            <option value="en-US">English (US)</option>
          </Select>
        </Row>
        <Row label={t("theme")}>
          <Select
            aria-label={t("theme")}
            value={settings.theme}
            onChange={(event) =>
              set("theme", event.target.value as Settings["theme"])
            }
          >
            <option value="system">{t("system")}</option>
            <option value="light">{t("light")}</option>
            <option value="dark">{t("dark")}</option>
          </Select>
        </Row>
      </Group>
      {snapshot.update && (
        <UpdateGroup
          update={snapshot.update}
          version={snapshot.version}
          busy={saving}
          setMode={setUpdateMode}
          run={run}
          t={t}
        />
      )}
      <h2 className="section-title">{t("tunnelTest")}</h2>
      <Group>
        <Row label={t("testEvery")} help={t("testEveryHelp")}>
          <Select
            aria-label={t("testEvery")}
            value={settings.interval}
            busy={saving}
            onChange={(event) =>
              set(
                "interval",
                Number(event.target.value) as NativePreferences["interval"],
              )
            }
          >
            {[10, 30, 60].map((count) => (
              <option key={count} value={count}>
                {t("seconds", { count })}
              </option>
            ))}
          </Select>
        </Row>
        <Row label={t("notifyStale")} help={t("notifyStaleHelp")}>
          <Toggle
            label={t("notifyStale")}
            checked={settings.notify}
            busy={saving}
            onChange={(value) => set("notify", value)}
          />
        </Row>
        <Row
          label={t("autoReconnect")}
          hint={t("afterThree")}
          help={t("autoReconnectHelp")}
        >
          <Toggle
            label={t("autoReconnect")}
            checked={settings.reconnect}
            busy={saving}
            onChange={(value) => set("reconnect", value)}
          />
        </Row>
      </Group>
      <h2 className="section-title">{t("vpns")}</h2>
      <Group>
        {snapshot.vpns.map((vpn) => (
          <button
            type="button"
            className="profile-row"
            data-focus-key={`profile:${vpn.profile.id}`}
            disabled={!!enrollment}
            key={vpn.profile.id}
            onClick={() =>
              navigate({
                page: "profile",
                id: vpn.profile.id,
                origin: "preferences",
              })
            }
          >
            <span>
              {vpn.profile.name}
              <small>{t(vpn.profile.kind)}</small>
            </span>
            <Icon name="chevron" />
          </button>
        ))}
        <button
          type="button"
          className="link add-profile"
          data-focus-key="preferences-add-vpn"
          disabled={!!enrollment}
          onClick={() => navigate({ page: "new", origin: "preferences" })}
        >
          <Icon name="plus" />
          {t("addVpn")}
        </button>
      </Group>
      <h2 className="section-title">{t("administrator")}</h2>
      {enrollment ? (
        <Notice>
          <p>{t("enrollBanner")}</p>
          <InstallButton
            className="primary"
            install={install}
            pending={installPending || enrollment === "pending"}
            disabled={installBusy || installBlocked}
            updating={false}
            enrolling
            failed={installFailed}
            t={t}
          />
        </Notice>
      ) : (
        <Group>
          <div className="setting-row component-row">
            <span className="setting-label component-title">
              {t(
                finishing
                  ? "administrator"
                  : installed
                    ? "helperInstalled"
                    : updating
                      ? "helperOutdated"
                      : "helperMissing",
              )}
              <Help text={t("componentHelp")} />
            </span>
            {/* The demo has no component and no admin path: keep the status
                text and the installed version, but never offer Install/Remove
                (or Enroll above, already gated) — the removal confirmation
                dialog only opens through the Remove action, so it stays
                unreachable too. */}
            {finishing ? null : installed ? (
              <>
                <small className="component-version">
                  {snapshot.componentVersion}
                </small>
                {snapshot.demo ? null : (
                  <button
                    type="button"
                    className="icon-button component-remove"
                    aria-label={t("remove")}
                    title={t("remove")}
                    disabled={!!snapshot.componentOperation}
                    onClick={removeComponent}
                  >
                    <Icon name="trash" />
                  </button>
                )}
              </>
            ) : snapshot.demo ? null : (
              <InstallButton
                className="primary component-install"
                install={install}
                pending={installPending}
                disabled={installBusy || installBlocked}
                updating={updating}
                failed={installFailed}
                t={t}
              />
            )}
            <small className="component-hint">
              {t(
                finishing
                  ? "helperPreviousSession"
                  : installBlocked && !installed
                    ? updating
                      ? "componentUpdateBlocked"
                      : "componentInstallBlocked"
                    : installed
                      ? "installedHint"
                      : "helperHint",
              )}
            </small>
          </div>
        </Group>
      )}
    </>
  );
}
