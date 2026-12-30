import { active, type Snapshot } from "../model";
import type { Navigate, Run } from "../navigation";
import type { T } from "./common";
import { Menu, MenuItem, MenuSeparator } from "./Menu";

export function Footer({
  snapshot,
  navigate,
  navigationBlocked = false,
  run,
  quit,
  t,
}: {
  snapshot: Snapshot;
  navigate: Navigate;
  navigationBlocked?: boolean;
  run: Run;
  quit: () => void;
  t: T;
}) {
  const anyActive = snapshot.vpns.some((vpn) => active(vpn.state));
  const anyWaiting = snapshot.vpns.some((vpn) => vpn.retryAt !== undefined);
  return (
    <footer className="footer">
      <small>{t("version", { version: snapshot.version })}</small>
      <Menu label={t("options")}>
        <MenuItem
          icon="power"
          disabled={!anyActive && !anyWaiting}
          onSelect={() => void run({ type: "disconnect_all" })}
        >
          {t("disconnectAll")}
        </MenuItem>
        <MenuItem
          icon="refresh"
          disabled={!anyActive}
          onSelect={() => {
            for (const vpn of snapshot.vpns.filter((vpn) => active(vpn.state)))
              void run({ type: "probe", id: vpn.profile.id });
          }}
        >
          {t("testNow")}
        </MenuItem>
        <MenuItem
          icon="log"
          disabled={navigationBlocked}
          onSelect={() => navigate({ page: "log" })}
        >
          {t("viewLog")}
        </MenuItem>
        <MenuSeparator />
        <MenuItem
          icon="settings"
          disabled={navigationBlocked}
          onSelect={() => navigate({ page: "preferences" })}
        >
          {t("preferences")}
        </MenuItem>
        <MenuItem
          icon="info"
          disabled={navigationBlocked}
          onSelect={() => navigate({ page: "about" })}
        >
          {t("about")}
        </MenuItem>
        <MenuSeparator />
        <MenuItem
          icon="quit"
          disabled={navigationBlocked}
          onSelect={() => void quit()}
        >
          {t("quit")}
        </MenuItem>
      </Menu>
    </footer>
  );
}
