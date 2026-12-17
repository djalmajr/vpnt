import { describe, expect, test } from "bun:test";
import { catalogs } from "../i18n";
import trayCatalogs from "./tray.json";

// The tray menu catalog is a second native copy of strings the panel already
// shows: this gate keeps the copies from drifting. `quit` is deliberately not
// here — the Linux host reads it from menus.json, like the macOS host.
const STATE_KEYS = [
  "awaiting_approval",
  "cleanup_unconfirmed",
  "connected",
  "connecting",
  "credentials_rejected",
  "disconnecting",
  "dropped",
  "gateway_timeout",
  "helper_missing",
  "missing_program",
  "missing_secret",
  "off",
  "offline",
  "reconnecting",
  "unresponsive",
  "verifying",
] as const;

describe("catálogo do menu da bandeja", () => {
  test("tem exatamente as chaves esperadas nos dois idiomas", () => {
    expect(Object.keys(trayCatalogs).sort()).toEqual(["en-US", "pt-BR"]);
    for (const locale of ["en-US", "pt-BR"] as const) {
      const tray = trayCatalogs[locale];
      expect(Object.keys(tray).sort()).toEqual([
        "disconnectAll",
        "openPanel",
        "preferences",
        "states",
      ]);
      expect(Object.keys(tray.states).sort()).toEqual([...STATE_KEYS]);
      for (const value of [
        tray.openPanel,
        tray.disconnectAll,
        tray.preferences,
        ...Object.values(tray.states),
      ]) {
        expect(value.trim()).not.toBe("");
      }
    }
  });

  test("o estado de espera de aprovação na bandeja é o título do catálogo nativo", () => {
    // The tray catalog has no failure-code dimension: the credentials_rejected
    // with approval_not_received reads through that state's icon (macOS) and
    // this state label, which must not drift from the native approval
    // start title the panel and the notification share.
    for (const locale of ["en-US", "pt-BR"] as const) {
      expect(trayCatalogs[locale].states.awaiting_approval).toBe(
        catalogs[locale].approvalStartTitle,
      );
    }
  });

  test("openPanel nomeia a ação em cada idioma", () => {
    expect(trayCatalogs["en-US"].openPanel).toBe("Open panel");
    expect(trayCatalogs["pt-BR"].openPanel).toBe("Abrir painel");
  });

  test("disconnectAll, preferences e estados batem com o catálogo da interface", () => {
    for (const locale of ["en-US", "pt-BR"] as const) {
      const tray = trayCatalogs[locale];
      const ui = catalogs[locale];
      expect(tray.disconnectAll).toBe(ui.disconnectAll);
      expect(tray.preferences).toBe(ui.preferences);
      for (const key of STATE_KEYS) {
        expect(tray.states[key as keyof typeof tray.states]).toBe(
          ui[`state.${key}`],
        );
      }
    }
  });
});
