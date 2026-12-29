import { expect, test } from "bun:test";
import { sameErrorIdentity } from "./commandFlow";
import { translate } from "./i18n";
import type { Snapshot } from "./model";
import { profileOriginRoute, type Route } from "./navigation";

// The hook module imports the bridge, which registers its reply channel on
// `window` at import time; the bridge itself is not exercised here. The stub
// exists only for that import and is removed again so it cannot leak into
// other test files sharing the process.
const scope = globalThis as unknown as { window?: unknown };
const previousWindow = scope.window;
scope.window = {};
const {
  reconcileRoute,
  reconcileComponentError,
  clearMatchingPageErrors,
  appendPageError,
  updateErrorFrom,
  componentBlocked,
  actionErrorKeys,
} = await import("./useAppState");
if (previousWindow === undefined) delete scope.window;
else scope.window = previousWindow;

test("só confirmação instalada real reconcilia erro de componente", () => {
  for (const error of ["componentExpired", "componentUnconfirmed"] as const) {
    expect(reconcileComponentError(error, snapshot())).toBeUndefined();
    expect(
      reconcileComponentError(error, snapshot({ helper: "outdated" })),
    ).toBe(error);
    expect(
      reconcileComponentError(error, snapshot({ helper: "missing" })),
    ).toBe(error);
    expect(reconcileComponentError(error, snapshot({ demo: true }))).toBe(
      error,
    );
    expect(
      reconcileComponentError(
        error,
        snapshot({ componentOperation: "settling" }),
      ),
    ).toBeUndefined();
  }
  expect(reconcileComponentError("profileBusy", snapshot())).toBe(
    "profileBusy",
  );
  expect(reconcileComponentError(undefined, snapshot())).toBeUndefined();
});

test("origem de perfil resolve Home, Preferências e fallback do host", () => {
  expect(profileOriginRoute("home")).toEqual({ page: "panel" });
  expect(profileOriginRoute("preferences")).toEqual({ page: "preferences" });
  expect(profileOriginRoute()).toEqual({ page: "panel" });
});

const snapshot = (overrides: Partial<Snapshot> = {}): Snapshot => ({
  version: "0.1.0",
  componentVersion: "1.0.0",
  demo: false,
  helper: "installed",
  preferences: { interval: 10, notify: true, reconnect: false, startup: false },
  vpns: [],
  ...overrides,
});

// Regression guard (no mutation campaign was run): the first-use screen kept
// offering Install because a later authoritative installation never
// reconciled the route it had derived from an earlier snapshot.
test("onboarding deixa de existir após confirmação tardia de instalado", () => {
  expect(reconcileRoute({ page: "onboarding" }, snapshot())).toEqual({
    page: "panel",
  });
});

// Regression guard (no mutation campaign was run): the snapshot must not
// navigate every route, which would discard explicit destinations and profile
// drafts.
test("rotas explícitas preservam a intenção do usuário", () => {
  const routes: Route[] = [
    { page: "preferences" },
    { page: "profile", kind: "ipsec" },
    { page: "profile", id: "p1" },
    { page: "log", id: "p1" },
    { page: "about" },
    { page: "new" },
    { page: "panel" },
  ];
  for (const route of routes)
    expect(reconcileRoute(route, snapshot())).toBe(route);
});

// Regression guard (no mutation campaign was run): demo snapshots are retained
// and marked and must never move the user, and a missing/outdated helper keeps
// onboarding offering its own action.
test("demo e helper ausente/desatualizado não redirecionam", () => {
  const onboarding: Route = { page: "onboarding" };
  expect(reconcileRoute(onboarding, snapshot({ demo: true }))).toBe(onboarding);
  expect(reconcileRoute(onboarding, snapshot({ helper: "missing" }))).toBe(
    onboarding,
  );
  expect(reconcileRoute(onboarding, snapshot({ helper: "outdated" }))).toBe(
    onboarding,
  );
});

test("sessão anterior não é ausência nem permite operação de componente", () => {
  const finishing = snapshot({ helper: "previous_session_finishing" });
  expect(reconcileRoute({ page: "onboarding" }, finishing)).toEqual({
    page: "panel",
  });
  expect(reconcileRoute({ page: "preferences" }, finishing)).toEqual({
    page: "preferences",
  });
  expect(componentBlocked(finishing)).toBe(true);
  expect(componentBlocked(snapshot({ helper: "missing" }))).toBe(false);
});

// A refused keychain read carries its own `secret_denied` code so the panel can
// ask for access instead of blaming the backend. The code must map to a real
// catalog key in both languages; an unknown code would fall back to `error`.
test("secret_denied mapeia para secretDenied nos dois idiomas", () => {
  expect(actionErrorKeys.secret_denied).toBe("secretDenied");
  for (const locale of ["pt-BR", "en-US"] as const) {
    const text = translate(locale, actionErrorKeys.secret_denied);
    expect(text.length).toBeGreaterThan(0);
    expect(text).not.toBe("secretDenied");
  }
});

test("a refused value says what may be wrong with it, in both languages", () => {
  expect(actionErrorKeys.invalid_secret).toBe("invalidSecret");
  expect(translate("pt-BR", "invalidSecret")).toBe(
    "Esse valor é longo demais ou tem um caractere que não é aceito. Confira se foi copiado inteiro.",
  );
  expect(translate("en-US", "invalidSecret")).toBe(
    "This value is too long or has a character that is not accepted. Check that it was copied whole.",
  );
});

// The host refuses a profile it will not name — the id, the username, the
// internal domains and the certificate (src/model.rs:82-107, 119-132,
// 140-151) — with the single code `invalid_profile`. Without its own entry the
// panel would blame the generic action failure for a field the person can fix.
test("invalid_profile mapeia para o aviso próprio, não para o genérico", () => {
  expect(actionErrorKeys.invalid_profile).toBe("invalidProfile");
  for (const locale of ["pt-BR", "en-US"] as const) {
    const text = translate(locale, actionErrorKeys.invalid_profile);
    expect(text.length).toBeGreaterThan(0);
    expect(text).not.toBe(translate(locale, "error"));
    expect(text).not.toBe("invalid_profile");
  }
});

test("VPT-183: identities match on type and VPN, not on text", () => {
  expect(
    sameErrorIdentity(
      { type: "toggle", id: "one" },
      { type: "toggle", id: "one" },
    ),
  ).toBe(true);
  expect(
    sameErrorIdentity(
      { type: "toggle", id: "one" },
      { type: "toggle", id: "two" },
    ),
  ).toBe(false);
  expect(
    sameErrorIdentity(
      { type: "toggle", id: "one" },
      { type: "connect", id: "one" },
    ),
  ).toBe(false);
  expect(
    sameErrorIdentity({ type: "set_preferences" }, { type: "set_preferences" }),
  ).toBe(true);
  expect(
    sameErrorIdentity({ type: "toggle", id: "one" }, { type: "toggle" }),
  ).toBe(false);
  expect(sameErrorIdentity(undefined, { type: "toggle" })).toBe(false);
});

test("VPT-183: clearing retires only the matching command for the same VPN", () => {
  const errors = [
    { seq: 1, key: "error" as const, identity: { type: "toggle", id: "one" } },
    { seq: 2, key: "error" as const, identity: { type: "toggle", id: "two" } },
    { seq: 3, key: "error" as const, identity: { type: "connect", id: "one" } },
  ];
  expect(
    clearMatchingPageErrors(errors, { type: "toggle", id: "one" }).map(
      (e) => e.seq,
    ),
  ).toEqual([2, 3]);
  expect(
    clearMatchingPageErrors(errors, { type: "toggle", id: "two" }).map(
      (e) => e.seq,
    ),
  ).toEqual([1, 3]);
  expect(
    clearMatchingPageErrors(errors, { type: "disconnect", id: "one" }),
  ).toEqual(errors);
});

test("VPT-183 correction: the update dialog sees only its own commands", () => {
  const errors = [
    { seq: 1, key: "error" as const, identity: { type: "connect", id: "one" } },
    {
      seq: 2,
      key: "profileBusy" as const,
      identity: { type: "cancel_update" },
    },
    { seq: 3, key: "error" as const, identity: { type: "toggle", id: "two" } },
  ];
  expect(updateErrorFrom(errors)).toBe("profileBusy");
  expect(updateErrorFrom([errors[0], errors[2]])).toBeUndefined();
  expect(updateErrorFrom([])).toBeUndefined();
  expect(
    updateErrorFrom([
      { seq: 1, key: "error" as const, identity: { type: "install_update" } },
      {
        seq: 2,
        key: "profileBusy" as const,
        identity: { type: "open_release" },
      },
    ]),
  ).toBe("profileBusy");
});

test("VPT-183 correction: appending replaces a read error and stacks others", () => {
  const read = appendPageError(
    [],
    "backendUnavailable",
    { type: "get_snapshot" },
    1,
  );
  expect(read.map((e) => [e.seq, e.key])).toEqual([[1, "backendUnavailable"]]);
  const replaced = appendPageError(read, "error", { type: "get_snapshot" }, 2);
  expect(replaced.map((e) => [e.seq, e.key])).toEqual([[2, "error"]]);
  const stacked = appendPageError(
    replaced,
    "profileBusy",
    { type: "connect", id: "one" },
    3,
  );
  expect(stacked.map((e) => e.seq)).toEqual([2, 3]);
});
