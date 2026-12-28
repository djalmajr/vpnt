// VPT-125 (C2): Tear property tests for the pure snapshot reconcilers of
// useAppState (reconcileRoute, reconcileComponentError). They check the
// documented contract for every generated input: explicit routes are never
// taken over by a snapshot, onboarding is promoted only by a real
// (non-demo) snapshot that confirms installation, component error banners
// clear only from a clean authoritative snapshot, and both are idempotent.
import { expect } from "bun:test";
import { type Gen, gen, property } from "@anomaly/tear/pbt";
import { propTest } from "@anomaly/tear/pbt/bun";
import type { MessageKey } from "./i18n";
import type { Snapshot, VpnKind } from "./model";
import type { ProfileOrigin, Route } from "./navigation";

// Same window stub as useAppState.test.ts: the hook module imports the
// bridge, which registers its reply channel on `window` at import time. The
// stub exists only for that import and is removed again so it cannot leak
// into other test files sharing the process.
const scope = globalThis as unknown as { window?: unknown };
const previousWindow = scope.window;
scope.window = {};
const { reconcileRoute, reconcileComponentError } = await import(
  "./useAppState"
);
if (previousWindow === undefined) delete scope.window;
else scope.window = previousWindow;

// Every route variant of navigation.ts, optional fields included (F3): a
// reconciliation that drops `origin`, `kind` or `id` from an explicit route
// fails `expect(next).toEqual(previous)` instead of passing unnoticed.
const originGen = gen.option(
  gen.constantFrom<ProfileOrigin>("home", "preferences"),
  {
    nil: undefined,
  },
);
const kindGen = gen.option(gen.constantFrom<VpnKind>("ipsec", "ssl", "ovpn"), {
  nil: undefined,
});
const idGen = gen.option(gen.constantFrom("p1", "p2"), { nil: undefined });
const routeGen: Gen<Route> = gen.oneOf<Route>([
  gen.constantFrom<Route>(
    { page: "panel" },
    { page: "preferences" },
    { page: "about" },
    { page: "onboarding" },
  ),
  gen.record({ page: gen.constant("new"), origin: originGen }),
  gen.record({
    page: gen.constant("profile"),
    id: idGen,
    kind: kindGen,
    origin: originGen,
  }),
  gen.record({ page: gen.constant("log"), id: idGen }),
]);
const demoGen = gen.bool();
const helperGen = gen.constantFrom(
  "installed",
  "missing",
  "outdated",
  "previous_session_finishing",
);
const enrollmentGen = gen.option(gen.constantFrom("required", "pending"), {
  nil: undefined,
});
const snapshotOf = (
  demo: boolean,
  helper: Snapshot["helper"],
  enrollment: Snapshot["enrollment"],
): Snapshot => ({
  version: "v1",
  componentVersion: "1.0.0",
  demo,
  helper,
  ...(enrollment === undefined ? {} : { enrollment }),
  preferences: { interval: 10, notify: true, reconnect: false, startup: false },
  vpns: [],
});
const ERROR_KEYS: MessageKey[] = [
  "componentExpired",
  "componentUnconfirmed",
  "enrollFailed",
  "invalidName",
  "backendUnavailable",
  "error",
];
const errorGen = gen.option(gen.constantFrom(...ERROR_KEYS), {
  nil: undefined,
});
const COMPONENT_ERROR_KEYS: MessageKey[] = [
  "componentExpired",
  "componentUnconfirmed",
  "enrollFailed",
];

propTest(
  "reconcileRoute keeps every explicit route and promotes onboarding only from a confirmed install",
  property(
    routeGen,
    demoGen,
    helperGen,
    enrollmentGen,
    (previous, demo, helper, enrollment, cx) => {
      const snapshot = snapshotOf(demo, helper, enrollment);
      const next = reconcileRoute(previous, snapshot);
      const confirmed =
        !snapshot.demo &&
        !snapshot.enrollment &&
        (snapshot.helper === "installed" ||
          snapshot.helper === "previous_session_finishing");
      if (snapshot.demo) cx.collect("demo");
      if (previous.page !== "onboarding") {
        // Every explicit route is the user's intent: a snapshot never
        // takes it over, demo or not.
        expect(next).toEqual(previous);
        cx.collect("explicit-kept");
      } else if (confirmed) {
        expect(next).toEqual({ page: "panel" });
        cx.collect("onboarding-promoted");
      } else {
        // Only a real snapshot that confirms installation (or reports the
        // previous session finishing) leaves onboarding; anything else
        // keeps the automatic first-use screen.
        expect(next).toEqual(previous);
        cx.collect("onboarding-kept");
      }
      // Reconciling twice with the same snapshot changes nothing again.
      expect(reconcileRoute(next, snapshot)).toEqual(next);
    },
  )
    .example([{ page: "onboarding" }, false, "installed", undefined])
    .example([{ page: "panel" }, false, "missing", undefined])
    // Pinned explicit-route variants (F3): every optional navigation field
    // survives a snapshot it must not be taken over by.
    .example([
      { page: "profile", id: "p1", kind: "ovpn", origin: "preferences" },
      false,
      "installed",
      undefined,
    ])
    .example([{ page: "profile", kind: "ipsec" }, true, "installed", undefined])
    .example([{ page: "new", origin: "home" }, false, "missing", undefined])
    .example([
      { page: "log", id: "l1" },
      false,
      "previous_session_finishing",
      undefined,
    ]),
);

propTest(
  "reconcileComponentError clears component errors only from a clean authoritative snapshot",
  property(
    errorGen,
    demoGen,
    helperGen,
    enrollmentGen,
    (error, demo, helper, enrollment, cx) => {
      const snapshot = snapshotOf(demo, helper, enrollment);
      const next = reconcileComponentError(error, snapshot);
      const clean =
        !snapshot.demo &&
        snapshot.helper === "installed" &&
        !snapshot.enrollment;
      const isComponentError = COMPONENT_ERROR_KEYS.includes(
        error as MessageKey,
      );
      if (error === undefined) {
        expect(next).toBeUndefined();
        cx.collect("undefined-error");
      } else if (!isComponentError) {
        // An unrelated banner belongs to its action, not to the snapshot.
        expect(next).toEqual(error);
        cx.collect("other-error");
      } else if (clean) {
        expect(next).toBeUndefined();
        cx.collect("cleared");
      } else {
        expect(next).toEqual(error);
        cx.collect("kept");
      }
      // Reconciling twice with the same snapshot changes nothing again.
      expect(reconcileComponentError(next, snapshot)).toEqual(next);
    },
  )
    .example(["componentExpired", false, "installed", undefined])
    .example(["componentExpired", true, "installed", undefined]),
);
