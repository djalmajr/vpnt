import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement, type ReactElement } from "react";
import type { Root } from "react-dom/client";
import type { MessageKey } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* VPT-183 on the mounted App: an error must stay until the person reads it
   or retries the same command for the same VPN. The host answers are held
   until the test says, so the two orders of arrival are both exercised. */

let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const previousActEnvironment = scope.IS_REACT_ACT_ENVIRONMENT;
const ownKeys = (): (string | symbol)[] => Reflect.ownKeys(globalThis);
let globalsBefore: Map<string | symbol, PropertyDescriptor | undefined>;
function restoreGlobals() {
  for (const key of ownKeys())
    if (!globalsBefore.has(key)) Reflect.deleteProperty(globalThis, key);
  for (const [key, descriptor] of globalsBefore) {
    const current = Reflect.getOwnPropertyDescriptor(globalThis, key);
    if (descriptor && current !== descriptor)
      Reflect.defineProperty(globalThis, key, descriptor);
  }
}

beforeAll(async () => {
  globalsBefore = new Map(
    ownKeys().map((key) => [
      key,
      Reflect.getOwnPropertyDescriptor(globalThis, key),
    ]),
  );
  GlobalRegistrator.register({ url: "http://localhost/" });
  scope.IS_REACT_ACT_ENVIRONMENT = true;
  originalFetch = globalThis.fetch;
  ({ createRoot } = await import("react-dom/client"));
  ({ App } = await import("./App"));
  ({ useAppState } = await import("./useAppState"));
});

afterEach(async () => {
  try {
    if (root) await act(async () => root?.unmount());
  } finally {
    root = undefined;
    container?.remove();
    container = undefined;
    globalThis.fetch = originalFetch;
    localStorage.clear();
  }
});

afterAll(async () => {
  try {
    if (previousActEnvironment === undefined)
      delete scope.IS_REACT_ACT_ENVIRONMENT;
    else scope.IS_REACT_ACT_ENVIRONMENT = previousActEnvironment;
    await GlobalRegistrator.unregister();
  } finally {
    restoreGlobals();
  }
  const leaked = ownKeys().filter((key) => !globalsBefore.has(key));
  expect(leaked.map(String)).toEqual([]);
});

const vpn = (
  id: string,
  name: string,
  state: VpnView["state"] = "off",
): VpnView => ({
  profile: {
    id,
    name,
    kind: id === "one" ? "ipsec" : "ssl",
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 500,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 8443,
    probeMethod: "tcp",
  },
  state,
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
});

type Waiting = {
  command: Command;
  answer: (code: string | undefined) => void;
};

async function mount(state: VpnView["state"] = "off") {
  let snapshot: Snapshot = {
    version: "0.6.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [vpn("one", "Fixture One", state), vpn("two", "Fixture Two", state)],
    update: {
      mode: "notify",
      status: "current",
      checkedAt: 1_800_000_000,
      notice: false,
    },
  };
  const sent: Command[] = [];
  const waiting: Waiting[] = [];
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    if (command.type === "get_snapshot" || command.type === "resize")
      return new Response(JSON.stringify({ id, snapshot }));
    sent.push(command);
    const code = await new Promise<string | undefined>((resolve) => {
      waiting.push({ command, answer: resolve });
    });
    return new Response(
      JSON.stringify(code ? { id, error: code } : { id, snapshot }),
    );
  }) as typeof fetch;
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: "en-US", theme: "light" }),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
  const answerFirst = async (
    type: string,
    id: string | undefined,
    code: string | undefined,
  ) => {
    const index = waiting.findIndex(
      (entry) =>
        entry.command.type === type &&
        ("id" in entry.command ? entry.command.id : undefined) === id,
    );
    expect(index, `a waiting ${type} for ${id}`).toBeGreaterThanOrEqual(0);
    const [entry] = waiting.splice(index, 1);
    await act(async () => entry.answer(code));
  };
  const publish = async (update: Snapshot["update"]) => {
    snapshot = { ...snapshot, update };
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 600));
    });
  };
  return {
    sent,
    waiting: () => waiting.map((entry) => entry.command.type),
    answerFirst,
    publish,
    setSnapshot: (next: Snapshot) => {
      snapshot = next;
    },
    getSnapshot: () => snapshot,
  };
}

function button(name: string, within: ParentNode = document) {
  const found = [
    ...within.querySelectorAll<HTMLButtonElement>("button"),
  ].filter(
    (item) =>
      (item.getAttribute("aria-label") ?? item.textContent ?? "").trim() ===
      name,
  );
  expect(found, `buttons named ${name}`).toHaveLength(1);
  return found[0];
}

const click = (element: HTMLElement) => act(async () => element.click());

function dialog(): HTMLDialogElement {
  const found = document.querySelector("dialog");
  if (!found) throw new Error("no dialog");
  return found;
}

const alerts = () =>
  [...document.querySelectorAll('[role="alert"]')].map(
    (item) => item.textContent,
  );

/** Each message, and whether it is inside a dialog. */
const messages = () =>
  [...document.querySelectorAll('[role="alert"]')].map((item) => [
    item.textContent,
    !!item.closest("dialog"),
  ]);

const BUSY = "Disconnect this VPN before changing its profile.";
const DENIED =
  "The system denied access to the saved password. Try again and allow access.";
const GENERIC = "Could not complete the action.";

test("case 1, second answers first: the first error still shows", async () => {
  const app = await mount();
  await click(button("Fixture One: Disconnected"));
  await click(button("Fixture Two: Disconnected"));
  await app.answerFirst("connect", "two", undefined);
  expect(alerts()).toEqual([]);
  await app.answerFirst("connect", "one", "profile_busy");
  expect(messages()).toEqual([[BUSY, false]]);
});

test("case 1, first answers first: a later success does not clear it", async () => {
  const app = await mount();
  await click(button("Fixture One: Disconnected"));
  await click(button("Fixture Two: Disconnected"));
  await app.answerFirst("connect", "one", "profile_busy");
  expect(alerts()).toEqual([BUSY]);
  await app.answerFirst("connect", "two", undefined);
  expect(alerts()).toEqual([BUSY]);
});

const closeError = () => {
  const found = document.querySelector<HTMLButtonElement>(".notice-dismiss");
  if (!found) throw new Error("no error to close");
  return click(found);
};

test("decision 6: closing the error on the screen reveals the former one", async () => {
  const app = await mount();
  await click(button("Fixture One: Disconnected"));
  await app.answerFirst("connect", "one", "unavailable");
  await click(button("Fixture Two: Disconnected"));
  await app.answerFirst("connect", "two", "profile_busy");
  expect(alerts()).toEqual([BUSY]);
  await closeError();
  expect(alerts()).toEqual([GENERIC]);
  await closeError();
  expect(alerts()).toEqual([]);
});

let useAppState: typeof import("./useAppState").useAppState;
let hookState: ReturnType<typeof useAppState> | undefined;
function Harness() {
  hookState = useAppState();
  return null;
}

/** The state alone, with a host that never answers. */
async function mountState() {
  globalThis.fetch = (() => new Promise(() => {})) as unknown as typeof fetch;
  hookState = undefined;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(Harness)));
  return () => {
    if (!hookState) throw new Error("not mounted");
    return hookState;
  };
}

test("an error that arrives before the click on close stays", async () => {
  const state = await mountState();
  await act(async () => state().reportPageError("error"));
  const seen = state().pageErrors.at(-1);
  if (!seen) throw new Error("no error");
  await act(async () => {
    state().reportPageError("secretDenied");
    state().dismissError(seen.seq);
  });
  expect(state().pageErrors.map(({ key }) => key)).toEqual(["secretDenied"]);
});

test("trying again inside a dialog retires what the same command left on the page", async () => {
  const state = await mountState();
  const left = (id: string) => ({ type: "remove_profile", id });
  await act(async () => {
    state().reportPageError("error", left("one"));
    state().reportPageError("secretDenied", left("two"));
  });
  await act(async () => {
    void state().runInDialog({ type: "remove_profile", id: "one" });
  });
  expect(state().pageErrors.map(({ key }) => key)).toEqual(["secretDenied"]);
});

test("two errors with the same text are two alerts, and the button keeps the focus", async () => {
  const app = await mount();
  await click(button("Fixture One: Disconnected"));
  await app.answerFirst("connect", "one", "unavailable");
  const first = document.querySelector('[role="alert"]');
  document.querySelector<HTMLButtonElement>(".notice-dismiss")?.focus();
  await click(button("Fixture Two: Disconnected"));
  await app.answerFirst("connect", "two", "unavailable");
  const second = document.querySelector('[role="alert"]');
  expect(alerts()).toEqual([GENERIC]);
  expect(second).not.toBe(first);
  expect(document.activeElement?.className).toContain("notice-dismiss");
  await closeError();
  expect(alerts()).toEqual([GENERIC]);
  expect(document.querySelector('[role="alert"]')).not.toBe(second);
  await closeError();
  expect(alerts()).toEqual([]);
});

test("AC4: an error stays for another VPN and leaves on the same retry", async () => {
  const app = await mount();
  await click(button("Fixture One: Disconnected"));
  await app.answerFirst("connect", "one", "profile_busy");
  await click(button("Fixture Two: Disconnected"));
  expect(alerts()).toEqual([BUSY]);
  await app.answerFirst("connect", "two", undefined);
  expect(alerts()).toEqual([BUSY]);
  await click(button("Fixture One: Disconnected"));
  expect(alerts()).toEqual([]);
  await app.answerFirst("connect", "one", undefined);
  expect(alerts()).toEqual([]);
});

test("case 3: a failed removal shows inside the dialog and can be retried", async () => {
  const app = await mount();
  await click(button("Details for Fixture One"));
  await click(button("Remove VPN"));
  expect(document.querySelector("dialog")?.getAttribute("aria-label")).toBe(
    "Remove Fixture One?",
  );
  await click(button("Remove", dialog()));
  expect(app.waiting()).toEqual(["remove_profile"]);
  await app.answerFirst("remove_profile", "one", "profile_busy");
  expect(messages()).toEqual([[BUSY, true]]);
  expect(document.querySelectorAll("dialog")).toHaveLength(1);
  // Retrying retires the error before its answer.
  await click(button("Remove", dialog()));
  expect(messages()).toEqual([]);
  await app.answerFirst("remove_profile", "one", undefined);
  expect(document.querySelectorAll("dialog")).toHaveLength(0);
  expect(alerts()).toEqual([]);
});

test("a failed removal of the component shows inside its dialog and can be retried", async () => {
  const app = await mount();
  await click(button("Preferences"));
  await click(button("Remove"));
  await click(button("Remove", dialog()));
  await app.answerFirst("remove_helper", undefined, "unavailable");
  expect(messages()).toEqual([[GENERIC, true]]);
  await click(button("Remove", dialog()));
  expect(messages()).toEqual([]);
  await app.answerFirst("remove_helper", undefined, undefined);
  expect(document.querySelectorAll("dialog")).toHaveLength(0);
  expect(alerts()).toEqual([]);
});

/** One dialog alone. It goes away before its answer, as when the VPN of the
 * dialog leaves the list. */
async function lateAnswer(
  dialogOf: (
    run: () => Promise<MessageKey | undefined>,
    report: (...error: unknown[]) => void,
  ) => ReactElement,
) {
  const gate = Promise.withResolvers<MessageKey | undefined>();
  const reported: unknown[][] = [];
  const element = dialogOf(
    () => gate.promise,
    (...error) => reported.push(error),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(element));
  await click(button("remove", dialog()));
  await act(async () => root?.render(null));
  await act(async () => gate.resolve("profileBusy"));
  return reported;
}

test("a removal refused after its dialog went away shows on the page", async () => {
  const { RemoveDialog } = await import("./components/RemoveDialog");
  const reported = await lateAnswer((run, reportPageError) =>
    createElement(RemoveDialog, {
      vpn: vpn("one", "Fixture One"),
      run,
      reportPageError,
      close: () => {},
      removed: () => {},
      t: (key) => key,
    }),
  );
  expect(reported).toEqual([
    ["profileBusy", { type: "remove_profile", id: "one" }],
  ]);
});

test("a component removal refused after its dialog went away shows on the page", async () => {
  const { ComponentDialog } = await import("./components/ComponentDialog");
  const reported = await lateAnswer((run, reportPageError) =>
    createElement(ComponentDialog, {
      leftovers: false,
      run,
      reportPageError,
      close: () => {},
      t: (key) => key,
    }),
  );
  expect(reported).toEqual([["profileBusy"]]);
});

const installUpdate = (phase: "downloading" | "checking" | "ready") => ({
  mode: "notify" as const,
  status: "available" as const,
  latest: "0.6.1",
  notice: false,
  installable: true,
  install: {
    version: "0.6.1",
    phase,
    received: 0,
    size: 0,
    component: false,
  },
});

test("AC1: with the update dialog open, a VPN failure stays off the dialog", async () => {
  const app = await mount();
  await app.publish(installUpdate("downloading"));
  expect(document.querySelector("dialog")).not.toBeNull();
  await click(button("Fixture One: Disconnected"));
  await app.answerFirst("connect", "one", "profile_busy");
  expect(alerts()).toEqual([]);
  await app.publish(installUpdate("checking"));
  expect(alerts()).toEqual([]);
  // When the dialog closes, the page shows it.
  await app.publish({
    mode: "notify",
    status: "available",
    latest: "0.6.1",
    notice: false,
    installable: true,
  });
  expect(document.querySelector("dialog")).toBeNull();
  expect(messages()).toEqual([[BUSY, false]]);
});

test("an update error that nobody read is still there when the update dialog opens", async () => {
  const app = await mount();
  await app.publish({
    mode: "notify",
    status: "available",
    latest: "0.6.1",
    notice: true,
    installable: true,
  });
  await click(button("See what changed"));
  await app.answerFirst("open_release", undefined, "unavailable");
  expect(messages()).toEqual([[GENERIC, false]]);
  await app.publish(installUpdate("downloading"));
  expect(messages()).toEqual([[GENERIC, true]]);
});

test("AC2: a change of step retires only the update error, not the VPN one", async () => {
  const app = await mount();
  await app.publish(installUpdate("downloading"));
  await click(button("Cancel", dialog()));
  await app.answerFirst("cancel_update", undefined, "profile_busy");
  expect(messages()).toEqual([[BUSY, true]]);
  await click(button("Fixture One: Disconnected"));
  await app.answerFirst("connect", "one", "unavailable");
  // The update error shows in the dialog; the VPN error stays behind it.
  expect(messages()).toEqual([[BUSY, true]]);
  await app.publish(installUpdate("checking"));
  // The step change retires the cancel error, not the VPN one.
  expect(alerts()).toEqual([]);
  await app.publish({
    mode: "notify",
    status: "available",
    latest: "0.6.1",
    notice: false,
    installable: true,
  });
  expect(messages()).toEqual([[GENERIC, false]]);
});

async function typeIn(label: string, value: string) {
  const input = [...document.querySelectorAll("dialog label")]
    .find((item) => item.textContent?.trim() === label)
    ?.querySelector("input");
  if (!input) throw new Error(`no field ${label}`);
  await act(async () => {
    Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const typePassword = (value: string) => typeIn("User password", value);
const typeKey = (value: string) => typeIn("Gateway key (PSK)", value);

test("case 4: a refusal of another VPN does not clear a new equal error", async () => {
  const app = await mount("missing_secret");
  await click(button("Fixture One: Password required"));
  await typeKey("key one");
  await typePassword("one");
  await click(button("Store and connect", dialog()));
  await click(button("Cancel", dialog()));
  await app.answerFirst("save_secrets", "one", "secret_denied");
  expect(messages()).toEqual([[DENIED, false]]);
  // The same text for Fixture Two: its own error, in its own dialog.
  await click(button("Fixture Two: Password required"));
  await typePassword("two");
  await click(button("Store and connect", dialog()));
  await app.answerFirst("save_secrets", "two", "secret_denied");
  expect(messages()).toEqual([
    [DENIED, false],
    [DENIED, true],
  ]);
  // The dialog error is not the page error: closing the dialog leaves the
  // page one, and retrying Fixture Two does not retire Fixture One's.
  await click(button("Cancel", dialog()));
  expect(messages()).toEqual([[DENIED, false]]);
  await click(button("Fixture Two: Password required"));
  await typePassword("two again");
  await click(button("Store and connect", dialog()));
  expect(messages()).toEqual([[DENIED, false]]);
  await app.answerFirst("save_secrets", "two", undefined);
  await app.answerFirst("connect", "two", undefined);
  expect(messages()).toEqual([[DENIED, false]]);
});
