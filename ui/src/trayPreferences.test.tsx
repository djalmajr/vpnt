import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* The Linux tray menu's Preferences item opens the panel and then dispatches
   `vpnt:preferences` on the WebView (the host half is slice 1). These tests
   mount the real App with a mocked bridge fetch and dispatch the CustomEvent
   directly on `window`, like the other App harnesses. The listener must mirror
   the header preferences button exactly: same `navigate`, therefore the same
   navigation guard (a dirty profile asks to discard; a saving profile refuses
   silently). */

let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;
let commands: Command[];
let snapshot: Snapshot;
let saveGate: { promise: Promise<void>; release: () => void } | undefined;
let snapshotGate: { promise: Promise<void>; release: () => void } | undefined;
const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const ownKeys = (): (string | symbol)[] => Reflect.ownKeys(globalThis);
let globalsBefore: Map<string | symbol, PropertyDescriptor | undefined>;
function restoreGlobals() {
  for (const key of ownKeys()) {
    if (!globalsBefore.has(key)) Reflect.deleteProperty(globalThis, key);
  }
  for (const [key, descriptor] of globalsBefore) {
    const current = Reflect.getOwnPropertyDescriptor(globalThis, key);
    if (descriptor && current !== descriptor)
      Reflect.defineProperty(globalThis, key, descriptor);
  }
}

const vpn: VpnView = {
  profile: {
    id: "profile-fixture",
    name: "Fixture VPN",
    kind: "ipsec",
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 500,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 8443,
    probeMethod: "tcp",
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
};

function gate(): { promise: Promise<void>; release: () => void } {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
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
});

afterEach(async () => {
  saveGate = undefined;
  snapshotGate = undefined;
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
  await GlobalRegistrator.unregister();
  restoreGlobals();
  expect(
    ownKeys()
      .filter((key) => !globalsBefore.has(key))
      .map(String),
  ).toEqual([]);
});

async function mount(options: { delaySnapshot?: boolean } = {}) {
  if (root) {
    await act(async () => root?.unmount());
    root = undefined;
    container?.remove();
    container = undefined;
  }
  commands = [];
  snapshot = {
    version: "0.1.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [vpn],
  };
  if (options.delaySnapshot) snapshotGate = gate();
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: "en-US", theme: "light" }),
  );
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    const command = request.command;
    commands.push(command);
    if (command.type === "save_profile")
      snapshot = { ...snapshot, vpns: [{ ...vpn, profile: command.profile }] };
    const respond = () =>
      new Response(JSON.stringify({ id: request.id, snapshot }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    if (command.type === "save_profile" && saveGate)
      return saveGate.promise.then(respond);
    if (command.type === "get_snapshot" && snapshotGate)
      return snapshotGate.promise.then(respond);
    return respond();
  }) as typeof fetch;
  container = document.createElement("div");
  container.id = "root";
  document.body.append(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(createElement(App));
  });
}

const t = (
  key: Parameters<typeof translate>[1],
  values?: Parameters<typeof translate>[2],
) => translate("en-US", key, values);

function byLabel(label: string): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("button"),
  ].find((item) => item.getAttribute("aria-label") === label);
  if (!button) throw new Error(`Button with label ${label} not found`);
  return button;
}

function byText(text: string): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("button"),
  ].find((item) => item.textContent?.trim() === text);
  if (!button) throw new Error(`Button ${text} not found`);
  return button;
}

async function click(element: HTMLElement) {
  await act(async () => element.click());
}

function heading(): string | undefined {
  return document.querySelector("h1")?.textContent ?? undefined;
}

function discardDialog(): HTMLDialogElement | null {
  return (
    [...document.querySelectorAll("dialog")].find(
      (item) => item.getAttribute("aria-label") === t("discardTitle"),
    ) ?? null
  );
}

function nameInput(): HTMLInputElement {
  const label = [
    ...document.querySelectorAll<HTMLLabelElement>("label.field"),
  ].find((item) => item.querySelector("span")?.textContent === t("name"));
  const element = label?.querySelector("input");
  if (!element) throw new Error("Name input not found");
  return element;
}

async function editName(value: string) {
  const element = nameInput();
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Native value setter missing");
  await act(async () => {
    setter.call(element, value);
    element.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function openProfile() {
  await click(byLabel(t("profileDetails", { name: vpn.profile.name })));
  expect(heading()).toBe(vpn.profile.name);
  expect(document.querySelector("form.profile-form")).not.toBeNull();
}

async function trayPreferences(detail?: unknown) {
  await act(async () => {
    window.dispatchEvent(
      detail === undefined
        ? new CustomEvent("vpnt:preferences")
        : new CustomEvent("vpnt:preferences", { detail }),
    );
  });
}

test("tray preferences event opens the preferences page", async () => {
  await mount();
  expect(heading()).toBe(t("vpns"));
  await trayPreferences();
  expect(heading()).toBe(t("preferences"));
  expect(document.querySelector("form.profile-form")).toBeNull();
  // The event carries no payload by contract: a hostile detail naming
  // another page is ignored, the destination is still preferences.
  await click(byLabel(t("back")));
  expect(heading()).toBe(t("vpns"));
  await trayPreferences({ page: "about" });
  expect(heading()).toBe(t("preferences"));
});

test("tray preferences event follows the header button guards", async () => {
  // Dirty profile: same discard confirmation as every other exit ask; only
  // confirming the discard reaches preferences, keeping the edit stays.
  await mount();
  await openProfile();
  await editName("Edited fixture");
  await trayPreferences();
  expect(discardDialog()).not.toBeNull();
  expect(heading()).toBe(vpn.profile.name);
  expect(nameInput().value).toBe("Edited fixture");
  await click(byText(t("keepEditing")));
  expect(discardDialog()).toBeNull();
  expect(nameInput().value).toBe("Edited fixture");
  await trayPreferences();
  expect(discardDialog()).not.toBeNull();
  await click(byText(t("discard")));
  expect(heading()).toBe(t("preferences"));
  expect(document.querySelector("form.profile-form")).toBeNull();
  expect(discardDialog()).toBeNull();

  // Saving profile: the guard refuses silently — no dialog, no navigation —
  // and the finished save then returns to its own origin, the panel.
  saveGate = gate();
  await mount();
  await openProfile();
  await editName("Edited fixture");
  await click(byText(t("save")));
  expect(
    document.querySelector("form.profile-form")?.getAttribute("aria-busy"),
  ).toBe("true");
  await trayPreferences();
  expect(discardDialog()).toBeNull();
  expect(heading()).toBe(vpn.profile.name);
  expect(document.querySelector("form.profile-form")).not.toBeNull();
  await act(async () => {
    saveGate?.release();
    await saveGate?.promise;
  });
  expect(heading()).toBe(t("vpns"));
  expect(document.querySelector("form.profile-form")).toBeNull();
  expect(
    commands.filter((command) => command.type === "save_profile"),
  ).toHaveLength(1);
});

test("tray preferences event before the first snapshot waits for it", async () => {
  // The header button does not exist while loading, but the route intent is
  // recorded: still loading after the event, preferences once the first
  // (installed) snapshot arrives and reconciles the explicit route.
  await mount({ delaySnapshot: true });
  expect(document.body.textContent).toContain(t("loading"));
  await trayPreferences();
  expect(document.body.textContent).toContain(t("loading"));
  expect(heading()).not.toBe(t("preferences"));
  await act(async () => {
    snapshotGate?.release();
    await snapshotGate?.promise;
  });
  expect(heading()).toBe(t("preferences"));
});

test("tray preferences listener is removed on unmount", async () => {
  const added: string[] = [];
  const removed: string[] = [];
  const originalAdd = window.addEventListener.bind(window);
  const originalRemove = window.removeEventListener.bind(window);
  window.addEventListener = ((
    type: string,
    listener: EventListener | null,
    options?: boolean | AddEventListenerOptions,
  ) => {
    added.push(type);
    originalAdd(type, listener ?? (() => {}), options);
  }) as typeof window.addEventListener;
  window.removeEventListener = ((
    type: string,
    listener: EventListener | null,
    options?: boolean | EventListenerOptions,
  ) => {
    removed.push(type);
    originalRemove(type, listener ?? (() => {}), options);
  }) as typeof window.removeEventListener;
  try {
    await mount();
    expect(added).toContain("vpnt:preferences");
    const mountedRoot = root;
    await act(async () => mountedRoot?.unmount());
    root = undefined;
    expect(removed).toContain("vpnt:preferences");
  } finally {
    window.addEventListener = originalAdd;
    window.removeEventListener = originalRemove;
  }
  // After unmount the event is inert: nothing renders, nothing throws.
  await trayPreferences();
  expect(document.querySelector("h1")).toBeNull();
});
