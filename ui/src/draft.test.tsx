import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* The draft count on the mounted App: a dirty profile and an open secrets
   dialog hold the app from updating by itself, and only the 0 ↔ 1
   transitions send `set_draft`. Texts are written out in English. */

let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;
let snapshot: Snapshot;
let sent: Command[];
let holdDrafts = false;
let draftReplies: { id: string; resolve: (response: Response) => void }[] = [];

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const ownKeys = (): (string | symbol)[] => Reflect.ownKeys(globalThis);
let globalsBefore: Map<string | symbol, PropertyDescriptor | undefined>;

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
  try {
    if (root) await act(async () => root?.unmount());
  } finally {
    root = undefined;
    container?.remove();
    container = undefined;
    globalThis.fetch = originalFetch;
    localStorage.clear();
    holdDrafts = false;
    draftReplies = [];
  }
});

afterAll(async () => {
  await GlobalRegistrator.unregister();
  for (const key of ownKeys())
    if (!globalsBefore.has(key)) Reflect.deleteProperty(globalThis, key);
  for (const [key, descriptor] of globalsBefore)
    if (
      descriptor &&
      Reflect.getOwnPropertyDescriptor(globalThis, key) !== descriptor
    )
      Reflect.defineProperty(globalThis, key, descriptor);
});

async function mount() {
  sent = [];
  snapshot = {
    version: "0.6.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [vpn],
  };
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: "en-US", theme: "light" }),
  );
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    if (command.type !== "get_snapshot" && command.type !== "resize")
      sent.push(command);
    if (command.type === "set_draft" && holdDrafts)
      return new Promise<Response>((resolve) =>
        draftReplies.push({ id, resolve }),
      );
    if (command.type === "save_profile")
      snapshot = {
        ...snapshot,
        vpns: snapshot.vpns.map((item) =>
          item.profile.id === command.profile.id
            ? { ...item, profile: command.profile }
            : item,
        ),
      };
    return new Response(JSON.stringify({ id, snapshot }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  container = document.createElement("div");
  container.id = "root";
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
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
  if (!found) throw new Error("no dialog open");
  return found;
}

async function edit(label: string, value: string) {
  const field = [
    ...document.querySelectorAll<HTMLLabelElement>("label.field"),
  ].find((item) => item.querySelector("span")?.textContent === label);
  const input = field?.querySelector("input");
  if (!input) throw new Error(`Input ${label} not found`);
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Native value setter missing");
  await act(async () => {
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function openProfile() {
  await click(button("Details for Fixture VPN"));
  expect(document.querySelector("form.profile-form")).not.toBeNull();
}

const drafts = () =>
  sent
    .filter((command) => command.type === "set_draft")
    .map((command) => ({
      type: command.type,
      open: (command as { open: boolean }).open,
    }));

test("a dirty profile sends open:true once, and open:false when it returns to pristine", async () => {
  await mount();
  await openProfile();
  expect(sent).toEqual([]);
  await edit("Name", "Renamed");
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  await edit("Name", "Fixture VPN");
  expect(drafts()).toEqual([
    { type: "set_draft", open: true },
    { type: "set_draft", open: false },
  ]);
});

test("two forms at once send only on the first open and the last close", async () => {
  await mount();
  await openProfile();
  await edit("Name", "Renamed");
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  // The secrets dialog opens over the dirty profile: still one count.
  await click(button("Provide"));
  expect(document.querySelector("dialog")).not.toBeNull();
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  await click(button("Cancel", dialog()));
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  // Leaving with unsaved edits asks to discard; discarding unmounts the form.
  await click(button("Back"));
  await click(button("Discard"));
  expect(drafts()).toEqual([
    { type: "set_draft", open: true },
    { type: "set_draft", open: false },
  ]);
});

test("an open secrets dialog counts even over a pristine profile", async () => {
  await mount();
  await openProfile();
  await click(button("Provide"));
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  await click(button("Cancel", dialog()));
  expect(drafts()).toEqual([
    { type: "set_draft", open: true },
    { type: "set_draft", open: false },
  ]);
});

test("unmounting a dirty profile sends open:false", async () => {
  await mount();
  await openProfile();
  await edit("Name", "Renamed");
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  await act(async () => root?.unmount());
  root = undefined;
  expect(drafts()).toEqual([
    { type: "set_draft", open: true },
    { type: "set_draft", open: false },
  ]);
});

test("a late set_draft answer does not replace the snapshot of another command", async () => {
  holdDrafts = true;
  await mount();
  await openProfile();
  await edit("Name", "Renamed");
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  expect(draftReplies).toHaveLength(1);
  // Saving goes through the command flow; its answer must land.
  await click(button("Save"));
  expect(button("Details for Renamed")).toBeDefined();
  // The draft answer arrives late, carrying a snapshot that was never sent.
  const poison = new Response(
    JSON.stringify({
      id: draftReplies[0].id,
      snapshot: { ...snapshot, version: "9.9.9", helper: "missing", vpns: [] },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );
  await act(async () => {
    draftReplies[0].resolve(poison);
    await Promise.resolve();
  });
  expect(document.body.textContent).not.toContain("9.9.9");
  expect(button("Details for Renamed")).toBeDefined();
});

test("a typed route destination in the log counts as an open draft", async () => {
  const { DraftProvider } = await import("./draft");
  const { Log } = await import("./screens/Log");
  sent = [];
  snapshot = {
    version: "0.6.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [
      {
        ...vpn,
        profile: { ...vpn.profile, kind: "ovpn" as const },
      },
    ],
    ovpnRouteDiagnosticsAvailable: true,
  };
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    if (command.type !== "get_snapshot") sent.push(command);
    return new Response(JSON.stringify({ id, snapshot }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () =>
    root?.render(
      createElement(
        DraftProvider,
        null,
        createElement(Log, {
          snapshot,
          navigate: () => {},
          run: async () => true,
          t: (key: Parameters<typeof translate>[1]) => translate("en-US", key),
          locale: "en-US",
        }),
      ),
    ),
  );
  const input = document.querySelector<HTMLInputElement>(
    'input[placeholder="192.0.2.1"]',
  );
  if (!input) throw new Error("destination input not found");
  await edit("IPv4 destination", "192.0.2.9");
  expect(drafts()).toEqual([{ type: "set_draft", open: true }]);
  // Once checked, the text stays in the field but is no longer unsaved work.
  await click(button("Check route"));
  expect(input.value).toBe("192.0.2.9");
  expect(drafts()).toEqual([
    { type: "set_draft", open: true },
    { type: "set_draft", open: false },
  ]);
  await edit("IPv4 destination", "192.0.2.10");
  await edit("IPv4 destination", "");
  expect(drafts().map((command) => command.open)).toEqual([
    true,
    false,
    true,
    false,
  ]);
});
