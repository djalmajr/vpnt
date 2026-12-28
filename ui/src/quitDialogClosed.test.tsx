import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* VPT-88: closing the quit confirmation without exiting (Cancel, the
   dialog's Esc/X, the error notice) reports `quit_dialog_closed` to the
   host so the Linux tray menu unmarks the dialog; confirming the exit
   never sends it, and a failed send never blocks the local close. The
   host event that opens the flow is the same `vpnt:quit` the tray menu
   dispatches. */

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const globals = new Map(
  Reflect.ownKeys(globalThis).map((key) => [
    key,
    Reflect.getOwnPropertyDescriptor(globalThis, key),
  ]),
);
let createRoot: typeof import("react-dom/client").createRoot;
let App: typeof import("./App").App;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;
let commands: Command[] = [];
let initialReply: "confirm" | "error" = "confirm";
let failClosedReport = false;

const vpn: VpnView = {
  profile: {
    id: "atlas",
    name: "Atlas VPN",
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
  state: "connected",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
};

const snapshot = (): Snapshot => ({
  version: "0.1.0",
  componentVersion: "1.0.0",
  demo: false,
  helper: "installed",
  preferences: defaultPreferences,
  vpns: [vpn],
});

beforeAll(async () => {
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
    commands = [];
    initialReply = "confirm";
    failClosedReport = false;
  }
});

afterAll(async () => {
  try {
    await GlobalRegistrator.unregister();
  } finally {
    for (const key of Reflect.ownKeys(globalThis)) {
      if (!globals.has(key)) Reflect.deleteProperty(globalThis, key);
    }
    for (const [key, descriptor] of globals) {
      if (descriptor) Reflect.defineProperty(globalThis, key, descriptor);
    }
  }
});

async function mount() {
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: "en-US", theme: "light" }),
  );
  commands = [];
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    commands.push(request.command);
    const { id, command } = request;
    if (command.type === "quit_dialog_closed" && failClosedReport) {
      throw new Error("host unreachable");
    }
    if (command.type === "request_quit") {
      if (command.confirmed_ids !== undefined) {
        return Response.json({
          id,
          snapshot: snapshot(),
          quit: { type: "exit" },
        });
      }
      if (initialReply === "error") {
        return Response.json({ id, error: "backend_unavailable" });
      }
      return Response.json({
        id,
        snapshot: snapshot(),
        quit: {
          type: "confirm",
          targets: [{ id: "atlas", name: "Atlas VPN" }],
        },
      });
    }
    return Response.json({ id, snapshot: snapshot() });
  }) as typeof fetch;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
}

function dialogButton(text: string): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("dialog button"),
  ].find((item) => item.textContent?.trim() === text);
  if (!button) throw new Error(`Dialog button "${text}" not found`);
  return button;
}

const closedReports = () =>
  commands.filter((command) => command.type === "quit_dialog_closed");

async function openQuitDialog() {
  await act(async () => {
    window.dispatchEvent(new CustomEvent("vpnt:quit"));
  });
  expect(document.querySelector("dialog")).not.toBeNull();
}

test("cancelar a confirmação avisa o host uma vez e fecha o diálogo", async () => {
  await mount();
  await openQuitDialog();
  await act(async () => dialogButton("Cancel").click());
  expect(document.querySelector("dialog")).toBeNull();
  expect(closedReports()).toEqual([{ type: "quit_dialog_closed" }]);
});

test("Esc do diálogo avisa o host uma vez e fecha o diálogo", async () => {
  await mount();
  await openQuitDialog();
  const dialogEl = document.querySelector("dialog");
  if (!dialogEl) throw new Error("Dialog not found");
  await act(async () => {
    dialogEl.dispatchEvent(
      new Event("cancel", { cancelable: true, bubbles: true }),
    );
  });
  expect(document.querySelector("dialog")).toBeNull();
  expect(closedReports()).toEqual([{ type: "quit_dialog_closed" }]);
});

test("fechar o erro da saída avisa o host uma vez", async () => {
  initialReply = "error";
  await mount();
  await openQuitDialog();
  await act(async () => dialogButton("Close notice").click());
  expect(document.querySelector("dialog")).toBeNull();
  expect(closedReports()).toEqual([{ type: "quit_dialog_closed" }]);
});

test("confirmar a saída fecha pelo reply de exit e não avisa o host", async () => {
  await mount();
  await openQuitDialog();
  const confirm = [
    ...document.querySelectorAll<HTMLButtonElement>("dialog button"),
  ].find((item) => item.classList.contains("danger-fill"));
  if (!confirm) throw new Error("Confirm button not found");
  await act(async () => confirm.click());
  expect(document.querySelector("dialog")).toBeNull();
  expect(closedReports()).toEqual([]);
});

test("falha no aviso não impede o fechamento local do diálogo", async () => {
  failClosedReport = true;
  await mount();
  await openQuitDialog();
  await act(async () => dialogButton("Cancel").click());
  expect(document.querySelector("dialog")).toBeNull();
  expect(closedReports()).toEqual([{ type: "quit_dialog_closed" }]);
});
