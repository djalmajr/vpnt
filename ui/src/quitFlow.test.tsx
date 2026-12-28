import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { type Locale, translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* Fixture do App para o fluxo de saída (happy-dom + transporte sintético por
   fetch): respostas do ator são controladas pelo teste, uma de cada vez, e o
   pedido é sempre o que chega pelo envelope "request_quit". */
let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const previousActEnvironment = scope.IS_REACT_ACT_ENVIRONMENT;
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

let originalFetch: typeof fetch;

const vpn = (id: string, name: string): VpnView => ({
  profile: {
    id,
    name,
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
});

const snapshot = (vpns: VpnView[]): Snapshot => ({
  version: "0.1.0",
  componentVersion: "1.0.0",
  demo: false,
  helper: "installed",
  preferences: defaultPreferences,
  vpns,
});

const twoLocalVpn = () => [
  vpn("local-a", "Local One"),
  vpn("local-b", "Local Two"),
];

type QuitRequest = { id: string; command: Command };

function fixture(initial: Snapshot) {
  const posted: QuitRequest[] = [];
  const awaiting = new Map<
    string,
    { request: QuitRequest; resolve: (reply: Record<string, unknown>) => void }
  >();
  let current = initial;
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)) as QuitRequest;
    posted.push({ id: request.id, command: request.command });
    if (request.command.type === "request_quit") {
      const reply = await new Promise<Record<string, unknown>>((resolve) => {
        awaiting.set(request.id, {
          request: { id: request.id, command: request.command },
          resolve,
        });
      });
      return new Response(JSON.stringify({ id: request.id, ...reply }));
    }
    return new Response(JSON.stringify({ id: request.id, snapshot: current }));
  }) as typeof fetch;
  const respondQuit = (
    match: (request: QuitRequest) => boolean,
    reply: Record<string, unknown>,
  ) => {
    for (const [id, entry] of awaiting) {
      if (!match(entry.request)) continue;
      awaiting.delete(id);
      entry.resolve(reply);
      return;
    }
    throw new Error("No quit request is pending");
  };
  const isConfirm = (request: QuitRequest) =>
    request.command.type === "request_quit" &&
    (request.command as { confirmed_ids?: unknown }).confirmed_ids !==
      undefined;
  return {
    setSnapshot: (next: Snapshot) => {
      current = next;
    },
    quitCommands: () =>
      posted.filter((request) => request.command.type === "request_quit"),
    respondQuit,
    respondInitial: (reply: Record<string, unknown>) =>
      respondQuit((request) => !isConfirm(request), reply),
    respondConfirm: (reply: Record<string, unknown>) =>
      respondQuit(isConfirm, reply),
    respondAny: (reply: Record<string, unknown>) =>
      respondQuit(() => true, reply),
    initial,
  };
}

async function mountApp(initial: Snapshot, locale: Locale) {
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale, theme: "light" }),
  );
  const test = fixture(initial);
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(createElement(App));
  });
  return test;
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

const t = (
  locale: Locale,
  key: Parameters<typeof translate>[1],
  values?: Record<string, string | number>,
) => translate(locale, key, values);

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

function dialog(): HTMLDialogElement | null {
  return document.querySelector("dialog");
}

function dialogText(): string {
  return dialog()?.textContent ?? "";
}

function cancelButton(locale: Locale): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("dialog button"),
  ].find((item) => item.textContent?.trim() === t(locale, "cancel"));
  if (!button) throw new Error("Cancel button not found");
  return button;
}

function confirmButton(): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("dialog button"),
  ].find((item) => item.classList.contains("danger-fill"));
  if (!button) throw new Error("Confirm button not found");
  return button;
}

function visibleErrorCloseButton(locale: Locale): HTMLButtonElement {
  const button = [
    ...document.querySelectorAll<HTMLButtonElement>("dialog button"),
  ].find((item) => item.textContent?.trim() === t(locale, "quitErrorClose"));
  if (!button) throw new Error("Visible error close button not found");
  return button;
}

async function openQuitMenu(locale: Locale): Promise<HTMLElement> {
  const trigger = byText(t(locale, "options"));
  await act(async () =>
    trigger.dispatchEvent(
      new PointerEvent("pointerdown", {
        bubbles: true,
        button: 0,
        ctrlKey: false,
      }),
    ),
  );
  const item = [
    ...document.querySelectorAll<HTMLElement>('[role="menuitem"]'),
  ].find((element) => element.textContent?.trim() === t(locale, "quit"));
  if (!item) throw new Error("Quit menu item not found");
  return item;
}

async function waitForMenuFocus(locale: Locale) {
  const trigger = byText(t(locale, "options"));
  if (document.activeElement === trigger) return;
  // Radix restores focus on a deferred event. Settle that event before
  // delivering the synthetic host reply in the DOM-only fixture.
  await act(async () => {
    await new Promise<void>((resolve, reject) => {
      const restored = () => {
        clearTimeout(timeout);
        resolve();
      };
      const timeout = setTimeout(() => {
        trigger.removeEventListener("focus", restored);
        reject(new Error("Options menu did not restore focus"));
      }, 1000);
      trigger.addEventListener("focus", restored, { once: true });
    });
  });
}

async function openDialog(
  locale: Locale,
  targets: { id: string; name: string }[],
) {
  const test = await mountApp(snapshot(twoLocalVpn()), locale);
  const item = await openQuitMenu(locale);
  await click(item);
  expect(test.quitCommands()).toHaveLength(1);
  expect(test.quitCommands()[0].command).toEqual({ type: "request_quit" });
  await waitForMenuFocus(locale);
  await act(async () => {
    test.respondInitial({
      snapshot: snapshot(twoLocalVpn()),
      quit: { type: "confirm", targets },
    });
  });
  expect(dialog()).not.toBeNull();
  return test;
}

for (const locale of ["en-US", "pt-BR"] as const) {
  test(`${locale}: sem alvos — saída direta sem diálogo`, async () => {
    const test = await mountApp(snapshot([]), locale);
    const item = await openQuitMenu(locale);
    await click(item);
    expect(test.quitCommands()).toHaveLength(1);
    expect(test.quitCommands()[0].command).toEqual({ type: "request_quit" });
    await act(async () => {
      test.respondInitial({ snapshot: snapshot([]), quit: { type: "exit" } });
    });
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(1);
    expect(byText(t(locale, "options"))).toBeDefined();
  });

  test(`${locale}: lista do ator com nomes e quantidade próprios`, async () => {
    await openDialog(locale, [
      { id: "atlas", name: "Atlas VPN" },
      { id: "aurora", name: "Aurora VPN" },
    ]);
    const dialogEl = dialog();
    expect(dialogEl?.getAttribute("aria-label")).toBe(t(locale, "quit"));
    expect(dialogText()).toContain("Atlas VPN");
    expect(dialogText()).toContain("Aurora VPN");
    expect(dialogText()).not.toContain("Local One");
    expect(dialogText()).not.toContain("Local Two");
    expect(dialogText()).toContain(
      translate(locale, "quitConfirmMany", { count: 2 }),
    );
    // Foco inicial em Cancelar.
    expect(document.activeElement).toBe(cancelButton(locale));
  });

  test(`${locale}: singular mostra uma VPN`, async () => {
    await openDialog(locale, [{ id: "solo", name: "Solo VPN" }]);
    expect(dialogText()).toContain(t(locale, "quitConfirmOne"));
    expect(dialogText()).toContain("Solo VPN");
  });
}

for (const locale of ["en-US", "pt-BR"] as const) {
  test(`${locale}: Escape antes da confirmação fecha sem novo pedido`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    const dialogEl = dialog();
    if (!dialogEl) throw new Error("Dialog not found");
    await act(async () => {
      dialogEl.dispatchEvent(
        new Event("cancel", { cancelable: true, bubbles: true }),
      );
    });
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(1);
    expect(byText(t(locale, "options"))).toBeDefined();
  });

  test(`${locale}: Cancelar antes da confirmação fecha sem novo pedido e devolve foco`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    const focusedAtOpen = document.activeElement;
    await click(cancelButton(locale));
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(1);
    if (focusedAtOpen instanceof HTMLElement && focusedAtOpen.isConnected) {
      expect(document.activeElement).toBe(focusedAtOpen);
    }
  });

  test(`${locale}: confirmação envia exatamente os ids exibidos`, async () => {
    const test = await openDialog(locale, [
      { id: "atlas", name: "Atlas VPN" },
      { id: "aurora", name: "Aurora VPN" },
    ]);
    const before = test.quitCommands().length;
    await click(confirmButton());
    expect(test.quitCommands()).toHaveLength(before + 1);
    const posted = test.quitCommands()[before].command;
    expect(posted).toEqual({
      type: "request_quit",
      confirmed_ids: ["atlas", "aurora"],
    });
    await act(async () => {
      test.respondConfirm({
        snapshot: snapshot(twoLocalVpn()),
        quit: { type: "exit" },
      });
    });
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(before + 1);
  });

  test(`${locale}: dupla ação dispara um único pedido`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    const before = test.quitCommands().length;
    const confirm = confirmButton();
    await act(async () => {
      confirm.click();
      confirm.click();
    });
    expect(test.quitCommands()).toHaveLength(before + 1);
    await act(async () => {
      test.respondConfirm({
        snapshot: snapshot(twoLocalVpn()),
        quit: { type: "exit" },
      });
    });
    expect(dialog()).toBeNull();
  });

  test(`${locale}: seleção mudada pelo ator é substituída e pede confirmação nova`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    const before = test.quitCommands().length;
    await click(confirmButton());
    expect(test.quitCommands()).toHaveLength(before + 1);
    await act(async () => {
      test.respondConfirm({
        snapshot: snapshot(twoLocalVpn()),
        quit: {
          type: "confirm",
          targets: [{ id: "gamma", name: "Gamma VPN" }],
        },
      });
    });
    expect(dialogText()).toContain("Gamma VPN");
    expect(dialogText()).not.toContain("Atlas VPN");
    expect(dialogText()).toContain(t(locale, "quitConfirmOne"));
    await click(confirmButton());
    expect(test.quitCommands()).toHaveLength(before + 2);
    expect(test.quitCommands()[before + 1].command).toEqual({
      type: "request_quit",
      confirmed_ids: ["gamma"],
    });
    await act(async () => {
      test.respondConfirm({
        snapshot: snapshot(twoLocalVpn()),
        quit: { type: "exit" },
      });
    });
    expect(dialog()).toBeNull();
  });

  test(`${locale}: espera bloqueia nova confirmação e fechamento`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    await click(confirmButton());
    expect(dialogText()).toContain(t(locale, "quitWaiting"));
    const status = dialog()?.querySelector("[role=status]");
    expect(status?.textContent).toBe(t(locale, "quitWaiting"));
    // Inside aria-busy a screen reader may never say it.
    expect(status?.closest('[aria-busy="true"]')).toBeNull();
    const confirm = confirmButton();
    expect(confirm.getAttribute("aria-busy")).toBe("true");
    expect(confirm.disabled).toBe(true);
    expect(confirm.querySelector("svg")).not.toBeNull();
    expect(cancelButton(locale).disabled).toBe(true);
    // The Close for a screen reader must not leave the wait either.
    const close = dialog()?.querySelector<HTMLButtonElement>(".sr-only");
    expect(close?.disabled).toBe(true);
    await click(close as HTMLButtonElement);
    expect(dialog()).not.toBeNull();
    const dialogEl = dialog();
    if (!dialogEl) throw new Error("Dialog not found");
    await act(async () => {
      dialogEl.dispatchEvent(
        new Event("cancel", { cancelable: true, bubbles: true }),
      );
    });
    expect(dialog()).not.toBeNull();
    expect(test.quitCommands()).toHaveLength(2);
    await act(async () => {
      test.respondConfirm({
        snapshot: snapshot(twoLocalVpn()),
        quit: { type: "exit" },
      });
    });
    expect(dialog()).toBeNull();
  });

  test(`${locale}: erro no pedido inicial mantém o app aberto e fecha o diálogo sem ação`, async () => {
    const test = await mountApp(snapshot([]), locale);
    const item = await openQuitMenu(locale);
    await click(item);
    await waitForMenuFocus(locale);
    await act(async () => {
      test.respondInitial({ error: "backend_unavailable" });
    });
    expect(dialog()).not.toBeNull();
    expect(dialogText()).toContain(t(locale, "quitError"));
    expect(test.quitCommands()).toHaveLength(1);
    const visibleClose = visibleErrorCloseButton(locale);
    expect(document.activeElement === visibleClose).toBe(true);
    await click(visibleClose);
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(1);
    expect(document.activeElement === visibleClose).toBe(false);
  });

  test(`${locale}: erro após a confirmação mantém o app aberto e fecha o diálogo sem ação`, async () => {
    const test = await openDialog(locale, [{ id: "atlas", name: "Atlas VPN" }]);
    await click(confirmButton());
    expect(test.quitCommands()).toHaveLength(2);
    await act(async () => {
      test.respondConfirm({ error: "backend_unavailable" });
    });
    expect(dialog()).not.toBeNull();
    expect(dialogText()).toContain(t(locale, "quitError"));
    const visibleClose = visibleErrorCloseButton(locale);
    expect(document.activeElement === visibleClose).toBe(true);
    await click(visibleClose);
    expect(dialog()).toBeNull();
    expect(test.quitCommands()).toHaveLength(2);
    expect(document.activeElement === visibleClose).toBe(false);
  });
}
