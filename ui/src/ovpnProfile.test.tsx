import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { Command, Reply, Snapshot, VpnView } from "./model";
import { blankProfile } from "./profileDefaults";
import { defaultPreferences } from "./settings";

const marker = "FAKE-OVPN-NOT-FOR-THE-DOM";
const tokenModule = "/usr/lib/libpkcs11-module.so";
const content = `remote vpn.example.test 443 udp\n<ca>\n${marker}\n</ca>\n`;
const certificate = {
  id: "00af",
  subject: "Test holder",
  issuer: "Test issuer",
  notBefore: "2026-01-01T00:00:00Z",
  notAfter: "2027-01-01T00:00:00Z",
};
const existing: VpnView = {
  profile: {
    ...blankProfile("ovpn"),
    name: "Example OVPN",
    gateway: "vpn.example.test",
    probeHost: "192.0.2.1",
    ovpn: {
      certificateId: certificate.id,
      module: tokenModule,
      tls: "pkcs1_only",
    },
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
};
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
// Imported after the DOM is registered: the module graph is shared by every
// test file in the process, so a static import here would evaluate the app
// (and the libraries it pulls in) before any document exists.
let App: typeof import("./App").App;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let commands: Command[];
let snapshot: Snapshot;
let replyFor: (command: Command) => Omit<Reply, "id"> | undefined;
const originalFetch = globalThis.fetch;

beforeAll(async () => {
  GlobalRegistrator.register({ url: "http://localhost/" });
  scope.IS_REACT_ACT_ENVIRONMENT = true;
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
    delete document.documentElement.dataset.platform;
    localStorage.clear();
    globalThis.fetch = originalFetch;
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

async function mount(vpns: VpnView[] = [], locale = "en-US") {
  commands = [];
  replyFor = (command) => {
    if (command.type === "inspect_ovpn")
      return {
        ovpn: { name: "Imported VPN", gateway: "vpn.example.test", port: 8443 },
      };
    if (command.type === "list_certificates")
      return { certificates: [certificate] };
  };
  snapshot = {
    version: "0.1.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns,
  };
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale, theme: "light" }),
  );
  globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    commands.push(command);
    if (command.type === "save_profile") {
      snapshot = {
        ...snapshot,
        vpns: [{ ...existing, profile: command.profile }],
      };
    }
    return Response.json({ id, ...(replyFor(command) ?? { snapshot }) });
  }) as typeof fetch;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
}

/** Replaces the snapshot the fake backend answers with, so the next command
 * reply republishes these views to the live app. */
function pushVpns(vpns: VpnView[]) {
  snapshot = { ...snapshot, vpns };
}

type Held = {
  id: number;
  delay: number;
  at: number;
  run: () => void;
  cleared: boolean;
  fired: boolean;
};

/**
 * Test-controlled clock: after VPT-58 the card arms no presentation timer
 * at all, so any held timer of one second or more is a regression. Shorter
 * scheduler and flush timers keep the real clock. `restore` always returns
 * the globals.
 */
function installClock() {
  const realSet = globalThis.setTimeout;
  const realClear = globalThis.clearTimeout;
  const passthrough = realSet as unknown as (
    callback: TimerHandler,
    ms: number,
    ...args: unknown[]
  ) => ReturnType<typeof setTimeout>;
  const held: Held[] = [];
  const ids = new Map<number, Held>();
  let now = 0;
  globalThis.setTimeout = ((
    callback: TimerHandler,
    ms?: number,
    ...args: unknown[]
  ) => {
    const delay = ms ?? 0;
    if (delay < 1000) return passthrough(callback, delay, ...args);
    const timer: Held = {
      id: ids.size + 1,
      delay,
      at: now + delay,
      run: callback as () => void,
      cleared: false,
      fired: false,
    };
    held.push(timer);
    ids.set(timer.id, timer);
    return timer.id as unknown as ReturnType<typeof setTimeout>;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((handle?: ReturnType<typeof setTimeout>) => {
    const timer = ids.get(handle as unknown as number);
    if (timer) {
      timer.cleared = true;
      return;
    }
    return realClear(handle);
  }) as typeof clearTimeout;
  return {
    holds: () =>
      held.map((timer) => ({ delay: timer.delay, cleared: timer.cleared })),
    async advance(ms: number) {
      now += ms;
      for (const timer of held) {
        if (!timer.cleared && !timer.fired && timer.at <= now) {
          timer.fired = true;
          await act(async () => timer.run());
        }
      }
    },
    restore() {
      globalThis.setTimeout = realSet;
      globalThis.clearTimeout = realClear;
    },
  };
}

function button(text: string): HTMLButtonElement {
  const found = [...document.querySelectorAll("button")].find(
    (el) =>
      el.textContent?.trim() === text || el.getAttribute("aria-label") === text,
  );
  if (!found) throw new Error(`No button: ${text}`);
  return found;
}

async function click(element: HTMLElement) {
  await act(async () => element.click());
}

function field(label: string): HTMLInputElement {
  const found = [...document.querySelectorAll("label.field")]
    .find((el) => el.querySelector("span")?.textContent === label)
    ?.querySelector("input");
  if (!found) throw new Error(`No input: ${label}`);
  return found;
}

async function edit(label: string, value: string) {
  const input = field(label);
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Missing input setter");
  await act(async () => {
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function enterModule(value = tokenModule) {
  await edit("PKCS#11 module", value);
}

async function chooseFile(value: string | ArrayBuffer) {
  const input = document.querySelector<HTMLInputElement>('input[type="file"]');
  if (!input) throw new Error("Missing file input");
  const file = new File([value], "synthetic.ovpn");
  const files = new DataTransfer();
  files.items.add(file);
  await act(async () => {
    input.files = files.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

async function createProfile() {
  document.documentElement.dataset.platform = "linux";
  await mount();
  await click(button("Add VPN"));
  const option = [...document.querySelectorAll("button")].find((el) =>
    el.textContent?.startsWith("OpenVPN"),
  );
  if (!option) throw new Error("Missing OpenVPN option");
  await click(option);
}

test("OVPN import fills metadata, keeps the text out of the DOM and sends it when saving", async () => {
  await createProfile();
  expect(button("Save").disabled).toBe(true);
  await chooseFile(content);
  expect(field("Name").value).toBe("Imported VPN");
  expect(document.body.textContent).toContain("vpn.example.test");
  expect(document.body.textContent).toContain("8443");
  expect(document.body.innerHTML).not.toContain(marker);
  await edit("Address", "192.0.2.1");
  await edit("Internal domains", "Corp");
  await edit("PKCS#11 module", tokenModule);
  await click(button("List certificates"));
  expect(
    commands.find((command) => command.type === "list_certificates"),
  ).toEqual({
    type: "list_certificates",
    module: tokenModule,
  });
  expect(document.body.textContent).toContain("Test holder");
  expect(document.body.textContent).toContain("Test issuer");
  expect(document.body.textContent).toContain("2026-01-01");
  expect(document.body.textContent).toContain("2027-01-01");
  const choice = document.querySelector<HTMLInputElement>(
    'input[type="radio"]',
  );
  if (!choice) throw new Error("Missing certificate choice");
  await click(choice);
  expect(button("Save").disabled).toBe(false);
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    type: "save_profile",
    profile: {
      kind: "ovpn",
      name: "Imported VPN",
      gateway: "vpn.example.test",
      port: 8443,
      ovpn: {
        certificateId: "00af",
        module: tokenModule,
        tls: "pkcs1_only",
      },
      dnsDomains: ["corp"],
      username: "",
      networks: [],
      certificate: "",
    },
    ovpn_config: content,
  });
  expect(document.body.innerHTML).not.toContain(marker);
});

test("A new OVPN profile starts with an empty module and opens Advanced, and stays unsavable until a valid module and certificate are set", async () => {
  await createProfile();
  const advanced = [...document.querySelectorAll("details")].find(
    (element) => element.querySelector("summary")?.textContent === "Advanced",
  );
  if (!advanced) throw new Error("Missing Advanced section");
  expect(advanced.hasAttribute("open")).toBe(true);
  expect(advanced.querySelector("input")?.value).toBe("");
  expect(field("PKCS#11 module").value).toBe("");
  expect(button("List certificates").disabled).toBe(true);
  expect(button("Save").disabled).toBe(true);

  await chooseFile(content);
  await edit("Address", "192.0.2.1");
  expect(button("Save").disabled).toBe(true);

  for (const invalid of ["libpkcs11.so", "/usr/lib/libpkcs11"]) {
    await enterModule(invalid);
    expect(button("List certificates").disabled).toBe(true);
    expect(button("Save").disabled).toBe(true);
  }

  await enterModule(tokenModule);
  expect(advanced.hasAttribute("open")).toBe(true);
  expect(field("PKCS#11 module").value).toBe(tokenModule);
  expect(button("List certificates").disabled).toBe(false);
  expect(button("Save").disabled).toBe(true);
  await click(button("List certificates"));
  const choice = document.querySelector<HTMLInputElement>(
    'input[type="radio"]',
  );
  if (!choice) throw new Error("Missing certificate choice");
  await click(choice);
  expect(button("Save").disabled).toBe(false);
});

async function selectKind(kind: string) {
  const select = [...document.querySelectorAll("label.field")]
    .find((el) => el.querySelector("span")?.textContent === "Type")
    ?.querySelector("select");
  if (!select) throw new Error("Missing type select");
  const setter = Object.getOwnPropertyDescriptor(
    HTMLSelectElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Missing select setter");
  await act(async () => {
    setter.call(select, kind);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

test("A username typed under SSL does not block saving after switching to OVPN", async () => {
  await createProfile();
  await selectKind("ssl");
  await edit("Username", "$(copied)");
  await selectKind("ovpn");
  await chooseFile(content);
  await edit("Address", "192.0.2.1");
  await edit("PKCS#11 module", tokenModule);
  await click(button("List certificates"));
  const choice = document.querySelector<HTMLInputElement>(
    'input[type="radio"]',
  );
  if (!choice) throw new Error("Missing certificate choice");
  await click(choice);
  expect(button("Save").disabled).toBe(false);
});

test("OVPN import localizes a refusal and rejects oversized file and JSON before transport", async () => {
  await createProfile();
  replyFor = () => ({ error: "invalid_ovpn", detail: "up" });
  await chooseFile(content);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(
    "forbidden directive: up",
  );
  replyFor = () => ({ error: "invalid_ovpn", detail: "forbidden" });
  await chooseFile(content);
  const invalidLine = document.querySelector('[role="alert"]')?.textContent;
  expect(invalidLine).toContain(
    "The .ovpn has a line that is not a valid directive.",
  );
  expect(invalidLine).not.toContain("forbidden directive");
  const count = () =>
    commands.filter((command) => command.type === "inspect_ovpn").length;
  expect(count()).toBe(2);
  for (const oversized of ["a".repeat(65537), '"'.repeat(40000)]) {
    await chooseFile(oversized);
    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      "64 KiB",
    );
    expect(count()).toBe(2);
  }
  await chooseFile(new Uint8Array([0xff]).buffer);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(
    "UTF-8",
  );
  expect(count()).toBe(2);
});

test("OVPN certificate listing reports empty and error states and allows retry", async () => {
  await createProfile();
  replyFor = () => ({ certificates: [] });
  await enterModule();
  await click(button("List certificates"));
  expect(document.body.textContent).toContain(
    "No certificates with a private key found.",
  );
  replyFor = () => ({ error: "token_unavailable" });
  await click(button("Try again"));
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(
    "Could not list certificates from the token.",
  );
  replyFor = () => ({ certificates: [certificate] });
  await click(button("Try again"));
  expect(document.body.textContent).toContain("Test holder");
  expect(document.querySelector('[role="alert"]')).toBeNull();
});

test("untrusted module displays a distinct localized error", async () => {
  await createProfile();
  replyFor = () => ({ error: "untrusted_module" });
  await enterModule();
  await click(button("List certificates"));
  expect(document.querySelector('[role="alert"]')?.textContent).toContain(
    "The PKCS#11 module or its folders are not trusted.",
  );
  const { catalogs } = await import("./i18n");
  expect(catalogs["pt-BR"].ovpnUntrustedModule).toBe(
    "O módulo PKCS#11 ou suas pastas não são confiáveis.",
  );
});

test("Editing OVPN without importing omits the config and never prompts for secrets", async () => {
  await mount([existing]);
  await click(button("Example OVPN: Disconnected"));
  expect(commands).toContainEqual({ type: "connect", id: existing.profile.id });
  expect(document.querySelector("dialog")).toBeNull();
  expect(document.body.textContent).not.toContain("Password required");
  await click(button("Details for Example OVPN"));
  expect(document.body.textContent).not.toContain("Secrets");
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toBeDefined();
  expect(save).not.toHaveProperty("ovpn_config");
});

const withRoutes: VpnView = {
  ...existing,
  profile: {
    ...existing.profile,
    networks: ["192.0.2.0/24", "198.51.100.0/24"],
  },
};

test("OVPN on Linux loads the existing additional routes, edits them and saves the typed value", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([withRoutes]);
  await click(button("Details for Example OVPN"));
  const routes = field("Additional IPv4 routes");
  expect(routes.value).toBe("192.0.2.0/24, 198.51.100.0/24");
  expect(routes.placeholder).toBe("192.0.2.10/32");
  expect(document.body.textContent).toContain(
    "Separate CIDRs with commas. These routes are added to the routes sent by the server.",
  );
  await edit("Additional IPv4 routes", " 203.0.113.0/24 , , 192.0.2.50/32 ");
  expect(button("Save").disabled).toBe(false);
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    type: "save_profile",
    profile: {
      kind: "ovpn",
      networks: ["203.0.113.0/24", "192.0.2.50/32"],
    },
  });
});

test("OVPN on Linux saves a cleared additional-routes field as an empty list", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([withRoutes]);
  await click(button("Details for Example OVPN"));
  await edit("Additional IPv4 routes", "");
  expect(button("Save").disabled).toBe(false);
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    profile: { kind: "ovpn", networks: [] },
  });
});

test("Outside Linux the additional-routes field stays hidden and an unrelated save keeps the list", async () => {
  await mount([withRoutes]);
  await click(button("Details for Example OVPN"));
  const labels = [...document.querySelectorAll("label.field > span")].map(
    (el) => el.textContent,
  );
  expect(labels).not.toContain("Additional IPv4 routes");
  await edit("Name", "Renamed OVPN");
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    profile: {
      kind: "ovpn",
      name: "Renamed OVPN",
      networks: ["192.0.2.0/24", "198.51.100.0/24"],
    },
  });
});

test("Switching from SSL to OVPN on Linux does not turn the SSL network list into OpenVPN routes", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([
    {
      ...existing,
      profile: {
        ...existing.profile,
        kind: "ssl",
        networks: ["10.20.0.0/24"],
      },
    },
  ]);
  await click(button("Details for Example OVPN"));
  await selectKind("ovpn");
  expect(field("Additional IPv4 routes").value).toBe("");
  await chooseFile(content);
  expect(button("Save").disabled).toBe(false);
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    profile: { kind: "ovpn", networks: [] },
  });
});

test("Switching an OVPN profile to SSL on Linux does not apply its routes to the SSL list", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([withRoutes]);
  await click(button("Details for Example OVPN"));
  await selectKind("ssl");
  expect(field("Networks").value).toBe("");
  // SSL keeps its own gateway, starting empty like its networks.
  expect(field("Gateway").value).toBe("");
  await edit("Gateway", "vpn.example.test");
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    profile: { kind: "ssl", networks: [] },
  });
});

test("Outside Linux a profile converted to OVPN does not inherit the previous networks", async () => {
  await mount([
    {
      ...existing,
      profile: {
        ...existing.profile,
        kind: "ssl",
        networks: ["10.20.0.0/24"],
      },
    },
  ]);
  await click(button("Details for Example OVPN"));
  await selectKind("ovpn");
  await chooseFile(content);
  expect(button("Save").disabled).toBe(false);
  await click(button("Save"));
  const save = commands.find((command) => command.type === "save_profile");
  expect(save).toMatchObject({
    profile: { kind: "ovpn", networks: [] },
  });
});

test("pt-BR shows the localized additional-routes label on Linux", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([withRoutes], "pt-BR");
  await click(button("Detalhes de Example OVPN"));
  expect(field("Rotas IPv4 adicionais").value).toBe(
    "192.0.2.0/24, 198.51.100.0/24",
  );
});

test("The additional-routes draft feeds the navigation guard", async () => {
  document.documentElement.dataset.platform = "linux";
  await mount([withRoutes]);
  await click(button("Details for Example OVPN"));
  // Control: an untouched form navigates away without the discard dialog.
  await click(button("Back"));
  expect(document.querySelector("dialog")).toBeNull();
  await click(button("Details for Example OVPN"));
  await edit("Additional IPv4 routes", "203.0.113.0/24");
  await click(button("Back"));
  expect(document.querySelector("dialog")).not.toBeNull();
  expect(document.body.textContent).toContain("Discard changes?");
  await click(button("Keep editing"));
  expect(document.querySelector("dialog")).toBeNull();
  expect(field("Additional IPv4 routes").value).toBe("203.0.113.0/24");
});

function helpTrigger(label: string): HTMLElement | null {
  return document.querySelector(`.help-trigger[aria-label="${label}"]`);
}

function tooltip(): HTMLElement | null {
  return document.querySelector('[role="tooltip"]');
}

/** Opens the passive Help the way the component opens it for a reader: the
 * pointer entering the trigger (React synthesizes pointerenter from both the
 * direct event and the bubbling pointerover). */
async function openHelp(trigger: HTMLElement) {
  await act(async () => {
    trigger.dispatchEvent(new PointerEvent("pointerenter"));
    trigger.dispatchEvent(new PointerEvent("pointerover", { bubbles: true }));
  });
}

async function closeHelpWithEscape() {
  await act(async () => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", {
        key: "Escape",
        bubbles: true,
        cancelable: true,
      }),
    );
  });
}

for (const [
  locale,
  connecting,
  status,
  approval,
  cancel,
  off,
  connected,
  rejected,
  refused,
  detailsLabel,
  backLabel,
] of [
  [
    "en-US",
    "Connecting…",
    "Waiting for approval",
    "If your certificate app asks for approval, confirm it there.",
    "Cancel",
    "Disconnected",
    "Connected",
    "Could not connect",
    "Certificate authentication was rejected.",
    "Details for Example OVPN",
    "Back",
  ],
  [
    "pt-BR",
    "Conectando…",
    "Aguardando aprovação",
    "Se o app do seu certificado pedir aprovação, confirme por lá.",
    "Cancelar",
    "Desligado",
    "Conectado",
    "Não conectou",
    "A autenticação por certificado foi recusada.",
    "Detalhes de Example OVPN",
    "Voltar",
  ],
] as const) {
  test(`OVPN approval wait starts neutral with an immediate Cancel and passive help with no timer in ${locale}`, async () => {
    const clock = installClock();
    try {
      await mount([{ ...existing, state: "awaiting_approval" }], locale);
      // Without proof of a delivered phone request the card stays plain
      // connecting from the first instant: no approval label, no approval
      // text injected, and the passive Help closed.
      expect(document.body.textContent).toContain(connecting);
      expect(document.body.textContent).not.toContain(status);
      expect(document.body.textContent).not.toContain(approval);
      expect(helpTrigger(approval)).not.toBeNull();
      expect(tooltip()).toBeNull();
      // The presentation timer is gone: nothing is armed, so nothing can
      // rewrite the card while the signature stays pending.
      expect(clock.holds()).toEqual([]);
      expect(button(`Example OVPN: ${connecting}`).disabled).toBe(false);
      expect(
        button(`Example OVPN: ${connecting}`).getAttribute("aria-disabled"),
      ).toBe("true");
      const cancelButton = button(cancel);
      expect(cancelButton.querySelector("svg")).not.toBeNull();
      await click(cancelButton);
      expect(commands).toContainEqual({
        type: "disconnect",
        id: existing.profile.id,
      });
      expect(document.querySelector("dialog")).toBeNull();
    } finally {
      clock.restore();
    }
  });
  test(`OVPN the passive help opens by pointer or focus and closes with Escape in ${locale}`, async () => {
    await mount([{ ...existing, state: "awaiting_approval" }], locale);
    const trigger = helpTrigger(approval);
    if (!trigger) throw new Error("Passive help missing");
    expect(tooltip()).toBeNull();
    await openHelp(trigger);
    expect(tooltip()?.textContent).toContain(approval);
    await closeHelpWithEscape();
    expect(tooltip()).toBeNull();
    await act(async () => {
      trigger.focus();
      trigger.dispatchEvent(new Event("focusin", { bubbles: true }));
    });
    expect(tooltip()?.textContent).toContain(approval);
  });
  test(`OVPN leaving the wait and a new wait never inherit an open hint in ${locale}`, async () => {
    await mount([{ ...existing, state: "awaiting_approval" }], locale);
    const trigger = helpTrigger(approval);
    if (!trigger) throw new Error("Passive help missing");
    await openHelp(trigger);
    expect(tooltip()).not.toBeNull();
    pushVpns([{ ...existing, state: "off" }]);
    await click(button(cancel));
    expect(commands).toContainEqual({
      type: "disconnect",
      id: existing.profile.id,
    });
    expect(document.body.textContent).toContain(off);
    expect(helpTrigger(approval)).toBeNull();
    expect(tooltip()).toBeNull();
    pushVpns([{ ...existing, state: "awaiting_approval" }]);
    await click(button(`Example OVPN: ${off}`));
    expect(
      commands.filter((command) => command.type === "connect"),
    ).toHaveLength(1);
    expect(document.body.textContent).toContain(connecting);
    expect(document.body.textContent).not.toContain(status);
    expect(document.body.textContent).not.toContain(approval);
    // A fresh wait offers the help again, closed: no inherited open hint.
    expect(helpTrigger(approval)).not.toBeNull();
    expect(tooltip()).toBeNull();
  });
  test(`OVPN a republication of the same wait keeps the card neutral and passive in ${locale}`, async () => {
    const clock = installClock();
    try {
      await mount([{ ...existing, state: "awaiting_approval" }], locale);
      expect(clock.holds()).toEqual([]);
      pushVpns([
        {
          ...existing,
          state: "awaiting_approval",
          log: [{ timestamp: 1764597000000, state: "awaiting_approval" }],
        },
      ]);
      await click(button(cancel));
      // The republication reached the card and changed nothing observable.
      expect(document.body.textContent).toContain(connecting);
      expect(document.body.textContent).not.toContain(status);
      expect(document.body.textContent).not.toContain(approval);
      expect(helpTrigger(approval)).not.toBeNull();
      expect(tooltip()).toBeNull();
      expect(clock.holds()).toEqual([]);
    } finally {
      clock.restore();
    }
  });
  test(`OVPN connecting without an approval wait arms no timer and offers no help in ${locale}`, async () => {
    const clock = installClock();
    try {
      await mount([{ ...existing, state: "connecting" }], locale);
      expect(clock.holds()).toEqual([]);
      expect(document.body.textContent).toContain(connecting);
      expect(document.body.textContent).not.toContain(approval);
      expect(helpTrigger(approval)).toBeNull();
      expect(button(cancel).querySelector("svg")).not.toBeNull();
    } finally {
      clock.restore();
    }
  });
  // Post-limit matrix over the states the Linux backend really emits after
  // an approval wait (src/connection/ovpn/session.rs, controller/linux/
  // ovpn.rs): success -> connected, cancel -> off; a refusal and a window
  // expiration both surface as SignError::Canceled and reach the UI as
  // credentials_rejected with failure invalid_secret/tunnel, so the two
  // rows below are the same snapshot reached through different backends —
  // the card cannot tell them apart and must not pretend to. The open hint
  // leaves the DOM with the wait in every one of them.
  for (const [outcome, next, label, notice] of [
    ["a connected tunnel", { state: "connected" }, connected, null],
    ["a cancellation", { state: "off" }, off, null],
    [
      "a refusal",
      {
        state: "credentials_rejected",
        failure: { code: "invalid_secret", step: "tunnel" },
      },
      rejected,
      refused,
    ],
    [
      "an expired approval window",
      {
        state: "credentials_rejected",
        failure: { code: "invalid_secret", step: "tunnel" },
      },
      rejected,
      refused,
    ],
  ] as const) {
    test(`OVPN the passive help leaves the DOM when the wait ends with ${outcome} in ${locale}`, async () => {
      await mount([{ ...existing, state: "awaiting_approval" }], locale);
      const trigger = helpTrigger(approval);
      if (!trigger) throw new Error("Passive help missing");
      // The hint is open when the wait ends: it must not outlive the card.
      await openHelp(trigger);
      expect(tooltip()).not.toBeNull();
      pushVpns([{ ...existing, ...next }]);
      await click(button(cancel));
      expect(helpTrigger(approval)).toBeNull();
      expect(tooltip()).toBeNull();
      expect(document.body.textContent).not.toContain(approval);
      expect(document.body.textContent).not.toContain(status);
      // The switch keeps carrying the state in its accessible name; with a
      // Notice the card shows no status line, so that name is the only
      // place the state label is audible.
      expect(button(`Example OVPN: ${label}`)).toBeDefined();
      if (notice) {
        // The refusal or expiry surfaces as the card's own Notice; the
        // status line is gone with the wait, the notice carries the state.
        expect(document.querySelector(".notice")?.textContent).toContain(
          notice,
        );
      } else {
        expect(document.body.textContent).toContain(label);
      }
    });
  }
  test(`OVPN closing the card discards the open hint and a reopened card waits neutrally in ${locale}`, async () => {
    await mount([{ ...existing, state: "awaiting_approval" }], locale);
    const trigger = helpTrigger(approval);
    if (!trigger) throw new Error("Passive help missing");
    await openHelp(trigger);
    expect(tooltip()).not.toBeNull();
    await click(button(detailsLabel));
    // The card unmounts with the panel view: the hint and its open portal
    // die with it, and the reopened card shows the help closed again.
    expect(tooltip()).toBeNull();
    expect(helpTrigger(approval)).toBeNull();
    await click(button(backLabel));
    expect(helpTrigger(approval)).not.toBeNull();
    expect(tooltip()).toBeNull();
    expect(document.body.textContent).toContain(connecting);
    expect(document.body.textContent).not.toContain(status);
    expect(document.body.textContent).not.toContain(approval);
  });
  test(`A non-OVPN profile reaching awaiting keeps its label and gets no help in ${locale}`, async () => {
    await mount(
      [
        {
          ...existing,
          profile: { ...existing.profile, kind: "ipsec" },
          state: "awaiting_approval",
        },
      ],
      locale,
    );
    expect(document.body.textContent).toContain(status);
    expect(document.body.textContent).not.toContain(approval);
    expect(helpTrigger(approval)).toBeNull();
  });
}

test("macOS starts with an empty module and accepts both library suffixes", async () => {
  await mount();
  await click(button("Add VPN"));
  const option = [...document.querySelectorAll("button")].find((el) =>
    el.textContent?.startsWith("OpenVPN"),
  );
  if (!option) throw new Error("Missing OpenVPN option");
  await click(option);
  expect(field("PKCS#11 module").value).toBe("");
  for (const path of ["/fixture/token.so", "/fixture/token.dylib"]) {
    await edit("PKCS#11 module", path);
    await click(button("List certificates"));
    expect(commands.at(-1)).toEqual({
      type: "list_certificates",
      module: path,
    });
  }
  for (const path of [
    "relative.so",
    "/fixture/../token.dylib",
    "/fixture/token",
  ]) {
    await edit("PKCS#11 module", path);
    expect(button("List certificates").disabled).toBe(true);
  }
});

for (const [locale, expected] of [
  [
    "en-US",
    "The VPN client is unavailable or this profile type is not supported on this platform.",
  ],
  [
    "pt-BR",
    "O cliente de VPN está indisponível ou este tipo de perfil não é compatível com esta plataforma.",
  ],
] as const) {
  test(`${locale}: unsupported OVPN is shown without claiming a tunnel`, async () => {
    await mount([{ ...existing, state: "missing_program" }], locale);
    expect(document.body.textContent).toContain(expected);
    expect(commands.some((command) => command.type === "connect")).toBe(false);
  });
}
