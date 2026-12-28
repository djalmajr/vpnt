import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { T } from "./components/common";
import { translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { blankProfile } from "./profileDefaults";
import { defaultPreferences } from "./settings";

/**
 * VPT-133/VPT-135: the demo renders only what the demo does. These tests go
 * through the production path — the real `App` with the real command flow and
 * the real catalogs — because the demo gates live in the screens the app
 * dispatches, not in helpers the tests could copy.
 */

const VPN_NAME = "FixtureVPN";
const fixture: VpnView = {
  profile: {
    ...blankProfile("ipsec"),
    name: VPN_NAME,
    gateway: "vpn.example.test",
    probeHost: "192.0.2.1",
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
// test file in the process (same reason as ovpnProfile.test.tsx).
let App: typeof import("./App").App;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let commands: Command[];
let snapshot: Snapshot;
let saveGate: Promise<void> | undefined;
let releaseSave: (() => void) | undefined;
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
    saveGate = undefined;
    releaseSave = undefined;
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

async function mount(options: {
  demo: boolean;
  vpns?: VpnView[];
  locale?: "en-US" | "pt-BR";
  linux?: boolean;
  helper?: Snapshot["helper"];
  enrollment?: Snapshot["enrollment"];
}) {
  commands = [];
  snapshot = {
    version: "0.4.0",
    componentVersion: "1.0.0",
    demo: options.demo,
    helper: options.helper ?? "installed",
    preferences: defaultPreferences,
    vpns: options.vpns ?? [],
    ...(options.enrollment === undefined
      ? {}
      : { enrollment: options.enrollment }),
  };
  if (options.linux) document.documentElement.dataset.platform = "linux";
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: options.locale ?? "en-US", theme: "light" }),
  );
  globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    commands.push(command);
    // A held save/removal keeps the form/dialog in its pending state so the
    // pending hints are observable through the real dispatch.
    if (
      saveGate &&
      (command.type === "save_profile" || command.type === "remove_profile")
    )
      await saveGate;
    return Response.json({ id, snapshot });
  }) as typeof fetch;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
  return container;
}

function byLabel(label: string): HTMLElement {
  const found = [...document.querySelectorAll("button")].find(
    (el) =>
      el.getAttribute("aria-label") === label ||
      el.textContent?.trim() === label,
  );
  if (!found) throw new Error(`No button: ${label}`);
  return found;
}

function labels(): Set<string> {
  return new Set(
    [...document.querySelectorAll("button")].map(
      (el) => el.getAttribute("aria-label") ?? el.textContent?.trim() ?? "",
    ),
  );
}

async function click(element: HTMLElement) {
  await act(async () => element.click());
}

function holdSave() {
  saveGate = new Promise<void>((resolve) => {
    releaseSave = resolve;
  });
}

for (const locale of ["en-US", "pt-BR"] as const) {
  const t: T = (key, values) => translate(locale, key, values);

  test(`${locale}: demo — o formulário do perfil não mostra a dica de administrador`, async () => {
    const host = await mount({ demo: true, vpns: [fixture], locale });
    // The demo surface is the one under test, not a real one.
    expect(host.querySelector(".demo-label")).not.toBeNull();
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    expect(host.querySelector("form")).not.toBeNull();
    expect(host.textContent).toContain(t("save"));
    expect(host.textContent).not.toContain(t("saveRequiresAdmin"));
    expect(host.textContent).not.toContain(t("adminPending"));
  });

  test(`${locale}: demo — Preferências mostra o status do componente sem ações`, async () => {
    const host = await mount({ demo: true, vpns: [fixture], locale });
    await click(byLabel(t("preferences")));
    // The row keeps its status text.
    expect(host.textContent).toContain(t("helperInstalled"));
    expect(host.textContent).toContain(t("installedHint"));
    // The installed version is status text and stays (design/components.md);
    // no Install/Remove action and no enrollment action.
    expect(host.querySelector(".component-version")?.textContent).toBe("1.0.0");
    expect(host.querySelector(".component-remove")).toBeNull();
    expect(host.querySelector(".component-install")).toBeNull();
    const shown = labels();
    for (const action of [t("remove"), t("install"), t("enroll"), t("update")])
      expect(shown.has(action)).toBe(false);
  });

  test(`${locale}: demo — enrollment no snapshot não cria ação de enrolamento`, async () => {
    const host = await mount({
      demo: true,
      vpns: [fixture],
      locale,
      enrollment: "required",
    });
    await click(byLabel(t("preferences")));
    expect(host.textContent).not.toContain(t("enrollBanner"));
    expect(host.querySelector(".component-install")).toBeNull();
    expect(host.textContent).toContain(t("helperInstalled"));
  });

  test(`${locale}: real macOS — a dica de administrador e a ação de remover permanecem`, async () => {
    const host = await mount({ demo: false, vpns: [fixture], locale });
    expect(host.querySelector(".demo-label")).toBeNull();
    await click(byLabel(t("preferences")));
    expect(host.textContent).toContain(t("helperInstalled"));
    expect(host.querySelector(".component-remove")).not.toBeNull();
    expect(host.querySelector(".component-install")).toBeNull();
    expect(host.querySelector(".component-version")).not.toBeNull();
  });

  test(`${locale}: real macOS — o perfil mostra saveRequiresAdmin`, async () => {
    const host = await mount({ demo: false, vpns: [fixture], locale });
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    expect(host.querySelector("form")).not.toBeNull();
    expect(host.textContent).toContain(t("saveRequiresAdmin"));
    expect(host.textContent).not.toContain(t("adminPending"));
  });

  test(`${locale}: real — componente ausente mantém o botão de instalar`, async () => {
    const host = await mount({
      demo: false,
      vpns: [fixture],
      locale,
      helper: "missing",
    });
    await click(byLabel(t("preferences")));
    expect(host.querySelector(".component-install")).not.toBeNull();
    expect(host.querySelector(".component-remove")).toBeNull();
    expect(labels().has(t("install"))).toBe(true);
  });

  test(`${locale}: o estado vazio nomeia os três tipos do seletor`, async () => {
    const host = await mount({ demo: true, vpns: [], locale });
    expect(host.textContent).toContain(t("emptyTitle"));
    expect(host.textContent).toContain(t("emptyHint"));
    // The same type names the picker offers, read from the real catalogs.
    for (const kind of ["ipsec", "ssl", "ovpn"] as const)
      expect(t("emptyHint")).toContain(t(kind));
  });
}

for (const locale of ["en-US", "pt-BR"] as const) {
  const t: T = (key, values) => translate(locale, key, values);

  for (const linux of [false, true])
    test(`${locale}: demo ${linux ? "Linux" : "macOS"} — salvar mostra savePending, nunca o texto de administrador`, async () => {
      const host = await mount({ demo: true, vpns: [fixture], locale, linux });
      await click(byLabel(t("profileDetails", { name: VPN_NAME })));
      expect(host.textContent).not.toContain(t("savePending"));
      expect(host.textContent).not.toContain(t("saveRequiresAdmin"));

      holdSave();
      await click(byLabel(t("save")));
      expect(host.querySelector("form")?.getAttribute("aria-busy")).toBe(
        "true",
      );
      expect(host.textContent).toContain(t("savePending"));
      expect(host.textContent).not.toContain(t("adminPending"));
      expect(host.textContent).not.toContain(t("saveRequiresAdmin"));

      await act(async () => {
        releaseSave?.();
        await saveGate;
      });
    });

  test(`${locale}: real Linux — a dica fica quieta e só mostra savePending ao salvar`, async () => {
    const host = await mount({
      demo: false,
      vpns: [fixture],
      locale,
      linux: true,
    });
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    expect(host.textContent).not.toContain(t("saveRequiresAdmin"));
    expect(host.textContent).not.toContain(t("savePending"));
    expect(host.textContent).not.toContain(t("adminPending"));

    holdSave();
    await click(byLabel(t("save")));
    expect(host.querySelector("form")?.getAttribute("aria-busy")).toBe("true");
    expect(host.textContent).toContain(t("savePending"));
    expect(host.textContent).not.toContain(t("saveRequiresAdmin"));
    expect(host.textContent).not.toContain(t("adminPending"));

    await act(async () => {
      releaseSave?.();
      await saveGate;
    });
    // The save went through the real command dispatch.
    expect(commands.some((command) => command.type === "save_profile")).toBe(
      true,
    );
  });
}

for (const locale of ["en-US", "pt-BR"] as const) {
  const t: T = (key, values) => translate(locale, key, values);

  test(`${locale}: demo — a remoção em andamento mostra o texto pendente simples`, async () => {
    const host = await mount({ demo: true, vpns: [fixture], locale });
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    await click(byLabel(t("removeVpn")));
    expect(host.textContent).toContain(t("removeTitle", { name: VPN_NAME }));
    expect(host.textContent).toContain(t("removeHint"));
    holdSave();
    await click(byLabel(t("remove")));
    expect(
      document.querySelector(".danger-fill")?.getAttribute("aria-busy"),
    ).toBe("true");
    expect(host.textContent).toContain(t("removePending"));
    expect(host.textContent).not.toContain(t("adminPending"));
    await act(async () => {
      releaseSave?.();
      await saveGate;
    });
    // The removal went through the real command dispatch and closed the dialog.
    expect(commands.some((command) => command.type === "remove_profile")).toBe(
      true,
    );
    expect(host.textContent).not.toContain(
      t("removeTitle", { name: VPN_NAME }),
    );
  });

  test(`${locale}: real macOS — a remoção em andamento mostra adminPending`, async () => {
    const host = await mount({ demo: false, vpns: [fixture], locale });
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    await click(byLabel(t("removeVpn")));
    expect(host.textContent).toContain(t("removeHint"));
    holdSave();
    await click(byLabel(t("remove")));
    expect(host.textContent).toContain(t("adminPending"));
    expect(host.textContent).not.toContain(t("removePending"));
    await act(async () => {
      releaseSave?.();
      await saveGate;
    });
    expect(commands.some((command) => command.type === "remove_profile")).toBe(
      true,
    );
  });

  test(`${locale}: real Linux — a remoção em andamento mantém removePending`, async () => {
    const host = await mount({
      demo: false,
      vpns: [fixture],
      locale,
      linux: true,
    });
    await click(byLabel(t("profileDetails", { name: VPN_NAME })));
    await click(byLabel(t("removeVpn")));
    expect(host.textContent).toContain(t("removeHint"));
    holdSave();
    await click(byLabel(t("remove")));
    expect(host.textContent).toContain(t("removePending"));
    expect(host.textContent).not.toContain(t("adminPending"));
    await act(async () => {
      releaseSave?.();
      await saveGate;
    });
    expect(commands.some((command) => command.type === "remove_profile")).toBe(
      true,
    );
  });
}
