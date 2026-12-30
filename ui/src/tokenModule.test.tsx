import { afterAll, afterEach, beforeAll, expect, jest, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* The token-module failure on the mounted App: the card names the reason,
   and the Log screen opened from the card's own action names it too. */

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
const ownKeys = (): (string | symbol)[] => Reflect.ownKeys(globalThis);
let globalsBefore: Map<string | symbol, PropertyDescriptor | undefined>;
let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let originalFetch: typeof fetch;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let snapshot: Snapshot;

const NOW = 1_800_000_000;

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
    jest.useRealTimers();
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

function droppedVpn(
  code: "token_module_missing" | "token_module_refused",
): VpnView {
  return {
    profile: {
      id: "token-fixture",
      name: "Token VPN",
      kind: "ovpn",
      gateway: "vpn.example.test",
      username: "fixture",
      networks: [],
      port: 443,
      certificate: "",
      probeHost: "192.0.2.1",
      probePort: 8443,
      probeMethod: "tcp",
      ovpn: {
        module: "/fixture/token.so",
        certificateId: "01",
        tls: "any",
      },
    },
    state: "dropped",
    cleaning: false,
    cleanupVerifying: false,
    hasPassword: false,
    hasPsk: false,
    log: [
      {
        timestamp: NOW,
        state: "dropped",
        failure: { code, step: "tunnel" },
      },
    ],
    failure: { code, step: "tunnel" },
  };
}

async function mount(
  code: "token_module_missing" | "token_module_refused",
  locale: "pt-BR" | "en-US",
) {
  jest.useFakeTimers({ now: NOW * 1000 });
  snapshot = {
    version: "0.6.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [droppedVpn(code)],
    update: undefined,
  };
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale, theme: "light" }),
  );
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const { id } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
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

const button = (name: string) => {
  const found = [
    ...document.querySelectorAll<HTMLButtonElement>("button"),
  ].find(
    (item) => (item.getAttribute("aria-label") ?? item.textContent) === name,
  );
  if (!found) throw new Error(`no button ${name}`);
  return found;
};

for (const locale of ["pt-BR", "en-US"] as const) {
  for (const [code, key] of [
    ["token_module_missing", "tokenModuleMissing"],
    ["token_module_refused", "tokenModuleRefused"],
  ] as const) {
    test(`${locale} ${code}: card names the reason and the Log opened from it does too`, async () => {
      await mount(code, locale);
      const t = (
        k: Parameters<typeof translate>[1],
        values?: Record<string, string | number>,
      ) => translate(locale, k, values);
      const body = document.body.textContent ?? "";
      expect(body).toContain(t(key));
      expect(body).not.toContain(
        t(
          key === "tokenModuleMissing"
            ? "tokenModuleRefused"
            : "tokenModuleMissing",
        ),
      );
      expect(body).not.toContain(t("failedAtHint", { step: t("step.tunnel") }));
      await act(async () => button(t("viewLog")).click());
      const log = document.querySelector(".log-lines")?.textContent ?? "";
      expect(log).toContain(
        `${t("state.dropped")} · ${t("step.tunnel")} · ${t(key)}`,
      );
    });
  }
}
