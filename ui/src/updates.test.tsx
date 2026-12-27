import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  setSystemTime,
  test,
} from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { Command, Snapshot, UpdateView, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* The notice of a new version and the Updates group, on the mounted App over a
   mocked bridge: the test plays the host and builds each snapshot. */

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
let commands: Command[];
let snapshot: Snapshot;
/** Answers a command of the screen: an error code, or nothing for success. */
let host: (command: Command) => Promise<string | undefined>;

const NOW = 1_800_000_000;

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
  hasPassword: true,
  hasPsk: true,
  log: [],
};
const current: UpdateView = {
  mode: "notify",
  status: "current",
  checkedAt: NOW - 12 * 60,
  notice: false,
};
const available: UpdateView = {
  ...current,
  status: "available",
  latest: "0.6.1",
  notice: true,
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
    setSystemTime();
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

async function mount(
  update: UpdateView | undefined,
  locale: "pt-BR" | "en-US" = "en-US",
) {
  setSystemTime(new Date(NOW * 1000));
  commands = [];
  host = async () => undefined;
  snapshot = {
    version: "0.6.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns: [vpn],
    update,
  };
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale, theme: "light" }),
  );
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    let error: string | undefined;
    if (command.type !== "get_snapshot") {
      commands.push(command);
      error = await host(command);
    }
    return new Response(
      JSON.stringify(error ? { id, error } : { id, snapshot }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;
  container = document.createElement("div");
  container.id = "root";
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
}

/** The app reads the snapshot again every 500 ms. */
async function publish(update: UpdateView) {
  snapshot = { ...snapshot, update };
  await act(() => Bun.sleep(600));
}

const all = <E extends Element>(selector: string) => [
  ...document.querySelectorAll<E & HTMLElement>(selector),
];
const button = (name: string) => {
  const found = all<HTMLButtonElement>("button").find(
    (item) => (item.getAttribute("aria-label") ?? item.textContent) === name,
  );
  if (!found) throw new Error(`no button ${name}`);
  return found;
};
const click = (element: HTMLElement) => act(async () => element.click());
const openPreferences = (name = "Preferences") => click(button(name));
const headings = () => all("h2").map((item) => item.textContent);
const notices = () => all(".notice").map((item) => item.textContent);
const errors = () => all('[role="alert"]').map((item) => item.textContent);
const mode = (name = "When a new version is out") => {
  const found = document.querySelector<HTMLSelectElement>(
    `select[aria-label="${name}"]`,
  );
  if (!found) throw new Error("no mode select");
  return found;
};
const choose = (value: string) =>
  act(async () => {
    const select = mode();
    select.value = value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
/** Title, hint and button of the second row of the group. */
const row = () => {
  const found = all(".setting-row").find((item) =>
    /^(Version|Versão) /.test(item.textContent ?? ""),
  );
  return [".setting-label", "small", "button"].map(
    (selector) => found?.querySelector(selector)?.textContent,
  );
};

const STATES: [string, UpdateView, string[], string[]][] = [
  [
    "idle",
    { mode: "notify", status: "idle", notice: false },
    ["Ainda não conferida", "Verificar agora"],
    ["Not checked yet", "Check now"],
  ],
  [
    "checking",
    { ...current, status: "checking" },
    ["Verificando…", "Verificar agora"],
    ["Checking…", "Check now"],
  ],
  [
    "current",
    current,
    ["Em dia, conferida há 12 min", "Verificar agora"],
    ["Up to date, checked 12 min ago", "Check now"],
  ],
  [
    "available",
    { ...available, notice: false },
    ["0.6.1 disponível", "Ver a versão"],
    ["0.6.1 is available", "View release"],
  ],
  [
    "failed",
    { ...current, status: "failed" },
    ["Não foi possível verificar", "Verificar agora"],
    ["Couldn't check", "Check now"],
  ],
];

describe("Updates group", () => {
  test.each(STATES)("shows %s in both languages", async (_, update, pt, en) => {
    await mount(update, "pt-BR");
    await openPreferences("Preferências");
    expect(row()).toEqual(["Versão 0.6.0", ...pt]);
    expect(headings().slice(0, 3)).toEqual([
      "Geral",
      "Atualizações",
      "Teste do túnel",
    ]);
    expect(
      [...mode("Ao sair versão nova").options].map((item) => item.text),
    ).toEqual(["Avisar", "Não verificar"]);
    await act(async () => root?.unmount());
    container?.remove();

    await mount(update, "en-US");
    await openPreferences();
    expect(row()).toEqual(["Version 0.6.0", ...en]);
    expect(headings().slice(0, 3)).toEqual([
      "General",
      "Updates",
      "Tunnel test",
    ]);
    expect([...mode().options].map((item) => item.text)).toEqual([
      "Notify me",
      "Don't check",
    ]);
  });

  test.each([
    [0, "0 s"],
    [59, "59 s"],
    [60, "1 min"],
    [3_599, "59 min"],
    [3_600, "1 h"],
    [86_399, "23 h"],
    [86_400, "1 d"],
    // The clock of the computer moved back.
    [-90, "0 s"],
  ])("a check %d seconds old reads %s", async (age, text) => {
    await mount({ ...current, checkedAt: NOW - age });
    await openPreferences();
    expect(row()[1]).toBe(`Up to date, checked ${text} ago`);
  });

  test("a finished check without a time claims no age", async () => {
    await mount({ ...current, checkedAt: undefined });
    await openPreferences();
    expect(row()[1]).toBe("Not checked yet");
  });

  test("the age moves on while the snapshot stays the same", async () => {
    await mount({ ...current, checkedAt: NOW - 59 });
    await openPreferences();
    expect(row()[1]).toBe("Up to date, checked 59 s ago");
    setSystemTime(new Date((NOW + 61) * 1000));
    await act(() => Bun.sleep(1_100));
    expect(row()[1]).toBe("Up to date, checked 2 min ago");
  });

  test.each([
    ["idle", "check_update"],
    ["current", "check_update"],
    ["failed", "check_update"],
    ["available", "open_release"],
  ] as const)("the button of %s sends %s", async (status, type) => {
    await mount({ ...available, notice: false, status });
    await openPreferences();
    await click(button(status === "available" ? "View release" : "Check now"));
    expect(commands).toEqual([{ type }]);
  });

  test("a check keeps the focus and refuses a second one until the answer", async () => {
    await mount(current);
    await openPreferences();
    const check = button("Check now");
    expect(check.getAttribute("aria-disabled")).toBeNull();
    check.focus();
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, status: "checking" } };
      return undefined;
    };
    await click(check);
    expect(row()[1]).toBe("Checking…");
    expect(check.getAttribute("aria-disabled")).toBe("true");
    expect(document.activeElement).toBe(check);
    await click(check);
    expect(commands).toEqual([{ type: "check_update" }]);

    await publish({ ...available, notice: false });
    expect(row().slice(1)).toEqual(["0.6.1 is available", "View release"]);
    expect(check.getAttribute("aria-disabled")).toBeNull();
    expect(document.activeElement).toBe(check);
  });

  test("the mode is busy while it is saved and then shows the snapshot", async () => {
    await mount(current);
    await openPreferences();
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await choose("off");
    expect(commands).toEqual([{ type: "set_update_mode", mode: "off" }]);
    expect(mode().disabled).toBe(true);
    expect(mode().getAttribute("aria-busy")).toBe("true");
    expect(mode().value).toBe("notify");
    snapshot = { ...snapshot, update: { ...current, mode: "off" } };
    await act(async () => gate.resolve(undefined));
    expect(mode().disabled).toBe(false);
    expect(mode().getAttribute("aria-busy")).toBeNull();
    expect(mode().value).toBe("off");
  });

  test("the mode waits while another preference is saved", async () => {
    await mount(current);
    await openPreferences();
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await click(button("Open at login"));
    expect(mode().disabled).toBe(true);
    await act(async () => gate.resolve(undefined));
    expect(mode().disabled).toBe(false);
  });

  test.each([
    ["preferences_unavailable", "Could not save the preferences."],
    [
      "backend_unavailable",
      "The change was not confirmed. It may still be applied.",
    ],
  ])(
    "a mode refused with %s shows the error and goes back",
    async (code, text) => {
      await mount(current);
      await openPreferences();
      host = async () => code;
      await choose("off");
      expect(errors()).toEqual([text]);
      expect(mode().value).toBe("notify");
      expect(mode().disabled).toBe(false);
    },
  );

  test("a refused check shows the error of the screen", async () => {
    await mount(current);
    await openPreferences();
    host = async () => "unavailable";
    await click(button("Check now"));
    expect(errors()).toEqual(["Could not complete the action."]);
    expect(row()[1]).toBe("Up to date, checked 12 min ago");
  });

  test("without updates in the snapshot there is no group and no notice", async () => {
    await mount(undefined);
    expect(notices()).toEqual([]);
    await openPreferences();
    expect(headings().slice(0, 2)).toEqual(["General", "Tunnel test"]);
    expect(row()).toEqual([undefined, undefined, undefined]);
  });
});

describe("notice of a new version", () => {
  test.each([
    ["pt-BR", "VPN Tray 0.6.1 disponível", "Ver a versão", "Depois"],
    ["en-US", "VPN Tray 0.6.1 is available", "View release", "Later"],
  ] as const)(
    "in %s comes before the cards, with its two actions in order",
    async (locale, title, open, later) => {
      await mount(available, locale);
      const notice = document.querySelector(".notice");
      expect(notice?.querySelector("strong")?.textContent).toBe(title);
      expect(
        [...(notice?.querySelectorAll("button") ?? [])].map((item) => [
          item.textContent,
          item.className,
        ]),
      ).toEqual([
        [open, "primary"],
        [later, ""],
      ]);
      expect(notice?.previousElementSibling?.tagName).toBe("HEADER");
      expect(notice?.nextElementSibling?.classList.contains("vpn-card")).toBe(
        true,
      );

      await click(button(open));
      await click(button(later));
      expect(commands).toEqual([
        { type: "open_release" },
        { type: "snooze_update", version: "0.6.1" },
      ]);
    },
  );

  test("a hidden version stays hidden through a late answer, and a newer one shows", async () => {
    await mount({ ...available, status: "checking" });
    expect(notices()).toHaveLength(1);
    host = async () => {
      snapshot = {
        ...snapshot,
        update: { ...available, status: "checking", notice: false },
      };
      return undefined;
    };
    await click(button("Later"));
    expect(notices()).toEqual([]);
    await publish({ ...available, notice: false });
    expect(notices()).toEqual([]);
    await publish({ ...available, latest: "0.6.2" });
    expect(notices()).toEqual(["VPN Tray 0.6.2 is availableView releaseLater"]);
  });

  test("Later moves the focus to the first control of the panel", async () => {
    await mount(available);
    host = async () => {
      snapshot = { ...snapshot, update: { ...available, notice: false } };
      return undefined;
    };
    button("Later").focus();
    await click(button("Later"));
    expect(notices()).toEqual([]);
    expect(document.activeElement).toBe(button("Preferences"));
  });

  test("a notice that leaves by itself does not take the focus from another control", async () => {
    await mount(available);
    const card = button("Details for Fixture VPN");
    card.focus();
    await publish({ ...available, notice: false });
    expect(notices()).toEqual([]);
    expect(document.activeElement).toBe(card);
  });

  test("a refused Later keeps the notice and its focus, and shows the error", async () => {
    await mount(available);
    host = async () => "unavailable";
    const later = button("Later");
    later.focus();
    await click(later);
    expect(errors()).toEqual(["Could not complete the action."]);
    expect(button("Later")).toBe(later);
    expect(document.activeElement).toBe(later);
  });

  test("is announced once, politely, and does not take the focus", async () => {
    await mount(current);
    const region = document.querySelector('[role="status"]');
    if (!region) throw new Error("no live region");
    expect(region.textContent).toBe("");
    const spoken: (string | null)[] = [];
    const observer = new MutationObserver(() =>
      spoken.push(region.textContent),
    );
    observer.observe(region, {
      childList: true,
      characterData: true,
      subtree: true,
    });
    const card = button("Details for Fixture VPN");
    card.focus();

    await publish(available);
    expect(document.activeElement).toBe(card);
    // Neither a new check nor another screen says it again.
    await publish({ ...available, status: "checking" });
    await openPreferences();
    await click(button("Back"));
    expect(notices()).toHaveLength(1);
    observer.disconnect();

    expect(spoken).toEqual(["VPN Tray 0.6.1 is available"]);
    expect(region.isConnected).toBe(true);
    expect(document.querySelector('.notice [role="status"]')).toBeNull();
  });
});
