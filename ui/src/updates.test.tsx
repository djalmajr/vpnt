import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  jest,
  test,
} from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type {
  Command,
  InstallView,
  Snapshot,
  UpdateView,
  VpnView,
} from "./model";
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

async function mount(
  update: UpdateView | undefined,
  locale: "pt-BR" | "en-US" = "en-US",
  vpns: VpnView[] = [vpn],
) {
  // The tests move the clock; nothing here waits for real time.
  jest.useFakeTimers({ now: NOW * 1000 });
  commands = [];
  host = async () => undefined;
  snapshot = {
    version: "0.6.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns,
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

/** Moves the clock, with the answers that the timers ask for. */
const pass = (ms: number) =>
  act(async () => {
    jest.advanceTimersByTime(ms);
    for (let turn = 0; turn < 20; turn += 1) await Promise.resolve();
  });
/** The app reads the snapshot again every 500 ms. */
async function publish(update: UpdateView) {
  snapshot = { ...snapshot, update };
  await pass(500);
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
const choose = (value: string, name = "When a new version is out") =>
  act(async () => {
    const select = mode(name);
    select.value = value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
/** The `hint` small of the mode row, or nothing when the row has none. */
const modeHint = (name = "When a new version is out") =>
  mode(name).closest(".setting-row")?.querySelector("small")?.textContent;
/** The "?" that explains the auto option, or nothing. */
const modeHelp = (name = "When a new version is out") =>
  mode(name).closest(".setting-row")?.querySelector(".help-trigger") ?? null;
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
    await pass(61_000);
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

  test("a manual check announces its result once, an automatic one stays silent", async () => {
    const groupRegion = () =>
      document.querySelector(".panel-content > p[role=status]");
    await mount(current);
    await openPreferences();
    expect(groupRegion()?.textContent).toBe("");
    const check = button("Check now");
    check.focus();
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, status: "checking" } };
      return undefined;
    };
    await click(check);
    expect(groupRegion()?.textContent).toBe("");
    await publish({ ...current, checkedAt: NOW });
    expect(groupRegion()?.textContent).toBe("Up to date, checked 0 s ago");
    // The age ticking in the hint does not re-announce.
    await pass(61_000);
    expect(groupRegion()?.textContent).toBe("Up to date, checked 0 s ago");
    await act(async () => root?.unmount());
    container?.remove();

    await mount(current);
    await openPreferences();
    await publish({ ...current, status: "checking" });
    await publish({ ...current, checkedAt: NOW });
    expect(groupRegion()?.textContent).toBe("");
  });

  test("a manual check that fails announces the failure, once", async () => {
    const groupRegion = () =>
      document.querySelector(".panel-content > p[role=status]");
    await mount(current);
    await openPreferences();
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, status: "checking" } };
      return undefined;
    };
    await click(button("Check now"));
    await publish({ ...current, status: "failed" });
    expect(groupRegion()?.textContent).toBe("Couldn't check");
    await publish({ ...current, status: "failed" });
    expect(groupRegion()?.textContent).toBe("Couldn't check");
  });

  test("a manual check that finds a version does not announce it here", async () => {
    const groupRegion = () =>
      document.querySelector(".panel-content > p[role=status]");
    await mount(current);
    await openPreferences();
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, status: "checking" } };
      return undefined;
    };
    await click(button("Check now"));
    await publish({ ...available, notice: true });
    expect(groupRegion()?.textContent).toBe("");
    // The notice region in App speaks it instead.
    expect(document.querySelector("main > p[role=status]")?.textContent).toBe(
      "VPN Tray 0.6.1 is available",
    );
  });

  test("opening Preferences focuses Back and Back returns to its opener", async () => {
    await mount(current);
    // No `.focus()` before the click: the click comes with the focus on
    // the body, as in WebKit, and the capture listener names the opener.
    expect(document.activeElement).toBe(document.body);
    await click(button("Preferences"));
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    expect(document.activeElement).toBe(button("Preferences"));
  });

  test("returning from a profile restores the row that opened it", async () => {
    await mount(current);
    await click(button("Preferences"));
    const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
      item.textContent?.includes("Fixture VPN"),
    );
    if (!row) throw new Error("no profile row");
    // No `.focus()` before the click: WebKit pointer modality. The
    // opening of Preferences put the focus on its Back button.
    expect(document.activeElement).toBe(button("Back"));
    await click(row);
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    // The Preferences screen remounts, so the twin row takes the focus,
    // not the first control of the screen (the header Back is gone).
    expect(document.activeElement?.classList.contains("profile-row")).toBe(
      true,
    );
    expect(document.activeElement?.textContent).toContain("Fixture VPN");
  });

  test("Back from Log returns to the second card's View log, not the first", async () => {
    const second = {
      ...vpn,
      profile: { ...vpn.profile, id: "profile-second", name: "Second VPN" },
      state: "dropped" as const,
    };
    await mount(current, "en-US", [
      { ...vpn, state: "dropped" as const },
      second,
    ]);
    const logs = all<HTMLButtonElement>("button").filter(
      (item) => item.textContent?.trim() === "View log",
    );
    expect(logs).toHaveLength(2);
    expect(document.activeElement).toBe(document.body);
    const secondLog = logs[1];
    if (!secondLog) throw new Error("no second View log");
    await click(secondLog);
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    const again = all<HTMLButtonElement>("button").filter(
      (item) => item.textContent?.trim() === "View log",
    );
    expect(document.activeElement).toBe(again[1]);
    expect(document.activeElement).not.toBe(again[0]);
  });

  test("panel to Preferences to profile, Back twice, returns each opener", async () => {
    await mount(current);
    await click(button("Preferences"));
    expect(document.activeElement).toBe(button("Back"));
    const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
      item.textContent?.includes("Fixture VPN"),
    );
    if (!row) throw new Error("no profile row");
    await click(row);
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    expect(document.activeElement?.classList.contains("profile-row")).toBe(
      true,
    );
    expect(document.activeElement?.textContent).toContain("Fixture VPN");
    await click(button("Back"));
    expect(document.activeElement).toBe(button("Preferences"));
  });

  test("a deleted profile returns to the first control of Preferences", async () => {
    await mount(current);
    await click(button("Preferences"));
    const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
      item.textContent?.includes("Fixture VPN"),
    );
    if (!row) throw new Error("no profile row");
    await click(row);
    snapshot = { ...snapshot, vpns: [] };
    await pass(500);
    await click(button("Back"));
    expect(document.activeElement).toBe(button("Back"));
  });

  test("a locale and state change while away still returns to the row", async () => {
    await mount(current);
    await click(button("Preferences"));
    const openRow = () => {
      const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
        item.textContent?.includes("Fixture VPN"),
      );
      if (!row) throw new Error("no profile row");
      return row;
    };
    // Change the language in Preferences, then open the row in pt-BR:
    // the key, not the text of any control, finds it again.
    const language = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Language"]',
    );
    if (!language) throw new Error("no language select");
    await act(async () => {
      language.value = "pt-BR";
      language.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await click(openRow());
    expect(document.activeElement).toBe(button("Voltar"));
    await click(button("Voltar"));
    expect(document.activeElement?.classList.contains("profile-row")).toBe(
      true,
    );
    expect(document.activeElement?.textContent).toContain("Fixture VPN");
    await click(openRow());
    snapshot = {
      ...snapshot,
      vpns: snapshot.vpns.map((item) => ({ ...item, state: "dropped" })),
    };
    await pass(500);
    await click(button("Voltar"));
    expect(document.activeElement?.classList.contains("profile-row")).toBe(
      true,
    );
  });

  test("discarding unsaved edits returns to the row that opened the profile", async () => {
    await mount(current);
    await click(button("Preferences"));
    const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
      item.textContent?.includes("Fixture VPN"),
    );
    if (!row) throw new Error("no profile row");
    await click(row);
    const label = all<HTMLLabelElement>("label.field").find(
      (item) => item.querySelector("span")?.textContent === "Name",
    );
    const input = label?.querySelector("input");
    if (!input) throw new Error("no name input");
    const setter = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set;
    if (!setter) throw new Error("no value setter");
    await act(async () => {
      setter.call(input, "Edited fixture");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await click(button("Back"));
    await click(button("Discard"));
    expect(document.activeElement?.classList.contains("profile-row")).toBe(
      true,
    );
    expect(document.activeElement?.textContent).toContain("Fixture VPN");
  });

  test("the tray event on a profile clears the old opener", async () => {
    await mount(current);
    await click(button("Preferences"));
    const row = all<HTMLButtonElement>("button.profile-row").find((item) =>
      item.textContent?.includes("Fixture VPN"),
    );
    if (!row) throw new Error("no profile row");
    await click(row);
    await act(async () => {
      window.dispatchEvent(new CustomEvent("vpnt:preferences"));
    });
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    // No opener: the first control of the panel takes the focus.
    expect(document.activeElement).toBe(button("Preferences"));
  });

  test("a refused manual check does not announce a later automatic check", async () => {
    const groupRegion = () =>
      document.querySelector(".panel-content > p[role=status]");
    await mount(current);
    await openPreferences();
    host = async () => "unavailable";
    await click(button("Check now"));
    expect(commands).toEqual([{ type: "check_update" }]);
    expect(groupRegion()?.textContent).toBe("");
    await publish({ ...current, status: "checking" });
    await publish({ ...current, checkedAt: NOW });
    expect(groupRegion()?.textContent).toBe("");
  });

  test("a second manual check with the same result is announced again", async () => {
    const groupRegion = () =>
      document.querySelector(".panel-content > p[role=status]");
    await mount(current);
    await openPreferences();
    const check = () => button("Check now");
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, status: "checking" } };
      return undefined;
    };
    await click(check());
    await publish({ ...current, checkedAt: NOW });
    expect(groupRegion()?.textContent).toBe("Up to date, checked 0 s ago");
    await click(check());
    expect(groupRegion()?.textContent).toBe("");
    await publish({ ...current, checkedAt: NOW });
    // Empty again, then text again: the same result announces twice.
    expect(groupRegion()?.textContent).toMatch(
      /^Up to date, checked \d+ s ago$/,
    );
  });

  test("a manual check that goes straight to the result is announced", async () => {
    await mount({ ...current, checkedAt: NOW - 60 });
    await openPreferences();
    // The demo answers with the result and never shows `checking`.
    host = async () => {
      snapshot = { ...snapshot, update: { ...current, checkedAt: NOW } };
      return undefined;
    };
    await click(button("Check now"));
    expect(
      document.querySelector(".panel-content > p[role=status]")?.textContent,
    ).toBe("Up to date, checked 0 s ago");
  });

  const openOptions = () =>
    act(async () => {
      const trigger = button("Options");
      trigger.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true }));
      // The click that follows the press is what names the opener.
      trigger.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
  const chooseItem = async (label: string) => {
    const item = all<HTMLElement>('[role="menuitem"]').find(
      (element) => element.textContent?.trim() === label,
    );
    if (!item) throw new Error("no menu item");
    await click(item);
  };

  for (const [label, from] of [
    ["Preferences", "panel"],
    ["Preferences", "profile"],
    ["View log", "profile"],
    ["About", "profile"],
  ] as const) {
    test(`${label} from the Options menu, on the ${from}, returns to the Options button`, async () => {
      await mount(current);
      expect(document.activeElement).toBe(document.body);
      if (from === "profile") {
        await click(button("Preferences"));
        const row = all<HTMLButtonElement>("button.profile-row")[0];
        if (!row) throw new Error("no profile row");
        await click(row);
      }
      await openOptions();
      await chooseItem(label);
      expect(document.activeElement).toBe(button("Back"));
      await click(button("Back"));
      expect(document.activeElement).toBe(button("Options"));
    });
  }

  for (const key of ["Enter", " ", "ArrowDown"]) {
    test(`Options opened with ${JSON.stringify(key)} is the opener, even after a new snapshot`, async () => {
      await mount(current);
      // The menu handles the key itself and prevents the click.
      const trigger = button("Options");
      await act(async () => {
        trigger.focus();
        trigger.dispatchEvent(
          new KeyboardEvent("keydown", {
            key,
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      await publish({ ...current, checkedAt: NOW });
      await chooseItem("About");
      expect(document.activeElement).toBe(button("Back"));
      await click(button("Back"));
      expect(document.activeElement).toBe(button("Options"));
    });
  }

  test("the tray event ignores an Options menu that opened nothing", async () => {
    await mount(current);
    await openOptions();
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", bubbles: true }),
      );
    });
    await act(async () => {
      window.dispatchEvent(new CustomEvent("vpnt:preferences"));
    });
    expect(document.activeElement).toBe(button("Back"));
    await click(button("Back"));
    expect(document.activeElement).toBe(button("Preferences"));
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
    [
      "pt-BR",
      "Ao sair versão nova",
      "Preferências",
      ["Avisar", "Atualizar sozinho", "Não verificar"],
      "Com as VPNs desligadas",
    ],
    [
      "en-US",
      "When a new version is out",
      "Preferences",
      ["Notify me", "Update by itself", "Don't check"],
      "When the VPNs are off",
    ],
  ] as const)(
    "with automatic, %s offers auto between the modes, and choosing it shows the hint",
    async (locale, label, preferences, options, hint) => {
      await mount({ ...current, automatic: true }, locale);
      await openPreferences(preferences);
      expect([...mode(label).options].map((item) => item.text)).toEqual([
        ...options,
      ]);
      expect(modeHint(label)).toBeUndefined();
      expect(modeHelp(label)).not.toBeNull();
      host = async (command) => {
        if (command.type === "set_update_mode" && command.mode === "auto")
          snapshot = {
            ...snapshot,
            update: { ...current, automatic: true, mode: "auto" },
          };
        return undefined;
      };
      await choose("auto", label);
      expect(commands).toEqual([{ type: "set_update_mode", mode: "auto" }]);
      expect(mode(label).value).toBe("auto");
      expect(modeHint(label)).toBe(hint);
    },
  );

  test.each([
    [
      "pt-BR",
      "Ao sair versão nova",
      "Preferências",
      ["Avisar", "Atualizar sozinho", "Não verificar"],
      "Com as VPNs desligadas",
    ],
    [
      "en-US",
      "When a new version is out",
      "Preferences",
      ["Notify me", "Update by itself", "Don't check"],
      "When the VPNs are off",
    ],
  ] as const)(
    "a saved auto stays shown in %s even with automatic false, with the hint",
    async (locale, label, preferences, options, hint) => {
      await mount({ ...current, automatic: false, mode: "auto" }, locale);
      await openPreferences(preferences);
      expect([...mode(label).options].map((item) => item.text)).toEqual([
        ...options,
      ]);
      expect(mode(label).value).toBe("auto");
      expect(modeHint(label)).toBe(hint);
    },
  );

  test("without automatic and with mode notify, the auto option stays hidden", async () => {
    await mount({ ...current, automatic: false, mode: "notify" });
    await openPreferences();
    expect([...mode().options].map((item) => item.text)).toEqual([
      "Notify me",
      "Don't check",
    ]);
    expect(modeHint()).toBeUndefined();
    expect(modeHelp()).toBeNull();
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

const installable: UpdateView = { ...available, installable: true };
const base: InstallView = {
  version: "0.6.1",
  phase: "downloading",
  received: 6_200_000,
  size: 14_800_000,
  component: false,
};
const during = (install: Partial<InstallView>): UpdateView => ({
  ...installable,
  install: { ...base, ...install },
});
const CLUSTER = { id: "a", name: "Cluster", returns: true };
const OFFICE = { id: "b", name: "Escritório", returns: true };
const LAB = { id: "c", name: "Lab", returns: true };
const HQ = { id: "d", name: "Matriz", returns: false };
const BRANCH = { id: "e", name: "Filial", returns: false };
const SITE = { id: "f", name: "Obra", returns: false };
const DEPOT = { id: "g", name: "Porto", returns: false };
/** The kind of a target is only in the list of VPNs. */
const VPNS = (
  [
    [CLUSTER, "ipsec"],
    [OFFICE, "ssl"],
    [LAB, "ssl"],
    [HQ, "ovpn"],
    [BRANCH, "ovpn"],
    [SITE, "ipsec"],
    [DEPOT, "ssl"],
  ] as const
).map(
  ([{ id, name }, kind]): VpnView => ({
    ...vpn,
    profile: { ...vpn.profile, id, name, kind },
    state: "connected",
  }),
);

const dialog = () => document.querySelector("dialog");
const texts = (selector: string) =>
  [...(dialog()?.querySelectorAll(selector) ?? [])].map(
    (item) => item.textContent,
  );
/** What a person reads: title, paragraphs and buttons, without the parts that
 * are only for a screen reader. */
const shown = () => ({
  title: dialog()?.querySelector("h2")?.textContent,
  body: texts("p:not(.sr-only)"),
  buttons: texts(".actions button"),
});
const pressEscape = () =>
  act(async () => {
    (document.activeElement ?? document.body).dispatchEvent(
      new KeyboardEvent("keydown", {
        key: "Escape",
        bubbles: true,
        cancelable: true,
      }),
    );
  });
/** The main action takes a click only on a screen that stayed for 600 ms. */
const HELD = 600;
const main = () => {
  const [found] = all<HTMLButtonElement>("dialog .actions .primary");
  if (!found) throw new Error("no main action");
  return found;
};
/** Records every text a region speaks from now on. */
function listen(region: Element | null | undefined) {
  if (!region) throw new Error("no live region");
  const spoken: (string | null)[] = [];
  const observer = new MutationObserver(() => spoken.push(region.textContent));
  observer.observe(region, {
    childList: true,
    characterData: true,
    subtree: true,
  });
  return { spoken, stop: () => observer.disconnect() };
}

describe("notice of a version the app can install", () => {
  test.each([
    ["pt-BR", "Ver o que mudou", "Atualizar", "Depois"],
    ["en-US", "See what changed", "Update", "Later"],
  ] as const)(
    "in %s offers the update",
    async (locale, page, update, later) => {
      await mount(installable, locale);
      const buttons = all<HTMLButtonElement>(".notice button");
      expect(buttons.map((item) => [item.textContent, item.className])).toEqual(
        [
          [page, "link"],
          [update, "primary"],
          [later, ""],
        ],
      );
      for (const item of buttons) await click(item);
      expect(commands).toEqual([
        { type: "open_release" },
        { type: "install_update", version: "0.6.1" },
        { type: "snooze_update", version: "0.6.1" },
      ]);
    },
  );

  test("two clicks send one command, and a refusal allows another", async () => {
    await mount(installable);
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    const update = button("Update");
    await act(async () => {
      update.click();
      update.click();
    });
    await click(update);
    expect(commands).toHaveLength(1);
    await act(async () => gate.resolve("unavailable"));
    expect(errors()).toEqual(["Could not complete the action."]);
    host = async () => undefined;
    await click(update);
    expect(commands).toHaveLength(2);
  });

  test("a notice that leaves with the focus on its link gives it to the panel", async () => {
    await mount(installable);
    button("See what changed").focus();
    await publish({ ...installable, notice: false });
    expect(document.activeElement).toBe(button("Preferences"));
  });
});

describe("installation under way", () => {
  test.each([
    [
      "downloading",
      ["Atualizando para a 0.6.1", "Baixando: 6 de 15 MB", ["Cancelar"]],
      ["Updating to 0.6.1", "Downloading: 6 of 15 MB", ["Cancel"]],
    ],
    [
      "checking",
      ["Atualizando para a 0.6.1", "Conferindo…", ["Cancelar"]],
      ["Updating to 0.6.1", "Verifying…", ["Cancel"]],
    ],
    [
      "disconnecting",
      ["Atualizando para a 0.6.1", "Desligando as VPNs…", []],
      ["Updating to 0.6.1", "Disconnecting the VPNs…", []],
    ],
    [
      "installing",
      ["Atualizando para a 0.6.1", "Instalando. O app vai reabrir…", []],
      ["Updating to 0.6.1", "Installing. The app will reopen…", []],
    ],
  ] as const)("%s in both languages", async (phase, pt, en) => {
    for (const [locale, [title, text, buttons]] of [
      ["pt-BR", pt],
      ["en-US", en],
    ] as const) {
      await mount(during({ phase }), locale);
      expect(shown()).toEqual({ title, body: [text], buttons: [...buttons] });
      await act(async () => root?.unmount());
      container?.remove();
    }
  });

  test("the megabytes are rounded and never go back in one download", async () => {
    await mount(during({ received: 0 }));
    const read = async (install: Partial<InstallView>) => {
      await publish(during(install));
      return shown().body[0];
    };
    expect(shown().body).toEqual(["Downloading: 0 of 15 MB"]);
    expect(await read({ received: 8_500_000 })).toBe("Downloading: 9 of 15 MB");
    expect(await read({ received: 7_000_000 })).toBe("Downloading: 9 of 15 MB");
    expect(await read({ received: 99_000_000 })).toBe(
      "Downloading: 15 of 15 MB",
    );
    // Another version is another download.
    expect(await read({ version: "0.6.2", received: 1_000_000 })).toBe(
      "Downloading: 1 of 15 MB",
    );
    expect(shown().title).toBe("Updating to 0.6.2");
    // And so is a new try.
    await publish(during({ version: "0.6.2", phase: "failed" }));
    expect(await read({ version: "0.6.2", received: 0 })).toBe(
      "Downloading: 0 of 15 MB",
    );
  });

  test("a download of unknown size shows no number", async () => {
    await mount(during({ size: 0 }));
    expect(shown().body).toEqual(["Downloading…"]);
  });

  test.each(["downloading", "checking", "ready", "failed"] as const)(
    "Escape in %s cancels once, and the focus goes back",
    async (phase) => {
      await mount(installable);
      const update = button("Update");
      update.focus();
      await publish(during({ phase }));
      expect(dialog()?.contains(document.activeElement)).toBe(true);
      const gate = Promise.withResolvers<string | undefined>();
      host = () => gate.promise;
      await pressEscape();
      await pressEscape();
      expect(commands).toEqual([{ type: "cancel_update" }]);
      // The answer decides, not the click.
      expect(dialog()).not.toBeNull();
      snapshot = { ...snapshot, update: installable };
      await act(async () => gate.resolve(undefined));
      expect(dialog()).toBeNull();
      expect(document.activeElement).toBe(update);
    },
  );

  test.each(["disconnecting", "installing"] as const)(
    "Escape in %s does nothing",
    async (phase) => {
      await mount(during({ phase }));
      expect(document.activeElement).toBe(dialog());
      // Inside aria-busy a screen reader may never say the step.
      const region = dialog()?.querySelector('[role="status"]');
      expect(region?.textContent).not.toBe("");
      expect(region?.closest('[aria-busy="true"]')).toBeNull();
      await pressEscape();
      await act(async () => {
        dialog()?.dispatchEvent(new Event("cancel", { cancelable: true }));
      });
      expect(button("Close").disabled).toBe(true);
      await click(button("Close"));
      expect(commands).toEqual([]);
      expect(dialog()).not.toBeNull();
    },
  );

  test("Cancel sends one command and shows a refusal inside the dialog", async () => {
    await mount(during({}));
    host = async () => "unavailable";
    const cancel = button("Cancel");
    await act(async () => {
      cancel.click();
      cancel.click();
    });
    expect(commands).toEqual([{ type: "cancel_update" }]);
    expect(
      all('[role="alert"]').map((item) => [
        item.textContent,
        !!item.closest("dialog"),
      ]),
    ).toEqual([["Could not complete the action.", true]]);
    // The message was about that step.
    await publish(during({ phase: "checking" }));
    expect(errors()).toEqual([]);
  });

  test("the focus stays in the dialog through every step", async () => {
    await mount(installable);
    const update = button("Update");
    update.focus();
    const steps = [
      ["downloading", "Cancel"],
      ["checking", "Cancel"],
      ["ready", "Cancel"],
      ["disconnecting", undefined],
      ["failed", "Close"],
    ] as const;
    for (const [phase, name] of steps) {
      await publish(during({ phase, reason: "vpn" }));
      expect(document.activeElement).toBe(name ? button(name) : dialog());
    }
    await publish(installable);
    expect(document.activeElement).toBe(update);
  });

  test("the panel takes the focus when the control that had it is gone", async () => {
    await mount(installable);
    button("Update").focus();
    await publish(during({}));
    await publish({ ...during({}), notice: false });
    await publish({ ...installable, notice: false });
    expect(document.activeElement).toBe(button("Preferences"));
  });

  test("each step is announced once, and the bytes are not", async () => {
    await mount(installable);
    await publish(during({ received: 1_000_000 }));
    const region = dialog()?.querySelector('[role="status"]');
    expect(region?.textContent).toBe("Downloading…");
    const { spoken, stop } = listen(region);
    await publish(during({ received: 5_000_000 }));
    await publish(during({ received: 9_000_000 }));
    await publish(during({ phase: "checking" }));
    await publish(during({ phase: "ready", targets: [CLUSTER] }));
    await publish(during({ phase: "disconnecting" }));
    await publish(during({ phase: "installing" }));
    await publish(during({ phase: "failed", reason: "restart" }));
    stop();
    expect(spoken).toEqual([
      "Verifying…",
      "Update to 0.6.1? Cluster will disconnect now and reconnect by itself when the app reopens.",
      "Disconnecting the VPNs…",
      "Installing. The app will reopen…",
      "The update failed. The new version did not open, and the previous one is back. Version 0.6.0 keeps working. Any VPN that was disconnected reconnects by itself, except one that needs approval on the phone or a password.",
    ]);
  });

  test("a panel that opens again shows the present step on any screen", async () => {
    await mount(installable);
    await openPreferences();
    await publish(during({ phase: "checking" }));
    expect(shown().body).toEqual(["Verifying…"]);
    await act(async () => root?.unmount());
    container?.remove();
    expect(commands).toEqual([]);

    await mount(during({ received: 12_000_000 }));
    expect(shown().body).toEqual(["Downloading: 12 of 15 MB"]);
    expect(commands).toEqual([]);
  });
});

describe("confirmation of the update", () => {
  const ready = (install: Partial<InstallView>) =>
    during({ phase: "ready", ...install });

  test.each([
    [
      "nothing to turn off",
      {},
      ["O app vai fechar e reabrir."],
      ["The app will close and reopen."],
      ["Atualizar", "Update"],
    ],
    [
      "one that returns",
      { targets: [CLUSTER] },
      ["Cluster vai desligar agora e liga sozinha quando o app reabrir."],
      [
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "three that return",
      { targets: [CLUSTER, OFFICE, LAB] },
      [
        "Cluster, Escritório e Lab vão desligar agora e ligam sozinhas quando o app reabrir.",
      ],
      [
        "Cluster, Escritório, and Lab will disconnect now and reconnect by themselves when the app reopens.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "one that stays off",
      { targets: [HQ] },
      [
        "Matriz desliga e fica desligada, porque precisa de nova aprovação no celular.",
      ],
      [
        "Matriz will disconnect and stay off, because it needs a new approval on the phone.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "two that stay off",
      { targets: [HQ, BRANCH] },
      [
        "Matriz e Filial desligam e ficam desligadas, porque precisam de nova aprovação no celular.",
      ],
      [
        "Matriz and Filial will disconnect and stay off, because they need a new approval on the phone.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "both kinds, two that stay off",
      { targets: [HQ, CLUSTER, BRANCH] },
      [
        "Cluster vai desligar agora e liga sozinha quando o app reabrir.",
        "Matriz e Filial também desligam e ficam desligadas, porque precisam de nova aprovação no celular.",
      ],
      [
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
        "Matriz and Filial will also disconnect and stay off, because they need a new approval on the phone.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "everything at once",
      { targets: [CLUSTER, OFFICE, HQ], component: true },
      [
        "Cluster e Escritório vão desligar agora e ligam sozinhas quando o app reabrir.",
        "Matriz também desliga e fica desligada, porque precisa de nova aprovação no celular.",
        "Esta versão também atualiza o componente de administrador. O macOS vai pedir a sua senha.",
        "As VPNs só ligam depois disso.",
      ],
      [
        "Cluster and Escritório will disconnect now and reconnect by themselves when the app reopens.",
        "Matriz will also disconnect and stay off, because it needs a new approval on the phone.",
        "This version also updates the administrator component. macOS will ask for your password.",
        "The VPNs connect only after that.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "a component and none that returns",
      { targets: [], component: true },
      [
        "Esta versão também atualiza o componente de administrador. O macOS vai pedir a sua senha.",
        "As VPNs só ligam depois disso.",
      ],
      [
        "This version also updates the administrator component. macOS will ask for your password.",
        "The VPNs connect only after that.",
      ],
      ["Atualizar", "Update"],
    ],
    [
      "one that stays off and is not OpenVPN",
      { targets: [SITE] },
      ["Obra desliga e fica desligada."],
      ["Obra will disconnect and stay off."],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "two that stay off and are not OpenVPN",
      { targets: [SITE, DEPOT] },
      ["Obra e Porto desligam e ficam desligadas."],
      ["Obra and Porto will disconnect and stay off."],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
    [
      "one of each kind",
      { targets: [SITE, HQ, CLUSTER] },
      [
        "Cluster vai desligar agora e liga sozinha quando o app reabrir.",
        "Matriz também desliga e fica desligada, porque precisa de nova aprovação no celular.",
        "Obra desliga e fica desligada.",
      ],
      [
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
        "Matriz will also disconnect and stay off, because it needs a new approval on the phone.",
        "Obra will disconnect and stay off.",
      ],
      ["Desligar e atualizar", "Disconnect and update"],
    ],
  ] as [string, Partial<InstallView>, string[], string[], [string, string]][])(
    "says %s",
    async (_, install, pt, en, [confirmPt, confirmEn]) => {
      await mount(ready(install), "pt-BR", VPNS);
      expect(shown()).toEqual({
        title: "Atualizar para a 0.6.1?",
        body: pt,
        buttons: ["Cancelar", confirmPt],
      });
      await act(async () => root?.unmount());
      container?.remove();
      await mount(ready(install), "en-US", VPNS);
      expect(shown()).toEqual({
        title: "Update to 0.6.1?",
        body: en,
        buttons: ["Cancel", confirmEn],
      });
      await pass(HELD);
      await click(main());
      expect(commands).toEqual([
        {
          type: "confirm_update",
          version: "0.6.1",
          confirmed_ids: (install.targets ?? []).map(({ id }) => id),
        },
      ]);
    },
  );

  test.each([
    [
      "alone",
      { password: true },
      [
        "O sistema vai pedir a senha de administrador. Depois disso, o app fecha e reabre.",
      ],
      [
        "The system will ask for the administrator password. After that, the app closes and reopens.",
      ],
    ],
    [
      "after the VPNs",
      { password: true, targets: [CLUSTER] },
      [
        "Cluster vai desligar agora e liga sozinha quando o app reabrir.",
        "O sistema vai pedir a senha de administrador. Depois disso, o app fecha e reabre.",
      ],
      [
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
        "The system will ask for the administrator password. After that, the app closes and reopens.",
      ],
    ],
  ] as [string, Partial<InstallView>, string[], string[]][])(
    "with password %s, the question warns of the password and not of the reopen",
    async (_, install, pt, en) => {
      await mount(ready(install), "pt-BR", VPNS);
      expect(shown().body).toEqual(pt);
      await act(async () => root?.unmount());
      container?.remove();
      await mount(ready(install), "en-US", VPNS);
      expect(shown().body).toEqual(en);
    },
  );

  test.each([
    ["pt-BR", "Autorize na janela do sistema. Depois, o app vai reabrir…"],
    ["en-US", "Authorize it in the system window. The app will then reopen…"],
  ] as const)(
    "installing with password in %s says where to authorize",
    async (locale, text) => {
      await mount(during({ phase: "installing", password: true }), locale);
      expect(shown()).toEqual({
        title:
          locale === "pt-BR" ? "Atualizando para a 0.6.1" : "Updating to 0.6.1",
        body: [text],
        buttons: [],
      });
      expect(dialog()?.querySelector('[role="status"]')?.textContent).toBe(
        text,
      );
    },
  );

  test("a list that changed keeps the dialog, shows the new one and sends it", async () => {
    await mount(ready({ targets: [CLUSTER] }), "en-US", VPNS);
    await pass(HELD);
    host = async () => {
      snapshot = { ...snapshot, update: ready({ targets: [CLUSTER, HQ] }) };
      return "update_changed";
    };
    const confirm = button("Disconnect and update");
    confirm.focus();
    await act(async () => {
      confirm.click();
      confirm.click();
    });
    expect(commands).toHaveLength(1);
    expect(shown().body).toEqual([
      "Cluster will disconnect now and reconnect by itself when the app reopens.",
      "Matriz will also disconnect and stay off, because it needs a new approval on the phone.",
      "The list of VPNs changed. Check it before updating.",
    ]);
    expect(errors()).toEqual([
      "The list of VPNs changed. Check it before updating.",
    ]);
    expect(document.activeElement).toBe(confirm);

    host = async () => {
      snapshot = { ...snapshot, update: during({ phase: "disconnecting" }) };
      return undefined;
    };
    await pass(HELD);
    await click(confirm);
    expect(commands.at(-1)).toEqual({
      type: "confirm_update",
      version: "0.6.1",
      confirmed_ids: ["a", "d"],
    });
    expect(shown().body).toEqual(["Disconnecting the VPNs…"]);
  });

  test("a list that changes without a click is the one that is sent", async () => {
    await mount(ready({ targets: [CLUSTER, OFFICE] }));
    await publish(ready({ targets: [OFFICE] }));
    expect(errors()).toEqual([
      "The list of VPNs changed. Check it before updating.",
    ]);
    await pass(HELD);
    await click(button("Disconnect and update"));
    expect(commands).toEqual([
      { type: "confirm_update", version: "0.6.1", confirmed_ids: ["b"] },
    ]);
  });

  test("the dialog follows a snapshot that goes to another version or away", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await publish(during({ version: "0.6.2", received: 0 }));
    expect(shown()).toEqual({
      title: "Updating to 0.6.2",
      body: ["Downloading: 0 of 15 MB"],
      buttons: ["Cancel"],
    });
    await publish(installable);
    expect(dialog()).toBeNull();
    expect(button("Update").closest(".notice")).not.toBeNull();
  });

  test("an answer that comes after the dialog left does not bring it back", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await pass(HELD);
    await click(button("Disconnect and update"));
    expect(commands).toHaveLength(1);
    snapshot = { ...snapshot, update: installable };
    await act(async () => gate.resolve("update_changed"));
    await publish(installable);
    expect(dialog()).toBeNull();
    expect(errors()).toEqual([]);
  });
});

describe("the main action waits for a screen that stayed", () => {
  const ready = (install: Partial<InstallView>) =>
    during({ phase: "ready", ...install });
  const failed = during({ phase: "failed", reason: "vpn" });
  const confirmed = (ids: string[], version = "0.6.1"): Command => ({
    type: "confirm_update",
    version,
    confirmed_ids: ids,
  });
  const retry: Command = { type: "install_update", version: "0.6.1" };
  const press = (element: HTMLElement) =>
    act(async () => {
      element.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
    });
  const show = async (hidden: boolean) => {
    Object.defineProperty(document, "hidden", {
      configurable: true,
      value: hidden,
    });
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
  };
  afterEach(() => {
    Reflect.deleteProperty(document, "hidden");
  });

  /** The clock of the screen starts at the end of `publish`. */
  async function takesOnlyAfterTheHold(...expected: Command[]) {
    const action = main();
    const focused = document.activeElement;
    expect(action.getAttribute("aria-disabled")).toBe("true");
    expect(action.disabled).toBe(false);
    await click(action);
    await pass(599);
    await click(action);
    expect(commands).toEqual([]);
    await pass(1);
    expect(main()).toBe(action);
    expect(action.getAttribute("aria-disabled")).toBeNull();
    expect(document.activeElement).toBe(focused);
    await act(async () => {
      action.click();
      action.click();
    });
    expect(commands).toEqual(expected);
  }

  test.each([
    ["no VPN", [], []],
    ["one that returns", [CLUSTER], ["a"]],
    ["one that stays", [HQ], ["d"]],
  ])("from checking to the question with %s", async (_, targets, ids) => {
    await mount(during({ phase: "checking" }), "en-US", VPNS);
    await pass(5_000);
    await publish(ready({ targets }));
    expect(errors()).toEqual([]);
    await takesOnlyAfterTheHold(confirmed(ids));
  });

  test("from downloading to a failure", async () => {
    await mount(during({}));
    await pass(5_000);
    await publish(during({ phase: "failed", reason: "download" }));
    await takesOnlyAfterTheHold(retry);
  });

  test("from disconnecting to a failure", async () => {
    await mount(during({ phase: "disconnecting" }));
    await pass(5_000);
    await publish(failed);
    await takesOnlyAfterTheHold(retry);
  });

  test("Download manually as the main action", async () => {
    await mount(during({ phase: "checking" }));
    await pass(5_000);
    await publish(during({ phase: "failed", reason: "untrusted" }));
    await takesOnlyAfterTheHold(
      { type: "open_release" },
      { type: "cancel_update" },
    );
  });

  test("another failure in the place of the first", async () => {
    await mount(during({ phase: "failed", reason: "untrusted" }));
    await pass(5_000);
    await publish(during({ phase: "failed", reason: "download" }));
    await takesOnlyAfterTheHold(retry);
  });

  test("a list that changes right before the click", async () => {
    await mount(ready({ targets: [CLUSTER] }), "en-US", VPNS);
    await pass(5_000);
    main().focus();
    await publish(ready({ targets: [CLUSTER, OFFICE] }));
    expect(errors()).toEqual([
      "The list of VPNs changed. Check it before updating.",
    ]);
    await takesOnlyAfterTheHold(confirmed(["a", "b"]));
  });

  test("a list that becomes empty keeps the button and its focus", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    const action = main();
    action.focus();
    await publish(ready({ targets: [] }));
    expect(action.textContent).toBe("Update");
    expect(document.activeElement).toBe(action);
  });

  test("another version with the same list", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    await publish(ready({ targets: [CLUSTER], version: "0.6.2" }));
    expect(errors()).toEqual([]);
    await takesOnlyAfterTheHold(confirmed(["a"], "0.6.2"));
  });

  test("a list that goes and comes back starts over", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    await publish(ready({ targets: [] }));
    await publish(ready({ targets: [CLUSTER] }));
    await takesOnlyAfterTheHold(confirmed(["a"]));
  });

  test("an unchanged screen does not start over at each poll", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await publish(ready({ targets: [{ ...CLUSTER }] }));
    await pass(100);
    await click(main());
    expect(commands).toEqual([confirmed(["a"])]);
  });

  test("a panel that closes and opens starts over", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    await show(true);
    await pass(5_000);
    expect(main().getAttribute("aria-disabled")).toBe("true");
    await show(false);
    await takesOnlyAfterTheHold(confirmed(["a"]));
  });

  test.each([
    ["step", failed, ready({ targets: [CLUSTER] }), confirmed(["a"])],
    [
      "version",
      ready({ targets: [CLUSTER] }),
      ready({ targets: [CLUSTER], version: "0.6.2" }),
      confirmed(["a"], "0.6.2"),
    ],
    [
      "list",
      ready({ targets: [CLUSTER] }),
      ready({ targets: [OFFICE] }),
      confirmed(["b"]),
    ],
  ])(
    "a press that began on another %s confirms nothing",
    async (_, before, after, command) => {
      await mount(before);
      await pass(5_000);
      await press(main());
      await publish(after);
      // However long the button is held down. The release of the mouse gives
      // the click to the button only when it is still the same element.
      await pass(5_000);
      if (before.install?.phase === "ready") await click(main());
      expect(commands).toEqual([]);

      await press(main());
      await click(main());
      expect(commands).toEqual([command]);
    },
  );

  // What a browser sends: the release, and then a click that counts presses.
  const release = (target: EventTarget, type = "pointerup") =>
    act(async () => {
      target.dispatchEvent(new PointerEvent(type, { bubbles: true }));
    });
  const mouseClick = (element: HTMLElement) =>
    act(async () => {
      element.dispatchEvent(
        new MouseEvent("click", { bubbles: true, cancelable: true, detail: 1 }),
      );
    });
  const spaceDown = (element: HTMLElement) =>
    act(async () => {
      element.dispatchEvent(
        new KeyboardEvent("keydown", { key: " ", bubbles: true }),
      );
    });

  test("a mouse press that began in the wait confirms nothing, however long", async () => {
    await mount(during({ phase: "checking" }));
    await publish(ready({ targets: [CLUSTER] }));
    await press(main());
    await pass(60_000);
    expect(main().getAttribute("aria-disabled")).toBeNull();
    await release(main());
    await mouseClick(main());
    expect(commands).toEqual([]);

    await press(main());
    await release(main());
    await mouseClick(main());
    expect(commands).toEqual([confirmed(["a"])]);
  });

  test("a Space that began in the wait confirms nothing, however long", async () => {
    await mount(during({ phase: "checking" }));
    await publish(ready({ targets: [CLUSTER] }));
    main().focus();
    await spaceDown(main());
    await pass(60_000);
    await click(main());
    expect(commands).toEqual([]);

    await spaceDown(main());
    await click(main());
    expect(commands).toEqual([confirmed(["a"])]);
  });

  test.each([
    [
      "a press released outside the button",
      async () => {
        await press(main());
        await release(document.body);
      },
    ],
    [
      "a press the system canceled",
      async () => {
        await press(main());
        await release(document.body, "pointercancel");
      },
    ],
    [
      "a Space that left the button",
      async () => {
        main().focus();
        await spaceDown(main());
        await act(async () => button("Cancel").focus());
      },
    ],
    [
      "a Tab over the button",
      async () => {
        await act(async () => {
          main().dispatchEvent(
            new KeyboardEvent("keydown", { key: "Tab", bubbles: true }),
          );
        });
      },
    ],
  ])("%s leaves nothing for a click without a press", async (_, leave) => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    await leave();
    await publish(ready({ targets: [OFFICE] }));
    await pass(5_000);
    expect(commands).toEqual([]);
    await click(main());
    expect(commands).toEqual([confirmed(["b"])]);
  });

  test("a Space that confirmed leaves nothing for the next click without a press", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    main().focus();
    await spaceDown(main());
    await click(main());
    await publish(ready({ targets: [OFFICE] }));
    await pass(5_000);
    await click(main());
    expect(commands).toEqual([confirmed(["a"]), confirmed(["b"])]);
  });

  test.each([
    ["stops returning by itself", { ...CLUSTER, returns: false }],
    ["has another name", { ...CLUSTER, name: "Cluster 2" }],
  ])("a VPN that %s is news and starts over", async (_, target) => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    await publish(ready({ targets: [target] }));
    expect(errors()).toEqual([
      "The list of VPNs changed. Check it before updating.",
    ]);
    await takesOnlyAfterTheHold(confirmed(["a"]));
  });

  test("the same VPNs in another order are no news", async () => {
    await mount(ready({ targets: [CLUSTER, OFFICE, HQ] }), "en-US", VPNS);
    await pass(5_000);
    await publish(ready({ targets: [HQ, OFFICE, CLUSTER] }));
    expect(errors()).toEqual([]);
    expect(main().getAttribute("aria-disabled")).toBeNull();
    await click(main());
    expect(commands).toHaveLength(1);
  });

  test("the wait of a list that left does not free it when it comes back", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await publish(ready({ targets: [OFFICE] }));
    // Before the first 600 ms end, an answer brings the first list again.
    snapshot = { ...snapshot, update: ready({ targets: [CLUSTER] }) };
    await click(button("Cancel"));
    commands = [];
    await takesOnlyAfterTheHold(confirmed(["a"]));
  });

  test("a key held down since another list does not press again", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(5_000);
    const key = async (repeat: boolean) => {
      const event = new KeyboardEvent("keydown", {
        key: "Enter",
        repeat,
        bubbles: true,
        cancelable: true,
      });
      await act(async () => {
        main().dispatchEvent(event);
      });
      // A browser clicks for each key that nobody refused.
      if (!event.defaultPrevented) await click(main());
    };
    await publish(ready({ targets: [OFFICE] }));
    await pass(5_000);
    await key(true);
    expect(commands).toEqual([]);
    await key(false);
    expect(commands).toEqual([confirmed(["b"])]);
  });

  test.each([
    ["Cancel", ready({ targets: [CLUSTER] })],
    ["Close", failed],
  ])("%s never waits", async (name, update) => {
    await mount(during({ phase: "checking" }));
    await publish(update);
    expect(button(name).getAttribute("aria-disabled")).toBeNull();
    await click(button(name));
    expect(commands).toEqual([{ type: "cancel_update" }]);
  });
});

describe("messages of the update dialog", () => {
  const CHANGED = "The list of VPNs changed. Check it before updating.";
  const ready = (install: Partial<InstallView>) =>
    during({ phase: "ready", ...install });

  test("a changed list is not news in another step or version", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await publish(ready({ targets: [OFFICE] }));
    expect(errors()).toEqual([CHANGED]);
    await publish(ready({ targets: [OFFICE], version: "0.6.2" }));
    expect(errors()).toEqual([]);

    // The host may empty the list while the VPNs go down.
    await publish(during({ phase: "disconnecting", targets: [OFFICE] }));
    await publish(during({ phase: "disconnecting", targets: [] }));
    expect(shown().body).toEqual(["Disconnecting the VPNs…"]);
    expect(errors()).toEqual([]);
  });

  test("a late refusal says nothing about the next version", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await pass(HELD);
    // After the refusal, the read of the new list is late, and the next one
    // brings another version before it.
    const late = Promise.withResolvers<void>();
    const answer = globalThis.fetch;
    let waiting = false;
    globalThis.fetch = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const { command } = JSON.parse(String(init?.body)) as {
        command: Command;
      };
      if (command.type === "get_snapshot" && commands.length && !waiting) {
        waiting = true;
        await late.promise;
      }
      return answer(input, init);
    }) as typeof fetch;
    host = async () => "update_changed";
    await click(main());
    expect(waiting).toBe(true);
    await publish(ready({ targets: [CLUSTER], version: "0.6.2" }));
    expect(shown().title).toBe("Update to 0.6.2?");
    await act(async () => late.resolve());
    await pass(0);
    expect(shown().title).toBe("Update to 0.6.2?");
    expect(errors()).toEqual([]);
  });

  test("the warning about the list leaves with the next click", async () => {
    await mount(ready({ targets: [CLUSTER] }));
    await publish(ready({ targets: [OFFICE] }));
    await pass(HELD);
    expect(errors()).toEqual([CHANGED]);
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await click(main());
    expect(errors()).toEqual([]);
    await act(async () => gate.resolve(undefined));
  });

  test("a step without a button shows no error of the connection", async () => {
    await mount(during({ phase: "installing" }));
    const answer = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new Error("the app is closing");
    }) as unknown as typeof fetch;
    await pass(1_000);
    expect(shown().body).toEqual(["Installing. The app will reopen…"]);
    expect(errors()).toEqual([]);
    // The same silence in a step with a way out would hide a problem.
    globalThis.fetch = answer;
    await publish(during({ phase: "checking" }));
    globalThis.fetch = (async () => {
      throw new Error("the app is closing");
    }) as unknown as typeof fetch;
    await pass(1_000);
    expect(errors()).toHaveLength(1);
  });

  test("Cancel has no action while its answer is late", async () => {
    await mount(during({}));
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    const cancel = button("Cancel");
    expect(cancel.getAttribute("aria-disabled")).toBeNull();
    await click(cancel);
    expect(cancel.getAttribute("aria-disabled")).toBe("true");
    await act(async () => gate.resolve("unavailable"));
    expect(cancel.getAttribute("aria-disabled")).toBeNull();
  });

  test("the region is in the page before its text", async () => {
    await mount(installable);
    const written: Node[] = [];
    const observer = new MutationObserver((records) => {
      for (const { target } of records) written.push(target);
    });
    observer.observe(document.body, { childList: true, subtree: true });
    await publish(during({ phase: "checking" }));
    observer.disconnect();
    const region = dialog()?.querySelector('[role="status"]');
    expect(region?.textContent).toBe("Verifying…");
    // A region born with its text is added whole, and never written to.
    expect(written.filter((node) => node === region)).toHaveLength(1);
  });
});

test.each([
  [
    "a VPN",
    "remove_profile",
    async () => {
      await click(button("Details for Fixture VPN"));
      await click(button("Remove VPN"));
    },
  ],
  [
    "the component",
    "remove_helper",
    async () => {
      await openPreferences();
      await click(button("Remove"));
    },
  ],
] as const)(
  "the dialog that removes %s announces the wait and has no way out",
  async (_, type, open) => {
    await mount(undefined);
    await open();
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    const region = dialog()?.querySelector('[role="status"]');
    const before = region?.textContent;
    await click(all(".danger-fill")[0]);

    expect(commands.map((command) => command.type)).toEqual([type]);
    expect(region?.isConnected).toBe(true);
    expect(region?.textContent).not.toBe(before);
    // Inside aria-busy a screen reader may never say the wait.
    expect(region?.closest('[aria-busy="true"]')).toBeNull();
    expect(all(".danger-fill")[0].getAttribute("aria-busy")).toBe("true");
    for (const name of ["Cancel", "Close"]) {
      expect(button(name).disabled).toBe(true);
      await click(button(name));
    }
    await pressEscape();
    await act(async () => {
      dialog()?.dispatchEvent(new Event("cancel", { cancelable: true }));
    });
    expect(dialog()).not.toBeNull();
    expect(document.activeElement).toBe(dialog());
    expect(commands).toHaveLength(1);

    await act(async () => gate.resolve(undefined));
    expect(dialog()).toBeNull();
  },
);

test("Escape that ends a text composition keeps the dialog of secrets", async () => {
  await mount(undefined, "en-US", [
    { ...vpn, state: "missing_secret", hasPassword: false },
  ]);
  await click(all<HTMLButtonElement>('button[aria-label^="Fixture VPN: "]')[0]);
  expect(dialog()).not.toBeNull();
  const pressIn = async (isComposing: boolean) => {
    const event = new KeyboardEvent("keydown", {
      key: "Escape",
      bubbles: true,
      cancelable: true,
    });
    Object.defineProperty(event, "isComposing", { value: isComposing });
    await act(async () => {
      dialog()?.querySelector('input[type="password"]')?.dispatchEvent(event);
    });
  };
  await pressIn(true);
  expect(dialog()).not.toBeNull();
  await pressIn(false);
  expect(dialog()).toBeNull();
});

describe("update that failed", () => {
  const KEEPS = {
    pt: "A versão 0.6.0 continua funcionando.",
    en: "Version 0.6.0 keeps working.",
  };
  const RETURN = {
    pt: "Se alguma VPN desligou, ela volta sozinha, menos a que precisa de aprovação no celular ou de uma senha.",
    en: "Any VPN that was disconnected reconnects by itself, except one that needs approval on the phone or a password.",
  };
  test.each([
    [
      "download",
      true,
      "O download não terminou.",
      "The download did not finish.",
    ],
    [
      "damaged",
      true,
      "O arquivo baixado não é o anunciado e foi descartado.",
      "The downloaded file is not the announced one and was discarded.",
    ],
    [
      "untrusted",
      false,
      "O arquivo baixado não passou na conferência de segurança e foi descartado.",
      "The downloaded file did not pass the security check and was discarded.",
    ],
    [
      "system",
      false,
      "A versão nova precisa de um macOS mais recente.",
      "The new version needs a newer macOS.",
    ],
    [
      "location",
      false,
      "O app não pode ser trocado na pasta em que está.",
      "The app cannot be replaced in the folder where it is.",
    ],
    [
      "space",
      true,
      "Não há espaço livre suficiente. Libere espaço antes de tentar de novo.",
      "There is not enough free space. Free up some space before trying again.",
    ],
    [
      "install",
      true,
      "Não foi possível trocar o app.",
      "The app could not be replaced.",
    ],
    [
      "vpn",
      true,
      "Não foi possível confirmar que as VPNs desligaram, e nada foi trocado.",
      "It was not possible to confirm that the VPNs are off, so nothing was replaced.",
    ],
    [
      "restart",
      false,
      "A versão nova não abriu, e a anterior voltou.",
      "The new version did not open, and the previous one is back.",
    ],
    [
      "canceled",
      true,
      "A senha não foi informada, e nada foi trocado.",
      "The password was not given, so nothing was replaced.",
    ],
    [
      "denied",
      true,
      "O sistema não autorizou a troca.",
      "The system did not authorize the replacement.",
    ],
    [
      "dependency",
      true,
      "Falta no sistema um pacote que a versão nova exige. Atualize o sistema antes de tentar de novo.",
      "The system is missing a package that the new version needs. Update the system before trying again.",
    ],
    [
      "busy",
      true,
      "O sistema está instalando outro pacote. Espere terminar antes de tentar de novo.",
      "The system is installing another package. Wait for it to finish before trying again.",
    ],
    [
      "a reason of a newer app",
      false,
      "Não foi possível concluir a atualização.",
      "The update could not be completed.",
    ],
    [
      "toString",
      false,
      "Não foi possível concluir a atualização.",
      "The update could not be completed.",
    ],
    [
      undefined,
      false,
      "Não foi possível concluir a atualização.",
      "The update could not be completed.",
    ],
  ])("%s has its text, and a new try is %p", async (reason, retry, pt, en) => {
    // Only these come after the VPNs were asked to disconnect.
    const off = [
      "install",
      "vpn",
      "restart",
      "canceled",
      "denied",
      "dependency",
      "busy",
    ].includes(String(reason));
    const failed = during({
      phase: "failed",
      reason: reason as InstallView["reason"],
    });
    await mount(failed, "pt-BR");
    expect(shown()).toEqual({
      title: "A atualização falhou",
      body: [`${pt} ${KEEPS.pt}`, ...(off ? [RETURN.pt] : [])],
      buttons: ["Fechar", retry ? "Tentar de novo" : "Baixar à mão"],
    });
    expect(texts(".link")).toEqual(retry ? ["Baixar à mão"] : []);
    await act(async () => root?.unmount());
    container?.remove();

    await mount(failed);
    expect(shown()).toEqual({
      title: "The update failed",
      body: [`${en} ${KEEPS.en}`, ...(off ? [RETURN.en] : [])],
      buttons: ["Close", retry ? "Try again" : "Download manually"],
    });
    expect(texts(".link")).toEqual(retry ? ["Download manually"] : []);
    // One Close only, also for a screen reader.
    expect(texts("button")).toHaveLength(retry ? 3 : 2);
    await pass(HELD);
    await click(button("Download manually"));
    if (retry) await click(button("Try again"));
    expect(commands).toEqual([
      { type: "open_release" },
      { type: "cancel_update" },
      ...(retry ? [{ type: "install_update" as const, version: "0.6.1" }] : []),
    ]);
  });
});

describe("ways out of a failure", () => {
  const failed = (install: Partial<InstallView> = {}) =>
    during({ phase: "failed", reason: "download", ...install });

  test("Close goes back to the notice, once", async () => {
    await mount(installable);
    const update = button("Update");
    update.focus();
    await publish(failed());
    host = async () => {
      snapshot = { ...snapshot, update: installable };
      return undefined;
    };
    const close = button("Close");
    await act(async () => {
      close.click();
      close.click();
    });
    expect(commands).toEqual([{ type: "cancel_update" }]);
    expect(dialog()).toBeNull();
    expect(document.activeElement).toBe(update);
  });

  test.each(["download", "untrusted"] as const)(
    "Download manually after %s opens the page and leaves",
    async (reason) => {
      await mount(failed({ reason }));
      host = async ({ type }) => {
        if (type === "cancel_update")
          snapshot = { ...snapshot, update: installable };
        return undefined;
      };
      await pass(HELD);
      const manual = button("Download manually");
      await act(async () => {
        manual.click();
        manual.click();
      });
      expect(commands).toEqual([
        { type: "open_release" },
        { type: "cancel_update" },
      ]);
      expect(dialog()).toBeNull();
    },
  );

  test("a page that did not open keeps the failure and says so", async () => {
    await mount(failed());
    host = async () => "unavailable";
    await click(button("Download manually"));
    expect(commands).toEqual([{ type: "open_release" }]);
    expect(shown().title).toBe("The update failed");
    expect(errors()).toEqual(["Could not complete the action."]);
  });

  test.each([
    ["the notice", installable],
    ["a download of the same version", during({})],
    ["the failure of another version", failed({ version: "0.6.2" })],
  ])("a late answer that finds %s cancels nothing", async (_, update) => {
    await mount(failed());
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await click(button("Download manually"));
    snapshot = { ...snapshot, update };
    await act(async () => gate.resolve(undefined));
    await publish(update);
    expect(commands).toEqual([{ type: "open_release" }]);
  });
});

describe("Updates group with a version the app can install", () => {
  test("offers the action of the notice, once, and keeps the focus", async () => {
    await mount({ ...installable, notice: false }, "pt-BR");
    await openPreferences("Preferências");
    expect(row()).toEqual(["Versão 0.6.0", "0.6.1 disponível", "Atualizar"]);
    const update = button("Atualizar");
    update.focus();
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await act(async () => {
      update.click();
      update.click();
    });
    expect(commands).toEqual([{ type: "install_update", version: "0.6.1" }]);
    snapshot = { ...snapshot, update: during({}) };
    await act(async () => gate.resolve(undefined));
    expect(shown().title).toBe("Atualizando para a 0.6.1");
    await publish({ ...installable, notice: false });
    expect(document.activeElement).toBe(update);
  });

  test("without a new version it still checks", async () => {
    await mount({ ...current, installable: true });
    await openPreferences();
    await click(button("Check now"));
    expect(commands).toEqual([{ type: "check_update" }]);
  });
});

describe("one save at a time in Preferences", () => {
  test("the other choices wait while the mode is saved, and its refusal shows", async () => {
    await mount(current);
    await openPreferences();
    const gate = Promise.withResolvers<string | undefined>();
    host = () => gate.promise;
    await choose("off");
    const others = [
      button("Open at login"),
      button("Notify when unresponsive"),
      button("Reconnect automatically"),
      document.querySelector<HTMLSelectElement>(
        'select[aria-label="Test every"]',
      ),
    ];
    expect(others.map((item) => item?.disabled)).toEqual(Array(4).fill(true));
    // Kept in this Mac's browser store, without a command.
    expect(
      document.querySelector<HTMLSelectElement>('select[aria-label="Theme"]')
        ?.disabled,
    ).toBe(false);
    await click(button("Open at login"));
    await click(button("Check now"));
    expect(commands).toHaveLength(1);
    await act(async () => gate.resolve("preferences_unavailable"));
    expect(errors()).toEqual(["Could not save the preferences."]);
    expect(others.map((item) => item?.disabled)).toEqual(Array(4).fill(false));
  });

  test.each([
    ["Check now", current],
    ["Update", { ...installable, notice: false }],
  ] as const)(
    "%s has no action while a preference is saved, and its refusal shows",
    async (name, update) => {
      await mount(update);
      await openPreferences();
      const gate = Promise.withResolvers<string | undefined>();
      host = () => gate.promise;
      await click(button("Open at login"));
      const action = button(name);
      action.focus();
      expect(action.getAttribute("aria-disabled")).toBe("true");
      await click(action);
      expect(commands.map(({ type }) => type)).toEqual(["set_preferences"]);
      await act(async () => gate.resolve("preferences_unavailable"));
      expect(errors()).toEqual(["Could not save the preferences."]);
      expect(action.getAttribute("aria-disabled")).toBeNull();
      expect(document.activeElement).toBe(action);
      await click(action);
      expect(commands).toHaveLength(2);
    },
  );

  /** Saves the mode, and a command of the panel goes ahead of its answer. */
  async function overtaken(answer: string | undefined) {
    await mount(current);
    await openPreferences();
    const gate = Promise.withResolvers<string | undefined>();
    host = async (command) =>
      command.type === "set_update_mode" ? gate.promise : "unavailable";
    await choose("off");
    await click(button("Back"));
    await click(button("Fixture VPN: Disconnected"));
    expect(commands.map(({ type }) => type)).toEqual([
      "set_update_mode",
      "connect",
    ]);
    expect(errors()).toEqual(["Could not complete the action."]);
    await act(async () => gate.resolve(answer));
  }

  test("the mode does not stay busy when another command goes ahead", async () => {
    await overtaken(undefined);
    await openPreferences();
    expect(mode().disabled).toBe(false);
    expect(mode().getAttribute("aria-busy")).toBeNull();
  });

  test("an expired save of the mode shows, and the message of a newer command waits behind it", async () => {
    await overtaken("backend_unavailable");
    expect(errors()).toEqual([
      "The change was not confirmed. It may still be applied.",
    ]);
    const close = document.querySelector<HTMLButtonElement>(".notice-dismiss");
    if (!close) throw new Error("no error to close");
    await click(close);
    expect(errors()).toEqual(["Could not complete the action."]);
  });

  test("the announcement empties when the person chooses Later", async () => {
    await mount(available);
    const region = document.querySelector('main > [role="status"]');
    expect(region?.textContent).toBe("VPN Tray 0.6.1 is available");
    host = async () => {
      snapshot = { ...snapshot, update: { ...available, notice: false } };
      return undefined;
    };
    await click(button("Later"));
    expect(region?.textContent).toBe("");
  });

  test.each(["panel", "preferences"])(
    "View release keeps the focus in the %s",
    async (screen) => {
      await mount(available);
      if (screen === "preferences") await openPreferences();
      const view = button("View release");
      view.focus();
      const gate = Promise.withResolvers<string | undefined>();
      host = () => gate.promise;
      await click(view);
      expect(document.activeElement).toBe(view);
      expect(view.disabled).toBe(false);
      await act(async () => gate.resolve(undefined));
      expect(document.activeElement).toBe(view);
      expect(commands).toEqual([{ type: "open_release" }]);
    },
  );
});
