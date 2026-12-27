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
  }, 15_000);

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
      await pressEscape();
      await act(async () => {
        dialog()?.dispatchEvent(new Event("cancel", { cancelable: true }));
      });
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
  }, 15_000);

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
      "The update failed. The new version did not open, and the previous one is back. Version 0.6.0 keeps working.",
    ]);
  }, 15_000);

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
      ],
      [
        "This version also updates the administrator component. macOS will ask for your password.",
      ],
      ["Atualizar", "Update"],
    ],
  ] as [string, Partial<InstallView>, string[], string[], [string, string]][])(
    "says %s",
    async (_, install, pt, en, [confirmPt, confirmEn]) => {
      await mount(ready(install), "pt-BR");
      expect(shown()).toEqual({
        title: "Atualizar para a 0.6.1?",
        body: pt,
        buttons: ["Cancelar", confirmPt],
      });
      await act(async () => root?.unmount());
      container?.remove();
      await mount(ready(install), "en-US");
      expect(shown()).toEqual({
        title: "Update to 0.6.1?",
        body: en,
        buttons: ["Cancel", confirmEn],
      });
      await click(all<HTMLButtonElement>("dialog .primary")[0]);
      expect(commands).toEqual([
        {
          type: "confirm_update",
          version: "0.6.1",
          confirmed_ids: (install.targets ?? []).map(({ id }) => id),
        },
      ]);
    },
  );

  test("a list that changed keeps the dialog, shows the new one and sends it", async () => {
    await mount(ready({ targets: [CLUSTER] }));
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
    await click(button("Disconnect and update"));
    snapshot = { ...snapshot, update: installable };
    await act(async () => gate.resolve("update_changed"));
    await publish(installable);
    expect(dialog()).toBeNull();
    expect(errors()).toEqual([]);
  });
});

describe("update that failed", () => {
  const KEEPS = {
    pt: "A versão 0.6.0 continua funcionando.",
    en: "Version 0.6.0 keeps working.",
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
    const failed = during({
      phase: "failed",
      reason: reason as InstallView["reason"],
    });
    await mount(failed, "pt-BR");
    expect(shown()).toEqual({
      title: "A atualização falhou",
      body: [`${pt} ${KEEPS.pt}`],
      buttons: ["Fechar", retry ? "Tentar de novo" : "Baixar à mão"],
    });
    expect(texts(".link")).toEqual(retry ? ["Baixar à mão"] : []);
    await act(async () => root?.unmount());
    container?.remove();

    await mount(failed);
    expect(shown()).toEqual({
      title: "The update failed",
      body: [`${en} ${KEEPS.en}`],
      buttons: ["Close", retry ? "Try again" : "Download manually"],
    });
    expect(texts(".link")).toEqual(retry ? ["Download manually"] : []);
    // One Close only, also for a screen reader.
    expect(texts("button")).toHaveLength(retry ? 3 : 2);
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

  test("an expired save of the mode keeps the message of a newer command", async () => {
    await overtaken("backend_unavailable");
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
