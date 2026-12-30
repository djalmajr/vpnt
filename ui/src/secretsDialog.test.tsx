import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* The password dialog on the mounted App: opened by the button a person uses,
   with every command recorded at the HTTP boundary. The test answers
   `save_secrets` and `connect` itself, so it can look at the time between a
   request and its answer. Texts are written out in English, not read from the
   catalog. */
let App: typeof import("./App").App;
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;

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

const vpn = (
  id: string,
  name: string,
  kind: "ipsec" | "ssl",
  state: VpnView["state"],
): VpnView => ({
  profile: {
    id,
    name,
    kind,
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 500,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 8443,
    probeMethod: "tcp",
  },
  state,
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
});

type Answer = { error: string } | "ok";

/** Mounts the App over two VPNs, "Matriz" (IPsec) and "Escritório" (SSL). */
async function mount(
  state: VpnView["state"] = "missing_secret",
  helper: Snapshot["helper"] = "installed",
) {
  let snapshot: Snapshot = {
    version: "0.1.0",
    componentVersion: "1.0.0",
    demo: false,
    helper,
    preferences: defaultPreferences,
    vpns: [
      vpn("matriz-id", "Matriz", "ipsec", state),
      vpn("escritorio-id", "Escritório", "ssl", state),
    ],
  };
  const sent: Command[] = [];
  const waiting: { type: string; answer: (answer: Answer) => void }[] = [];
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
    const { id, command } = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    let answer: Answer = "ok";
    if (
      command.type !== "get_snapshot" &&
      command.type !== "resize" &&
      command.type !== "set_draft"
    )
      sent.push(command);
    if (command.type === "request_quit")
      return new Response(
        JSON.stringify({ id, snapshot, quit: { type: "exit" } }),
      );
    if (["save_secrets", "connect", "install_helper"].includes(command.type))
      answer = await new Promise<Answer>((resolve) =>
        waiting.push({ type: command.type, answer: resolve }),
      );
    return new Response(
      JSON.stringify(answer === "ok" ? { id, snapshot } : { id, ...answer }),
    );
  }) as typeof fetch;
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale: "en-US", theme: "light" }),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
  return {
    sent,
    /** Answers the one request that is waiting, which must be of this type. */
    answer: async (type: string, answer: Answer) => {
      expect(waiting.map((request) => request.type)).toEqual([type]);
      const [request] = waiting.splice(0);
      await act(async () => request.answer(answer));
    },
    /** Answers the oldest request of this type, when others wait too. */
    answerFirst: async (type: string, answer: Answer) => {
      const index = waiting.findIndex((request) => request.type === type);
      expect(index, `a waiting ${type}`).toBeGreaterThanOrEqual(0);
      const [request] = waiting.splice(index, 1);
      await act(async () => request.answer(answer));
    },
    waiting: () => waiting.map((request) => request.type),
    /** Another program removed the VPN, and an answer that is not the one of
     * the dialog brings the news: no poll runs while a command waits. */
    removeElsewhere: async (id: string) => {
      snapshot = {
        ...snapshot,
        vpns: snapshot.vpns.filter((item) => item.profile.id !== id),
      };
      await act(async () => {
        window.dispatchEvent(new Event("vpnt:quit"));
      });
    },
  };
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

const dialogs = () => [...document.querySelectorAll("dialog")];

function dialog(): HTMLDialogElement {
  expect(dialogs()).toHaveLength(1);
  return dialogs()[0];
}

function field(label: string): HTMLInputElement {
  const input = [...dialog().querySelectorAll("label")]
    .find((item) => item.textContent?.trim() === label)
    ?.querySelector("input");
  if (!input) throw new Error(`Field ${label} not found`);
  return input;
}

const PASSWORD = "User password";
const KEY = "Gateway key (PSK)";

async function type(label: string, value: string) {
  const input = field(label);
  await act(async () => {
    Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

/** The switch of a VPN without its password opens the dialog to connect. */
async function openFromCard(name: string) {
  await click(button(`${name}: Password required`));
  expect(dialog().getAttribute("aria-label")).toBe(`Secrets for ${name}`);
}

async function openFromProfile(name: string) {
  await click(button(`Details for ${name}`));
  await click(button("Provide"));
  expect(dialog().getAttribute("aria-label")).toBe(`Secrets for ${name}`);
}

const alerts = () =>
  [...document.querySelectorAll('[role="alert"]')].map(
    (item) => item.textContent,
  );

/** Each message, and whether it is inside the dialog. */
const messages = () =>
  [...document.querySelectorAll('[role="alert"]')].map((item) => [
    item.textContent,
    !!item.closest("dialog"),
  ]);
const DENIED =
  "The system denied access to the saved password. Try again and allow access.";
const BUSY = "Disconnect this VPN before changing its profile.";

const SHELL_WARNING =
  "This looks like a shell expression. Secrets are used literally; check that this is the intended value.";

test("IPsec: the key and the password go in one command, exactly as typed", async () => {
  const app = await mount();
  await openFromProfile("Matriz");
  await type(KEY, "  key with spaces ");
  await type(PASSWORD, " pass  word\t");
  await click(button("Store", dialog()));

  expect(app.sent).toEqual([
    {
      type: "save_secrets",
      id: "matriz-id",
      password: " pass  word\t",
      psk: "  key with spaces ",
    },
  ]);
  await app.answer("save_secrets", "ok");
});

test("SSL: the dialog has no key, and the command names the VPN it was opened for", async () => {
  const app = await mount();
  await openFromProfile("Escritório");
  expect(
    [...dialog().querySelectorAll("label")].map((label) => label.textContent),
  ).toEqual([PASSWORD]);
  await type(PASSWORD, " office ");
  await click(button("Store", dialog()));

  expect(app.sent).toEqual([
    {
      type: "save_secrets",
      id: "escritorio-id",
      password: " office ",
      psk: "",
    },
  ]);
  await app.answer("save_secrets", "ok");
});

test("a secret that is missing cannot be stored", async () => {
  const app = await mount();
  await openFromProfile("Matriz");
  expect(button("Store", dialog()).disabled).toBe(true);
  await type(PASSWORD, "password");
  expect(button("Store", dialog()).disabled).toBe(true);
  await type(PASSWORD, "");
  await type(KEY, "key");
  expect(button("Store", dialog()).disabled).toBe(true);
  await type(PASSWORD, "password");
  expect(button("Store", dialog()).disabled).toBe(false);
  expect(app.sent).toEqual([]);
});

test("opened from the profile: the dialog closes after the answer and nothing connects", async () => {
  const app = await mount();
  await openFromProfile("Matriz");
  await type(KEY, "key");
  await type(PASSWORD, "password");
  await click(button("Store", dialog()));
  expect(dialogs()).toHaveLength(1);

  await app.answer("save_secrets", "ok");

  expect(dialogs()).toEqual([]);
  expect(alerts()).toEqual([]);
  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
});

for (const [state, open] of [
  ["missing_secret", () => openFromCard("Escritório")],
  [
    "credentials_rejected",
    async () => {
      const cards = [...document.querySelectorAll("article")];
      const card = cards.find((item) =>
        item.textContent?.includes("Escritório"),
      );
      if (!card) throw new Error("Card not found");
      await click(button("Change password", card));
      expect(dialog().getAttribute("aria-label")).toBe(
        "Secrets for Escritório",
      );
    },
  ],
] as const) {
  test(`opened to connect from ${state}: connect goes only after the password was stored`, async () => {
    const app = await mount(state);
    await open();
    await type(PASSWORD, "password");
    await click(button("Store and connect", dialog()));
    expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);

    await app.answer("save_secrets", "ok");

    expect(app.sent).toEqual([
      {
        type: "save_secrets",
        id: "escritorio-id",
        password: "password",
        psk: "",
      },
      { type: "connect", id: "escritorio-id" },
    ]);
    await app.answer("connect", "ok");
    expect(dialogs()).toEqual([]);
    expect(app.sent).toHaveLength(2);
  });
}

test("a refusal keeps the dialog and what was typed, shows the error and connects nothing", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await type(KEY, " key ");
  await type(PASSWORD, " password ");
  await click(button("Store and connect", dialog()));
  await app.answer("save_secrets", { error: "secret_denied" });

  expect(alerts()).toEqual([
    "The system denied access to the saved password. Try again and allow access.",
  ]);
  expect(field(KEY).value).toBe(" key ");
  expect(field(PASSWORD).value).toBe(" password ");
  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);

  // The same values can be sent again without typing them.
  await click(button("Store and connect", dialog()));
  expect(app.sent).toHaveLength(2);
  expect(app.sent[1]).toEqual(app.sent[0]);
  await app.answer("save_secrets", "ok");
  await app.answer("connect", "ok");
  expect(dialogs()).toEqual([]);
  expect(alerts()).toEqual([]);
});

for (const [name, leave] of [
  ["Cancel", () => click(button("Cancel", dialog()))],
  [
    // The browser turns Esc on a modal dialog into this event.
    "Esc",
    () =>
      act(async () => {
        dialog().dispatchEvent(new Event("cancel", { cancelable: true }));
      }),
  ],
] as const) {
  test(`${name} closes the dialog, sends nothing and forgets what was typed`, async () => {
    const app = await mount();
    await openFromCard("Matriz");
    await type(KEY, "key");
    await type(PASSWORD, "password");
    await leave();

    expect(dialogs()).toEqual([]);
    expect(app.sent).toEqual([]);

    await openFromCard("Matriz");
    expect(field(KEY).value).toBe("");
    expect(field(PASSWORD).value).toBe("");
  });
}

test("a second click while it is saving sends nothing", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await type(KEY, "key");
  await type(PASSWORD, "password");
  await click(button("Store and connect", dialog()));
  await click(button("Store and connect", dialog()));

  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
  await app.answer("save_secrets", "ok");
  await app.answer("connect", "ok");
  expect(app.sent.map((command) => command.type)).toEqual([
    "save_secrets",
    "connect",
  ]);
});

test("a shell expression shows the warning and is still sent as typed", async () => {
  const app = await mount();
  await openFromProfile("Matriz");
  const warnings = () =>
    [...dialog().querySelectorAll('[role="status"]')].map(
      (item) => item.textContent,
    );
  // A lone "$" is common in a password and is no expression.
  await type(KEY, "ke$y");
  await type(PASSWORD, "pa$$word$1");
  expect(warnings()).toEqual([]);
  for (const value of ["$(pass vpn)", "$" + "{VPN_PASSWORD}", "`pass vpn`"]) {
    await type(PASSWORD, value);
    expect(warnings(), value).toEqual([SHELL_WARNING]);
    await type(PASSWORD, "plain");
    expect(warnings()).toEqual([]);
    await type(KEY, value);
    expect(warnings(), value).toEqual([SHELL_WARNING]);
    await type(KEY, "plain");
  }
  await type(PASSWORD, "$(pass vpn)");
  await click(button("Store", dialog()));
  expect(app.sent).toEqual([
    {
      type: "save_secrets",
      id: "matriz-id",
      password: "$(pass vpn)",
      psk: "plain",
    },
  ]);
  await app.answer("save_secrets", "ok");
});

const WAYS_OUT = [
  ["Cancel", () => click(button("Cancel", dialog()))],
  [
    "Esc",
    () =>
      act(async () => {
        dialog().dispatchEvent(
          new KeyboardEvent("keydown", {
            key: "Escape",
            bubbles: true,
            cancelable: true,
          }),
        );
      }),
  ],
  ["the hidden Close", () => click(button("Close", dialog()))],
] as const;

async function submitMatriz(password = "password") {
  await type(KEY, "key");
  await type(PASSWORD, password);
  await click(button("Store and connect", dialog()));
}

for (const [name, leave] of WAYS_OUT) {
  test(`${name} while it saves closes at once, and the late answer connects nothing`, async () => {
    const app = await mount();
    await openFromCard("Matriz");
    await submitMatriz();
    await leave();
    expect(dialogs()).toEqual([]);

    await app.answer("save_secrets", "ok");

    expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
    expect(app.waiting()).toEqual([]);
    expect(dialogs()).toEqual([]);
    expect(messages()).toEqual([]);
  });

  test(`${name} while it connects lets the connection go on`, async () => {
    const app = await mount();
    await openFromCard("Matriz");
    await submitMatriz();
    await app.answer("save_secrets", "ok");
    await leave();
    expect(dialogs()).toEqual([]);

    await openFromCard("Escritório");
    await type(PASSWORD, "office");
    await app.answer("connect", "ok");

    expect(field(PASSWORD).value).toBe("office");
    expect(app.sent.map((command) => command.type)).toEqual([
      "save_secrets",
      "connect",
    ]);
  });
}

test("a late refusal, with no dialog open, shows on the page", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await click(button("Cancel", dialog()));
  await app.answer("save_secrets", { error: "secret_denied" });

  expect(messages()).toEqual([[DENIED, false]]);
  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
});

test("a late answer leaves the dialog of another VPN as it is", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await click(button("Cancel", dialog()));
  await openFromCard("Escritório");
  await type(PASSWORD, "typed for the office");
  await app.answer("save_secrets", "ok");

  expect(dialog().getAttribute("aria-label")).toBe("Secrets for Escritório");
  expect(field(PASSWORD).value).toBe("typed for the office");
  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
});

test("a late refusal behind the dialog of another VPN waits on the page", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await click(button("Cancel", dialog()));
  await openFromCard("Escritório");
  await type(PASSWORD, "office");
  await app.answer("save_secrets", { error: "secret_denied" });
  expect(messages()).toEqual([[DENIED, false]]);
  expect(field(PASSWORD).value).toBe("office");

  // Nobody has read it yet: the command of this dialog does not take it away.
  await click(button("Store and connect", dialog()));
  await app.answer("save_secrets", "ok");
  await app.answer("connect", "ok");
  expect(dialogs()).toEqual([]);
  expect(messages()).toEqual([[DENIED, false]]);
});

test("the same VPN again: the first answer neither connects nor closes the new dialog", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz("first");
  await click(button("Cancel", dialog()));
  await openFromCard("Matriz");
  await type(KEY, "key");
  await type(PASSWORD, "second");
  await app.answer("save_secrets", "ok");

  expect(field(PASSWORD).value).toBe("second");
  expect(button("Store and connect", dialog()).disabled).toBe(false);
  expect(app.sent.map((command) => command.type)).toEqual(["save_secrets"]);
});

test("the same VPN again: a first refusal shows, although a second save was sent", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz("first");
  await click(button("Cancel", dialog()));
  await openFromCard("Matriz");
  await submitMatriz("second");
  expect(app.waiting()).toEqual(["save_secrets", "save_secrets"]);

  await app.answerFirst("save_secrets", { error: "secret_denied" });
  expect(messages()).toEqual([[DENIED, false]]);
  expect(button("Store and connect", dialog()).disabled).toBe(true);
  expect(app.sent).toHaveLength(2);

  await app.answer("save_secrets", "ok");
  expect(app.sent.at(-1)).toEqual({ type: "connect", id: "matriz-id" });
  await app.answer("connect", "ok");
  expect(dialogs()).toEqual([]);
});

test("a VPN removed while its dialog saves connects nothing, and a refusal shows", async () => {
  for (const [answer, shown] of [
    ["ok", []],
    [{ error: "secret_denied" }, [[DENIED, false]]],
  ] as const) {
    const app = await mount();
    await openFromCard("Matriz");
    await submitMatriz();
    await app.removeElsewhere("matriz-id");
    expect(dialogs()).toEqual([]);
    await app.answer("save_secrets", answer);

    expect(
      app.sent.filter((command) => command.type !== "request_quit"),
    ).toHaveLength(1);
    expect(messages()).toEqual(shown.map((message) => [...message]));
    await act(async () => root?.unmount());
    root = undefined;
    container?.remove();
  }
});

for (const [from, open, submit] of [
  ["the card", openFromCard, "Store and connect"],
  ["the profile", openFromProfile, "Store"],
] as const) {
  test(`opened from ${from}: a refusal shows in the dialog, and leaves on typing or a new try`, async () => {
    const app = await mount();
    await open("Matriz");
    await type(KEY, "key");
    await type(PASSWORD, "password");
    const refuse = async () => {
      await click(button(submit, dialog()));
      expect(messages()).toEqual([]);
      await app.answer("save_secrets", { error: "secret_denied" });
      expect(messages()).toEqual([[DENIED, true]]);
    };
    await refuse();
    // Above the actions.
    expect(
      dialog().querySelector(".actions")?.previousElementSibling?.textContent,
    ).toBe(DENIED);
    await type(PASSWORD, "another");
    expect(messages()).toEqual([]);
    await refuse();
    await type(KEY, "another key");
    expect(messages()).toEqual([]);
    await refuse();
    // The new try takes the message away before its answer.
    await refuse();
    expect(field(KEY).value).toBe("another key");
    expect(field(PASSWORD).value).toBe("another");
    expect(app.sent).toHaveLength(4);
  });
}

test("a refused connection shows in the dialog, and a new try stores and connects", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await app.answer("save_secrets", "ok");
  await app.answer("connect", { error: "profile_busy" });

  expect(messages()).toEqual([[BUSY, true]]);
  expect(field(KEY).value).toBe("key");
  expect(field(PASSWORD).value).toBe("password");

  await click(button("Store and connect", dialog()));
  expect(messages()).toEqual([]);
  await app.answer("save_secrets", "ok");
  await app.answer("connect", "ok");
  expect(dialogs()).toEqual([]);
  expect(app.sent.map((command) => command.type)).toEqual([
    "save_secrets",
    "connect",
    "save_secrets",
    "connect",
  ]);
});

test("a refused connection after the dialog closed shows on the page", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await app.answer("save_secrets", "ok");
  await click(button("Cancel", dialog()));
  await app.answer("connect", { error: "profile_busy" });
  expect(messages()).toEqual([[BUSY, false]]);
});

test("an old error of the page leaves when the dialog sends a command", async () => {
  const app = await mount();
  await openFromCard("Matriz");
  await submitMatriz();
  await click(button("Cancel", dialog()));
  await app.answer("save_secrets", { error: "secret_denied" });
  await openFromCard("Matriz");
  expect(messages()).toEqual([[DENIED, false]]);
  await submitMatriz();
  expect(messages()).toEqual([]);
  await app.answer("save_secrets", "ok");
  await app.answer("connect", "ok");
});

test("a password stored while the component installs still connects", async () => {
  const app = await mount("missing_secret", "outdated");
  await click(button("Update"));
  await openFromCard("Matriz");
  await submitMatriz();
  expect(app.waiting()).toEqual(["install_helper", "save_secrets"]);
  await app.answerFirst("save_secrets", "ok");
  expect(app.sent.at(-1)).toEqual({ type: "connect", id: "matriz-id" });
  await app.answerFirst("connect", { error: "component_busy" });
  expect(messages().map(([, inside]) => inside)).toEqual([true]);
  expect(messages()[0][0]).not.toBe("Could not complete the action.");
  await app.answerFirst("install_helper", "ok");
});
