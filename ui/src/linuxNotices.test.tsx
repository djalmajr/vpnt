import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { Command, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* Mounts the real App to prove the Linux lease notice: the backend never
   identifies which lease caused tunnel_lease_present, so the card renders
   the generic hint for every shape of competing-active snapshot (one, two,
   transitioning or OVPN others, or none) and never names a VPN. Locale is
   pt-BR and en-US. A dismissed notice hides, reads off, and comes back when
   the failure identity changes. */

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
// Imported after the DOM is registered so the module graph sees the document.
let App: typeof import("./App").App;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let currentSnapshot: Snapshot;
let commands: Command[] = [];
const originalFetch = globalThis.fetch;

const dropped: VpnView = {
  profile: {
    id: "dropped-fixture",
    name: "Dropped VPN",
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
  state: "dropped",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: true,
  hasPsk: true,
  log: [],
  failure: { code: "tunnel_lease_present", step: "tunnel" },
};

function other(
  id: string,
  name: string,
  state: VpnView["state"],
  kind: VpnView["profile"]["kind"] = "ssl",
): VpnView {
  return {
    profile: { ...dropped.profile, id, name, kind },
    state,
    cleaning: false,
    cleanupVerifying: false,
    hasPassword: true,
    hasPsk: false,
    log: [],
  };
}

function snapshotWith(vpns: VpnView[]): Snapshot {
  return {
    version: "0.1.0",
    componentVersion: "1.0.0",
    demo: false,
    helper: "installed",
    preferences: defaultPreferences,
    vpns,
  };
}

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
    globalThis.fetch = originalFetch;
    localStorage.clear();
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

async function mount(
  locale: "pt-BR" | "en-US",
  vpns: VpnView[],
): Promise<void> {
  if (root) {
    await act(async () => root?.unmount());
    root = undefined;
    container?.remove();
    container = undefined;
  }
  commands = [];
  currentSnapshot = snapshotWith(vpns);
  localStorage.setItem(
    "vpnt.preferences.v1",
    JSON.stringify({ locale, theme: "light" }),
  );
  globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)) as {
      id: string;
      command: Command;
    };
    commands.push(request.command);
    return Response.json({ id: request.id, snapshot: currentSnapshot });
  }) as typeof fetch;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => root?.render(createElement(App)));
}

function noticeText(): string {
  return document.querySelector(".vpn-card .notice")?.textContent ?? "";
}

// The generic lease hint is asserted as a literal, not through the catalog,
// so a mistranslation or a reintroduced name-inference fails here.
const genericEn =
  "Another VPN is using or updating reserved network resources. Check the active connections and try again.";
const genericPt =
  "Outra VPN está usando ou atualizando recursos de rede reservados. Confira as conexões ativas e tente novamente.";

test("en-US: one connected IPsec/SSL profile keeps the generic notice", async () => {
  await mount("en-US", [dropped, other("other-1", "Alpha VPN", "connected")]);
  expect(noticeText()).toContain(genericEn);
  expect(noticeText()).not.toContain("Alpha VPN");
});

test("en-US: two connected IPsec/SSL profiles stay generic", async () => {
  await mount("en-US", [
    dropped,
    other("other-1", "Alpha VPN", "connected"),
    other("other-2", "Beta VPN", "connected", "ipsec"),
  ]);
  expect(noticeText()).toContain(genericEn);
  expect(noticeText()).not.toContain("Alpha VPN");
  expect(noticeText()).not.toContain("Beta VPN");
});

test("en-US: transitioning and OVPN others stay generic", async () => {
  await mount("en-US", [dropped, other("other-1", "Alpha VPN", "connecting")]);
  expect(noticeText()).toContain(genericEn);
  await mount("en-US", [
    dropped,
    other("other-1", "Alpha VPN", "connected", "ovpn"),
  ]);
  expect(noticeText()).toContain(genericEn);
  expect(noticeText()).not.toContain("Alpha VPN");
});

test("en-US: no other connected profile is generic", async () => {
  await mount("en-US", [dropped]);
  expect(noticeText()).toContain(genericEn);
});

test("pt-BR: the generic lease notice is in Portuguese and names nobody", async () => {
  await mount("pt-BR", [dropped, other("other-1", "Alpha VPN", "connected")]);
  expect(noticeText()).toContain(genericPt);
  expect(noticeText()).not.toContain("Alpha VPN");
  expect(noticeText()).not.toContain("Another VPN is using");
  await mount("pt-BR", [dropped]);
  expect(noticeText()).toContain(genericPt);
});

test("the notice stays generic when the snapshot changes", async () => {
  await mount("en-US", [dropped]);
  expect(noticeText()).toContain(genericEn);
  // A fresh snapshot that adds one other connected VPN names nobody: the
  // backend does not identify the lease holder.
  currentSnapshot = snapshotWith([
    dropped,
    other("other-1", "Gamma VPN", "connected"),
  ]);
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 600));
  });
  expect(noticeText()).toContain(genericEn);
  expect(noticeText()).not.toContain("Gamma VPN");
});

test("the dropped card keeps its notice with a new snapshot while cleaning", async () => {
  await mount("en-US", [
    { ...dropped, cleaning: true },
    other("other-1", "Alpha VPN", "connected"),
  ]);
  expect(noticeText()).toContain(genericEn);
  expect(noticeText()).toContain("Cleaning up the previous attempt");
});

test("en-US: dismissing a typed notice hides it and the card reads off", async () => {
  await mount("en-US", [dropped, other("other-1", "Alpha VPN", "connected")]);
  const close = document.querySelector<HTMLButtonElement>(
    ".vpn-card .notice-dismiss",
  );
  expect(close).not.toBeNull();
  expect(noticeText()).toContain(genericEn);
  await act(async () => close?.click());
  // The Notice stays hidden; only the switch and the chevron remain.
  expect(document.querySelector(".vpn-card .notice")).toBeNull();
  expect(document.querySelector(".vpn-card .notice-dismiss")).toBeNull();
  const switchButton =
    document.querySelector<HTMLButtonElement>(".vpn-card .switch");
  if (!switchButton) throw new Error("switch missing");
  expect(document.activeElement).toBe(switchButton);
  // The visible line and the accessible name of the switch agree: off, muted.
  const line = document.querySelector(".vpn-card .card-state");
  expect(line?.textContent).toContain("Disconnected");
  expect(line?.textContent).not.toContain("Connection dropped");
  expect(
    document.querySelector(".vpn-card .card-state .dot")?.parentElement
      ?.className,
  ).toBe("muted");
  expect(switchButton.getAttribute("aria-label")).toBe(
    `${dropped.profile.name}: Disconnected`,
  );
  expect(switchButton.getAttribute("aria-pressed")).toBe("false");
  // The app keeps the close, carrying the identity of the dismissed notice.
  const dismiss = commands.find((command) => command.type === "dismiss");
  expect(dismiss).toEqual({
    type: "dismiss",
    id: dropped.profile.id,
    state: "dropped",
    log_len: 0,
    last_timestamp: null,
  });
});

test("en-US: a host dismissal hides the notice with no dismiss command and a new log entry brings it back", async () => {
  await mount("en-US", [
    {
      ...dropped,
      log: [{ state: "dropped", timestamp: 1 }],
      noticeDismissed: true,
    },
  ]);
  // The host already dismissed this notice (e.g. via `vpnt ctl dismiss`):
  // the card shows no notice, reads off, and the panel sent no dismiss.
  expect(document.querySelector(".vpn-card .notice")).toBeNull();
  expect(document.querySelector(".vpn-card .notice-dismiss")).toBeNull();
  const line = document.querySelector(".vpn-card .card-state");
  expect(line?.textContent).toContain("Disconnected");
  expect(line?.textContent).not.toContain("Connection dropped");
  expect(
    document.querySelector(".vpn-card .card-state .dot")?.parentElement
      ?.className,
  ).toBe("muted");
  const switchButton =
    document.querySelector<HTMLButtonElement>(".vpn-card .switch");
  expect(switchButton?.getAttribute("aria-label")).toBe(
    `${dropped.profile.name}: Disconnected`,
  );
  expect(
    commands.find((command) => command.type === "dismiss"),
  ).toBeUndefined();
  // A later poll with a new log entry and no host dismissal brings it back.
  currentSnapshot = snapshotWith([
    {
      ...dropped,
      log: [
        { state: "dropped", timestamp: 1 },
        { state: "dropped", timestamp: 2 },
      ],
    },
  ]);
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 600));
  });
  expect(noticeText()).toContain(genericEn);
  expect(document.querySelector(".vpn-card .notice-dismiss")).not.toBeNull();
  expect(
    commands.find((command) => command.type === "dismiss"),
  ).toBeUndefined();
});

test("en-US: a host dismissal hides only its own card", async () => {
  await mount("en-US", [
    { ...dropped, noticeDismissed: true },
    {
      ...dropped,
      profile: { ...dropped.profile, id: "second", name: "Second VPN" },
    },
  ]);
  expect(document.querySelectorAll(".vpn-card .notice").length).toBe(1);
});

test("en-US: the dismissed typed notice reappears when the failure identity changes", async () => {
  await mount("en-US", [
    { ...dropped, log: [{ state: "dropped", timestamp: 1 }] },
    other("other-1", "Alpha VPN", "connected"),
  ]);
  const close = document.querySelector<HTMLButtonElement>(
    ".vpn-card .notice-dismiss",
  );
  expect(close).not.toBeNull();
  await act(async () => close?.click());
  expect(document.querySelector(".vpn-card .notice")).toBeNull();
  // A new log entry is a real transition: the dismissed notice returns with
  // the current identity, not a stale copy of the dismissed one.
  currentSnapshot = snapshotWith([
    {
      ...dropped,
      log: [
        { state: "dropped", timestamp: 1 },
        { state: "dropped", timestamp: 2 },
      ],
    },
    other("other-1", "Alpha VPN", "connected"),
  ]);
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 600));
  });
  expect(noticeText()).toContain(genericEn);
  expect(document.querySelector(".vpn-card .notice-dismiss")).not.toBeNull();
});
