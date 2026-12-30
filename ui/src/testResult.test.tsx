import { describe, expect, test } from "bun:test";
import {
  createElement,
  isValidElement,
  type ReactElement,
  type ReactNode,
} from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { VpnCardBody } from "./components/VpnCard";
import { translate } from "./i18n";
import type { ConnectionState, Snapshot, VpnView } from "./model";
import { Log } from "./screens/Log";
import { defaultPreferences } from "./settings";

const profile: VpnView["profile"] = {
  id: "test-fixture",
  name: "FixtureVPN",
  kind: "ipsec",
  gateway: "vpn.example.test",
  username: "fixture",
  networks: ["192.0.2.0/24"],
  port: 500,
  certificate: "",
  probeHost: "192.0.2.1",
  probePort: 8443,
  probeMethod: "ping_tcp",
};

const view = (state: ConnectionState, test?: VpnView["test"]): VpnView => ({
  profile,
  state,
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: true,
  hasPsk: true,
  log: [],
  ...(test ? { test } : {}),
});

type Props = Record<string, unknown> & { children?: ReactNode };
const props = (element: ReactElement): Props => element.props as Props;

function walk(node: ReactNode, visit: (element: ReactElement) => void) {
  if (Array.isArray(node)) {
    for (const child of node) walk(child, visit);
    return;
  }
  if (typeof node !== "object" || node === null || !isValidElement(node))
    return;
  visit(node);
  walk(props(node).children, visit);
}

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (typeof node === "object" && node !== null && isValidElement(node))
    return textOf(props(node).children);
  return "";
}

function classOf(element: ReactElement): string {
  return String(props(element).className ?? "");
}

function card(
  state: ConnectionState,
  test: VpnView["test"],
  locale: "pt-BR" | "en-US",
) {
  const commands: unknown[] = [];
  const tree = VpnCardBody({
    vpn: view(state, test),
    t: (key, values) => translate(locale, key, values),
    run: async (command) => {
      commands.push(command);
      return true;
    },
    navigate: () => {},
    secrets: () => {},
  });
  const status: ReactElement[] = [];
  const switches: ReactElement[] = [];
  walk(tree, (element) => {
    if (classOf(element).split(" ").includes("status-line"))
      status.push(element);
    if (classOf(element).split(" ").includes("switch")) switches.push(element);
  });
  expect(status).toHaveLength(1);
  expect(switches).toHaveLength(1);
  let dotParent: ReactElement | undefined;
  const findDot = (node: ReactNode, parent: ReactElement | undefined) => {
    if (Array.isArray(node)) {
      for (const child of node) findDot(child, parent);
      return;
    }
    if (typeof node !== "object" || node === null || !isValidElement(node))
      return;
    if (classOf(node).split(" ").includes("dot")) {
      dotParent = parent;
      return;
    }
    findDot(props(node).children, node);
  };
  findDot(status[0], undefined);
  expect(dotParent).toBeDefined();
  return {
    tree,
    status: status[0],
    switch: switches[0],
    dotParent: dotParent as ReactElement,
    commands,
  };
}

for (const locale of ["pt-BR", "en-US"] as const) {
  describe(`resultado do teste no cartão: ${locale}`, () => {
    test("em curso mostra verifying e esmaece o interruptor sem desativá-lo", () => {
      const c = card("connected", "running", locale);
      expect(textOf(c.status)).toContain(translate(locale, "state.verifying"));
      expect(classOf(c.switch).split(" ")).toContain("dim");
      expect(props(c.switch)["aria-disabled"]).toBeUndefined();
      expect(props(c.switch)["aria-label"]).toBe(
        `${profile.name}: ${translate(locale, "state.connected")}`,
      );
    });

    test("passou mostra o texto e o ponto verde", () => {
      const c = card("connected", "passed", locale);
      expect(textOf(c.status)).toContain(translate(locale, "testPassed"));
      expect(classOf(c.dotParent)).toContain("success-text");
      expect(props(c.switch)["aria-label"]).toBe(
        `${profile.name}: ${translate(locale, "state.connected")}`,
      );
    });

    test("não passou mostra o texto e o ponto laranja", () => {
      const c = card("verifying", "no_response", locale);
      expect(textOf(c.status)).toContain(translate(locale, "testNoResponse"));
      expect(classOf(c.dotParent)).toContain("warning-text");
    });

    test("sem teste, a linha volta ao estado", () => {
      const c = card("connected", undefined, locale);
      expect(textOf(c.status)).toContain(translate(locale, "state.connected"));
    });
  });

  test(`log do teste: ${locale}`, () => {
    const vpn: VpnView = {
      ...view("connected"),
      log: [
        { timestamp: 1700000000, state: "connected" },
        { timestamp: 1700000060, state: "connected", test: "passed" },
        { timestamp: 1700000120, state: "connected", test: "no_response" },
      ],
    };
    const snapshot: Snapshot = {
      version: "0.1.0",
      componentVersion: "1.0.0",
      demo: false,
      helper: "installed",
      preferences: defaultPreferences,
      vpns: [vpn],
    };
    const html = renderToStaticMarkup(
      createElement(Log, {
        snapshot,
        navigate: () => {},
        run: async () => true,
        t: (key, values) => translate(locale, key, values),
        locale,
      }),
    );
    expect(html).toContain(translate(locale, "state.connected"));
    expect(html).toContain(translate(locale, "logTestPassed"));
    expect(html).toContain(translate(locale, "logTestNoResponse"));
  });
}
