import { describe, expect, test } from "bun:test";
import { isValidElement, type ReactElement, type ReactNode } from "react";
import { Footer } from "./components/Footer";
import { VpnCardBody } from "./components/VpnCard";
import { type Locale, translate } from "./i18n";
import type { Command, ConnectionState, Snapshot, VpnView } from "./model";
import type { Run } from "./navigation";

const profile: VpnView["profile"] = {
  id: "retry-fixture",
  name: "FixtureVPN",
  kind: "ssl",
  gateway: "vpn.example.test",
  username: "fixture",
  networks: ["192.0.2.0/24"],
  port: 443,
  certificate: "",
  probeHost: "192.0.2.1",
  probePort: 8443,
  probeMethod: "tcp",
};

const at1435 = Math.floor(new Date(2026, 11, 30, 14, 35).getTime() / 1000);

function view(
  state: ConnectionState,
  retryAt?: number,
  cleaning = false,
): VpnView {
  return {
    profile,
    state,
    cleaning,
    cleanupVerifying: false,
    hasPassword: true,
    hasPsk: true,
    log: [],
    ...(retryAt === undefined ? {} : { retryAt }),
    ...(state === "dropped" || state === "gateway_timeout"
      ? { failure: { code: "backend_failure", step: "health" as const } }
      : {}),
  };
}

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

function buttons(tree: ReactNode): ReactElement[] {
  const found: ReactElement[] = [];
  walk(tree, (element) => {
    if (element.type === "button") found.push(element);
  });
  return found;
}

function byText(tree: ReactNode, text: string): ReactElement | undefined {
  return buttons(tree).find(
    (button) => textOf(props(button).children) === text,
  );
}

function click(element: ReactElement, event?: { currentTarget: Element }) {
  const handler = props(element).onClick;
  if (typeof handler === "function") (handler as (e?: unknown) => void)(event);
}

function card(
  state: ConnectionState,
  options: {
    locale: Locale;
    retryAt?: number;
    cleaning?: boolean;
    dismissed?: boolean;
  },
) {
  const commands: Command[] = [];
  // The card reads the screen language from the document; stub it when the
  // pure render runs without a DOM, and drop the stub after the render.
  const stubbed = typeof document === "undefined";
  if (stubbed) {
    (globalThis as { document?: unknown }).document = {
      documentElement: { lang: options.locale },
    };
  } else {
    document.documentElement.lang = options.locale;
  }
  const run: Run = async (command) => {
    commands.push(command);
    return true;
  };
  const tree = VpnCardBody({
    vpn: view(state, options.retryAt, options.cleaning ?? false),
    dismissed: options.dismissed ?? false,
    dismiss: () => {},
    t: (key, values) => translate(options.locale, key, values),
    run,
    navigate: () => {},
    secrets: () => {},
  });
  if (stubbed) delete (globalThis as { document?: unknown }).document;
  return { tree, commands };
}

describe("espera após a queda (VPT-178)", () => {
  test("aviso dropped: motivo, hora e Tentar agora / Parar de tentar, sem Ver log", () => {
    const s = card("dropped", { locale: "pt-BR", retryAt: at1435 });
    const text = textOf(s.tree);
    expect(text).toContain(translate("pt-BR", "droppedHint"));
    expect(text).toContain("Nova tentativa às 14:35.");
    expect(text).not.toContain(translate("pt-BR", "viewLog"));
    const tryNow = byText(s.tree, translate("pt-BR", "tryNow"));
    const stop = byText(s.tree, translate("pt-BR", "stopTrying"));
    expect(tryNow).toBeDefined();
    expect(stop).toBeDefined();
    if (!tryNow || !stop) throw new Error("retry buttons missing");
    expect(props(tryNow)["aria-disabled"]).toBeUndefined();
    expect(props(stop)["aria-disabled"]).toBeUndefined();
    click(tryNow);
    click(stop);
    expect(s.commands).toEqual([
      { type: "reconnect", id: profile.id },
      { type: "disconnect", id: profile.id },
    ]);
  });

  test("aviso gateway_timeout em en-US: hora com NBSP antes de PM", () => {
    const s = card("gateway_timeout", { locale: "en-US", retryAt: at1435 });
    const text = textOf(s.tree);
    expect(text).toContain("Next try at 2:35\u00A0PM.");
    expect(text).not.toContain("2:35 PM");
    expect(byText(s.tree, "Try now")).toBeDefined();
    expect(byText(s.tree, "Stop trying")).toBeDefined();
    expect(byText(s.tree, translate("en-US", "viewLog"))).toBeUndefined();
  });

  test("sem retryAt o aviso mantém Reconectar/Tentar de novo e Ver log", () => {
    const s = card("dropped", { locale: "pt-BR" });
    expect(textOf(s.tree)).not.toContain("Nova tentativa");
    expect(byText(s.tree, translate("pt-BR", "tryNow"))).toBeUndefined();
    expect(byText(s.tree, translate("pt-BR", "stopTrying"))).toBeUndefined();
    expect(byText(s.tree, translate("pt-BR", "reconnect"))).toBeDefined();
    expect(byText(s.tree, translate("pt-BR", "viewLog"))).toBeDefined();
    const g = card("gateway_timeout", { locale: "pt-BR" });
    expect(byText(g.tree, translate("pt-BR", "tryAgain"))).toBeDefined();
  });

  test("aviso fechado: linha com retryLine, ponto muted e Parar de tentar sem spinner", () => {
    const s = card("dropped", {
      locale: "pt-BR",
      retryAt: at1435,
      dismissed: true,
    });
    const text = textOf(s.tree);
    expect(text).toContain("Nova tentativa às 14:35");
    expect(text).not.toContain(translate("pt-BR", "state.off"));
    const stop = byText(s.tree, translate("pt-BR", "stopTrying"));
    expect(stop).toBeDefined();
    if (!stop) throw new Error("stop missing");
    expect(String(props(stop).className).split(" ")).toContain("card-cancel");
    expect(props(stop).children).toBe(translate("pt-BR", "stopTrying"));
    const switchEl = buttons(s.tree).find((b) =>
      String(props(b).className).split(" ").includes("switch"),
    );
    expect(switchEl).toBeDefined();
    if (!switchEl) throw new Error("switch missing");
    expect(props(switchEl)["aria-label"]).toBe(
      `${profile.name}: ${translate("pt-BR", "state.off")}`,
    );
    click(stop);
    expect(s.commands).toEqual([{ type: "disconnect", id: profile.id }]);
  });

  test("sem rede mantém o texto e ganha Parar de tentar só com retryAt", () => {
    const withRetry = card("offline", { locale: "pt-BR", retryAt: at1435 });
    expect(textOf(withRetry.tree)).toContain(
      translate("pt-BR", "state.offline"),
    );
    const stop = byText(withRetry.tree, translate("pt-BR", "stopTrying"));
    expect(stop).toBeDefined();
    if (!stop) throw new Error("stop missing");
    click(stop);
    expect(withRetry.commands).toEqual([
      { type: "disconnect", id: profile.id },
    ]);
    const without = card("offline", { locale: "pt-BR" });
    expect(
      byText(without.tree, translate("pt-BR", "stopTrying")),
    ).toBeUndefined();
  });

  test("durante a limpeza Tentar agora fica aria-disabled e Parar de tentar funciona", () => {
    const s = card("dropped", {
      locale: "pt-BR",
      retryAt: at1435,
      cleaning: true,
    });
    const tryNow = byText(s.tree, translate("pt-BR", "tryNow"));
    const stop = byText(s.tree, translate("pt-BR", "stopTrying"));
    expect(tryNow).toBeDefined();
    expect(stop).toBeDefined();
    if (!tryNow || !stop) throw new Error("retry buttons missing");
    expect(props(tryNow).disabled).toBeUndefined();
    expect(props(tryNow)["aria-disabled"]).toBe(true);
    expect(props(stop)["aria-disabled"]).toBeUndefined();
    click(tryNow);
    expect(s.commands).toEqual([]);
    click(stop);
    expect(s.commands).toEqual([{ type: "disconnect", id: profile.id }]);
  });

  test("hora vencida: some só enquanto a limpeza segura a tentativa", () => {
    const now = Math.floor(Date.now() / 1000);
    const hour = /Nova tentativa às/;
    for (const { cleaning, retryAt, shown } of [
      { cleaning: true, retryAt: now, shown: false },
      { cleaning: true, retryAt: now + 60, shown: true },
      { cleaning: false, retryAt: now, shown: true },
    ]) {
      for (const dismissed of [false, true]) {
        const s = card("dropped", {
          locale: "pt-BR",
          retryAt,
          cleaning,
          dismissed,
        });
        const text = textOf(s.tree);
        expect(hour.test(text)).toBe(shown);
        expect(text).toContain(shown && dismissed ? "Nova" : "A conexão caiu");
        expect(byText(s.tree, translate("pt-BR", "stopTrying"))).toBeDefined();
      }
    }
  });
});

// Footer as a pure render: the `disabled` props handed to the Radix items
// are the production decision; the mounted menu is proved by the captures.
function footerItems(vpns: VpnView[]) {
  const commands: Command[] = [];
  const snapshot: Snapshot = {
    version: "0.9.0",
    componentVersion: "1",
    demo: false,
    helper: "installed",
    preferences: {
      interval: 30,
      notify: true,
      reconnect: true,
      startup: false,
    },
    vpns,
  };
  const tree = Footer({
    snapshot,
    navigate: () => {},
    run: async (command: Command) => {
      commands.push(command);
      return true;
    },
    quit: () => {},
    t: (key, values) => translate("pt-BR", key, values),
  });
  const items: { label: string; disabled: unknown; onSelect: () => void }[] =
    [];
  walk(tree, (element) => {
    if (
      typeof element.type === "function" &&
      (element.type as { name?: string }).name === "MenuItem"
    ) {
      items.push({
        label: textOf(props(element).children),
        disabled: props(element).disabled,
        onSelect: props(element).onSelect as () => void,
      });
    }
  });
  return { items, commands };
}

describe("menu Opções: Desligar tudo com VPN esperando", () => {
  test("só esperando: Desligar tudo ativo, Testar agora inativo; selecionar envia disconnect_all", async () => {
    const { items, commands } = footerItems([view("dropped", at1435)]);
    const all = items.find(
      (item) => item.label === translate("pt-BR", "disconnectAll"),
    );
    const testNow = items.find(
      (item) => item.label === translate("pt-BR", "testNow"),
    );
    expect(all).toBeDefined();
    expect(testNow).toBeDefined();
    expect(all?.disabled).toBe(false);
    expect(testNow?.disabled).toBe(true);
    await all?.onSelect();
    expect(commands).toEqual([{ type: "disconnect_all" }]);
  });

  test("sem espera nem ativa: ambos inativos", () => {
    const { items } = footerItems([view("off")]);
    expect(
      items.find((item) => item.label === translate("pt-BR", "disconnectAll"))
        ?.disabled,
    ).toBe(true);
    expect(
      items.find((item) => item.label === translate("pt-BR", "testNow"))
        ?.disabled,
    ).toBe(true);
  });
});
