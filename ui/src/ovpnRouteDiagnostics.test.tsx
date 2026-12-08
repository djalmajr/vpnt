import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  test,
} from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import type { T } from "./components/common";
import { type Locale, translate } from "./i18n";
import type { Command, OvpnRouteDiagnostic, Snapshot, VpnView } from "./model";
import { defaultPreferences } from "./settings";

/* Fixtures sintéticas de frontend: provam renderização e dispatch no DOM.
 * Não provam VPN real, IPC nativo nem comportamento de rede. */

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
// test file in the process, so a static import here would evaluate the screen
// (and the libraries it pulls in) before any document exists.
let Log: typeof import("./screens/Log").Log;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let commands: Command[];
let held: Array<{ resolve: (ok: boolean) => void }> = [];
let snapshot: Snapshot;
let locale: Locale;
let selectedId: string | undefined;

const ovpn = (id: string): VpnView => ({
  profile: {
    id,
    name: `Fixture ${id}`,
    kind: "ovpn",
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 1194,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 443,
    probeMethod: "tcp",
    ovpn: {
      certificateId: "00af",
      module: "/usr/lib/libpkcs11-module.so",
      tls: "pkcs1_only",
    },
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [{ timestamp: 1, state: "off" }],
});
const ssl = (id: string): VpnView => ({
  profile: {
    id,
    name: `Fixture ${id}`,
    kind: "ssl",
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 443,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 443,
    probeMethod: "tcp",
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [{ timestamp: 1, state: "off" }],
});
const withSnapshot = (
  vpns: VpnView[],
  extra: Partial<Snapshot> = {},
): Snapshot => ({
  version: "0.1.0",
  demo: false,
  helper: "installed",
  preferences: defaultPreferences,
  vpns,
  ...extra,
});
type ReadyFixture = Partial<
  Omit<OvpnRouteDiagnostic, "profileId" | "destination" | "status">
> &
  Pick<OvpnRouteDiagnostic, "profileId" | "destination">;
const ready = (fixture: ReadyFixture): OvpnRouteDiagnostic => ({
  status: "ready",
  ...fixture,
});

/** Every command answer stays held until the test releases it with
 * `respond`, so pending states are observed instead of raced. */
const run = (command: Command) => {
  commands.push(command);
  return new Promise<boolean>((resolve) => held.push({ resolve }));
};
const makeT = () => ((key, values) => translate(locale, key, values)) as T;

beforeAll(async () => {
  GlobalRegistrator.register({ url: "http://localhost/" });
  scope.IS_REACT_ACT_ENVIRONMENT = true;
  ({ createRoot } = await import("react-dom/client"));
  ({ Log } = await import("./screens/Log"));
});

afterEach(async () => {
  try {
    if (root) await act(async () => root?.unmount());
  } finally {
    root = undefined;
    container?.remove();
    container = undefined;
    commands = [];
    held = [];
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

async function render() {
  await act(async () => {
    root?.render(
      createElement(Log, {
        snapshot,
        id: selectedId,
        navigate: () => {},
        run,
        t: makeT(),
        locale,
      }),
    );
  });
}
async function mount(
  value: Snapshot,
  options: { id?: string; locale?: Locale } = {},
) {
  // Repeated mounts inside one test start clean: no leftover tree or request.
  if (root) await act(async () => root?.unmount());
  container?.remove();
  commands = [];
  held = [];
  snapshot = value;
  locale = options.locale ?? "en-US";
  selectedId = options.id;
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await render();
}
/** Republishes the snapshot the way the broker would (command reply or poll). */
async function republish(value: Snapshot) {
  snapshot = value;
  await render();
}
async function respond(ok: boolean) {
  const batch = held;
  held = [];
  await act(async () => {
    for (const item of batch) item.resolve(ok);
  });
}

const fieldInput = () => {
  const input = document.querySelector<HTMLInputElement>("form input");
  if (!input) throw new Error("destination input not found");
  return input;
};
const inspectButton = () => {
  const button = document.querySelector<HTMLButtonElement>(
    'form button[type="submit"]',
  );
  if (!button) throw new Error("inspect button not found");
  return button;
};
const tabButtons = () => [
  ...document.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
];
async function typeDestination(value: string) {
  const input = fieldInput();
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("native value setter missing");
  await act(async () => {
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
async function click(element: HTMLElement) {
  await act(async () => element.click());
}
const statuses = () =>
  [...document.querySelectorAll('[role="status"]')].map(
    (item) => item.textContent ?? "",
  );
/** Value cell text of each `.setting-row`, in order. */
const rowValues = () =>
  [...document.querySelectorAll<HTMLElement>(".setting-row")].map((row) => {
    const clone = row.cloneNode(true) as HTMLElement;
    clone.querySelector("span")?.remove();
    return (clone.textContent ?? "").trim();
  });
const rowLabels = () =>
  [...document.querySelectorAll(".setting-label")].map(
    (item) => item.textContent ?? "",
  );
const routeCommands = () =>
  commands.filter((command) => command.type === "inspect_ovpn_route");
const diagnosticsOn = (vpns: VpnView[]) =>
  withSnapshot(vpns, { ovpnRouteDiagnosticsAvailable: true });

for (const current of ["pt-BR", "en-US"] as const) {
  const tr: T = (key, values) => translate(current, key, values);
  describe(`diagnóstico de rota OpenVPN: ${current}`, () => {
    test("renderiza o formulário só para o perfil OpenVPN selecionado, com capability e sem demo", async () => {
      await mount(diagnosticsOn([ovpn("a"), ssl("b")]), {
        id: "a",
        locale: current,
      });
      expect(document.querySelector("h2.section-title")?.textContent).toBe(
        tr("ovpnRouteDiagnostics"),
      );
      expect(document.querySelector("label.field span")?.textContent).toBe(
        tr("ovpnRouteDestination"),
      );
      const input = fieldInput();
      expect(input.value).toBe("");
      expect(input.getAttribute("placeholder")).toBe("192.0.2.1");
      expect(inspectButton().textContent).toBe(tr("ovpnRouteInspect"));
      expect(inspectButton().disabled).toBe(false);
      // Abas e a ação Copiar Log seguem no lugar, e o formulário vive no painel.
      expect(tabButtons()).toHaveLength(2);
      expect(
        tabButtons().every(
          (tab) =>
            tab.getAttribute("aria-controls") ===
            document.querySelector('[role="tabpanel"]')?.id,
        ),
      ).toBe(true);
      expect(
        document
          .querySelector(".log-heading")
          ?.querySelector(`[aria-label="${tr("copy")}"]`),
      ).not.toBeNull();
      expect(document.querySelector('[role="tabpanel"] form')).not.toBeNull();
      expect(document.querySelector('[role="tabpanel"] h2')).not.toBeNull();
    });
    test("capability ausente ou falsa, demo e perfil não-OpenVPN escondem a seção", async () => {
      for (const extra of [
        {},
        { ovpnRouteDiagnosticsAvailable: false },
        { ovpnRouteDiagnosticsAvailable: true, demo: true },
      ]) {
        await mount(withSnapshot([ovpn("a")], extra), {
          id: "a",
          locale: current,
        });
        expect(document.querySelector("h2.section-title")).toBeNull();
        expect(document.querySelector("form")).toBeNull();
      }
      // Capability verdadeira, mas o perfil selecionado não é OpenVPN.
      await mount(diagnosticsOn([ovpn("a"), ssl("b")]), {
        id: "b",
        locale: current,
      });
      expect(document.querySelector("form")).toBeNull();
      // O mesmo snapshot com o OpenVPN selecionado apresenta a seção.
      await mount(diagnosticsOn([ovpn("a"), ssl("b")]), {
        id: "a",
        locale: current,
      });
      expect(document.querySelector("form")).not.toBeNull();
    });
    test("ready mostra três linhas independentes com os textos mapeados", async () => {
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      await respond(true);
      const show = async (diagnostic: OvpnRouteDiagnostic) =>
        republish(
          withSnapshot([ovpn("a")], {
            ovpnRouteDiagnosticsAvailable: true,
            ovpnRouteDiagnostic: diagnostic,
          }),
        );
      await show(
        ready({
          profileId: "a",
          destination: "192.0.2.50",
          interface: "tun0",
          coverage: "covered",
          configuration: "applied",
        }),
      );
      expect(rowLabels()).toEqual([
        tr("ovpnRouteInterface"),
        tr("ovpnRouteCoverage"),
        tr("ovpnRouteConfiguration"),
      ]);
      expect(rowValues()).toEqual([
        "tun0",
        tr("ovpnRouteCoverageCovered"),
        tr("ovpnRouteConfigurationApplied"),
      ]);
      expect(inspectButton().disabled).toBe(false);
      expect(statuses()).toEqual([]);
      for (const [coverage, text] of [
        ["not_observed", tr("ovpnRouteCoverageNotObserved")],
        ["covered", tr("ovpnRouteCoverageCovered")],
        ["not_covered", tr("ovpnRouteCoverageNotCovered")],
        ["unknown", tr("ovpnRouteUnknown")],
        [undefined, tr("ovpnRouteUnknown")],
      ] as const) {
        await show(
          ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage,
            configuration: "applied",
          }),
        );
        expect(rowValues()[1]).toBe(text);
      }
      for (const [configuration, text] of [
        ["not_attempted", tr("ovpnRouteConfigurationNotAttempted")],
        ["parser_rejected", tr("ovpnRouteConfigurationParserRejected")],
        ["local_rejected", tr("ovpnRouteConfigurationLocalRejected")],
        ["helper_rejected", tr("ovpnRouteConfigurationHelperRejected")],
        ["applied", tr("ovpnRouteConfigurationApplied")],
        ["withdrawn", tr("ovpnRouteConfigurationWithdrawn")],
        ["unknown", tr("ovpnRouteUnknown")],
        [undefined, tr("ovpnRouteUnknown")],
      ] as const) {
        await show(
          ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage: "covered",
            configuration,
          }),
        );
        expect(rowValues()[2]).toBe(text);
      }
      // Interface ausente (null ou sem o campo) lê indisponível.
      await show(
        ready({
          profileId: "a",
          destination: "192.0.2.50",
          interface: null,
          coverage: "covered",
          configuration: "applied",
        }),
      );
      expect(rowValues()[0]).toBe(tr("ovpnRouteUnavailable"));
      await show(
        ready({
          profileId: "a",
          destination: "192.0.2.50",
          coverage: "covered",
          configuration: "applied",
        }),
      );
      expect(rowValues()[0]).toBe(tr("ovpnRouteUnavailable"));
    });
    test("uma nova consulta ao mesmo destino esconde a resposta anterior enquanto o comando está em trânsito", async () => {
      const profiles = [ovpn("a")];
      await mount(diagnosticsOn(profiles), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      await respond(true);
      await republish(
        withSnapshot(profiles, {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "vpnt0",
            coverage: "covered",
            configuration: "applied",
          }),
        }),
      );
      expect(rowValues()[0]).toBe("vpnt0");

      await click(inspectButton());
      expect(statuses()).toContain(tr("loading"));
      expect(rowValues()).toEqual([]);
      await respond(false);
      expect(rowValues()).toEqual([]);
    });

    test("pendente mantém a ação indisponível e anuncia o estado; unavailable informa indisponibilidade", async () => {
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      // Submit em trânsito: ação indisponível e estado acessível.
      expect(inspectButton().disabled).toBe(true);
      expect(inspectButton().getAttribute("aria-busy")).toBe("true");
      expect(statuses()).toContain(tr("loading"));
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      // O broker publica pending: a espera continua.
      await respond(true);
      await republish(
        withSnapshot([ovpn("a")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: {
            profileId: "a",
            destination: "192.0.2.50",
            status: "pending",
          },
        }),
      );
      expect(inspectButton().disabled).toBe(true);
      expect(statuses()).toContain(tr("loading"));
      // unavailable é resposta final: ação volta e a indisponibilidade aparece.
      await republish(
        withSnapshot([ovpn("a")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: {
            profileId: "a",
            destination: "192.0.2.50",
            status: "unavailable",
          },
        }),
      );
      expect(inspectButton().disabled).toBe(false);
      expect(statuses()).toContain(tr("ovpnRouteUnavailable"));
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
    });
    test("nada dispara em montagem, repaint/polling ou troca de aba; o pedido sai só pelo botão", async () => {
      await mount(diagnosticsOn([ovpn("a"), ssl("b")]), {
        id: "a",
        locale: current,
      });
      expect(commands).toEqual([]);
      const polled = ovpn("a");
      polled.log = [{ timestamp: 2, state: "off" }];
      await republish(
        withSnapshot([polled, ssl("b")], {
          ovpnRouteDiagnosticsAvailable: true,
        }),
      );
      expect(commands).toEqual([]);
      // Vazio e só espaços não enviam.
      await click(inspectButton());
      await typeDestination("   ");
      await click(inspectButton());
      expect(routeCommands()).toEqual([]);
      expect(inspectButton().disabled).toBe(false);
      // Trocar de aba também não dispara nada.
      await click(tabButtons()[1]);
      expect(commands).toEqual([]);
      expect(routeCommands()).toEqual([]);
    });
    test("o botão envia o destino aparado do perfil selecionado, uma vez", async () => {
      await mount(diagnosticsOn([ovpn("a"), ssl("b")]), {
        id: "a",
        locale: current,
      });
      await typeDestination("  192.0.2.50  ");
      await click(inspectButton());
      expect(routeCommands()).toEqual([
        { type: "inspect_ovpn_route", id: "a", destination: "192.0.2.50" },
      ]);
      // Enquanto pendente, um segundo submit não envia nada.
      await click(inspectButton());
      expect(routeCommands()).toHaveLength(1);
      await respond(true);
    });
    test("invariante: só o resultado do pedido atual correspondente é apresentado", async () => {
      // Controle negativo: diagnóstico no snapshot sem pedido atual.
      const stale = ready({
        profileId: "a",
        destination: "192.0.2.50",
        interface: "tun0",
        coverage: "covered",
        configuration: "applied",
      });
      await mount(
        withSnapshot([ovpn("a"), ovpn("c")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: stale,
        }),
        { id: "a", locale: current },
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      const show = async (diagnostic: OvpnRouteDiagnostic) =>
        republish(
          withSnapshot([ovpn("a"), ovpn("c")], {
            ovpnRouteDiagnosticsAvailable: true,
            ovpnRouteDiagnostic: diagnostic,
          }),
        );
      // Outro perfil fica escondido.
      await show(
        ready({
          profileId: "c",
          destination: "192.0.2.50",
          interface: "tun0",
        }),
      );
      await respond(true);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      // Outro destino fica escondido.
      await show(
        ready({
          profileId: "a",
          destination: "198.51.100.7",
          interface: "tun0",
        }),
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      // Controle: perfil e destino atuais aparecem.
      await show(stale);
      expect(rowValues()).toEqual([
        "tun0",
        tr("ovpnRouteCoverageCovered"),
        tr("ovpnRouteConfigurationApplied"),
      ]);
    });
    test("mudança de texto esconde o resultado e não o reapresenta", async () => {
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      await respond(true);
      await republish(
        withSnapshot([ovpn("a")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage: "covered",
            configuration: "applied",
          }),
        }),
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(3);
      await typeDestination("192.0.2.5");
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      // Voltar ao mesmo texto não reapresenta a prova antiga.
      await typeDestination("192.0.2.50");
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      // Um novo pedido apresenta de novo.
      await click(inspectButton());
      await respond(true);
      await republish(
        withSnapshot([ovpn("a")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage: "covered",
            configuration: "applied",
          }),
        }),
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(3);
    });
    test("troca de aba esconde o resultado e não o reapresenta ao voltar", async () => {
      await mount(diagnosticsOn([ovpn("a"), ovpn("c")]), {
        id: "a",
        locale: current,
      });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      await respond(true);
      await republish(
        withSnapshot([ovpn("a"), ovpn("c")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage: "covered",
            configuration: "applied",
          }),
        }),
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(3);
      await click(tabButtons()[1]);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      await click(tabButtons()[0]);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
    });
    test("pedido em trânsito ao desmontar não vaza para uma nova instância", async () => {
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      const inFlight = { commands: [...commands], held: [...held] };
      // A página Log desmonta com o pedido em trânsito.
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      expect(inFlight.commands).toHaveLength(1);
      expect(inspectButton().disabled).toBe(false);
      // A resposta tardia da instância desmontada não afeta a nova.
      await act(async () => {
        for (const item of inFlight.held) item.resolve(true);
      });
      expect(inspectButton().disabled).toBe(false);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      expect(statuses()).toEqual([]);
    });
    test("falha não apresenta nem reapresenta resultado", async () => {
      await mount(diagnosticsOn([ovpn("a")]), { id: "a", locale: current });
      await typeDestination("192.0.2.50");
      await click(inspectButton());
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      expect(inspectButton().disabled).toBe(true);
      await respond(false);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      expect(inspectButton().disabled).toBe(false);
      expect(statuses()).toEqual([]);
      // Uma resposta atual exibida some quando uma nova tentativa falha.
      await click(inspectButton());
      await respond(true);
      await republish(
        withSnapshot([ovpn("a")], {
          ovpnRouteDiagnosticsAvailable: true,
          ovpnRouteDiagnostic: ready({
            profileId: "a",
            destination: "192.0.2.50",
            interface: "tun0",
            coverage: "covered",
            configuration: "applied",
          }),
        }),
      );
      expect(document.querySelectorAll(".setting-row")).toHaveLength(3);
      await click(inspectButton());
      await respond(false);
      expect(document.querySelectorAll(".setting-row")).toHaveLength(0);
      expect(inspectButton().disabled).toBe(false);
      expect(statuses()).toEqual([]);
    });
  });
}
