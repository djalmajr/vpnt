import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, type ComponentProps, createElement } from "react";
import type { Root } from "react-dom/client";
import type { T } from "./components/common";
import { type Locale, type MessageKey, translate } from "./i18n";
import type { Command, Snapshot, VpnView } from "./model";
import { blankOvpn, blankProfile } from "./profileDefaults";
import { Profile } from "./screens/Profile";
import { defaultPreferences } from "./settings";

/* The profile form refuses, field by field, what `Profile::validate`
   (src/model.rs:81-153) would refuse, and nothing more. Every case drives the
   real screen through the real DOM: the assertions read the rendered
   `aria-invalid`, the `aria-describedby` target and the real Save button, never
   a copy of the rule. The values that must stay saveable (a hostname gateway,
   an empty certificate, an IPv6 CIDR, ports 1 and 65535) are the ones
   `valid_host` and `valid_network` accept in src/model.rs:186-215. */

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
let createRoot: typeof import("react-dom/client").createRoot;
let App: typeof import("./App").App;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let originalFetch: typeof fetch;
let commands: Command[] = [];

const savedProfile = (kind: "ipsec" | "ssl" = "ipsec"): VpnView => ({
  profile: {
    ...blankProfile(kind),
    id: "profile-fixture",
    name: "Fixture VPN",
    gateway: "vpn.example.test",
    username: "fixture",
    networks: ["10.0.0.0/8"],
    certificate: "",
    probeHost: "192.0.2.1",
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
});

const savedOvpn = (): VpnView => ({
  profile: {
    ...blankProfile("ovpn"),
    id: "ovpn-fixture",
    name: "Example OVPN",
    gateway: "vpn.example.test",
    networks: ["10.0.0.0/8"],
    probeHost: "192.0.2.1",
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
  log: [],
});

beforeAll(async () => {
  GlobalRegistrator.register({ url: "http://localhost/" });
  scope.IS_REACT_ACT_ENVIRONMENT = true;
  originalFetch = globalThis.fetch;
  ({ createRoot } = await import("react-dom/client"));
  ({ App } = await import("./App"));
});

afterEach(async () => {
  try {
    await unmount();
  } finally {
    commands = [];
    globalThis.fetch = originalFetch;
    localStorage.clear();
    delete document.documentElement.dataset.platform;
  }
});

afterAll(async () => {
  await GlobalRegistrator.unregister();
});

async function unmount() {
  try {
    if (root) await act(async () => root?.unmount());
  } finally {
    root = undefined;
    container?.remove();
    container = undefined;
  }
}

/** The real screen, with the real catalog of the locale under test. */
async function mountScreen(
  locale: Locale,
  props: Partial<ComponentProps<typeof Profile>> = {},
) {
  await unmount();
  const t: T = (key, values) => translate(locale, key, values);
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(
      createElement(Profile, {
        navigate: () => {},
        registerNavigationGuard: () => {},
        saved: () => {},
        run: async () => true,
        secrets: () => {},
        remove: () => {},
        ...props,
        t,
      }),
    );
  });
}

function field(locale: Locale, key: MessageKey): HTMLInputElement {
  const input = [...document.querySelectorAll<HTMLLabelElement>("label.field")]
    .find(
      (item) =>
        item.querySelector("span")?.textContent === translate(locale, key),
    )
    ?.querySelector("input");
  if (!input) throw new Error(`Field ${key} not found`);
  return input;
}

async function edit(locale: Locale, key: MessageKey, value: string) {
  const element = field(locale, key);
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Native value setter missing");
  await act(async () => {
    setter.call(element, value);
    element.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function save(): HTMLButtonElement {
  const button = document.querySelector<HTMLButtonElement>(
    "button.primary[type=submit]",
  );
  if (!button) throw new Error("Save button not found");
  return button;
}
const messages = () => [...document.querySelectorAll(".field-error")];

/** The message the control announces: its `aria-describedby` target, resolved
 *  through the document, with the invalid flag on the control itself. */
function announced(locale: Locale, key: MessageKey): string | undefined {
  const control = field(locale, key);
  if (control.getAttribute("aria-invalid") !== "true") return undefined;
  const id = control.getAttribute("aria-describedby");
  if (!id) throw new Error(`Field ${key} is invalid without a description`);
  const message = document.getElementById(id);
  if (!message) throw new Error(`Field ${key} describes a missing element`);
  expect(message.closest("label.field")).toBe(control.closest("label.field"));
  return message.textContent ?? undefined;
}

/** The invariant of the brief, read off the rendered form: every control the
 *  form marks invalid announces its own message inside its own field, and a
 *  disabled Save always has at least one message on screen. */
function expectNoSilentSave() {
  const invalid = [
    ...document.querySelectorAll(
      "input[aria-invalid=true], select[aria-invalid=true]",
    ),
  ];
  for (const control of invalid) {
    const id = control.getAttribute("aria-describedby");
    const message = id ? document.getElementById(id) : null;
    expect(message?.textContent?.trim() ?? "").not.toBe("");
    expect(message?.closest("label.field")).toBe(
      control.closest("label.field"),
    );
  }
  if (save().disabled) expect(messages().length).toBeGreaterThan(0);
}

/** One stored value per field kind, each one the host refuses. */
const withProfile = (patch: Partial<VpnView["profile"]>): VpnView => ({
  ...savedProfile(),
  profile: { ...savedProfile().profile, ...patch },
});
const storedInvalid = (): [MessageKey, VpnView, MessageKey][] => [
  ["name", withProfile({ name: "   " }), "invalidName"],
  ["port", withProfile({ port: 0 }), "invalidPort"],
  ["gateway", withProfile({ gateway: "" }), "invalidGateway"],
  ["probeHost", withProfile({ probeHost: "" }), "invalidProbe"],
  ["networks", withProfile({ networks: ["banana"] }), "invalidNetwork"],
  ["tcpPort", withProfile({ probePort: 22 }), "invalidProbePort"],
  [
    "certificate",
    withProfile({ kind: "ssl", certificate: "zz" }),
    "invalidCertificate",
  ],
  [
    "dnsDomains",
    withProfile({ kind: "ssl", dnsDomains: ["corp"] }),
    "invalidDomain",
  ],
  [
    "ovpnModule",
    {
      ...savedOvpn(),
      profile: {
        ...savedOvpn().profile,
        ovpn: {
          ...blankOvpn(),
          certificateId: "00af",
          module: "libpkcs11.so",
          tls: "pkcs1_only",
        },
      },
    },
    "ovpnInvalidModule",
  ],
];

/** Fills the minimum the host also requires, so "saveable" means this slice. */
async function fillValid(locale: Locale) {
  await edit(locale, "name", "Fixture VPN");
  await edit(locale, "gateway", "vpn.example.test");
  await edit(locale, "probeHost", "192.0.2.1");
  expect(save().disabled).toBe(false);
  expect(messages()).toHaveLength(0);
}

for (const locale of ["pt-BR", "en-US"] as const) {
  test(`${locale}: um formulário novo intocado não cobra nenhum campo`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    expect(messages()).toHaveLength(0);
    expect(document.querySelector("[aria-invalid=true]")).toBeNull();
    expect(save().disabled).toBe(true);
  });

  test(`${locale}: só o formulário de criação avisa onde informar a senha`, async () => {
    const hint = translate(locale, "newProfileSecretsHint");
    await mountScreen(locale, { kind: "ipsec" });
    expect(document.body.textContent).toContain(hint);
    await mountScreen(locale, { kind: "ovpn" });
    expect(document.body.textContent).not.toContain(hint);
    await mountScreen(locale, { vpn: savedProfile() });
    expect(document.body.textContent).not.toContain(hint);
  });

  test(`${locale}: o nome em branco mostra o aviso e bloqueia salvar`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const blank of ["", "   "]) {
      await edit(locale, "name", blank);
      expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
      expect(save().disabled).toBe(true);
    }
    await edit(locale, "name", "Fixture VPN");
    expect(announced(locale, "name")).toBeUndefined();
    expect(save().disabled).toBe(false);
  });

  test(`${locale}: a porta fora de 1-65535 mostra o aviso e bloqueia salvar`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const port of ["0", "70000"]) {
      await edit(locale, "port", port);
      expect(announced(locale, "port")).toBe(translate(locale, "invalidPort"));
      expect(save().disabled).toBe(true);
    }
    // src/model.rs:91-93 refuses only 0: both limits stay saveable.
    for (const port of ["1", "65535"]) {
      await edit(locale, "port", port);
      expect(announced(locale, "port")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: a rede que não é CIDR canônico mostra o aviso`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const network of [
      "banana",
      "10.0.0.0",
      "10.0.0.0/33",
      "10.0.0.0/08",
      "192.168.01.1/24",
    ]) {
      await edit(locale, "networks", network);
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expect(save().disabled).toBe(true);
    }
  });

  test(`${locale}: um CIDR que o host aceita permanece salvável`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    const sixtyFour = Array.from(
      { length: 64 },
      (_unused, index) => `10.${index}.0.0/24`,
    ).join(", ");
    for (const network of [
      "10.20.0.0/24, 192.0.2.0/24",
      "0.0.0.0/0",
      "fd00::/8",
      "2001:db8::/32",
      "::ffff:192.0.2.1/120",
      sixtyFour,
    ]) {
      await edit(locale, "networks", network);
      expect(announced(locale, "networks")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
    await edit(
      locale,
      "networks",
      Array.from({ length: 65 }, (_unused, index) => `10.${index}.0.0/24`).join(
        ", ",
      ),
    );
    expect(announced(locale, "networks")).toBe(
      translate(locale, "networksTooMany"),
    );
    expect(save().disabled).toBe(true);
  });

  test(`${locale}: o certificado SSL só aceita vazio ou 64 dígitos hex`, async () => {
    await mountScreen(locale, { kind: "ssl" });
    await fillValid(locale);
    for (const certificate of [
      "a".repeat(63),
      "z".repeat(64),
      `${"0".repeat(63)}g`,
    ]) {
      await edit(locale, "certificate", certificate);
      expect(announced(locale, "certificate")).toBe(
        translate(locale, "invalidCertificate"),
      );
      expect(save().disabled).toBe(true);
    }
    for (const certificate of [
      "",
      "AB".repeat(32),
      "0123456789abcdef".repeat(4),
    ]) {
      await edit(locale, "certificate", certificate);
      expect(announced(locale, "certificate")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: os domínios internos seguem a regra do host`, async () => {
    await mountScreen(locale, { kind: "ssl" });
    await fillValid(locale);
    for (const domains of [
      "corp",
      "corp..example.com",
      "-corp.example.com",
      "corp-.example.com",
    ]) {
      await edit(locale, "dnsDomains", domains);
      expect(announced(locale, "dnsDomains")).toBe(
        translate(locale, "invalidDomain"),
      );
      expect(save().disabled).toBe(true);
    }
    for (const domains of [
      "corp.example.com",
      "CORP.EXAMPLE.COM",
      "a-b.example.com, c.d.example.com",
    ]) {
      await edit(locale, "dnsDomains", domains);
      expect(announced(locale, "dnsDomains")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
    const nine = Array.from(
      { length: 9 },
      (_unused, index) => `d${index}.example.com`,
    ).join(", ");
    for (const domains of ["corp.example.com, corp.example.com", nine]) {
      await edit(locale, "dnsDomains", domains);
      expect(announced(locale, "dnsDomains")).toBe(
        translate(locale, "domainsLimit"),
      );
      expect(save().disabled).toBe(true);
    }
  });

  test(`${locale}: a porta TCP do teste de túnel avisa o fora de faixa e a 22`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const port of ["0", "22", "70000"]) {
      await edit(locale, "tcpPort", port);
      expect(announced(locale, "tcpPort")).toBe(
        translate(locale, "invalidProbePort"),
      );
      expect(save().disabled).toBe(true);
    }
    for (const port of ["1", "65535", "8443"]) {
      await edit(locale, "tcpPort", port);
      expect(announced(locale, "tcpPort")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: gateway e endereço aceitam nome de host ou IP`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const host of [
      "vpn.example.test",
      "192.0.2.1",
      "vpn-1.example.test",
    ]) {
      await edit(locale, "gateway", host);
      expect(announced(locale, "gateway")).toBeUndefined();
    }
    for (const host of ["target.example.test", "192.0.2.15", "fd00::1"]) {
      await edit(locale, "probeHost", host);
      expect(announced(locale, "probeHost")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: um perfil salvo e válido abre sem aviso nenhum`, async () => {
    await mountScreen(locale, { vpn: savedProfile("ipsec") });
    expect(messages()).toHaveLength(0);
    expect(save().disabled).toBe(false);
    await mountScreen(locale, { vpn: savedProfile("ssl") });
    expect(messages()).toHaveLength(0);
    expect(save().disabled).toBe(false);
  });

  test(`${locale}: durante o salvamento o formulário fica ocupado`, async () => {
    let release: ((value: boolean) => void) | undefined;
    const sent: Command[] = [];
    await mountScreen(locale, {
      vpn: savedProfile(),
      run: (command) => {
        sent.push(command);
        return new Promise<boolean>((resolve) => {
          release = resolve;
        });
      },
    });
    await edit(locale, "name", "Renomeada");
    await act(async () => save().click());
    const form = document.querySelector("form.profile-form");
    expect(form?.getAttribute("aria-busy")).toBe("true");
    expect(save().disabled).toBe(true);
    expect(field(locale, "name").disabled).toBe(true);
    expect(sent.map((command) => command.type)).toEqual(["save_profile"]);
    const profile = (sent[0] as Extract<Command, { type: "save_profile" }>)
      .profile;
    expect(profile.name).toBe("Renomeada");
    expect(profile.networks).toEqual(["10.0.0.0/8"]);
    await act(async () => release?.(true));
    expect(save().disabled).toBe(false);
  });

  test(`${locale}: um perfil salvo com valor inválido avisa ao abrir`, async () => {
    for (const [fieldKey, vpn, messageKey] of storedInvalid()) {
      await mountScreen(locale, { vpn });
      expect(announced(locale, fieldKey)).toBe(translate(locale, messageKey));
      expect(save().disabled).toBe(true);
      expectNoSilentSave();
    }
  });

  test(`${locale}: no Linux a rota guardada inválida avisa ao abrir`, async () => {
    document.documentElement.dataset.platform = "linux";
    await mountScreen(locale, {
      vpn: {
        ...savedOvpn(),
        profile: { ...savedOvpn().profile, networks: ["10.0.0.1/24"] },
      },
    });
    expect(announced(locale, "ovpnAdditionalRoutes")).toBe(
      translate(locale, "invalidOvpnRoute"),
    );
    expect(save().disabled).toBe(true);
    expectNoSilentSave();
  });

  test(`${locale}: o formulário OpenVPN intocado não cobra o módulo`, async () => {
    document.documentElement.dataset.platform = "linux";
    await mountScreen(locale, { kind: "ovpn" });
    expect(messages()).toHaveLength(0);
    expect(document.querySelector("[aria-invalid=true]")).toBeNull();
    expect(save().disabled).toBe(true);
  });

  test(`${locale}: o módulo PKCS#11 avisa quando editado e inválido`, async () => {
    await mountScreen(locale, { vpn: savedOvpn() });
    expect(messages()).toHaveLength(0);
    for (const module of ["libpkcs11.so", "/usr/lib/libpkcs11", ""]) {
      await edit(locale, "ovpnModule", module);
      expect(announced(locale, "ovpnModule")).toBe(
        translate(locale, "ovpnInvalidModule"),
      );
      expect(save().disabled).toBe(true);
    }
    // A valid module clears the message. Save stays disabled here because
    // editing the module also drops the chosen certificate (the form's own
    // rule, proved in ovpnProfile.test.tsx).
    await edit(locale, "ovpnModule", "/usr/lib/libpkcs11-module.so");
    expect(announced(locale, "ovpnModule")).toBeUndefined();
  });

  test(`${locale}: as rotas adicionais do OpenVPN seguem a regra do host`, async () => {
    document.documentElement.dataset.platform = "linux";
    await mountScreen(locale, { vpn: savedOvpn() });
    expect(save().disabled).toBe(false);
    const refused: [string, MessageKey][] = [
      // Not an IPv4 address: the OpenVPN rule takes IPv4 only.
      ["fd00::/8", "invalidOvpnRoute"],
      // No CIDR at all, and a prefix that is not its canonical text.
      ["10.0.0.0", "invalidNetwork"],
      ["10.0.0.0/08", "invalidNetwork"],
      // Below the UP range, above /32, and an address with host bits set.
      ["10.0.0.0/4", "invalidOvpnRoute"],
      ["10.0.0.0/33", "invalidNetwork"],
      ["10.0.0.1/24", "invalidOvpnRoute"],
      // The ranges the route rule reserves whatever the prefix.
      ["0.0.0.0/8", "ovpnRouteReserved"],
      ["127.0.0.0/8", "ovpnRouteReserved"],
      ["224.0.0.0/8", "ovpnRouteReserved"],
    ];
    for (const [route, key] of refused) {
      await edit(locale, "ovpnAdditionalRoutes", route);
      expect(announced(locale, "ovpnAdditionalRoutes")).toBe(
        translate(locale, key),
      );
      expect(save().disabled).toBe(true);
    }
    await edit(
      locale,
      "ovpnAdditionalRoutes",
      Array.from({ length: 65 }, (_unused, index) => `10.${index}.0.0/24`).join(
        ", ",
      ),
    );
    expect(announced(locale, "ovpnAdditionalRoutes")).toBe(
      translate(locale, "networksTooMany"),
    );
    expect(save().disabled).toBe(true);
  });

  test(`${locale}: uma rota que o host aceita permanece salvável`, async () => {
    document.documentElement.dataset.platform = "linux";
    await mountScreen(locale, { vpn: savedOvpn() });
    for (const route of [
      "10.20.0.0/24",
      "198.51.100.0/24",
      "10.0.0.0/8",
      "172.16.5.0/24",
      "203.0.113.0/24",
      "192.0.2.50/32",
      "10.0.0.0/32",
    ]) {
      await edit(locale, "ovpnAdditionalRoutes", route);
      expect(announced(locale, "ovpnAdditionalRoutes")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: fora do Linux a rota guardada não cobra o campo escondido`, async () => {
    // The macOS branch: no platform marker, so `isLinuxPlatform()` is false.
    expect(document.documentElement.dataset.platform).toBeUndefined();
    const stored: VpnView = {
      ...savedOvpn(),
      profile: { ...savedOvpn().profile, networks: ["fd00::/8"] },
    };
    await mountScreen(locale, { vpn: stored });
    const labels = [...document.querySelectorAll("label.field > span")].map(
      (element) => element.textContent,
    );
    expect(labels).not.toContain(translate(locale, "ovpnAdditionalRoutes"));
    expect(messages()).toHaveLength(0);
    expectNoSilentSave();
    expect(save().disabled).toBe(false);
  });
}

/* The host refuses a profile it will not name with `invalid_profile`
   (src/model.rs:82-107, 119-132, 140-151). The panel has to say so in its own
   words instead of the generic action failure, through the real dispatch: the
   refused reply travels the bridge, `useAppState` and the banner. */
for (const locale of ["pt-BR", "en-US"] as const) {
  test(`${locale}: uma recusa invalid_profile mostra o aviso próprio`, async () => {
    commands = [];
    const snapshot: Snapshot = {
      version: "0.1.0",
      demo: false,
      helper: "installed",
      preferences: defaultPreferences,
      vpns: [savedProfile()],
    };
    localStorage.setItem(
      "vpnt.preferences.v1",
      JSON.stringify({ locale, theme: "light" }),
    );
    globalThis.fetch = (async (
      _input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const request = JSON.parse(String(init?.body)) as {
        id: string;
        command: Command;
      };
      commands.push(request.command);
      if (request.command.type === "save_profile")
        return new Response(
          JSON.stringify({ id: request.id, error: "invalid_profile" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      return new Response(JSON.stringify({ id: request.id, snapshot }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;
    container = document.createElement("div");
    document.body.append(container);
    root = createRoot(container);
    await act(async () => {
      root?.render(createElement(App));
    });
    const details = [...document.querySelectorAll("button")].find(
      (button) =>
        button.getAttribute("aria-label") ===
        translate(locale, "profileDetails", { name: "Fixture VPN" }),
    );
    expect(details).toBeDefined();
    await act(async () => details?.click());
    expect(save().disabled).toBe(false);
    await act(async () => save().click());
    const alert = document.querySelector(".notice [role=alert]");
    expect(alert?.textContent).toBe(translate(locale, "invalidProfile"));
    expect(alert?.textContent).not.toBe(translate(locale, "error"));
    expect(commands.map((command) => command.type)).toContain("save_profile");
  });
}
