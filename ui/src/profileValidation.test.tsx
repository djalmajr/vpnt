import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, type ComponentProps, createElement } from "react";
import type { Root } from "react-dom/client";
import type { T } from "./components/common";
import { type Locale, type MessageKey, translate } from "./i18n";
import type { Command, Snapshot, TokenCertificate, VpnView } from "./model";
import type { NavigationGuard } from "./navigation";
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

/** The discreet still-to-fill line, if any: a status hint, never a field
 *  error, whose text starts with the catalogued prefix. */
function missingLine(locale: Locale): Element | undefined {
  const prefix = translate(locale, "stillToFillIn", {
    names: "__NAMES__",
  }).split("__NAMES__")[0];
  return [...document.querySelectorAll("p.hint")].find((element) =>
    element.textContent?.startsWith(prefix),
  );
}

function expectMissing(locale: Locale, keys: MessageKey[]): void {
  const line = missingLine(locale);
  expect(line).toBeDefined();
  expect(line?.getAttribute("role")).toBe("status");
  expect(line?.classList.contains("field-error")).toBe(false);
  expect(line?.textContent).toBe(
    translate(locale, "stillToFillIn", {
      names: keys
        .map((key) =>
          translate(locale, key === "probeHost" ? "missingProbeHost" : key),
        )
        .join(", "),
    }),
  );
}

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

/** The platform branch: the Linux shell marks `<html>`, macOS leaves it off. */
function setPlatform(platform: "linux" | "macos") {
  if (platform === "linux") {
    document.documentElement.dataset.platform = "linux";
  } else {
    delete document.documentElement.dataset.platform;
  }
}

/** Switches the profile type through the real select — the one whose options
 *  carry the kind values, never the TLS or method selects. */
async function setKind(kind: "ipsec" | "ssl" | "ovpn") {
  const select = [
    ...document.querySelectorAll<HTMLSelectElement>("select"),
  ].find((item) =>
    [...item.options].some((option) => option.value === "ipsec"),
  );
  if (!select) throw new Error("type select not found");
  const setter = Object.getOwnPropertyDescriptor(
    HTMLSelectElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("select value setter missing");
  await act(async () => {
    setter.call(select, kind);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

/** Imports a synthetic .ovpn through the real file input. The bridge reply
 *  carries the name the inspection found — or none, the shape src/bridge.rs
 *  accepts. `certificates` extends the stub so the same fetch answers the
 *  token's `list_certificates` when the test needs the picker. */
async function importOvpn(
  locale: Locale,
  name: string | null,
  certificates?: TokenCertificate[],
  port = 1194,
) {
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const request = JSON.parse(String(init?.body)) as {
      id: string;
      command: { type: string };
    };
    const reply =
      request.command.type === "inspect_ovpn"
        ? { ovpn: { name, gateway: "vpn.example.test", port } }
        : { certificates };
    return new Response(JSON.stringify({ id: request.id, ...reply }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  await mountScreen(locale, { kind: "ovpn" });
  const input = document.querySelector<HTMLInputElement>('input[type="file"]');
  if (!input) throw new Error("file input not found");
  const file = new File(["remote vpn.example.test 1194"], "synthetic.ovpn");
  const files = new DataTransfer();
  files.items.add(file);
  await act(async () => {
    input.files = files.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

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

  test(`${locale}: a porta com casa decimal mostra o aviso e bloqueia salvar`, async () => {
    for (const kind of ["ipsec", "ssl"] as const) {
      await mountScreen(locale, { kind });
      await fillValid(locale);
      await edit(locale, "port", "443.5");
      expect(Number(field(locale, "port").value)).toBe(443.5);
      expect(announced(locale, "port")).toBe(translate(locale, "invalidPort"));
      expect(save().disabled).toBe(true);
      await edit(locale, "port", "443");
      expect(announced(locale, "port")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: a linha de faltantes lista só os vazios do tipo, na ordem da tela`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    expect(messages()).toHaveLength(0);
    expectMissing(locale, ["name", "gateway", "probeHost"]);
    await edit(locale, "name", "Fixture VPN");
    expectMissing(locale, ["gateway", "probeHost"]);
    await edit(locale, "gateway", "vpn.example.test");
    await edit(locale, "probeHost", "192.0.2.1");
    expect(missingLine(locale)).toBeUndefined();
    expect(save().disabled).toBe(false);

    // A filled but invalid field has its own error and stays out of the line.
    await edit(locale, "gateway", "não é um host!!");
    expect(announced(locale, "gateway")).toBe(
      translate(locale, "invalidGateway"),
    );
    expect(missingLine(locale)).toBeUndefined();
    await edit(locale, "probeHost", "");
    expectMissing(locale, ["probeHost"]);
    await edit(locale, "gateway", "vpn.example.test");
    await edit(locale, "probeHost", "192.0.2.1");

    // A cleared numeric field is empty, so it is listed too.
    await edit(locale, "port", "");
    expectMissing(locale, ["port"]);
    await edit(locale, "port", "500");
    await edit(locale, "tcpPort", "");
    expectMissing(locale, ["tcpPort"]);
  });

  test(`${locale}: a linha de faltantes do OpenVPN usa os rótulos da tela`, async () => {
    await mountScreen(locale, { kind: "ovpn" });
    expect(messages()).toHaveLength(0);
    expectMissing(locale, [
      "name",
      "ovpnConfiguration",
      "ovpnCertificates",
      "ovpnModule",
      "probeHost",
    ]);
    await edit(locale, "name", "Fixture VPN");
    await edit(locale, "probeHost", "192.0.2.1");
    expectMissing(locale, [
      "ovpnConfiguration",
      "ovpnCertificates",
      "ovpnModule",
    ]);
  });

  test(`${locale}: a linha de faltantes não aparece em perfil salvo`, async () => {
    await mountScreen(locale, { vpn: savedProfile() });
    expect(missingLine(locale)).toBeUndefined();
    await mountScreen(locale, {
      vpn: withProfile({ gateway: "", probeHost: "" }),
    });
    expect(missingLine(locale)).toBeUndefined();
    expect(announced(locale, "gateway")).toBe(
      translate(locale, "invalidGateway"),
    );
    expect(announced(locale, "probeHost")).toBe(
      translate(locale, "invalidProbe"),
    );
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

  test(`${locale}: o gateway que o host recusa avisa no campo e bloqueia salvar`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await fillValid(locale);
    for (const host of ["não é um host!!", "vpn example", "-vpn.test", " "]) {
      await edit(locale, "gateway", host);
      expect(announced(locale, "gateway")).toBe(
        translate(locale, "invalidGateway"),
      );
      expect(save().disabled).toBe(true);
    }
    // `valid_host` takes these as names or addresses; the form is no stricter.
    for (const host of ["999.999.999.999", "fd00::1"]) {
      await edit(locale, "gateway", host);
      expect(announced(locale, "gateway")).toBeUndefined();
      expect(save().disabled).toBe(false);
    }
  });

  test(`${locale}: trocar o tipo usa a porta padrão do tipo novo`, async () => {
    await mountScreen(locale, { kind: "ovpn" });
    await setKind("ipsec");
    expect(field(locale, "port").value).toBe("500");
    await setKind("ssl");
    expect(field(locale, "port").value).toBe("443");
    await setKind("ipsec");
    expect(field(locale, "port").value).toBe("500");
  });

  test(`${locale}: cada tipo guarda a porta digitada ou salva`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await edit(locale, "port", "4500");
    await setKind("ssl");
    expect(field(locale, "port").value).toBe("443");
    await edit(locale, "port", "10443");
    await setKind("ipsec");
    expect(field(locale, "port").value).toBe("4500");
    await setKind("ssl");
    expect(field(locale, "port").value).toBe("10443");

    // The stored port equals another kind's default and still comes back.
    await mountScreen(locale, { vpn: withProfile({ port: 443 }) });
    await setKind("ovpn");
    await setKind("ipsec");
    expect(field(locale, "port").value).toBe("443");
  });

  test(`${locale}: sair pergunta quando outro tipo guarda uma porta digitada`, async () => {
    let guard: NavigationGuard | undefined;
    const leaves = async () => {
      let left = false;
      await act(async () => guard?.request(() => (left = true)));
      return left;
    };
    const props = {
      vpn: withProfile({ port: 4500 }),
      registerNavigationGuard: (next?: NavigationGuard) => {
        guard = next;
      },
    };
    // Only visiting another kind leaves nothing to lose.
    await mountScreen(locale, props);
    await setKind("ssl");
    await setKind("ipsec");
    expect(await leaves()).toBe(true);

    await mountScreen(locale, props);
    await setKind("ssl");
    await edit(locale, "port", "10443");
    await setKind("ipsec");
    expect(await leaves()).toBe(false);
  });

  test(`${locale}: ir e voltar de tipo sem digitar não é mudança`, async () => {
    let guard: NavigationGuard | undefined;
    const leaves = async () => {
      let left = false;
      await act(async () => guard?.request(() => (left = true)));
      return left;
    };
    const props = {
      vpn: withProfile({ port: 4500 }),
      registerNavigationGuard: (next?: NavigationGuard) => {
        guard = next;
      },
    };
    await mountScreen(locale, props);
    for (const kind of ["ssl", "ovpn", "ssl", "ovpn", "ipsec"] as const)
      await setKind(kind);
    expect(await leaves()).toBe(true);

    // The same round trip from a new form, whose initial profile has no
    // `ovpn` object: visiting OpenVPN must not add one to the draft.
    await mountScreen(locale, {
      kind: "ipsec",
      registerNavigationGuard: (next?: NavigationGuard) => {
        guard = next;
      },
    });
    for (const kind of ["ovpn", "ssl", "ovpn", "ipsec"] as const)
      await setKind(kind);
    expect(await leaves()).toBe(true);
  });

  test(`${locale}: voltar para OpenVPN restaura o gateway do perfil salvo`, async () => {
    const sent: Command[] = [];
    await mountScreen(locale, {
      vpn: savedOvpn(),
      run: async (command) => {
        sent.push(command);
        return true;
      },
    });
    await setKind("ssl");
    await edit(locale, "gateway", "fortinet.example.test");
    await setKind("ovpn");
    const gatewayRow = () =>
      [...document.querySelectorAll(".setting-row")].find((row) =>
        row.textContent?.includes(translate(locale, "gateway")),
      )?.textContent;
    expect(gatewayRow()).toContain("vpn.example.test");
    expect(gatewayRow()).not.toContain("fortinet.example.test");
    // What was typed for Fortinet comes back when returning to it.
    await setKind("ssl");
    expect(field(locale, "gateway").value).toBe("fortinet.example.test");
    await setKind("ovpn");
    expect(save().disabled).toBe(false);
    await act(async () => save().click());
    const saved = sent.find(
      (command) => command.type === "save_profile",
    ) as Extract<Command, { type: "save_profile" }>;
    expect(saved.profile.kind).toBe("ovpn");
    expect(saved.profile.gateway).toBe("vpn.example.test");
  });

  test(`${locale}: a porta do .ovpn importado volta depois de trocar o tipo`, async () => {
    await importOvpn(locale, "Example", undefined, 443);
    const port = () =>
      [...document.querySelectorAll(".setting-row")].find((row) =>
        row.textContent?.includes(translate(locale, "port")),
      )?.textContent;
    expect(port()).toContain("443");
    await setKind("ssl");
    await setKind("ipsec");
    expect(field(locale, "port").value).toBe("500");
    await setKind("ovpn");
    expect(port()).toContain("443");
    expect(port()).not.toContain("1194");
  });

  test(`${locale}: o tipo fica bloqueado até a importação terminar`, async () => {
    let resolveFetch: (() => void) | undefined;
    globalThis.fetch = (async (
      _input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const request = JSON.parse(String(init?.body)) as { id: string };
      return new Promise<Response>((resolve) => {
        resolveFetch = () =>
          resolve(
            new Response(
              JSON.stringify({
                id: request.id,
                ovpn: {
                  name: "Imported VPN",
                  gateway: "imported.example.test",
                  port: 443,
                },
              }),
              {
                status: 200,
                headers: { "Content-Type": "application/json" },
              },
            ),
          );
      });
    }) as typeof fetch;
    await mountScreen(locale, {
      kind: "ovpn",
    });
    const input =
      document.querySelector<HTMLInputElement>('input[type="file"]');
    if (!input) throw new Error("file input not found");
    const files = new DataTransfer();
    files.items.add(
      new File(["remote imported.example.test 443"], "late.ovpn"),
    );
    await act(async () => {
      input.files = files.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
    });
    expect(resolveFetch).toBeDefined();
    const type = () =>
      document.querySelector<HTMLSelectElement>(".profile-form select");
    expect(type()?.disabled).toBe(true);
    await act(async () => {
      resolveFetch?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(type()?.disabled).toBe(false);
    expect(document.body.textContent).toContain("imported.example.test");
  });

  test(`${locale}: sair pergunta quando outro tipo guarda um gateway digitado`, async () => {
    let guard: NavigationGuard | undefined;
    await mountScreen(locale, {
      vpn: savedOvpn(),
      registerNavigationGuard: (next?: NavigationGuard) => {
        guard = next;
      },
    });
    await setKind("ssl");
    await edit(locale, "gateway", "fortinet.example.test");
    await setKind("ovpn");
    let left = false;
    await act(async () => guard?.request(() => (left = true)));
    expect(left).toBe(false);
  });

  test(`${locale}: o tipo fica bloqueado até a lista de certificados chegar`, async () => {
    let answer: (() => void) | undefined;
    globalThis.fetch = (async (
      _input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const { id } = JSON.parse(String(init?.body)) as { id: string };
      return new Promise<Response>((resolve) => {
        answer = () =>
          resolve(new Response(JSON.stringify({ id, certificates: [] })));
      });
    }) as typeof fetch;
    await mountScreen(locale, { vpn: savedOvpn() });
    const type = () =>
      document.querySelector<HTMLSelectElement>(".profile-form select");
    expect(type()?.disabled).toBe(false);
    const list = [...document.querySelectorAll("button")].find(
      (button) =>
        button.textContent === translate(locale, "ovpnListCertificates"),
    );
    await act(async () => list?.click());
    expect(answer).toBeDefined();
    expect(type()?.disabled).toBe(true);
    await act(async () => {
      answer?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(type()?.disabled).toBe(false);
  });

  test(`${locale}: porta zero aparece como campo vazio e entra na linha`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await edit(locale, "name", "Example");
    await edit(locale, "gateway", "vpn.example.test");
    await edit(locale, "probeHost", "192.0.2.1");
    for (const key of ["port", "tcpPort"] as const) {
      await edit(locale, key, "0");
      expect(field(locale, key).value).toBe("");
      expectMissing(locale, [key]);
      await edit(locale, key, "443");
    }
  });

  test(`${locale}: IPsec e Fortinet compartilham o gateway digitado`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    await edit(locale, "gateway", "typed.example.test");
    await setKind("ssl");
    expect(field(locale, "gateway").value).toBe("typed.example.test");
    await setKind("ovpn");
    expect(document.body.textContent).not.toContain("typed.example.test");
    await setKind("ipsec");
    expect(field(locale, "gateway").value).toBe("typed.example.test");
  });

  test(`${locale}: a linha de faltantes diz de quem é o endereço`, async () => {
    await mountScreen(locale, { kind: "ipsec" });
    expect(document.body.textContent).toContain(
      locale === "pt-BR"
        ? "Falta preencher: Nome, Gateway, Endereço do teste."
        : "Still to fill in: Name, Gateway, Test address.",
    );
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

  test(`${locale}: a importação com nome anuncia o que ainda falta`, async () => {
    await importOvpn(locale, "Imported VPN");
    expect(field(locale, "name").value).toBe("Imported VPN");
    // The import feeds the form without editing any field, and the form now
    // announces like an edit form: the module still needs to be entered and
    // says so, instead of a silent disabled Save.
    expect(save().disabled).toBe(true);
    expect(announced(locale, "ovpnModule")).toBe(
      translate(locale, "ovpnInvalidModule"),
    );
    expectNoSilentSave();
  });

  test(`${locale}: a importação sem nome cobra o nome em branco`, async () => {
    await importOvpn(locale, null);
    expect(field(locale, "name").value).toBe("");
    expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
    expect(announced(locale, "ovpnModule")).toBe(
      translate(locale, "ovpnInvalidModule"),
    );
    expectNoSilentSave();
  });

  test(`${locale}: a importação com módulo válido cobra a escolha do certificado`, async () => {
    await importOvpn(locale, "Imported VPN", [
      { id: "00af", subject: "First certificate" },
      { id: "beef", subject: "Second certificate" },
    ]);
    expect(save().disabled).toBe(true);
    // The valid module clears its own message; editing it drops the chosen
    // certificate, and the choice itself now speaks instead of a silent Save.
    await edit(locale, "ovpnModule", "/usr/lib/libpkcs11-module.so");
    expect(announced(locale, "ovpnModule")).toBeUndefined();
    expect(messages().map((element) => element.textContent)).toEqual(
      expect.arrayContaining([translate(locale, "ovpnChooseCertificate")]),
    );
    expect(save().disabled).toBe(true);
    // With the destination filled, the certificate alone keeps Save disabled.
    await edit(locale, "probeHost", "192.0.2.1");
    expect(messages().map((element) => element.textContent)).toEqual([
      translate(locale, "ovpnChooseCertificate"),
    ]);
    expect(save().disabled).toBe(true);
    const list = [...document.querySelectorAll("button")].find(
      (button) =>
        button.textContent === translate(locale, "ovpnListCertificates"),
    );
    expect(list?.disabled).toBe(false);
    await act(async () => list?.click());
    const radios = [
      ...document.querySelectorAll<HTMLInputElement>(
        'input[name="ovpn-certificate"]',
      ),
    ];
    expect(radios).toHaveLength(2);
    // Every choice links to the message, like the other fields.
    for (const radio of radios) {
      expect(radio.getAttribute("aria-invalid")).toBe("true");
      const id = radio.getAttribute("aria-describedby");
      expect(id).toBeTruthy();
      expect(document.getElementById(id ?? "")?.textContent).toBe(
        translate(locale, "ovpnChooseCertificate"),
      );
    }
    // Picking a certificate clears the message and enables Save.
    await act(async () => radios[0]?.click());
    expect(save().disabled).toBe(false);
    expect(messages().map((element) => element.textContent)).not.toContain(
      translate(locale, "ovpnChooseCertificate"),
    );
    expectNoSilentSave();
  });

  test(`${locale}: o rascunho de redes escondido não trava o OpenVPN`, async () => {
    for (const platform of ["linux", "macos"] as const) {
      setPlatform(platform);
      await mountScreen(locale, { vpn: savedOvpn() });
      expect(save().disabled).toBe(false);
      await setKind("ssl");
      await edit(locale, "networks", "banana");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expect(save().disabled).toBe(true);
      await setKind("ovpn");
      // The networks input belongs to the non-OVPN kinds: the draft it kept
      // must not block the OVPN form, and no message may be missing.
      expect(save().disabled).toBe(false);
      expect(messages()).toHaveLength(0);
      expectNoSilentSave();
      // Back to SSL the draft announces again.
      await setKind("ssl");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expect(save().disabled).toBe(true);
      expectNoSilentSave();
    }
  });

  test(`${locale}: as linhas só de leitura do OpenVPN cobram a porta e o gateway que o host recusa`, async () => {
    const stored = (patch: Partial<VpnView["profile"]>): VpnView => ({
      ...savedOvpn(),
      profile: { ...savedOvpn().profile, ...patch },
    });
    for (const platform of ["linux", "macos"] as const) {
      setPlatform(platform);
      // src/model.rs:91-93 refuses port 0 and a blank gateway for every kind.
      // OVPN shows both as read-only rows of the import, and the row names
      // the reason Save is disabled.
      await mountScreen(locale, { vpn: stored({ port: 0 }) });
      expect(save().disabled).toBe(true);
      expect(messages().map((message) => message.textContent)).toContain(
        translate(locale, "invalidPort"),
      );
      expectNoSilentSave();
      await mountScreen(locale, { vpn: stored({ gateway: "" }) });
      expect(save().disabled).toBe(true);
      expect(messages().map((message) => message.textContent)).toContain(
        translate(locale, "invalidGateway"),
      );
      expectNoSilentSave();
      // A valid stored OVPN profile still opens saveable and silent.
      await mountScreen(locale, { vpn: savedOvpn() });
      expect(save().disabled).toBe(false);
      expect(messages()).toHaveLength(0);
    }
  });

  test(`${locale}: um perfil salvo trocado para OpenVPN pede o arquivo, e não um gateway sem campo`, async () => {
    const texts = () => messages().map((message) => message.textContent);
    for (const gateway of ["", "vpn.example.test"]) {
      await mountScreen(locale, {
        vpn: withProfile({ kind: "ipsec", gateway }),
      });
      expect(texts()).not.toContain(translate(locale, "ovpnFileRequired"));
      await setKind("ovpn");
      expect(texts()).toContain(translate(locale, "ovpnFileRequired"));
      expect(texts()).not.toContain(translate(locale, "invalidGateway"));
      expect(texts()).not.toContain(translate(locale, "invalidPort"));
      expect(save().disabled).toBe(true);
    }
    // A new form lists the file among what is missing, once.
    await mountScreen(locale, { kind: "ovpn" });
    expect(texts()).not.toContain(translate(locale, "ovpnFileRequired"));
  });

  test(`${locale}: toda transição do formulário mantém a invariante`, async () => {
    for (const platform of ["linux", "macos"] as const) {
      setPlatform(platform);

      // A pristine new form stays quiet through every kind switch.
      await mountScreen(locale, { kind: "ipsec" });
      for (const kind of ["ssl", "ovpn", "ssl", "ipsec", "ovpn"] as const) {
        await setKind(kind);
        expect(messages()).toHaveLength(0);
        expect(document.querySelector("[aria-invalid=true]")).toBeNull();
      }

      // An edited field keeps announcing across kind switches.
      await setKind("ipsec");
      await edit(locale, "name", "   ");
      expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
      await setKind("ovpn");
      expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
      expectNoSilentSave();
      await setKind("ssl");
      expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
      expectNoSilentSave();

      // A successful import announces the whole form like an edit form.
      await importOvpn(locale, null);
      expect(announced(locale, "name")).toBe(translate(locale, "invalidName"));
      expect(announced(locale, "ovpnModule")).toBe(
        translate(locale, "ovpnInvalidModule"),
      );
      // Every field condition of canSave that blocks says so: the blank name,
      // the module, the blank destination and the missing certificate.
      expect(messages().map((element) => element.textContent)).toEqual(
        expect.arrayContaining([
          translate(locale, "invalidName"),
          translate(locale, "ovpnInvalidModule"),
          translate(locale, "invalidProbe"),
          translate(locale, "ovpnChooseCertificate"),
        ]),
      );
      expectNoSilentSave();

      // An edit form keeps the invariant through every kind switch in both
      // directions, carrying a draft that only the other kind's field reads.
      // The home profile is OVPN, so no switch re-asks for the import.
      await mountScreen(locale, { vpn: savedOvpn() });
      expect(save().disabled).toBe(false);
      await setKind("ipsec");
      // IPsec keeps its own gateway, and it starts empty: the OpenVPN
      // gateway does not leak into the other kind.
      expect(field(locale, "gateway").value).toBe("");
      expect(announced(locale, "gateway")).toBe(
        translate(locale, "invalidGateway"),
      );
      expect(save().disabled).toBe(true);
      expectNoSilentSave();
      await edit(locale, "networks", "banana");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expect(save().disabled).toBe(true);
      await setKind("ovpn");
      expect(save().disabled).toBe(false);
      expectNoSilentSave();
      await setKind("ssl");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expect(save().disabled).toBe(true);
      expectNoSilentSave();
      await setKind("ipsec");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expectNoSilentSave();
      await setKind("ssl");
      expect(announced(locale, "networks")).toBe(
        translate(locale, "invalidNetwork"),
      );
      expectNoSilentSave();
      await setKind("ovpn");
      expect(save().disabled).toBe(false);
      expectNoSilentSave();
    }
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
      componentVersion: "1.0.0",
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
