import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { GlobalRegistrator } from "@happy-dom/global-registrator";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { type MessageKey, translate } from "./i18n";
import type { VpnKind, VpnView } from "./model";
import { blankProfile } from "./profileDefaults";
import { Profile } from "./screens/Profile";

/* The form's half of tests/fixtures/profile-cases.json. The core's half is
   `shared_profile_cases_match_the_core` in tests/profiles.rs: a rule changed on
   one side only disagrees with the list there or here. Each case types its
   value in the real field of the mounted screen and reads the rendered
   `aria-invalid` and the Save button. */

type Case = {
  id: string;
  kind: VpnKind;
  field: string;
  value: string | number | string[];
  accepted?: boolean;
  difference?: { form: boolean; core: boolean; reason: string };
};

/** The kind and field pairs the form edits, the same list as `CASE_PAIRS` in
 *  tests/profiles.rs. OpenVPN shows the gateway and the port as read-only rows
 *  of the import, and IPsec has no internal domains. */
const pairs: [VpnKind, string][] = [
  ["ipsec", "gateway"],
  ["ipsec", "port"],
  ["ipsec", "networks"],
  ["ipsec", "probeHost"],
  ["ipsec", "probePort"],
  ["ssl", "gateway"],
  ["ssl", "port"],
  ["ssl", "networks"],
  ["ssl", "dnsDomains"],
  ["ssl", "probeHost"],
  ["ssl", "probePort"],
  ["ovpn", "networks"],
  ["ovpn", "dnsDomains"],
  ["ovpn", "probeHost"],
  ["ovpn", "probePort"],
];

const cases: Case[] = JSON.parse(
  readFileSync(
    join(import.meta.dir, "../../tests/fixtures/profile-cases.json"),
    "utf8",
  ),
);

/** What makes the list unfit to compare the two sides; empty when it is fit. */
function listProblems(list: Case[]): string[] {
  const problems: string[] = [];
  const ids = new Set<string>();
  for (const { id, kind, field, accepted, difference } of list) {
    if (ids.has(id)) problems.push(`duplicate id: ${id}`);
    ids.add(id);
    if (!pairs.some((pair) => pair[0] === kind && pair[1] === field))
      problems.push(`unknown pair: ${id}`);
    const oneResult = difference
      ? accepted === undefined &&
        difference.form !== difference.core &&
        difference.reason.trim() !== ""
      : typeof accepted === "boolean";
    if (!oneResult) problems.push(`unclear result: ${id}`);
  }
  for (const [kind, field] of pairs)
    for (const accepted of [true, false])
      if (
        !list.some(
          (item) =>
            item.kind === kind &&
            item.field === field &&
            item.accepted === accepted,
        )
      )
        problems.push(`no accepted=${accepted} case: ${kind} ${field}`);
  return problems;
}

const scope = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean;
};
let createRoot: typeof import("react-dom/client").createRoot;
let root: Root | undefined;
let container: HTMLDivElement | undefined;
let platform: string | undefined;

beforeAll(async () => {
  GlobalRegistrator.register({ url: "http://localhost/" });
  scope.IS_REACT_ACT_ENVIRONMENT = true;
  platform = document.documentElement.dataset.platform;
  ({ createRoot } = await import("react-dom/client"));
});

afterEach(async () => {
  try {
    if (root) await act(async () => root?.unmount());
  } finally {
    root = undefined;
    container?.remove();
    container = undefined;
    if (platform === undefined)
      delete document.documentElement.dataset.platform;
    else document.documentElement.dataset.platform = platform;
  }
});

afterAll(async () => {
  await GlobalRegistrator.unregister();
});

const baseProfile = (kind: VpnKind): VpnView => ({
  profile: {
    ...blankProfile(kind),
    id: "profile-cases",
    name: "Example",
    gateway: "vpn.example.test",
    networks: ["10.0.0.0/8"],
    probeHost: "192.0.2.1",
    ...(kind === "ovpn"
      ? {
          ovpn: {
            certificateId: "00af",
            module: "/example/libtoken.so",
            tls: "pkcs1_only",
          },
        }
      : {}),
  },
  state: "off",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: false,
  hasPsk: false,
  log: [],
});

/** The saved base profile of the kind, open on the real screen. Only Linux
 *  edits the OpenVPN extra routes, so that kind mounts as Linux. */
async function mountBase(kind: VpnKind) {
  // The previous case left nothing behind.
  expect(document.body.childElementCount).toBe(0);
  expect(document.documentElement.dataset.platform).toBe(platform);
  if (kind === "ovpn") document.documentElement.dataset.platform = "linux";
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  await act(async () => {
    root?.render(
      createElement(Profile, {
        vpn: baseProfile(kind),
        navigate: () => {},
        registerNavigationGuard: () => {},
        saved: () => {},
        run: async () => true,
        secrets: () => {},
        remove: () => {},
        t: (key, values) => translate("en-US", key, values),
      }),
    );
  });
}

function control(kind: VpnKind, field: string): HTMLInputElement {
  const labels: Record<string, MessageKey> = {
    gateway: "gateway",
    port: "port",
    networks: kind === "ovpn" ? "ovpnAdditionalRoutes" : "networks",
    dnsDomains: "dnsDomains",
    probeHost: "probeHost",
    probePort: "tcpPort",
  };
  const text = translate("en-US", labels[field]);
  const input = [...document.querySelectorAll("label.field")]
    .find((label) => label.querySelector("span")?.textContent === text)
    ?.querySelector("input");
  if (!input) throw new Error(`Field ${field} not found for ${kind}`);
  return input;
}

async function type(input: HTMLInputElement, text: string) {
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) throw new Error("Native value setter missing");
  await act(async () => {
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function saveDisabled(): boolean {
  const button = document.querySelector<HTMLButtonElement>(
    "button.primary[type=submit]",
  );
  if (!button) throw new Error("Save button not found");
  return button.disabled;
}

test("the shared list covers every pair with an accepted and a refused case", () => {
  expect(listProblems(cases)).toEqual([]);
});

test("an incomplete shared list is refused", () => {
  expect(listProblems([])).toHaveLength(2 * pairs.length);
  for (const [kind, field] of pairs)
    for (const accepted of [true, false])
      expect(
        listProblems(
          cases.filter(
            (item) =>
              item.kind !== kind ||
              item.field !== field ||
              item.accepted !== accepted,
          ),
        ),
      ).toEqual([`no accepted=${accepted} case: ${kind} ${field}`]);
  const first = cases[0];
  expect(listProblems([...cases, first])).toEqual([
    `duplicate id: ${first.id}`,
  ]);
  for (const [kind, field] of [
    ["other", "gateway"],
    ["ipsec", "other"],
    ["ipsec", "dnsDomains"],
  ])
    expect(
      listProblems([
        ...cases,
        { ...first, id: "extra", kind: kind as VpnKind, field },
      ]),
    ).toEqual(["unknown pair: extra"]);
  const sides = (form: boolean, core: boolean, reason: string) => ({
    form,
    core,
    reason,
  });
  for (const [accepted, difference, clear] of [
    [undefined, sides(true, false, "example"), true],
    [undefined, undefined, false],
    [true, sides(true, false, "example"), false],
    [undefined, sides(true, true, "example"), false],
    [undefined, sides(true, false, " "), false],
  ] as const)
    expect(
      listProblems([...cases, { ...first, id: "extra", accepted, difference }]),
    ).toEqual(clear ? [] : ["unclear result: extra"]);
});

for (const kind of ["ipsec", "ssl", "ovpn"] as const)
  test(`the untouched ${kind} base profile is accepted`, async () => {
    await mountBase(kind);
    expect(document.querySelector("[aria-invalid=true]")).toBeNull();
    expect(saveDisabled()).toBe(false);
  });

for (const { id, kind, field, value, accepted, difference } of cases)
  test(`the form agrees with the case ${id}`, async () => {
    await mountBase(kind);
    const input = control(kind, field);
    await type(input, Array.isArray(value) ? value.join(", ") : String(value));
    // The value reached the field. A port of 0 renders as an empty input.
    if (typeof value === "number") expect(Number(input.value)).toBe(value);
    else
      expect(input.value).toBe(Array.isArray(value) ? value.join(", ") : value);
    const expected = difference ? difference.form : accepted;
    expect({
      invalid: input.getAttribute("aria-invalid"),
      saveDisabled: saveDisabled(),
    }).toEqual(
      expected
        ? { invalid: null, saveDisabled: false }
        : { invalid: "true", saveDisabled: true },
    );
  });
