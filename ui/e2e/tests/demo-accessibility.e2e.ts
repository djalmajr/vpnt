import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { Browser } from "@e2e-dev/web";
import { afterEach, describe, test } from "@e2e-dev/web";
import type { AxeResults, RunOptions } from "axe-core";
import type { App, Screen } from "e2e";
import { expect } from "e2e";

// Accessibility of every screen the demo reaches, in both themes, and one
// journey by keyboard alone. No model: no `agent` step anywhere, so the
// committed replay cache is untouched. axe-core runs in headless Chromium
// over the demo server; it says nothing about the native window, WebKit or a
// screen reader. Every asserted string is a catalog entry of ui/src/i18n.ts;
// "Cluster" (IPsec) and "Escritório" (SSL) are the demo profiles (src/app.rs).

type Theme = "light" | "dark";
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const AXE_SOURCE = readFileSync(
  createRequire(import.meta.url).resolve("axe-core/axe.min.js"),
  "utf8",
);

// The defects open today, exactly: a new one fails, and so does one that was
// fixed and is still listed here. Each entry is the rule, the colours axe
// measured and the number of elements.
const KNOWN: Record<string, Record<string, number>> = {};

/** Sets the state of a profile in the demo controls, closed until now. */
async function setDemoState(screen: Screen, name: string, state: string) {
  await screen.getByText("Demonstration state").tap();
  await screen
    .getByLabel(`${name}: Demonstration state`)
    .selectOption({ value: state });
}

async function openNewProfile(screen: Screen, description: string) {
  await screen.getByRole("button", "Preferences").tap();
  await screen.getByRole("button", "Add VPN").tap();
  await screen.getByRole("button").filter({ hasText: description }).tap();
  await expect(screen.getByRole("heading", "New VPN")).toBeVisible();
}

/** Shows one step of an update. The page is the demo, but the test writes the
 * `update` of each snapshot on its way: a step stays still while axe reads it,
 * the administrator component (which the demo has not) shows too, and the
 * shared server never learns of a version. demo-update.e2e.ts walks the real
 * steps of the demo. */
async function showUpdate(browser: Browser, install?: object) {
  await browser.route("**/api/command", async (route) => {
    const response = await route.fetch();
    const reply = (await response.json()) as { snapshot?: object };
    if (reply.snapshot)
      reply.snapshot = {
        ...reply.snapshot,
        update: {
          mode: "notify",
          status: "available",
          latest: "9.9.9",
          notice: true,
          installable: true,
          ...(install && {
            install: {
              version: "9.9.9",
              received: 6_000_000,
              size: 15_000_000,
              component: false,
              ...install,
            },
          }),
        },
      };
    await route.fulfill({
      status: response.status,
      contentType: "application/json",
      body: JSON.stringify(reply),
    });
  });
}

const SCREENS: {
  name: string;
  reach: (screen: Screen, browser: Browser) => Promise<void>;
}[] = [
  {
    name: "panel",
    reach: async (screen) => {
      await expect(screen.getByRole("heading", "VPNs")).toBeVisible();
      await expect(
        screen.getByRole("button", "Cluster: Disconnected"),
      ).toBeVisible();
      await expect(
        screen.getByRole("button", "Escritório: Disconnected"),
      ).toBeVisible();
    },
  },
  {
    name: "panel, connected",
    reach: async (screen) => {
      await setDemoState(screen, "Escritório", "connected");
      await expect(
        screen.getByRole("button", "Escritório: Connected"),
      ).toBeVisible();
    },
  },
  {
    name: "panel, connecting",
    reach: async (screen) => {
      await setDemoState(screen, "Escritório", "connecting");
      await expect(screen.getByRole("button", "Cancel")).toBeVisible();
    },
  },
  {
    name: "panel, failure notice",
    reach: async (screen) => {
      await setDemoState(screen, "Escritório", "credentials_rejected");
      await expect(
        screen.getByText("The server rejected your username or password."),
      ).toBeVisible();
    },
  },
  {
    name: "panel, not responding",
    reach: async (screen) => {
      await setDemoState(screen, "Escritório", "unresponsive");
      await expect(
        screen.getByText(
          "The tunnel appears connected, but traffic is not getting through.",
        ),
      ).toBeVisible();
    },
  },
  {
    name: "options menu",
    reach: async (screen) => {
      await screen.getByRole("button", "Options").tap();
      await expect(screen.getByRole("menuitem", "View log")).toBeVisible();
    },
  },
  {
    name: "dialog",
    reach: async (screen) => {
      await screen.getByRole("button", "Details for Escritório").tap();
      await screen.getByRole("button", "Remove VPN").tap();
      await expect(
        screen.getByRole("dialog", "Remove Escritório?"),
      ).toBeVisible();
    },
  },
  {
    name: "password dialog",
    reach: async (screen) => {
      await screen.getByRole("button", "Details for Cluster").tap();
      await screen.getByRole("button", "Change").tap();
      const dialog = screen.getByRole("dialog", "Secrets for Cluster");
      await expect(dialog).toBeVisible();
      // Both notices of the dialog: the warning about shell expressions, and
      // the refusal of a key that has more than 4096 bytes in 4096 letters.
      await dialog.getByLabel("User password").fill("$(pass vpn)");
      await dialog.getByLabel("Gateway key (PSK)").fill("é".repeat(4096));
      await expect(dialog.getByRole("status")).toHaveText(
        "This looks like a shell expression. Secrets are used literally; check that this is the intended value.",
      );
      await dialog.getByRole("button", "Store").tap();
      await expect(dialog.getByRole("alert")).toBeVisible();
    },
  },
  {
    name: "about",
    reach: async (screen) => {
      await screen.getByRole("button", "Options").tap();
      await screen.getByRole("menuitem", "About").tap();
      await expect(screen.getByRole("heading", "About")).toBeVisible();
    },
  },
  {
    name: "preferences",
    reach: async (screen) => {
      await screen.getByRole("button", "Preferences").tap();
      await expect(screen.getByRole("heading", "Preferences")).toBeVisible();
      await expect(screen.getByRole("switch", "Open at login")).toBeEnabled();
    },
  },
  {
    name: "form, IPsec",
    reach: async (screen) => {
      await openNewProfile(screen, "strongSwan");
      await expect(screen.getByLabel("Type")).toHaveValue("ipsec");
    },
  },
  {
    name: "form, Fortinet SSL",
    reach: async (screen) => {
      await openNewProfile(screen, "openfortivpn");
      await expect(screen.getByLabel("Certificate")).toBeVisible();
    },
  },
  {
    name: "form, OpenVPN",
    reach: async (screen) => {
      await openNewProfile(screen, "PKCS#11 token");
      await expect(screen.getByLabel("PKCS#11 module")).toBeVisible();
    },
  },
  {
    name: "form, saved profile",
    reach: async (screen) => {
      await screen.getByRole("button", "Details for Cluster").tap();
      await expect(screen.getByRole("button", "Remove VPN")).toBeVisible();
      await screen.getByLabel("Name").fill("Cluster 2");
      await expect(screen.getByRole("button", "Save")).toBeEnabled();
    },
  },
  {
    name: "form, errors",
    reach: async (screen) => {
      await openNewProfile(screen, "strongSwan");
      // A field speaks only after an edit: write, then clear the name.
      await screen.getByLabel("Name").fill("Cluster");
      await screen.getByLabel("Name").fill("");
      await screen.getByLabel("Gateway").fill("not a host");
      await screen.getByLabel("Port").fill("0");
      await screen.getByLabel("Networks").fill("10.20.0.0");
      await screen.getByLabel("TCP port").fill("22");
      await expect(screen.getByRole("alert")).toHaveText([
        "Enter a name.",
        "Enter a valid gateway.",
        "Enter a port from 1 to 65535.",
        "Invalid network. Example: 10.20.0.0/24",
        "Enter a TCP port from 1 to 65535, except 22.",
      ]);
    },
  },
  {
    name: "log",
    reach: async (screen) => {
      // Only a real connection writes lines, and they stay in the shared server:
      // use Escritório, because demo-agent.e2e.ts expects the Cluster log empty.
      await screen.getByRole("button", "Escritório: Disconnected").tap();
      await screen
        .getByRole("button", "Escritório: Connected")
        .waitFor({ timeout: 15_000 });
      await screen.getByRole("button", "Options").tap();
      await screen.getByRole("menuitem", "View log").tap();
      await expect(screen.getByRole("heading", "Log")).toBeVisible();
      await screen.getByRole("tab", "Escritório").tap();
      await expect(
        screen.getByRole("tab", "Escritório", { selected: true }),
      ).toBeVisible();
      await expect(screen.getByText("Last 60 lines")).toBeVisible();
    },
  },
  {
    name: "help balloon",
    reach: async (screen) => {
      const text =
        "How often VPN Tray checks that each connected tunnel still carries traffic.";
      await screen.getByRole("button", "Preferences").tap();
      await screen.getByRole("img", text).hover();
      await expect(screen.getByRole("tooltip")).toHaveText(text);
    },
  },
  {
    name: "update, notice",
    reach: async (screen, browser) => {
      await showUpdate(browser);
      await expect(
        screen.getByRole("button", "See what changed"),
      ).toBeVisible();
    },
  },
  {
    name: "update, downloading",
    reach: async (screen, browser) => {
      await showUpdate(browser, { phase: "downloading" });
      await expect(screen.getByText("Downloading: 6 of 15 MB")).toBeVisible();
    },
  },
  {
    name: "update, checking",
    reach: async (_, browser) => {
      await showUpdate(browser, { phase: "checking" });
      await expect(
        browser.locator("dialog .progress-line").getByText("Verifying…"),
      ).toBeVisible();
    },
  },
  {
    name: "update, confirmation",
    reach: async (screen, browser) => {
      await showUpdate(browser, {
        phase: "ready",
        component: true,
        targets: [
          { id: "cluster", name: "Cluster", returns: true },
          { id: "office", name: "Escritório", returns: false },
        ],
      });
      await expect(
        screen.getByRole("button", "Disconnect and update"),
      ).toBeVisible();
      await expect(browser.locator("dialog p:not(.sr-only)")).toHaveCount(4);
    },
  },
  {
    name: "update, disconnecting",
    reach: async (_, browser) => {
      await showUpdate(browser, { phase: "disconnecting" });
      await expect(
        browser
          .locator("dialog .progress-line")
          .getByText("Disconnecting the VPNs…"),
      ).toBeVisible();
    },
  },
  {
    name: "update, installing",
    reach: async (_, browser) => {
      await showUpdate(browser, { phase: "installing" });
      await expect(
        browser
          .locator("dialog .progress-line")
          .getByText("Installing. The app will reopen…"),
      ).toBeVisible();
    },
  },
  {
    name: "update, failure",
    reach: async (screen, browser) => {
      await showUpdate(browser, { phase: "failed", reason: "download" });
      await expect(
        screen.getByRole("dialog", "The update failed"),
      ).toBeVisible();
      await expect(screen.getByRole("button", "Try again")).toBeVisible();
    },
  },
];
const THEMES: Theme[] = ["light", "dark"];
const CASES = SCREENS.flatMap(({ name, reach }) =>
  THEMES.map((theme) => ({ name, theme, reach })),
);

/** Opens the panel with both VPNs off; the server is shared by the run. */
async function openIdlePanel(app: App, screen: Screen) {
  await app.open("/");
  await screen.getByText("Demonstration state").tap();
  for (const name of ["Cluster", "Escritório"]) {
    await screen
      .getByLabel(`${name}: Demonstration state`)
      .selectOption({ value: "off" });
    await screen.getByRole("button", `${name}: Disconnected`).waitFor();
  }
}

/** Sets the theme in Preferences and goes back to the panel, which mounts
 * again with the demo controls closed. */
async function setTheme(screen: Screen, browser: Browser, theme: Theme) {
  await screen.getByRole("button", "Preferences").tap();
  await screen.getByLabel("Theme").selectOption({ value: theme });
  await expect
    .poll(() =>
      browser.evaluate(() =>
        document.documentElement.classList.contains("dark"),
      ),
    )
    .toBe(theme === "dark");
  await screen.getByRole("button", "Back").tap();
  await screen.getByRole("heading", "VPNs").waitFor();
}

/** Runs axe on the whole document: every rule of the tags, no exclusion.
 * Returns how many elements fail, by rule and measured colours, and what axe
 * could not decide. */
async function scan(browser: Browser) {
  // axe skips the contrast of text scrolled out of view, so the panel grows to
  // its full height first.
  await browser.evaluate(() => {
    const panel = document.querySelector("main");
    if (!panel) throw new Error("the page has no main element");
    panel.style.maxHeight = "none";
    return true;
  });
  await browser.evaluate(`(() => { ${AXE_SOURCE}\n; return true; })()`);
  return browser.evaluate(async (tags: string[]) => {
    const { axe } = window as unknown as {
      axe: { run: (options: RunOptions) => Promise<AxeResults> };
    };
    const results = await axe.run({
      runOnly: { type: "tag", values: tags },
    });
    const failures: Record<string, number> = {};
    const details: string[] = [];
    for (const { id, nodes } of results.violations)
      for (const { any, target, failureSummary } of nodes) {
        const colors = any.find((check) => check.id === "color-contrast")?.data;
        const failure = colors
          ? `${id} ${colors.fgColor} on ${colors.bgColor}`
          : id;
        failures[failure] = (failures[failure] ?? 0) + 1;
        details.push(`${id} ${target.join(" ")}: ${failureSummary ?? ""}`);
      }
    const undecided = results.incomplete.flatMap(({ id, nodes }) =>
      nodes.map(({ target }) => `${id} ${target.join(" ")}`),
    );
    return { failures, undecided, details };
  }, TAGS);
}

/** Every control whose highlight can wash out secondary text. */
const HOVER_SELECTOR =
  'button:not(:disabled):not([aria-disabled="true"]), a.button, select:not(:disabled), summary, .menu-item:not([data-disabled])';

/** Visible, enabled controls, grouped by pre-hover appearance (class,
 *  background and the colour of every text inside) so each distinct look is
 *  hovered once, not every element. */
async function hoverCandidates(browser: Browser) {
  const found = await browser.evaluate((selector: string) => {
    const elements = [...document.querySelectorAll(selector)];
    return elements.flatMap((element, index) => {
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      if (
        rect.width === 0 ||
        rect.height === 0 ||
        style.visibility === "hidden" ||
        style.display === "none" ||
        element.closest("details:not([open])")
      )
        return [];
      // Covered by a modal dialog or the open menu: the topmost element at
      // the centre is not this control or one of its descendants.
      const top = document.elementFromPoint(
        rect.left + rect.width / 2,
        rect.top + rect.height / 2,
      );
      if (!top || (top !== element && !element.contains(top))) return [];
      return [
        {
          index,
          signature: [
            element.className,
            style.color,
            style.backgroundColor,
            style.backgroundImage,
            element.getAttribute("aria-selected") ?? "",
            ...[...element.querySelectorAll("*")].map(
              (child) =>
                `${child.getAttribute("class") ?? ""} ${getComputedStyle(child).color}`,
            ),
          ].join(" | "),
        },
      ];
    });
  }, HOVER_SELECTOR);
  const seen = new Set<string>();
  return found.filter(({ signature }) => {
    if (seen.has(signature)) return false;
    seen.add(signature);
    return true;
  });
}

/** Minimum distinct appearances the hover scan must find per screen. The
 *  disconnecting and installing dialogs have no buttons at all, so 0 there
 *  and at least 1 everywhere else. */
const HOVER_MINIMUM: Record<string, number> = {
  "update, disconnecting": 0,
  "update, installing": 0,
};

/** Hovers each distinct appearance with a real pointer and runs only the
 *  color-contrast rule on the hovered element. Returns the failures, and what
 *  axe could not decide counts as one. */
async function scanHovered(browser: Browser) {
  const candidates = await hoverCandidates(browser);
  await browser.evaluate(`(() => { ${AXE_SOURCE}\n; return true; })()`);
  const failures: string[] = [];
  for (const { index } of candidates) {
    await browser.locator(HOVER_SELECTOR).nth(index).hover({ timeout: 2000 });
    const found = await browser.evaluate(
      async ({ selector, target }) => {
        const element = document.querySelectorAll(selector)[target];
        if (!element?.matches(":hover"))
          throw new Error(`the pointer is not over target ${target}`);
        const { axe } = window as unknown as {
          axe: {
            run: (context: Element, options: RunOptions) => Promise<AxeResults>;
          };
        };
        const results = await axe.run(element, {
          runOnly: { type: "rule", values: ["color-contrast"] },
        });
        const problems = [...results.violations, ...results.incomplete];
        return problems.flatMap(({ id, nodes }) =>
          nodes.map(({ target: nodeTarget, failureSummary, any }) => {
            const colors = any.find(
              (check) => check.id === "color-contrast",
            )?.data;
            return colors
              ? `${id} ${nodeTarget.join(" ")}: ${colors.fgColor} on ${colors.bgColor} (${colors.contrastRatio}:1): ${failureSummary ?? ""}`
              : `${id} ${nodeTarget.join(" ")}: ${failureSummary ?? ""}`;
          }),
        );
      },
      { selector: HOVER_SELECTOR, target: index },
    );
    failures.push(...found);
    await browser.mouse.move(0, 0);
  }
  return { candidates, failures };
}

/** Every focusable control: the hover sweep's set plus the inputs, the
 *  links and the keyboard-only controls (help triggers, tabs, menu items). */
const FOCUS_SELECTOR =
  'button:not(:disabled), input:not(:disabled), select:not(:disabled), summary, a[href], [tabindex]:not([tabindex="-1"]), [role="menuitem"]:not([data-disabled])';

/** Focusable, visible controls of the live screen, in selector order. A
 *  modal dialog traps the focus, so while one is open only its controls
 *  count; the sr-only close button is clipped on purpose and is not a
 *  visual control. */
async function focusRingCandidates(browser: Browser) {
  return browser.evaluate((selector: string) => {
    const accessibleNameOf = (element: Element): string => {
      const labelledby = element.getAttribute("aria-labelledby");
      if (labelledby) {
        const text = labelledby
          .split(/\s+/)
          .map((id) => document.getElementById(id)?.textContent ?? "")
          .join(" ")
          .replace(/\s+/g, " ")
          .trim();
        if (text) return text;
      }
      return (
        element.getAttribute("aria-label") ??
        (element.textContent ?? "").replace(/\s+/g, " ").trim() ??
        (element as HTMLInputElement).placeholder ??
        element.getAttribute("name") ??
        `${element.tagName.toLowerCase()}.${String(element.className)}`
      );
    };
    const dialog = document.querySelector("dialog[open]");
    return [...document.querySelectorAll(selector)].flatMap(
      (element, index) => {
        if (element.classList.contains("sr-only")) return [];
        if (dialog && !dialog.contains(element)) return [];
        if (element.closest("details:not([open])")) return [];
        const rect = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        if (
          rect.width === 0 ||
          rect.height === 0 ||
          style.visibility === "hidden" ||
          style.display === "none" ||
          (element as HTMLButtonElement).disabled
        )
          return [];
        return [
          {
            index,
            name: accessibleNameOf(element),
            role: element.getAttribute("role") ?? element.tagName.toLowerCase(),
          },
        ];
      },
    );
  }, FOCUS_SELECTOR);
}

/** The ring of the focused control against every clipping ancestor: the
 *  outer box of the outline (border box expanded by offset + width) must
 *  stay inside the padding box of each ancestor with a non-visible
 *  overflow. */
async function measureFocusRing(browser: Browser) {
  return browser.evaluate(() => {
    const element = document.activeElement;
    if (
      !element ||
      element === document.body ||
      !element.matches(":focus-visible")
    )
      return { focusVisible: false, ring: false, cutBy: [] as string[] };
    const style = getComputedStyle(element);
    const width = Number.parseFloat(style.outlineWidth) || 0;
    if (style.outlineStyle === "none" || width === 0)
      return { focusVisible: true, ring: false, cutBy: [] as string[] };
    const offset = Number.parseFloat(style.outlineOffset) || 0;
    const rect = element.getBoundingClientRect();
    const expansion = offset + width;
    const ring = {
      left: rect.left - expansion,
      top: rect.top - expansion,
      right: rect.right + expansion,
      bottom: rect.bottom + expansion,
    };
    const cutBy: string[] = [];
    for (
      let ancestor = element.parentElement;
      ancestor;
      ancestor = ancestor.parentElement
    ) {
      const clipStyle = getComputedStyle(ancestor);
      if (
        clipStyle.overflowX === "visible" &&
        clipStyle.overflowY === "visible"
      )
        continue;
      const clipRect = ancestor.getBoundingClientRect();
      const clip = {
        left:
          clipRect.left + (Number.parseFloat(clipStyle.borderLeftWidth) || 0),
        top: clipRect.top + (Number.parseFloat(clipStyle.borderTopWidth) || 0),
        right:
          clipRect.right - (Number.parseFloat(clipStyle.borderRightWidth) || 0),
        bottom:
          clipRect.bottom -
          (Number.parseFloat(clipStyle.borderBottomWidth) || 0),
      };
      if (
        ring.left < clip.left - 0.5 ||
        ring.top < clip.top - 0.5 ||
        ring.right > clip.right + 0.5 ||
        ring.bottom > clip.bottom + 0.5
      )
        cutBy.push(
          `${ancestor.tagName.toLowerCase()}.${String(ancestor.className)}`,
        );
      // An open dialog paints in the top layer: ancestors above it do
      // not clip it, even when the dialog sits inside a scroller.
      if (ancestor instanceof HTMLDialogElement && ancestor.open) break;
    }
    return { focusVisible: true, ring: true, cutBy };
  });
}

/** Focuses each candidate as the keyboard does: one real key first, so
 *  `:focus-visible` matches a programmatic focus, then a scroll into view
 *  and a focus per control. Returns what was measured, what was cut and
 *  what never matched `:focus-visible` or shows no ring. */
async function scanFocusRings(browser: Browser) {
  const measured: string[] = [];
  const cut: string[] = [];
  const withoutRing: string[] = [];
  const measure = async (index: number, name: string) => {
    const locator = browser.locator(FOCUS_SELECTOR).nth(index);
    await locator.scrollIntoView({ timeout: 2000 });
    await locator.focus({ timeout: 2000 });
    const result = await measureFocusRing(browser);
    if (!result.focusVisible || !result.ring) {
      withoutRing.push(name);
      return;
    }
    measured.push(name);
    if (result.ring && result.cutBy.length > 0)
      cut.push(`${name} (cut by ${result.cutBy.join(", ")})`);
  };

  let candidates = await focusRingCandidates(browser);
  if (candidates.length === 0) return { measured, cut, withoutRing };
  // ArrowDown stays inside an open menu; Tab would close it.
  await browser.keyboard.press(
    candidates.some(({ role }) => role === "menuitem") ? "ArrowDown" : "Tab",
  );
  // Menu items first, while the menu is open: focusing a control outside
  // it closes the menu and its items leave the document, so the indices
  // captured with the menu open go stale. Then close it and measure the
  // rest from a fresh enumeration.
  const menuItems = candidates.filter(({ role }) => role === "menuitem");
  for (const { index, name } of menuItems) await measure(index, name);
  if (menuItems.length > 0) {
    await browser.keyboard.press("Escape");
    await browser.keyboard.press("Tab");
    candidates = await focusRingCandidates(browser);
  }
  for (const { index, name } of candidates) {
    if (menuItems.length > 0 && index >= menuItems[0].index) continue;
    await measure(index, name);
  }
  return { measured, cut, withoutRing };
}

/** Minimum distinct controls the focus scan must measure per screen. The
 *  disconnecting and installing dialogs have no focusable controls at
 *  all, so 0 there and at least 1 everywhere else. */
const FOCUS_MINIMUM: Record<string, number> = {
  "update, disconnecting": 0,
  "update, installing": 0,
};

/** Controls at the edges of the scroller that a screen must have measured. */
const EDGE_CONTROLS: Record<string, string[]> = {
  panel: ["Preferences"],
  "options menu": ["Preferences"],
  about: ["Back"],
  preferences: ["Back"],
  "form, IPsec": ["Back"],
  "form, Fortinet SSL": ["Back"],
  "form, OpenVPN": ["Back"],
  "form, saved profile": ["Back", "Remove VPN", "Change", "Save"],
  log: ["Back"],
};

describe("demo accessibility", () => {
  // Leave the shared demo server idle, whatever the test reached.
  afterEach(async ({ request }) => {
    for (const id of ["cluster", "office"]) {
      const response = await request.post("/api/command", {
        json: {
          id: `accessibility-reset-${id}`,
          command: { type: "set_demo_state", id, state: "off" },
        },
      });
      expect(response).toBeOK();
      const reply = (await response.json()) as { error?: string };
      expect(reply.error).toBeUndefined();
    }
  });

  test("covers every screen in both themes", () => {
    const covered = CASES.map(({ name, theme }) => `${name} | ${theme}`);

    expect(covered).toEqual([
      "panel | light",
      "panel | dark",
      "panel, connected | light",
      "panel, connected | dark",
      "panel, connecting | light",
      "panel, connecting | dark",
      "panel, failure notice | light",
      "panel, failure notice | dark",
      "panel, not responding | light",
      "panel, not responding | dark",
      "options menu | light",
      "options menu | dark",
      "dialog | light",
      "dialog | dark",
      "password dialog | light",
      "password dialog | dark",
      "about | light",
      "about | dark",
      "preferences | light",
      "preferences | dark",
      "form, IPsec | light",
      "form, IPsec | dark",
      "form, Fortinet SSL | light",
      "form, Fortinet SSL | dark",
      "form, OpenVPN | light",
      "form, OpenVPN | dark",
      "form, saved profile | light",
      "form, saved profile | dark",
      "form, errors | light",
      "form, errors | dark",
      "log | light",
      "log | dark",
      "help balloon | light",
      "help balloon | dark",
      "update, notice | light",
      "update, notice | dark",
      "update, downloading | light",
      "update, downloading | dark",
      "update, checking | light",
      "update, checking | dark",
      "update, confirmation | light",
      "update, confirmation | dark",
      "update, disconnecting | light",
      "update, disconnecting | dark",
      "update, installing | light",
      "update, installing | dark",
      "update, failure | light",
      "update, failure | dark",
    ]);
    // A known defect of a screen nobody scans would never be compared.
    for (const known of Object.keys(KNOWN)) expect(covered).toContain(known);
  });

  test.each(CASES)(
    "$name in the $theme theme",
    async ({ name, theme, reach }, { app, screen, browser }) => {
      await openIdlePanel(app, screen);
      await setTheme(screen, browser, theme);
      await reach(screen, browser);

      const { failures, undecided, details } = await scan(browser);

      const context = `${name}, ${theme} theme\n${details.join("\n")}`;
      expect(failures, context).toEqual(KNOWN[`${name} | ${theme}`] ?? {});
      expect(undecided, context).toEqual([]);

      const hovered = await scanHovered(browser);
      expect(
        hovered.candidates.length,
        `${name}, ${theme} theme`,
      ).toBeGreaterThanOrEqual(HOVER_MINIMUM[name] ?? 1);
      expect(hovered.failures, `${name}, ${theme} theme`).toEqual([]);
    },
  );

  test.each(CASES)(
    "$name focus rings in the $theme theme",
    async ({ name, theme, reach }, { app, screen, browser }) => {
      await openIdlePanel(app, screen);
      await setTheme(screen, browser, theme);
      await reach(screen, browser);

      const { measured, cut, withoutRing } = await scanFocusRings(browser);

      expect(withoutRing, `${name}, ${theme} theme`).toEqual([]);
      expect(measured.length, `${name}, ${theme} theme`).toBeGreaterThanOrEqual(
        FOCUS_MINIMUM[name] ?? 1,
      );
      expect(cut, `${name}, ${theme} theme`).toEqual([]);
      for (const control of EDGE_CONTROLS[name] ?? [])
        expect(measured, `${name}, ${theme} theme`).toContain(control);
    },
  );

  test("reports a control that lost its accessible name", async ({
    app,
    screen,
    browser,
  }) => {
    // The dark panel has no known violation, so the result is this one alone.
    await openIdlePanel(app, screen);
    await setTheme(screen, browser, "dark");
    await browser.evaluate(() => {
      document
        .querySelector('button[aria-label="Preferences"]')
        ?.removeAttribute("aria-label");
      return true;
    });
    await screen
      .getByRole("button", "Preferences")
      .waitFor({ state: "hidden" });

    const { failures } = await scan(browser);

    expect(failures).toEqual({ "button-name": 1 });
  });

  test("reports unreadable text scrolled out of view", async ({
    app,
    screen,
    browser,
  }) => {
    // The longest form: its end is below the visible part of the panel.
    await openIdlePanel(app, screen);
    await setTheme(screen, browser, "dark");
    await openNewProfile(screen, "openfortivpn");
    const hidden = await browser.evaluate(() => {
      const panel = document.querySelector("main");
      const hint = document.createElement("p");
      hint.textContent = "Unreadable hint";
      hint.style.color = "#333333";
      document.querySelector("form")?.append(hint);
      if (!panel) throw new Error("the page has no main element");
      return (
        hint.getBoundingClientRect().top > panel.getBoundingClientRect().bottom
      );
    });
    expect(hidden).toBe(true);

    const { failures } = await scan(browser);

    expect(Object.keys(failures)).toHaveLength(1);
    expect(Object.keys(failures)[0]).toMatch(/^color-contrast #333333 on /);
  });

  test("reports text whose contrast axe cannot decide", async ({
    app,
    screen,
    browser,
  }) => {
    await openIdlePanel(app, screen);
    await setTheme(screen, browser, "dark");
    await browser.evaluate(() => {
      const title = document.querySelector<HTMLElement>("h1");
      if (!title) throw new Error("the panel has no title");
      title.style.background = "linear-gradient(#111111, #222222)";
      return true;
    });

    const { failures, undecided } = await scan(browser);

    expect(failures).toEqual({});
    expect(undecided).toHaveLength(1);
    expect(undecided[0]).toMatch(/^color-contrast /);
  });

  test("walks the panel, Preferences and Options by keyboard alone", async ({
    app,
    screen,
    browser,
  }) => {
    const { keyboard } = browser;
    const options = screen.getByRole("button", "Options");
    const focused = (role: "button" | "menuitem", name: string) =>
      expect(screen.getByRole(role, name)).toBeFocused();
    const switchState = () =>
      browser.evaluate(() => {
        const button = document.querySelector(
          '[data-testid="vpn-card-office"] .switch',
        );
        return {
          disabled: button?.hasAttribute("disabled") ?? false,
          ariaDisabled: button?.getAttribute("aria-disabled") ?? null,
        };
      });

    await openIdlePanel(app, screen);
    // A fresh page: no pointer or focus left over from the arrangement.
    await app.open("/");
    await screen.getByRole("button", "Escritório: Disconnected").waitFor();

    // Reach the second VPN switch and turn it on.
    await keyboard.press("Tab");
    await focused("button", "Preferences");
    await keyboard.press("Tab");
    await focused("button", "Cluster: Disconnected");
    await keyboard.press("Tab");
    await focused("button", "Details for Cluster");
    await keyboard.press("Tab");
    await focused("button", "Escritório: Disconnected");
    await keyboard.press("Space");
    // While connecting the switch stays focusable, aria-disabled, and
    // keeps the keyboard focus instead of dropping it to the document.
    await focused("button", "Escritório: Connecting…");
    await expect(await switchState()).toEqual({
      disabled: false,
      ariaDisabled: "true",
    });
    await expect(
      screen.getByRole("button", "Escritório: Connected"),
    ).toBeVisible({ timeout: 15_000 });
    await focused("button", "Escritório: Connected");
    await expect(await switchState()).toEqual({
      disabled: false,
      ariaDisabled: null,
    });
    await expect(
      screen.getByRole("button", "Cluster: Disconnected"),
    ).toBeVisible();

    // Back to Preferences, open it and return.
    await keyboard.press("Shift+Tab");
    await focused("button", "Details for Cluster");
    await keyboard.press("Shift+Tab");
    await focused("button", "Cluster: Disconnected");
    await keyboard.press("Shift+Tab");
    await focused("button", "Preferences");
    await keyboard.press("Enter");
    await expect(screen.getByRole("heading", "Preferences")).toBeVisible();
    // Opening the screen focuses its Back button.
    await focused("button", "Back");
    await keyboard.press("Enter");
    await expect(screen.getByRole("heading", "VPNs")).toBeVisible();
    // Back returns the focus to the control that opened the screen.
    await focused("button", "Preferences");

    // Cross the whole panel to Options, move in it and close it. The
    // focus is back on Preferences, so the first Tab lands on Cluster.
    for (const name of [
      "Cluster: Disconnected",
      "Details for Cluster",
      "Escritório: Connected",
      "Details for Escritório",
    ]) {
      await keyboard.press("Tab");
      await focused("button", name);
    }
    await keyboard.press("Tab");
    await expect(screen.getByText("Demonstration state")).toBeFocused();
    await keyboard.press("Tab");
    await focused("button", "Options");
    await keyboard.press("Enter");
    await focused("menuitem", "Disconnect all");
    await keyboard.press("ArrowDown");
    await focused("menuitem", "Test now");
    await keyboard.press("ArrowDown");
    await focused("menuitem", "View log");
    await keyboard.press("ArrowUp");
    await focused("menuitem", "Test now");
    await keyboard.press("Escape");
    await expect(screen.getByRole("menu")).toHaveCount(0);
    await expect(options).toBeFocused();
  });

  test("opening a screen by pointer also focuses its Back button", async ({
    app,
    screen,
  }) => {
    await openIdlePanel(app, screen);
    await screen.getByRole("button", "Preferences").tap();
    await expect(screen.getByRole("heading", "Preferences")).toBeVisible();
    await expect(screen.getByRole("button", "Back")).toBeFocused();
    await screen.getByRole("button", "Back").tap();
    await expect(screen.getByRole("heading", "VPNs")).toBeVisible();
    // The pointer opener is gone from the panel; the first control takes
    // the focus instead of dropping to the document.
    await expect(screen.getByRole("button", "Preferences")).toBeFocused();
  });

  test("Omarchy: a disabled primary differs from enabled controls", async ({
    app,
    screen,
    browser,
  }) => {
    await openIdlePanel(app, screen);
    // Reference palette of design/linux-omarchy.md (dark: popup #1a1b26,
    // text #a9b1d6, card #24283b, filled-button text #13141c). The light
    // mode uses the classic light surfaces with opaque black text, so the
    // 55% mix in omarchy.css resolves to a distinct grey in both modes.
    const palettes = {
      light: {
        background: "#ffffff",
        popup: "#ffffff",
        text: "#000000",
        card: "#f2f2f2",
        filledText: "#ffffff",
      },
      dark: {
        background: "#1a1b26",
        popup: "#1a1b26",
        text: "#a9b1d6",
        card: "#24283b",
        filledText: "#13141c",
      },
    } as const;
    for (const mode of ["light", "dark"] as const) {
      const palette = palettes[mode];
      const colors = await browser.evaluate(
        (input: { mode: string; palette: Record<string, string> }) => {
          const root = document.documentElement;
          root.dataset.desktop = "omarchy";
          root.dataset.omarchyMode = input.mode;
          root.style.setProperty(
            "--omarchy-background",
            input.palette.background,
          );
          root.style.setProperty(
            "--omarchy-popup-background",
            input.palette.popup,
          );
          root.style.setProperty("--omarchy-foreground", input.palette.text);
          root.style.setProperty("--omarchy-popup-text", input.palette.text);
          root.style.setProperty(
            "--omarchy-lighter-background",
            input.palette.card,
          );
          root.style.setProperty(
            "--omarchy-dark-background",
            input.palette.filledText,
          );
          root.style.setProperty("--omarchy-accent", "#3b82f6");
          root.style.setProperty("--omarchy-blue", "#3b82f6");
          const panel = document.querySelector("main");
          if (!panel) throw new Error("the page has no main element");
          const make = (
            className: string,
            disabled: boolean,
            label: string,
          ) => {
            const button = document.createElement("button");
            button.type = "button";
            button.className = className;
            button.disabled = disabled;
            button.textContent = label;
            panel.append(button);
            return button;
          };
          const disabledPrimary = make("primary", true, "Disabled primary");
          const enabledPrimary = make("primary", false, "Enabled primary");
          const common = make("", false, "Common enabled");
          const read = (element: Element) => getComputedStyle(element).color;
          const probe = (variable: string) => {
            const span = document.createElement("span");
            span.style.color = `var(${variable})`;
            span.textContent = "probe";
            panel.append(span);
            const color = read(span);
            span.remove();
            return color;
          };
          const result = {
            disabled: read(disabledPrimary),
            enabledPrimary: read(enabledPrimary),
            common: read(common),
            secondary: probe("--secondary"),
            text: probe("--text"),
          };
          disabledPrimary.remove();
          enabledPrimary.remove();
          common.remove();
          return result;
        },
        { mode, palette: palette as unknown as Record<string, string> },
      );
      expect(colors.disabled, `Omarchy ${mode}`).not.toBe(
        colors.enabledPrimary,
      );
      expect(colors.disabled, `Omarchy ${mode}`).not.toBe(colors.common);
      expect(colors.disabled, `Omarchy ${mode}`).not.toBe(colors.secondary);
      expect(colors.disabled, `Omarchy ${mode}`).not.toBe(colors.text);
    }
    await browser.evaluate(() => {
      const root = document.documentElement;
      delete root.dataset.desktop;
      delete root.dataset.omarchyMode;
      for (const name of [...root.style]) root.style.removeProperty(name);
      return true;
    });
  });
});
