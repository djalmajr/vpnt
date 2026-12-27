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
type Violation = {
  screen: string;
  theme: Theme;
  rule: string;
  /** Elements the rule reports on that screen. */
  count: number;
};

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const AXE_SOURCE = readFileSync(
  createRequire(import.meta.url).resolve("axe-core/axe.min.js"),
  "utf8",
);

// The defects open today, exactly: a new violation fails, and so does one that
// was fixed and is still listed here. All are text contrast below 4.5:1. Light
// theme: the secondary text (3.87 to 3.94) and, in the form with errors, the
// field messages (3.16). Dark theme: only those field messages (4.27).
const KNOWN: Violation[] = [
  { screen: "panel", theme: "light", rule: "color-contrast", count: 4 },
  {
    screen: "panel, connected",
    theme: "light",
    rule: "color-contrast",
    count: 9,
  },
  {
    screen: "panel, failure notice",
    theme: "light",
    rule: "color-contrast",
    count: 9,
  },
  {
    screen: "panel, not responding",
    theme: "light",
    rule: "color-contrast",
    count: 9,
  },
  { screen: "options menu", theme: "light", rule: "color-contrast", count: 4 },
  { screen: "dialog", theme: "light", rule: "color-contrast", count: 1 },
  { screen: "preferences", theme: "light", rule: "color-contrast", count: 10 },
  { screen: "form, IPsec", theme: "light", rule: "color-contrast", count: 6 },
  {
    screen: "form, Fortinet SSL",
    theme: "light",
    rule: "color-contrast",
    count: 8,
  },
  { screen: "form, OpenVPN", theme: "light", rule: "color-contrast", count: 7 },
  { screen: "form, errors", theme: "light", rule: "color-contrast", count: 11 },
  { screen: "form, errors", theme: "dark", rule: "color-contrast", count: 5 },
  { screen: "log", theme: "light", rule: "color-contrast", count: 3 },
  { screen: "help balloon", theme: "light", rule: "color-contrast", count: 10 },
];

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

const SCREENS: { name: string; reach: (screen: Screen) => Promise<void> }[] = [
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
      // Only a real connection writes lines; the state control writes none.
      await screen.getByRole("button", "Cluster: Disconnected").tap();
      await screen
        .getByRole("button", "Cluster: Connected")
        .waitFor({ timeout: 15_000 });
      await screen.getByRole("button", "Options").tap();
      await screen.getByRole("menuitem", "View log").tap();
      await expect(screen.getByRole("heading", "Log")).toBeVisible();
      await expect(
        screen.getByRole("tab", "Cluster", { selected: true }),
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

/** Runs axe on the whole document: every rule of the tags, no exclusion. */
async function scan(browser: Browser) {
  await browser.evaluate(`(() => { ${AXE_SOURCE}\n; return true; })()`);
  return browser.evaluate(async (tags: string[]) => {
    const { axe } = window as unknown as {
      axe: { run: (options: RunOptions) => Promise<AxeResults> };
    };
    const { violations } = await axe.run({
      runOnly: { type: "tag", values: tags },
    });
    return violations.map(({ id, nodes }) => ({
      rule: id,
      count: nodes.length,
      details: nodes.map(
        ({ target, failureSummary }) =>
          `${target.join(" ")}: ${failureSummary ?? ""}`,
      ),
    }));
  }, TAGS);
}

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
      "panel, failure notice | light",
      "panel, failure notice | dark",
      "panel, not responding | light",
      "panel, not responding | dark",
      "options menu | light",
      "options menu | dark",
      "dialog | light",
      "dialog | dark",
      "preferences | light",
      "preferences | dark",
      "form, IPsec | light",
      "form, IPsec | dark",
      "form, Fortinet SSL | light",
      "form, Fortinet SSL | dark",
      "form, OpenVPN | light",
      "form, OpenVPN | dark",
      "form, errors | light",
      "form, errors | dark",
      "log | light",
      "log | dark",
      "help balloon | light",
      "help balloon | dark",
    ]);
    // A known defect of a screen nobody scans would never be compared.
    for (const { screen, theme } of KNOWN)
      expect(covered).toContain(`${screen} | ${theme}`);
  });

  test.each(CASES)(
    "$name in the $theme theme",
    async ({ name, theme, reach }, { app, screen, browser }) => {
      await openIdlePanel(app, screen);
      await setTheme(screen, browser, theme);
      await reach(screen);

      const violations = await scan(browser);

      expect(
        violations.map(({ rule, count }) => ({
          screen: name,
          theme,
          rule,
          count,
        })),
        `${name}, ${theme} theme\n${violations
          .flatMap(({ rule, details }) => details.map((d) => `${rule} ${d}`))
          .join("\n")}`,
      ).toEqual(
        KNOWN.filter((known) => known.screen === name && known.theme === theme),
      );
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

    const violations = await scan(browser);

    expect(violations.map(({ rule, count }) => ({ rule, count }))).toEqual([
      { rule: "button-name", count: 1 },
    ]);
  });

  test("walks the panel, Preferences and Options by keyboard alone", async ({
    app,
    screen,
    browser,
  }) => {
    const { keyboard } = browser;
    const preferences = screen.getByRole("button", "Preferences");
    const options = screen.getByRole("button", "Options");
    const focused = (role: "button" | "menuitem", name: string) =>
      expect(screen.getByRole(role, name)).toBeFocused();
    // Known defects: at these steps the focused control is unmounted or
    // disabled and the focus falls to the document. Once one is fixed, its
    // step fails here and must assert the control that keeps the focus.
    const focusLost = () =>
      expect
        .poll(() =>
          browser.evaluate(() => document.activeElement === document.body),
        )
        .toBe(true);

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
    await expect(
      screen.getByRole("button", "Escritório: Connected"),
    ).toBeVisible({ timeout: 15_000 });
    await expect(
      screen.getByRole("button", "Cluster: Disconnected"),
    ).toBeVisible();
    // Defect: the switch is disabled while connecting and drops the focus.
    await focusLost();

    // Back to Preferences, open it and return.
    await keyboard.press("Shift+Tab");
    await focused("button", "Details for Cluster");
    await keyboard.press("Shift+Tab");
    await focused("button", "Cluster: Disconnected");
    await keyboard.press("Shift+Tab");
    await focused("button", "Preferences");
    await keyboard.press("Enter");
    await expect(screen.getByRole("heading", "Preferences")).toBeVisible();
    // Defect: the new screen takes no focus.
    await focusLost();
    await keyboard.press("Tab");
    await focused("button", "Back");
    await keyboard.press("Enter");
    await expect(screen.getByRole("heading", "VPNs")).toBeVisible();
    // Defect: the focus does not return to the Preferences button.
    await expect(preferences).toBeVisible();
    await focusLost();

    // Cross the whole panel to Options, move in it and close it.
    for (const name of [
      "Preferences",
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
});
