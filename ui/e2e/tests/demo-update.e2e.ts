import { readdirSync } from "node:fs";
import type { Browser } from "@e2e-dev/web";
import { afterEach, describe, test } from "@e2e-dev/web";
import type { APIRequest, Screen } from "e2e";
import { expect } from "e2e";

// The notice of a new version, the Updates group and the whole installation.
// The demo answers a check at once with the next patch version, and only the
// clock moves its installation (src/app.rs): 3 s of download, 1 s of check, and
// 2.5 s from the confirmation to the version announced. The whole run shares
// one demo server, so this file runs last (the runner takes the files in name
// order) and each test leaves the notice hidden, no installation, the VPNs off
// and the mode at "notify". What the demo never shows (the administrator
// component, the other failures) is in ui/src/updates.test.tsx.

type Update = {
  mode: string;
  latest?: string;
  notice: boolean;
  install?: { version: string; phase: string; received: number };
};

const mode = (screen: Screen) => screen.getByLabel("When a new version is out");
const openPreferences = (screen: Screen) =>
  screen.getByRole("button", "Preferences").tap();

/** Commands the demo server directly, like `vpnt ctl` does with the app. */
async function send(request: APIRequest, command: Record<string, unknown>) {
  const response = await request.post("/api/command", {
    json: { id: "update-host", command },
  });
  expect(response).toBeOK();
  const reply = (await response.json()) as {
    error?: string;
    snapshot: { update: Update };
  };
  expect(reply.error).toBeUndefined();
  return reply.snapshot.update;
}
const read = (request: APIRequest) => send(request, { type: "get_snapshot" });
const phase = async (request: APIRequest) =>
  (await read(request)).install?.phase;
const setCluster = (request: APIRequest, state: string) =>
  send(request, { type: "set_demo_state", id: "cluster", state });

/** What a person sees in the dialog; its status region repeats the texts for a
 * screen reader. */
const progress = (browser: Browser) => browser.locator("dialog .progress-line");
const paragraphs = (browser: Browser) =>
  browser.locator("dialog p:not(.sr-only)");

/** No installation and every VPN off, wherever a test stopped. */
async function settle(request: APIRequest) {
  await expect
    .poll(async () => {
      const present = await phase(request);
      return present === "disconnecting" || present === "installing";
    })
    .toBe(false);
  if (await phase(request)) await send(request, { type: "cancel_update" });
  for (const id of ["cluster", "office"])
    await send(request, { type: "set_demo_state", id, state: "off" });
}

/** A version just found, whose package never arrived: a canceled update keeps
 * the package, so an earlier version is installed first. */
async function findVersion(request: APIRequest) {
  await settle(request);
  const { latest } = await read(request);
  if (latest) {
    await send(request, { type: "install_update", version: latest });
    await expect.poll(() => phase(request), { timeout: 15_000 }).toBe("ready");
    await send(request, {
      type: "confirm_update",
      version: latest,
      confirmed_ids: [],
    });
    await expect
      .poll(async () => (await read(request)).latest, { timeout: 15_000 })
      .toBeUndefined();
  }
  const found = await send(request, { type: "check_update" });
  if (!found.latest) throw new Error("the demo found no version");
  return found.latest;
}

describe("demo update", () => {
  // Runs after a failed test too.
  afterEach(async ({ request }) => {
    await settle(request);
    const { latest } = await send(request, {
      type: "set_update_mode",
      mode: "notify",
    });
    if (latest) await send(request, { type: "snooze_update", version: latest });
    const left = await read(request);
    expect(left).toMatchObject({ mode: "notify", notice: false });
    expect(left.install).toBeUndefined();
  });

  test("runs after every other file", () => {
    const files = readdirSync(import.meta.dirname).sort();

    expect(files.at(-1)).toBe("demo-update.e2e.ts");
  });

  test("keeps the chosen mode after a reload", async ({ app, screen }) => {
    await app.open("/");
    await openPreferences(screen);
    await expect(mode(screen)).toHaveValue("notify");

    await mode(screen).selectOption({ value: "off" });
    await expect(mode(screen)).toHaveValue("off");

    await app.open("/");
    await openPreferences(screen);
    await expect(mode(screen)).toHaveValue("off");
  });

  test("finds a new version, hides its notice and keeps it in Preferences", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const { keyboard } = browser;
    const notice = screen.getByRole("button", "Later");
    const found = screen.getByText(/^\d+\.\d+\.\d+ is available$/);

    await app.open("/");
    await expect(
      screen.getByRole("button", "Cluster: Disconnected"),
    ).toBeVisible();
    await expect(notice).toHaveCount(0);
    await openPreferences(screen);
    // Another test may have found a version, and then there is nothing to check.
    if (!(await read(request)).latest) {
      await expect(screen.getByText(/^Up to date, checked /)).toBeVisible();
      await screen.getByRole("button", "Check now").tap();
    }
    await expect(found).toBeVisible();
    await expect(screen.getByRole("button", "Update")).toBeVisible();
    await expect(screen.getByRole("button", "Check now")).toHaveCount(0);

    // The notice comes back for a version nobody hid.
    await findVersion(request);

    // A fresh page, with nothing focused. A notice the host takes away moves no
    // focus: that is only for a person who was in it.
    await app.open("/");
    await expect(notice).toBeVisible();
    await send(request, { type: "set_update_mode", mode: "off" });
    await expect(notice).toHaveCount(0);
    expect(
      await browser.evaluate(() => document.activeElement === document.body),
    ).toBe(true);
    await send(request, { type: "set_update_mode", mode: "notify" });
    await expect(notice).toBeVisible();

    // By keyboard alone: header, then the three actions in order.
    for (const name of ["Preferences", "See what changed", "Update", "Later"]) {
      await keyboard.press("Tab");
      await expect(screen.getByRole("button", name)).toBeFocused();
    }
    await keyboard.press("Enter");
    await expect(notice).toHaveCount(0);
    await expect(screen.getByRole("button", "Preferences")).toBeFocused();

    await keyboard.press("Enter");
    await expect(found).toBeVisible();
    await expect(screen.getByRole("button", "Update")).toBeVisible();
  });

  test("updates with a VPN on, from the notice to the new version", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const version = await findVersion(request);
    await app.open("/");
    await screen.getByRole("button", "Cluster: Disconnected").tap();
    await screen
      .getByRole("button", "Cluster: Connected")
      .waitFor({ timeout: 15_000 });

    await screen.getByRole("button", "Update").tap();
    const running = screen.getByRole("dialog", `Updating to ${version}`);
    await expect(
      running.getByText(/^Downloading: \d+ of 15 MB$/),
    ).toBeVisible();
    await expect(running.getByRole("button", "Cancel")).toBeFocused();

    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question.waitFor({ timeout: 15_000 });
    await expect(
      question.getByText(
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
        { exact: true },
      ),
    ).toBeVisible();
    await question.getByRole("button", "Disconnect and update").tap();
    await expect(
      progress(browser).getByText("Disconnecting the VPNs…"),
    ).toBeVisible();
    await expect(browser.locator("dialog .actions")).toHaveCount(0);
    await expect(
      progress(browser).getByText("Installing. The app will reopen…"),
    ).toBeVisible();

    await screen
      .getByText(`VPN Tray ${version}`, { exact: true })
      .waitFor({ timeout: 15_000 });
    await expect(screen.getByRole("dialog")).toHaveCount(0);
    await expect(
      screen.getByRole("button", "Cluster: Disconnected"),
    ).toBeVisible();
    await openPreferences(screen);
    await expect(screen.getByText(/^Up to date, checked /)).toBeVisible();
  });

  test("updates from Preferences with every VPN off", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const version = await findVersion(request);
    await app.open("/");
    await openPreferences(screen);
    await screen.getByRole("button", "Update").tap();

    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question.waitFor({ timeout: 15_000 });
    await expect(paragraphs(browser)).toHaveText([
      "The app will close and reopen.",
    ]);
    await question.getByRole("button", "Update").tap();

    await screen
      .getByText(`Version ${version}`, { exact: true })
      .waitFor({ timeout: 15_000 });
    await expect(screen.getByRole("dialog")).toHaveCount(0);
    await expect(screen.getByRole("button", "Check now")).toBeVisible();
  });

  test("cancels in each step and goes back to the notice", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const version = await findVersion(request);
    const update = screen.getByRole("button", "Update");
    const running = screen.getByRole("dialog", `Updating to ${version}`);
    const question = screen.getByRole("dialog", `Update to ${version}?`);
    const step = progress(browser);
    const isBack = async () => {
      await expect(screen.getByRole("dialog")).toHaveCount(0);
      await expect(update).toBeFocused();
      expect(await phase(request)).toBeUndefined();
    };
    await app.open("/");

    await update.tap();
    await expect(step.getByText(/^Downloading: /)).toBeVisible();
    await running.getByRole("button", "Cancel").tap();
    await isBack();

    await update.tap();
    await step.getByText("Verifying…").waitFor({ timeout: 15_000 });
    await browser.keyboard.press("Escape");
    await isBack();

    await update.tap();
    await question.waitFor({ timeout: 15_000 });
    await browser.keyboard.press("Escape");
    await isBack();

    // The package is already here: it does not arrive again.
    await update.tap();
    await expect(step.getByText("Verifying…")).toBeVisible();
    await question.waitFor({ timeout: 15_000 });
    await question.getByRole("button", "Cancel").tap();
    await isBack();
  });

  test("shows a failure, goes back to the notice and tries again", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const version = await findVersion(request);
    const question = screen.getByRole("dialog", `Update to ${version}?`);
    const failed = screen.getByRole("dialog", "The update failed");
    const update = screen.getByRole("button", "Update");
    // A VPN nobody can prove to be off is what stops the demo.
    await setCluster(request, "cleanup_unconfirmed");
    await app.open("/");

    for (const way of ["Escape", "Close", "Download manually", "Try again"]) {
      await update.tap();
      await question.waitFor({ timeout: 15_000 });
      await question.getByRole("button", "Update").tap();
      await failed.waitFor({ timeout: 15_000 });
      await expect(paragraphs(browser)).toHaveText(
        /^It was not possible to confirm that the VPNs are off, so nothing was replaced\. Version \d+\.\d+\.\d+ keeps working\.$/,
      );
      await expect(failed.getByRole("button", "Close")).toBeFocused();
      if (way === "Try again") break;
      if (way === "Escape") await browser.keyboard.press("Escape");
      else await failed.getByRole("button", way).tap();
      await expect(failed).toHaveCount(0);
      await expect(update).toBeFocused();
    }

    // The same focus in a panel that opens at the failure.
    await app.open("/");
    await expect(failed.getByRole("button", "Close")).toBeFocused();

    await setCluster(request, "off");
    await failed.getByRole("button", "Try again").tap();
    await question.waitFor({ timeout: 15_000 });
    await question.getByRole("button", "Update").tap();
    await screen
      .getByText(`VPN Tray ${version}`, { exact: true })
      .waitFor({ timeout: 15_000 });
  });

  test("a panel closed during the download opens where it is", async ({
    app,
    screen,
    request,
  }) => {
    const version = await findVersion(request);
    await app.open("/");
    await screen.getByRole("button", "Update").tap();
    const running = screen.getByRole("dialog", `Updating to ${version}`);
    await expect(running).toBeVisible();

    // No page is left: only the server goes on.
    await app.open("about:blank");
    const before = (await read(request)).install;
    expect(before?.phase).toBe("downloading");
    await expect
      .poll(async () => (await read(request)).install?.received)
      .toBeGreaterThan(before?.received ?? 0);

    await app.open("/");
    await expect(screen.getByRole("dialog")).toBeVisible();
    await screen
      .getByRole("dialog", `Update to ${version}?`)
      .waitFor({ timeout: 15_000 });
  });

  test("a VPN that goes down during the question changes the list", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const version = await findVersion(request);
    await setCluster(request, "connected");
    await app.open("/");
    await screen.getByRole("button", "Update").tap();
    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question
      .getByRole("button", "Disconnect and update")
      .waitFor({ timeout: 15_000 });

    await setCluster(request, "off");

    await expect(question.getByRole("button", "Update")).toBeVisible();
    await expect(paragraphs(browser)).toHaveText([
      "The app will close and reopen.",
    ]);
  });

  test("the focus ring is on controls, never around a dialog", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    const { keyboard } = browser;
    /** The focused element, and the ring a keyboard user sees on it. */
    const focus = () =>
      browser.evaluate(() => {
        const element = document.activeElement as HTMLElement;
        const { outlineStyle, outlineWidth } = getComputedStyle(element);
        return {
          tag: element.tagName,
          visible: element.matches(":focus-visible"),
          ring: outlineStyle === "none" ? "none" : outlineWidth,
        };
      });
    const control = { tag: "BUTTON", visible: true, ring: "2px" };
    const version = await findVersion(request);
    await setCluster(request, "connected");
    await app.open("/");

    // Other dialogs: the question about quitting and the one about removing.
    await screen.getByRole("button", "Options").tap();
    await screen.getByRole("menuitem", "Quit").tap();
    await expect(screen.getByRole("dialog", "Quit")).toBeVisible();
    await keyboard.press("Tab");
    expect(await focus()).toEqual(control);
    await keyboard.press("Escape");
    await screen.getByRole("button", "Details for Escritório").tap();
    await screen.getByRole("button", "Remove VPN").tap();
    await expect(
      screen.getByRole("dialog", "Remove Escritório?"),
    ).toBeVisible();
    await keyboard.press("Tab");
    expect(await focus()).toEqual(control);
    await keyboard.press("Escape");

    await app.open("/");
    await screen.getByRole("button", "Update").tap();
    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question.waitFor({ timeout: 15_000 });
    await keyboard.press("Tab");
    await expect(
      question.getByRole("button", "Disconnect and update"),
    ).toBeFocused();
    expect(await focus()).toEqual(control);
    await keyboard.press("Enter");
    for (const text of [
      "Disconnecting the VPNs…",
      "Installing. The app will reopen…",
    ]) {
      await expect(progress(browser).getByText(text)).toBeVisible();
      expect(await focus()).toEqual({
        tag: "DIALOG",
        visible: true,
        ring: "none",
      });
    }
  });
});
