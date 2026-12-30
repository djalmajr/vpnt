import { readdirSync } from "node:fs";
import type { Browser } from "@e2e-dev/web";
import { afterEach, describe, test } from "@e2e-dev/web";
import type { APIRequest, Screen } from "e2e";
import { expect } from "e2e";

// The notice of a new version, the Updates group and the whole installation.
// The demo answers a check at once with the next patch version, and only the
// clock moves its installation (src/app.rs): 3 s of download, 1 s of check, and
// 2.5 s from the confirmation to the version announced. A slow machine may miss
// any of those moments, so a test that needs one holds it (`hold`), and the
// others wait for the steps that stay: the question, a failure and the end.
// The whole run shares
// one demo server, so this file runs last (the runner takes the files in name
// order) and each test leaves the notice hidden, no installation, the VPNs off
// and the mode at "notify". What the demo never shows (the administrator
// component, the other failures) is in ui/src/updates.test.tsx.

type Update = {
  mode: string;
  latest?: string;
  notice: boolean;
  install?: Install;
};
type Install = {
  version: string;
  phase: string;
  received: number;
  targets?: { id: string; name: string; returns: boolean }[];
  reason?: string;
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

/** Lets a test choose the installation the page sees, from the one the server
 * has: a step stays for as long as the test needs. The commands still go to
 * the server, and `sent` keeps them. */
async function hold(browser: Browser) {
  const held: {
    show: (real?: Install) => Install | undefined;
    sent: Record<string, unknown>[];
  } = { show: (real) => real, sent: [] };
  await browser.route("**/api/command", async (route) => {
    const { command } = JSON.parse(route.request.postData ?? "{}");
    if (command.type !== "get_snapshot") held.sent.push(command);
    const response = await route.fetch();
    const reply = (await response.json()) as {
      snapshot?: { update: Update };
    };
    if (reply.snapshot) {
      const { update } = reply.snapshot;
      update.install = held.show(update.install);
    }
    await route.fulfill({
      status: response.status,
      contentType: "application/json",
      body: JSON.stringify(reply),
    });
  });
  return held;
}
/** The same installation in another step, only while the server has one. */
const inStep = (step: Partial<Install>) => (real?: Install) =>
  real && { ...real, received: 6_000_000, targets: [], ...step };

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

  /** The demo's update view never carries `automatic` (its state view
   * hardcodes false), so the page is patched to offer it, like `hold`. */
  const offerAutomatic = async (browser: Browser) => {
    await browser.route("**/api/command", async (route) => {
      const response = await route.fetch();
      const reply = (await response.json()) as {
        snapshot?: { update?: Update & { automatic?: boolean } };
      };
      if (reply.snapshot?.update) reply.snapshot.update.automatic = true;
      await route.fulfill({
        status: response.status,
        contentType: "application/json",
        body: JSON.stringify(reply),
      });
    });
  };

  const modeOptions = (browser: Browser) =>
    browser.evaluate(() => {
      const select = document.querySelector<HTMLSelectElement>(
        'select[aria-label="When a new version is out"]',
      );
      if (!select) throw new Error("no mode select");
      return [...select.options].map((option) => [option.value, option.text]);
    });

  test("offers Update by itself when automatic, and shows its hint", async ({
    app,
    screen,
    browser,
  }) => {
    await app.open("/");
    await openPreferences(screen);
    await offerAutomatic(browser);
    await expect
      .poll(() => modeOptions(browser))
      .toEqual([
        ["notify", "Notify me"],
        ["auto", "Update by itself"],
        ["off", "Don't check"],
      ]);
    await expect(mode(screen)).toHaveValue("notify");
    await mode(screen).selectOption({ value: "auto" });
    await expect(mode(screen)).toHaveValue("auto");
    await expect(
      screen.getByText("When the VPNs are off", { exact: true }),
    ).toBeVisible();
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

    // The page itself writes down each step: one second is easy to miss.
    await browser.evaluate(() => {
      const steps: string[] = [];
      Object.assign(window, { steps });
      new MutationObserver(() => {
        const text = document.querySelector(
          "dialog .progress-line",
        )?.textContent;
        if (text && steps.at(-1) !== text) steps.push(text);
      }).observe(document.body, {
        childList: true,
        characterData: true,
        subtree: true,
      });
      return true;
    });
    await screen.getByRole("button", "Update").tap();

    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question.waitFor({ timeout: 15_000 });
    await expect(
      question.getByText(
        "Cluster will disconnect now and reconnect by itself when the app reopens.",
        { exact: true },
      ),
    ).toBeVisible();
    await question.getByRole("button", "Disconnect and update").tap();

    await screen
      .getByText(`VPN Tray ${version}`, { exact: true })
      .waitFor({ timeout: 15_000 });
    await expect(screen.getByRole("dialog")).toHaveCount(0);
    // The answers of the two commands bring these steps, so the page always
    // shows them.
    const steps = await browser.evaluate(
      () => (window as unknown as { steps: string[] }).steps,
    );
    expect(steps[0]).toMatch(/^Downloading: \d+ of 15 MB$/);
    expect(steps).toContain("Disconnecting the VPNs…");
    // What the question promised.
    await screen
      .getByRole("button", "Cluster: Connected")
      .waitFor({ timeout: 15_000 });
    await expect(
      screen.getByRole("button", "Escritório: Disconnected"),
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
    const held = await hold(browser);
    const isBack = async () => {
      await expect(screen.getByRole("dialog")).toHaveCount(0);
      await expect(update).toBeFocused();
      expect(await phase(request)).toBeUndefined();
    };
    await app.open("/");

    held.show = inStep({ phase: "downloading" });
    await update.tap();
    await expect(
      step.getByText("Downloading: 6 of 15 MB", { exact: true }),
    ).toBeVisible();
    await expect(running.getByRole("button", "Cancel")).toBeFocused();
    await running.getByRole("button", "Cancel").tap();
    await isBack();

    held.show = inStep({ phase: "checking" });
    await update.tap();
    await expect(step.getByText("Verifying…")).toBeVisible();
    await browser.keyboard.press("Escape");
    await isBack();

    held.show = (real) => real;
    await update.tap();
    await question.waitFor({ timeout: 15_000 });
    await browser.keyboard.press("Escape");
    await isBack();

    // The package is already here: it does not arrive again.
    const phases: string[] = [];
    held.show = (real) => {
      if (real) phases.push(real.phase);
      return real;
    };
    await update.tap();
    await question.waitFor({ timeout: 15_000 });
    expect(phases[0]).toBe("checking");
    expect(phases).not.toContain("downloading");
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
      await expect(paragraphs(browser)).toHaveText([
        /^It was not possible to confirm that the VPNs are off, so nothing was replaced\. Version \d+\.\d+\.\d+ keeps working\.$/,
        "Any VPN that was disconnected reconnects by itself, except one that needs approval on the phone or a password.",
      ]);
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
    await expect(screen.getByRole("dialog")).toBeVisible();

    // No page is left: only the server goes on, and it waits at the question.
    await app.open("about:blank");
    await expect.poll(() => phase(request), { timeout: 15_000 }).toBe("ready");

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
      "The list of VPNs changed. Check it before updating.",
    ]);
  });

  test("the main action waits for a screen that stayed", async ({
    app,
    browser,
    request,
  }) => {
    const { clock, keyboard, mouse } = browser;
    const version = await findVersion(request);
    await setCluster(request, "connected");
    // The server waits at the question; the page sees what each case shows.
    await send(request, { type: "install_update", version });
    await expect.poll(() => phase(request), { timeout: 15_000 }).toBe("ready");
    const held = await hold(browser);
    const main = browser.locator("dialog .actions .primary");
    const isHeld = () =>
      browser.evaluate(
        () =>
          document
            .querySelector("dialog .actions .primary")
            ?.getAttribute("aria-disabled") === "true",
      );
    const cancelAt = () =>
      browser.evaluate(() => {
        const box = document
          .querySelector("dialog .actions button")
          ?.getBoundingClientRect();
        if (!box) throw new Error("no Cancel");
        return [box.x + box.width / 2, box.y + box.height / 2];
      });
    await clock.install();

    for (const { before, after, label } of [
      {
        before: inStep({ phase: "downloading" }),
        after: inStep({ phase: "failed", reason: "download" }),
        label: "Try again",
      },
      {
        before: inStep({ phase: "checking" }),
        after: (real?: Install) => real,
        label: "Disconnect and update",
      },
    ]) {
      held.show = before;
      await app.open("/");
      await expect(progress(browser)).toBeVisible();
      // From here on the page has only the time the test gives it.
      await clock.pauseAt((await browser.evaluate(() => Date.now())) + 5_000);
      const [x, y] = await cancelAt();
      await mouse.move(x, y);

      // The step changes between the press and the release.
      await mouse.down();
      held.show = after;
      await clock.runFor(500);
      await expect(main).toHaveText(label);
      await mouse.up();
      // And right before a whole click on the same place.
      await mouse.down();
      await mouse.up();
      expect(await isHeld()).toBe(true);

      // The keyboard gets there, and waits too.
      await main.focus();
      await keyboard.press("Enter");
      await keyboard.press("Space");
      await clock.runFor(599);
      expect(await isHeld()).toBe(true);
      await keyboard.press("Enter");
      expect(held.sent).toEqual([]);

      await clock.runFor(1);
      expect(await isHeld()).toBe(false);
      await expect(main).toBeFocused();
      if (label === "Try again") await clock.resume();
    }

    await keyboard.press("Space");
    await expect.poll(() => held.sent.length).toBe(1);
    expect(held.sent).toEqual([
      { type: "confirm_update", version, confirmed_ids: ["cluster"] },
    ]);
  });

  test("a press confirms only what it began on, and one that ended elsewhere nothing", async ({
    app,
    browser,
    request,
  }) => {
    const { clock, keyboard, mouse } = browser;
    const version = await findVersion(request);
    await setCluster(request, "connected");
    await send(request, { type: "install_update", version });
    await expect.poll(() => phase(request), { timeout: 15_000 }).toBe("ready");
    const held = await hold(browser);
    const main = browser.locator("dialog .actions .primary");
    const isHeld = () => main.getAttribute("aria-disabled");
    const center = () =>
      browser.evaluate(() => {
        const box = document
          .querySelector("dialog .actions .primary")
          ?.getBoundingClientRect();
        if (!box) throw new Error("no main action");
        return [box.x + box.width / 2, box.y + box.height / 2];
      });
    await clock.install();
    for (const how of ["mouse", "Space"]) {
      held.show = inStep({ phase: "checking" });
      await app.open("/");
      await expect(progress(browser)).toBeVisible();
      await clock.pauseAt((await browser.evaluate(() => Date.now())) + 5_000);
      held.show = (real) => real;
      await clock.runFor(500);
      await expect(main).toHaveText("Disconnect and update");
      expect(await isHeld()).toBe("true");

      // Pressed in the wait, released long after it.
      const [x, y] = await center();
      await mouse.move(x, y);
      await main.focus();
      if (how === "mouse") await mouse.down();
      else await keyboard.down("Space");
      await clock.runFor(5_000);
      expect(await isHeld()).toBe(null);
      if (how === "mouse") await mouse.up();
      else await keyboard.up("Space");
      await clock.runFor(500);
      expect(held.sent).toEqual([]);
      await clock.resume();
    }

    // Released outside the button; then the list changes, and a click comes
    // without a press, as from assistive technology.
    const [x, y] = await center();
    await mouse.move(x, y);
    await mouse.down();
    await mouse.move(x, 2);
    await mouse.up();
    held.show = (real) =>
      real && {
        ...real,
        targets: [{ id: "cluster", name: "Cluster 2", returns: true }],
      };
    await expect(paragraphs(browser).first()).toContainText("Cluster 2");
    await expect.poll(isHeld).toBe(null);
    expect(held.sent).toEqual([]);
    await browser.evaluate(() => {
      document.querySelector<HTMLElement>("dialog .actions .primary")?.click();
      return true;
    });
    await expect.poll(() => held.sent.length).toBe(1);
    expect(held.sent).toEqual([
      { type: "confirm_update", version, confirmed_ids: ["cluster"] },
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

    const held = await hold(browser);
    await app.open("/");
    await screen.getByRole("button", "Update").tap();
    const question = screen.getByRole("dialog", `Update to ${version}?`);
    await question.waitFor({ timeout: 15_000 });
    await keyboard.press("Tab");
    const confirm = question.getByRole("button", "Disconnect and update");
    await expect(confirm).toBeFocused();
    await expect(confirm).toBeEnabled();
    expect(await focus()).toEqual(control);
    // From the confirmation on, the page stays in the step the test names.
    const last = (name: string) => (real?: Install) =>
      real?.phase === "ready"
        ? real
        : { version, phase: name, received: 15_000_000, targets: [] };
    held.show = last("disconnecting");
    await keyboard.press("Enter");
    for (const [text, next] of [
      ["Disconnecting the VPNs…", last("installing")],
      ["Installing. The app will reopen…", (real?: Install) => real],
    ] as const) {
      await expect(progress(browser).getByText(text)).toBeVisible();
      await expect(browser.locator("dialog .actions")).toHaveCount(0);
      expect(await focus()).toEqual({
        tag: "DIALOG",
        visible: true,
        ring: "none",
      });
      // Chromium closes a dialog by itself when Escape is pressed again.
      for (let time = 0; time < 4; time += 1) await keyboard.press("Escape");
      await expect(browser.locator("dialog[open]")).toHaveCount(1);
      await expect(progress(browser).getByText(text)).toBeVisible();
      held.show = next;
    }
    expect(held.sent.map(({ type }) => type)).toEqual([
      "install_update",
      "confirm_update",
    ]);
  });
});
