import { readdirSync } from "node:fs";
import { afterEach, describe, test } from "@e2e-dev/web";
import type { APIRequest, Screen } from "e2e";
import { expect } from "e2e";

// The notice of a new version and the Updates group. The demo answers a check
// at once with the next patch version (src/app.rs) and cannot go back to "up to
// date", and the whole run shares one demo server. So this file runs last (the
// runner takes the files in name order) and leaves the notice hidden and the
// mode at "notify". The demo never shows `checking` or `failed`:
// ui/src/updates.test.tsx covers them.

type Update = { mode: string; latest?: string; notice: boolean };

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

describe("demo update", () => {
  // Runs after a failed test too.
  afterEach(async ({ request }) => {
    const { latest } = await send(request, {
      type: "set_update_mode",
      mode: "notify",
    });
    if (latest) await send(request, { type: "snooze_update", version: latest });
    expect(await send(request, { type: "get_snapshot" })).toMatchObject({
      mode: "notify",
      notice: false,
    });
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
    await expect(screen.getByText(/^Up to date, checked /)).toBeVisible();
    await screen.getByRole("button", "Check now").tap();
    await expect(found).toBeVisible();
    await expect(screen.getByRole("button", "View release")).toBeVisible();
    await expect(screen.getByRole("button", "Check now")).toHaveCount(0);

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

    // By keyboard alone: header, then the two actions in order.
    for (const name of ["Preferences", "View release", "Later"]) {
      await keyboard.press("Tab");
      await expect(screen.getByRole("button", name)).toBeFocused();
    }
    await keyboard.press("Enter");
    await expect(notice).toHaveCount(0);
    await expect(screen.getByRole("button", "Preferences")).toBeFocused();

    await keyboard.press("Enter");
    await expect(found).toBeVisible();
    await expect(screen.getByRole("button", "View release")).toBeVisible();
  });
});
