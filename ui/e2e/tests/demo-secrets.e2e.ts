import type { Browser } from "@e2e-dev/web";
import { afterEach, beforeEach, describe, test } from "@e2e-dev/web";
import type { APIRequest, Screen } from "e2e";
import { expect } from "e2e";

// The password dialog over the demo server, which takes `save_secrets` and
// keeps only the fact that both values are stored (src/app.rs `SaveSecrets`).
// The two profiles of the demo start with their secrets stored, so each test
// has its own IPsec VPN, "Matriz", created before and removed after. Every
// asserted string is a catalog entry of ui/src/i18n.ts. No `agent` step.
const MATRIZ = "e2e-secrets-matriz";
const CARD = `vpn-card-${MATRIZ}`;

// Example values, and never in an assertion message: the checks below compare
// a boolean, so a failure does not print them.
const PASSWORD = "e2e example password";
const KEY = "e2e example key";

type Reply = {
  error?: string;
  snapshot?: { vpns: { profile: { id: string } }[] };
};

async function send(request: APIRequest, command: Record<string, unknown>) {
  const response = await request.post("/api/command", {
    json: { id: "secrets-e2e", command },
  });
  expect(response).toBeOK();
  // A refused command is HTTP 200 with an `error` field (src/preview.rs).
  const reply = (await response.json()) as Reply;
  expect(reply.error).toBeUndefined();
  return reply;
}

async function fillAndStore(screen: Screen, submit: string) {
  const dialog = screen.getByRole("dialog", "Secrets for Matriz");
  await expect(dialog).toBeVisible();
  await expect(
    dialog.getByText("Stored in the system keychain, never in a profile file."),
  ).toBeVisible();
  const store = dialog.getByRole("button", submit);
  await expect(store).toBeDisabled();
  await dialog.getByLabel("Gateway key (PSK)").fill(KEY);
  await dialog.getByLabel("User password").fill(PASSWORD);
  await store.tap();
  await expect(dialog).toHaveCount(0);
}

/** Whether the page shows one of the two values, in its text or in a field. */
const shown = (browser: Browser) =>
  browser.evaluate(
    (values: string[]) => {
      const fields = [...document.querySelectorAll("input")].map(
        (input) => input.value,
      );
      const page = [document.documentElement.outerHTML, ...fields].join("\n");
      return values.some((value) => page.includes(value));
    },
    [PASSWORD, KEY],
  );

describe("demo secrets", () => {
  beforeEach(async ({ request }) => {
    await send(request, {
      type: "save_profile",
      profile: {
        id: MATRIZ,
        name: "Matriz",
        kind: "ipsec",
        gateway: "vpn.example.com",
        username: "",
        networks: [],
        port: 500,
        certificate: "",
        probeHost: "192.0.2.5",
        probePort: 8443,
        probeMethod: "ping_tcp",
      },
    });
  });

  // The server is shared by the run: the VPN, its state and its log go away.
  afterEach(async ({ request }) => {
    await send(request, { type: "set_demo_state", id: MATRIZ, state: "off" });
    const { snapshot } = await send(request, {
      type: "remove_profile",
      id: MATRIZ,
    });
    expect(snapshot?.vpns.map((vpn) => vpn.profile.id)).not.toContain(MATRIZ);
  });

  test("stores the key and the password of an IPsec VPN from its profile", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Details for Matriz").tap();
    await expect(screen.getByText("Not provided")).toHaveCount(2);
    await expect(screen.getByText("Stored in the keychain")).toHaveCount(0);

    await screen.getByRole("button", "Provide").tap();
    await fillAndStore(screen, "Store");

    await expect(screen.getByText("Stored in the keychain")).toHaveCount(2);
    await expect(screen.getByText("Not provided")).toHaveCount(0);
    await expect(screen.getByRole("button", "Change")).toBeVisible();
    expect(await shown(browser)).toBe(false);

    // Stored from the profile, so nothing connected; and the reply of the
    // app carries neither value.
    await screen.getByRole("button", "Back").tap();
    await expect(
      screen.getByRole("button", "Matriz: Disconnected"),
    ).toBeVisible();
    const reply = JSON.stringify(await send(request, { type: "get_snapshot" }));
    expect([PASSWORD, KEY].some((value) => reply.includes(value))).toBe(false);
  });

  test("changes a refused password and connects", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    await send(request, {
      type: "set_demo_state",
      id: MATRIZ,
      state: "credentials_rejected",
    });
    await app.open("/");
    const card = screen.getByTestId(CARD);
    await expect(
      card.getByText("The server rejected your username or password."),
    ).toBeVisible();

    await card.getByRole("button", "Change password").tap();
    await fillAndStore(screen, "Store and connect");

    await expect(card.getByRole("button", "Matriz: Connected")).toBeVisible({
      timeout: 15_000,
    });
    expect(await shown(browser)).toBe(false);

    // The log has the lines of this connection, and neither value.
    await screen.getByRole("button", "Options").tap();
    await screen.getByRole("menuitem", "View log").tap();
    await screen.getByRole("tab", "Matriz").tap();
    await expect(
      screen.getByRole("tab", "Matriz", { selected: true }),
    ).toBeVisible();
    await expect(screen.getByText("Last 60 lines")).toBeVisible();
    expect(await shown(browser)).toBe(false);
  });

  test("Escape leaves the dialog without storing", async ({
    app,
    screen,
    browser,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Details for Matriz").tap();
    await screen.getByRole("button", "Provide").tap();
    const dialog = screen.getByRole("dialog", "Secrets for Matriz");
    await dialog.getByLabel("Gateway key (PSK)").fill(KEY);
    await dialog.getByLabel("User password").fill(PASSWORD);
    // Record what the page sends from here on: a store that is still on its
    // way would not be on the screen yet.
    await browser.evaluate(() => {
      const page = window as unknown as { sent: string[] };
      const original = window.fetch;
      page.sent = [];
      window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
        page.sent.push(JSON.parse(String(init?.body)).command.type);
        return original(input, init);
      }) as typeof fetch;
      return true;
    });

    await browser.keyboard.press("Escape");

    await expect(dialog).toHaveCount(0);
    // The page reads the state twice a second, so the record is alive.
    const sent = () =>
      browser.evaluate(() => (window as unknown as { sent: string[] }).sent);
    await expect.poll(sent).toContain("get_snapshot");
    // Closing the form also says that nobody is typing any more; that is the
    // only other thing the page may send.
    await expect.poll(sent).toContain("set_draft");
    expect([...new Set(await sent())].sort()).toEqual([
      "get_snapshot",
      "set_draft",
    ]);
    await expect(screen.getByText("Not provided")).toHaveCount(2);
    await expect(screen.getByText("Stored in the keychain")).toHaveCount(0);
  });

  for (const from of ["card", "profile"] as const) {
    test(`a refusal is read in the dialog opened from the ${from}`, async ({
      app,
      screen,
      browser,
      request,
    }) => {
      await send(request, {
        type: "set_demo_state",
        id: MATRIZ,
        state: "missing_secret",
      });
      await app.open("/");
      if (from === "card")
        await screen.getByRole("button", "Matriz: Password required").tap();
      else {
        await screen.getByRole("button", "Details for Matriz").tap();
        await screen.getByRole("button", "Provide").tap();
      }
      const dialog = screen.getByRole("dialog", "Secrets for Matriz");
      const store = dialog.getByRole(
        "button",
        from === "card" ? "Store and connect" : "Store",
      );
      const password = dialog.getByLabel("User password");
      await dialog.getByLabel("Gateway key (PSK)").fill(KEY);
      // The field takes 4096 letters; the server takes 4096 bytes.
      await password.fill("é".repeat(4096));
      await store.tap();

      await expect(dialog.getByRole("alert")).toHaveText(
        "This value is too long or has a character that is not accepted. Check that it was copied whole.",
      );
      await expect(screen.getByRole("alert")).toHaveCount(1);
      // What a person sees at the place of the message is the message.
      expect(
        await browser.evaluate(() => {
          const alert = document.querySelector('dialog [role="alert"]');
          if (!alert) return false;
          const { x, y, width, height } = alert.getBoundingClientRect();
          return (
            document.elementFromPoint(x + width / 2, y + height / 2) === alert
          );
        }),
      ).toBe(true);
      // Both fields keep what was typed: an empty one would disable this.
      await expect(store).toBeEnabled();

      await password.fill(PASSWORD);
      await expect(dialog.getByRole("alert")).toHaveCount(0);
      await store.tap();
      await expect(dialog).toHaveCount(0);
      await expect(screen.getByRole("alert")).toHaveCount(0);
    });
  }

  test("a cancel while it saves connects nothing and leaves the next dialog alone", async ({
    app,
    screen,
    browser,
    request,
  }) => {
    for (const id of [MATRIZ, "office"])
      await send(request, {
        type: "set_demo_state",
        id,
        state: "missing_secret",
      });
    const sent: string[] = [];
    const saved = Promise.withResolvers<void>();
    const late = Promise.withResolvers<void>();
    await browser.route("**/api/command", async (route) => {
      const { command } = JSON.parse(route.request.postData ?? "{}");
      sent.push(command.type);
      const response = await route.fetch();
      if (command.type === "save_secrets") {
        saved.resolve();
        await late.promise;
      }
      await route.fulfill({
        status: response.status,
        contentType: "application/json",
        body: await response.text(),
      });
    });
    try {
      await app.open("/");
      await screen.getByRole("button", "Matriz: Password required").tap();
      const matriz = screen.getByRole("dialog", "Secrets for Matriz");
      await matriz.getByLabel("Gateway key (PSK)").fill(KEY);
      await matriz.getByLabel("User password").fill(PASSWORD);
      await matriz.getByRole("button", "Store and connect").tap();
      await saved.promise;
      await matriz.getByRole("button", "Cancel").tap();
      await expect(matriz).toHaveCount(0);
      await screen.getByRole("button", "Escritório: Password required").tap();
      const office = screen.getByRole("dialog", "Secrets for Escritório");
      await office.getByLabel("User password").fill(PASSWORD);

      sent.length = 0;
      late.resolve();
      // The page reads the state again only after the late answer.
      await expect.poll(() => sent.length).toBeGreaterThan(1);
      expect(new Set(sent)).toEqual(new Set(["get_snapshot"]));
      await expect(office).toBeVisible();
      // Enabled only while the password is there.
      await expect(
        office.getByRole("button", "Store and connect"),
      ).toBeEnabled();
      await office.getByRole("button", "Cancel").tap();
      // Stored, and off.
      await expect(
        screen.getByRole("button", "Matriz: Disconnected"),
      ).toBeVisible();
    } finally {
      late.resolve();
      await send(request, {
        type: "set_demo_state",
        id: "office",
        state: "off",
      });
    }
  });
});
