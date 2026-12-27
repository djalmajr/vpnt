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
    expect(new Set(await sent())).toEqual(new Set(["get_snapshot"]));
    await expect(screen.getByText("Not provided")).toHaveCount(2);
    await expect(screen.getByText("Stored in the keychain")).toHaveCount(0);
  });
});
