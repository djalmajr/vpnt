import { describe, test } from "@e2e-dev/web";
import { expect } from "e2e";

// Demo profile names come from the demo server fixture (src/app.rs), not the
// catalogs: "Cluster" (IPsec) and "Escritório" (SSL). The flows act on the
// second card shown; every assertion reads catalog strings from ui/src/i18n.ts.
describe("demo panel", () => {
  test("lists the demo profiles", async ({ app, screen }) => {
    await app.open("/");

    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: the run shares one demo server, so reset both profiles to idle
    // before reading the list (another test may have left one connected).
    await screen.getByText("Demonstration state").tap();
    for (const name of ["Cluster", "Escritório"]) {
      await screen
        .getByLabel(`${name}: Demonstration state`)
        .selectOption({ value: "off" });
    }

    const cluster = screen.getByRole("article").filter({ hasText: "Cluster" });
    const office = screen
      .getByRole("article")
      .filter({ hasText: "Escritório" });
    await expect(cluster.getByText("Disconnected")).toBeVisible();
    await expect(office.getByText("Disconnected")).toBeVisible();
  });

  test("connects a demo profile and shows the connected state", async ({
    app,
    screen,
  }) => {
    await app.open("/");
    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: the demo state control resets this profile, so the flow starts
    // idle even when another test of the run left it connected.
    await screen.getByText("Demonstration state").tap();
    await screen
      .getByLabel("Escritório: Demonstration state")
      .selectOption({ value: "off" });
    const disconnect = screen.getByRole("button", "Escritório: Disconnected");
    await disconnect.waitFor();

    // Act: the card switch connects the profile.
    await disconnect.tap();

    await expect(
      screen
        .getByRole("article")
        .filter({ hasText: "Escritório" })
        .getByText("Connected"),
    ).toBeVisible();
    await expect(
      screen.getByRole("button", "Escritório: Connected"),
    ).toBeVisible();
  });

  test("disconnects a demo profile and shows it idle", async ({
    app,
    screen,
  }) => {
    await app.open("/");
    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: reset to idle, then connect through the card switch.
    await screen.getByText("Demonstration state").tap();
    await screen
      .getByLabel("Escritório: Demonstration state")
      .selectOption({ value: "off" });
    const disconnect = screen.getByRole("button", "Escritório: Disconnected");
    await disconnect.tap();
    await screen.getByRole("button", "Escritório: Connected").waitFor();

    // Act: the same switch disconnects the profile.
    await screen.getByRole("button", "Escritório: Connected").tap();

    await expect(disconnect).toBeVisible();
    await expect(
      screen
        .getByRole("article")
        .filter({ hasText: "Escritório" })
        .getByText("Disconnected"),
    ).toBeVisible();
  });
});
