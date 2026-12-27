import { readFileSync } from "node:fs";
import { describe, test } from "@e2e-dev/web";
import { expect } from "e2e";

// The version comes from the package the program was built from, not from the
// answer of the server the screen reads.
const VERSION = /^version = "([^"]+)"$/m.exec(
  readFileSync(new URL("../../../Cargo.toml", import.meta.url), "utf8"),
)?.[1];

describe("demo about", () => {
  test("shows the version from the Options menu and goes back", async ({
    app,
    screen,
  }) => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
    const version = screen.getByText(`VPN Tray ${VERSION}`);
    await app.open("/");
    // The footer shows it on every screen; the second one is About's own.
    await expect(version).toHaveCount(1);
    await screen.getByRole("button", "Options").tap();
    await screen.getByRole("menuitem", "About").tap();

    await expect(screen.getByRole("heading", "About")).toBeVisible();
    await expect(version).toHaveCount(2);
    await expect(screen.getByRole("link", "Project page")).toBeVisible();

    await screen.getByRole("button", "Back").tap();

    // Preferences has a "VPNs" heading too; only the panel has this button.
    await expect(screen.getByRole("button", "Preferences")).toBeVisible();
    await expect(screen.getByRole("heading", "About")).toHaveCount(0);
  });
});
