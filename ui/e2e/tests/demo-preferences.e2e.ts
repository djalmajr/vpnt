import { describe, test } from "@e2e-dev/web";
import { expect } from "e2e";

// Language and theme are local preferences (ui/src/settings.ts): the change
// never reaches the demo server, and every asserted string is a catalog
// entry of ui/src/i18n.ts. The theme class lands on <html> (useAppState.ts).
describe("demo preferences", () => {
  test("switches the interface language to Portuguese (Brazil)", async ({
    app,
    screen,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Preferences").tap();
    await screen.getByLabel("Language").selectOption({ value: "pt-BR" });

    await expect(screen.getByText("Demonstração")).toBeVisible();
    await expect(screen.getByRole("button", "Voltar")).toBeVisible();
  });

  test("switches the interface language back to English", async ({
    app,
    screen,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Preferences").tap();
    await screen.getByLabel("Language").selectOption({ value: "pt-BR" });
    await screen.getByText("Demonstração").waitFor();

    // The select's own accessible name is translated too: "Idioma" in pt-BR.
    await screen.getByLabel("Idioma").selectOption({ value: "en-US" });

    await expect(screen.getByText("Demonstration")).toBeVisible();
    await expect(screen.getByRole("button", "Back")).toBeVisible();
  });

  test("applies the dark theme", async ({ app, screen, browser }) => {
    await app.open("/");
    await screen.getByRole("button", "Preferences").tap();
    await screen.getByLabel("Theme").selectOption({ value: "dark" });

    await expect
      .poll(() =>
        browser.evaluate(() =>
          document.documentElement.classList.contains("dark"),
        ),
      )
      .toBe(true);
  });

  test("removes the dark theme when light is chosen", async ({
    app,
    screen,
    browser,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Preferences").tap();
    await screen.getByLabel("Theme").selectOption({ value: "dark" });
    const isDark = () =>
      browser.evaluate(() =>
        document.documentElement.classList.contains("dark"),
      );
    await expect.poll(isDark).toBe(true);

    await screen.getByLabel("Theme").selectOption({ value: "light" });

    await expect.poll(isDark).toBe(false);
  });
});
