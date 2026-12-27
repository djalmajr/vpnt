import { describe, test } from "@e2e-dev/web";
import { expect } from "e2e";

// The new-profile form over the demo server; nothing is saved, so the flow
// leaves the shared fixture as it found it.
describe("demo profile form", () => {
  test("switching the type starts from that type's default port", async ({
    app,
    screen,
  }) => {
    await app.open("/");
    await screen.getByRole("button", "Preferences").tap();
    await screen.getByRole("button", "Add VPN").tap();
    // The type button's name joins the kind and its description.
    await screen.getByRole("button").filter({ hasText: "PKCS#11 token" }).tap();

    const type = screen.getByLabel("Type");
    const port = screen.getByLabel("Port");

    await type.selectOption({ value: "ipsec" });
    await expect(port).toHaveValue("500");

    await type.selectOption({ value: "ssl" });
    await expect(port).toHaveValue("443");
  });
});
