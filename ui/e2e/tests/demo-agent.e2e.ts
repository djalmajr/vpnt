import { describe, test } from "@e2e-dev/web";
import { expect } from "e2e";

// Stable `agent.act` steps over the demo server, replayed by the committed
// cache with zero model calls wherever a model is configured (the OpenCode
// profile e2e.config.ts reads); the first run records them live. CI has no
// model secret, and e2e 0.26.1 refuses a run whose `agent` fixture has no
// model even when every step would replay (CONFIG error MODEL_UNAVAILABLE at
// config load — reference/agent.mdx "The built-in agent needs a configured
// model"), so the CI step sets E2E_REPLAY_ONLY=1 and e2e.config.ts defines
// the replay-only stub there; the CI step passes --strict-cache, so a stale
// recording fails with REPLAY_STALE instead of calling a model (cache.mdx).
// Every test ends on a locator
// assertion, the verification that confirms a recording (cache.mdx "When a
// recording is written"). The steps are deterministic demo flows: fixed
// profile names, no value that changes between runs, and no secret or typed
// one-time code.
describe("demo agent", { tags: ["agent"] }, () => {
  test("creates a demo profile from the preferences screen", async ({
    app,
    agent,
    screen,
  }) => {
    await app.open("/");

    await agent.act(
      'open the Preferences screen, add a new VPN profile named "E2E Lab" with gateway "vpn.example.com" and probe host "10.20.0.15", keeping every other field at its default, and save it',
    );

    // Saving returns to the Preferences screen, whose "VPNs" section lists
    // the profiles (ui/src/screens/Preferences.tsx); the row is a button
    // whose text joins the name and the kind label, so filter by substring
    // the way demo-panel.e2e.ts filters the cards.
    await expect(
      screen.getByRole("button").filter({ hasText: "E2E Lab" }),
    ).toBeVisible();
  });

  test("removes a demo profile through its details screen", async ({
    app,
    agent,
    screen,
    request,
  }) => {
    // Arrange deterministically: the profile exists before the agent step,
    // created through the same command API the UI uses (src/bridge.rs
    // save_profile; a new non-OVPN profile starts missing its secret).
    const created = await request.post("/api/command", {
      json: {
        id: "setup-e2e-remove",
        command: {
          type: "save_profile",
          profile: {
            id: "e2e-remove",
            name: "E2E Remove",
            kind: "ipsec",
            gateway: "vpn.example.com",
            username: "",
            networks: [],
            port: 500,
            certificate: "",
            probeHost: "10.20.0.15",
            probePort: 8443,
            probeMethod: "ping_tcp",
          },
        },
      },
    });
    expect(created).toBeOK();

    await app.open("/");

    await agent.act(
      'open the details of the profile named "E2E Remove" and remove it, confirming the removal dialog',
    );

    // The removal is confirmed through the API snapshot, not only the panel:
    // opening the details screen and the Remove VPN dialog without confirming
    // leaves the profile present, so the locator count alone can pass a
    // failed removal (the review's dialog probe). The API is the source of
    // truth for the removal, and the demo fixture's profiles must survive.
    const verified = await request.post("/api/command", {
      json: { id: "verify-remove", command: { type: "get_snapshot" } },
    });
    expect(verified).toBeOK();
    const reply = (await verified.json()) as {
      snapshot?: { vpns?: { profile: { id: string } }[] };
    };
    const ids = reply.snapshot?.vpns?.map((vpn) => vpn.profile.id) ?? [];
    expect(ids).not.toContain("e2e-remove");
    expect(ids).toContain("cluster");
    expect(ids).toContain("office");

    // The details screen removes through its "Remove VPN" button and the
    // confirmation dialog (ui/src/App.tsx), then returns to the panel.
    await expect(
      screen.getByRole("article").filter({ hasText: "E2E Remove" }),
    ).toHaveCount(0);
  });

  test("opens the log from the options menu", async ({
    app,
    agent,
    screen,
  }) => {
    await app.open("/");

    await agent.act("open the log screen from the Options menu at the bottom");

    // The footer menu's "View log" opens the log of the first profile
    // (ui/src/components/Footer.tsx); the idle demo profile has no entry
    // yet (ui/src/screens/Log.tsx).
    await expect(screen.getByRole("heading", { name: "Log" })).toBeVisible();
    await expect(screen.getByText("No log yet")).toBeVisible();
  });
});
