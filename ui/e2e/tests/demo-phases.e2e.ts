import { afterEach, describe, test } from "@e2e-dev/web";
import type { APIRequest } from "e2e";
import { expect } from "e2e";

// The card phase contract (design/components.md: "Durante conexão e
// reconexão, o interruptor fica indisponível e só Cancelar cancela"; the
// disabled states, Cancelar included, block the switch). VPT-126's
// `e2e explore` claimed the disabled card switch flips the phase — a false
// positive: the switch is guarded twice in ui/src/components/VpnCard.tsx
// (the early return in `toggle()` and the guard in `toggle()`), so a click
// cannot reach the command path while the phase holds. The switch uses
// `aria-disabled`, not the native `disabled` attribute, so the keyboard
// focus stays on it while connecting or disconnecting. Each case here holds
// a phase with the demo's own `set_demo_state` command (src/app.rs
// `Command::SetDemoState`: it replaces the session and drops the scheduled
// changes, so nothing advances the phase on its own) and reads every
// obligation back through the HTTP API the UI itself polls (ui/src/
// useAppState.ts, one poll every 500 ms). No `agent.act` step anywhere: the
// committed replay cache stays byte-identical.

// The demo fixture's SSL profile (src/app.rs `App::demo`): id "office",
// name "Escritório". The card is scoped by the test id VpnCard renders
// (data-testid="vpn-card-<id>"), and every asserted string is a catalog
// entry of ui/src/i18n.ts, as in demo-panel.e2e.ts.
const OFFICE = "office";
const CARD = `vpn-card-${OFFICE}`;

// set_demo_state replaces the session wholesale, so one call holds the
// phase no matter what an earlier test of the run left behind.
async function holdPhase(request: APIRequest, state: string) {
  const response = await request.post("/api/command", {
    json: {
      id: `phase-hold-${state}`,
      command: { type: "set_demo_state", id: OFFICE, state },
    },
  });
  expect(response).toBeOK();
  // The demo answers a refused command with HTTP 200 and an `error` field
  // (src/bridge.rs, src/preview.rs): check the reply, then read the held
  // phase back through the API before any UI step relies on it.
  const reply = (await response.json()) as { error?: string };
  expect(reply.error).toBeUndefined();
  await expect
    .poll(async () => readState(request), { timeout: 2_000 })
    .toBe(state);
}

// A strict read: a failed request, an error reply or a missing profile
// throws, so no caller can mistake a broken read for a state.
async function readState(request: APIRequest): Promise<string> {
  const response = await request.post("/api/command", {
    json: { id: "phase-read", command: { type: "get_snapshot" } },
  });
  if (response.status !== 200) {
    throw new Error(`get_snapshot answered HTTP ${response.status}`);
  }
  const reply = (await response.json()) as {
    error?: string;
    snapshot?: { vpns?: { profile: { id: string }; state?: string }[] };
  };
  if (reply.error !== undefined)
    throw new Error(`get_snapshot refused: ${reply.error}`);
  const state = reply.snapshot?.vpns?.find(
    (vpn) => vpn.profile.id === OFFICE,
  )?.state;
  if (state === undefined) throw new Error(`no ${OFFICE} profile in snapshot`);
  return state;
}

describe("demo phases", () => {
  // The run shares one demo server (workers: 1): leave the fixture idle so
  // the file that follows never inherits a held phase.
  afterEach(async ({ request }) => {
    await holdPhase(request, "off");
  });

  test("connecting disables the switch and Cancel ends it at off", async ({
    app,
    screen,
    request,
    browser,
  }) => {
    await app.open("/");
    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: hold the connecting phase; nothing is scheduled to advance
    // it, so the card stays in it until Cancel acts.
    await holdPhase(request, "connecting");
    const card = screen.getByTestId(CARD);
    const cardSwitch = card.getByRole("button", "Escritório: Connecting…");

    // The contract: during connecting the switch is unavailable through
    // `aria-disabled` (not the native `disabled` attribute, which would
    // drop the keyboard focus), and Cancel is the way out.
    await expect(cardSwitch).toBeVisible();
    const switchState = await browser.evaluate((cardId: string) => {
      const button = document
        .querySelector(`[data-testid="${cardId}"]`)
        ?.querySelector<HTMLButtonElement>("button.switch");
      return {
        disabled: button?.disabled ?? false,
        ariaDisabled: button?.getAttribute("aria-disabled") ?? null,
      };
    }, CARD);
    expect(switchState).toEqual({ disabled: false, ariaDisabled: "true" });
    const cancel = card.getByRole("button", "Cancel");
    await expect(cancel).toBeVisible();

    // Act: Cancel through the real button — the UI's own command path, not
    // a direct API call.
    await cancel.tap();

    // The demo answers the disconnect at once and the scheduled stop lands
    // on the next tick (src/app.rs `stop`: Disconnecting, then Stopped):
    // the phase ends at off, read back through the API and through the
    // card's own switch, enabled again for the idle profile.
    await expect
      .poll(async () => readState(request), { timeout: 15_000 })
      .toBe("off");
    await expect(
      card.getByRole("button", "Escritório: Disconnected"),
    ).toBeEnabled();
  });

  test("disconnecting disables the switch and offers no Cancel", async ({
    app,
    screen,
    request,
    browser,
  }) => {
    await app.open("/");
    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: hold the disconnecting phase.
    await holdPhase(request, "disconnecting");
    const card = screen.getByTestId(CARD);

    // The switch is unavailable through `aria-disabled` (focusable), and
    // Cancel belongs to connecting, awaiting_approval and reconnecting only
    // (VpnCard `cancelable`): disconnecting has no way back but waiting
    // for the snapshot.
    await expect(
      card.getByRole("button", "Escritório: Disconnecting…"),
    ).toBeVisible();
    const switchState = await browser.evaluate((cardId: string) => {
      const button = document
        .querySelector(`[data-testid="${cardId}"]`)
        ?.querySelector<HTMLButtonElement>("button.switch");
      return {
        disabled: button?.disabled ?? false,
        ariaDisabled: button?.getAttribute("aria-disabled") ?? null,
      };
    }, CARD);
    expect(switchState).toEqual({ disabled: false, ariaDisabled: "true" });
    await expect(card.getByRole("button", "Cancel")).toHaveCount(0);
    // The status line shows the held phase (no Notice for this state).
    await expect(card.getByText("Disconnecting…")).toBeVisible();
  });

  test("a click on the disabled switch does not change the snapshot", async ({
    app,
    screen,
    request,
    browser,
  }) => {
    await app.open("/");
    await expect(screen.getByText("Demonstration")).toBeVisible();

    // Arrange: hold the connecting phase — the phase VPT-126's exploration
    // claimed a click on the disabled switch would flip.
    await holdPhase(request, "connecting");
    const cardSwitch = screen
      .getByTestId(CARD)
      .getByRole("button", "Escritório: Connecting…");
    await expect(cardSwitch).toBeVisible();

    // Act: a dispatched click on the switch itself, scoped to the office
    // card. The button is `aria-disabled`, not natively disabled, so the
    // click really reaches `toggle()`; the guard there is what must refuse
    // it (the tool API has no Playwright `force` flag).
    const clicked = await browser.evaluate((cardId: string) => {
      const card = document.querySelector(`[data-testid="${cardId}"]`);
      const button = card?.querySelector<HTMLButtonElement>("button.switch");
      if (!button) return { found: false, disabled: false, ariaDisabled: null };
      button.click();
      return {
        found: true,
        disabled: button.disabled,
        ariaDisabled: button.getAttribute("aria-disabled"),
      };
    }, CARD);
    expect(clicked.found).toBe(true);
    expect(clicked.disabled).toBe(false);
    expect(clicked.ariaDisabled).toBe("true");

    // The obligation is an absence: the snapshot read back through the API
    // must stay `connecting`. A click that got through would have answered
    // Disconnecting synchronously (src/app.rs `stop`). Sample the API over a
    // window covering several of the UI's 500 ms polls; every sample must
    // read `connecting`, and a failed read throws (readState) instead of
    // passing as "unchanged". The 100 ms pause paces the samples of this
    // observation window; it is not a wait for a state.
    const windowEnds = Date.now() + 2_500;
    let samples = 0;
    while (Date.now() < windowEnds) {
      expect(await readState(request)).toBe("connecting");
      samples += 1;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    expect(samples).toBeGreaterThan(5);
  });
});
