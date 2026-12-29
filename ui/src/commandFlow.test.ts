import { expect, test } from "bun:test";
import {
  commandFlow,
  type ErrorIdentity,
  sameErrorIdentity,
} from "./commandFlow";
import type { Command, Snapshot } from "./model";

function scenario() {
  const pending: {
    command: Command;
    resolve(snapshot: Snapshot): void;
    reject(error: Error): void;
  }[] = [];
  let current: Snapshot | undefined;
  // The page error stack, as `useAppState` keeps it: a report without a code
  // retires only the errors of that command for that VPN, and a failure
  // stacks on top of the errors already there.
  const stack: { code: string; identity?: ErrorIdentity }[] = [];
  const flow = commandFlow(
    (command) =>
      new Promise((resolve, reject) => {
        pending.push({ command, resolve, reject });
      }),
    (snapshot) => {
      current = snapshot;
    },
    (code, identity) => {
      if (!code) {
        if (identity)
          for (let i = stack.length - 1; i >= 0; i -= 1)
            if (sameErrorIdentity(stack[i].identity, identity))
              stack.splice(i, 1);
        return;
      }
      stack.push({ code, identity });
    },
  );
  const snapshot = (version: string): Snapshot => ({
    version,
    componentVersion: "1.0.0",
    demo: true,
    helper: "installed",
    preferences: {
      interval: 10,
      notify: true,
      reconnect: false,
      startup: false,
    },
    vpns: [],
  });
  return {
    flow,
    pending,
    snapshot,
    current: () => current,
    error: () => stack.at(-1)?.code,
    errors: () => stack.map((entry) => entry.code),
    dismiss: () => stack.pop(),
  };
}

test("a poll started before cancellation cannot restore the old snapshot or error", async () => {
  for (const reject of [false, true]) {
    const s = scenario();
    const old = s.flow.poll(() => true);
    const action = s.flow.run({ type: "toggle", id: "one" });
    s.pending[1].resolve(s.snapshot("cancelled"));
    expect(await action).toBe(true);
    if (reject) s.pending[0].reject(new Error("offline"));
    else s.pending[0].resolve(s.snapshot("old-connected"));
    await old;
    expect(s.current()?.version).toBe("cancelled");
    expect(s.error()).toBeUndefined();
  }
});

test("an earlier action cannot overwrite a newer action or authorize its navigation", async () => {
  for (const reject of [false, true]) {
    const s = scenario();
    const first = s.flow.run({ type: "toggle", id: "one" });
    const later = s.flow.run({ type: "disconnect_all" });
    s.pending[1].resolve(s.snapshot("off"));
    expect(await later).toBe(true);
    if (reject) s.pending[0].reject(new Error("invalid_name"));
    else s.pending[0].resolve(s.snapshot("previous"));
    expect(await first).toBe(false);
    expect(s.current()?.version).toBe("off");
    // The second command did not retire the first one's error: a failure
    // that lands after a newer command still reports. A success reports
    // nothing.
    expect(s.error()).toBe(reject ? "invalid_name" : undefined);
  }
});

test("polling pauses for all pending actions and resumes after both success and failure", async () => {
  const s = scenario();
  const first = s.flow.run({ type: "toggle", id: "one" });
  const second = s.flow.run({ type: "toggle", id: "two" });
  const blocked = s.flow.poll(() => true);
  expect(s.pending).toHaveLength(2);
  await blocked;
  s.pending[1].reject(new Error("backend_unavailable"));
  expect(await second).toBe(false);
  expect(s.error()).toBe("backend_unavailable");
  const stillBlocked = s.flow.poll(() => true);
  expect(s.pending).toHaveLength(2);
  await stillBlocked;
  s.pending[0].resolve(s.snapshot("earlier"));
  expect(await first).toBe(false);
  const poll = s.flow.poll(() => true);
  expect(s.pending[2].command.type).toBe("get_snapshot");
  s.pending[2].resolve(s.snapshot("authoritative"));
  await poll;
  expect(s.current()?.version).toBe("authoritative");
});

test("disposed polling cannot affect the active page", async () => {
  for (const reject of [false, true]) {
    const s = scenario();
    let live = true;
    const poll = s.flow.poll(() => live);
    live = false;
    if (reject) s.pending[0].reject(new Error("offline"));
    else s.pending[0].resolve(s.snapshot("disposed"));
    await poll;
    expect(s.current()).toBeUndefined();
    expect(s.error()).toBeUndefined();
  }
});

test("VPT-127: a poll started earlier cannot overwrite a newer poll's snapshot", async () => {
  // The preferences-refresh poll (useAppState.ts `refresh` -> flow.poll) and
  // the 500 ms effect-loop poll are independent callers and overlap: the
  // refresh started first, but the effect poll's reply can commit a newer
  // snapshot before the stale refresh reply lands. The stale reply is
  // dropped — it commits nothing and raises no banner.
  for (const reject of [false, true]) {
    const s = scenario();
    const refresh = s.flow.poll(() => true);
    const effect = s.flow.poll(() => true);
    s.pending[1].resolve(s.snapshot("effect-new"));
    expect(await effect).toBe(true);
    if (reject) s.pending[0].reject(new Error("offline"));
    else s.pending[0].resolve(s.snapshot("refresh-old"));
    expect(await refresh).toBe(false);
    expect(s.current()?.version).toBe("effect-new");
    expect(s.error()).toBeUndefined();
  }
});

test("a rejected stale reply still reports, on top of the newer action's error", async () => {
  const s = scenario();
  const stale = s.flow.dispatch({
    type: "set_preferences",
    preferences: {
      interval: 30,
      notify: false,
      reconnect: true,
      startup: false,
    },
  });
  const newer = s.flow.dispatch({ type: "toggle", id: "one" });
  s.pending[1].reject(new Error("invalid_name"));
  expect(await newer).toEqual({
    ok: false,
    code: "invalid_name",
    superseded: false,
  });
  expect(s.error()).toBe("invalid_name");
  // The old preference command rejects late with a writable failure code:
  // it is a different error, so it stacks and the newer one stays beneath.
  s.pending[0].reject(new Error("backend_unavailable"));
  expect(await stale).toEqual({
    ok: false,
    code: "backend_unavailable",
    superseded: true,
  });
  expect(s.errors()).toEqual(["invalid_name", "backend_unavailable"]);
  s.dismiss();
  expect(s.error()).toBe("invalid_name");
});

test("the install progress read cannot restore enrolling after confirmation", async () => {
  const s = scenario();
  const install = s.flow.run({ type: "install_helper" });
  const progress = s.flow.pollComponent(() => true);
  expect(s.pending[1].command).toEqual({ type: "get_snapshot" });
  s.pending[1].resolve({ ...s.snapshot("pending"), enrollment: "pending" });
  await progress;
  expect(s.current()?.enrollment).toBe("pending");

  const stale = s.flow.pollComponent(() => true);
  s.pending[0].resolve(s.snapshot("confirmed"));
  expect(await install).toBe(true);
  s.pending[2].resolve({ ...s.snapshot("stale"), enrollment: "pending" });
  await stale;
  expect(s.current()?.version).toBe("confirmed");
  expect(s.current()?.enrollment).toBeUndefined();
});

test("component results survive unrelated preference commands", async () => {
  for (const type of [
    "enroll_helper",
    "install_helper",
    "remove_helper",
  ] as const) {
    for (const refused of [false, true]) {
      const s = scenario();
      const operation = s.flow.dispatch({ type });
      const preference = s.flow.dispatch({
        type: "set_preferences",
        preferences: { ...s.snapshot("before").preferences, interval: 30 },
      });
      s.pending[1].reject(new Error("component_busy"));
      await preference;

      const complete = s.snapshot("complete");
      if (refused) s.pending[0].reject(new Error("enroll_unconfirmed"));
      else s.pending[0].resolve(complete);
      expect(await operation).toEqual(
        refused
          ? { ok: false, code: "enroll_unconfirmed", superseded: false }
          : { ok: true, snapshot: complete },
      );
      expect(s.current()).toEqual(refused ? undefined : complete);
      expect(s.error()).toBe(refused ? "enroll_unconfirmed" : undefined);
    }
  }
});

test("a read that works during a component operation retires the error of a read", async () => {
  const s = scenario();
  const failed = s.flow.poll(() => true);
  s.pending[0].reject(new Error("gone"));
  await failed;
  expect(s.error()).toBe("backend_unavailable");
  const operation = s.flow.run({ type: "install_helper" });
  const progress = s.flow.pollComponent(() => true);
  s.pending[2].resolve(s.snapshot("progress"));
  await progress;
  expect(s.error()).toBeUndefined();
  s.pending[1].resolve(s.snapshot("done"));
  expect(await operation).toBe(true);
});

test("component progress survives another action and keeps its final result", async () => {
  const s = scenario();
  const ordinaryPoll = s.flow.poll(() => true);
  const enrollment = s.flow.run({ type: "enroll_helper" });
  const preference = s.flow.dispatch({
    type: "set_preferences",
    preferences: { ...s.snapshot("before").preferences, interval: 30 },
  });
  const progress = s.flow.pollComponent(() => true);
  expect(s.pending[3]?.command).toEqual({ type: "get_snapshot" });
  const manualRefresh = s.flow.run({ type: "get_snapshot" });
  s.pending[4].resolve({
    ...s.snapshot("newer progress"),
    enrollment: "pending",
  });
  expect(await manualRefresh).toBe(true);
  s.pending[3].resolve({
    ...s.snapshot("older progress"),
    enrollment: "required",
  });
  await progress;
  expect(s.current()?.enrollment).toBe("pending");
  s.pending[1].resolve(s.snapshot("confirmed"));
  expect(await enrollment).toBe(true);
  s.pending[2].reject(new Error("component_busy"));
  expect((await preference).ok).toBe(false);
  s.pending[0].resolve(s.snapshot("old poll"));
  expect(await ordinaryPoll).toBe(false);
  expect(s.current()?.version).toBe("confirmed");
  expect(s.error()).toBeUndefined();
});

test("VPT-183 case 1: the first error survives a second command in either answer order", async () => {
  // Second answers first and succeeds; the first fails late.
  {
    const s = scenario();
    const first = s.flow.run({ type: "toggle", id: "one" });
    const second = s.flow.run({ type: "disconnect_all" });
    s.pending[1].resolve(s.snapshot("off"));
    expect(await second).toBe(true);
    expect(s.error()).toBeUndefined();
    s.pending[0].reject(new Error("invalid_name"));
    expect(await first).toBe(false);
    expect(s.error()).toBe("invalid_name");
    expect(s.current()?.version).toBe("off");
  }
  // First answers first and fails; the second succeeds after.
  {
    const s = scenario();
    const first = s.flow.run({ type: "toggle", id: "one" });
    const second = s.flow.run({ type: "disconnect_all" });
    s.pending[0].reject(new Error("invalid_name"));
    expect(await first).toBe(false);
    expect(s.error()).toBe("invalid_name");
    s.pending[1].resolve(s.snapshot("off"));
    expect(await second).toBe(true);
    // A different command succeeding does not retire the error.
    expect(s.error()).toBe("invalid_name");
    expect(s.current()?.version).toBe("off");
  }
});

test("VPT-183 case 1: when both fail, both errors stack in arrival order", async () => {
  const s = scenario();
  const first = s.flow.run({ type: "toggle", id: "one" });
  const second = s.flow.run({ type: "toggle", id: "two" });
  s.pending[1].reject(new Error("invalid_name"));
  expect(await second).toBe(false);
  expect(s.errors()).toEqual(["invalid_name"]);
  s.pending[0].reject(new Error("profile_busy"));
  expect(await first).toBe(false);
  expect(s.errors()).toEqual(["invalid_name", "profile_busy"]);
  s.dismiss();
  expect(s.error()).toBe("invalid_name");
});

test("VPT-183 AC4: an error stays for another VPN and leaves on the same retry", async () => {
  const s = scenario();
  const failed = s.flow.run({ type: "connect", id: "one" });
  s.pending[0].reject(new Error("profile_busy"));
  expect(await failed).toBe(false);
  expect(s.error()).toBe("profile_busy");
  // Another VPN, same command type: the error stays.
  const otherVpn = s.flow.run({ type: "connect", id: "two" });
  expect(s.error()).toBe("profile_busy");
  // Same VPN, another command type: the error stays.
  const otherCommand = s.flow.run({ type: "disconnect", id: "one" });
  expect(s.error()).toBe("profile_busy");
  // Same command for the same VPN: retrying retires it at once.
  const retry = s.flow.run({ type: "connect", id: "one" });
  expect(s.error()).toBeUndefined();
  s.pending[1].resolve(s.snapshot("two"));
  await otherVpn;
  s.pending[2].resolve(s.snapshot("one-off"));
  await otherCommand;
  s.pending[3].resolve(s.snapshot("one-on"));
  expect(await retry).toBe(true);
  expect(s.current()?.version).toBe("one-on");
});

test("VPT-183: two errors with the same text are two errors", async () => {
  const s = scenario();
  const first = s.flow.run({ type: "toggle", id: "one" });
  const second = s.flow.run({ type: "toggle", id: "two" });
  s.pending[0].reject(new Error("invalid_name"));
  expect(await first).toBe(false);
  s.pending[1].reject(new Error("invalid_name"));
  expect(await second).toBe(false);
  expect(s.errors()).toEqual(["invalid_name", "invalid_name"]);
  // Retrying the second VPN retires only its own error.
  const retry = s.flow.run({ type: "toggle", id: "two" });
  expect(s.errors()).toEqual(["invalid_name"]);
  s.pending[2].resolve(s.snapshot("two"));
  expect(await retry).toBe(true);
  expect(s.error()).toBe("invalid_name");
});

test("VPT-183 decision 5: a read that works clears the error of a read", async () => {
  const s = scenario();
  const failedRead = s.flow.poll(() => true);
  s.pending[0].reject(new Error("offline"));
  expect(await failedRead).toBe(false);
  expect(s.error()).toBe("backend_unavailable");
  const goodRead = s.flow.poll(() => true);
  s.pending[1].resolve(s.snapshot("fresh"));
  expect(await goodRead).toBe(true);
  expect(s.error()).toBeUndefined();
  // A working read does not retire an error of a command.
  const failed = s.flow.run({ type: "toggle", id: "one" });
  s.pending[2].reject(new Error("profile_busy"));
  expect(await failed).toBe(false);
  const read = s.flow.poll(() => true);
  s.pending[3].resolve(s.snapshot("fresh-again"));
  expect(await read).toBe(true);
  expect(s.error()).toBe("profile_busy");
});
