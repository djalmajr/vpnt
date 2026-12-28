import { expect, test } from "bun:test";
import { commandFlow } from "./commandFlow";
import type { Command, Snapshot } from "./model";

function scenario() {
  const pending: {
    command: Command;
    resolve(snapshot: Snapshot): void;
    reject(error: Error): void;
  }[] = [];
  let current: Snapshot | undefined;
  let error: string | undefined;
  const flow = commandFlow(
    (command) =>
      new Promise((resolve, reject) => {
        pending.push({ command, resolve, reject });
      }),
    (snapshot) => {
      current = snapshot;
    },
    (code) => {
      error = code;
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
    error: () => error,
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
    expect(s.error()).toBeUndefined();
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

test("a rejected stale reply is superseded and cannot own the newer action's banner", async () => {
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
  // The old preference command rejects late with a writable failure code.
  s.pending[0].reject(new Error("backend_unavailable"));
  expect(await stale).toEqual({
    ok: false,
    code: "backend_unavailable",
    superseded: true,
  });
  // The hook must not override the newer action's error for a stale reply.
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
