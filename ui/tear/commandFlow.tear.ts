// VPT-125 (C1): the first Tear model test of the vpnt UI. It drives the real
// `commandFlow` (ui/src/commandFlow.ts) with the dependency injection the
// module already has: `invoke` is a promise the host holds, so the tape
// decides when each reply lands and replies can arrive out of start order —
// the interleaving the 500 ms poll loop (useAppState.ts), user actions and
// component operations produce against a slow broker.
//
// The host never calls `receive`/`fail` decisions itself: the real
// `commandFlow` runs, and the model only observes what it applied.
import { assert, type Choice, choice, host, test } from "@anomaly/tear/mbt";
import { commandFlow, type RunResult } from "../src/commandFlow";
import type { NativePreferences, Snapshot } from "../src/model";

const PREFERENCES: NativePreferences = {
  interval: 10,
  notify: true,
  reconnect: false,
  startup: false,
};

/** The operations the model can start. `poll` is the 500 ms refresh;
 * `toggle`/`prefs` are ordinary actions; `install`/`remove` are component
 * operations; `progress` is the component progress read. */
type Op = "poll" | "toggle" | "prefs" | "install" | "remove" | "progress";
const OPS: readonly Op[] = [
  "poll",
  "toggle",
  "prefs",
  "install",
  "remove",
  "progress",
];
const COMPONENT_OPS: readonly Op[] = ["install", "remove"];
const isComponent = (op: Op) => COMPONENT_OPS.includes(op);

type Act =
  | { kind: "start"; op: Op }
  | { kind: "deliver"; id: number; outcome: "ok" | "fail" }
  | { kind: "dispose" };

/** One started operation and the reply the model holds for it. */
type Held = {
  id: number;
  op: Op;
  /** Position in the total start order: every started operation gets one,
   * polls and progress reads included. */
  startOrder: number;
  /** Host action sequence at which the operation started. */
  startedAt: number;
  component: boolean;
  settled: boolean;
  deliveredAt: number | undefined;
  version: string | undefined;
  flowPromise: Promise<RunResult | boolean>;
  resolve(snapshot: Snapshot): void;
  reject(error: Error): void;
  result: RunResult | boolean | undefined;
};

type Applied = {
  op: Op;
  startOrder: number;
  /** Host action sequence at which the operation started. */
  startedAt: number;
  appliedAt: number;
  version: string;
};
type Failure = { code: string | undefined; at: number };

type App = {
  flow: ReturnType<typeof commandFlow>;
  held: Held[];
  applied: Applied[];
  failures: Failure[];
  /** How many times the real `receive` ran (cross-checked against `applied`). */
  received: number;
  disposedAt: number | undefined;
  actionSeq: number;
  startSeq: number;
  versionSeq: number;
};

type HeldView = {
  id: number;
  op: Op;
  startOrder: number;
  startedAt: number;
  component: boolean;
  settled: boolean;
  deliveredAt: number | undefined;
};
type Snap = {
  held: HeldView[];
  applied: Applied[];
  failures: Failure[];
  received: number;
  disposedAt: number | undefined;
};

type HostReply =
  | { started: true; id: number }
  | { started: false; result: RunResult | boolean }
  | { delivered: true; result: RunResult | boolean }
  | { duplicate: true }
  | { disposed: true };

const snapshot = (version: string): Snapshot => ({
  version,
  demo: false,
  helper: "installed",
  preferences: PREFERENCES,
  vpns: [],
});

const view = (held: Held): HeldView => ({
  id: held.id,
  op: held.op,
  startOrder: held.startOrder,
  startedAt: held.startedAt,
  component: held.component,
  settled: held.settled,
  deliveredAt: held.deliveredAt,
});

const flowHost = host<App, Act, HostReply, Snap>({
  open: (): App => {
    // `flow` closes over `app`; both exist before the first invoke runs.
    let app: App;
    const flow = commandFlow(
      (command) =>
        new Promise<Snapshot>((resolve, reject) => {
          // The reply stays here until a `deliver` action hands it back; the
          // tape, not the microtask queue, decides when it lands. `command`
          // is only kept for the record: the operation kind comes from the
          // action that started it.
          void command;
          app.held.push({
            id: app.held.length + 1,
            op: "poll",
            startOrder: 0,
            startedAt: 0,
            component: false,
            settled: false,
            deliveredAt: undefined,
            version: undefined,
            flowPromise: Promise.resolve(false),
            result: undefined,
            resolve,
            reject,
          });
        }),
      () => {
        app.received += 1;
      },
      (code) => {
        app.failures.push({ code, at: app.actionSeq });
      },
    );
    app = {
      held: [],
      applied: [],
      failures: [],
      received: 0,
      disposedAt: undefined,
      actionSeq: 0,
      startSeq: 0,
      versionSeq: 0,
      flow,
    };
    return app;
  },
  act: async (app, a): Promise<HostReply> => {
    app.actionSeq += 1;
    if (a.kind === "dispose") {
      app.disposedAt ??= app.actionSeq;
      return { disposed: true };
    }
    if (a.kind === "deliver") {
      const held = app.held.find((candidate) => candidate.id === a.id);
      if (!held || held.settled) return { duplicate: true };
      held.settled = true;
      held.deliveredAt = app.actionSeq;
      if (a.outcome === "fail") {
        held.reject(new Error("offline"));
      } else {
        held.version = `v${++app.versionSeq}`;
        held.resolve(snapshot(held.version));
      }
      // The real commandFlow decides here: the guards run, `receive`/`fail`
      // fire inside this await, and the result says whether the reply was
      // applied.
      const result = await held.flowPromise;
      held.result = result;
      const applied = typeof result === "boolean" ? result : result.ok;
      if (applied && held.version !== undefined) {
        app.applied.push({
          op: held.op,
          startOrder: held.startOrder,
          startedAt: held.startedAt,
          appliedAt: held.deliveredAt,
          version: held.version,
        });
      }
      return { delivered: true, result };
    }
    // Start one operation. `commandFlow` calls `invoke` synchronously before
    // its first await, so a held reply created by this call is already in
    // `app.held` when the flow call returns; an operation the flow refuses
    // (poll while actions run, second component op, progress read without a
    // component operation) creates none and settles immediately.
    const before = app.held.length;
    let outcome: Promise<RunResult | boolean>;
    switch (a.op) {
      case "poll":
        // One poll at a time, like the production loop (see `choices`): a
        // round may draw the same action twice, so the host enforces it too.
        if (app.held.some((held) => held.op === "poll" && !held.settled)) {
          return { started: false, result: false };
        }
        outcome = app.flow.poll(() => app.disposedAt === undefined);
        break;
      case "toggle":
        outcome = app.flow.run({ type: "toggle", id: "one" });
        break;
      case "prefs":
        outcome = app.flow.dispatch({
          type: "set_preferences",
          preferences: PREFERENCES,
        });
        break;
      case "install":
        outcome = app.flow.run({ type: "install_helper" });
        break;
      case "remove":
        outcome = app.flow.dispatch({ type: "remove_helper" });
        break;
      case "progress":
        outcome = app.flow.pollComponent(() => app.disposedAt === undefined);
        break;
    }
    if (app.held.length > before) {
      const held = app.held[app.held.length - 1];
      held.op = a.op;
      held.component = isComponent(a.op);
      held.startOrder = ++app.startSeq;
      held.startedAt = app.actionSeq;
      held.flowPromise = outcome;
      return { started: true, id: held.id };
    }
    return { started: false, result: await outcome };
  },
  observe: (app): Snap => ({
    held: app.held.map(view),
    applied: [...app.applied],
    failures: [...app.failures],
    received: app.received,
    disposedAt: app.disposedAt,
  }),
});

export default test<Act, undefined, { flow: typeof flowHost }>({
  id: "command-flow",
  maxSteps: 16,
  // Two actions per round: the poll loop, a user action and a component
  // operation overlap the way they do against a slow broker.
  concurrency: 2,
  hosts: { flow: flowHost },
  choices(w): Choice<Act>[] {
    const snap = w.snapshots.flow;
    const out: Choice<Act>[] = [];
    // One poll at a time, like the production loop: useAppState.ts chains
    // `await flow.poll(...)` before the next 500 ms tick, so two polls are
    // never in flight together (they share one revision and would both apply
    // whatever order their replies land in).
    const pollInFlight = snap.held.some(
      (held) => held.op === "poll" && !held.settled,
    );
    for (const op of OPS) {
      if (op === "poll" && pollInFlight) continue;
      // Component operations carry the revision guards of this slice, so the
      // tape draws them more often; every action stays offered.
      const weight =
        op === "install" || op === "remove" ? 4 : op === "prefs" ? 3 : 2;
      out.push(choice<Act>({ kind: "start", op }, op === "poll" ? 3 : weight));
    }
    for (const held of snap.held) {
      if (held.settled) continue;
      out.push(choice<Act>({ kind: "deliver", id: held.id, outcome: "ok" }, 5));
      out.push(
        choice<Act>({ kind: "deliver", id: held.id, outcome: "fail" }, 1),
      );
    }
    if (snap.disposedAt === undefined) {
      out.push(choice<Act>({ kind: "dispose" }, 1));
    }
    return out;
  },
  act(w, a) {
    w.hosts.flow.send(a);
  },
  check(w) {
    const snap = w.snapshots.flow;
    const ordinary = (op: Op) => op !== "progress" && !isComponent(op);
    // The snapshot `receive` applies is never older than a command already
    // applied: replies guarded by the `revision` counter (polls and ordinary
    // actions) are applied in start order, so a poll started before an action
    // can never land after it with a stale snapshot.
    let floor = 0;
    for (const entry of snap.applied) {
      if (!ordinary(entry.op)) continue;
      assert(
        entry.startOrder >= floor,
        "applied-revision-order",
        `${entry.op}@${entry.startOrder} (v${entry.version}) applied after ` +
          `a newer command was already applied (floor ${floor})`,
      );
      floor = entry.startOrder;
    }
    // While a component operation is open it obsoletes every poll/action that
    // started before it: starting it bumps the revision, so a reply applied
    // after that start must have started after the component operation too.
    for (const entry of snap.applied) {
      if (!ordinary(entry.op)) continue;
      for (const held of snap.held) {
        if (!held.component) continue;
        assert(
          !(
            held.startedAt < entry.appliedAt &&
            held.startOrder > entry.startOrder
          ),
          "poll-not-obsolete-by-component",
          `${entry.op}@${entry.startOrder} (v${entry.version}) applied while ` +
            `component ${held.op}@${held.startOrder}, started after it ` +
            `(at ${held.startedAt} < ${entry.appliedAt}), obsoleted it`,
        );
      }
    }
    // A command issued while a component operation is open cannot publish
    // after the component result: completing the operation bumps the revision
    // past every command issued during it, so the reply is superseded.
    for (const held of snap.held) {
      if (!held.component || held.deliveredAt === undefined) continue;
      for (const entry of snap.applied) {
        if (!ordinary(entry.op)) continue;
        assert(
          !(
            held.startedAt < entry.startedAt &&
            entry.startedAt < held.deliveredAt &&
            entry.appliedAt > held.deliveredAt
          ),
          "issued-during-component-not-applied",
          `${entry.op}@${entry.startOrder} (v${entry.version}), issued during ` +
            `component ${held.op}@${held.startOrder} (started ` +
            `${held.startedAt}, delivered ${held.deliveredAt}), applied at ` +
            `${entry.appliedAt}, after the component result`,
        );
      }
    }
    // A poll reply never applies after the screen unmounted (the `live()`
    // guard on poll; the fail side is covered by commandFlow.test.ts).
    if (snap.disposedAt !== undefined) {
      for (const entry of snap.applied) {
        if (entry.op !== "poll") continue;
        assert(
          entry.appliedAt <= snap.disposedAt,
          "disposed-silent",
          `poll@${entry.startOrder} applied at ${entry.appliedAt}, after the ` +
            `screen was disposed at ${snap.disposedAt}`,
        );
      }
    }
    // The model attributes every applied reply to its held operation, so the
    // log it keeps must match every `receive` the real flow ran.
    assert(
      snap.received === snap.applied.length,
      "applied-log-complete",
      `receive ran ${snap.received} times, the model recorded ` +
        `${snap.applied.length} applied replies`,
    );
  },
});
