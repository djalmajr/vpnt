import type { Command, Snapshot } from "./model";

/** Explicit result of one action. A superseded action does not own the
 * snapshot or error banner; the host may still have applied it. A
 * refusal or timeout of the current action carries `code` and `superseded:
 * false`. */
export type RunResult =
  | { ok: true; snapshot: Snapshot }
  | { ok: false; code?: string; superseded: boolean };

export function commandFlow(
  invoke: (command: Command) => Promise<Snapshot>,
  receive: (snapshot: Snapshot) => void,
  fail: (code?: string) => void,
  onComponentBusy?: (busy: boolean) => void,
) {
  let running = 0;
  let revision = 0;
  // VPT-127: polls never bump `revision`, so two overlapping poll callers —
  // the 500 ms effect loop and the preferences-refresh poll (useAppState.ts)
  // — cannot order themselves by the action revision. A poll sequence marks
  // which poll committed last: a reply from a poll started before it is
  // dropped instead of overwriting the newer snapshot.
  let pollSeq = 0;
  let appliedPollSeq = 0;
  let componentRevision: number | undefined;
  let progressRevision = 0;
  const componentBusy = () => componentRevision !== undefined;
  async function pollComponent(live: () => boolean): Promise<RunResult> {
    const started = componentRevision;
    if (started === undefined) return { ok: false, superseded: true };
    const progress = ++progressRevision;
    const current = () =>
      live() && started === componentRevision && progress === progressRevision;
    try {
      const snapshot = await invoke({ type: "get_snapshot" });
      if (!current()) return { ok: false, superseded: true };
      receive(snapshot);
      return { ok: true, snapshot };
    } catch {
      // The action owns its error. A pending read may be retried.
      return { ok: false, superseded: !current() };
    }
  }
  /** `report` takes the errors of this command away from the page. Only the
   * result says what a superseded command got: no `code` means it was done. */
  const dispatch = async (
    command: Command,
    report: (code?: string) => void = fail,
  ): Promise<RunResult> => {
    if (command.type === "get_snapshot" && componentBusy())
      return pollComponent(() => true);
    const component =
      command.type === "install_helper" ||
      command.type === "enroll_helper" ||
      command.type === "remove_helper";
    if (component && componentBusy()) return { ok: false, superseded: true };
    const started = ++revision;
    const current = () =>
      component
        ? started === componentRevision
        : started === revision && !componentBusy();
    if (component) {
      componentRevision = started;
      onComponentBusy?.(true);
    }
    if (current()) report();
    running += 1;
    try {
      const snapshot = await invoke(command);
      if (!current()) return { ok: false, superseded: true };
      receive(snapshot);
      return { ok: true, snapshot };
    } catch (error) {
      const code = error instanceof Error ? error.message : "error";
      const superseded = !current();
      if (!superseded) report(code);
      return { ok: false, code, superseded };
    } finally {
      running -= 1;
      if (component) {
        // Replies to commands issued during the operation cannot publish
        // older snapshots or errors after the component result.
        revision += 1;
        componentRevision = undefined;
        onComponentBusy?.(false);
      }
    }
  };
  return {
    /** Boolean façade used by the screens; `dispatch` carries the detail. */
    run: async (command: Command): Promise<boolean> =>
      (await dispatch(command)).ok,
    dispatch,
    componentBusy,
    pollComponent,
    /** One read-only refresh of the authoritative state. It keeps the action
     * guards (paused while an action runs, dropped when a newer action starts)
     * but never bumps the revision itself, so refreshing cannot cancel a user
     * action. True only when the reply committed a new snapshot. */
    async poll(live: () => boolean): Promise<boolean> {
      if (running) return false;
      const started = revision;
      const seq = ++pollSeq;
      try {
        const snapshot = await invoke({ type: "get_snapshot" });
        if (!live() || started !== revision || appliedPollSeq > seq) {
          return false;
        }
        receive(snapshot);
        appliedPollSeq = seq;
        return true;
      } catch {
        // A stale poll keeps its hands off the error banner too: the newer
        // poll that committed already told the host the backend answered.
        if (live() && started === revision && appliedPollSeq <= seq)
          fail("backend_unavailable");
        return false;
      }
    },
  };
}
