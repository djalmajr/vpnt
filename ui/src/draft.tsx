import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useRef,
} from "react";
import { reportDraft } from "./bridge";

/** Takes one form off the count and returns the release. Only the 0 → 1 and
 * 1 → 0 transitions send `set_draft`: two open forms together send nothing
 * more, and closing one of them sends nothing until the last one closes. */
export type DraftAcquire = () => () => void;

const DraftContext = createContext<DraftAcquire | undefined>(undefined);

export function DraftProvider({ children }: { children: ReactNode }) {
  const count = useRef(0);
  const acquire = useCallback<DraftAcquire>(() => {
    count.current += 1;
    if (count.current === 1) void reportDraft(true);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      count.current = Math.max(0, count.current - 1);
      if (count.current === 0) void reportDraft(false);
    };
  }, []);
  return (
    <DraftContext.Provider value={acquire}>{children}</DraftContext.Provider>
  );
}

/** Counts this form while `open` is true. Without a provider (a screen
 * rendered alone in a test) it does nothing. */
export function useDraft(open: boolean) {
  const acquire = useContext(DraftContext);
  useEffect(() => {
    if (!open || !acquire) return;
    return acquire();
  }, [open, acquire]);
}
