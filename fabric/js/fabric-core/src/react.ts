// React / React Native hook for Fabric.resolveLive.
// Optional subpath — import from "@spacesprotocol/fabric-core/react".
// React is an optional peer dependency; the core package stays React-free.
import { useEffect, useState } from "react";
import type { Fabric, LiveState, ResolveLiveOptions } from "./fabric.js";

/**
 * Live, stale-while-revalidate handle resolution as a React hook (works in
 * React web and React Native alike).
 *
 * Returns the current {@link LiveState} — `null` before the first update and
 * when `handle` is null/empty — re-rendering as relays respond: first the
 * optimistic zone (`state.stale === true`), then the freshness-confirmed one
 * (`state.phase === "confirmed"`, with `state.changed` telling you whether it
 * swapped). `state.relays` streams per-relay progress for a live UI. The
 * in-flight resolve is cancelled on unmount or when `fabric`/`handle`/options
 * change.
 *
 * ```tsx
 * const s = useResolveLive(fabric, "alice@bitcoin");
 * if (!s || s.phase === "resolving") return <Spinner />;
 * return <Keyname name={s.zone?.keyname} num={s.zone?.numId} pending={s.stale} />;
 * ```
 */
export function useResolveLive(
  fabric: Fabric,
  handle: string | null | undefined,
  opts?: ResolveLiveOptions,
): LiveState | null {
  const [state, setState] = useState<LiveState | null>(null);
  // Re-run the effect when the options actually change, not on every render.
  const optsKey = JSON.stringify(opts ?? {});

  useEffect(() => {
    if (!handle) {
      setState(null);
      return;
    }
    let active = true;
    const live = fabric.resolveLive(handle, opts);
    const unsubscribe = live.subscribe((s) => {
      if (active) setState(s);
    });
    return () => {
      active = false;
      unsubscribe();
      live.cancel();
    };
    // `opts` is captured via optsKey; fabric/handle are the real identities.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fabric, handle, optsKey]);

  return state;
}
