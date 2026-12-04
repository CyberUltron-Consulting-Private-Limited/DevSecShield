"use client";

import { useCallback, useState, useSyncExternalStore } from "react";
import { rememberTab, tabFromSearch } from "./listTab";

function subscribe(onChange: () => void): () => void {
  window.addEventListener("popstate", onChange);
  return () => window.removeEventListener("popstate", onChange);
}

/** The list page's tab, read from `?tab=` (the server render shows the default) and written back on a change, so
 * the browser's Back returns to the tab the user left (staging QA round 4 q2 m4-5). */
export function useListTab(allowed: readonly string[], fallback: string): readonly [string, (tab: string) => void] {
  const search = useSyncExternalStore(subscribe, () => window.location.search, () => "");
  const [chosen, setChosen] = useState<string | null>(null);
  const tab = chosen ?? tabFromSearch(search, allowed, fallback);
  const choose = useCallback((next: string) => {
    setChosen(next);
    rememberTab(next, fallback);
  }, [fallback]);
  return [tab, choose] as const;
}
