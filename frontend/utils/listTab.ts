/**
 * The tab a scan list shows (Dashboard / Table), kept in the page's URL as `?tab=` so the browser's Back from a
 * scan's results returns to the tab the user left (staging QA round 4 q2 m4-5: Back always showed the Dashboard).
 * The default tab is not written. Dependency-free so its test runs with plain tsx.
 */
export function tabFromSearch(search: string, allowed: readonly string[], fallback: string): string {
  const tab = new URLSearchParams(search).get("tab");
  return tab && allowed.includes(tab) ? tab : fallback;
}

/** `search` with `tab` set (or removed when it is the default), as "?…" or "". */
export function searchWithTab(search: string, tab: string, fallback: string): string {
  const params = new URLSearchParams(search);
  if (tab === fallback) params.delete("tab");
  else params.set("tab", tab);
  const out = params.toString();
  return out ? `?${out}` : "";
}

/** Replace the current history entry's URL with the tab (no navigation, no new entry). Browser only. */
export function rememberTab(tab: string, fallback: string): void {
  if (typeof window === "undefined") return;
  const { pathname, search, hash } = window.location;
  window.history.replaceState(window.history.state, "", `${pathname}${searchWithTab(search, tab, fallback)}${hash}`);
}
