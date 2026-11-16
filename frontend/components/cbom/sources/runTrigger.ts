// What started a CBOM Sources run, as a badge beside the run (CBOM Scans table, Review & Run Runs table).
// A manual run shows nothing; a value this page does not know shows nothing too, so a raw key is never on screen.

import type { CbomRunTrigger } from "@/utils/backend_api";

import type { Tone } from "./shared";

export const RUN_TRIGGER_LABEL: Record<CbomRunTrigger, string> = {
  manual: "Manual",
  schedule: "Scheduled",
  new_asset: "New asset",
};

const TONE: Record<Exclude<CbomRunTrigger, "manual">, Tone> = { schedule: "blue", new_asset: "green" };

/** The badge for a run's trigger; null for a manual run, a missing trigger or an unknown value. */
export function runTriggerBadge(trigger: string | null | undefined): { label: string; tone: Tone } | null {
  if (trigger !== "schedule" && trigger !== "new_asset") return null;
  return { label: RUN_TRIGGER_LABEL[trigger], tone: TONE[trigger] };
}
