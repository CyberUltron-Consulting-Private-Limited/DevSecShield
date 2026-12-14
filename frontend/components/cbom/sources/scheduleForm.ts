// Scheduled runs (Review & Run): the add / edit form's values and the body it sends. Pure, so it can be tested with tsx.
// Customer testing (round 5): a schedule could only be paused, resumed or deleted (one click, no confirmation); a
// wrong time or scope meant deleting it and adding it again. The edit form sends the same fields as the add form, so
// the server applies the same checks (backend routers/cbom_ops.py _apply_schedule) and, when the timing changes,
// moves the next run to the new slot in the team's time zone.

import type { CbomFrequency, CbomSchedule, CbomScheduleWrite } from "@/utils/api/cbom_ops";

export const SCHEDULE_GROUPS = [["servers", "Servers"], ["kubernetes", "Kubernetes"], ["databases", "Databases"],
  ["cloud", "Cloud and identity"], ["network", "Network ranges"]] as const;

export interface ScheduleDraft {
  name: string;
  frequency: CbomFrequency;
  time: string;
  weekday: number;
  monthday: number;
  groups: Record<string, boolean>;
  minCrit: string; // "any" | low | medium | high | critical
  soc: boolean;
  /** Staging QA stg3 item 12 of lane four: the sources the schedule scans. Starts empty and must be picked: a schedule never scans
   * every source (every network range, public test ranges included) because nothing was chosen. */
  sourceIds: number[];
}

/** A source as the picker lists it (``CbomSource`` has more). */
export interface PickableSource {
  id: number;
  name: string;
  group: string;
  enabled: boolean;
}

/** The schedule group a source belongs to: identity providers are in "Cloud and identity". */
export function scheduleGroupOf(group: string): string {
  return group === "identity" ? "cloud" : group;
}

/** The sources of the ticked groups, in the order given. */
export function pickableSources<T extends PickableSource>(sources: T[], groups: Record<string, boolean>): T[] {
  return sources.filter((src) => !!groups[scheduleGroupOf(src.group)]);
}

/** Why the form cannot be saved yet, or null. */
export function scheduleProblem(d: ScheduleDraft): string | null {
  if (!Object.values(d.groups).some(Boolean)) return "Choose at least one group to scan.";
  if (d.sourceIds.length === 0) return "Choose at least one source to scan. A schedule never scans every source by default.";
  return null;
}

/** The form's starting values: a new weekly schedule, or the schedule being edited. */
export function scheduleDraft(s?: CbomSchedule | null): ScheduleDraft {
  if (!s) {
    return { name: "Weekly CBOM", frequency: "weekly", time: "02:00", weekday: 6, monthday: 1,
      groups: { servers: true, kubernetes: true, databases: true, cloud: true, network: false }, minCrit: "any", soc: false,
      sourceIds: [] };
  }
  const groups: Record<string, boolean> = {};
  for (const [key] of SCHEDULE_GROUPS) groups[key] = !!s.include?.[key];
  return { name: s.name, frequency: s.frequency, time: s.time_of_day, weekday: s.weekday ?? 0, monthday: s.monthday ?? 1,
    groups, minCrit: s.min_criticality ?? "any", soc: !!s.soc_ack, sourceIds: [...(s.source_ids ?? [])] };
}

/** The POST (no ``editing``) or PATCH body.  An edit re-sends the SOC acknowledgement only when it was changed, so
 * saving a schedule never re-stamps who agreed and when. ``sources`` (the team's, when loaded): a picked source whose
 * group was unticked afterwards is not sent. */
export function scheduleBody(d: ScheduleDraft, editing?: CbomSchedule | null, sources?: PickableSource[]): CbomScheduleWrite {
  const keep = sources ? new Set(pickableSources(sources, d.groups).map((src) => src.id)) : null;
  const body: CbomScheduleWrite = {
    name: d.name.trim(), frequency: d.frequency, time_of_day: d.time, include: { ...d.groups },
    weekday: d.frequency === "weekly" ? d.weekday : null, monthday: d.frequency === "monthly" ? d.monthday : null,
    min_criticality: d.minCrit === "any" ? null : d.minCrit,
    source_ids: keep ? d.sourceIds.filter((id) => keep.has(id)) : [...d.sourceIds],
  };
  if (!editing) return { ...body, soc_ack: d.soc };
  return { ...body, ...(d.soc !== !!editing.soc_ack ? { soc_ack: d.soc } : {}), expected_version: editing.row_version };
}

/** The confirmation before a schedule is deleted (it names the schedule). */
export function deleteScheduleText(s: Pick<CbomSchedule, "name">): { title: string; description: string } {
  return { title: `Delete schedule "${s.name}"?`,
    description: `"${s.name}" will no longer run. Runs it already started, and their results, are kept.` };
}

/** What a schedule scans, as the list shows it (staging QA stg4 N3: the list never said which sources a schedule
 * covers). ``label``: "1 source" / "N sources", or "All sources (legacy)" for a schedule saved before it had to name its
 * sources; ``names``: the named sources the team still has (an id the team no longer has reads "deleted source #id"),
 * for the hover title and the expanded list. */
export function scheduleSourcesSummary(
  s: Pick<CbomSchedule, "source_ids">,
  sources: { id: number; name: string }[] | undefined,
): { label: string; names: string[]; legacy: boolean } {
  const ids = s.source_ids ?? [];
  if (ids.length === 0) return { label: "All sources (legacy)", names: [], legacy: true };
  const byId = new Map((sources ?? []).map((src) => [src.id, src.name]));
  const names = ids.map((id) => byId.get(id) ?? (sources ? `deleted source #${id}` : `source #${id}`));
  return { label: ids.length === 1 ? "1 source" : `${ids.length} sources`, names, legacy: false };
}
