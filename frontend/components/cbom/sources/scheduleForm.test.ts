/**
 * Scheduled runs (round 5 customer testing): a schedule could not be edited (only paused, resumed or deleted), and
 * deleting it was one click with no confirmation. The edit form starts from the schedule and sends the add form's
 * fields with the row version; the delete asks first, naming the schedule.
 * Run: npx --yes tsx components/cbom/sources/scheduleForm.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import type { CbomSchedule } from "@/utils/api/cbom_ops";
import {
  deleteScheduleText, pickableSources, scheduleBody, scheduleDraft, scheduleProblem, scheduleSourcesSummary,
} from "./scheduleForm";

const saved: CbomSchedule = {
  id: 7, name: "Nightly net", enabled: true, frequency: "weekly", time_of_day: "19:11", weekday: 2, monthday: null,
  include: { network: true, servers: false }, source_ids: [496], min_criticality: "high", soc_ack: true,
  next_run_at: "2026-11-11T13:41:00Z", last_slot: null, last_run_id: null, last_status: null, last_message: null,
  row_version: 4,
};

// the edit form starts from the schedule
const draft = scheduleDraft(saved);
assert.deepEqual(draft, {
  name: "Nightly net", frequency: "weekly", time: "19:11", weekday: 2, monthday: 1,
  groups: { servers: false, kubernetes: false, databases: false, cloud: false, network: true }, minCrit: "high", soc: true,
  sourceIds: [496],
});

// a new time and day: the add form's fields, the version, and no re-stamped SOC acknowledgement
assert.deepEqual(scheduleBody({ ...draft, time: "02:30", weekday: 5 }, saved), {
  name: "Nightly net", frequency: "weekly", time_of_day: "02:30", weekday: 5, monthday: null,
  include: { servers: false, kubernetes: false, databases: false, cloud: false, network: true },
  min_criticality: "high", source_ids: [496], expected_version: 4,
});
// weekly -> daily clears the day; un-ticking the SOC box is sent
const daily = scheduleBody({ ...draft, frequency: "daily", soc: false, minCrit: "any" }, saved);
assert.equal(daily.weekday, null);
assert.equal(daily.soc_ack, false);
assert.equal(daily.min_criticality, null);
// the add form (no schedule) always sends the acknowledgement and no version
const created = scheduleBody(scheduleDraft());
assert.equal(created.soc_ack, false);
assert.equal(created.expected_version, undefined);
assert.equal(created.weekday, 6);
assert.equal(scheduleBody({ ...scheduleDraft(), frequency: "monthly", monthday: 28, name: "  Monthly  " }).name, "Monthly");

// staging QA stg3 item 12 of lane four: the form names the sources it scans. A new schedule starts with none selected and cannot be
// saved until one is picked: never "every range of the team", public test ranges included, by default
const fresh = scheduleDraft();
assert.deepEqual(fresh.sourceIds, []);
assert.match(scheduleProblem(fresh) ?? "", /Choose at least one source/);
const sources = [
  { id: 1, name: "web-1", group: "servers", enabled: true }, { id: 2, name: "8.8.8.8 test", group: "network", enabled: true },
  { id: 3, name: "lab range", group: "network", enabled: true }, { id: 4, name: "okta", group: "identity", enabled: true },
  { id: 5, name: "old range", group: "network", enabled: false },
];
// only the sources of the ticked groups can be picked (identity is in "Cloud and identity"); disabled ones too, marked
assert.deepEqual(pickableSources(sources, fresh.groups).map((x) => x.id), [1, 4]);
assert.deepEqual(pickableSources(sources, { network: true }).map((x) => x.id), [2, 3, 5]);
const picked = { ...fresh, groups: { network: true }, sourceIds: [3], soc: true };
assert.equal(scheduleProblem(picked), null);
assert.deepEqual(scheduleBody(picked).source_ids, [3]);
// a source of a group that was unticked is not sent
assert.deepEqual(scheduleBody({ ...picked, sourceIds: [1, 3] }, null, sources).source_ids, [3]);
// an old schedule that scanned "every source" opens with none selected and says why it must pick
const every = scheduleDraft({ ...saved, source_ids: [] });
assert.deepEqual(every.sourceIds, []);
assert.match(scheduleProblem(every) ?? "", /Choose at least one source/);

// the delete confirmation names the schedule
assert.deepEqual(deleteScheduleText(saved), {
  title: 'Delete schedule "Nightly net"?',
  description: '"Nightly net" will no longer run. Runs it already started, and their results, are kept.',
});

// the card: Edit opens the form for that schedule; the delete button asks first (it never deletes on its own)
const card = fs.readFileSync(path.join(__dirname, "SchedulesCard.tsx"), "utf8");
assert.ok(card.includes("aria-label={`Edit ${s.name}`}"), "each schedule has an Edit button");
assert.ok(card.includes("updateCbomSchedule(teamId, editing.id, scheduleBody(draft, editing, allSources))"), "Edit saves with PATCH");
assert.ok(card.includes("disabled={save.isPending || !!problem}"), "no save until a source is picked (item 12 of lane four)");
assert.ok(card.includes("onClick={() => setDeleting(s)}"), "the delete button opens the confirmation");
assert.equal((card.match(/remove\.mutate\(/g) ?? []).length, 1, "only the confirmation deletes");
assert.ok(card.includes("onConfirm={() => deleting && remove.mutate(deleting)}"));
console.log("scheduleForm tests passed");

// staging QA stg4 N3: the list says which sources a schedule scans; a schedule saved with none is the legacy kind
const team = [{ id: 496, name: "Lab network" }, { id: 497, name: "Linux DC" }];
assert.deepEqual(scheduleSourcesSummary(saved, team), { label: "1 source", names: ["Lab network"], legacy: false });
assert.deepEqual(scheduleSourcesSummary({ source_ids: [496, 497, 12] }, team),
  { label: "3 sources", names: ["Lab network", "Linux DC", "deleted source #12"], legacy: false });
assert.deepEqual(scheduleSourcesSummary({ source_ids: [496] }, undefined),
  { label: "1 source", names: ["source #496"], legacy: false });
assert.deepEqual(scheduleSourcesSummary({ source_ids: [] }, team), { label: "All sources (legacy)", names: [], legacy: true });
// the list renders the summary, its names on hover, and an edit of a legacy schedule must pick sources
const listCard = fs.readFileSync(path.join(__dirname, "SchedulesCard.tsx"), "utf8");
assert.match(listCard, /scheduleSourcesSummary\(s, teamSources\)/);
assert.match(listCard, /data-testid=\{`schedule-sources-\$\{s\.id\}`\}/);
assert.equal(scheduleProblem({ ...scheduleDraft({ ...saved, source_ids: [] }) }),
  "Choose at least one source to scan. A schedule never scans every source by default.");

