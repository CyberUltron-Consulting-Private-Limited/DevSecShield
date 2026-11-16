/**
 * Scan new assets automatically (Review & Run): the settings card's form values, the PUT body it sends, the checks
 * before a save, the lines it shows, and the trigger label of a run ("New asset" / "Scheduled"; nothing for manual).
 * Run: npx --yes tsx components/cbom/sources/newAssetPolicy.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import type { CbomNewAssetPolicyView } from "@/utils/api/cbom_ops";
import { policyBody, policyDraft, setEnabled, skipText, todayLine, validate } from "./newAssetPolicy";
import { RUN_TRIGGER_LABEL, runTriggerBadge } from "./runTrigger";

const view: CbomNewAssetPolicyView = {
  policy: { id: null, enabled: false, kinds: [], coalesce_minutes: 15, daily_run_cap: 20, daily_credit_cap: 50, soc_ack: false,
    soc_ack_at: null, owner_user_id: null, updated_by_user_id: null, row_version: 0, created_at: null, last_updated: null },
  kinds: [
    { key: "inventory_host", label: "New host in the fleet inventory", available: false, reason: "Needs the fleet inventory" },
    { key: "cmdb_source", label: "New source from a CMDB import", available: true, reason: null },
    { key: "host_agent", label: "New host agent enrolled", available: true, reason: null },
  ],
  today: { day: "2026-11-16", timezone: "Asia/Kolkata", runs: 3, credits: 12.4, daily_run_cap: 20, daily_credit_cap: 50 },
  pending: 0,
  recent: [],
  viewer: { can_edit: true, is_admin: false },
  limits: { coalesce_minutes: { min: 5, max: 1440 }, daily_run_cap: { min: 1, max: 500 }, daily_credit_cap: { min: 0.01, max: 100000 } },
};

// the form starts from the policy (here the defaults: off, nothing ticked)
const draft = policyDraft(view);
assert.deepEqual(draft, {
  enabled: false, kinds: { inventory_host: false, cmdb_source: false, host_agent: false },
  window: "15", runCap: "20", creditCap: "50", soc: false,
});

// turning the master switch on with no kind ticked pre-ticks every AVAILABLE kind; off leaves the kinds alone
const on = setEnabled(draft, true, view);
assert.equal(on.enabled, true);
assert.deepEqual(on.kinds, { inventory_host: false, cmdb_source: true, host_agent: true });
const picked = { ...draft, kinds: { ...draft.kinds, host_agent: true } };
assert.deepEqual(setEnabled(picked, true, view).kinds, picked.kinds, "a kind already ticked: nothing else is pre-ticked");
assert.deepEqual(setEnabled(on, false, view).kinds, on.kinds);

// the PUT body: every field, the numbers as numbers, the version read, the SOC agreement only when it changed
assert.deepEqual(policyBody(on, view), {
  enabled: true, kinds: ["cmdb_source", "host_agent"], coalesce_minutes: 15, daily_run_cap: 20, daily_credit_cap: 50,
  expected_version: 0,
});
assert.equal(policyBody({ ...on, soc: true }, view).soc_ack, true);
// an unavailable kind kept from an earlier save is not sent (the server refuses it, and its switch is disabled)
const saved: CbomNewAssetPolicyView = { ...view, policy: { ...view.policy, id: 4, enabled: true, kinds: ["inventory_host", "host_agent"],
  soc_ack: true, row_version: 6 } };
const savedDraft = policyDraft(saved);
assert.equal(savedDraft.kinds.inventory_host, true);
assert.equal(savedDraft.soc, true);
const savedBody = policyBody({ ...savedDraft, window: " 30 ", creditCap: "12.5" }, saved);
assert.deepEqual(savedBody.kinds, ["host_agent"]);
assert.equal(savedBody.expected_version, 6);
assert.equal(savedBody.coalesce_minutes, 30);
assert.equal(savedBody.daily_credit_cap, 12.5);
assert.equal(savedBody.soc_ack, undefined, "an unchanged SOC agreement was sent again (it would re-stamp who agreed)");
assert.equal(policyBody({ ...savedDraft, soc: false }, saved).soc_ack, false);

// the checks before a save: the first problem, in words; none when the form is fine
assert.equal(validate(on, view), null);
assert.equal(validate(draft, view), null, "an off policy with no kind is fine");
assert.match(validate({ ...on, kinds: { inventory_host: false, cmdb_source: false, host_agent: false } }, view) ?? "", /at least one kind/i);
assert.match(validate({ ...on, window: "4" }, view) ?? "", /5 to 1440/);
assert.match(validate({ ...on, window: "15.5" }, view) ?? "", /whole number/);
assert.match(validate({ ...on, runCap: "501" }, view) ?? "", /1 to 500/);
assert.match(validate({ ...on, runCap: "" }, view) ?? "", /1 to 500/);
assert.match(validate({ ...on, creditCap: "0" }, view) ?? "", /0\.01 to 100,?000/);
assert.match(validate({ ...on, creditCap: "abc" }, view) ?? "", /credits/i);
assert.equal(validate({ ...on, creditCap: "0.01" }, view), null);

// the lines the card shows
assert.equal(todayLine(view.today), "3 of 20 runs · 12.4 of 50 credits today (Asia/Kolkata)");
assert.equal(skipText("daily_run_cap", null), "The team's automatic runs today reached the daily limit");
assert.equal(skipText("not_collectable", "No scan node is online"), "No scan node is online", "the server's own reason wins");
assert.equal(skipText("something_new", null), "Skipped");
assert.equal(skipText(null, null), "Skipped");

// the trigger badge: a word for automatic runs, nothing for a manual run or a value this page does not know
assert.deepEqual(RUN_TRIGGER_LABEL, { manual: "Manual", schedule: "Scheduled", new_asset: "New asset" });
assert.equal(runTriggerBadge("new_asset")?.label, "New asset");
assert.equal(runTriggerBadge("schedule")?.label, "Scheduled");
for (const t of ["manual", null, undefined, "push", "__proto__", "toString"]) assert.equal(runTriggerBadge(t), null, `badge for ${String(t)}`);

// the CBOM Scans table shows the badge beside "Sources run" from the backend row; the Runs table beside #id
const page = fs.readFileSync(path.join(__dirname, "../../../app/[team_id]/cbom/page.tsx"), "utf8");
assert.ok(page.includes("data-testid={`cbom-result-run-trigger-${run.id}`}"), "the CBOM Scans table has no trigger badge");
assert.ok(page.includes("runTriggerBadge(run.run?.trigger)"), "the CBOM Scans badge does not read the run row's trigger");
const tab = fs.readFileSync(path.join(__dirname, "ReviewRunTab.tsx"), "utf8");
assert.ok(tab.includes("<TriggerBadge trigger={run.trigger} />"), "the Runs table has no trigger badge");
assert.ok(/<SchedulesCard teamId=\{teamId\} \/>\s*<NewAssetPolicyCard teamId=\{teamId\} \/>/.test(tab), "the card is not right below Scheduled runs");
console.log("newAssetPolicy tests passed");
