// Run: npx --yes tsx components/cbom/sources/NewAssetPolicyCard.render.test.ts
// Scan new assets automatically (Review & Run): the settings card RENDERED in jsdom against a fake API at the axios
// adapter, so what is checked is what a person does (switch, type, Save) and what the server receives.
import { FakeApi, button, byId, click, render, run, settle, spyToasts, text, type } from "./fleet/testing/harness";

import assert from "node:assert/strict";
import { createElement } from "react";

import type { CbomNewAssetPolicyView } from "@/utils/api/cbom_ops";
import NewAssetPolicyCard from "./NewAssetPolicyCard";

const TEAM = 11;
const VIEW: CbomNewAssetPolicyView = {
  policy: { id: null, enabled: false, kinds: [], coalesce_minutes: 15, daily_run_cap: 20, daily_credit_cap: 50, soc_ack: false,
    soc_ack_at: null, owner_user_id: null, updated_by_user_id: null, row_version: 0, created_at: null, last_updated: null },
  kinds: [
    { key: "inventory_host", label: "New host in the fleet inventory", available: false,
      reason: "Needs the fleet inventory, its policies and managed sources, which are off on this server (CBOM_FLEET_MATERIALIZE)" },
    { key: "cmdb_source", label: "New source from a CMDB import", available: true, reason: null },
    { key: "host_agent", label: "New host agent enrolled", available: true, reason: null },
  ],
  today: { day: "2026-11-16", timezone: "Asia/Kolkata", runs: 3, credits: 12.4, daily_run_cap: 20, daily_credit_cap: 50 },
  pending: 1,
  recent: [
    { status: "queued", run_id: 52, source_id: 9, source_name: "web-07.bank.local", reason_code: null, reason: null,
      kinds: ["cmdb_source"], assets: ["web-07.bank.local"], count: 1, decided_at: "2026-11-16T08:00:00Z" },
    { status: "skipped", run_id: null, source_id: 10, source_name: "db-02", reason_code: "insufficient_credits",
      reason: "Not enough credits: nothing was charged", kinds: ["host_agent"], assets: ["db-02"], count: 1,
      decided_at: "2026-11-16T07:00:00Z" },
  ],
  viewer: { can_edit: true, is_admin: false },
  limits: { coalesce_minutes: { min: 5, max: 1440 }, daily_run_cap: { min: 1, max: 500 }, daily_credit_cap: { min: 0.01, max: 100000 } },
};

function api(view: CbomNewAssetPolicyView = VIEW): FakeApi {
  const fake = new FakeApi()
    .on("get", /\/new-asset-policy$/, { data: view })
    .on("put", /\/new-asset-policy$/, (req) => ({ data: { ...view, policy: { ...view.policy, ...(req.body as object), row_version: view.policy.row_version + 1 } } }));
  fake.install();
  return fake;
}

const show = () => render(createElement(NewAssetPolicyCard, { teamId: TEAM }));
const isOn = (id: string) => byId<HTMLButtonElement>(id).getAttribute("aria-checked") === "true";

run(
  [
    ["the card renders from the GET: title, kinds, today's use and the recent decisions", async () => {
      const fake = api();
      await show();
      assert.equal(fake.calls("get", new RegExp(`/${TEAM}/cbom/sources/new-asset-policy$`)).length, 1);
      assert.match(text(), /Scan new assets automatically/);
      for (const k of VIEW.kinds) assert.match(text(), new RegExp(k.label));
      assert.match(text(), /3 of 20 runs · 12\.4 of 50 credits today \(Asia\/Kolkata\)/);
      assert.equal(isOn("na-enabled"), false);
      assert.equal(byId("na-window").value, "15");
      assert.equal(byId("na-run-cap").value, "20");
      assert.equal(byId("na-credit-cap").value, "50");
      const link = document.querySelector<HTMLAnchorElement>('[data-testid="na-recent-run-52"]');
      assert.ok(link, "a queued automatic run has no link to its results");
      assert.match(link.getAttribute("href") ?? "", /\/11\/cbom\/52\/results\?run=1/);
    }],
    ["master switch + one kind, then Save, sends enabled, that kind and the version read", async () => {
      const fake = api();
      const toasts = spyToasts();
      await show();
      await click(byId<HTMLButtonElement>("na-enabled"));
      assert.equal(isOn("na-enabled"), true);
      // every available kind was pre-ticked; keep only the CMDB one
      assert.equal(isOn("na-kind-cmdb_source"), true);
      assert.equal(isOn("na-kind-host_agent"), true);
      await click(byId<HTMLButtonElement>("na-kind-host_agent"));
      await click(button("Save"));
      const sent = fake.calls("put", /\/new-asset-policy$/);
      assert.equal(sent.length, 1);
      const body = sent[0].body as Record<string, unknown>;
      assert.equal(body.enabled, true);
      assert.deepEqual(body.kinds, ["cmdb_source"]);
      assert.equal(body.expected_version, 0);
      assert.equal(body.coalesce_minutes, 15);
      assert.ok(toasts.some((t) => t.kind === "success"), "no toast after the save");
      await settle(60);
      assert.ok(fake.calls("get", /\/new-asset-policy$/).length >= 2, "the policy was not reloaded after the save");
    }],
    ["an unavailable kind is disabled and shows its reason", async () => {
      api();
      await show();
      assert.ok(byId<HTMLButtonElement>("na-kind-inventory_host").disabled, "an unavailable kind can be switched on");
      assert.match(text(), /CBOM_FLEET_MATERIALIZE/);
      assert.equal(byId<HTMLButtonElement>("na-kind-cmdb_source").disabled, false);
    }],
    ["with can_edit false every control is disabled and a note says who can change it", async () => {
      api({ ...VIEW, viewer: { can_edit: false, is_admin: false } });
      await show();
      for (const id of ["na-enabled", "na-kind-cmdb_source", "na-kind-host_agent", "na-kind-inventory_host"]) {
        assert.ok(byId<HTMLButtonElement>(id).disabled, `${id} is not disabled`);
      }
      for (const id of ["na-window", "na-run-cap", "na-credit-cap", "na-soc"]) assert.ok(byId(id).disabled, `${id} is not disabled`);
      assert.ok(button("Save").disabled, "Save is not disabled");
      assert.match(text(), /Only the person who turned this on or a team admin can change it/);
    }],
    ["a recent skip shows its reason", async () => {
      api();
      await show();
      const row = document.querySelector('[data-testid="na-recent-1"]');
      assert.ok(row, "the skip is not listed");
      assert.match(row.textContent ?? "", /Not enough credits: nothing was charged/);
      assert.match(row.textContent ?? "", /db-02/);
    }],
    ["a 400 detail from the PUT is shown", async () => {
      const fake = api();
      fake.on("put", /\/new-asset-policy$/, { status: 400, data: { detail: "Only the person who added this automatic scan policy or a team admin can change it" } });
      await show();
      await click(byId<HTMLButtonElement>("na-enabled"));
      await click(button("Save"));
      const alert = document.querySelector('[role="alert"]');
      assert.ok(alert, "no error shown");
      assert.match(alert.textContent ?? "", /Only the person who added this automatic scan policy/);
    }],
    ["a value out of range is refused before anything is sent", async () => {
      const fake = api();
      await show();
      await type(byId("na-window"), "2");
      await click(button("Save"));
      assert.equal(fake.calls("put", /\/new-asset-policy$/).length, 0);
      assert.match(document.querySelector('[role="alert"]')?.textContent ?? "", /5 to 1440/);
    }],
  ],
  "NewAssetPolicyCard render tests",
);
