/**
 * Staging QA round 4, lane q3 (D5 AI BOM) on the page:
 * N4 a model documented by its own card is no Shadow AI and the Model Card panel shows its card first;
 * N5 a leaked key reads with its provider (AWS) and a readable risk category, never raw ids;
 * N6 a failed scan's results page says why, and "Run again" is not offered when the same input fails the same way;
 * N8 the tile's scope names: the API lists one per scan id, the tooltip prints the first 12;
 * Q3-14 Risk Categories names every bar; the list header stacks at 390; Provider wraps so Status fits at 1366.
 * Run: npx --yes tsx components/ai-bom/aibomStg4.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { assetTypeLabel, isShadowAi, providerLabel, riskCategoryLabel } from "./aibomDisplay";
import { buildModelCandidates, fillModelCardRows, pickDefaultModel } from "./modelCardDisplay";
import { failsTheSameWayAgain, scanFailureMessage, scanFailureReason } from "../../utils/scanFailure";
import { riskScopeNames } from "../../utils/riskPosture";

// N4: a carded model is a governed local model, never Shadow AI; a bare weight file and a provider still are
assert.equal(assetTypeLabel("local_model"), "Local model (model card)");
assert.equal(isShadowAi({ asset_type: "local_model", risk_category: "missing_model_card_lineage" }), false);
assert.equal(isShadowAi({ asset_type: "local_model_file", risk_category: "missing_model_card_lineage" }), true);
assert.equal(isShadowAi({ asset_type: "external_provider", risk_category: "license_compliance_gap" }), true);

// N4: the panel shows the model's own card before a card the platform inferred for a provider model
const bom = {
  components: [
    { type: "machine-learning-model", "bom-ref": "modelref-gpt-4o-mini", name: "gpt-4o-mini",
      modelCard: { modelParameters: { task: "chat", architectureFamily: "gpt", modelArchitecture: "transformer" },
        considerations: { useCases: ["chat"] } },
      properties: [{ name: "aibom:generated", value: "modelCard.considerations" }] },
    { type: "machine-learning-model", "bom-ref": "model-qa4-q3-tiny-model", name: "qa4-q3-tiny-model",
      properties: [{ name: "aibom:model_card", value: "MODEL_CARD.md" }] },
  ],
};
const findings = [
  { asset_type: "external_provider", asset_kind: "model", asset_name: "gpt-4o-mini" },
  { asset_type: "local_model", asset_kind: "model", asset_name: "qa4-q3-tiny-model" },
];
const pick = pickDefaultModel(buildModelCandidates(bom, findings));
assert.equal(pick?.candidate.name, "qa4-q3-tiny-model");
assert.match(pick?.reason ?? "", /MODEL_CARD\.md/);
assert.equal(fillModelCardRows(bom.components[1]).cardSource, "MODEL_CARD.md");

// N5: provider and risk category in a reader's words
assert.equal(providerLabel("aws"), "AWS");
assert.equal(riskCategoryLabel("model_theft_exposure"), "Model access exposure (leaked credential)");
assert.equal(riskCategoryLabel("license_compliance_gap"), "License compliance gap");
const results = fs.readFileSync(path.join(__dirname, "..", "AiBomResults.tsx"), "utf8");
const dialog = results.slice(results.indexOf("Metadata grid"), results.lastIndexOf(">Suggested Fix<"));
assert.match(dialog, /assetTypeLabel\(selectedFinding\.asset_type\)/);
assert.match(dialog, /providerLabel\(selectedFinding\.provider\)/);
assert.match(dialog, /licenceLabel\(selectedFinding\.license_type, 48\)/);
assert.match(dialog, /riskCategoryLabel\(selectedFinding\.risk_category\)/);
assert.ok(!/replace\(\/_\/g, " "\)/.test(dialog), "no raw enum with underscores replaced");

// N6: the failure reason, and no "Run again" for a failure the same input repeats
const oversized = {
  scan_status: "failure",
  info: JSON.stringify({ error: "The uploaded AI BOM is too large to import: 10,008 components and services." }),
};
assert.equal(scanFailureReason(oversized), "The uploaded AI BOM is too large to import: 10,008 components and services.");
assert.equal(failsTheSameWayAgain(oversized), true);
assert.match(scanFailureMessage(oversized, { rerunnable: false }), /Change the input and start a new scan\.$/);
const outage = { scan_status: "failure", info: { error: "worker lost" } };
assert.equal(failsTheSameWayAgain(outage), false);
assert.match(scanFailureMessage(outage), /Use Run again/);
const sidebar = fs.readFileSync(path.join(__dirname, "..", "ai-bom-options-sidebar.tsx"), "utf8");
assert.match(sidebar, /rerunnable \? <RunAgainButton type="ai_bom"/);
const resultsPage = fs.readFileSync(
  path.join(__dirname, "..", "..", "app", "[team_id]", "ai_bom", "[scan_id]", "results", "page.tsx"), "utf8");
assert.match(resultsPage, /query\.data\?\.scan_status === "failure"/);
assert.match(resultsPage, /scanFailureReason\(query\.data\)/);
assert.match(resultsPage, /data-testid="aibom-results-failed-reason"/);

// N8: one name per scan id from the API; the tooltip prints 12 and counts the rest
const names = Array.from({ length: 15 }, (_v, i) => `repo-${i}`);
const tile = { risk_posture: { score: 49, grade: "C" }, risk_posture_scope: { targets: 15, scan_ids: names.map((_n, i) => i),
  names } } as Parameters<typeof riskScopeNames>[0];
const text = riskScopeNames(tile) ?? "";
assert.match(text, /repo-11, and 3 more$/);
assert.ok(!text.includes("repo-12"));

// Q3-14: every risk category is named (horizontal bars, interval 0); the 390 header stacks; Status fits at 1366
const chart = results.slice(results.indexOf('data-testid="aibom-risk-category-chart"'));
assert.match(chart.slice(0, 900), /layout="vertical"/);
assert.match(chart.slice(0, 900), /interval=\{0\}/);
const list = fs.readFileSync(path.join(__dirname, "..", "..", "app", "[team_id]", "ai_bom", "page.tsx"), "utf8");
assert.match(list, /flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between mb-6/);
assert.match(results, /whitespace-normal max-w-\[110px\]">\n\s+\{providerLabel\(finding\.provider\)\}/);
assert.match(results, /whitespace-nowrap px-2\.5 py-1 rounded-md text-xs font-medium capitalize/);

console.log("aibomStg4.test.ts: ok");
