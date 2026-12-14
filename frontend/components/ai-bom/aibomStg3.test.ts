/**
 * Staging QA round 3, lane q3 (D5 AI BOM) on the page: readable labels (Q3-08), licence colours by what the licence
 * allows (Q3-14), MTTR "—" with nothing resolved (Q3-14), and a "Start scan" press that is never silently lost
 * (Q3-06).
 * Run: npx --yes tsx components/ai-bom/aibomStg3.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  assetTypeLabel,
  componentNames,
  licenceFill,
  licenceLabel,
  mttrText,
  providerLabel,
} from "./aibomDisplay";

// Q3-08: no raw enum, provider id or bom-ref on the page
assert.equal(assetTypeLabel("secret_credential"), "Secret / credential");
assert.equal(assetTypeLabel("self_hosted_model_server"), "Self-hosted model server");
assert.equal(assetTypeLabel("vector_store"), "Vector store");
assert.equal(assetTypeLabel(undefined), "—");
assert.equal(providerLabel("openai"), "OpenAI");
assert.equal(providerLabel("huggingface"), "Hugging Face");
assert.equal(providerLabel("acme-gateway"), "acme-gateway");
assert.equal(licenceLabel("LicenseRef-not-declared"), "No licence declared");
assert.deepEqual(
  componentNames([
    { bom_ref: "modelfile-output/sparse_profile/layer_0/weights_up.bin", asset_name: "weights_up.bin",
      location: "output/sparse_profile/layer_0/weights_up.bin" },
    { bom_ref: "modelfile-output/sparse_profile/layer_1/weights_up.bin", asset_name: "weights_up.bin",
      location: "output/sparse_profile/layer_1/weights_up.bin" },
    { bom_ref: "modelref-gpt-4o", asset_name: "gpt-4o", location: "router/config.py" },
    { asset_name: "no ref" },
  ]),
  {
    "modelfile-output/sparse_profile/layer_0/weights_up.bin": "weights_up.bin (layer_0)",
    "modelfile-output/sparse_profile/layer_1/weights_up.bin": "weights_up.bin (layer_1)",
    "modelref-gpt-4o": "gpt-4o",
  },
);

// Q3-14: a proprietary licence is never the open-source green; no licence is red
const GREEN = "hsl(142 71% 45%)";
assert.equal(licenceFill("MIT"), GREEN);
assert.equal(licenceFill("Apache-2.0"), GREEN);
assert.equal(licenceFill("BSD-3-Clause"), GREEN);
for (const id of ["LicenseRef-proprietary", "proprietary", "LicenseRef-llama3.2-community", "CC-BY-NC-4.0"]) {
  assert.notEqual(licenceFill(id), GREEN, id);
}
assert.equal(licenceFill("LicenseRef-not-declared"), "hsl(0 72% 51%)");
assert.equal(licenceFill("GPL-3.0-only"), "hsl(220 70% 50%)");

// Q3-14: nothing resolved -> no mean time to show
assert.deepEqual(mttrText({ mean_time_to_remediate: [0, 0, 0], resolved_count: 0 }), { text: "—", days: null });
assert.deepEqual(mttrText({ mean_time_to_remediate: [0, 0, 0] }), { text: "—", days: null });
assert.equal(mttrText({ mean_time_to_remediate: [0, 0, 5], resolved_count: 2 }).text, "<0.1 days");
assert.equal(mttrText({ mean_time_to_remediate: [2, 12, 0], resolved_count: 1 }).text, "2.5 days");

// Q3-06: the estimate's result is inline (no toast over "Start scan"); a refused start is said under the button
const sidebar = fs.readFileSync(path.join(__dirname, "..", "ai-bom-options-sidebar.tsx"), "utf8");
const estimate = sidebar.slice(sidebar.indexOf("const estimateCreditsMutation"), sidebar.indexOf("const startScanMutation"));
assert.ok(!/toast\./.test(estimate.slice(estimate.indexOf("onSuccess"), estimate.indexOf("onError"))),
  "no toast on a successful estimate");
assert.match(sidebar, /disabled=\{!scanInputsValid \|\| startScanMutation\.isPending\}/);
assert.match(sidebar, /if \(startScanMutation\.isPending\) return;/);
assert.match(sidebar, /<ScanRequestError message=\{startError\} \/>/);
assert.match(sidebar, /startErrorRef\.current\?\.scrollIntoView/);
assert.match(sidebar, /onError: \(err\) => \{\n\s+setStartError\(handleApiError\(err\)\.message\);/);

// Q3-08: the page passes names to "Risk by Component" and labels Shadow AI rows
const viz = fs.readFileSync(path.join(__dirname, "AiBomVisualizations.tsx"), "utf8");
assert.match(viz, /<RiskHeatmap scores=\{scores\} names=\{componentNames\(findings\)\} \/>/);
assert.match(viz, /assetTypeLabel\(f\.asset_type\)/);
assert.ok(!/`\$\{k\}: \$\{String\(v\)\}`/.test(viz), "no stored control key on a Shadow AI row");

console.log("aibomStg3.test.ts: ok");
