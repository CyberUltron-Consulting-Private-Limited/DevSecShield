/**
 * Staging QA round 2 (D5 AI BOM, live findings): the AI Governance subtitle follows the team's regulatory profile
 * (Q2-08 UI part), licence labels fit the licence chart (N5), and a provider-served model is still a model.
 * Run: npx --yes tsx components/ai-bom/aibomDisplay.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  applicabilityNote,
  bindingCompliance,
  governanceSubtitle,
  isHealthcareBom,
  licenceLabel,
  unnamedModelHint,
  completenessNotice,
  bandChip,
  bandChipGrey,
  cardRiskText,
  headlineScoreText,
  scannersNotFinished,
  candidateList,
} from "./aibomDisplay";
import { inventoryModelNames } from "./modelCardDisplay";

const HEALTH_BOM = {
  metadata: {
    properties: [
      {
        name: "regulatory:disclaimer",
        value: "Regulatory mappings are advisory only; … does not by itself satisfy FDA, EU AI Act, or HIPAA obligations.",
      },
    ],
  },
};
const PLAIN_BOM = {
  metadata: { properties: [{ name: "regulatory:disclaimer", value: "… does not by itself satisfy EU AI Act, NIST AI RMF or RBI" }] },
};

// Q2-08 UI: a bank or an NBFC never reads "Healthcare AI-BOM insights", even for a clinical scan
for (const entity of ["bank", "nbfc", "sfb", "payments_bank", "ucb", "aifi", "credit_info_company"]) {
  for (const bom of [HEALTH_BOM, PLAIN_BOM]) {
    const text = governanceSubtitle(entity, bom);
    assert.ok(!/healthcare/i.test(text), `${entity}: ${text}`);
  }
}
assert.match(governanceSubtitle("bank", PLAIN_BOM), /^Commercial bank AI BOM: /);
assert.match(governanceSubtitle("nbfc", PLAIN_BOM), /^NBFC AI BOM: /);
// an "other" entity with a clinical BOM keeps the healthcare wording; without one it is neutral
assert.match(governanceSubtitle("other", HEALTH_BOM), /^Healthcare AI BOM: /);
assert.match(governanceSubtitle("other", PLAIN_BOM), /^AI BOM: /);
// no declared profile (review 6037909737 M4): nothing filtered, a clinical BOM keeps the healthcare wording
assert.match(governanceSubtitle(undefined, HEALTH_BOM), /^Healthcare AI BOM: /);
assert.match(governanceSubtitle(null, PLAIN_BOM), /^AI BOM: /);
assert.equal(isHealthcareBom(HEALTH_BOM), true);
assert.equal(isHealthcareBom(PLAIN_BOM), false);
assert.equal(isHealthcareBom(undefined), false);

// N5: every licence gets a short, readable axis label; the full id stays available for the tooltip
// QA stg3 Q3-08: the words the PDF uses
assert.equal(licenceLabel("LicenseRef-proprietary"), "Proprietary");
assert.equal(licenceLabel("LicenseRef-llama-community"), "llama community");
assert.equal(licenceLabel("Apache-2.0"), "Apache-2.0");
assert.equal(licenceLabel("NOASSERTION"), "Not asserted");
assert.equal(licenceLabel("LicenseRef-not-declared"), "No licence declared");
const long = licenceLabel("LicenseRef-Mistral-AI-Non-Production-License");
assert.ok(long.length <= 24, long);
assert.ok(long.endsWith("…"), long);
// the findings table's badge uses a shorter label (its title keeps the full id)
assert.ok(licenceLabel("LicenseRef-Mistral-AI-Non-Production-License", 16).length <= 16);
assert.equal(licenceLabel("NOASSERTION", 16), "Not asserted");

// Q2-06: an API model typed external_provider is still counted as a model (component_kind)
const names = inventoryModelNames([
  { component_name: "anthropic.claude-3-5-sonnet-20240620-v1:0", component_type: "external_provider", component_kind: "model" },
  { component_name: "Amazon Bedrock Runtime", component_type: "external_provider", component_kind: "cloud_service" },
  { component_name: "w.safetensors", component_type: "local_model_file", component_kind: "model_file" },
]);
assert.ok(names.has("anthropic.claude-3-5-sonnet-20240620-v1:0"));
assert.ok(!names.has("Amazon Bedrock Runtime"));

// M3: the page keeps only the frameworks that bind the team, like the PDF and the pack
const compliance = { cert_in_aibom: {}, rbi_free_ai: {}, nist_rmf: {}, eu_ai_act_annexIV: {}, sebi_cscrf_aibom: {},
  fda_524b: {}, hipaa: {}, gmlp: {}, disclaimer: "advisory" };
const bank = { regulatory_profile: { entity: "bank", flags: [] }, basis: "Commercial bank in India, not SEBI-regulated",
  binding: ["cert_in_aibom", "rbi_free_ai", "nist_rmf", "eu_ai_act_annexIV"],
  not_applicable: [{ framework: "fda_524b", label: "FDA Section 524B" }, { framework: "hipaa", label: "HIPAA" },
    { framework: "gmlp", label: "FDA GMLP" }, { framework: "sebi_cscrf_aibom", label: "SEBI CSCRF" }] };
assert.deepEqual(Object.keys(bindingCompliance(compliance, bank) ?? {}).sort(),
  ["cert_in_aibom", "disclaimer", "eu_ai_act_annexIV", "nist_rmf", "rbi_free_ai"]);
assert.equal(bindingCompliance(compliance, null), compliance); // an older backend: unchanged
assert.match(applicabilityNote(bank) ?? "", /Not applicable to it: FDA Section 524B, HIPAA, FDA GMLP, SEBI CSCRF\./);
assert.match(applicabilityNote({ regulatory_profile: null, binding: Object.keys(compliance) }) ?? "",
  /regulated entity not set/);

// #498 round 3: ChatOpenAI() with no model runs the library default: the Models tile says so, never a silent 0
const unnamedBom = {
  metadata: {
    properties: [
      { name: "aibom:model_unnamed_calls", value: "2" },
      { name: "aibom:model_unnamed_library", value: "langchain 0.0.184" },
    ],
  },
};
assert.equal(unnamedModelHint(unnamedBom), "2 calls name no model: library default or configuration (langchain 0.0.184)");
// #498 round 4: the dashboard's split when the card carries it, and a strict count
assert.equal(unnamedModelHint(unnamedBom, { total: 3, unidentified: 2 }), "1 identified + 2 not identified (langchain 0.0.184)");
assert.equal(unnamedModelHint({ metadata: { properties: [{ name: "aibom:model_unnamed_calls", value: "2abc" }] } }), null);
assert.equal(unnamedModelHint(PLAIN_BOM, { total: 2, unidentified: 0 }), null);
assert.equal(
  unnamedModelHint({ metadata: { properties: [{ name: "aibom:model_unnamed_calls", value: "1" }] } }),
  "1 call names no model: library default or configuration",
);
assert.equal(unnamedModelHint(PLAIN_BOM), null);
assert.equal(unnamedModelHint(undefined), null);

// review 6063080163 R4-M2: a scanner that did not finish is said, and the grade withheld
assert.equal(completenessNotice(null), null);
assert.equal(
  completenessNotice({ status: "partial", scanner_errors: "model-ref: RuntimeError (unexpected)", notebooks_unreadable: "a.ipynb" }),
  "Scan incomplete: grade withheld because the model reference scanner did not finish. Compliance verdicts are based " +
    "on an incomplete scan. Notebooks read as raw text (not valid notebooks): a.ipynb.",
);

// review 6063929550 of #498, R5-M2: a partial scan's band chip never reads LOW; customer scanner wording (nit)
assert.deepEqual(bandChip({ risk_band: "withheld", completeness: "partial" }), { label: "GRADE WITHHELD", withheld: true });
assert.deepEqual(bandChip({ risk_band: "low", completeness: "partial" }), { label: "GRADE WITHHELD", withheld: true });
assert.deepEqual(bandChip({ risk_band: "low" }), { label: "LOW", withheld: false });
assert.deepEqual(bandChip({}), { label: "—", withheld: false });
// review 6114092591: nothing to judge reads NOT ASSESSED; a failed scan's headline (nulled, m2) has no number
assert.deepEqual(bandChip({ risk_band: "not_assessed" }), { label: "NOT ASSESSED", withheld: false });
assert.equal(headlineScoreText({ risk_normalized: 42 }), "42/100");
assert.equal(headlineScoreText({ risk_normalized: null }), "—");
assert.equal(headlineScoreText({}), "—");
assert.equal(headlineScoreText({ risk_normalized: 0, risk_band: "not_assessed" }), "—");
// the results card: "Not assessed" with nothing to judge, never 0 · A or N/A
assert.equal(cardRiskText({ risk_posture_status: "not_assessed", risk_score: null, risk_grade: null }), "Not assessed");
assert.equal(cardRiskText({ risk_posture_status: "scored", risk_score: 70, risk_grade: "F" }), "70 · F");
assert.equal(cardRiskText({ risk_posture_status: "not_scored", risk_score: null }), "N/A");
assert.equal(cardRiskText({ risk_score: 12 }), "12");
assert.equal(scannersNotFinished("net-env: RuntimeError (unexpected)"), "the network/endpoint scanner did not finish");
assert.equal(
  scannersNotFinished("net-env: RuntimeError (unexpected); docker: OSError"),
  "the network/endpoint and container scanners did not finish",
);

// review 6066180782 of #498, R7-M1: a model chosen at run time is one model; its candidates are a collapsed list
const forty = Array.from({ length: 40 }, (_, i) => ({ name: `llama3.1:${i + 1}b`, provider: "Ollama" }));
const c40 = candidateList(forty)!;
assert.equal(c40.total, 40);
assert.equal(c40.summary, "40 candidates");
assert.deepEqual(c40.shown.slice(0, 2), ["llama3.1:1b (Ollama)", "llama3.1:2b (Ollama)"]);
assert.equal(c40.shown.length, 10);
assert.equal(c40.more, 30);
assert.equal(c40.all.length, 40);
const mixed = candidateList([{ name: "gpt-4o", provider: "OpenAI" }, { name: "phi3:mini", provider: "Ollama" }])!;
assert.deepEqual(mixed.shown, ["gpt-4o (OpenAI)", "phi3:mini (Ollama)"]);
assert.equal(mixed.more, 0);
assert.equal(candidateList(undefined), null);
assert.equal(candidateList([]), null);
assert.equal(candidateList([{ name: "x" } as unknown as { name: string; provider: string }])?.shown[0], "x (unknown)");

// review 6127363316 of #516 (n3): a failed scan's "Risk by Component" chip ("—", no band) was blue, the Low tone;
// with no band word (failed, not assessed, withheld) the chip is neutral grey, a band keeps its colour
assert.equal(bandChipGrey({}), true);
assert.equal(bandChipGrey({ risk_band: undefined }), true);
assert.equal(bandChipGrey({ risk_band: "not_assessed" }), true);
assert.equal(bandChipGrey({ risk_band: "withheld" }), true);
assert.equal(bandChipGrey({ risk_band: "low", completeness: "partial" }), true);
assert.equal(bandChipGrey({ risk_band: "low" }), false);
assert.equal(bandChipGrey({ risk_band: "critical" }), false);
{
  const viz = fs.readFileSync(path.join(__dirname, "AiBomVisualizations.tsx"), "utf8");
  assert.match(viz, /background: bandChipGrey\(scores\) \? "#71717a" : bandColor\(band\)/,
               "the Risk by Component chip is not grey without a band");
}

console.log("aibomDisplay tests passed");
