/**
 * Pre-staging QA round 3 on the AI BOM, SBOM and home pages (frontend): N4, N5, N18, N19.
 *
 * N4  "Governance Ready 35.3%" in green beside the PDF's 0% pass / 26 fails: the card and the list tile read the
 *     backend's one basis (the regulatory checks), never green while a check fails, "n/a" (grey) with nothing decided;
 *     the Unlicensed tile says why each asset counts.
 * N5  "100 · F (unverified)" in red with 0 counted issues: "Unverified · worst case F", grey tile, the number kept.
 * N18 the home RBI CSF and CERT-In stacked bars had no legend and no values.
 * N19 "0/17 findings resolved" with no flag raised: flagged rows only.
 * Run (frontend/): npx --yes tsx@4.23.15 --test components/ai-bom/aibomQa3.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import {
  readinessHint,
  readinessText,
  readinessTone,
  remediationPercent,
  remediationText,
  unlicensedHint,
} from "./aibomCards";
import { RISK_TONES, riskCellHint, riskCellText, riskTone, toneScore } from "../../utils/riskPosture";

const ROOT = path.join(__dirname, "..", "..");
const read = (rel: string) => fs.readFileSync(path.join(ROOT, rel), "utf8");

test("N4: governance readiness is never green while a check fails, and n/a without a decided check", () => {
  const failing = { governance_readiness_score: 75, governance_readiness: { pass: 3, fail: 1, needs_evidence: 9 } };
  assert.notEqual(readinessTone(failing).icon, "text-green-500");
  assert.equal(readinessTone(failing).icon, "text-amber-500");
  const zero = { governance_readiness_score: 0, governance_readiness: { pass: 0, fail: 26, needs_evidence: 62 } };
  assert.equal(readinessText(zero), "0%");
  assert.equal(readinessTone(zero).icon, "text-red-500");
  assert.equal(readinessHint(zero), "0 pass · 26 fail · 62 need evidence (regulatory checks)");
  const allPass = { governance_readiness_score: 100, governance_readiness: { pass: 4, fail: 0 } };
  assert.equal(readinessTone(allPass).icon, "text-green-500");
  const none = { governance_readiness_score: null, governance_readiness: { pass: 0, fail: 0 } };
  assert.equal(readinessText(none), "n/a");
  assert.equal(readinessTone(none).icon, "text-zinc-500");
});

test("N4: the Unlicensed tile says why each asset counts", () => {
  assert.equal(unlicensedHint({ unlicensed_reasons: { "no licence declared": 4, "model licence unknown": 1 },
                                total_licence_unknown_assets: 2 }),
               "1 model licence unknown, 4 no licence declared, library licence unknown: 2");
  assert.equal(unlicensedHint({ unlicensed_reasons: {} }), null);
});

test("N4: the card and the list tile use the helpers, not the green emerald constant", () => {
  const card = read("components/AiBomResults.tsx");
  assert.match(card, /readinessText\(cardData\)/);
  assert.doesNotMatch(card, /`\$\{cardData\.governance_readiness_score\}%`/);
  const list = read("app/[team_id]/ai_bom/page.tsx");
  assert.match(list, /readinessTone\(card\)/);
  assert.doesNotMatch(list, /card\.governance_readiness_score >= 70/);
});

test("N19: remediation counts flagged findings only", () => {
  assert.equal(remediationText({ total_findings: 0, total_fixed: 0, total_inventoried: 17 }),
               "No flagged findings to resolve (17 assets inventoried)");
  assert.equal(remediationText({ total_findings: 6, total_fixed: 2 }), "2/6 flagged findings resolved");
  assert.equal(remediationPercent({ total_findings: 0, total_fixed: 0 }), 0);
  assert.match(read("components/AiBomResults.tsx"), /remediationText\(remediation\)/);
});

test("N5: an unverified-only SBOM reads 'Unverified · worst case F' on a grey tile, the number kept", () => {
  const row = { risk_posture: { score: 100, grade: "F", label: "Critical risk", band: "critical" },
                risk_posture_status: "unverified",
                risk_unverified: { count: 7, worst: "critical", worst_case: { score: 100, grade: "F", label: "Critical risk" } } };
  assert.equal(riskCellText(row), "Unverified · worst case F");
  assert.equal(riskCellHint(row), "100 of 100 · worst case of 7 guessed-version matches");
  assert.equal(riskTone(toneScore(row)), RISK_TONES.none);
  assert.doesNotMatch(riskCellText(row), /Critical/);
});

test("N18: the home RBI CSF and CERT-In bars have a legend and value labels", () => {
  for (const rel of ["components/rbi/RbiCsfRollup.tsx", "components/certin/CertInRollup.tsx"]) {
    const src = read(rel);
    assert.match(src, /<ChartLegend\b/, rel);
    assert.match(src, /<LabelList\b/, rel);
  }
});
