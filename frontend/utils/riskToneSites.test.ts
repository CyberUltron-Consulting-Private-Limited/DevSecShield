/**
 * Review of #512 (minor): the SAST list page tones a risk score by the one band table (riskTone, utils/riskPosture.ts),
 * as every tile does: no hard-coded 50 / 30 cuts, and a scan with no score (null) stays grey, never read as 0.
 * Run (frontend/): npx --yes tsx@4.23.15 utils/riskToneSites.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { RISK_TONES, riskTone } from "./riskPosture";

const SAST = path.join(__dirname, "..", "app", "[team_id]", "sast", "page.tsx");

test("the SAST page has no hard-coded risk cuts", () => {
  const src = fs.readFileSync(SAST, "utf8");
  const cuts = src.split("\n").filter((l) => /\b(?:riskScore|score)\s*>=\s*(?:50|30)\b/.test(l));
  assert.deepEqual(cuts, [], "a >= 50 / >= 30 risk cut is left on the SAST page");
  assert.ok(!/postureScore\([^)]*\)\s*\?\?\s*0/.test(src), "a missing score is read as 0");
  assert.match(src, /riskTone\(r\.riskScore\)/, "the top-risky badge uses riskTone");
  assert.match(src, /riskTone\(score\)/, "the conversation dialog's Risk Score tile uses riskTone");
});

test("the tones the two sites now get", () => {
  assert.equal(riskTone(null), RISK_TONES.none);
  assert.equal(riskTone(4), RISK_TONES.low);
  assert.equal(riskTone(55), RISK_TONES.high);
  assert.equal(riskTone(70), RISK_TONES.critical);
});

/**
 * Review 6127363316 of #516 (m4): a team tile whose grade is withheld ("0 · —", a partial zero-component scan among the
 * current ones) or that assessed nothing was toned by its score alone, so it was green. It is grey, as every
 * no-score tile; a tile with a score keeps its band's tone.
 */
const TILE_SITES = [
  ["app", "[team_id]", "ai_bom", "page.tsx"],
  ["app", "[team_id]", "llm", "page.tsx"],
  ["app", "[team_id]", "sbom_sca", "page.tsx"],
  ["app", "[team_id]", "dast", "page.tsx"],
  ["app", "[team_id]", "iac", "page.tsx"],
  ["app", "[team_id]", "mcp", "page.tsx"],
  ["components", "MCPResults.tsx"],
  ["components", "IACResults.tsx"],
].map((p) => path.join(__dirname, "..", ...p));

test("a withheld or not-assessed tile is grey, a scored one keeps its band", async () => {
  const { toneScore } = await import("./riskPosture");
  const withheld = { risk_posture: { score: 0, grade: "—", label: "Grade withheld: scan incomplete", band: "withheld" } };
  assert.equal(toneScore(withheld), null);
  assert.equal(riskTone(toneScore(withheld)), RISK_TONES.none);
  const withheldHigh = { risk_posture: { score: 56, grade: "—", label: "Grade withheld: scan incomplete", band: "withheld" } };
  assert.equal(riskTone(toneScore(withheldHigh)), RISK_TONES.none);
  const notAssessed = { risk_posture_status: "not_assessed", risk_posture: null, risk_not_assessed_reason: "The latest scans found no AI component to judge." };
  assert.equal(riskTone(toneScore(notAssessed)), RISK_TONES.none);
  assert.equal(riskTone(toneScore({ risk_posture: { score: 4, grade: "A", label: "Low risk", band: "low" } })), RISK_TONES.low);
  assert.equal(riskTone(toneScore({ risk_posture: { score: 72, grade: "F", label: "Critical risk", band: "critical" } })), RISK_TONES.critical);
});

test("every team tile tones by toneScore, never by the bare score", () => {
  for (const file of TILE_SITES) {
    const src = fs.readFileSync(file, "utf8");
    assert.ok(!/riskTone\(postureScore\(/.test(src), `${path.basename(path.dirname(file))}/${path.basename(file)} tones a tile by postureScore`);
    assert.match(src, /riskTone\(toneScore\(/, `${path.basename(file)} has no toneScore tile`);
  }
});
