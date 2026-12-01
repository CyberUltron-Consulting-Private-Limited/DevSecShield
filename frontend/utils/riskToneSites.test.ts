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
