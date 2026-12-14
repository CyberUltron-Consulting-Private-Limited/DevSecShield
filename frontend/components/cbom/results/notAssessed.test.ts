/**
 * Review 6108374811 of #505: a CBOM scan (or Sources run) with nothing to judge reads "Not assessed" with the reason
 * on the Scans table, the team tile and the results card, never "0 · A · Low risk" beside "Crypto assets 0". The
 * backend sends `risk_posture_status: "not_assessed"` and `risk_not_assessed_reason` (the Board Report's rule).
 * Run (frontend/): npx --yes tsx@4.23.15 --test components/cbom/results/notAssessed.test.ts
 */
import "./__tests__/cssStub";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { KPI_TILES, riskScoreHint, riskScoreText } from "./CbomDashboardCharts";
import { matchesRiskTier, mergeResultRows, riskNotAssessed, riskNote, riskScoreCell, tierRiskScore } from "./resultRows";

const REASON = "The scan inventoried no cryptographic assets.";
type Scan = NonNullable<Parameters<typeof mergeResultRows>[0]>[number];
type Card = Parameters<typeof riskScoreText>[0];

const scan = (extra: Record<string, unknown>): Scan => ({
  id: 9502, title: "empty", created_at: "2026-11-30T07:00:00Z", last_updated: "2026-11-30T07:01:00Z",
  scan_status: "success", risk_data: { total_critical: 0, total_high: 0, total_medium: 0, total_low: 0 },
  average_risk_score: 0, ...extra,
} as unknown as Scan);

test("the Scans table cell says Not assessed and why, and files the row under no risk tier", () => {
  const [row] = mergeResultRows([scan({ risk_score: null, risk_grade: null, risk_label: null, risk_posture: null,
    risk_posture_status: "not_assessed", risk_not_assessed_reason: REASON, risk_unverified: null })], []);
  assert.equal(riskScoreCell(row), "Not assessed");
  assert.equal(riskNotAssessed(row), "The scan inventoried no cryptographic assets");
  assert.equal(riskNote(row), null);
  assert.equal(tierRiskScore(row), null);
  for (const tier of ["critical", "high", "medium", "low"] as const) assert.equal(matchesRiskTier(tierRiskScore(row), tier), false);
  assert.equal(matchesRiskTier(tierRiskScore(row), "all"), true);
  // a scored clean scan (assets, no finding) is still 0 · A, with no reason line
  const [clean] = mergeResultRows([scan({ risk_score: 0, risk_grade: "A", risk_label: "Low risk", risk_posture_status: "scored" })], []);
  assert.equal(riskScoreCell(clean), "0 · A");
  assert.equal(riskNotAssessed(clean), null);
  assert.equal(matchesRiskTier(tierRiskScore(clean), "low"), true);
});

test("the results card says Not assessed and why beside Crypto assets 0", () => {
  const card = { total_crypto_assets: 0, total_crypto_vulnerabilities: 0, total_weak_algorithms: 0, total_quantum_vulnerable: 0,
    total_certificates: 0, total_keys: 0, quantum_readiness_score: 0, quantum_readiness_judged: false, average_risk_score: 0,
    risk_score: null, risk_grade: null, risk_label: null, risk_posture: null, risk_posture_status: "not_assessed",
    risk_not_assessed_reason: REASON } as unknown as Card;
  const tile = KPI_TILES.find((t) => t.key === "avg_risk")!;
  assert.equal(tile.value(card), "Not assessed");
  assert.equal(tile.hint?.(card), "The scan inventoried no cryptographic assets");
  assert.equal(riskScoreText(card), "Not assessed");
  assert.equal(riskScoreHint(card), "The scan inventoried no cryptographic assets");
  // even if an older backend still sent #500's flat 0 / A beside the status
  const stale = { ...card, risk_score: 0, risk_grade: "A", risk_label: "Low risk" } as Card;
  assert.equal(riskScoreText(stale), "Not assessed");
  assert.equal(riskScoreHint(stale), "The scan inventoried no cryptographic assets");
});

test("the team tile and the table cell of the CBOM page print the status and the reason", () => {
  const page = fs.readFileSync(path.resolve(__dirname, "../../../app/[team_id]/cbom/page.tsx"), "utf8");
  assert.match(page, /card\.risk_posture_status === "not_assessed" \? NOT_ASSESSED_TEXT/);
  assert.match(page, /data-testid="cbom-kpi-risk-reason">\{notAssessedReason\(card\)\}/);
  assert.match(page, /data-testid="cbom-risk-not-assessed"/);
  // no green "good grade" icon for a tile without a score: the one tone helper, grey for no score (review 6112258694)
  assert.match(page, /riskTone\(card\.risk_score\)\.icon/);
  // the reason stays on one line in the narrow column, the whole sentence in its hint
  assert.match(page, /truncate[^"]*" data-testid="cbom-risk-not-assessed" title=\{riskNotAssessed\(row\) \?\? undefined\}/);
});
