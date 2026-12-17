/**
 * Rule P on the AI BOM scan list: the row, the tile, the filter and the sort read the one 0-100 score the backend
 * sends (`risk_posture`, backend aibom_posture.ai_bom_posture_field / risk_rollup.team_posture), the number the
 * results card and the PDF print, never the 0-10 `average_risk_score`. A partial scan keeps its number with its
 * grade withheld ("—"), as in the PDF.
 * Run (frontend/): npx --yes tsx@4.23.15 --test components/ai-bom/aibomListRisk.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { matchesRiskTier, postureScore, riskCellText } from "../../utils/riskPosture";

const PAGE = path.join(__dirname, "..", "..", "app", "[team_id]", "ai_bom", "page.tsx");

test("a row reads its posture, not the 0-10 average", () => {
  const row = { average_risk_score: 3.1, risk_posture: { score: 88, grade: "F", label: "Critical risk" },
                risk_posture_status: "scored" };
  assert.equal(riskCellText(row), "88 · F");
  assert.equal(postureScore(row), 88);
  assert.ok(matchesRiskTier(postureScore(row), "critical"));
});

test("a partial scan keeps its number and shows the withheld grade", () => {
  const row = { risk_posture: { score: 88, grade: "—", label: "Grade withheld: scan incomplete", band: "withheld" },
                risk_posture_status: "scored" };
  assert.equal(riskCellText(row), "88 · —");
});

test("a failed scan shows no score", () => {
  // a stored row still carries the old 0-10 average; it must not leak into the cell
  const failed = { risk_posture: null, risk_posture_status: "not_scored", average_risk_score: 0 };
  assert.equal(riskCellText(failed), "—");
});

test("the list page no longer renders or filters by average_risk_score", () => {
  const src = fs.readFileSync(PAGE, "utf8");
  assert.ok(!/average_risk_score/.test(src), "average_risk_score is still read by the AI BOM list page");
  assert.match(src, /riskCellText\(conversation\)/);
  assert.match(src, /riskCellText\(card\)/);
  assert.match(src, /postureSortValue\(a\)/);
});

// review 6127363316 of #516 (n1): the table cell said "Not assessed" with no reason; its tooltip now carries the
// reason the row sends (`risk_not_assessed_reason`), as the tile's line under its number does
test("the risk cell's tooltip gives the not-assessed reason", async () => {
  const { riskCellHint } = await import("../../utils/riskPosture");
  const row = { risk_posture: null, risk_posture_status: "not_assessed",
                risk_not_assessed_reason: "The scan found no AI component to judge." };
  assert.equal(riskCellText(row), "Not assessed");
  assert.equal(riskCellHint(row), "The scan found no AI component to judge");
  const src = fs.readFileSync(PAGE, "utf8");
  assert.match(src, /title=\{riskCellHint\(conversation\) \?\? undefined\}>\s*\{riskCellText\(conversation\)\}/);
});
