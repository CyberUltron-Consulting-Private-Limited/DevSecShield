/**
 * Pre-staging QA 3, N16: a code scan's risk score sat about 2,700 lines down the results page. The page now opens on a
 * "Scan summary" with the same seven tiles (KpiTile over KPI_TILES) and the same API values (card_data, Rule P) as a
 * Sources run's summary; the dashboard charts below leave their own tiles out, so each figure is shown once.
 * Run (frontend/): npx --yes tsx@4.23.15 components/cbom/results/views/scanSummaryKpis.test.ts
 */
import "../__tests__/cssStub";
import assert from "node:assert/strict";
import { test } from "node:test";

import { renderCodeMode } from "../__tests__/codeModeRender";
import { CODE_DASHBOARD } from "../__tests__/codeModeFixture";
import { KPI_TILES } from "../CbomDashboardCharts";

test("the code scan opens on its summary tiles, before every other section", () => {
  const html = renderCodeMode();
  const at = html.indexOf('data-testid="code-summary-kpis"');
  assert.ok(at > 0, "no scan summary");
  for (const later of ['data-testid="code-posture-heading"', 'id="bom-findings"']) {
    const i = html.indexOf(later);
    if (i >= 0) assert.ok(at < i, `${later} comes before the summary`);
  }
  assert.ok(at < html.indexOf("Risk score"), "the first risk score on the page is the summary's");
});

test("the summary's tiles carry the API's card_data values, each figure once", () => {
  const html = renderCodeMode();
  const c = CODE_DASHBOARD.card_data;
  for (const tile of KPI_TILES) {
    const id = `data-testid="code-kpi-${tile.key}"`;
    assert.equal(html.split(id).length - 1, 1, tile.key);
    const v = tile.value(c);
    const text = typeof v === "number" ? v.toLocaleString() : v;
    const cell = html.slice(html.indexOf(id), html.indexOf(id) + 2000);
    assert.ok(cell.includes(`>${text}<`), `${tile.key}: ${text}`);
  }
  // the dashboard charts no longer repeat the tiles: one "Risk score" tile label on the page
  assert.equal(html.split(">Risk score<").length - 1, 1);
});

// with #528's N9 tones: an unscored or unjudged figure is grey (zinc) on the code-scan summary too, never teal or blue
test("unscored risk and unjudged readiness render zinc on the scan summary", async () => {
  const { renderToStaticMarkup } = await import("react-dom/server");
  const React = await import("react");
  const { ScanSummaryKpis } = await import("./SummaryKpis");
  const dashboard = {
    ...CODE_DASHBOARD,
    card_data: { ...CODE_DASHBOARD.card_data, risk_score: null, risk_grade: null, risk_posture_status: "not_scored",
                 quantum_readiness_score: null },
  } as typeof CODE_DASHBOARD;
  const html = renderToStaticMarkup(React.createElement(ScanSummaryKpis, { dashboard }));
  for (const key of ["avg_risk", "ready"]) {
    const at = html.indexOf(`data-testid="code-kpi-${key}"`);
    const tile = html.slice(at, at + 400);
    assert.ok(/zinc/.test(tile) && !/teal|blue/.test(tile), `${key}: ${tile}`);
  }
});
