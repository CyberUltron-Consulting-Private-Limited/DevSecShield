/**
 * Staging QA round 4 lane q1 (frontend parts). N4-01: the run's "Quantum vulnerable" card counts rows (the basis of
 * "Crypto assets", the list row, the chip and ?quantum=true), from the posture route, with the distinct count as its
 * hint; the readiness chart keeps the distinct basis. N4-03 / N4-05: the priority and the two scales in words.
 * N4-06: the dashboard's Top Cryptographic Risks table scrolls sideways at 390 px with a visible affordance.
 * Run: npx --yes tsx components/cbom/results/stg4Q1.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import type { CbomRunPosture, CbomScanDashboardData } from "@/utils/backend_api";
import { KPI_TILES, quantumVulnerableHint } from "./CbomDashboardCharts";
import { applyPostureToDashboard } from "./model";
import { PRIORITY_FORMULA, showsBothScales, TWO_SCALES_NOTE } from "./scales";

// ---- N4-01: staging run #5 (29 rows, 9 distinct) and #54 (288 / 257)
const card = {
  total_crypto_assets: 34, total_weak_algorithms: 0, total_quantum_vulnerable: 9, total_certificates: 0, total_keys: 0,
  quantum_readiness_score: 0, average_risk_score: 0,
} as CbomScanDashboardData["card_data"];
const dashboard = { card_data: card, severity_distribution: {}, quantum_readiness: { quantum_safe: 0, quantum_vulnerable: 9, unknown: 0 } } as unknown as CbomScanDashboardData;
const posture = {
  assets: 14, asset_rows: 34, pqc_classes: { "quantum-vulnerable": 9 }, quantum_vulnerable_rows: 29, pqc_readiness_pct: 0,
  impacts: {},
} as unknown as CbomRunPosture;
const shown = applyPostureToDashboard(dashboard, posture);
assert.equal(shown.card_data.total_quantum_vulnerable, 29, "the card counts rows, as the list row, chip and filter");
assert.equal(shown.card_data.distinct_quantum_vulnerable, 9);
assert.equal(shown.quantum_readiness.quantum_vulnerable, 9, "the readiness chart keeps the distinct basis");
const tile = KPI_TILES.find((t) => t.key === "qv")!;
assert.equal(tile.value(shown.card_data), 29);
assert.equal(tile.hint!(shown.card_data), "9 distinct (the readiness basis)");
assert.equal(quantumVulnerableHint({ ...card, total_quantum_vulnerable: 3, distinct_quantum_vulnerable: 3 }), null);
assert.equal(quantumVulnerableHint(card), null, "a code scan has no distinct count: no hint");
// an older posture (no row count): the class count, as before
const older = applyPostureToDashboard(dashboard, { ...posture, quantum_vulnerable_rows: undefined } as CbomRunPosture);
assert.equal(older.card_data.total_quantum_vulnerable, 9);

// ---- N4-03 / N4-05: words, and the backend PDF prints the same priority formula
assert.match(PRIORITY_FORMULA, /^Priority = impact weight/);
assert.match(PRIORITY_FORMULA, /not the asset's 0-10 risk score/);
const pdf = fs.readFileSync(path.join(__dirname, "../../../../backend/utilities/pdf/cbom_run_pdf.py"), "utf8");
const pdfFormula = pdf.replace(/"\s*\n\s*"/g, ""); // the Python literal is split over lines
assert.ok(pdfFormula.includes(PRIORITY_FORMULA.replace(/×/g, "x")), "the run PDF prints the page's formula");
assert.match(TWO_SCALES_NOTE, /Impact \(Critical to Low\) is the finding's severity today/);
assert.match(TWO_SCALES_NOTE, /Quantum risk \(Q1 Critical to Q4 Low, Q0 Unknown\) is how urgently/);
assert.equal(showsBothScales(true, true), true);
assert.equal(showsBothScales(true, false), false);
const table = fs.readFileSync(path.join(__dirname, "RunFindingsTable.tsx"), "utf8");
assert.match(table, /showsBothScales\(show\("impact"\), show\("qgrade"\)\)[\s\S]{0,200}run-results-scales-note/);
const dialog = fs.readFileSync(path.join(__dirname, "RunFindingDialog.tsx"), "utf8");
assert.match(dialog, /run-finding-scales-note/);
assert.match(dialog, /Priority \{priority\} \(ranking\)/);
const top = fs.readFileSync(path.join(__dirname, "views/TopRisksSummary.tsx"), "utf8");
assert.match(top, /\{PRIORITY_FORMULA\}/);

// ---- N4-06: the dashboard's top risks table keeps its width and scrolls sideways, with a visible hint on a phone
const page = fs.readFileSync(path.join(__dirname, "../../../app/[team_id]/cbom/page.tsx"), "utf8");
const block = page.slice(page.indexOf("Top Cryptographic Risks <InfoTip"), page.indexOf("// ─── Main Page"));
assert.match(block, /data-testid="cbom-top-risks-scroll-hint"[^>]*>\s*Scroll sideways for every column/);
assert.match(block, /className="[^"]*sm:hidden[^"]*" data-testid="cbom-top-risks-scroll-hint"/);
assert.match(block, /<Table className="min-w-max">/, "the header keeps its width (never clipped)");
assert.match(block, /<ScrollBar orientation="horizontal" \/>/);
assert.match(block, /overflow-visible/, "the inner table container does not clip: the scroll area scrolls");

console.log("stg4Q1: ok");
