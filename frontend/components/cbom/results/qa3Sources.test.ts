/**
 * Pre-staging QA 3 (qa/local3/report.md): the run pages' tones (N9), one asset count (N10), the deleted-source badges
 * (Q101) and the register's reason words (N13).
 * Run (frontend/): npx --yes tsx@4.23.15 --test components/cbom/results/qa3Sources.test.ts
 */
import "./__tests__/cssStub";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { reasonWords } from "../grade/register";
import { KPI_NO_FIGURE_BOX, KPI_TILES } from "./CbomDashboardCharts";
import { deletedSourceNames, runRow } from "./resultRows";
import { NO_FIGURE_TONE, deletedSourcesNote, heroFigures, readinessTone, runAssetCount } from "./views/ResultsHero";

type Card = Parameters<NonNullable<(typeof KPI_TILES)[number]["tone"]>>[0];
type Posture = NonNullable<Parameters<typeof heroFigures>[0]>;

const posture = (extra: Record<string, unknown>): Posture => ({
  assets: 3, asset_rows: 3, pqc_classes: {}, pqc_readiness_pct: null, readiness_basis: { status: "none" },
  hndl_assets: 0, impacts: { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 }, ...extra,
} as unknown as Posture);

const tile = (key: string) => KPI_TILES.find((t) => t.key === key)!;

test("N9: PQC ready n/a and 0 / 0 are grey; a percentage takes the risk band of what is not ready", () => {
  const none = heroFigures(posture({}));
  assert.equal(none.find((f) => f.key === "ready")!.value, "n/a");
  assert.equal(none.find((f) => f.key === "ready")!.tone, NO_FIGURE_TONE);
  assert.equal(none.find((f) => f.key === "crit-high")!.tone, NO_FIGURE_TONE);
  assert.doesNotMatch(none.map((f) => f.tone).join(" "), /teal/);
  assert.match(readinessTone(0), /red/);  // 0 % ready: everything left to do
  assert.match(readinessTone(100), /green/);
  assert.match(readinessTone(56.5), /amber/);
  const crit = heroFigures(posture({ impacts: { Critical: 1, High: 0 } }));
  assert.match(crit.find((f) => f.key === "crit-high")!.tone, /red/);
});

test("N9: the Risk score and Quantum ready tiles are grey without a figure, banded with one, never teal", () => {
  const empty = { quantum_readiness_score: 0, quantum_readiness_judged: false, risk_posture_status: "incomplete" } as unknown as Card;
  assert.equal(tile("ready").tone!(empty), KPI_NO_FIGURE_BOX);
  assert.match(tile("avg_risk").tone!(empty), /zinc/);
  const scored = { quantum_readiness_score: 20, quantum_readiness_judged: true, risk_score: 90, risk_grade: "F",
    risk_posture: { score: 90, grade: "F", label: "Critical risk", band: "critical" }, risk_posture_status: "scored" } as unknown as Card;
  assert.match(tile("ready").tone!(scored), /red/);
  assert.match(tile("avg_risk").tone!(scored), /red/);
  const src = fs.readFileSync(path.join(__dirname, "views", "ResultsHero.tsx"), "utf8");
  assert.doesNotMatch(src, /text-teal/);
});

test("N10: the header counts the run's asset rows, the number the Scans table row shows", () => {
  assert.equal(runAssetCount(posture({ assets: 3, asset_rows: 3 })), 3);
  assert.equal(runAssetCount(posture({ assets: 2, asset_rows: 3 })), 3);  // a certificate at two places: two rows
  assert.equal(heroFigures(posture({ assets: 2, asset_rows: 3 })).find((f) => f.key === "assets")!.value, "3");
  assert.equal(runAssetCount({ assets: 5 } as Posture), 5);  // an older backend
});

test("Q101: a deleted source is badged on the run row and named on the run page, counted nowhere", () => {
  const row = runRow({ kind: "run", id: 1, title: "Sources run #1", scan_status: "success", run_status: "done",
    sources: [{ id: 3, name: "Linux web server", kind: "linux_servers" },
              { id: null, name: "Legacy DMZ appliance", kind: "appliance", deleted: true }] } as never);
  assert.deepEqual(deletedSourceNames(row), ["Legacy DMZ appliance"]);
  const note = deletedSourcesNote(posture({ deleted_sources: [{ name: "Legacy DMZ appliance", assets: 1 }] }));
  assert.match(note ?? "", /1 asset read by a source deleted since \(Legacy DMZ appliance\) is listed .* counted in no figure/);
  assert.equal(deletedSourcesNote(posture({ deleted_sources: [] })), null);
  const page = fs.readFileSync(path.join(__dirname, "..", "..", "..", "app", "[team_id]", "cbom", "page.tsx"), "utf8");
  assert.match(page, /cbom-result-run-deleted-/);
  const table = fs.readFileSync(path.join(__dirname, "RunFindingsTable.tsx"), "utf8");
  assert.match(table, /item\.source_deleted/);
});

test("N13: the register shows the PDF's reason words, never the raw code", () => {
  assert.equal(reasonWords("qv_exceeds_internet", "Quantum-vulnerable, X + Y > Z, reachable from the internet"),
    "Quantum-vulnerable, X + Y > Z, reachable from the internet");
  assert.equal(reasonWords("not_correlated", null, { not_correlated: "The estate could not correlate the asset" }),
    "The estate could not correlate the asset");
  const src = fs.readFileSync(path.join(__dirname, "..", "grade", "RiskRegister.tsx"), "utf8");
  assert.doesNotMatch(src, /humanize\(r\.q_reason\)/);
  assert.doesNotMatch(src, /humanize\(code\)/);
});

test("review 6151400288 M1: the wave board names what only a deleted source read and counts it in no wave", async () => {
  const { deletedWavesNote } = await import("./RunSections");
  assert.equal(deletedWavesNote(0), null);
  assert.match(deletedWavesNote(1) ?? "", /^1 asset read only by a source deleted since keeps its plan and is counted in no wave\.$/);
  assert.match(deletedWavesNote(2) ?? "", /^2 assets .* keep their plan and are counted in no wave\.$/);
  const src = fs.readFileSync(path.join(__dirname, "RunSections.tsx"), "utf8");
  assert.match(src, /!it\.source_deleted && \(c\.wave == null/);
  const view = fs.readFileSync(path.join(__dirname, "views", "RemediationView.tsx"), "utf8");
  assert.match(view, /deletedSource=\{run\.waves\.data\?\.deleted_source\}/);
});
