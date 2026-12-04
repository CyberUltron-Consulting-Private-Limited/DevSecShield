/**
 * Staging QA stg3 item 14 of lane four: the team CBOM dashboard's "Certificates" card read 161 while D8 read "155 unique certificates".
 * They count different things: the card counts certificate rows (one per scan or source that read a certificate, a
 * served chain's certificates included), D8 the unique current certificates (one per certificate, a certificate the
 * provider deleted left out). The card now says what it counts and its tip points to D8's number.
 * Run: npx --yes tsx components/cbom/dashboardCertLabel.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { INFO_TIPS } from "@/content/infotips/all";

const page = fs.readFileSync(path.join(__dirname, "../../app/[team_id]/cbom/page.tsx"), "utf8");
assert.ok(page.includes('Certificate occurrences <InfoTip id="cbom.kpi.certificates" />'), "the card names what it counts");
const tip = INFO_TIPS["cbom.kpi.certificates"];
assert.match(tip.what, /occurrence/i);
assert.match(tip.what, /D8/);
assert.match(tip.what, /unique/i);
console.log("dashboard certificate label tests passed");
