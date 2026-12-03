/**
 * Staging QA stg3 item 13 of lane four: on Sources > Network TLS at 1366 px the Network appliances card sits in a half-width column and
 * its table was clipped (the Actions column cut to "Ac"). The table now has five columns (the vendor under the name),
 * the actions column stays pinned at the right edge of its scroll container, and buttons are named.
 * Run: npx --yes tsx components/cbom/sources/appliancesLayout.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const src = fs.readFileSync(path.join(__dirname, "AppliancesSection.tsx"), "utf8");
const heads = src.match(/<TableHead\b/g) ?? [];
assert.equal(heads.length, 5, "five columns: name and vendor, targets, node, test, actions");
assert.ok(src.includes('data-testid="appliances-scroll"') && src.includes("overflow-x-auto"), "the table scrolls inside its card");
assert.ok((src.match(/sticky right-0/g) ?? []).length >= 2, "the actions header and cells stay visible at the right edge");
assert.ok(src.includes('aria-label={`Test ${s.name}`}') && src.includes('aria-label={`Delete ${s.name}`}'), "named buttons");
console.log("appliances layout tests passed");
