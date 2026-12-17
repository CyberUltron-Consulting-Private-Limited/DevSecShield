// staging QA round 4 R3-08 / PR #558 review M2-M3: the source name rule decides every case of the shared contract
// (contracts/cbom/source_names.json: the reviewer's 29 probes and ours) as the backend does, with the same constants.
// Run: npx --yes tsx components/cbom/sources/sourceName.test.ts
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { DEFAULT_IGNORABLE, isSourceName, JOINER_SCRIPTS, SOURCE_NAME_MARKS, SOURCE_NAME_MAX } from "./sourceName";

const contract = JSON.parse(fs.readFileSync(path.join(__dirname, "../../../../contracts/cbom/source_names.json"), "utf8")) as {
  max_length: number; max_marks_per_base: number; default_ignorable: [number, number][]; joiner_scripts: [number, number][];
  cases: { name: string; ok: boolean; why: string }[];
};
assert.equal(SOURCE_NAME_MAX, contract.max_length);
assert.equal(SOURCE_NAME_MARKS, contract.max_marks_per_base);
assert.deepEqual(DEFAULT_IGNORABLE.map((r) => [...r]), contract.default_ignorable);
assert.deepEqual(JOINER_SCRIPTS.map((r) => [...r]), contract.joiner_scripts);
assert.ok(contract.cases.length >= 50);
for (const c of contract.cases) assert.equal(isSourceName(c.name), c.ok, `${JSON.stringify(c.name)}: ${c.why}`);

// the ranges are Unicode's Default_Ignorable_Code_Point (the engine's own property, as far as its Unicode version
// lists it): every listed code point is one, and every one up to U+E0FFF is listed
const ignorable = /^\p{Default_Ignorable_Code_Point}$/u;
const listed = (code: number) => DEFAULT_IGNORABLE.some(([lo, hi]) => lo <= code && code <= hi);
for (let code = 0; code <= 0xe0fff; code += 1) {
  if (code >= 0xd800 && code <= 0xdfff) continue;
  const ch = String.fromCodePoint(code);
  if (ignorable.test(ch)) assert.ok(listed(code), `U+${code.toString(16)} is default-ignorable but not listed`);
}
console.log("sourceName: ok");
