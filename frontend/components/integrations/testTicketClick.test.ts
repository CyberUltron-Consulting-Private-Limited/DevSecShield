/**
 * PR #548 review m2: a re-click after an unknown outcome re-sends the same click id (the server looks the ticket up
 * first, so a lost answer never becomes a second ticket); a final answer starts a new attempt.
 * Run: npx --yes tsx components/integrations/testTicketClick.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { clickIdFor, keepClickId } from "./testTicketClick";

assert.equal(keepClickId({ status: "uncertain" }), true);
assert.equal(keepClickId({ status: "created" }), false);
assert.equal(keepClickId({ status: "failed" }), false);
assert.equal(keepClickId(null, null), true, "network error: unknown outcome");
assert.equal(keepClickId(null, 502), true);
assert.equal(keepClickId(null, 409), true, "still in flight: the same click");
assert.equal(keepClickId(null, 400), false, "a configuration error is final");
assert.equal(keepClickId(null, 403), false);
let made = 0;
const make = () => `id-${++made}`;
assert.equal(clickIdFor(null, make), "id-1");
assert.equal(clickIdFor("kept", make), "kept");
assert.equal(made, 1);

const button = fs.readFileSync(path.join(__dirname, "TestTicketButton.tsx"), "utf8");
assert.ok(!button.includes("onSettled: () => { clickId.current = null; }"), "the id is no longer dropped after every click");
assert.ok(button.includes("keepClickId("), "the button keeps the id after an unknown outcome");
console.log("test ticket click tests passed");
