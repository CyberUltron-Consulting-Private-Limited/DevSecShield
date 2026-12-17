import assert from "node:assert/strict";
import { test } from "node:test";

import { percentHalfUp, percentText } from "./percent";

test("m4-1: a percentage rounds half up, as the PDF does", () => {
  assert.equal(percentHalfUp(0.625), 63);
  assert.equal(percentHalfUp(0.285), 29);
  assert.equal(percentHalfUp(0.615), 62);
  assert.equal(percentHalfUp(0.6249), 62);
  assert.equal(percentHalfUp(1), 100);
  assert.equal(percentHalfUp(0), 0);
  assert.equal(percentText(null), "n/a");
  assert.equal(percentText(0.625), "63%");
});
