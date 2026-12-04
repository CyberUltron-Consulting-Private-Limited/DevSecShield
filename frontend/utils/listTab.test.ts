import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { searchWithTab, tabFromSearch } from "./listTab";

const TABS = ["dashboard", "table"] as const;

test("m4-5: the list tab round-trips through the URL", () => {
  assert.equal(tabFromSearch("?tab=table", TABS, "dashboard"), "table");
  assert.equal(tabFromSearch("", TABS, "dashboard"), "dashboard");
  assert.equal(tabFromSearch("?tab=evil", TABS, "dashboard"), "dashboard");
  assert.equal(searchWithTab("", "table", "dashboard"), "?tab=table");
  assert.equal(searchWithTab("?tab=table&q=x", "dashboard", "dashboard"), "?q=x");
  assert.equal(searchWithTab("?q=x", "table", "dashboard"), "?q=x&tab=table");
});

test("m4-5: the SBOM and CBOM scan lists keep their tab in the URL", () => {
  for (const page of ["app/[team_id]/sbom_sca/page.tsx", "app/[team_id]/cbom/page.tsx"]) {
    const src = readFileSync(join(__dirname, "..", page), "utf8");
    assert.match(src, /tabFromSearch\(window\.location\.search/, page);
    assert.match(src, /rememberTab\(/, page);
  }
});
