// staging QA round 4 R3-08: the source name rule, the backend's (common.source_name) cases
import assert from "node:assert/strict";

import { isSourceName, SOURCE_NAME_MAX } from "./sourceName";

for (const ok of ["lab-linux-tier1", "qa4-q1-भुगतान-கட்டண", "भुगतान सुरक्षा", "கட்டண சேவை", "Ünïcode 1.0_x", "9lives",
  "ক্ষ‍য", "a".repeat(SOURCE_NAME_MAX)]) {
  assert.ok(isSourceName(ok), ok);
}
for (const bad of ["", " lead", "-dash", "ँmark-first", "a/b", "a<b", "a‮b", "a\u0000b", "emoji 😀", "a‍",
  "x‍‍y".replace("x", " "), "a".repeat(SOURCE_NAME_MAX + 1), "quote'", "tab\tname"]) {
  assert.ok(!isSourceName(bad), JSON.stringify(bad));
}
console.log("sourceName: ok");
