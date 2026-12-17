/**
 * Staging QA stg4 N7: integration save errors are shown under the field they name, without the raw "url:" prefix
 * (the toast stays, with the same text).
 * Run: npx --yes tsx components/integrations/fieldError.test.ts
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { detailOf, fieldErrorOf } from "./fieldError";

const JIRA = ["url", "email", "api_token", "project_key", "issue_type"];
assert.deepEqual(
  fieldErrorOf("url: 10.0.0.5 resolves to a private address; an operator can allow it in INTEGRATION_ALLOWED_PRIVATE on the ZeroShield server", JIRA),
  { field: "url", message: "10.0.0.5 resolves to a private address; an operator can allow it in INTEGRATION_ALLOWED_PRIVATE on the ZeroShield server" });
assert.deepEqual(fieldErrorOf("url: localhost is this server (loopback), which is never allowed", JIRA),
  { field: "url", message: "Localhost is this server (loopback), which is never allowed" });
assert.deepEqual(fieldErrorOf("URL must start with https://", JIRA), { field: "url", message: "URL must start with https://" });
assert.deepEqual(fieldErrorOf("api_token: re-enter the Jira API token; a stored token is never sent to a changed Jira URL or account", JIRA),
  { field: "api_token", message: "Re-enter the Jira API token; a stored token is never sent to a changed Jira URL or account" });
assert.deepEqual(fieldErrorOf("config.url: must be https", ["url"]), { field: "url", message: "Must be https" });
// a prefix that names no field of the form, or none: the whole form's message, as written
assert.deepEqual(fieldErrorOf("row_version: the settings changed; reload", JIRA),
  { field: null, message: "row_version: the settings changed; reload" });
assert.deepEqual(fieldErrorOf("Jira is not set up", JIRA), { field: null, message: "Jira is not set up" });
assert.equal(fieldErrorOf(null, JIRA), null);
assert.equal(detailOf({ response: { data: { detail: "x" } } }), "x");
assert.equal(detailOf(new Error("boom")), null);

// both forms show the field error under the field and keep a toast
for (const file of ["JiraCard.tsx", "IntegrationsPage.tsx"]) {
  const src = fs.readFileSync(path.join(__dirname, file), "utf8");
  assert.match(src, /fieldErrorOf\(/, file);
  assert.match(src, /error=\{fieldError\?\.field === /, file);
  assert.match(src, /toast\.error\(/, file);
}
console.log("fieldError tests passed");
