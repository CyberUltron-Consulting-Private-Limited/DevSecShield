/**
 * Unit & DOM tests for DastOtpChallengeCard (Bug #3: failed state + 409 otp_expired server lock)
 * and DAST scan page polling/mounting during `pending` and `started` (Bug #4).
 * Run (frontend/): npx --yes tsx --test components/dast/__tests__/DastOtpChallengeCard.test.ts
 */
import { dom } from "@/components/cbom/sources/fleet/testing/dom";
import {
  FakeApi,
  button,
  byId,
  click,
  settle,
  spyToasts,
  text,
  type,
} from "@/components/cbom/sources/fleet/testing/harness";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { after, afterEach, test } from "node:test";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";

import { TooltipProvider } from "@/components/ui/tooltip";
import type { DastOtpChallenge } from "@/utils/backend_api";
import { DastOtpChallengeCard } from "../DastOtpChallengeCard";

let activeClient: QueryClient | null = null;
let activeRoot: Root | null = null;

async function unmountCard() {
  if (activeRoot) {
    const r = activeRoot;
    await act(async () => r.unmount());
    activeRoot = null;
  }
  document.body.innerHTML = "";
  activeClient?.clear();
  activeClient = null;
}

afterEach(async () => {
  await unmountCard();
});

after(() => {
  dom.window.close();
});

async function mountCard(challenge: DastOtpChallenge) {
  const host = document.createElement("div");
  document.body.appendChild(host);
  activeRoot = createRoot(host);
  activeClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: Infinity },
      mutations: { retry: false, gcTime: Infinity },
    },
  });
  await act(async () => {
    activeRoot?.render(
      createElement(
        QueryClientProvider,
        { client: activeClient! },
        createElement(
          TooltipProvider,
          null,
          createElement(DastOtpChallengeCard, { teamId: 7, scanId: 42, challenge }),
        ),
      ),
    );
  });
  await settle();
  return activeClient;
}

test("failed challenge renders an error alert and never falls through to verifying spinner", async () => {
  await mountCard({
    challenge_id: "ch-failed-1",
    status: "failed",
    prompt_hint: "Enter OTP sent to ***4991",
    attempt: 2,
    max_attempts: 2,
  });

  const alertEl = document.querySelector('[data-testid="dast-live-otp-failed"]');
  assert.ok(alertEl, "expected dast-live-otp-failed alert to render");
  assert.equal(alertEl.getAttribute("role"), "alert");
  assert.match(alertEl.textContent ?? "", /OTP verification failed/i);
  assert.equal(document.querySelector('[data-testid="dast-live-otp-verifying"]'), null);
  assert.equal(document.querySelector('[data-testid="dast-live-otp-input"]'), null);
  assert.ok(!text().includes("Verifying OTP with target application"));
});

test("409 otp_expired locks the form into expired state immediately (clock-skew resilience)", async () => {
  const toasts = spyToasts();
  const api = new FakeApi()
    .on("post", /^\/7\/dast\/scan\/42\/otp$/, {
      status: 409,
      data: {
        code: "otp_expired",
        detail: "This OTP challenge has expired. Please re-run the scan.",
      },
    });
  api.install();

  // Client clock still thinks 120s remain, while server rejects with 409 otp_expired.
  const futureIso = new Date(Date.now() + 120_000).toISOString();
  await mountCard({
    challenge_id: "ch-skew-1",
    status: "waiting",
    prompt_hint: "Enter OTP",
    expires_at: futureIso,
    attempt: 1,
    max_attempts: 2,
  });

  const input = byId<HTMLInputElement>("dast-live-otp-input");
  await type(input, "654321");
  await click(button(/Submit OTP/));
  await settle(60);

  assert.equal(api.calls("post", /^\/7\/dast\/scan\/42\/otp$/).length, 1);
  assert.equal(document.querySelector('[data-testid="dast-live-otp-input"]'), null, "form must lock out after 409 otp_expired");
  assert.equal(document.querySelector('[data-testid="dast-live-otp-submit"]'), null);
  const expiredEl = document.querySelector('[data-testid="dast-live-otp-expired"]');
  assert.ok(expiredEl, "expected expired state message after 409 otp_expired");
  assert.match(expiredEl.textContent ?? "", /expired/i);
  assert.ok(toasts.some((t) => t.kind === "error" && /expired/i.test(t.message)));
});

test("submitted challenge renders verifying spinner, and verified/superseded unmount cleanly", async () => {
  await mountCard({
    challenge_id: "ch-sub-1",
    status: "submitted",
  });
  assert.ok(document.querySelector('[data-testid="dast-live-otp-verifying"]'));
  await unmountCard();

  await mountCard({
    challenge_id: "ch-ver-1",
    status: "verified",
  });
  assert.equal(document.querySelector('[data-testid="dast-live-otp-card"]'), null);
});

test("DAST scan page polls at 2_000ms during pending/started and mounts OTP card during pending", () => {
  const pagePath = join(__dirname, "..", "..", "..", "app", "[team_id]", "dast", "[scan_id]", "page.tsx");
  const src = readFileSync(pagePath, "utf8");

  assert.match(
    src,
    /st === "pending"\s*\|\|[\s\S]*?return 2_000;/,
    "pending scans must poll at 2_000ms instead of 6_000ms",
  );
  assert.match(
    src,
    /const isInProgress = scan_status === "pending" \|\| scan_status === "started";/,
  );
  assert.match(
    src,
    /const otpChallenge = isInProgress \? scanInfo\?\.otp_challenge : undefined;/,
    "DastOtpChallengeCard must mount during both pending and started when otp_challenge is present",
  );
});
