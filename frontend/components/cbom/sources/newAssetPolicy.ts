// Scan new assets automatically (Review & Run): the settings card's form values, the PUT body it sends, the checks
// before a save and the lines it shows. Pure, so it can be tested with tsx. The server applies the same checks
// (backend utilities/cbom_sources/new_assets.py save_policy and the route's body model in routers/cbom_ops.py).

import type {
  CbomNewAssetKind,
  CbomNewAssetPolicyView,
  CbomNewAssetPolicyWrite,
} from "@/utils/api/cbom_ops";

export interface PolicyDraft {
  enabled: boolean;
  kinds: Record<CbomNewAssetKind, boolean>;
  /** the three numbers as typed */
  window: string;
  runCap: string;
  creditCap: string;
  soc: boolean;
}

/** Why an asset was skipped, by code (new_assets.SKIP_CODES); the server's own reason is shown when it sent one. */
const SKIP_TEXT: Record<string, string> = {
  daily_run_cap: "The team's automatic runs today reached the daily limit",
  daily_credit_cap: "This run's credits would pass the daily credit limit for automatic runs",
  insufficient_credits: "Not enough credits: nothing was charged",
  owner_not_member: "The policy's owner is no longer a member of the team",
  never_scan: "On the never-scan list",
  soc_ack_missing: "A network range needs the SOC agreement, and the policy has none",
  network_stopped: "Network scanning is stopped (Stop all)",
  not_collectable: "Its source cannot be collected now",
  source_removed: "Its source was deleted before the automatic run",
  asset_removed: "Removed from the fleet inventory before it was scanned",
  expired: "Not scanned within 24 hours of being found",
  policy_off: "Automatic runs for this kind of new asset were switched off",
};

const fmt = (n: number) => Number(n).toLocaleString("en-US", { maximumFractionDigits: 2 });

/** The form's starting values: the saved policy, or the defaults while the team has none. */
export function policyDraft(view: CbomNewAssetPolicyView): PolicyDraft {
  const p = view.policy;
  const kinds = {} as Record<CbomNewAssetKind, boolean>;
  for (const k of view.kinds) kinds[k.key] = p.kinds.includes(k.key);
  return { enabled: p.enabled, kinds, window: String(p.coalesce_minutes), runCap: String(p.daily_run_cap),
    creditCap: String(p.daily_credit_cap), soc: p.soc_ack };
}

const ticked = (d: PolicyDraft, view: CbomNewAssetPolicyView): CbomNewAssetKind[] =>
  view.kinds.filter((k) => k.available && d.kinds[k.key]).map((k) => k.key);

/** The master switch. Turned on with no kind ticked, it ticks every kind this server offers (the user then saves). */
export function setEnabled(d: PolicyDraft, on: boolean, view: CbomNewAssetPolicyView): PolicyDraft {
  if (!on || ticked(d, view).length > 0) return { ...d, enabled: on };
  const kinds = { ...d.kinds };
  for (const k of view.kinds) if (k.available) kinds[k.key] = true;
  return { ...d, enabled: on, kinds };
}

/** The PUT body, with the version read. The SOC agreement is sent only when it changed, so a save never re-stamps
 * who agreed and when; a kind this server no longer offers is not sent (the server would refuse it). */
export function policyBody(d: PolicyDraft, view: CbomNewAssetPolicyView): CbomNewAssetPolicyWrite {
  return {
    enabled: d.enabled,
    kinds: ticked(d, view),
    coalesce_minutes: Number(d.window.trim()),
    daily_run_cap: Number(d.runCap.trim()),
    daily_credit_cap: Number(d.creditCap.trim()),
    ...(d.soc !== view.policy.soc_ack ? { soc_ack: d.soc } : {}),
    expected_version: view.policy.row_version,
  };
}

/** The first problem with the form, in words; null when it can be saved. */
export function validate(d: PolicyDraft, view: CbomNewAssetPolicyView): string | null {
  if (d.enabled && ticked(d, view).length === 0) return "Choose at least one kind of new asset to turn automatic runs on.";
  const whole = (raw: string, name: string, lim: { min: number; max: number }) => {
    const v = raw.trim();
    const n = Number(v);
    return /^\d+$/.test(v) && n >= lim.min && n <= lim.max ? null
      : `${name}: use a whole number from ${lim.min} to ${lim.max}.`;
  };
  const err = whole(d.window, "Minutes between automatic runs of a source", view.limits.coalesce_minutes)
    ?? whole(d.runCap, "Automatic runs per day", view.limits.daily_run_cap);
  if (err) return err;
  const c = d.creditCap.trim();
  const lim = view.limits.daily_credit_cap;
  if (!/^\d+(\.\d{1,2})?$/.test(c) || Number(c) < lim.min || Number(c) > lim.max) {
    return `Credits per day for automatic runs: use a number from ${fmt(lim.min)} to ${fmt(lim.max)}.`;
  }
  return null;
}

/** A human line for a skipped decision: the server's reason, else the code's text, never the raw code. */
export function skipText(code: string | null | undefined, reason: string | null | undefined): string {
  if (reason) return reason;
  return code && Object.prototype.hasOwnProperty.call(SKIP_TEXT, code) ? SKIP_TEXT[code] : "Skipped";
}

/** Today's use of the caps, in the team's time zone. */
export function todayLine(t: CbomNewAssetPolicyView["today"]): string {
  return `${t.runs} of ${t.daily_run_cap} runs · ${fmt(t.credits)} of ${fmt(t.daily_credit_cap)} credits today (${t.timezone})`;
}
