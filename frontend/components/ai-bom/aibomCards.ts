/**
 * The AI BOM results card's and list tile's words for governance readiness, unlicensed assets and remediation
 * progress (pre-staging QA round 3: N4, N19). The numbers come from the backend (Rule P); this only words them.
 *
 * N4: "Governance Ready 35.3%" in green (assets with a licence and a card) sat beside the PDF's regulatory checks at
 * 0% pass and 26 fails. The backend now sends one basis, the regulatory checks' pass / (pass + fail) over the
 * frameworks that bind the team (backend aibom_applicability.readiness), the number the PDF prints. Never green while
 * a check fails; grey when nothing was decided.
 * N19: "0/17 findings resolved" with no flag raised: the progress counts flagged rows only.
 */

export type ReadinessCounts = {
  score?: number | null;
  pass?: number;
  fail?: number;
  needs_evidence?: number;
  frameworks?: string[];
  basis?: string;
};

export type ReadinessCard = {
  governance_readiness_score?: number | null;
  governance_readiness?: ReadinessCounts | null;
};

export type Tone = { box: string; icon: string };

const TONES: Record<"green" | "amber" | "red" | "grey", Tone> = {
  green: { box: "bg-green-500/15 dark:bg-green-500/10", icon: "text-green-500" },
  amber: { box: "bg-amber-500/15 dark:bg-amber-500/10", icon: "text-amber-500" },
  red: { box: "bg-red-500/15 dark:bg-red-500/10", icon: "text-red-500" },
  grey: { box: "bg-zinc-500/15 dark:bg-zinc-500/10", icon: "text-zinc-500" },
};

const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** "35.3%", or "n/a" when no check was decided (no pass, no fail). */
export function readinessText(card: ReadinessCard | null | undefined): string {
  const s = card?.governance_readiness_score;
  return isNum(s) ? `${s}%` : "n/a";
}

/** Green only when every decided check passes and the score is at least 70; amber from 40; red below; grey without a
 * score. A failing check is never green. */
export function readinessTone(card: ReadinessCard | null | undefined): Tone {
  const s = card?.governance_readiness_score;
  if (!isNum(s)) return TONES.grey;
  const failing = (card?.governance_readiness?.fail ?? 0) > 0;
  if (s >= 70 && !failing) return TONES.green;
  if (s >= 40) return TONES.amber;
  return TONES.red;
}

/** "0 pass · 26 fail · 62 need evidence (regulatory checks)", the PDF's sums; null from an older backend. */
export function readinessHint(card: ReadinessCard | null | undefined): string | null {
  const r = card?.governance_readiness;
  if (!r) return null;
  return `${r.pass ?? 0} pass · ${r.fail ?? 0} fail · ${r.needs_evidence ?? 0} need evidence (regulatory checks)`;
}

/** "4 no licence declared, 1 model licence unknown" (why each unlicensed asset counts), then the libraries whose
 * licence the offline manifest did not resolve ("licence unknown: 2", not unlicensed). null when there is nothing. */
export function unlicensedHint(card: {
  unlicensed_reasons?: Record<string, number> | null;
  total_licence_unknown_assets?: number | null;
} | null | undefined): string | null {
  const parts = Object.entries(card?.unlicensed_reasons ?? {})
    .filter(([, n]) => isNum(n) && n > 0)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([why, n]) => `${n} ${why}`);
  const unknown = card?.total_licence_unknown_assets;
  if (isNum(unknown) && unknown > 0) parts.push(`library licence unknown: ${unknown}`);
  return parts.length ? parts.join(", ") : null;
}

/** The remediation line: "2/6 flagged findings resolved", or, with nothing flagged, "No flagged findings to resolve
 * (17 assets inventoried)" — never "0/17 findings resolved" over clean inventory. */
export function remediationText(r: {
  total_findings?: number | null;
  total_fixed?: number | null;
  total_inventoried?: number | null;
} | null | undefined): string {
  const total = r?.total_findings ?? 0;
  if (!total) {
    const inv = r?.total_inventoried;
    return `No flagged findings to resolve${isNum(inv) ? ` (${inv} asset${inv === 1 ? "" : "s"} inventoried)` : ""}`;
  }
  return `${r?.total_fixed ?? 0}/${total} flagged finding${total === 1 ? "" : "s"} resolved`;
}

/** The progress bar's percentage: fixed / flagged; 0 without a flagged finding. */
export function remediationPercent(r: { total_findings?: number | null; total_fixed?: number | null } | null | undefined): number {
  const total = r?.total_findings ?? 0;
  return total ? ((r?.total_fixed ?? 0) / total) * 100 : 0;
}
