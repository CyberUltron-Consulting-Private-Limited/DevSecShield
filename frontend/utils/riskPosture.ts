/**
 * One risk score for every product (SBOM, DAST, SAST, LLM, AI BOM, CBOM): the 0-100 posture score, its grade and
 * words, as the backend sends it (`risk_posture`, backend/utilities/dashboard/risk_scale.py `posture`, which runs the
 * engine's aibom/src/aibom/score/posture.py). Lists, tiles, filters and the results pages read it from here, so a scan
 * reads the same "56 · D" everywhere, and in its PDF headline.
 *
 * score = min(100, 4 x (10 critical + 5 high + 2 medium + 1 low)), set by the worst severity present: any critical
 * scores at least 70 (F), any high 50-69 (D), any medium 15-49 (B, C), low only at most 14 (A): the grade names the
 * worst severity found, so the filter labels below are true (one Medium is never "Low", eight Lows never "Medium").
 * Grades: A < 15 "Low risk", B 15-29 "Moderate risk", C 30-49 "Elevated risk", D 50-69 "High risk",
 * F 70 or more "Critical risk" (riskPosture.test.ts reads the engine's table and checks these).
 */

export type RiskGrade = "A" | "B" | "C" | "D" | "F";

export interface RiskPosture {
  score: number;
  grade: string;
  label: string;
  band?: string;
  /** the uncapped 10C + 5H + 2M + 1L: the second sort key (4 Highs and 1000 are both 69 · D) */
  weighted?: number;
}

/** The engine's POSTURE_GRADES, highest first: (lowest score of the grade, grade, band word). */
export const RISK_GRADES: readonly { floor: number; grade: RiskGrade; band: string; label: string }[] = [
  { floor: 70, grade: "F", band: "critical", label: "Critical risk" },
  { floor: 50, grade: "D", band: "high", label: "High risk" },
  { floor: 30, grade: "C", band: "elevated", label: "Elevated risk" },
  { floor: 15, grade: "B", band: "moderate", label: "Moderate risk" },
  { floor: 0, grade: "A", band: "low", label: "Low risk" },
];

/** The grade, band and words of a 0-100 score. */
export function gradeOf(score: number): { grade: RiskGrade; band: string; label: string } {
  const g = RISK_GRADES.find((r) => score >= r.floor) ?? RISK_GRADES[RISK_GRADES.length - 1];
  return { grade: g.grade, band: g.band, label: g.label };
}

/** The Risk score filter of the scan lists. Tiers sit on the grade bands. */
export type RiskTier = "all" | "critical" | "high" | "medium" | "low";

export const RISK_TIER_LABELS: Record<Exclude<RiskTier, "all">, string> = {
  critical: "Critical (F, ≥70)",
  high: "High (D, 50–69)",
  medium: "Medium (B–C, 15–49)",
  low: "Low (A, <15)",
};

/** Critical = F (>= 70), High = D (50-69), Medium = C and B (15-49), Low = A (< 15); no score matches only "all". */
export function matchesRiskTier(score: number | null, tier: RiskTier): boolean {
  if (tier === "all") return true;
  if (score == null) return false;
  if (tier === "critical") return score >= 70;
  if (tier === "high") return score >= 50 && score < 70;
  if (tier === "medium") return score >= 15 && score < 50;
  return score < 15;
}

/** The backend's `risk_posture_status`: "scored", "incomplete" (finished but not enough to score: an SBOM with no
 * package inventoried, or only matches on guessed versions), "not_scored" (pending, running, failed) or
 * "not_assessed" (a CBOM that finished with nothing to judge: no cryptographic asset inventoried, or only legacy rows
 * without finding data; the Board Report's NOT ASSESSED, never "0 · A"). */
export type RiskPostureStatus = "scored" | "unverified" | "incomplete" | "not_scored" | "not_assessed";

/** The words of "not_assessed" on every surface, and the reason shown when the backend sent none. */
export const NOT_ASSESSED_TEXT = "Not assessed";
export const NOT_ASSESSED_HINT = "No cryptographic asset inventoried";

type MaybePosture = {
  risk_posture?: RiskPosture | null;
  risk_posture_status?: RiskPostureStatus | string | null;
  /** an SBOM's matches on guessed versions, never in the confirmed score */
  risk_unverified?: { count: number; worst?: string | null; worst_case?: RiskPosture | null; kind?: string | null } | null;
  risk_score?: unknown;
  risk_grade?: unknown;
  risk_label?: unknown;
  /** why a CBOM is "not_assessed" (backend cbom_team_rollup: the Board Report's rule) */
  risk_not_assessed_reason?: string | null;
  /** a team tile only: what it counted (backend risk_rollup.team_posture) */
  risk_posture_scope?: { targets?: number | null; scan_ids?: number[] | null; names?: string[] | null } | null;
} | null | undefined;

const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/**
 * The posture of a list row, a dashboard card or a results card: its `risk_posture`, else the flat `risk_score` +
 * `risk_grade` the CBOM rows carry (PR #500). A `risk_score` without a grade is some older number (the SAST list's
 * weighted sum, the LLM card's 0-10 average) and is never read as the posture. null: no score (an older backend, a
 * scan that did not succeed); the page shows "—".
 */
export function postureOf(item: MaybePosture): RiskPosture | null {
  if (!item) return null;
  // the backend said there is no score (failed, running, cancelled, incomplete): never read a flat field instead
  // (#500's CBOM rows carry flat risk_score / risk_grade; review 6064315680 of #505, finding 4)
  if (item.risk_posture_status === "not_scored" || item.risk_posture_status === "incomplete") return null;
  // nothing was judged: an A here would be an assurance nobody gave (never read #500's flat 0 / A instead)
  if (item.risk_posture_status === "not_assessed") return null;
  const p = item.risk_posture;
  if (p && isNum(p.score)) {
    const score = Math.round(Math.min(100, Math.max(0, p.score)));
    const g = gradeOf(score);
    return { score, grade: p.grade || g.grade, label: p.label || g.label, band: p.band || g.band,
             ...(typeof p.weighted === "number" ? { weighted: p.weighted } : {}) };
  }
  if (isNum(item.risk_score) && typeof item.risk_grade === "string" && item.risk_grade) {
    const score = Math.round(Math.min(100, Math.max(0, item.risk_score)));
    const g = gradeOf(score);
    return { score, grade: item.risk_grade, label: typeof item.risk_label === "string" && item.risk_label ? item.risk_label : g.label, band: g.band };
  }
  return null;
}

/** The 0-100 score a row or a tile shows; null without one. */
export function postureScore(item: MaybePosture): number | null {
  return postureOf(item)?.score ?? null;
}

/** The score a tile is toned by (riskTone): null, so grey, when its grade is withheld ("0 · —", a partial scan) or
 * nothing was assessed; a withheld score is no band (review 6127363316 of #516, m4). */
export function toneScore(item: MaybePosture): number | null {
  // a score that is only the worst case of unverified findings is no confirmed band: grey, never the red of a
  // confirmed Critical (pre-staging QA round 3, N5)
  if (item?.risk_posture_status === "unverified") return null;
  const p = postureOf(item);
  return p && p.band !== "withheld" ? p.score : null;
}

/**
 * The posture the lists' risk filter and sort read: the shown one, or, when an SBOM also has matches on guessed
 * versions, their worst case (`risk_unverified.worst_case`: the confirmed and guessed findings together) when it is
 * higher. 1 confirmed Low + 10 guessed Criticals is shown "4 · A" with its "unverified" note, and is also found under
 * "Critical" and sorted with the F rows (review 6065663183 of #505, 6). null without a score.
 */
export function triagePosture(item: MaybePosture): RiskPosture | null {
  const shown = postureOf(item);
  const w = item?.risk_unverified?.worst_case;
  if (!shown || !w || !isNum(w.score)) return shown;
  const score = Math.round(Math.min(100, Math.max(0, w.score)));
  const weighted = typeof w.weighted === "number" ? w.weighted : undefined;
  const higher = score > shown.score || (score === shown.score && (weighted ?? 0) > (shown.weighted ?? 0));
  if (!higher) return shown;
  const g = gradeOf(score);
  return { score, grade: w.grade || g.grade, label: w.label || g.label, band: w.band || g.band,
           ...(weighted !== undefined ? { weighted } : {}) };
}

/** The 0-100 score the lists filter by (`triagePosture`); null without one. */
export function triageScore(item: MaybePosture): number | null {
  return triagePosture(item)?.score ?? null;
}

/** The status of a row or a card: "incomplete" only when the backend says so; a score is "scored"; else "not_scored". */
export function postureStatus(item: MaybePosture): RiskPostureStatus {
  if (item?.risk_posture_status === "not_assessed") return "not_assessed";
  if (item?.risk_posture_status === "incomplete") return "incomplete";
  if (!postureOf(item)) return "not_scored";
  return item?.risk_posture_status === "unverified" ? "unverified" : "scored";
}

/** The lists' sort value: the triage score (`triagePosture`), then the uncapped weighted sum (4 Highs before 1000 Highs, both 69 · D); -1 without
 * a score, so unscored rows sort last. */
export function postureSortValue(item: MaybePosture): number {
  const p = triagePosture(item);
  if (!p) return -1;
  return p.score * 1e9 + Math.min(Math.max(p.weighted ?? 0, 0), 1e9 - 1);
}

/** What the unverified findings are, by `risk_unverified.kind` (backend risk_scale._UNVERIFIED_WORDS): an SBOM's
 * guessed-version matches, or a CBOM's settings no crypto call is proven to read ("unconfirmed_setting"). */
const UNVERIFIED_WORDS: Record<string, readonly [string, string]> = {
  "": ["guessed-version match", "guessed-version matches"],
  unconfirmed_setting: ["unconfirmed setting", "unconfirmed settings"],
};

/** "unverified: 10 guessed-version matches (worst: Critical)" for an SBOM, "unverified: 1 unconfirmed setting (worst:
 * Critical)" for a CBOM; else null. */
export function riskCellNote(item: MaybePosture): string | null {
  const u = item?.risk_unverified;
  if (!u || !u.count) return null;
  const worst = u.worst ? `${u.worst[0].toUpperCase()}${u.worst.slice(1)}` : "";
  const [one, many] = UNVERIFIED_WORDS[u.kind ?? ""] ?? UNVERIFIED_WORDS[""];
  return `unverified: ${u.count} ${u.count === 1 ? one : many}${worst ? ` (worst: ${worst})` : ""}`;
}

/** What a list cell or a tile shows: "56 · D", "incomplete" for a finished scan that cannot be scored, "Not assessed"
 * for a CBOM with nothing to judge, else "—". Never an A for a scan that failed or did not cover enough. */
export function riskCellText(item: MaybePosture): string {
  const status = postureStatus(item);
  if (status === "not_assessed") return NOT_ASSESSED_TEXT;
  if (status === "incomplete") return "incomplete";
  // only unverified findings: their worst case, never shown as a confirmed "100 · F" (pre-staging QA round 3, N5);
  // the number stays in the hint, the PDF and the sort (Rule P)
  if (status === "unverified") return unverifiedText(postureOf(item));
  return riskScoreText(postureOf(item));
}

/** The line under a tile's number: "of 100 · High risk", the reason for "incomplete", or null. */
export function riskCellHint(item: MaybePosture): string | null {
  const status = postureStatus(item);
  if (status === "not_assessed") return notAssessedReason(item);
  if (status === "incomplete") return "Scan incomplete: not enough to score";
  const note = riskCellNote(item);
  if (status === "unverified") {
    const u = item?.risk_unverified;
    const [one, many] = UNVERIFIED_WORDS[u?.kind ?? ""] ?? UNVERIFIED_WORDS[""];
    const n = u?.count;
    const what = typeof n === "number" && n > 0 ? `${n} ${n === 1 ? one : many}` : many;
    const p = postureOf(item);
    return `${p ? `${p.score} of 100 · ` : ""}worst case of ${what}`;
  }
  const hint = riskScoreHint(postureOf(item));
  return note && hint ? `${hint} · ${note}` : hint ?? note;
}

/** Under a team tile: "latest scan of 3 targets", what the score counted (`risk_posture_scope`: the latest successful
 * scan of each repository and branch, upload, URL, model or server). null without a score or from an older backend. */
export function riskScopeText(item: MaybePosture): string | null {
  const n = item?.risk_posture_scope?.targets;
  if (!isNum(n) || n < 1 || !postureOf(item)) return null;
  return `latest scan of ${n} ${n === 1 ? "target" : "targets"}`;
}

const SCOPE_NAMES_SHOWN = 12;

/** The scans a team tile counted, by title, for its tooltip: "payments-api.zip, web-shop.zip, and 3 more". */
export function riskScopeNames(item: MaybePosture): string | null {
  const scope = item?.risk_posture_scope;
  const all = (scope?.names ?? []).filter((n) => typeof n === "string" && n.trim());
  if (!all.length || riskScopeText(item) === null) return null;
  // the API lists one name per scan id; the tooltip prints the first SCOPE_NAMES_SHOWN
  const names = all.slice(0, SCOPE_NAMES_SHOWN);
  const more = (isNum(scope?.targets) ? scope.targets : all.length) - names.length;
  return `Counted: ${names.join(", ")}${more > 0 ? `, and ${more} more` : ""}`;
}

/** Why a "not_assessed" row, card or tile has no score: the backend's sentence without its full stop ("The scan
 * inventoried no cryptographic assets"), else "No cryptographic asset inventoried". */
export function notAssessedReason(item: MaybePosture): string {
  const said = typeof item?.risk_not_assessed_reason === "string" ? item.risk_not_assessed_reason.trim() : "";
  return said ? said.replace(/\.$/, "") : NOT_ASSESSED_HINT;
}

/** "Unverified · worst case F": a score that is only the worst case of unverified findings (an SBOM's guessed-version
 * matches, a CBOM's unconfirmed settings), the words the PDF prints (backend report_branding.unverified_headline). */
export function unverifiedText(p: RiskPosture | null): string {
  return p ? `Unverified · worst case ${p.grade}` : "—";
}

/** "56 · D" for a table cell or a tile; "—" without a score. */
export function riskScoreText(p: RiskPosture | null): string {
  return p ? `${p.score} · ${p.grade}` : "—";
}

/** "of 100 · High risk" under a tile's number; null without a score. */
export function riskScoreHint(p: RiskPosture | null): string | null {
  return p ? `of 100 · ${p.label}` : null;
}

export type RiskTone = { box: string; icon: string; fill: string };

/** The tile tones, one per band of the one band table (RISK_TIER_LABELS, matchesRiskTier): Low (A, 0-14) green,
 * Medium (B-C, 15-49) amber, High (D, 50-69) orange, Critical (F, 70-100) red; no score ("incomplete", "—", "N/A",
 * "Not assessed") neutral grey, never green (review 6112258694 of #505). */
export const RISK_TONES: Readonly<Record<Exclude<RiskTier, "all"> | "none", RiskTone>> = {
  critical: { box: "bg-red-500/15 dark:bg-red-500/10", icon: "text-red-500", fill: "#dc2626" },
  high: { box: "bg-orange-500/15 dark:bg-orange-500/10", icon: "text-orange-500", fill: "#ea580c" },
  medium: { box: "bg-amber-500/15 dark:bg-amber-500/10", icon: "text-amber-500", fill: "#f59e0b" },
  low: { box: "bg-green-500/15 dark:bg-green-500/10", icon: "text-green-500", fill: "#22c55e" },
  none: { box: "bg-zinc-500/15 dark:bg-zinc-500/10", icon: "text-zinc-500", fill: "#71717a" },
};

/** A tile's tone for a 0-100 score (the band it falls in); grey for no score. */
export function riskTone(score: number | null | undefined): RiskTone {
  if (typeof score !== "number" || !Number.isFinite(score)) return RISK_TONES.none;
  const tier = (["critical", "high", "medium", "low"] as const).find((t) => matchesRiskTier(score, t)) ?? "low";
  return RISK_TONES[tier];
}
