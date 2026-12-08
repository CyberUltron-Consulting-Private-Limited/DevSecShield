// Quantum risk register (CB-23 PR-B): one row per asset (estate key) with its current grade. GET /{team}/cbom/register
// (keyset, filters), …/register/summary, …/register/items/{key}, …/register.csv. Pure helpers here (tested with tsx);
// the components are in RiskRegister.tsx.
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import api from "@/utils/interceptors";

import { GRADE_KEYS } from "./model";

export interface RegisterRow {
  item_key: string;
  item_kind: string;
  q_grade: string | null;
  q_label: string | null;
  q_reason: string;
  /** the reason in the words the PDF prints (pre-staging QA 3 N13); the raw code is never shown */
  q_reason_text?: string | null;
  label: string | null;
  asset_type: string | null;
  family: string | null;
  source_ref: string | null;
  source_name: string | null;
  application: string | null;
  exposure: string | null;
  presence: string;
  sources: number;
  last_run_id: number | null;
  last_observed_at: string | null;
  model_version: string;
  updated_at: string | null;
  /** engine step 3: the asset's sources' owners and the highest data classification of its systems */
  owners?: string[];
  data_classification?: string | null;
  /** staging QA round 4 N4-02: true only on a row only deleted sources read (listed with ``scope=removed|all``) */
  removed_from_scope?: boolean;
}

export interface RegisterPage {
  items: RegisterRow[];
  total: number | null; // counted on the first page only (CB-32)
  next_after: string | null;
}

export interface RegisterSummary {
  total: number;
  q_grades: Record<string, number>;
  q0_reasons: Record<string, number>;
  /** each reason in the words the PDF prints (``qgrade.REASONS``; pre-staging QA 3 N13) */
  reason_text?: Record<string, string>;
  q0_gaps_open: Record<string, number>;
  families: Record<string, Record<string, number>>;
  /** Q0 gap lifecycle per week (total = Q0 gaps closed); not drift's weekly_drift() events */
  closures_by_week: { week: string; total: number; by_cause: Record<string, number>; q0_gaps_opened?: number;
    q0_gaps_open_at_week_end?: number }[];
  pending_regrade: number;
  /** the assets only deleted sources read: outside ``total`` and the list's default rows (D12 section G) */
  removed_from_scope?: { total: number; q_grades: Record<string, number> };
  estate: { stale: boolean; stale_reason?: string | null } | null;
  model_version: string;
  server_time: string;
}

export interface RegisterFilters {
  grade?: string;
  reason?: string;
  family?: string;
  exposure?: string;
  source?: string;
  /** staging QA round 4 N4-02: unset = the register's population (the rows ``summary.total`` counts and D12 prints);
   * "removed" = only the rows only deleted sources read; "all" = both, each row flagged */
  scope?: RegisterScope;
}

export type RegisterScope = "removed" | "all";
export const SCOPE_OPTIONS: { value: "" | RegisterScope; label: string }[] = [
  { value: "", label: "In scope" },
  { value: "removed", label: "Removed from scope" },
  { value: "all", label: "Both (removed flagged)" },
];

export interface HeatmapCell {
  family: string | null;
  source_ref: string | null;
  counts: Record<string, number>;
  total: number;
  /** worst KNOWN grade (Critical first); Unknown is counted apart and never hides a known grade */
  worst: string | null;
  q0: number;
  other: boolean;
  /** the register list filters of this cell's drill-down (null for the folded "more" row / column) */
  filter: { family: string; source: string } | null;
}

export interface RegisterHeatmapData {
  rows: { family: string | null; label?: string; total: number; other: boolean }[];
  columns: { source_ref: string | null; source_name: string | null; total: number; other: boolean }[];
  cells: HeatmapCell[];
  total: number;
}

export const registerKeys = {
  list: (teamId: number, f: RegisterFilters) => ["cbom-sources", teamId, "register", "list", f] as const,
  summary: (teamId: number) => ["cbom-sources", teamId, "register", "summary"] as const,
  heatmap: (teamId: number) => ["cbom-sources", teamId, "register", "heatmap"] as const,
};

export async function getRegisterHeatmap(teamId: number): Promise<RegisterHeatmapData> {
  const response = await api.get(`/${teamId}/cbom/register/heatmap`);
  return response.data as RegisterHeatmapData;
}

export function useRegisterHeatmap(teamId: number | undefined) {
  return useQuery({
    queryKey: registerKeys.heatmap(teamId ?? NaN),
    queryFn: () => getRegisterHeatmap(teamId as number),
    enabled: Number.isFinite(teamId),
    retry: 1,
  });
}

/** The cell of a (row, column) of the grid; the folded "more" row / column is keyed by null. */
export function heatmapCell(h: RegisterHeatmapData, family: string | null, sourceRef: string | null): HeatmapCell | undefined {
  return h.cells.find((c) => c.family === family && c.source_ref === sourceRef);
}

/** "<grade>:<count>" pairs, known grades worst first, then Unknown, then no grade; zero counts left out. */
export function cellCountsText(counts: Record<string, number>): string {
  const order: string[] = [...GRADE_KEYS.slice(1), GRADE_KEYS[0], "none"]; // known grades worst first, then Unknown
  return order.filter((g) => counts[g]).map((g) => `${g === "none" ? "—" : g}:${counts[g]}`).join(" ");
}

/** The query parameters of a filter set: empty values dropped (the API treats a missing filter as "any"). */
export function filterParams(f: RegisterFilters): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(f)) if (typeof v === "string" && v.trim()) out[k] = v.trim();
  return out;
}

export async function getRegisterPage(teamId: number, f: RegisterFilters, after: string | null, limit = 100
): Promise<RegisterPage> {
  const params: Record<string, string | number> = { ...filterParams(f), limit };
  if (after) params.after = after;
  const response = await api.get(`/${teamId}/cbom/register`, { params });
  return response.data as RegisterPage;
}

export async function getRegisterSummary(teamId: number): Promise<RegisterSummary> {
  const response = await api.get(`/${teamId}/cbom/register/summary`);
  return response.data as RegisterSummary;
}

/** The filtered register as a CSV file the browser saves (authenticated request, so not a plain link). */
export async function downloadRegisterCsv(teamId: number, f: RegisterFilters, now = new Date()): Promise<void> {
  const response = await api.get(`/${teamId}/cbom/register.csv`, { params: filterParams(f), responseType: "blob" });
  const url = URL.createObjectURL(response.data as Blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = csvFileName(teamId, now, f.scope);
  a.click();
  URL.revokeObjectURL(url);
}

export function csvFileName(teamId: number, now: Date, scope?: RegisterScope): string {
  return `quantum-risk-register${scope ? `-${scope}` : ""}-team${teamId}-${now.toISOString().slice(0, 10)}.csv`;
}

export function useRegister(teamId: number | undefined, f: RegisterFilters) {
  return useInfiniteQuery({
    queryKey: registerKeys.list(teamId ?? NaN, f),
    queryFn: ({ pageParam }) => getRegisterPage(teamId as number, f, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_after,
    enabled: Number.isFinite(teamId),
    retry: 1,
  });
}

export function useRegisterSummary(teamId: number | undefined) {
  return useQuery({
    queryKey: registerKeys.summary(teamId ?? NaN),
    queryFn: () => getRegisterSummary(teamId as number),
    enabled: Number.isFinite(teamId),
    retry: 1,
  });
}

/** All loaded pages as one list, without a row twice. */
export function registerRows(pages: RegisterPage[] | undefined): RegisterRow[] {
  const seen = new Set<string>();
  const out: RegisterRow[] = [];
  for (const page of pages ?? []) {
    for (const row of page.items ?? []) {
      if (seen.has(row.item_key)) continue;
      seen.add(row.item_key);
      out.push(row);
    }
  }
  return out;
}

/** Closures of the last weeks as "week: n" lines, newest last (the trend line next to the distribution). */
export function closureTrend(s: RegisterSummary | undefined): { week: string; total: number }[] {
  return (s?.closures_by_week ?? []).map((w) => ({ week: w.week, total: Number(w.total) || 0 }));
}

/** A grade reason as the register shows it: the PDF's words (``q_reason_text`` / the summary's ``reason_text``), else
 * the code made readable. Pre-staging QA 3 N13: the UI showed "Qv exceeds internet". */
export function reasonWords(code: string | null | undefined, text?: string | null, table?: Record<string, string>): string {
  if (text) return text;
  if (code && table?.[code]) return table[code];
  const words = code ? code.replace(/_/g, " ") : "";
  return words ? words[0].toUpperCase() + words.slice(1) : "";
}
