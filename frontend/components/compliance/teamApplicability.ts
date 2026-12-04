import { createContext } from "react";

import type { FrameworkGroup } from "./types";

/**
 * The CBOM and SBOM compliance matrices show the frameworks that bind the team (backend
 * utilities/compliance/bom_applicability.py, `scan_metadata.compliance_applicability`), and the preset chips are named
 * after what is shown: a bank SEBI does not regulate reads "India / CERT-In", never "India / CERT-In / SEBI". The AI BOM
 * page does the same with its own view (PR #498: `groupsForFrameworks` in frameworkLabels.ts and `bindingCompliance` /
 * `applicabilityNote` in ai-bom/aibomDisplay.ts); this module is the one place for the CBOM and SBOM pages, and #498's
 * helpers can be re-exported from here once both are on dev.
 *
 * Without a view (an older backend, a Sources run, the pinned code-mode snapshot) every framework and the pinned chips
 * show, as before.
 */
export interface ComplianceApplicability {
  regulatory_profile?: { entity?: string; jurisdiction?: string; flags?: string[] } | null;
  basis?: string;
  binding?: string[];
  not_applicable?: { framework: string; label: string }[];
  /** the RBI instrument that binds the team's entity type, as the CBOM PDF words it (staging QA round 3, m-Q2-20) */
  rbi_note?: string | null;
}

// TODO(#498): #498 adds the same `groupsForFrameworks` to frameworkLabels.ts for the AI BOM page. Once both PRs are on
// dev, frameworkLabels.ts should re-export this one (`export { groupsForFrameworks } from "./teamApplicability"`) so
// there is a single copy (review 6064315680 of #505, finding 7).

/** Indian regulators in chip order, by the framework keys that belong to them. */
const INDIA_REGULATORS: [string, RegExp][] = [
  ["CERT-In", /^cert_in_/],
  ["RBI", /^rbi_/],
  ["SEBI", /^sebi_cscrf_/],
];

/**
 * The preset chips for the frameworks a page shows (the semantics of #498's `groupsForFrameworks`): the "india" chip
 * keeps only its keys that are present and is named after their regulators; with none left it is dropped. Other chips
 * are unchanged. `present` = the framework keys of the compliance object the matrix receives.
 */
export function groupsForFrameworks(groups: FrameworkGroup[], present: Iterable<string>): FrameworkGroup[] {
  const have = new Set(present);
  const out: FrameworkGroup[] = [];
  for (const g of groups) {
    if (g.id !== "india") {
      out.push(g);
      continue;
    }
    const keys = g.keys.filter((k) => have.has(k));
    if (keys.length === 0) continue;
    const names = INDIA_REGULATORS.filter(([, re]) => keys.some((k) => re.test(k))).map(([name]) => name);
    out.push({ ...g, keys, label: ["India", ...names].join(" / ") });
  }
  return out;
}

/** The compliance object without the frameworks the view leaves out (the disclaimer stays); unchanged without one. */
export function bindingCompliance<T extends object>(
  compliance: T | null | undefined,
  view: ComplianceApplicability | null | undefined,
): T | null | undefined {
  if (!compliance || !view || !Array.isArray(view.binding)) return compliance;
  const keep = new Set([...view.binding, "disclaimer"]);
  return Object.fromEntries(Object.entries(compliance).filter(([k]) => keep.has(k))) as T;
}

/** The sentence under the matrix: which profile chose the frameworks, and which it leaves out. */
export function applicabilityNote(view: ComplianceApplicability | null | undefined): string | null {
  if (!view) return null;
  const rbi = typeof view.rbi_note === "string" && view.rbi_note.trim() ? view.rbi_note.trim() : "";
  if (!view.regulatory_profile) {
    return ["Team regulatory profile: regulated entity not set. Every framework is shown.", rbi].filter(Boolean).join(" ");
  }
  const names = (view.not_applicable ?? []).map((n) => n.label);
  const shown = names.length
    ? `Frameworks shown for this team's regulatory profile (${view.basis}). Not applicable to it: ${names.join(", ")}.`
    : "";
  return [shown, rbi].filter(Boolean).join(" ") || null;
}

const plain = (s: unknown) => String(s ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "");

/**
 * The "Compliance controls" chart of a results page (findings per framework, `dashboard.compliance_controls`) for the
 * team: without the bars of the frameworks that do not bind it, and with the matrix's own sentence naming them
 * (review 6108374811 of #505: the chips left out SEBI CSCRF, PCI-DSS 4.0 and EU CRA for a bank SEBI does not regulate
 * and this chart, lower on the same page, still listed them). A bar is keyed by the framework's key, its title in
 * the compliance report ("SEBI CSCRF (CBOM)") or a control label that starts with its name. Without a view the
 * controls are returned as given, with no note.
 */
export function bindingControls(
  controls: Record<string, number> | null | undefined,
  compliance: object | null | undefined,
  view: ComplianceApplicability | null | undefined,
): { controls: Record<string, number>; note: string | null } {
  const all = controls ?? {};
  const dropped = view?.not_applicable ?? [];
  if (!view || !Array.isArray(view.binding) || dropped.length === 0) return { controls: all, note: null };
  const report = (compliance ?? {}) as Record<string, { title?: unknown } | null | undefined>;
  const names = (key: string, label?: string) =>
    [key, label, report[key]?.title].map(plain).filter((n) => n.length > 0);
  const out = dropped.flatMap((d) => names(d.framework, d.label));
  const kept = new Set(view.binding.flatMap((k) => names(k)));
  const shown = Object.entries(all).filter(([key]) => {
    const k = plain(key);
    if (kept.has(k)) return true;
    return !out.some((n) => k === n || k.startsWith(n));
  });
  return { controls: Object.fromEntries(shown), note: applicabilityNote(view) };
}

/** What a CBOM / SBOM matrix renders: the binding frameworks, chips named after them, and the note; with no view,
 * the compliance and the groups as given (no note). */
export function teamCompliance<T extends object>(
  compliance: T,
  groups: FrameworkGroup[],
  view: ComplianceApplicability | null | undefined,
): { compliance: T; groups: FrameworkGroup[]; note: string | null } {
  if (!view || !Array.isArray(view.binding)) return { compliance, groups, note: null };
  const shown = (bindingCompliance(compliance, view) ?? compliance) as T;
  const keys = Object.keys(shown).filter((k) => k !== "disclaimer");
  return { compliance: shown, groups: groupsForFrameworks(groups, keys), note: applicabilityNote(view) };
}

/** The view a CBOM page passes down to its compliance matrix (CbomCryptoCharts' CbomComplianceMatrix); null: none. */
export const ComplianceApplicabilityContext = createContext<ComplianceApplicability | null>(null);
