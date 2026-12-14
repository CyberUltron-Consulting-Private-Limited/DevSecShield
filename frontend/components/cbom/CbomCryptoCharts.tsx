"use client";

/**
 * CBOM crypto-asset visualizations (C9).
 *
 * Binds the five `cbom_distributions` arrays the aibom CBOM lane's normalizer
 * (aibom/src/aibom/cbom/normalize.py::normalize_crypto) carries through to the
 * run-object, using the SAME primitives every other DevSecShield scanner uses —
 * shadcn Card, Recharts via components/ui/chart, and the shared severity palette
 * — so the CBOM page stays visually native (matches CbomResults /
 * AiBomVisualizations). Each chart empty-guards; on the crypto fixture all five
 * render non-empty (see aibom/tests test_cbom_chart_data_contract — C10).
 *
 * Charts: Algorithm distribution · Weak-crypto findings (severity-toned) · PQC
 * readiness gauge (nistQuantumSecurityLevel) · Certificate expiry · Protocol /
 * TLS · Asset-type breakdown · Crypto dependency graph. Asset-type + dependency
 * graph (F1) are fed by the I1 `cbom_graph` {nodes, edges} projection. The PQC
 * readiness detail (F2 — quantum-vulnerable list + CNSA 2.0 migration roadmap)
 * is fed by `distributions.pqc.migration`. All render only when their backing
 * payload is present (legacy worker scans carry none).
 */

import { useContext, useId, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  Cell,
  XAxis,
  YAxis,
} from "recharts";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import {
  HoverCard,
  HoverCardContent,
  HoverCardTrigger,
} from "@/components/ui/hover-card";
import {
  BarChart3,
  ShieldAlert,
  ShieldCheck,
  Network,
  Layers,
  Share2,
  ShieldX,
  Rocket,
  CalendarClock,
} from "lucide-react";
import CertCalendar from "@/components/cbom/CertCalendar";
import CryptoHeatmap from "@/components/cbom/CryptoHeatmap";
import { codeHeatmap, type CodeHeatRow } from "@/components/cbom/heatmapLogic";
import { BomGraphCard } from "@/components/bom/BomGraphCard";
import { pickBomGraph } from "@/components/bom/layout";
import type { BomGraph } from "@/components/bom/types";
import type { CbomFinding, CbomGraph } from "@/utils/backend_api";
import { filterFindingsByRelatedRefs } from "@/utils/relatedFindingMatch";
import type { QuantumFields } from "@/components/cbom/quantumFilter";
import { ComplianceMatrix, type AttestHandler, type Compliance } from "@/components/compliance/ComplianceMatrix";
import { FRAMEWORK_GROUPS_CBOM_WITH_INDIA } from "@/components/compliance/frameworkLabels";
import { ComplianceApplicabilityContext, teamCompliance } from "@/components/compliance/teamApplicability";
import {
  distinctPqcFixes,
  enrichPqcMigrationFromFindings,
  fixIndexByGroup,
  groupPqcMigrationRows,
  migrationDescriptor,
  pqcAccordionDefaultCollapsed,
  pqcDescription,
  pqcHowToFix,
  pqcRoadmapGroups,
  type PqcFixGroup,
  type PqcMigrationGroup,
} from "@/components/cbom/pqcMigrationGroup";
import { nistLevelInfo } from "@/components/cbom/results/readinessExplain";
import { PQC_GROUP_TRIGGER_ROW, PqcGroupBadges, PqcInstanceLevelBadge } from "@/components/cbom/PqcBadges";
import { PqcReadinessGauge } from "@/components/cbom/PqcReadinessGauge";
import type { CbomReadinessBasis } from "@/utils/backend_api";
import { InfoTip } from "@/components/ui/info-tip";
import { ComplianceScorecards } from "@/components/cbom/results/ComplianceScorecards";

export type {
  ComplianceVerdict,
  ComplianceRequirement,
  FrameworkCoverage,
} from "@/components/compliance/types";
export type CbomCompliance = Compliance;
export type { PqcMigrationGroup } from "@/components/cbom/pqcMigrationGroup";
export {
  enrichPqcMigrationFromFindings,
  groupPqcMigrationRows,
  pqcAccordionDefaultCollapsed,
  pqcDescription,
  pqcHowToFix,
  pqcMigrationGroupKey,
} from "@/components/cbom/pqcMigrationGroup";

// ── shared palette (mirrors getStrengthBadgeClass + the severity tokens) ─────
const C = {
  weak: "#dc2626", // red-600
  moderate: "#f59e0b", // amber-500
  strong: "#10b981", // emerald-500
  quantumSafe: "#3b82f6", // blue-500
  quantumVuln: "#f97316", // orange-500
  neutral: "#64748b", // slate-500
  primitive: "#6366f1", // indigo-500
};

// ── the FE-exposed run-object shape (carried by normalize_crypto) ────────────
export interface CbomDistributions {
  /** algorithm assets grouped by CycloneDX cryptographic primitive */
  algorithms: Record<string, number>;
  /** weak-crypto flags grouped by flag code (WEAK_ALGORITHM, …) */
  weakness: Record<string, number>;
  /** the same flags by code and impact (High / Medium / Low); absent on scans stored before it */
  weakness_impacts?: Record<string, Partial<Record<"Critical" | "High" | "Medium" | "Low", number>>>;
  /** post-quantum readiness derived from nistQuantumSecurityLevel */
  pqc: {
    quantum_vulnerable: number;
    quantum_safe: number;
    /** null when there is no percentage: a code scan with nothing judged (shown as 0), or a Sources run whose posture
     * withholds it (shown as "Withheld" / "n/a" with readiness_basis' reason, never 0) */
    readiness_pct: number | null;
    /** a Sources run's posture readiness_basis (why readiness_pct is null) */
    readiness_basis?: CbomReadinessBasis | null;
    /** hybrid-KEX (classical + PQC) algorithm count (F2) */
    hybrid?: number;
    /** NIST quantum-security-level histogram (0 = no category met: quantum-vulnerable or broken today, 1-5 = category) */
    nist_level_distribution?: Record<string, number>;
    /** one row per quantum-vulnerable algorithm — the F2 list + roadmap source */
    migration?: PqcMigrationRow[];
  };
  /** one row per detected certificate */
  certificates: Array<{
    name: string;
    not_valid_after: string | null;
    self_signed: boolean;
    expired: boolean;
    near_expiry?: boolean;
    weak_signature?: boolean;
    weak_key_size?: boolean;
    signature_algorithm?: string | null;
    key_size?: string | null;
    location?: string | null;
    bom_ref?: string | null;
  }>;
  /**
   * Cert/key-related related-crypto-material (private/public/secret keys +
   * opaque keystore credentials). Sibling of `certificates` for the expiry UI.
   */
  key_material?: Array<{
    name: string;
    material_kind: string;
    container_format?: string | null;
    parse_status?: string | null;
    location?: string | null;
    bom_ref?: string | null;
  }>;
  /** protocol assets grouped by label (e.g. "TLS 1.0") */
  protocols: Record<string, number>;
}

/** One quantum-vulnerable algorithm's PQC migration plan (F2, C7 grader). */
export interface PqcMigrationRow {
  name: string;
  primitive: string | null;
  key_size: string | null;
  curve: string | null;
  nist_quantum_security_level: number | null;
  /** NIST-standardized target family (e.g. "ML-KEM (FIPS 203) / ML-DSA (FIPS 204)") */
  migration_target: string | null;
  /** parameter-sized target matched to the asset's strength (e.g. "ML-KEM-768 …") */
  migration_roadmap: string | null;
  impact: string | null;
  /** Source file / discovery path (additive — grouped UX + HoverCard) */
  location?: string | null;
  /** Inventory bom-ref for View-finding join */
  bom_ref?: string | null;
  /** CBOM Sources run rows: the run asset (the run's finding dialog opens it; run_results.py sends it) */
  asset_id?: number | null;
  description?: string | null;
  suggested_fix?: string | null;
  finding_codes?: string[] | null;
  /** CBOM Sources run rows only (one per asset): what the list groups them by (issue #271) */
  asset_type?: string | null;
  type_label?: string | null;
  algorithm?: string | null;
  migration_code?: string | null;
  fix_code?: string | null;
  finding_title?: string | null;
}

const PRIMITIVE_LABELS: Record<string, string> = {
  "block-cipher": "Block cipher",
  "stream-cipher": "Stream cipher",
  hash: "Hash",
  pke: "Public-key",
  signature: "Signature",
  "key-agree": "Key agreement",
  kem: "KEM",
  mac: "MAC",
  drbg: "DRBG",
  ae: "Authenticated encryption",
  combiner: "Combiner",
  other: "Other",
};

const WEAKNESS_LABELS: Record<string, string> = {
  WEAK_ALGORITHM: "Weak algorithm",
  WEAK_CIPHER_MODE: "Weak cipher mode",
  WEAK_CIPHER_SUITE: "Weak cipher suite",
  WEAK_KEY_SIZE: "Weak key size",
  WEAK_PROTOCOL: "Weak protocol",
  WEAK_PADDING: "Weak padding",
  WEAK_RNG: "Weak RNG",
  STATIC_IV: "Static IV",
  REUSED_NONCE: "Reused nonce",
  HARDCODED_KEY: "Hardcoded key",
  STATIC_SALT: "Static salt",
  WEAK_KDF_ITERATIONS: "Weak KDF iterations",
  WEAK_KDF_COST: "Weak KDF cost (scrypt)",
  WEAK_RSA_EXPONENT: "RSA exponent 3",
  WEAK_CERTIFICATE_SIGNATURE: "Weak cert signature",
  WEAK_CERTIFICATE_KEY: "Weak cert key",
  SELF_SIGNED_LEAF: "Self-signed leaf",
  EXPIRED_CERTIFICATE: "Expired certificate",
  QUANTUM_VULNERABLE: "Quantum-vulnerable",
};

// Bars are coloured by the impact of the flags behind them (the engine's ``weakness_impacts``: High red, Medium
// orange, Low yellow). A scan stored before that has the code counts only: the code's usual impact (the C8 scorer's
// bands) is used, a Medium code orange (staging QA N2: every bar was red).
const WEAKNESS_MEDIUM = new Set<string>([
  "QUANTUM_VULNERABLE",
  "SELF_SIGNED_LEAF",
  "STATIC_SALT",
  "WEAK_KDF_ITERATIONS",
  "WEAK_KDF_COST",
  "CUSTOM_CRYPTO",
  "PLAINTEXT_LISTENER",
  "DOWNGRADE_PROTECTION_MISSING",
  "AT_REST_ENCRYPTION_WEAK",
]);
export const IMPACT_TONE = { High: C.weak, Medium: C.quantumVuln, Low: "#eab308" } as const; // yellow-500 for Low

export interface WeaknessBar { name: string; code: string; count: number; High: number; Medium: number; Low: number }

/** One bar per weakness code, split by impact (stacked), largest first. */
export function weaknessBars(data: Record<string, number> | undefined,
  impacts: CbomDistributions["weakness_impacts"]): WeaknessBar[] {
  return Object.entries(data ?? {})
    .map(([code, count]) => {
      const by = impacts?.[code];
      const split = by  // a Critical bar is drawn red with High: the legend has three tones
        ? { High: (by.Critical ?? 0) + (by.High ?? 0), Medium: by.Medium ?? 0, Low: by.Low ?? 0 }
        : WEAKNESS_MEDIUM.has(code) ? { High: 0, Medium: count, Low: 0 } : { High: count, Medium: 0, Low: 0 };
      return { name: labelWeakness(code), code, count, ...split };
    })
    .filter((d) => d.count > 0)
    .sort((a, b) => b.count - a.count);
}

// ── asset-type breakdown (CycloneDX cryptoProperties.assetType) ──────────────
const ASSET_TYPE_LABELS: Record<string, string> = {
  algorithm: "Algorithm",
  certificate: "Certificate",
  protocol: "Protocol",
  "related-crypto-material": "Key / material",
  library: "Library",
  other: "Other",
};
const ASSET_TYPE_COLOR: Record<string, string> = {
  algorithm: C.primitive, // indigo
  certificate: C.strong, // emerald
  protocol: C.quantumSafe, // blue
  "related-crypto-material": C.moderate, // amber
  library: C.neutral, // slate
  other: C.neutral,
};
/** Bucket key a graph node contributes to in the asset-type breakdown. */
const assetTypeKey = (n: CbomGraph["nodes"][number]) =>
  n.asset_type || (n.kind === "framework" ? "library" : "other");

const labelPrimitive = (k: string) =>
  PRIMITIVE_LABELS[k] ?? k.replace(/[-_]/g, " ");
const labelWeakness = (k: string) =>
  WEAKNESS_LABELS[k] ?? k.replace(/_/g, " ").toLowerCase();

// ── PQC readiness (F2) ───────────────────────────────────────────────────────
// CNSA 2.0 National Security System transition timetable (NSA CNSA 2.0 advisory
// PP-22-1338, Sept 2022, as in the D13 roadmap): each category has a "support and prefer
// by" year and an "exclusively use by" year; NSM-10 sets 2035 for all NSS. Both years are labelled (pre-staging QA 3,
// N15: the card mixed one year of each kind without saying which). The C7 grader cites
// the same pairs in each QUANTUM_VULNERABLE finding message.
export const CNSA_MILESTONES: Array<{ label: string; prefer: string | null; exclusive: string }> = [
  { label: "Software / firmware signing", prefer: "2025", exclusive: "2030" },
  { label: "Web browsers, servers & cloud services", prefer: "2025", exclusive: "2033" },
  { label: "Networking equipment (VPNs, routers)", prefer: "2026", exclusive: "2030" },
  { label: "Operating systems", prefer: "2027", exclusive: "2033" },
  { label: "All National Security Systems", prefer: null, exclusive: "2035" },
];

const countConfig = {
  count: { label: "Count", color: C.primitive },
} satisfies ChartConfig;

// ── compliance tri-state matrix (F3) — shared ComplianceMatrix (Phase 0) ─────
// Default group remains All (never India / CERT-In in Phase 0).

function EmptyChart({ message }: { message: string }) {
  return (
    <div className="flex h-[260px] items-center justify-center text-sm text-zinc-500 dark:text-zinc-400">
      {message}
    </div>
  );
}

/** 1 — Algorithm distribution: crypto algorithm assets by primitive. */
function AlgorithmDistribution({ data }: { data: Record<string, number> }) {
  const rows = useMemo(
    () =>
      Object.entries(data ?? {})
        .map(([k, count]) => ({ name: labelPrimitive(k), count }))
        .filter((d) => d.count > 0)
        .sort((a, b) => b.count - a.count),
    [data],
  );
  return (
    <Card className="border-zinc-200 dark:border-zinc-800">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <BarChart3 className="w-4 h-4" />
          Algorithm distribution
        <InfoTip id="cbom.chart.algorithms" />
        </CardTitle>
        <CardDescription>Crypto algorithms by primitive</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyChart message="No algorithm assets detected" />
        ) : (
          <ChartContainer config={countConfig} className="aspect-auto h-[260px] w-full">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 8, bottom: 0, left: 0 }}>
              <XAxis type="number" hide />
              <YAxis dataKey="name" type="category" width={130} tickLine={false} axisLine={false} className="text-[10px]" />
              <ChartTooltip content={<ChartTooltipContent />} />
              <Bar dataKey="count" fill={C.primitive} radius={3} />
            </BarChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}

/** 2 — Weak-crypto findings: weakness flags by code, toned by severity. */
function WeakCryptoFindings({ data, impacts }: { data: Record<string, number>;
  impacts?: CbomDistributions["weakness_impacts"] }) {
  const rows = useMemo(() => weaknessBars(data, impacts), [data, impacts]);
  return (
    <Card className="border-zinc-200 dark:border-zinc-800">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400" />
          Weak-crypto findings
        <InfoTip id="cbom.chart.weak" />
        </CardTitle>
        <CardDescription>Weak / deprecated crypto by category (High red · Medium orange · Low yellow)</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyChart message="No weak crypto detected" />
        ) : (
          <ChartContainer config={countConfig} className="aspect-auto h-[260px] w-full">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 8, bottom: 0, left: 0 }}>
              <XAxis type="number" hide />
              <YAxis dataKey="name" type="category" width={130} tickLine={false} axisLine={false} className="text-[10px]" />
              <ChartTooltip content={<ChartTooltipContent />} />
              {(["High", "Medium", "Low"] as const).map((impact) => (
                <Bar key={impact} dataKey={impact} name={impact} stackId="impact" fill={IMPACT_TONE[impact]} />
              ))}
            </BarChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}

// 3 — PQC readiness gauge: PqcReadinessGauge.tsx (render-tested on its own; worded per page, QA round 4).

/** HoverCard detail for one quantum-vulnerable instance (Shadow AI pattern). */
function PqcInstanceHover({
  row,
  onOpenFinding,
}: {
  row: PqcMigrationRow;
  onOpenFinding?: (finding: CbomFinding) => void;
}) {
  const location = String(row.location ?? "").trim();
  const description = pqcDescription(row);
  const fix = pqcHowToFix(row);
  const codes = (row.finding_codes ?? []).filter(Boolean);
  const level = nistLevelInfo(row.nist_quantum_security_level);
  const why = [
    `Quantum-vulnerable (NIST ${level.name})`,
    row.impact ? String(row.impact) : "",
    codes.length ? codes.join(", ") : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <HoverCard openDelay={250} closeDelay={100}>
      <HoverCardTrigger asChild>
        <li
          data-testid="pqc-instance-row"
          className="flex items-start justify-between gap-2 rounded-md border border-orange-200/80 bg-orange-50/40 px-2.5 py-2 dark:border-orange-900/40 dark:bg-orange-950/20 cursor-default"
        >
          <div className="min-w-0 flex-1">
            <p className="truncate font-mono text-xs text-zinc-700 dark:text-zinc-300" title={location || undefined}>
              {location || "Location not recorded"}
            </p>
            {row.impact && row.impact !== "—" ? (
              <p className="mt-0.5 text-[11px] text-zinc-500">{row.impact}</p>
            ) : null}
          </div>
          <PqcInstanceLevelBadge level={row.nist_quantum_security_level} impact={row.impact} />
        </li>
      </HoverCardTrigger>
      <HoverCardContent
        align="start"
        side="left"
        className="w-80 max-w-sm space-y-3 text-xs"
        data-testid="pqc-instance-hover"
      >
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">Asset</p>
          <p className="text-sm font-medium text-zinc-900 dark:text-zinc-100 break-all">{row.name}</p>
          <p className="text-xs text-zinc-500">{migrationDescriptor(row)}</p>
        </div>
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">Why</p>
          <p className="text-sm text-zinc-700 dark:text-zinc-300" data-testid="pqc-hover-why">
            {why}
          </p>
        </div>
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">Description</p>
          <p
            className="text-sm text-zinc-700 dark:text-zinc-300 whitespace-pre-wrap break-words"
            data-testid="pqc-hover-description"
          >
            {description}
          </p>
        </div>
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">How to fix</p>
          <p
            className="text-sm text-zinc-700 dark:text-zinc-300 whitespace-pre-wrap break-words"
            data-testid="pqc-hover-fix"
          >
            {fix}
          </p>
        </div>
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">Location</p>
          <p
            className="text-sm font-mono text-zinc-700 dark:text-zinc-300 break-all"
            data-testid="pqc-hover-location"
          >
            {location || "Location not recorded"}
          </p>
        </div>
        {onOpenFinding && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-8 w-full cursor-pointer"
            data-testid="pqc-view-finding"
            onClick={(e) => {
              e.preventDefault();
              e.stopPropagation();
              onOpenFinding({
                id: String(row.bom_ref || row.name),
                bom_ref: row.bom_ref ?? null,
                title: row.name,
                description: description === "—" ? "" : description,
                // a migration row without an impact is clean inventory (no finding), never a Medium finding
                impact: row.impact || "Info",
                risk_score: 0,
                status: "open",
                compliance_controls: [],
                owasp_top_10: [],
                suggested_fix: fix === "—" ? null : fix,
                algorithm_name: row.name,
                location: location || null,
              });
            }}
          >
            View finding
          </Button>
        )}
      </HoverCardContent>
    </HoverCard>
  );
}

/** 09-A (run results redesign): each distinct fix as a numbered card (fix text, assets, worst impact, the groups it
 * covers with their counts) that opens its groups and their assets (the same instance rows as the accordion). Groups
 * with no recorded fix share one last card. Hooks: `pqc-fix-list`, `pqc-fix-item`, `pqc-vuln-group`. */
function PqcFixCards({
  groups,
  fixes,
  onOpenFinding,
}: {
  groups: PqcMigrationGroup<PqcMigrationRow>[];
  fixes: PqcFixGroup<PqcMigrationRow>[];
  onOpenFinding?: (finding: CbomFinding) => void;
}) {
  const fixOf = fixIndexByGroup(fixes);
  const unfixed = groups.filter((g) => !fixOf.has(g.key));
  const cards = [
    ...fixes.map((f) => ({ key: `fix-${f.index}`, index: f.index as number | null, fix: f.fix as string | null,
                           groups: groups.filter((g) => fixOf.get(g.key) === f.index), assets: f.instances.length })),
    ...(unfixed.length
      ? [{ key: "no-fix", index: null, fix: null, groups: unfixed, assets: unfixed.reduce((n, g) => n + g.instances.length, 0) }]
      : []),
  ];
  return (
    <div className="space-y-3" data-testid="pqc-fix-list" data-variant="run">
      <p className="text-xs font-medium text-zinc-500 dark:text-zinc-400">
        How to fix ({fixes.length} distinct fix{fixes.length === 1 ? "" : "es"})
        <InfoTip id="cbom.chart.qv_fixes" />
      </p>
      <ol className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        {cards.map((c) => (
          <PqcFixCard key={c.key} index={c.index} fix={c.fix} groups={c.groups} assets={c.assets} fixOf={fixOf} onOpenFinding={onOpenFinding} />
        ))}
      </ol>
    </div>
  );
}

const IMPACT_RANK: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };
const IMPACT_PILL: Record<string, string> = {
  Critical: "border-red-500/50 bg-red-50 text-red-700 dark:bg-red-950/40 dark:text-red-300",
  High: "border-orange-500/50 bg-orange-50 text-orange-700 dark:bg-orange-950/40 dark:text-orange-300",
  Medium: "border-amber-500/50 bg-amber-50 text-amber-800 dark:bg-amber-950/40 dark:text-amber-300",
  Low: "border-sky-500/50 bg-sky-50 text-sky-700 dark:bg-sky-950/40 dark:text-sky-300",
};

function PqcFixCard({
  index,
  fix,
  groups,
  assets,
  fixOf,
  onOpenFinding,
}: {
  index: number | null;
  fix: string | null;
  groups: PqcMigrationGroup<PqcMigrationRow>[];
  assets: number;
  fixOf: Map<string, number>;
  onOpenFinding?: (finding: CbomFinding) => void;
}) {
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const worst = groups.map((g) => g.maxImpact).filter((i): i is string => !!i && i in IMPACT_RANK)
    .sort((a, b) => IMPACT_RANK[b] - IMPACT_RANK[a])[0] ?? null;
  return (
    <li className="flex flex-col gap-2 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/40 p-3 min-w-0"
        data-testid="pqc-fix-item" data-fix={index ?? "none"}>
      <div className="flex items-start gap-3 min-w-0">
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-blue-600 text-xs font-bold text-white" aria-hidden>
          {index ?? "–"}
        </span>
        <div className="min-w-0 flex-1 space-y-1">
          <p className="text-sm font-semibold text-zinc-900 dark:text-zinc-100 whitespace-pre-wrap break-words">
            {index != null ? <span className="sr-only">Fix {index}: </span> : null}
            {fix ?? "No fix recorded for these assets"}
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className="tabular-nums">{assets} asset{assets === 1 ? "" : "s"}</Badge>
            {worst && <Badge variant="outline" className={IMPACT_PILL[worst]}>{worst}</Badge>}
          </div>
          <p className="text-xs text-zinc-600 dark:text-zinc-400 break-words">
            {groups.map((g) => `${g.name} (${g.instances.length})`).join(" · ")}
          </p>
        </div>
      </div>
      <button type="button" className="self-start text-xs text-blue-600 dark:text-blue-400 cursor-pointer hover:underline"
              aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen(!open)} data-testid="pqc-fix-toggle">
        {open ? "Hide" : "Show"} the {groups.length} group{groups.length === 1 ? "" : "s"} and {assets} asset{assets === 1 ? "" : "s"}
      </button>
      <div id={bodyId} hidden={!open} className="space-y-2">
        {groups.map((g) => (
          <div key={g.key} className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-2 space-y-1.5"
               data-testid="pqc-vuln-group">
            <div className={PQC_GROUP_TRIGGER_ROW}>
              <div className="min-w-0 max-w-full text-left">
                <p className="break-words text-sm font-medium text-zinc-900 dark:text-zinc-100">{g.name}</p>
                <p className="break-words text-xs text-zinc-500 dark:text-zinc-400">{g.descriptor}</p>
              </div>
              <PqcGroupBadges count={g.instances.length} fix={fixOf.get(g.key)} nistLevel={g.nistLevel} impact={g.maxImpact} />
            </div>
            <ul className="space-y-1.5">
              {g.instances.map((r, i) => (
                <PqcInstanceHover key={r.bom_ref || `${r.name}-${r.location}-${i}`} row={r} onOpenFinding={onOpenFinding} />
              ))}
            </ul>
          </div>
        ))}
      </div>
    </li>
  );
}

/** F2a — Quantum-vulnerable list: Accordion groups + instance HoverCards. */
function QuantumVulnerableList({
  migration,
  onOpenFinding,
  variant,
}: {
  migration: PqcMigrationRow[];
  onOpenFinding?: (finding: CbomFinding) => void;
  /** "run" (09-A): the groups as numbered fix cards, each opening its groups and assets; default: the accordion */
  variant?: "run";
}) {
  const groups = useMemo(() => groupPqcMigrationRows(migration), [migration]);
  // each distinct fix once (issue #271): the cards say "Fix N", the list below the cards gives the text
  const fixes = useMemo(() => distinctPqcFixes(groups), [groups]);
  const fixOf = useMemo(() => fixIndexByGroup(fixes), [fixes]);
  const levels = useMemo(() => [...new Set(groups.map((g) => g.nistLevel))].sort().map(nistLevelInfo), [groups]);
  const collapseDefault = pqcAccordionDefaultCollapsed(groups, migration.length);
  // Remount when the group set changes (fixture ↔ legacy scan) so default
  // expanded/collapsed state resets. Uncontrolled Accordion — controlled
  // value[] was sticking closed after mode switches in headless verify.
  // Use short index values — long keys with `/()|` broke Radix toggles.
  const accordionKey = groups.map((g) => g.key).join("\n");
  const defaultOpen = collapseDefault
    ? []
    : groups.map((_, gi) => `vuln-${gi}`);
  const noneState = (
    <div className="flex h-[220px] flex-col items-center justify-center gap-2 text-center">
      <ShieldCheck className="h-8 w-8 text-emerald-500" />
      <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">
        No quantum-vulnerable algorithms
      <InfoTip id="cbom.chart.qv_none" />
      </p>
      <p className="text-xs text-zinc-500 dark:text-zinc-400">
        Every inventoried algorithm is quantum-resistant at its parameter size.
      </p>
    </div>
  );

  return (
    <Card className="border-zinc-200 dark:border-zinc-800" data-testid="pqc-vulnerable-list">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <ShieldX className="w-4 h-4 text-orange-500" />
          Quantum-vulnerable algorithms
          <InfoTip id="cbom.chart.qv" />
          {migration.length > 0 && (
            <span className="text-xs font-normal text-zinc-500">
              ({groups.length} group{groups.length === 1 ? "" : "s"} · {migration.length})
            </span>
          )}
        </CardTitle>
        <CardDescription>
          Public-key assets broken by a cryptographically-relevant quantum computer. Near-identical assets (same
          algorithm, finding and fix) share one card; open it for the list.
        </CardDescription>
        {levels.length > 0 && (
          <ul className="space-y-0.5 text-xs text-zinc-600 dark:text-zinc-400" data-testid="pqc-level-legend">
            {levels.map((l) => (
              <li key={l.name}>
                <span className="font-medium text-zinc-800 dark:text-zinc-200">NIST {l.name}.</span> {l.meaning}{" "}
                {l.next && <span className="text-zinc-500">Next: {l.next}</span>}
              </li>
            ))}
          </ul>
        )}
      </CardHeader>
      <CardContent>
        {variant === "run" ? (
          migration.length === 0 ? noneState : (
            <PqcFixCards groups={groups} fixes={fixes} onOpenFinding={onOpenFinding} />
          )
        ) : (
          <>
        {migration.length === 0 ? (
          noneState
        ) : (
          <div className="max-h-[28rem] overflow-y-auto pr-1">
            <Accordion
              key={accordionKey}
              type="multiple"
              defaultValue={defaultOpen}
              className="w-full"
            >
              {groups.map((g, gi) => (
                <AccordionItem
                  key={g.key}
                  value={`vuln-${gi}`}
                  data-testid="pqc-vuln-group"
                >
                  <AccordionTrigger className="py-2.5 hover:no-underline">
                    <div className={PQC_GROUP_TRIGGER_ROW}>
                      <div className="min-w-0 max-w-full text-left">
                        <p className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                          {g.name}
                        </p>
                        <p className="truncate text-xs text-zinc-500 dark:text-zinc-400">
                          {g.descriptor}
                        </p>
                      </div>
                      <PqcGroupBadges count={g.instances.length} fix={fixOf.get(g.key)} nistLevel={g.nistLevel}
                                      impact={g.maxImpact} />
                    </div>
                  </AccordionTrigger>
                  <AccordionContent>
                    <ul className="space-y-1.5 pb-1">
                      {g.instances.map((r, i) => (
                        <PqcInstanceHover
                          key={r.bom_ref || `${r.name}-${r.location}-${i}`}
                          row={r}
                          onOpenFinding={onOpenFinding}
                        />
                      ))}
                    </ul>
                  </AccordionContent>
                </AccordionItem>
              ))}
            </Accordion>
          </div>
        )}
        {fixes.length > 0 && (
          <div className="mt-3 border-t border-zinc-200 pt-3 dark:border-zinc-800" data-testid="pqc-fix-list">
            <p className="mb-1.5 text-xs font-medium text-zinc-500 dark:text-zinc-400">
              How to fix ({fixes.length} distinct fix{fixes.length === 1 ? "" : "es"})
              <InfoTip id="cbom.chart.qv_fixes" />
            </p>
            <ol className="space-y-2">
              {fixes.map((f) => (
                <li key={f.index} className="text-xs text-zinc-700 dark:text-zinc-300" data-testid="pqc-fix-item">
                  <span className="font-semibold">Fix {f.index}</span>
                  <span className="text-zinc-500"> · {f.instances.length} asset{f.instances.length === 1 ? "" : "s"} · {f.names.join(", ")}</span>
                  <span className="mt-0.5 block whitespace-pre-wrap break-words">{f.fix}</span>
                </li>
              ))}
            </ol>
          </div>
        )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** F2b — Migration roadmap: CNSA strip + Accordion groups matching the list. */
function MigrationRoadmap({
  migration,
  onOpenFinding,
}: {
  migration: PqcMigrationRow[];
  onOpenFinding?: (finding: CbomFinding) => void;
}) {
  // a run's roadmap lists each distinct fix once (issue #271); a code scan's, one target per algorithm and size
  const groups = useMemo(() => pqcRoadmapGroups(migration), [migration]);
  const collapseDefault = pqcAccordionDefaultCollapsed(groups, migration.length);
  const accordionKey = `roadmap:${groups.map((g) => g.key).join("\n")}`;
  const defaultOpen = collapseDefault
    ? []
    : groups.map((_, gi) => `road-${gi}`);

  return (
    <Card className="border-zinc-200 dark:border-zinc-800" data-testid="pqc-migration-roadmap">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <Rocket className="w-4 h-4 text-blue-500" />
          PQC migration roadmap
          <InfoTip id="cbom.chart.roadmap" />
          {migration.length > 0 && (
            <span className="text-xs font-normal text-zinc-500">
              ({groups.length} target{groups.length === 1 ? "" : "s"})
            </span>
          )}
        </CardTitle>
        <CardDescription>
          NIST-standardized replacement per algorithm, against the CNSA 2.0 timeline
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div>
          <p className="mb-2 flex items-center gap-1.5 text-xs font-medium text-zinc-500 dark:text-zinc-400">
            <CalendarClock className="h-3.5 w-3.5" />
            CNSA 2.0 transition milestones
            <InfoTip id="cbom.chart.cnsa" />
          </p>
          <ol className="flex flex-wrap gap-2" data-testid="cnsa-milestones">
            {CNSA_MILESTONES.map((m) => (
              <li
                key={m.label}
                className="flex-1 min-w-[140px] rounded-md border border-zinc-200 bg-zinc-50/60 p-2 dark:border-zinc-800 dark:bg-zinc-900/40"
              >
                <p className="text-[11px] font-medium leading-tight text-zinc-700 dark:text-zinc-300">
                  {m.label}
                </p>
                <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 text-[11px] leading-tight">
                  {m.prefer && (
                    <>
                      <dt className="text-zinc-500 dark:text-zinc-400">Prefer by</dt>
                      <dd className="font-semibold tabular-nums text-blue-600 dark:text-blue-400">{m.prefer}</dd>
                    </>
                  )}
                  <dt className="text-zinc-500 dark:text-zinc-400">{m.prefer ? "Exclusively by" : "Quantum-resistant by"}</dt>
                  <dd className="font-semibold tabular-nums text-blue-600 dark:text-blue-400">{m.exclusive}</dd>
                </dl>
              </li>
            ))}
          </ol>
          <p className="mt-2 text-[11px] leading-tight text-zinc-500 dark:text-zinc-400" data-testid="cnsa-faq-dates">
            CNSA 2.0 FAQ: new national security system acquisitions compliant from 1 Jan 2027; equipment that cannot
            support CNSA 2.0 phased out by 31 Dec 2030; CNSA 2.0 mandated from 31 Dec 2031.
          </p>
        </div>
        {migration.length === 0 ? (
          <p className="rounded-md border border-emerald-200 bg-emerald-50/60 p-3 text-xs text-emerald-700 dark:border-emerald-900/50 dark:bg-emerald-950/30 dark:text-emerald-300">
            No migration required — the inventory carries no quantum-vulnerable algorithms.
          </p>
        ) : (
          <div>
            <p className="mb-2 text-xs font-medium text-zinc-500 dark:text-zinc-400">
              Recommended replacements
            <InfoTip id="cbom.chart.replacements" />
            </p>
            <div className="max-h-[28rem] overflow-y-auto pr-1">
              <Accordion
                key={accordionKey}
                type="multiple"
                defaultValue={defaultOpen}
                className="w-full"
              >
                {groups.map((g, gi) => (
                  <AccordionItem
                    key={g.key}
                    value={`road-${gi}`}
                    data-testid="pqc-roadmap-group"
                  >
                    <AccordionTrigger className="py-2.5 hover:no-underline">
                      <div className="flex min-w-0 flex-1 items-center gap-2 pr-2">
                        <Badge
                          variant="outline"
                          className="max-w-[45%] shrink-0 truncate border-orange-500/50 text-orange-600 dark:text-orange-400"
                          title={g.name}
                        >
                          {g.name}
                        </Badge>
                        <span className="shrink-0 text-zinc-400" aria-hidden>
                          →
                        </span>
                        <span className="min-w-0 flex-1 truncate text-left text-sm font-medium text-emerald-600 dark:text-emerald-400">
                          {g.roadmap}
                        </span>
                        {g.instances.length > 1 && (
                          <Badge
                            variant="secondary"
                            className="shrink-0 tabular-nums"
                            data-testid="pqc-roadmap-count"
                          >
                            ×{g.instances.length}
                          </Badge>
                        )}
                      </div>
                    </AccordionTrigger>
                    <AccordionContent>
                      <ul className="space-y-1.5 pb-1">
                        {g.instances.map((r, i) => (
                          <PqcInstanceHover
                            key={r.bom_ref || `${r.name}-${r.location}-${i}`}
                            row={r}
                            onOpenFinding={onOpenFinding}
                          />
                        ))}
                      </ul>
                    </AccordionContent>
                  </AccordionItem>
                ))}
              </Accordion>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/** 4 — Certificate expiry + related key/keystore material. */
const CERT_LIST_CAP = 8;

type CertRow = NonNullable<CbomDistributions["certificates"]>[number];
type KeyMaterialRow = NonNullable<CbomDistributions["key_material"]>[number];

function certRowsFromGraph(graph?: CbomGraph | null): CertRow[] {
  if (!graph?.nodes?.length) return [];
  return graph.nodes
    .filter((n) => n.asset_type === "certificate")
    .map((n) => ({
      name: n.label || n.id,
      not_valid_after: null,
      self_signed: false,
      expired: false,
      bom_ref: n.id,
    }));
}

function certRowsFromFindings(findings?: CbomFinding[] | null): CertRow[] {
  if (!findings?.length) return [];
  return findings
    .filter((f) => f.asset_type === "certificate")
    .map((f) => ({
      name: f.algorithm_name || f.title,
      not_valid_after: f.not_valid_after ?? null,
      self_signed: Boolean(f.self_signed),
      expired: Boolean(f.expired),
      location: f.location,
      bom_ref: f.bom_ref,
    }));
}

function keyMaterialFromFindings(findings?: CbomFinding[] | null): KeyMaterialRow[] {
  if (!findings?.length) return [];
  const rows: KeyMaterialRow[] = [];
  for (const f of findings) {
    if (f.asset_type !== "related-crypto-material") continue;
    const kind = f.material_kind || "key";
    if (
      !["private-key", "public-key", "secret-key", "key", "credential"].includes(kind)
    ) {
      continue;
    }
    rows.push({
      name: f.algorithm_name || f.title,
      material_kind: kind,
      container_format: f.container_format ?? null,
      location: f.location,
      bom_ref: f.bom_ref,
    });
  }
  return rows;
}

function keyMaterialFromGraph(graph?: CbomGraph | null): KeyMaterialRow[] {
  if (!graph?.nodes?.length) return [];
  return graph.nodes
    .filter((n) => n.asset_type === "related-crypto-material")
    .map((n) => ({
      name: n.label || n.id,
      material_kind: "key",
      bom_ref: n.id,
    }));
}

function resolveCertificates(
  distributions: CbomDistributions | null | undefined,
  graph?: CbomGraph | null,
  findings?: CbomFinding[] | null,
): CertRow[] {
  const fromDist = distributions?.certificates ?? [];
  if (fromDist.length > 0) return fromDist;
  const fromGraph = certRowsFromGraph(graph);
  if (fromGraph.length > 0) return fromGraph;
  return certRowsFromFindings(findings);
}

function resolveKeyMaterial(
  distributions: CbomDistributions | null | undefined,
  graph?: CbomGraph | null,
  findings?: CbomFinding[] | null,
): KeyMaterialRow[] {
  const fromDist = distributions?.key_material ?? [];
  if (fromDist.length > 0) return fromDist;
  const fromFindings = keyMaterialFromFindings(findings);
  if (fromFindings.length > 0) return fromFindings;
  return keyMaterialFromGraph(graph);
}

function CertificateExpiry({
  certificates,
  keyMaterial,
}: {
  certificates: CertRow[];
  keyMaterial: KeyMaterialRow[];
}) {
  const rows = useMemo(() => {
    const certs = certificates ?? [];
    const valid = certs.filter((c) => !c.expired).length;
    const expired = certs.filter((c) => c.expired).length;
    const selfSigned = certs.filter((c) => c.self_signed).length;
    return [
      { name: "Valid", count: valid, fill: C.strong },
      { name: "Expired", count: expired, fill: C.weak },
      { name: "Self-signed", count: selfSigned, fill: C.moderate },
    ].filter((d) => d.count > 0);
  }, [certificates]);
  const listRows = useMemo(() => {
    const certs = certificates ?? [];
    const sorted = [...certs].sort((a, b) => {
      const rank = (c: CertRow) => (c.expired ? 0 : c.near_expiry ? 1 : 2);
      const d = rank(a) - rank(b);
      return d !== 0 ? d : a.name.localeCompare(b.name);
    });
    return sorted.slice(0, CERT_LIST_CAP);
  }, [certificates]);
  const materialList = useMemo(() => {
    const mats = keyMaterial ?? [];
    return [...mats]
      .sort((a, b) => a.name.localeCompare(b.name))
      .slice(0, CERT_LIST_CAP);
  }, [keyMaterial]);
  const certCount = certificates?.length ?? 0;
  const matCount = keyMaterial?.length ?? 0;
  const overflow = Math.max(0, certCount - CERT_LIST_CAP);
  const matOverflow = Math.max(0, matCount - CERT_LIST_CAP);
  const emptyBoth = certCount === 0 && matCount === 0;

  const emptyMessage =
    matCount === 0 && certCount === 0
      ? "No X.509 certificates or key material in this scan"
      : certCount === 0
        ? `No X.509 certificates — ${matCount} key/keystore asset${matCount === 1 ? "" : "s"} inventoried (keys have no notAfter)`
        : "No X.509 certificates in this scan";

  return (
    <Card className="border-zinc-200 dark:border-zinc-800">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          Certificate expiry
        <InfoTip id="cbom.chart.cert_expiry" />
        </CardTitle>
        <CardDescription>
          X.509 validity and related key / keystore material
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {emptyBoth ? (
          <EmptyChart message={emptyMessage} />
        ) : (
          <>
            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                X.509 certificates ({certCount})
              </p>
              {certCount === 0 ? (
                <p className="text-sm text-zinc-500 dark:text-zinc-400">{emptyMessage}</p>
              ) : (
                <>
                  {rows.length > 0 && (
                    <ChartContainer config={countConfig} className="aspect-auto h-[160px] w-full">
                      <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                        <XAxis dataKey="name" tickLine={false} axisLine={false} className="text-[10px]" />
                        <YAxis allowDecimals={false} width={28} tickLine={false} axisLine={false} className="text-[10px]" />
                        <ChartTooltip content={<ChartTooltipContent />} />
                        <Bar dataKey="count" radius={3}>
                          {rows.map((d, i) => (
                            <Cell key={i} fill={d.fill} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ChartContainer>
                  )}
                  <div className="space-y-2">
                    {listRows.map((c, i) => (
                      <div
                        key={`${c.name}-${c.not_valid_after ?? ""}-${i}`}
                        className="flex items-start justify-between gap-2 rounded-md border border-zinc-200 p-2 dark:border-zinc-800"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                            {c.name}
                          </p>
                          <p className="truncate text-xs text-zinc-500 dark:text-zinc-400">
                            {c.not_valid_after
                              ? `Expires ${c.not_valid_after.slice(0, 10)}`
                              : "Expiry unknown"}
                            {c.location ? ` · ${c.location}` : ""}
                          </p>
                        </div>
                        <div className="flex shrink-0 flex-wrap justify-end gap-1">
                          {c.expired && (
                            <Badge variant="outline" className="border-red-500/50 text-red-600 dark:text-red-400">
                              Expired
                            </Badge>
                          )}
                          {!c.expired && c.near_expiry && (
                            <Badge variant="outline" className="border-orange-500/50 text-orange-600 dark:text-orange-400">
                              Near expiry
                            </Badge>
                          )}
                          {c.self_signed && (
                            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
                              Self-signed
                            </Badge>
                          )}
                          {!c.expired && !c.near_expiry && !c.self_signed && (
                            <Badge variant="outline" className="border-emerald-500/50 text-emerald-600 dark:text-emerald-400">
                              Valid
                            </Badge>
                          )}
                        </div>
                      </div>
                    ))}
                    {overflow > 0 && (
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        +{overflow} more
                      </p>
                    )}
                  </div>
                </>
              )}
            </div>

            <div className="space-y-2 border-t border-zinc-200 pt-3 dark:border-zinc-800">
              <p className="text-xs font-medium uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                Key / keystore material ({matCount})
              </p>
              {matCount === 0 ? (
                <p className="text-sm text-zinc-500 dark:text-zinc-400">
                  No private keys or keystore containers in this scan
                </p>
              ) : (
                <div className="space-y-2">
                  {materialList.map((m, i) => (
                    <div
                      key={`${m.name}-${m.material_kind}-${i}`}
                      className="flex items-start justify-between gap-2 rounded-md border border-zinc-200 p-2 dark:border-zinc-800"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                          {m.name}
                        </p>
                        <p className="truncate text-xs text-zinc-500 dark:text-zinc-400">
                          {m.location || "location unknown"}
                          {m.container_format ? ` · ${m.container_format}` : ""}
                          {m.parse_status === "opaque" ? " · opaque (no password parse)" : ""}
                        </p>
                      </div>
                      <Badge variant="outline" className="border-slate-500/50 text-slate-600 dark:text-slate-300">
                        {m.material_kind}
                      </Badge>
                    </div>
                  ))}
                  {matOverflow > 0 && (
                    <p className="text-xs text-zinc-500 dark:text-zinc-400">
                      +{matOverflow} more
                    </p>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** 5 — Protocol / TLS: protocol assets by label, weak versions in red. */
function ProtocolTls({ data }: { data: Record<string, number> }) {
  const rows = useMemo(
    () =>
      Object.entries(data ?? {})
        .map(([name, count]) => {
          const weak = /ssl|tls\s*1\.[01]\b/i.test(name);
          return { name, count, fill: weak ? C.weak : C.strong };
        })
        .filter((d) => d.count > 0)
        .sort((a, b) => b.count - a.count),
    [data],
  );
  return (
    <Card className="border-zinc-200 dark:border-zinc-800">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <Network className="w-4 h-4" />
          Protocol / TLS
        <InfoTip id="cbom.chart.protocols" />
        </CardTitle>
        <CardDescription>Transport-security protocols in use</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyChart message="No protocols detected" />
        ) : (
          <ChartContainer config={countConfig} className="aspect-auto h-[260px] w-full">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 8, bottom: 0, left: 0 }}>
              <XAxis type="number" hide />
              <YAxis dataKey="name" type="category" width={90} tickLine={false} axisLine={false} className="text-[10px]" />
              <ChartTooltip content={<ChartTooltipContent />} />
              {(["High", "Medium", "Low"] as const).map((impact) => (
                <Bar key={impact} dataKey={impact} name={impact} stackId="impact" fill={IMPACT_TONE[impact]} />
              ))}
            </BarChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}

/** 6 — Asset-type breakdown: crypto inventory grouped by CycloneDX assetType. */
function AssetTypeDistribution({ graph }: { graph: CbomGraph }) {
  const rows = useMemo(() => {
    const buckets: Record<string, number> = {};
    for (const n of graph.nodes ?? []) {
      const k = assetTypeKey(n);
      buckets[k] = (buckets[k] ?? 0) + 1;
    }
    // stable, spec-ordered so the breakdown reads consumers → primitives → libs
    const ORDER = ["algorithm", "certificate", "protocol", "related-crypto-material", "library", "other"];
    return ORDER.filter((k) => buckets[k] > 0).map((k) => ({
      name: ASSET_TYPE_LABELS[k] ?? k,
      count: buckets[k],
      fill: ASSET_TYPE_COLOR[k] ?? C.neutral,
    }));
  }, [graph]);
  return (
    <Card className="border-zinc-200 dark:border-zinc-800">
      <CardHeader>
        <CardTitle className="text-base flex items-center gap-2">
          <Layers className="w-4 h-4 text-indigo-500" />
          Asset types
        <InfoTip id="cbom.chart.asset_types" />
        </CardTitle>
        <CardDescription>Crypto inventory by CycloneDX asset class</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyChart message="No crypto assets detected" />
        ) : (
          <ChartContainer config={countConfig} className="aspect-auto h-[260px] w-full">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 8, bottom: 0, left: 0 }}>
              <XAxis type="number" hide />
              <YAxis dataKey="name" type="category" width={110} tickLine={false} axisLine={false} className="text-[10px]" />
              <ChartTooltip content={<ChartTooltipContent />} />
              {(["High", "Medium", "Low"] as const).map((impact) => (
                <Bar key={impact} dataKey={impact} name={impact} stackId="impact" fill={IMPACT_TONE[impact]} />
              ))}
            </BarChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}

// ── crypto dependency graph (I1 cbom_graph) via shared BomGraphCard ──────────

/** 7 — Crypto dependency graph: cert/protocol/material lineage → algorithms. */
function CryptoDependencyGraph({
  graph,
  graphCompact,
  graphExpanded,
}: {
  graph?: CbomGraph | null;
  graphCompact?: CbomGraph | BomGraph | null;
  graphExpanded?: CbomGraph | BomGraph | null;
}) {
  const compact = useMemo(
    () =>
      pickBomGraph({
        mode: "compact",
        full: graph as BomGraph | null | undefined,
        compact: graphCompact as BomGraph | null | undefined,
        expanded: graphExpanded as BomGraph | null | undefined,
      }),
    [graph, graphCompact, graphExpanded]
  );
  const expanded = useMemo(
    () =>
      pickBomGraph({
        mode: "expanded",
        full: graph as BomGraph | null | undefined,
        compact: graphCompact as BomGraph | null | undefined,
        expanded: graphExpanded as BomGraph | null | undefined,
      }),
    [graph, graphCompact, graphExpanded]
  );
  if (!compact || (compact.nodes?.length ?? 0) === 0) return null;
  return (
    <BomGraphCard
      lane="cbom"
      graph={compact}
      expandedGraph={expanded}
      title="Crypto dependency graph"
      description="Folders contain crypto assets; libraries provide them; each asset belongs to an algorithm family. Certificate / protocol / key lineage from the CycloneDX file. Riskiest assets first; the rest are folded into +N nodes."
      icon={<Share2 className="w-4 h-4 text-indigo-500" />}
      heightClass="h-[360px]"
    />
  );
}

/** 8 — Compliance tri-state matrix via shared ComplianceMatrix (Phase 0). */
function CbomComplianceMatrix({
  compliance,
  onAttest,
  variant,
}: {
  compliance: CbomCompliance;
  onAttest?: AttestHandler;
  /** "run" (12-A): one scorecard per framework, a click opens its requirements inline */
  variant?: "run";
}) {
  // the frameworks that bind the team and chips named after them ("India / CERT-In" for a bank SEBI does not
  // regulate), when the page has the server's view; without one, every framework and the pinned chips, as before
  const team = teamCompliance(compliance, FRAMEWORK_GROUPS_CBOM_WITH_INDIA, useContext(ComplianceApplicabilityContext));
  if (variant === "run") {
    const cards = <ComplianceScorecards compliance={team.compliance} groups={team.groups} onAttest={onAttest} />;
    if (!team.note) return cards;
    return (
      <div className="space-y-2" data-testid="cbom-compliance-team">
        {cards}
        <p className="text-xs text-zinc-500" data-testid="cbom-applicability-note">{team.note}</p>
      </div>
    );
  }
  const matrix = (
    <ComplianceMatrix
      compliance={team.compliance}
      title="Crypto compliance readiness"
      icon="scale"
      groups={team.groups}
      defaultGroup="all"
      enableFailingOnly
      enableAttestation
      onAttest={onAttest}
      className="border-zinc-200 dark:border-zinc-800 col-span-full"
    />
  );
  if (!team.note) return matrix;
  return (
    <div className="col-span-full space-y-2" data-testid="cbom-compliance-team">
      {matrix}
      <p className="text-xs text-zinc-500" data-testid="cbom-applicability-note">{team.note}</p>
    </div>
  );
}

/** The parts of CbomCryptoCharts a caller can ask for (`parts`); all of them when `parts` is left out. */
export const CRYPTO_CHART_PARTS = [
  "algorithms", "weak", "readiness", "qv", "roadmap", "assetTypes", "certExpiry", "protocols", "graph", "compliance",
] as const;
export type CryptoChartPart = (typeof CRYPTO_CHART_PARTS)[number];

/**
 * Composes the CBOM crypto charts. Renders nothing when the run-object carries
 * no `cbom_distributions` (e.g. a legacy worker CBOM scan) so the existing
 * dashboard charts remain the sole view in that case. The two graph-fed
 * visualizations (asset-type breakdown + crypto dependency graph, F1) render
 * only when the I1 `cbom_graph` projection is present; the compliance tri-state
 * matrix (F3) renders only when `cbom_compliance` carries ≥1 framework.
 *
 * Run results redesign: `parts` renders only the named charts (default: all, exactly as before); `variant="run"`
 * lays the charts out as one uniform card grid, the quantum-vulnerable list as fix cards (09-A) and the compliance
 * readiness as framework scorecards (12-A), and renders the graph and compliance parts from their own data when the
 * run has no distributions. Without `variant` the output is unchanged (code scans: codeModeSnapshot.test.ts).
 */
export function CbomCryptoCharts({
  distributions,
  graph,
  graphCompact,
  graphExpanded,
  compliance,
  onAttest,
  findings,
  inventory,
  onOpenFinding,
  showCodeHeatmap = true,
  readinessScope = "code",
  parts,
  variant,
}: {
  distributions?: CbomDistributions | null;
  graph?: CbomGraph | null;
  graphCompact?: CbomGraph | BomGraph | null;
  graphExpanded?: CbomGraph | BomGraph | null;
  compliance?: CbomCompliance | null;
  onAttest?: AttestHandler;
  /** Findings list for bom_ref → Dialog join (optional; HoverCard still works). */
  findings?: CbomFinding[] | null;
  /** Every row of the scan (findings + clean inventory) for the readiness gauge; the findings when absent. */
  inventory?: QuantumFields[] | null;
  onOpenFinding?: (finding: CbomFinding) => void;
  /** false on a Sources run page: its heat-map and certificate calendar come from the run API (RunInsights). */
  showCodeHeatmap?: boolean;
  /** "run": the readiness card shows posture's figure over the judged assets (QA round 4, C); "code": every asset */
  readinessScope?: "run" | "code";
  /** the charts to render (CRYPTO_CHART_PARTS keys); default all */
  parts?: readonly CryptoChartPart[];
  /** "run": the run results page's layout (see above); default: the code page's */
  variant?: "run";
}) {
  const has = (k: CryptoChartPart) => !parts || parts.includes(k);
  const hasGraph =
    (!!graph && (graph.nodes?.length ?? 0) > 0) ||
    (!!graphCompact && (graphCompact.nodes?.length ?? 0) > 0);
  const hasCompliance =
    !!compliance &&
    Object.entries(compliance).some(
      ([k, v]) => k !== "disclaimer" && typeof v === "object" && v !== null
    );
  if (!distributions) {
    // a run's dependency graph and compliance readiness come from /parity, not from the distributions: they still render
    if (variant !== "run") return null;
    const graphPart = has("graph") && hasGraph;
    const compliancePart = has("compliance") && hasCompliance;
    if (!graphPart && !compliancePart) return null;
    return (
      <div className="space-y-6" data-testid="crypto-charts" data-variant="run">
        {graphPart && <CryptoDependencyGraph graph={graph} graphCompact={graphCompact} graphExpanded={graphExpanded} />}
        {compliancePart && <CbomComplianceMatrix compliance={compliance!} onAttest={onAttest} variant="run" />}
      </div>
    );
  }
  const pqc = distributions.pqc;
  // Legacy scans: migration[] lacks location/bom_ref — join from findings so
  // Accordion instances show real paths without requiring a rescan.
  const migration = enrichPqcMigrationFromFindings(
    pqc?.migration ?? [],
    findings ?? [],
  );
  // The PQC readiness detail (F2 list + roadmap) renders whenever the scan graded
  // any quantum-relevant algorithm — even a fully quantum-safe repo, where the
  // panel reassures ("no migration required") rather than starving.
  const hasPqcDetail = (pqc?.quantum_vulnerable ?? 0) + (pqc?.quantum_safe ?? 0) > 0;

  const openPqcFinding = (partial: CbomFinding) => {
    if (!onOpenFinding) return;
    const list = findings ?? [];
    const ref = (partial.bom_ref || "").trim();
    if (ref && list.length) {
      const matched = filterFindingsByRelatedRefs(list, [ref]);
      if (matched[0]) {
        onOpenFinding(matched[0]);
        return;
      }
    }
    // Title + location (works for legacy findings without bom_ref)
    const title = (partial.title || partial.algorithm_name || "").toLowerCase();
    const loc = (partial.location || "").toLowerCase();
    if (title && loc && list.length) {
      const byLoc = list.find(
        (f) =>
          (f.algorithm_name || f.title || "").toLowerCase() === title &&
          (f.location || "").toLowerCase() === loc,
      );
      if (byLoc) {
        onOpenFinding(byLoc);
        return;
      }
    }
    onOpenFinding(partial);
  };

  if (variant === "run") {
    // 08-A: every chart card the same size in one grid; the PQC detail (09-A), the graph and compliance full width
    const cell = "min-w-0 [&>[data-slot=card]]:h-full";
    const cards = [
      has("algorithms") && <div key="algorithms" className={cell}><AlgorithmDistribution data={distributions.algorithms} /></div>,
      has("weak") && <div key="weak" className={cell}><WeakCryptoFindings data={distributions.weakness} impacts={distributions.weakness_impacts} /></div>,
      has("readiness") && (
        <div key="readiness" className={cell}>
          <PqcReadinessGauge pqc={distributions.pqc} rows={inventory ?? findings} scope={readinessScope} />
        </div>
      ),
      has("assetTypes") && graph && (graph.nodes?.length ?? 0) > 0 && (
        <div key="assetTypes" className={cell}><AssetTypeDistribution graph={graph} /></div>
      ),
      has("certExpiry") && (
        <div key="certExpiry" className={cell}>
          <CertificateExpiry
            certificates={resolveCertificates(distributions, graph, findings)}
            keyMaterial={resolveKeyMaterial(distributions, graph, findings)}
          />
        </div>
      ),
      has("protocols") && <div key="protocols" className={cell}><ProtocolTls data={distributions.protocols} /></div>,
    ].filter(Boolean);
    const pqcParts = hasPqcDetail && (has("qv") || has("roadmap"));
    return (
      <div className="space-y-6" data-testid="crypto-charts" data-variant="run">
        {cards.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 md:max-xl:[&>*:last-child:nth-child(odd)]:col-span-2 xl:[&>*:last-child:nth-child(3n+2)]:col-span-2" data-testid="crypto-chart-grid">{cards}</div>
        )}
        {pqcParts && (
          <div className="space-y-6">
            {has("qv") && <QuantumVulnerableList migration={migration} onOpenFinding={openPqcFinding} variant="run" />}
            {has("roadmap") && <MigrationRoadmap migration={migration} onOpenFinding={openPqcFinding} />}
          </div>
        )}
        {showCodeHeatmap && (
          <CodeHeatmapAndCalendar
            findings={findings ?? []}
            certificates={resolveCertificates(distributions, graph, findings)}
          />
        )}
        {has("graph") && hasGraph && (
          <CryptoDependencyGraph graph={graph} graphCompact={graphCompact} graphExpanded={graphExpanded} />
        )}
        {has("compliance") && hasCompliance && (
          <CbomComplianceMatrix compliance={compliance!} onAttest={onAttest} variant="run" />
        )}
      </div>
    );
  }

  const row1 = has("algorithms") || has("weak") || has("readiness");
  const row3 = (has("assetTypes") && !!graph && (graph.nodes?.length ?? 0) > 0) || has("certExpiry") || has("protocols");
  return (
    <div className="space-y-6">
      {row1 && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {has("algorithms") && <AlgorithmDistribution data={distributions.algorithms} />}
          {has("weak") && <WeakCryptoFindings data={distributions.weakness} impacts={distributions.weakness_impacts} />}
          {has("readiness") && <PqcReadinessGauge pqc={distributions.pqc} rows={inventory ?? findings} scope={readinessScope} />}
        </div>
      )}
      {hasPqcDetail && (has("qv") || has("roadmap")) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {has("qv") && <QuantumVulnerableList migration={migration} onOpenFinding={openPqcFinding} />}
          {has("roadmap") && <MigrationRoadmap migration={migration} onOpenFinding={openPqcFinding} />}
        </div>
      )}
      {row3 && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {has("assetTypes") && graph && (graph.nodes?.length ?? 0) > 0 && (
            <AssetTypeDistribution graph={graph} />
          )}
          {has("certExpiry") && (
            <CertificateExpiry
              certificates={resolveCertificates(distributions, graph, findings)}
              keyMaterial={resolveKeyMaterial(distributions, graph, findings)}
            />
          )}
          {has("protocols") && <ProtocolTls data={distributions.protocols} />}
        </div>
      )}
      {showCodeHeatmap && (
        <CodeHeatmapAndCalendar
          findings={findings ?? []}
          certificates={resolveCertificates(distributions, graph, findings)}
        />
      )}
      {has("graph") && hasGraph && (
        <div className="grid grid-cols-1 gap-6">
          <CryptoDependencyGraph
            graph={graph}
            graphCompact={graphCompact}
            graphExpanded={graphExpanded}
          />
        </div>
      )}
      {has("compliance") && hasCompliance && (
        <div className="grid grid-cols-1 gap-6">
          <CbomComplianceMatrix compliance={compliance!} onAttest={onAttest} />
        </div>
      )}
    </div>
  );
}

/** Certificate expiry + key / keystore material of a distributions payload (with the code page's graph / findings
 * fallbacks): the "Certificate expiry" card, for callers outside the chart grid (the run page's CertificatesCard). */
export function CbomCertificateExpiry({ distributions, graph, findings }: {
  distributions: CbomDistributions | null | undefined;
  graph?: CbomGraph | null;
  findings?: CbomFinding[] | null;
}) {
  return (
    <CertificateExpiry
      certificates={resolveCertificates(distributions, graph, findings)}
      keyMaterial={resolveKeyMaterial(distributions, graph, findings)}
    />
  );
}

/** Heat-map (algorithm family × source file, or asset type) and the certificate calendar from
 * ``cbom_distributions.certificates``: the same views a collection run shows, built from data this page has, stacked
 * full width like the run's (RunInsights). Source is the default, matching "Algorithm family × source". */
function CodeHeatmapAndCalendar({ findings, certificates }: { findings: CbomFinding[]; certificates: CertRow[] }) {
  const [by, setBy] = useState<"source" | "type">("source");
  const heat = useMemo(() => codeHeatmap(findings as unknown as CodeHeatRow[], by), [findings, by]);
  const certs = useMemo(
    () => certificates.filter((c) => c.not_valid_after).map((c) => ({ name: c.name, not_after: c.not_valid_after, location: c.location })),
    [certificates],
  );
  if (heat.rows.length === 0 && certs.length === 0) return null;
  return (
    <div className="grid grid-cols-1 gap-6">
      {heat.rows.length > 0 && (
        <Card>
          <CardContent className="pt-6 space-y-2">
            <div className="flex gap-2 text-xs" role="group" aria-label="Heat-map columns">
              {(["source", "type"] as const).map((v) => (
                <button key={v} type="button" aria-pressed={by === v} onClick={() => setBy(v)}
                  className={`rounded px-2 py-0.5 cursor-pointer border ${by === v ? "bg-zinc-900 text-white dark:bg-white dark:text-zinc-900" : "border-zinc-300 dark:border-zinc-700"}`}>
                  By {v === "source" ? "source" : "asset type"}
                </button>
              ))}
            </div>
            <CryptoHeatmap data={heat} title={`Algorithm family × ${by === "source" ? "source" : "asset type"}`} testId="code-heatmap" />
          </CardContent>
        </Card>
      )}
      <Card>
        <CardContent className="pt-6">
          {certs.length > 0 ? (
            <CertCalendar certs={certs} testId="code-cert-calendar" />
          ) : (
            <p className="text-xs text-zinc-500" data-testid="code-cert-calendar">No certificates with an expiry date in this scan.</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export default CbomCryptoCharts;
