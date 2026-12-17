"use client";

import { useMemo, useState, useEffect } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { sanitizeMarkdown } from "@/utils/sanitize";
import { useRouter, useSearchParams } from "next/navigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  DropdownMenuLabel,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu";
import { ScrollArea, ScrollBar } from "@/components/ui/scroll-area";
import RemediationPanel from "@/components/RemediationPanel";
import {
  AlertTriangle,
  ArrowLeft,
  ScanSearch,
  Search,
  Target,
  Percent,
  Shield,
  Activity,
  Zap,
  Wrench,
  Clock,
  MinusCircle,
  Pencil,
  CheckCircle,
  EyeOff,
  Loader2,
  Circle,
  Download,
  MessageCircle,
  BarChart3,
  Ticket,
  Filter,
  ChevronDown,
  Check,
  X,
} from "lucide-react";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  ChartLegend,
  ChartLegendContent,
  type ChartConfig,
} from "@/components/ui/chart";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  XAxis,
  YAxis,
} from "recharts";
import { Progress } from "@/components/ui/progress";
import type { DASTSingleScanDashboard } from "@/utils/backend_api";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toggleFindingState, createTicket, updateScan, type ScanTicketingIntegrationSettings } from "@/utils/backend_api";
import { toast } from "@/utils/toast";
import { showErrorToast } from "@/utils/error-handler";
import FindingSelectionMenu from "@/components/finding-selection-menu";
import TicketingIntegrationsSettings from "@/components/ticketing-integrations-settings";
import Link from "next/link";
import { RESULTS_HEADER } from "@/components/resultsHeaderLayout";
import { postureOf, riskCellHint, riskCellText, riskTone } from "@/utils/riskPosture";

/** DAST finding as returned by backend (get_findings_for_scan_type dast branch) */
export interface DASTFinding {
  id: string;
  title?: string | null;
  url?: string | null;
  description?: string | null;
  impact?: string | null;
  risk_score?: number;
  status?: string | null;
  compliance_controls?: Record<string, string> | unknown;
  owasp_top_10?: Record<string, string> | unknown;
  suggested_fix?: string | null;
  category?: string | null;
  confidence?: string | null;
  cwe?: string[] | null;
  finding_codes?: string[] | null;
  verification_status?: string | null;
  affected_urls?: string[] | null;
  affected_url_count?: number | null;
  remediation?: import('@/utils/backend_api').RemediationData | null;
}

export interface DASTResultsProps {
  teamId: string;
  scanId: number;
  title?: string;
  scanStatus?: string;
  dashboard: DASTSingleScanDashboard | null;
  findings?: DASTFinding[] | unknown[] | null;
  scanMetadata?: Record<string, unknown> | null;
  integrationSettings?: Record<string, unknown> | null;
  onIntegrationSettingsUpdated?: () => void;
  onDownloadReport?: () => void;
  isExporting?: boolean;
}

function scannedUrlLabel(raw: string): string {
  try {
    const url = new URL(raw);
    const sensitive = /token|csrf|session|password|passwd|secret|auth/i;
    const kept = [...url.searchParams.entries()].filter(([key]) => !sensitive.test(key));
    url.search = "";
    url.hash = "";
    for (const [key, value] of kept) url.searchParams.append(key, value);
    return url.toString();
  } catch {
    return raw.split(/[?#]/, 1)[0];
  }
}

function findingPreview(text: string): string {
  return text
    .replace(/```[a-z]*\n?/gi, " ")
    .replace(/\*\*/g, "")
    .replace(/`/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function FindingMarkdown({ text }: { text: string }) {
  return (
    <div className="text-sm leading-relaxed text-zinc-800 dark:text-zinc-200 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:pl-5 [&_ul]:my-2 [&_ul]:list-disc [&_ul]:pl-5 [&_li]:my-1 [&_p]:my-2 [&_strong]:font-semibold [&_pre]:my-2 [&_pre]:overflow-x-auto [&_pre]:rounded-md [&_pre]:bg-zinc-950 [&_pre]:p-3 [&_pre]:text-xs [&_pre]:text-zinc-100 [&_code]:font-mono">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ children }) => <span>{children}</span>,
        }}
      >
        {sanitizeMarkdown(text)}
      </ReactMarkdown>
    </div>
  );
}

function getFindingStatusBadgeClass(status: string): string {
  const s = (status ?? "").toLowerCase().replace(/\s/g, "_");
  if (s === "fixed") return "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-200";
  if (s === "ignored") return "bg-zinc-100 text-zinc-700 dark:bg-zinc-700/50 dark:text-zinc-200";
  if (s === "in_progress") return "bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200";
  if (s === "not_started") return "bg-slate-100 text-slate-600 dark:bg-slate-700/50 dark:text-slate-300";
  return "bg-zinc-100 text-zinc-600 dark:bg-zinc-700/50 dark:text-zinc-300";
}

function getCategoryBadgeClass(category: string): string {
  const c = (category ?? "").toLowerCase().replace(/\s/g, "_");
  if (!c || c === "—") return "bg-zinc-100 text-zinc-600 dark:bg-zinc-700/50 dark:text-zinc-300";
  if (c.includes("xss")) return "bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-200";
  if (c.includes("sql") || c.includes("injection")) return "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200";
  if (c.includes("header") || c.includes("security")) return "bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-200";
  if (c.includes("ssrf") || c.includes("redirect")) return "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200";
  if (c.includes("xxe") || c.includes("xml")) return "bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-200";
  if (c.includes("csrf")) return "bg-cyan-100 text-cyan-800 dark:bg-cyan-900/40 dark:text-cyan-200";
  if (c.includes("auth") || c.includes("login")) return "bg-indigo-100 text-indigo-800 dark:bg-indigo-900/40 dark:text-indigo-200";
  return "bg-sky-100 text-sky-800 dark:bg-sky-900/40 dark:text-sky-200";
}

function getConfidenceBadgeClass(confidence: string): string {
  const c = (confidence ?? "").toLowerCase().trim();
  if (!c || c === "—") return "bg-zinc-100 text-zinc-600 dark:bg-zinc-700/50 dark:text-zinc-300";
  if (c === "high") return "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-200";
  if (c === "medium") return "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200";
  if (c === "low") return "bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200";
  return "bg-slate-100 text-slate-600 dark:bg-slate-700/50 dark:text-slate-300";
}

function countFindingField(val: unknown): number {
  if (val == null) return 0;
  if (Array.isArray(val)) return val.length;
  if (typeof val === "object" && !Array.isArray(val)) return Object.keys(val).length;
  return 0;
}

function normalizeLabel(value: string): string {
  return value.toLowerCase().replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
}

function findingMappedValues(val: unknown): string[] {
  return getOwaspComplianceEntries(val).map(([, value]) => String(value).trim()).filter(Boolean);
}

function standardOf(mapped: string): { standard: string; reason: string } {
  const dash = mapped.indexOf(" - ");
  if (dash === -1) return { standard: mapped, reason: mapped };
  return { standard: mapped.slice(0, dash).trim(), reason: mapped.slice(dash + 3).trim() || mapped };
}

function categoriesMatch(findingCategory: string, chartCategory: string): boolean {
  return normalizeLabel(findingCategory) === normalizeLabel(chartCategory);
}

type FindingsChartFilter =
  | { type: "compliance"; standard: string }
  | { type: "owasp"; category: string }
  | { type: "category"; category: string }
  | { type: "confidence"; confidence: string }
  | { type: "status"; status: string };

function getOwaspComplianceEntries(val: unknown): [string, string][] {
  if (val == null) return [];
  if (Array.isArray(val)) {
    return val.map((item) => {
      if (item && typeof item === "object") {
        const entries = Object.entries(item).filter(([, v]) => v != null && String(v).trim() !== "");
        if (entries.length > 0) return [entries[0][0], String(entries[0][1])] as [string, string];
        const k = Object.keys(item)[0];
        return [k ?? "", ""] as [string, string];
      }
      return ["", ""] as [string, string];
    });
  }
  if (typeof val === "object" && !Array.isArray(val)) {
    return Object.entries(val).filter(([, v]) => v != null && String(v).trim() !== "") as [string, string][];
  }
  return [];
}

export default function DASTResults({
  teamId,
  scanId,
  dashboard,
  findings,
  scanMetadata,
  integrationSettings,
  onIntegrationSettingsUpdated,
  onDownloadReport,
  isExporting = false,
}: DASTResultsProps) {
  const queryClient = useQueryClient();
  const router = useRouter();
  const searchParams = useSearchParams();
  const origin = searchParams.get("origin");

  const [selectedFinding, setSelectedFinding] = useState<DASTFinding | null>(null);
  const [activeTab, setActiveTab] = useState<"results" | "ticketing">("results");
  const [selectedRowIds, setSelectedRowIds] = useState<Set<string>>(new Set());
  const [jiraProjectId, setJiraProjectId] = useState("");
  const [autoCreateTickets, setAutoCreateTickets] = useState(false);

  const findingsList = Array.isArray(findings) ? (findings as DASTFinding[]) : [];
  const hasFindings = findingsList.length > 0;
  const scannedUrls = useMemo(() => {
    const raw = scanMetadata?.urls_included;
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((item): item is string => typeof item === "string" && item.trim() !== "")
      .map(scannedUrlLabel);
  }, [scanMetadata]);

  const [findingsSearchQuery, setFindingsSearchQuery] = useState("");
  const [urlsOpen, setUrlsOpen] = useState(false);
  type RiskScoreFilter = "all" | "critical" | "high" | "medium" | "low";
  const [filterRiskScore, setFilterRiskScore] = useState<RiskScoreFilter>("all");
  const [chartFilter, setChartFilter] = useState<FindingsChartFilter | null>(null);

  function matchesRiskScoreFilter(score: number | null, filter: RiskScoreFilter): boolean {
    if (filter === "all") return true;
    if (score == null) return false;
    // Same bands as the CVSS cell colors.
    if (filter === "critical") return score >= 9;
    if (filter === "high") return score >= 7 && score < 9;
    if (filter === "medium") return score >= 4 && score < 7;
    if (filter === "low") return score < 4;
    return true;
  }

  function focusFindings() {
    window.setTimeout(() => {
      document.getElementById("dast-findings")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 0);
  }

  function toggleCvss(band: RiskScoreFilter) {
    setFilterRiskScore((current) => (current === band ? "all" : band));
    focusFindings();
  }

  function toggleChart(next: FindingsChartFilter) {
    setChartFilter((current) => (current && JSON.stringify(current) === JSON.stringify(next) ? null : next));
    focusFindings();
  }

  const RISK_SCORE_LABELS: Record<RiskScoreFilter, string> = {
    all: "CVSS",
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
  };

  const filteredFindingsList = useMemo(() => {
    let list = findingsList;

    const q = findingsSearchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter((f) => {
        const title = ((f.title ?? "") + "").toLowerCase();
        const url = ((f.url ?? "") + "").toLowerCase();
        const description = ((f.description ?? "") + "").toLowerCase();
        const impact = ((f.impact ?? "") + "").toLowerCase();
        const status = ((f.status ?? "") + "").toLowerCase();
        const category = ((f.category ?? "") + "").toLowerCase();
        const confidence = ((f.confidence ?? "") + "").toLowerCase();
        const suggestedFix = ((f.suggested_fix ?? "") + "").toLowerCase();
        return (
          title.includes(q) ||
          url.includes(q) ||
          description.includes(q) ||
          impact.includes(q) ||
          status.includes(q) ||
          category.includes(q) ||
          confidence.includes(q) ||
          suggestedFix.includes(q)
        );
      });
    }

    list = list.filter((f) => matchesRiskScoreFilter(f.risk_score ?? null, filterRiskScore));

    if (chartFilter?.type === "compliance") {
      list = list.filter((f) =>
        findingMappedValues(f.compliance_controls).some((mapped) => standardOf(mapped).standard === chartFilter.standard)
      );
    } else if (chartFilter?.type === "owasp") {
      list = list.filter((f) =>
        findingMappedValues(f.owasp_top_10).some((mapped) => mapped === chartFilter.category || mapped.endsWith(chartFilter.category))
      );
    } else if (chartFilter?.type === "category") {
      list = list.filter((f) => categoriesMatch(f.category ?? "", chartFilter.category));
    } else if (chartFilter?.type === "confidence") {
      list = list.filter((f) => (f.confidence ?? "").trim().toLowerCase() === chartFilter.confidence.toLowerCase());
    } else if (chartFilter?.type === "status") {
      list = list.filter((f) => (f.status ?? "not_started").replace(/_/g, " ").toLowerCase() === chartFilter.status.toLowerCase());
    }

    list = [...list].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0));

    return list;
  }, [findingsList, findingsSearchQuery, filterRiskScore, chartFilter]);

  const chartFilterReasons = useMemo(() => {
    if (!chartFilter || (chartFilter.type !== "compliance" && chartFilter.type !== "owasp")) return [];
    const reasons = new Set<string>();
    for (const finding of findingsList) {
      if (chartFilter.type === "compliance") {
        for (const mapped of findingMappedValues(finding.compliance_controls)) {
          const hit = standardOf(mapped);
          if (hit.standard === chartFilter.standard && hit.reason) reasons.add(hit.reason);
        }
      } else {
        for (const mapped of findingMappedValues(finding.owasp_top_10)) {
          if (mapped === chartFilter.category || mapped.endsWith(chartFilter.category)) {
            const reason = standardOf(mapped).reason;
            if (reason) reasons.add(reason);
          }
        }
      }
    }
    return [...reasons].slice(0, 8);
  }, [chartFilter, findingsList]);

  const hasActiveFindingsFilters =
    findingsSearchQuery.trim() !== "" || filterRiskScore !== "all" || chartFilter != null;

  const clearFindingsFilters = () => {
    setFindingsSearchQuery("");
    setFilterRiskScore("all");
    setChartFilter(null);
  };

  const chartFilterLabel = chartFilter
    ? chartFilter.type === "compliance"
      ? `${chartFilter.standard}: ${filteredFindingsList.length} of ${findingsList.length} findings`
      : chartFilter.type === "owasp"
        ? chartFilter.category
        : chartFilter.type === "category"
          ? chartFilter.category
          : chartFilter.type === "confidence"
            ? `${chartFilter.confidence} confidence`
            : chartFilter.status
    : "";

  const jiraFromSettings =
    integrationSettings && typeof integrationSettings === "object" && "jira" in integrationSettings
      ? (integrationSettings.jira as { jira_project_id?: string; auto_create_tickets?: boolean } | undefined)
      : undefined;
  const initialJiraProjectId = jiraFromSettings?.jira_project_id ?? "";
  useEffect(() => {
    setJiraProjectId(initialJiraProjectId);
  }, [initialJiraProjectId]);
  useEffect(() => {
    setAutoCreateTickets(jiraFromSettings?.auto_create_tickets === true);
  }, [jiraFromSettings?.auto_create_tickets]);

  const hasTicketingTab = !!teamId && !!scanId && onIntegrationSettingsUpdated != null;

  const toggleRowSelection = (findingId: string) => {
    setSelectedRowIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (!filteredFindingsList.length) return;
    if (selectedRowIds.size === filteredFindingsList.length) {
      setSelectedRowIds(new Set());
    } else {
      setSelectedRowIds(new Set(filteredFindingsList.map((f) => f.id)));
    }
  };

  const toggleFindingMutation = useMutation({
    mutationFn: ({ finding_id, state }: { finding_id: string; state: "fixed" | "ignored" | "in_progress" | "not_started" }) => {
      const tid = parseInt(teamId ?? "0", 10);
      if (!scanId || Number.isNaN(tid)) throw new Error("Missing team or scan");
      return toggleFindingState({ team_id: tid, type: "dast", scan_id: scanId, finding_id, state });
    },
    onSuccess: () => {
      const tid = parseInt(teamId ?? "0", 10);
      if (scanId != null && !Number.isNaN(tid)) {
        queryClient.invalidateQueries({ queryKey: ["dast-scan", tid, scanId] });
      }
      toast.success("Finding status updated");
    },
    onError: (err) => {
      showErrorToast(err, "Failed to update finding status");
    },
  });

  const updateIntegrationMutation = useMutation({
    mutationFn: (payload: { integration_settings: ScanTicketingIntegrationSettings }) => {
      const tid = parseInt(teamId ?? "0", 10);
      if (!scanId || Number.isNaN(tid)) throw new Error("Missing team or scan");
      return updateScan({ team_id: tid, type: "dast", scan_id: scanId, data: payload });
    },
    onSuccess: () => {
      onIntegrationSettingsUpdated?.();
      const tid = parseInt(teamId ?? "0", 10);
      if (scanId != null && !Number.isNaN(tid)) {
        queryClient.invalidateQueries({ queryKey: ["dast-scan", tid, scanId] });
      }
      toast.success("Ticketing settings saved");
    },
    onError: (err) => {
      showErrorToast(err, "Failed to save ticketing settings");
    },
  });

  const createJiraTicketsMutation = useMutation({
    mutationFn: async () => {
      const tid = parseInt(teamId ?? "0", 10);
      if (!scanId || Number.isNaN(tid)) throw new Error("Missing team or scan");
      const selected = findingsList.filter((f) => selectedRowIds.has(f.id));
      if (selected.length === 0) throw new Error("No findings selected");
      const impactCounts: Record<string, number> = {};
      for (const f of selected) {
        const impact = (f.impact ?? "Unknown").trim() || "Unknown";
        impactCounts[impact] = (impactCounts[impact] ?? 0) + 1;
      }
      const summary = `DAST findings: ${selected.length} (${Object.entries(impactCounts)
        .map(([k, v]) => `${k}: ${v}`)
        .join(", ")})`;
      const description = selected
        .map(
          (f) =>
            `[${(f.impact ?? "").trim() || "—"}] ${(f.title ?? "").trim() || "Untitled"}\nURL: ${f.url ?? "—"}\n${(f.description ?? "").trim().slice(0, 300)}`
        )
        .join("\n\n---\n\n");
      await createTicket(tid, "dast", scanId, {
        ticket_type: "jira",
        summary,
        description,
        finding_ids: selected.map((f) => f.id),
      });
    },
    onMutate: () => {
      const toastId = toast.loading("Creating Jira ticket(s)...");
      return { toastId };
    },
    onSuccess: (_, __, context) => {
      if (context?.toastId != null) toast.success(`Jira ticket(s) created for ${selectedRowIds.size} finding(s)`, { id: context.toastId });
      else toast.success(`Jira ticket(s) created for ${selectedRowIds.size} finding(s)`);
      setSelectedRowIds(new Set());
    },
    onError: (err, __, context) => {
      if (context?.toastId != null) toast.dismiss(context.toastId);
      showErrorToast(err, "Failed to create Jira ticket(s)");
    },
  });

  if (!dashboard && !hasFindings) {
    return (
      <div className="p-6 text-center text-zinc-500 dark:text-zinc-400">
        No dashboard data or findings available for this scan.
      </div>
    );
  }

  if (!dashboard) {
    return (
      <div className="min-h-screen bg-white dark:bg-zinc-900">
        <div className="border-b border-zinc-200 dark:border-zinc-800 px-4 py-3">
          <div className="max-w-7xl mx-auto flex items-center gap-4">
            <Link
              href={`/${teamId}/dast`}
              className="inline-flex items-center gap-2 text-sm text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
            >
              <ArrowLeft className="h-4 w-4" />
              Back to DAST scans
            </Link>
            View Your DAST Scan results in Detail
          
          </div>
        </div>
        <div className="p-6 max-w-7xl mx-auto space-y-4">
          <div className="flex flex-wrap items-center gap-3 mb-4">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-zinc-400" />
              <Input
                type="search"
                placeholder="Search by title, URL, description..."
                value={findingsSearchQuery}
                onChange={(e) => setFindingsSearchQuery(e.target.value)}
                className="pl-9 h-9 cursor-text"
                aria-label="Search findings table"
              />
            </div>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="sm"
                  className={`h-9 gap-1.5 cursor-pointer border-2 ${
                    filterRiskScore === "critical"
                      ? "border-red-500 bg-red-50 text-red-700 dark:bg-red-950/30 dark:text-red-300"
                      : filterRiskScore === "high"
                        ? "border-orange-500 bg-orange-50 text-orange-700 dark:bg-orange-950/30 dark:text-orange-300"
                        : filterRiskScore === "medium"
                          ? "border-amber-500 bg-amber-50 text-amber-700 dark:bg-amber-950/30 dark:text-amber-300"
                          : filterRiskScore === "low"
                            ? "border-blue-500 bg-blue-50 text-blue-700 dark:bg-blue-950/30 dark:text-blue-300"
                            : "border-zinc-200 dark:border-zinc-700"
                  }`}
                >
                  <Filter className="h-2 w-2 shrink-0 text-zinc-400" />
                  <span className="capitalize font-normal">{RISK_SCORE_LABELS[filterRiskScore]}</span>
                  <ChevronDown className="h-3 w-3 opacity-70 shrink-0" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start" className="min-w-[180px]">
                <DropdownMenuLabel className="text-xs font-normal text-zinc-500">Filter by risk score</DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("all")}>
                  {filterRiskScore === "all" ? <Check className="h-4 w-4" /> : <span className="w-4" />}
                  All
                </DropdownMenuItem>
                <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("critical")}>
                  {filterRiskScore === "critical" ? <Check className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4 text-red-500" />}
                  Critical (≥9)
                </DropdownMenuItem>
                <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("high")}>
                  {filterRiskScore === "high" ? <Check className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4 text-orange-500" />}
                  High (7–8.9)
                </DropdownMenuItem>
                <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("medium")}>
                  {filterRiskScore === "medium" ? <Check className="h-4 w-4" /> : <Shield className="h-4 w-4 text-amber-500" />}
                  Medium (4–6.9)
                </DropdownMenuItem>
                <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("low")}>
                  {filterRiskScore === "low" ? <Check className="h-4 w-4" /> : <Shield className="h-4 w-4 text-blue-500" />}
                  Low (&lt;4)
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            {hasActiveFindingsFilters && (
              <Button variant="ghost" size="sm" className="h-9 text-zinc-500 hover:text-zinc-700 cursor-pointer" onClick={clearFindingsFilters}>
                <X className="h-4 w-4 mr-1" />
                Clear filters
              </Button>
            )}
          </div>
          {hasActiveFindingsFilters && (
            <div className="mb-4 space-y-2">
              <span className="text-sm text-zinc-500 dark:text-zinc-400 block">
                Showing {filteredFindingsList.length} of {findingsList.length} findings
                {chartFilterLabel ? ` · ${chartFilterLabel}` : ""}
              </span>
              {chartFilterReasons.length > 0 && (
                <p className="text-sm text-zinc-700 dark:text-zinc-300">
                  Mapped because: {chartFilterReasons.join(" · ")}
                </p>
              )}
            </div>
          )}
          <FindingsTable
            findingsList={filteredFindingsList}
            selectedFinding={selectedFinding}
            setSelectedFinding={setSelectedFinding}
            selectedRowIds={new Set()}
            toggleRowSelection={() => {}}
            toggleSelectAll={() => {}}
            toggleFindingMutation={toggleFindingMutation}
            getFindingStatusBadgeClass={getFindingStatusBadgeClass}
            countFindingField={countFindingField}
            getOwaspComplianceEntries={getOwaspComplianceEntries}
          />
        </div>
        <FindingDetailDialog
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          getFindingStatusBadgeClass={getFindingStatusBadgeClass}
          getOwaspComplianceEntries={getOwaspComplianceEntries}
          teamId={teamId}
          scanId={scanId}
        />
      </div>
    );
  }

  const card = dashboard.card_data;
  const severityPieData = useMemo(() => {
    const d = dashboard.severity_distribution;
    return [
      { name: "Critical", value: d.critical, fill: "#dc2626" },
      { name: "High", value: d.high, fill: "#ea580c" },
      { name: "Medium", value: d.medium, fill: "#ca8a04" },
      { name: "Low", value: d.low, fill: "#2563eb" },
    ].filter((s) => s.value > 0);
  }, [dashboard.severity_distribution]);

  const complianceStatusEntries = useMemo(
    () => Object.entries(dashboard.compliance_status).filter(([, v]) => v > 0),
    [dashboard.compliance_status]
  );

  const owaspBarData = useMemo(() => {
    return Object.entries(dashboard.owasp_top_10_issues).map(([name, count]) => ({
      name: name.includes(" - ") ? name.split(" - ")[1]?.slice(0, 24) ?? name : name.slice(0, 24),
      fullName: name,
      count,
    }));
  }, [dashboard.owasp_top_10_issues]);

  const vulnCategoryBarData = useMemo(() => {
    return Object.entries(dashboard.vulnerability_category_issues_distribution).map(([category, count]) => ({
      category: category.replace(/_/g, " "),
      count,
    }));
  }, [dashboard.vulnerability_category_issues_distribution]);

  const riskScoresPerCategoryData = useMemo(() => {
    if (!dashboard?.risk_scores_per_category) return [];
    const categories = Object.keys(dashboard.risk_scores_per_category);
    if (categories.length === 0) return [];
    const severityKeys = ["critical", "high", "medium", "low"] as const;
    return categories.map((cat) => {
      const o = dashboard.risk_scores_per_category[cat] ?? {};
      const row: Record<string, string | number> = { category: cat.replace(/_/g, " ") };
      severityKeys.forEach((s) => (row[s] = o[s] ?? 0));
      return row;
    });
  }, [dashboard.risk_scores_per_category]);

  const areaConfig = {
    critical: { label: "Critical", color: "hsl(0 72% 51%)" },
    high: { label: "High", color: "hsl(25 95% 53%)" },
    medium: { label: "Medium", color: "hsl(45 93% 47%)" },
    low: { label: "Low", color: "hsl(217 91% 60%)" },
  } satisfies ChartConfig;

  const confidencePieData = useMemo(() => {
    const d = dashboard.confidence_distribution;
    return [
      { name: "High", value: d.high, fill: "#16a34a" },
      { name: "Medium", value: d.medium, fill: "#ca8a04" },
      { name: "Low", value: d.low, fill: "#2563eb" },
    ].filter((s) => s.value > 0);
  }, [dashboard.confidence_distribution]);

  const securityCategoryBarData = useMemo(() => {
    return Object.entries(dashboard.security_category_assessment).map(([category, score]) => ({
      category: category.replace(/_/g, " "),
      score,
    }));
  }, [dashboard.security_category_assessment]);

  const complianceRiskBarData = useMemo(() => {
    return Object.entries(dashboard.compliance_risk_assessment).map(([name, score]) => ({ name, score }));
  }, [dashboard.compliance_risk_assessment]);

  const remediation = dashboard.remediation_metrics;
  const totalFindings = remediation.total_findings || 1;
  const remediationBars = [
    { label: "Total findings", value: remediation.total_findings, fill: "#dc2626", icon: AlertTriangle },
    { label: "Fixed", value: remediation.total_fixed, fill: "#16a34a", icon: Zap },
    { label: "In progress", value: remediation.total_in_progress, fill: "#2563eb", icon: Wrench },
    { label: "Not started", value: remediation.total_not_started, fill: "#ea580c", icon: Clock },
    { label: "Ignored", value: remediation.total_ignored, fill: "#71717a", icon: MinusCircle },
  ];

  return (
    <div className="min-h-screen bg-white dark:bg-zinc-900">
      <div className="container mx-auto p-6 space-y-6">
        {/* Page title – SAST-style layout */}
        <div className={RESULTS_HEADER.row}>
          <div className={RESULTS_HEADER.lead}>
            <Button
              variant="outline"
              size="icon"
              onClick={() => router.push(origin === "chat" ? `/${teamId}/dast/${scanId}` : `/${teamId}/dast`)}
              className="cursor-pointer"
              aria-label="Back"
            >
              <ArrowLeft className="h-4 w-4" />
            </Button>
            <div className={RESULTS_HEADER.title}>
              <h1 className="text-3xl font-bold text-zinc-900 dark:text-white">DAST Scan Results</h1>
              <p className="text-sm text-zinc-600 dark:text-zinc-400 mt-1">
              Findings and security metrics
              </p>
            </div>
          </div>
          {teamId && scanId && (
            <div className={RESULTS_HEADER.actions}>
              {onDownloadReport && (
                <Button
                  variant="outline"
                  className="cursor-pointer bg-zinc-700 hover:bg-zinc-600 text-white border-zinc-600"
                  onClick={onDownloadReport}
                  disabled={isExporting}
                  aria-label="Download scan report"
                >
                  <Download className="h-4 w-4 mr-2" />
                  {isExporting ? "Downloading..." : "Download Scan Report"}
                </Button>
              )}
              <Button
                variant="default"
                className="cursor-pointer bg-blue-600 hover:bg-blue-700 text-white"
                onClick={() => router.push(`/${teamId}/dast/${scanId}`)}
              >
                <MessageCircle className="h-4 w-4 mr-2" />
                Chat with the Results
              </Button>
            </div>
          )}
        </div>

        {/* Tabs: Results | Ticketing integrations */}
        {hasTicketingTab && (
          <div className="flex gap-2 mb-6 border-b border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={() => setActiveTab("results")}
              className={`px-4 py-2 font-medium text-sm transition-colors border-b-2 cursor-pointer ${
                activeTab === "results"
                  ? "border-blue-600 text-blue-600 dark:text-blue-400"
                  : "border-transparent text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
              }`}
            >
              <div className="flex items-center gap-2">
                <BarChart3 className="w-4 h-4" />
                Results
              </div>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("ticketing")}
              className={`px-4 py-2 font-medium text-sm transition-colors border-b-2 cursor-pointer ${
                activeTab === "ticketing"
                  ? "border-blue-600 text-blue-600 dark:text-blue-400"
                  : "border-transparent text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
              }`}
            >
              <div className="flex items-center gap-2">
                <Ticket className="w-4 h-4" />
                Ticketing integrations
              </div>
            </button>
          </div>
        )}

        {activeTab === "ticketing" && hasTicketingTab ? (
          <TicketingIntegrationsSettings
            jiraProjectId={jiraProjectId}
            onJiraProjectIdChange={setJiraProjectId}
            autoCreateTickets={autoCreateTickets}
            onAutoCreateTicketsChange={setAutoCreateTickets}
            onSave={() => {
              updateIntegrationMutation.mutate({
                integration_settings: {
                  jira: {
                    jira_project_id: jiraProjectId.trim() || null,
                    auto_create_tickets: autoCreateTickets,
                  },
                },
              });
            }}
            isSaving={updateIntegrationMutation.isPending}
            inputId="dast-jira-project-id"
          />
        ) : (
          <>
      <div className="space-y-6">
        {/* Card data */}
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
          <Card
            className={`border-zinc-200 dark:border-zinc-800 py-3 px-3 cursor-pointer ${filterRiskScore === "critical" ? "ring-2 ring-red-500" : ""}`}
            onClick={() => toggleCvss("critical")}
          >
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-red-500/15 dark:bg-red-500/10">
                  <Target className="h-4 w-4 text-red-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Critical</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.total_critical_issues}</p>
              </div>
            </CardContent>
          </Card>
          <Card
            className={`border-zinc-200 dark:border-zinc-800 py-3 px-3 cursor-pointer ${filterRiskScore === "high" ? "ring-2 ring-orange-500" : ""}`}
            onClick={() => toggleCvss("high")}
          >
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-orange-500/15 dark:bg-orange-500/10">
                  <AlertTriangle className="h-4 w-4 text-orange-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">High</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.total_high_issues}</p>
              </div>
            </CardContent>
          </Card>
          <Card
            className={`border-zinc-200 dark:border-zinc-800 py-3 px-3 cursor-pointer ${filterRiskScore === "medium" ? "ring-2 ring-amber-500" : ""}`}
            onClick={() => toggleCvss("medium")}
          >
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/15 dark:bg-amber-500/10">
                  <Shield className="h-4 w-4 text-amber-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Medium</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.total_medium_issues}</p>
              </div>
            </CardContent>
          </Card>
          <Card
            className={`border-zinc-200 dark:border-zinc-800 py-3 px-3 cursor-pointer ${filterRiskScore === "low" ? "ring-2 ring-blue-500" : ""}`}
            onClick={() => toggleCvss("low")}
          >
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-blue-500/15 dark:bg-blue-500/10">
                  <Shield className="h-4 w-4 text-blue-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Low</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.total_low_issues}</p>
              </div>
            </CardContent>
          </Card>
          <Card className="border-zinc-200 dark:border-zinc-800 py-3 px-3">
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${riskTone(postureOf(card)?.score).box}`}>
                  <Activity className={`h-4 w-4 ${riskTone(postureOf(card)?.score).icon}`} />
                </div>
                {/* the scan's one risk score (0-100, grade, words), as its list row and its PDF */}
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Risk score</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white" data-testid="dast-res-risk-score">{riskCellText(card)}</p>
                {riskCellHint(card) && <p className="text-[11px] text-zinc-500">{riskCellHint(card)}</p>}
              </div>
            </CardContent>
          </Card>
          <Card
            className="border-zinc-200 dark:border-zinc-800 py-3 px-3 cursor-pointer hover:bg-zinc-50 dark:hover:bg-zinc-800/40"
            onClick={() => setUrlsOpen(true)}
          >
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-zinc-500/15 dark:bg-zinc-400/10">
                  <ScanSearch className="h-4 w-4 text-zinc-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">URLs scanned</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.urls_scanned}</p>
              </div>
            </CardContent>
          </Card>
          <Dialog open={urlsOpen} onOpenChange={setUrlsOpen}>
            <DialogContent className="flex max-h-[80vh] w-[calc(100%-2rem)] max-w-2xl flex-col gap-0 overflow-hidden bg-zinc-900 p-0">
              <DialogHeader className="shrink-0 border-b border-zinc-800 px-6 pb-3 pt-6">
                <DialogTitle className="text-zinc-100">URLs scanned</DialogTitle>
              </DialogHeader>
              <div className="min-h-0 flex-1 overflow-y-auto px-6 py-4">
                {scannedUrls.length === 0 ? (
                  <p className="text-sm text-zinc-400">This scan did not record the individual URLs.</p>
                ) : (
                  <ol className="space-y-2">
                    {scannedUrls.map((url, index) => (
                      <li key={`${url}-${index}`} className="flex gap-3 text-sm">
                        <span className="w-6 shrink-0 tabular-nums text-zinc-500">{index + 1}</span>
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="min-w-0 break-all text-blue-400 hover:underline"
                        >
                          {url}
                        </a>
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            </DialogContent>
          </Dialog>
          <Card className="border-zinc-200 dark:border-zinc-800 py-3 px-3">
            <CardContent className="p-0">
              <div className="flex flex-col items-start gap-2">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-green-500/15 dark:bg-green-500/10">
                  <Percent className="h-4 w-4 text-green-500" />
                </div>
                <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Coverage %</p>
                <p className="text-xl font-bold text-zinc-900 dark:text-white">{card.coverage_percentage.toFixed(1)}%</p>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Severity distribution (pie) */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card className="border-zinc-200 dark:border-zinc-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Severity Distribution</CardTitle>
              <CardDescription>Critical / High / Medium / Low</CardDescription>
            </CardHeader>
            <CardContent>
              {severityPieData.length === 0 ? (
                <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
              ) : (
                <ChartContainer config={{}} className="mx-auto aspect-square max-h-[260px]">
                  <PieChart>
                    <ChartTooltip content={<ChartTooltipContent />} />
                    <Pie
                      data={severityPieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={50}
                      outerRadius={90}
                      paddingAngle={2}
                      className="cursor-pointer"
                      label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                      onClick={(_, index) => {
                        const name = severityPieData[index]?.name;
                        if (name) toggleCvss(name.toLowerCase() as RiskScoreFilter);
                      }}
                    >
                      {severityPieData.map((entry, i) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Pie>
                  </PieChart>
                </ChartContainer>
              )}
            </CardContent>
          </Card>

          {/* Compliance status (cards with progress bars) */}
          <Card className="border-zinc-200 dark:border-zinc-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Compliance Status</CardTitle>
              <CardDescription>Control mappings in this scan. Click a standard to list the findings, out of {findingsList.length}, and the control each one matched.</CardDescription>
            </CardHeader>
            <CardContent>
              {complianceStatusEntries.length === 0 ? (
                <p className="text-center text-sm text-zinc-500 py-8">No compliance data yet</p>
              ) : (
                <div className="space-y-4">
                  {complianceStatusEntries.map(([name, count]) => {
                    const max = Math.max(1, ...Object.values(dashboard.compliance_status));
                    const pct = (count / max) * 100;
                    const selected = chartFilter?.type === "compliance" && chartFilter.standard === name;
                    return (
                      <button
                        type="button"
                        key={name}
                        onClick={() => toggleChart({ type: "compliance", standard: name })}
                        className={`flex w-full items-center gap-3 rounded-md px-1 py-1 text-left cursor-pointer ${selected ? "bg-blue-50 dark:bg-blue-950/40" : "hover:bg-zinc-50 dark:hover:bg-zinc-800/60"}`}
                      >
                        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-blue-500/15 dark:bg-blue-500/10">
                          <Shield className="h-4 w-4 text-blue-500" />
                        </div>
                        <span className="text-sm font-medium text-zinc-900 dark:text-white w-28 shrink-0">{name}</span>
                        <span className="text-sm font-bold tabular-nums w-24 shrink-0">{count} mappings</span>
                        <div className="flex-1 min-w-0">
                          <div className="h-3 rounded-full bg-zinc-200 dark:bg-zinc-700 overflow-hidden">
                            <div
                              className="h-full rounded-full transition-all bg-blue-500"
                              style={{ width: `${Math.min(100, pct)}%` }}
                            />
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* OWASP Top 10 (bar) */}
        <Card className="border-zinc-200 dark:border-zinc-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">OWASP Top 10 Issues</CardTitle>
            <CardDescription>Click a category to show the findings mapped to it and why.</CardDescription>
          </CardHeader>
          <CardContent>
            {owaspBarData.every((d) => d.count === 0) ? (
              <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
            ) : (
              <ChartContainer config={{ count: { label: "Count", color: "hsl(217 91% 60%)" } }} className="h-[300px] w-full">
                <BarChart data={owaspBarData} layout="vertical" margin={{ left: 8, right: 8 }}>
                  <CartesianGrid horizontal={false} />
                  <XAxis type="number" tickLine={false} axisLine={false} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" tickLine={false} axisLine={false} width={140} tick={{ fontSize: 11 }} />
                  <ChartTooltip content={<ChartTooltipContent />} formatter={(value) => [value, "Count"]} />
                  <Bar
                    dataKey="count"
                    radius={[0, 4, 4, 0]}
                    fill="var(--color-count)"
                    className="cursor-pointer"
                    onClick={(bar) => {
                      const fullName = (bar as { fullName?: string }).fullName;
                      if (fullName) toggleChart({ type: "owasp", category: fullName });
                    }}
                  />
                </BarChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>

        {/* Vulnerability category issues distribution (bar) */}
        <Card className="border-zinc-200 dark:border-zinc-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Vulnerability Category Issues Distribution</CardTitle>
            <CardDescription>Click a bar to show findings in that category.</CardDescription>
          </CardHeader>
          <CardContent>
            {vulnCategoryBarData.every((d) => d.count === 0) ? (
              <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
            ) : (
              <ChartContainer config={{ count: { label: "Count", color: "hsl(25 95% 53%)" } }} className="h-[260px] w-full">
                <BarChart
                  data={vulnCategoryBarData}
                  onClick={(state) => {
                    const category = state?.activePayload?.[0]?.payload?.category;
                    if (typeof category === "string") toggleChart({ type: "category", category });
                  }}
                >
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="category" tickLine={false} axisLine={false} />
                  <YAxis tickLine={false} axisLine={false} allowDecimals={false} />
                  <ChartTooltip content={<ChartTooltipContent />} />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]} fill="var(--color-count)" className="cursor-pointer" />
                </BarChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>

        {/* CVSS scores per category (area/line) */}
        <Card className="border-zinc-200 dark:border-zinc-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Risk Scores per Category</CardTitle>
            <CardDescription>Click a category to filter findings.</CardDescription>
          </CardHeader>
          <CardContent>
            {riskScoresPerCategoryData.length === 0 ? (
              <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
            ) : (
              <ChartContainer config={areaConfig} className="h-[280px] w-full">
                <AreaChart
                  data={riskScoresPerCategoryData}
                  onClick={(state) => {
                    const category = state?.activePayload?.[0]?.payload?.category;
                    if (typeof category === "string") toggleChart({ type: "category", category });
                  }}
                >
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="category" tickLine={false} axisLine={false} />
                  <YAxis tickLine={false} axisLine={false} allowDecimals={false} />
                  <ChartTooltip content={<ChartTooltipContent />} />
                  <ChartLegend content={<ChartLegendContent />} />
                  <Area type="monotone" dataKey="critical" stackId="a" fill="var(--color-critical)" stroke="var(--color-critical)" fillOpacity={0.4} />
                  <Area type="monotone" dataKey="high" stackId="a" fill="var(--color-high)" stroke="var(--color-high)" fillOpacity={0.4} />
                  <Area type="monotone" dataKey="medium" stackId="a" fill="var(--color-medium)" stroke="var(--color-medium)" fillOpacity={0.4} />
                  <Area type="monotone" dataKey="low" stackId="a" fill="var(--color-low)" stroke="var(--color-low)" fillOpacity={0.4} />
                </AreaChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>

        {/* Confidence distribution (pie) + Security category assessment (bar) */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card className="border-zinc-200 dark:border-zinc-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Confidence Distribution</CardTitle>
              <CardDescription>High / Medium / Low</CardDescription>
            </CardHeader>
            <CardContent>
              {confidencePieData.length === 0 ? (
                <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
              ) : (
                <ChartContainer config={{}} className="mx-auto aspect-square max-h-[240px]">
                  <PieChart>
                    <ChartTooltip content={<ChartTooltipContent />} />
                    <Pie
                      data={confidencePieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={40}
                      outerRadius={80}
                      paddingAngle={2}
                      className="cursor-pointer"
                      label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                      onClick={(_, index) => {
                        const name = confidencePieData[index]?.name;
                        if (name) toggleChart({ type: "confidence", confidence: name });
                      }}
                    >
                      {confidencePieData.map((entry, i) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Pie>
                  </PieChart>
                </ChartContainer>
              )}
            </CardContent>
          </Card>
          <Card className="border-zinc-200 dark:border-zinc-800">
            <CardHeader className="pb-2">
              <CardTitle className="text-base">Security Category Assessment</CardTitle>
              <CardDescription>Click a bar to show findings in that category.</CardDescription>
            </CardHeader>
            <CardContent>
              {securityCategoryBarData.every((d) => d.score === 0) ? (
                <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
              ) : (
                <ChartContainer config={{ score: { label: "Score", color: "hsl(25 95% 53%)" } }} className="h-[240px] w-full">
                  <BarChart
                  data={securityCategoryBarData}
                  onClick={(state) => {
                    const category = state?.activePayload?.[0]?.payload?.category;
                    if (typeof category === "string") toggleChart({ type: "category", category });
                  }}
                >
                    <CartesianGrid vertical={false} />
                    <XAxis dataKey="category" tickLine={false} axisLine={false} />
                    <YAxis tickLine={false} axisLine={false} allowDecimals={true} />
                    <ChartTooltip content={<ChartTooltipContent />} />
                  <Bar dataKey="score" radius={[4, 4, 0, 0]} fill="var(--color-score)" className="cursor-pointer" />
                </BarChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>
        </div>

        {/* Compliance risk assessment (bar) */}
        <Card className="border-zinc-200 dark:border-zinc-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Compliance Risk Assessment</CardTitle>
            <CardDescription>Click a standard to show the mapped findings.</CardDescription>
          </CardHeader>
          <CardContent>
            {complianceRiskBarData.every((d) => d.score === 0) ? (
              <p className="text-center text-sm text-zinc-500 py-8">No data yet</p>
            ) : (
              <ChartContainer config={{ score: { label: "Score", color: "hsl(0 72% 51%)" } }} className="h-[260px] w-full">
                <BarChart
                  data={complianceRiskBarData}
                  onClick={(state) => {
                    const name = state?.activePayload?.[0]?.payload?.name;
                    if (typeof name === "string") toggleChart({ type: "compliance", standard: name });
                  }}
                >
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="name" tickLine={false} axisLine={false} />
                  <YAxis tickLine={false} axisLine={false} allowDecimals={true} />
                  <ChartTooltip content={<ChartTooltipContent />} />
                  <Bar dataKey="score" radius={[4, 4, 0, 0]} fill="var(--color-score)" className="cursor-pointer" />
                </BarChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>

        {/* Remediation metrics (progress bars) */}
        <Card className="border-zinc-200 dark:border-zinc-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Remediation Metrics</CardTitle>
            <CardDescription>Click a status to show those findings.</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {remediationBars.map(({ label, value, fill, icon: Icon }) => {
                const pct = label === "Total findings" ? 100 : totalFindings > 0 ? (value / totalFindings) * 100 : 0;
                const status = label === "Fixed" ? "fixed" : label === "In progress" ? "in progress" : label === "Not started" ? "not started" : label === "Ignored" ? "ignored" : null;
                return (
                  <button
                    type="button"
                    key={label}
                    onClick={() => (status ? toggleChart({ type: "status", status }) : setChartFilter(null))}
                    className="flex w-full items-center gap-3 cursor-pointer text-left"
                  >
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg" style={{ backgroundColor: `${fill}20` }}>
                      <Icon className="h-4 w-4" style={{ color: fill }} />
                    </div>
                    <span className="text-sm font-medium text-zinc-900 dark:text-white w-32 shrink-0">{label}</span>
                    <span className="text-sm font-bold tabular-nums w-10">{value}</span>
                    <div className="flex-1 flex items-center gap-2 min-w-0">
                      <div className="flex-1 h-3 rounded-full bg-zinc-200 dark:bg-zinc-700 overflow-hidden">
                        <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, backgroundColor: fill }} />
                      </div>
                      {label !== "Total findings" && (
                        <span className="text-sm tabular-nums text-zinc-500 dark:text-zinc-400 w-10 shrink-0">
                          {pct.toFixed(0)}%
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </CardContent>
        </Card>

        {/* Findings table */}
        <Card id="dast-findings" className="border-zinc-200 dark:border-zinc-800">
          <CardHeader>
            <CardTitle>Findings</CardTitle>
            <CardDescription>
              {hasFindings
                ? `${findingsList.length} findings. Select rows to create Jira tickets; use Action to change finding state.`
                : "No findings to display."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {hasFindings ? (
              <>
                <div className="flex flex-wrap items-center gap-3 mb-4">
                  <div className="relative flex-1 min-w-[200px] max-w-sm">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-zinc-400" />
                    <Input
                      type="search"
                      placeholder="Search by title, URL, description..."
                      value={findingsSearchQuery}
                      onChange={(e) => setFindingsSearchQuery(e.target.value)}
                      className="pl-9 h-9 cursor-text"
                      aria-label="Search findings table"
                    />
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button
                        variant="outline"
                        size="sm"
                        className={`h-9 gap-1.5 cursor-pointer border-2 ${
                          filterRiskScore === "critical"
                            ? "border-red-500 bg-red-50 text-red-700 dark:bg-red-950/30 dark:text-red-300"
                            : filterRiskScore === "high"
                              ? "border-orange-500 bg-orange-50 text-orange-700 dark:bg-orange-950/30 dark:text-orange-300"
                              : filterRiskScore === "medium"
                                ? "border-amber-500 bg-amber-50 text-amber-700 dark:bg-amber-950/30 dark:text-amber-300"
                                : filterRiskScore === "low"
                                  ? "border-blue-500 bg-blue-50 text-blue-700 dark:bg-blue-950/30 dark:text-blue-300"
                                  : "border-zinc-200 dark:border-zinc-700"
                        }`}
                      >
                        <Filter className="h-2 w-2 shrink-0 text-zinc-400" />
                        <span className="capitalize font-normal">{RISK_SCORE_LABELS[filterRiskScore]}</span>
                        <ChevronDown className="h-3 w-3 opacity-70 shrink-0" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="start" className="min-w-[180px]">
                      <DropdownMenuLabel className="text-xs font-normal text-zinc-500">Filter by risk score</DropdownMenuLabel>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("all")}>
                        {filterRiskScore === "all" ? <Check className="h-4 w-4" /> : <span className="w-4" />}
                        All
                      </DropdownMenuItem>
                      <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("critical")}>
                        {filterRiskScore === "critical" ? <Check className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4 text-red-500" />}
                        Critical (≥9)
                      </DropdownMenuItem>
                      <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("high")}>
                        {filterRiskScore === "high" ? <Check className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4 text-orange-500" />}
                        High (7–8.9)
                      </DropdownMenuItem>
                      <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("medium")}>
                        {filterRiskScore === "medium" ? <Check className="h-4 w-4" /> : <Shield className="h-4 w-4 text-amber-500" />}
                        Medium (4–6.9)
                      </DropdownMenuItem>
                      <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => setFilterRiskScore("low")}>
                        {filterRiskScore === "low" ? <Check className="h-4 w-4" /> : <Shield className="h-4 w-4 text-blue-500" />}
                        Low (&lt;4)
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                  {hasActiveFindingsFilters && (
                    <Button variant="ghost" size="sm" className="h-9 text-zinc-500 hover:text-zinc-700 cursor-pointer" onClick={clearFindingsFilters}>
                      <X className="h-4 w-4 mr-1" />
                      Clear filters
                    </Button>
                  )}
                </div>
                {hasActiveFindingsFilters && (
                  <div className="mb-4 space-y-2">
                    <span className="text-sm text-zinc-500 dark:text-zinc-400 block">
                      Showing {filteredFindingsList.length} of {findingsList.length} findings
                      {chartFilterLabel ? ` · ${chartFilterLabel}` : ""}
                    </span>
                    {chartFilterReasons.length > 0 && (
                      <p className="text-sm text-zinc-700 dark:text-zinc-300">
                        Mapped because: {chartFilterReasons.join(" · ")}
                      </p>
                    )}
                  </div>
                )}
                <FindingSelectionMenu
                  selectedCount={selectedRowIds.size}
                  onClearSelection={() => setSelectedRowIds(new Set())}
                  jiraOnClickHandler={() => createJiraTicketsMutation.mutate()}
                  ticketType="jira"
                  isJiraCreating={createJiraTicketsMutation.isPending}
                />
                <FindingsTable
                  findingsList={filteredFindingsList}
                  selectedFinding={selectedFinding}
                  setSelectedFinding={setSelectedFinding}
                  selectedRowIds={selectedRowIds}
                  toggleRowSelection={toggleRowSelection}
                  toggleSelectAll={toggleSelectAll}
                  toggleFindingMutation={toggleFindingMutation}
                  getFindingStatusBadgeClass={getFindingStatusBadgeClass}
                  countFindingField={countFindingField}
                  getOwaspComplianceEntries={getOwaspComplianceEntries}
                />
              </>
            ) : (
              <div className="flex items-center justify-center py-12 text-zinc-500 dark:text-zinc-400 text-sm">
                No findings to display.
              </div>
            )}
          </CardContent>
        </Card>
      </div>
      <FindingDetailDialog
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        getFindingStatusBadgeClass={getFindingStatusBadgeClass}
        getOwaspComplianceEntries={getOwaspComplianceEntries}
        teamId={teamId}
        scanId={scanId}
      />
        </>
        )}
      </div>
    </div>
  );
}

function FindingsTable({
  findingsList,
  selectedFinding,
  setSelectedFinding,
  selectedRowIds,
  toggleRowSelection,
  toggleSelectAll,
  toggleFindingMutation,
  getFindingStatusBadgeClass,
  countFindingField,
  getOwaspComplianceEntries,
}: {
  findingsList: DASTFinding[];
  selectedFinding: DASTFinding | null;
  setSelectedFinding: (f: DASTFinding | null) => void;
  selectedRowIds: Set<string>;
  toggleRowSelection: (id: string) => void;
  toggleSelectAll: () => void;
  toggleFindingMutation: { mutate: (args: { finding_id: string; state: "fixed" | "ignored" | "in_progress" | "not_started" }) => void; isPending: boolean };
  getFindingStatusBadgeClass: (status: string) => string;
  countFindingField: (val: unknown) => number;
  getOwaspComplianceEntries: (val: unknown) => [string, string][];
}) {
  return (
    <ScrollArea className="w-full rounded-md border border-zinc-200 dark:border-zinc-800 min-h-[300px]">
      <div className="min-w-max">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="min-w-[48px] w-12">
                <Checkbox
                  checked={findingsList.length > 0 && selectedRowIds.size === findingsList.length}
                  onCheckedChange={toggleSelectAll}
                  aria-label="Select all rows"
                  className="cursor-pointer"
                />
              </TableHead>
              <TableHead className="min-w-[180px]">Title</TableHead>
              <TableHead className="min-w-[200px]">URL</TableHead>
              <TableHead className="min-w-[200px]">Description</TableHead>
              <TableHead className="min-w-[90px] text-center">CVSS</TableHead>
              <TableHead className="min-w-[100px]">Status</TableHead>
              <TableHead className="min-w-[120px]">Category</TableHead>
              <TableHead className="min-w-[90px]">Confidence</TableHead>
              <TableHead className="min-w-[80px] text-center">OWASP</TableHead>
              <TableHead className="min-w-[90px] text-center">Compliance</TableHead>
              <TableHead className="min-w-[100px] text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {findingsList.map((f) => {
              const desc = findingPreview((f.description ?? "").trim());
              const descTrunc = desc.length > 80 ? `${desc.slice(0, 80)}…` : desc || "—";
              const statusLabel = (f.status ?? "not_started").replace(/_/g, " ");
              const riskScore = f.risk_score ?? 0;
              const owaspCount = countFindingField(f.owasp_top_10);
              const complianceCount = countFindingField(f.compliance_controls);
              return (
                <TableRow
                  key={f.id}
                  className={`hover:bg-zinc-50 dark:hover:bg-zinc-800/50 ${selectedRowIds.has(f.id) ? "bg-zinc-100 dark:bg-zinc-800/70" : ""}`}
                >
                  <TableCell onClick={(e) => e.stopPropagation()} className="min-w-[48px] w-12">
                    <Checkbox
                      checked={selectedRowIds.has(f.id)}
                      onCheckedChange={() => toggleRowSelection(f.id)}
                      aria-label={`Select finding ${(f.title ?? "").trim() || f.id}`}
                      className="cursor-pointer"
                    />
                  </TableCell>
                  <TableCell className="font-medium">
                    <button
                      type="button"
                      onClick={() => setSelectedFinding(f)}
                      className="text-left text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300 hover:underline cursor-pointer font-medium"
                    >
                      {(f.title ?? "").trim() || "Untitled"}
                    </button>
                  </TableCell>
                  <TableCell className="text-sm text-zinc-600 dark:text-zinc-400 max-w-[240px]" title={(f.affected_urls && f.affected_urls.length > 1 ? f.affected_urls.join("\n") : f.url) ?? undefined}>
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="truncate">{f.url ?? "—"}</span>
                      {(f.affected_urls?.length ?? f.affected_url_count ?? 1) > 1 && (
                        <Badge variant="secondary" className="shrink-0 text-[10px] px-1.5 py-0">
                          +{(f.affected_urls?.length ?? f.affected_url_count ?? 1) - 1} more
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-sm text-zinc-600 dark:text-zinc-400 max-w-[200px]" title={desc || undefined}>
                    {descTrunc}
                  </TableCell>
                  <TableCell className="text-center">
                    <span
                      className={`inline-flex items-center justify-center min-w-9 px-2 py-1 rounded-md text-xs font-semibold tabular-nums ${
                        riskScore >= 9 ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200" :
                        riskScore >= 7 ? "bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-200" :
                        riskScore >= 4 ? "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200" :
                        "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-200"
                      }`}
                    >
                      {riskScore}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className={`inline-flex px-2.5 py-1 rounded-md text-xs font-medium capitalize ${getFindingStatusBadgeClass(f.status ?? "not_started")}`}>
                      {statusLabel}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className={`inline-flex px-2.5 py-1 capitalize rounded-md text-xs font-medium ${getCategoryBadgeClass(f.category ?? "")}`}>
                      {(f.category ?? "—").replace(/_/g, " ")}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className={`inline-flex px-2.5 py-1 rounded-md text-xs font-medium capitalize ${getConfidenceBadgeClass(f.confidence ?? "")}`}>
                      {f.confidence ?? "—"}
                    </span>
                  </TableCell>
                  <TableCell className="text-center">
                    <span className="inline-flex min-w-9 px-2 py-1 rounded-md text-xs font-semibold tabular-nums bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-200">
                      {owaspCount}
                    </span>
                  </TableCell>
                  <TableCell className="text-center">
                    <span className="inline-flex min-w-9 px-2 py-1 rounded-md text-xs font-semibold tabular-nums bg-sky-100 text-sky-800 dark:bg-sky-900/40 dark:text-sky-200">
                      {complianceCount}
                    </span>
                  </TableCell>
                  <TableCell className="text-right">
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="outline" size="sm" className="cursor-pointer gap-1.5 h-8 shrink-0" aria-label="Finding actions">
                          <Pencil className="h-3.5 w-3.5 opacity-70" />
                          Action
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => toggleFindingMutation.mutate({ finding_id: f.id, state: "fixed" })} disabled={toggleFindingMutation.isPending}>
                          <CheckCircle className="h-4 w-4" />
                          Mark as Fixed
                        </DropdownMenuItem>
                        <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => toggleFindingMutation.mutate({ finding_id: f.id, state: "ignored" })} disabled={toggleFindingMutation.isPending}>
                          <EyeOff className="h-4 w-4" />
                          Mark as Ignored
                        </DropdownMenuItem>
                        <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => toggleFindingMutation.mutate({ finding_id: f.id, state: "in_progress" })} disabled={toggleFindingMutation.isPending}>
                          <Loader2 className="h-4 w-4" />
                          Mark as In progress
                        </DropdownMenuItem>
                        <DropdownMenuItem className="cursor-pointer gap-2" onClick={() => toggleFindingMutation.mutate({ finding_id: f.id, state: "not_started" })} disabled={toggleFindingMutation.isPending}>
                          <Circle className="h-4 w-4" />
                          Mark as Not started
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
      <ScrollBar orientation="horizontal" />
    </ScrollArea>
  );
}

function FindingDetailDialog({
  finding,
  onClose,
  getFindingStatusBadgeClass,
  getOwaspComplianceEntries,
  teamId,
  scanId,
}: {
  finding: DASTFinding | null;
  onClose: () => void;
  getFindingStatusBadgeClass: (status: string) => string;
  getOwaspComplianceEntries: (val: unknown) => [string, string][];
  teamId?: string;
  scanId?: number;
}) {
  if (!finding) return null;
  return (
    <Dialog open={!!finding} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="flex max-h-[90vh] w-[calc(100%-2rem)] max-w-3xl flex-col gap-0 overflow-hidden bg-zinc-900 p-0 sm:max-w-3xl">
        <DialogHeader className="shrink-0 border-b border-zinc-200 px-6 pb-2 pt-6 dark:border-zinc-800">
          <DialogTitle className="pr-8 text-zinc-900 dark:text-white">
            {(finding.title ?? "").trim() || "Finding details"}
          </DialogTitle>
        </DialogHeader>
        <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-auto px-6 pb-6">
          <div className="min-w-0 space-y-4 pt-4 pb-4">
            {((finding.affected_urls && finding.affected_urls.length > 1) || (finding.url ?? "").trim()) && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">
                  {finding.affected_urls && finding.affected_urls.length > 1
                    ? `Affected URLs (${finding.affected_urls.length})`
                    : "URL"}
                </div>
                {finding.affected_urls && finding.affected_urls.length > 1 ? (
                  <ul className="space-y-1 text-xs font-mono text-zinc-800 dark:text-zinc-200 max-h-40 overflow-y-auto rounded-md border border-zinc-800 bg-zinc-950/60 p-2.5">
                    {finding.affected_urls.map((u, idx) => (
                      <li key={`${u}-${idx}`} className="break-all">
                        {u}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm font-mono text-zinc-800 dark:text-zinc-200 break-all">{finding.url!.trim()}</p>
                )}
              </div>
            )}
            {((finding.cwe && finding.cwe.length > 0) || finding.verification_status) && (
              <div className="flex flex-wrap items-center gap-2">
                {(finding.cwe ?? []).map((code) => (
                  <Badge key={code} variant="outline" className="font-mono text-xs">
                    {code}
                  </Badge>
                ))}
                {finding.verification_status && (
                  <Badge
                    variant="secondary"
                    className={`text-xs capitalize ${
                      finding.verification_status === "confirmed"
                        ? "bg-emerald-900/40 text-emerald-300 border border-emerald-700/50"
                        : "bg-zinc-800 text-zinc-300"
                    }`}
                  >
                    {finding.verification_status}
                  </Badge>
                )}
              </div>
            )}
            {(finding.description ?? "").trim() && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Description</div>
                <FindingMarkdown text={finding.description!.trim()} />
              </div>
            )}
            {(finding.suggested_fix ?? "").trim() && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Suggested fix</div>
                <FindingMarkdown text={finding.suggested_fix!.trim()} />
              </div>
            )}
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">CVSS</div>
              <span className="text-sm font-medium tabular-nums">{finding.risk_score ?? "—"}</span>
            </div>
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Status</div>
              <span className={`inline-flex px-2.5 py-1 rounded-md text-xs font-medium capitalize ${getFindingStatusBadgeClass(finding.status ?? "not_started")}`}>
                {(finding.status ?? "not_started").replace(/_/g, " ")}
              </span>
            </div>
            {(finding.category ?? "").trim() && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Category</div>
                <span className={`inline-flex px-2.5 py-1 rounded-md text-xs font-medium ${getCategoryBadgeClass(finding.category ?? "")}`}>
                  {(finding.category ?? "").replace(/_/g, " ")}
                </span>
              </div>
            )}
            {(finding.confidence ?? "").trim() && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Confidence</div>
                <span className={`inline-flex px-2.5 py-1 rounded-md text-xs font-medium capitalize ${getConfidenceBadgeClass(finding.confidence ?? "")}`}>
                  {finding.confidence}
                </span>
              </div>
            )}
            {getOwaspComplianceEntries(finding.owasp_top_10).length > 0 && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">OWASP Top 10</div>
                <div className="flex flex-wrap gap-1">
                  {getOwaspComplianceEntries(finding.owasp_top_10).map(([, description], i) => (
                    <Badge key={i} variant="secondary" className="text-xs bg-violet-100 dark:bg-violet-900/40 text-violet-800 dark:text-violet-200">
                      {description}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
            {getOwaspComplianceEntries(finding.compliance_controls).length > 0 && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400 mb-1">Compliance controls</div>
                <div className="flex flex-wrap gap-1">
                  {getOwaspComplianceEntries(finding.compliance_controls).map(([, description], i) => (
                    <Badge key={i} variant="outline" className="text-xs">
                      {description}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
            {teamId && scanId && finding.id && (
              <RemediationPanel
                teamId={teamId}
                scanType="dast"
                scanId={scanId}
                findingId={finding.id}
                existingRemediation={finding.remediation}
              />
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
