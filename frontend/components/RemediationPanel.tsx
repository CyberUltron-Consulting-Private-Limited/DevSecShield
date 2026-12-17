"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  askCbomAi,
  generateFindingRemediation,
  getCbomAiStatus,
  getCbomRunAssetRemediation,
  type CbomAiAnswer,
  type RemediationData,
} from "@/utils/backend_api";
import {
  aiFixButtonLabel,
  aiFixLabel,
  aiPanelVisible,
  citationLabel,
  outcomeNote,
  remediationBadge,
  shouldAutoRequestAiFix,
  showInhouseMissSummary,
  type AiFixPhase,
} from "@/components/cbom/results/aiPanelLogic";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { showErrorToast } from "@/utils/error-handler";
import {
  Loader2,
  Shield,
  Copy,
  Check,
  AlertTriangle,
  Zap,
  CheckCircle,
} from "lucide-react";
import { toast } from "@/utils/toast";
import { refreshCreditBalance } from "@/utils/creditBalance";
import KbFindingDetails from "@/components/cbom/KbFindingDetails";

interface RemediationPanelProps {
  teamId: string;
  scanType: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom";
  scanId: number;
  findingId: string;
  existingRemediation?: RemediationData | null;
  onRemediationGenerated?: (data: RemediationData) => void;
  /** CBOM: first line number of the stored code window and the reported line (for line numbers). */
  snippetStart?: number | null;
  line?: number | null;
  /** CBOM Sources run asset (CB-38): load from GET /runs/{runId}/assets/{assetId}/remediation instead of the scan route.
   * The panel then hides itself when the server has no such route (older backend). */
  runAsset?: { runId: number; assetId: number } | null;
  /** CBOM: false where the dialog already shows the knowledge-base details (the run dialog's Issues and Standards tabs), so
   * "Standards and regulations" is not shown twice (#266). */
  standardsTab?: boolean;
  /** CBOM run dialog (results redesign 34-B): "cards" shows Fix code / Diff / Exploit demo as status cards, each
   * saying what it holds (a disabled Diff says why). Default "tabs": the panel as every other caller has it. */
  layout?: "tabs" | "cards";
  /** CBOM run asset on an older backend (no remediation route): rendered instead of nothing (default: nothing). */
  missingNote?: ReactNode;
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  return (
    <Button variant="ghost" size="sm" onClick={handleCopy} className="h-7 gap-1.5 text-xs">
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}

function DiffLine({ line }: { line: string }) {
  if (line.startsWith("+") && !line.startsWith("+++")) {
    return <div className="bg-green-500/10 text-green-700 dark:text-green-400 px-2">{line}</div>;
  }
  if (line.startsWith("-") && !line.startsWith("---")) {
    return <div className="bg-red-500/10 text-red-700 dark:text-red-400 px-2">{line}</div>;
  }
  if (line.startsWith("@@")) {
    return <div className="bg-blue-500/10 text-blue-600 dark:text-blue-400 px-2">{line}</div>;
  }
  return <div className="px-2 text-zinc-600 dark:text-zinc-400">{line}</div>;
}

function DiffViewer({ diff }: { diff: string }) {
  if (!diff) return null;
  const lines = diff.split("\n");
  return (
    <div className="rounded-md border border-zinc-200 dark:border-zinc-700 overflow-hidden">
      <div className="flex items-center justify-between px-3 py-1.5 border-b border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900">
        <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400">Diff View</span>
        <CopyButton text={diff} />
      </div>
      <div className="max-h-[300px] overflow-auto">
        <pre className="whitespace-pre-wrap break-all py-2 font-mono text-xs leading-relaxed">
          {lines.map((line, i) => (
            <DiffLine key={i} line={line} />
          ))}
        </pre>
      </div>
    </div>
  );
}

function ConfidenceMeter({ confidence }: { confidence: number }) {
  const color =
    confidence >= 80 ? "bg-green-500" : confidence >= 50 ? "bg-yellow-500" : "bg-red-500";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-2 bg-zinc-200 dark:bg-zinc-700 rounded-full overflow-hidden">
        <div className={`h-full ${color} rounded-full transition-all`} style={{ width: `${confidence}%` }} />
      </div>
      <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">{confidence}%</span>
    </div>
  );
}

const difficultyColors: Record<string, string> = {
  trivial: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  easy: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400",
  moderate: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  hard: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
  expert: "bg-purple-100 text-purple-800 dark:bg-purple-900/30 dark:text-purple-400",
};

function CodeWithLines({ code, start, highlight, tone }: { code: string; start?: number | null; highlight?: number | null; tone: "red" | "green" | "zinc" }) {
  const lines = code.replace(/\r/g, "").split("\n");
  const first = start && start > 0 ? start : 1;
  const bg = tone === "red" ? "bg-red-50 dark:bg-red-900/10 border-red-200 dark:border-red-800"
    : tone === "green" ? "bg-green-50 dark:bg-green-900/10 border-green-200 dark:border-green-800"
    : "bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700";
  return (
    <pre className={`text-xs ${bg} py-2 rounded-md overflow-x-auto font-mono text-zinc-800 dark:text-zinc-200 border`}>
      {lines.map((l, i) => (
        <div key={i} className={`flex ${highlight && first + i === highlight ? "bg-amber-200/40 dark:bg-amber-500/20" : ""}`}>
          <span className="select-none w-10 shrink-0 pr-2 text-right text-zinc-400">{first + i}</span>
          <span className="whitespace-pre-wrap break-all pr-2">{l || " "}</span>
        </div>
      ))}
    </pre>
  );
}

/** CBOM: fix code, diff, exploit demonstration and the knowledge-base details are all built in-house (rewrite
 * rules + offline crypto knowledge base): no AI, no network, no credits. The panel always asks the backend to
 * rebuild; a stored result is shown first only when it already has the current shape (engine stamp), and a failed
 * rebuild is reported even when an older result is on screen. Views without a scan (the CI page) show what they
 * were given. */
function CbomKnowledgePanel({ teamId, scanId, findingId, existingRemediation, snippetStart, line, runAsset, standardsTab = true,
  layout = "tabs", missingNote }: RemediationPanelProps) {
  const stored = existingRemediation?.source === "knowledge_base" && existingRemediation.status === "completed"
    && !!existingRemediation.engine;
  const canLoad = runAsset ? runAsset.runId > 0 && runAsset.assetId > 0 : Number.isInteger(scanId) && scanId > 0 && !!findingId;
  const [data, setData] = useState<RemediationData | null>(stored ? existingRemediation! : null);
  const load = useMutation({
    mutationFn: () =>
      runAsset
        ? getCbomRunAssetRemediation(parseInt(teamId, 10), runAsset.runId, runAsset.assetId)
        : generateFindingRemediation({ team_id: parseInt(teamId, 10), type: "cbom", scan_id: scanId, finding_id: findingId }),
    onSuccess: (d) => setData(d),
    onError: (err) => {
      if (!(runAsset && remediationRouteMissing(err))) showErrorToast(err, "Could not load the remediation");
    },
  });
  useEffect(() => {
    if (canLoad) load.mutate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findingId, scanId, runAsset?.runId, runAsset?.assetId]);
  useEffect(() => {
    if (!canLoad && existingRemediation?.source === "knowledge_base") setData(existingRemediation);
  }, [canLoad, existingRemediation]);

  const fix = data?.code_fix;
  const demo = data?.exploit_demo;
  // AI fix generation (CB-38): offered when the deployment has the assistant (AWS Bedrock or an on-prem model)
  const teamNumber = parseInt(teamId, 10);
  const aiStatus = useQuery({
    queryKey: ["cbom-ai-status", teamNumber],
    queryFn: () => getCbomAiStatus(teamNumber),
    // run dialogs carry their own AiRemediationPanel; this one is for code findings only
    enabled: Number.isInteger(teamNumber) && teamNumber > 0 && canLoad && !runAsset,
    staleTime: 60_000,
    retry: false,
  });
  const aiAvailable = !runAsset && aiPanelVisible(aiStatus.data) && canLoad;
  const [aiFix, setAiFix] = useState<CbomAiAnswer | null>(null);
  useEffect(() => { setAiFix(null); }, [findingId, scanId]);
  const askFix = useMutation({
    mutationFn: () => askCbomAi({ team_id: teamNumber, subject: { kind: "scan_finding", scanId, findingId }, mode: "fix" }),
    onMutate: () => setAiFix(null),
    onSuccess: (a) => setAiFix(a),
  });
  const aiFixNote = outcomeNote(aiFix);
  const aiDiff = aiFix?.status === "ok" ? aiFix.fix?.diff ?? "" : "";
  const aiPhase: AiFixPhase = askFix.isPending ? "pending"
    : aiFix?.status === "ok" && aiFix.fix ? "ok"
    : aiFix || askFix.isError ? "miss"
    : "idle";
  const aiStatusKind = aiStatus.isPending ? "loading" : aiAvailable ? "on" : "off";
  const showMiss = showInhouseMissSummary({
    hasDeterministicFix: !!fix?.available,
    aiStatus: aiStatusKind,
    phase: aiPhase,
  });
  const autoKey = `${scanId}:${findingId}`;
  const autoAsked = useRef<string | null>(null);
  useEffect(() => {
    // Wait until the in-house result is in hand, so a rule that already rewrote the line is not also sent to the model.
    if (load.isPending || !data) return;
    if (!shouldAutoRequestAiFix({ aiAvailable, hasDeterministicFix: !!fix?.available, phase: aiPhase })) return;
    if (autoAsked.current === autoKey) return;
    autoAsked.current = autoKey;
    askFix.mutate();
  }, [aiAvailable, aiPhase, autoKey, askFix, data, fix?.available, load.isPending]);
  const defaultTab = fix?.available || aiAvailable ? "fix" : demo ? "exploit" : standardsTab ? "details" : "fix";
  // an older backend has no run-asset route: say nothing rather than an error (the dialog keeps its KB details);
  // after every hook, so the hook count never changes between renders (rules of hooks)
  if (runAsset && load.isError && remediationRouteMissing(load.error) && !data) return <>{missingNote ?? null}</>;
  const cards = layout === "cards";
  return (
    <div className="space-y-3 pt-2" data-testid="cbom-kb-panel">
      <div className="flex items-center gap-2">
        <Shield className="h-4 w-4 text-green-600 dark:text-green-400" />
        <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">Remediation, fix code and exploit demo</span>
        {data?.kb_version && (
          <Badge variant="outline" className="ml-auto h-auto max-w-full whitespace-normal break-words text-left text-[10px]"
            data-testid="cbom-kb-badge"
            title={aiFix?.status === "ok" && aiFix.fix
              ? "The fix shown under Fix code was written by an AI model and checked by the product; the rest is built in-house from the offline crypto knowledge base"
              : "Built in-house from rewrite rules and the offline crypto knowledge base; no AI, no network, no credits"}>
            {remediationBadge(data.kb_version, aiFix)}
          </Badge>
        )}
      </div>
      {load.isPending && !data && (
        <div className="flex items-center gap-2 text-xs text-zinc-500"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
      )}
      {load.isError && canLoad && (
        <div className="flex items-center gap-2 text-xs text-amber-700 dark:text-amber-400" data-testid="cbom-kb-error">
          <AlertTriangle className="h-4 w-4" />
          {data ? `Could not refresh; showing the result from ${data.generated_at?.slice(0, 19).replace("T", " ")} UTC.` : "Could not load the remediation."}
          <Button variant="outline" size="sm" className="h-6 text-xs" onClick={() => load.mutate()}>Retry</Button>
        </div>
      )}
      {!canLoad && !data && (
        <p className="text-xs text-zinc-500">The remediation for this item is on the scan&apos;s own results page.</p>
      )}
      {data && (
        <Tabs defaultValue={defaultTab} key={defaultTab} className="w-full">
          {cards ? (
            <TabsList className="h-auto w-full grid grid-cols-1 sm:grid-cols-3 gap-2 bg-transparent p-0" data-testid="cbom-status-cards">
              <TabsTrigger value="fix" className={STATUS_CARD} data-testid="cbom-tab-fix">
                <span className="flex items-center gap-1 text-xs font-semibold"><Shield className="h-3 w-3" />Fix code</span>
                <span className="text-[11px] font-normal text-zinc-500 dark:text-zinc-400 whitespace-normal">
                  {fix?.available ? `Code change available (rule ${fix.rules.join(", ")})` : aiDiff ? "AI-written change available" : "No automatic code change: a setting, certificate or key"}
                </span>
              </TabsTrigger>
              <TabsTrigger value="diff" className={STATUS_CARD} data-testid="cbom-tab-diff" disabled={!data.diff && !aiDiff}>
                <span className="text-xs font-semibold">Diff</span>
                <span className="text-[11px] font-normal text-zinc-500 dark:text-zinc-400 whitespace-normal" data-testid="cbom-diff-status">
                  {data.diff || aiDiff ? "The change as a diff" : "Not available: there is no code change to show"}
                </span>
              </TabsTrigger>
              <TabsTrigger value="exploit" className={STATUS_CARD} data-testid="cbom-tab-exploit" disabled={!demo}>
                <span className="flex items-center gap-1 text-xs font-semibold"><Zap className="h-3 w-3" />Exploit demo</span>
                <span className="text-[11px] font-normal text-zinc-500 dark:text-zinc-400 whitespace-normal">
                  {!demo ? "Not available for this weakness" : demo.poc ? `Local proof of concept (${demo.poc.language})` : "Read-only; no local script applies to this weakness"}
                </span>
              </TabsTrigger>
              {standardsTab && (
                <TabsTrigger value="details" className={STATUS_CARD} data-testid="cbom-tab-details">
                  <span className="text-xs font-semibold">Standards</span>
                </TabsTrigger>
              )}
            </TabsList>
          ) : (
          <TabsList className={`!grid h-auto w-full ${standardsTab ? "grid-cols-2 sm:grid-cols-4" : "grid-cols-3"}`}>
            <TabsTrigger value="fix" className="min-w-0 whitespace-normal px-2 text-xs gap-1" data-testid="cbom-tab-fix"><Shield className="h-3 w-3 shrink-0" />Fix code</TabsTrigger>
            <TabsTrigger value="diff" className="min-w-0 whitespace-normal px-2 text-xs gap-1" data-testid="cbom-tab-diff" disabled={!data.diff && !aiDiff}>Diff</TabsTrigger>
            <TabsTrigger value="exploit" className="min-w-0 whitespace-normal px-2 text-xs gap-1" data-testid="cbom-tab-exploit" disabled={!demo}><Zap className="h-3 w-3 shrink-0" />Exploit demo</TabsTrigger>
            {standardsTab && (
              <TabsTrigger value="details" className="text-xs gap-1" data-testid="cbom-tab-details">Standards</TabsTrigger>
            )}
          </TabsList>
          )}

          <TabsContent value="fix" className="mt-3 space-y-3" data-testid="cbom-fix">
            {(showMiss || !!fix?.available) && (
              <p className="text-sm text-zinc-700 dark:text-zinc-300">{fix?.summary || data.fix?.description}</p>
            )}
            {fix?.available && fix.kind !== "dependency" && (
              <div className="space-y-1">
                <span className="text-xs font-medium text-zinc-500">Confidence (rule {fix.rules.join(", ")})</span>
                <ConfidenceMeter confidence={fix.confidence} />
              </div>
            )}
            {(fix?.warnings ?? []).map((w, i) => (
              <div key={i} className="flex gap-2 rounded-md border border-amber-300 bg-amber-50 p-2 text-xs text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />{w}
              </div>
            ))}
            {fix?.original_code ? (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-red-600 dark:text-red-400">Vulnerable code{line ? ` (line ${line})` : ""}</span>
                  <CopyButton text={fix.original_code} />
                </div>
                <CodeWithLines code={fix.original_code} start={snippetStart} highlight={line} tone="red" />
              </div>
            ) : null}
            {fix?.available && fix.fixed_code ? (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-green-600 dark:text-green-400">Fixed code</span>
                  <CopyButton text={fix.fixed_code} />
                </div>
                <CodeWithLines code={fix.fixed_code} start={snippetStart} highlight={line} tone="green" />
              </div>
            ) : null}
            {(fix?.commands ?? []).length > 0 && (
              <div className="space-y-1">
                <span className="text-xs font-medium text-zinc-500">Run</span>
                {fix!.commands.map((c, i) => (
                  <div key={i} className="flex items-center justify-between rounded-md bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100">
                    <span className="break-all">{c}</span><CopyButton text={c} />
                  </div>
                ))}
              </div>
            )}
            {!fix?.available && showMiss && (
              <p className="text-xs text-zinc-500">
                {runAsset
                  ? `No automatic code change for this asset (a setting, certificate or key, not source code): follow the fix steps and verify commands ${standardsTab ? "under Standards" : cards ? "in the Issues tab" : "in the details above"}.`
                  : "No automatic code change for this finding: follow the steps under Standards."}
              </p>
            )}
            {aiAvailable && (
              <div className="space-y-2 rounded-md border border-violet-200 p-3 dark:border-violet-800" data-testid="cbom-ai-fix">
                <Button size="sm" variant={fix?.available ? "outline" : "default"} className="h-7 gap-1.5 text-xs"
                  disabled={askFix.isPending} onClick={() => askFix.mutate()} data-testid="cbom-ai-fix-generate">
                  {askFix.isPending ? <Loader2 className="h-3 w-3 animate-spin" /> : <Zap className="h-3 w-3" />}
                  {aiFixButtonLabel(aiStatus.data, !!fix?.available)}
                </Button>
                {askFix.isPending && <p className="text-xs text-zinc-500">Asking the model (up to 90 s)…</p>}
                {askFix.isError && (
                  <p className="text-xs text-amber-700 dark:text-amber-400" data-testid="cbom-ai-fix-request-error">
                    The AI assistant could not be reached. The knowledge-base remediation is unaffected.
                  </p>
                )}
                {aiFixNote && (
                  <div className="flex gap-2 rounded-md border border-amber-300 bg-amber-50 p-2 text-xs text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-300"
                    data-testid={aiFix?.status === "withheld" ? "cbom-ai-fix-withheld" : "cbom-ai-fix-note"}>
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                    <span>{aiFix?.status === "withheld" ? `${aiFix.withheld_reason}. Follow the knowledge-base steps under Standards.` : aiFixNote.text}</span>
                  </div>
                )}
                {aiFix?.status === "ok" && aiFix.fix && (
                  <div className="space-y-2" data-testid="cbom-ai-fix-result">
                    <Badge variant="outline" className="h-auto max-w-full whitespace-normal break-words border-violet-300 text-left text-[10px] text-violet-800 dark:border-violet-700 dark:text-violet-300"
                      data-testid="cbom-ai-fix-label">
                      {aiFixLabel(aiFix)}
                    </Badge>
                    <ul className="list-disc space-y-1 pl-5 text-sm text-zinc-700 dark:text-zinc-300">
                      {aiFix.fix.explanation.map((e, i) => (
                        <li key={i} className="whitespace-pre-wrap break-words">
                          {e.text}
                          {e.cites.map((c) => (
                            <Badge key={c} variant="outline" className="ml-1 px-1 py-0 text-[10px] font-normal">{citationLabel(c, aiFix.items)}</Badge>
                          ))}
                        </li>
                      ))}
                    </ul>
                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-violet-700 dark:text-violet-300">
                          {aiFix.fix.kind === "config" ? "Configuration change (AI)" : "Fixed code (AI)"}
                        </span>
                        <CopyButton text={aiFix.fix.fixed_code} />
                      </div>
                      <CodeWithLines code={aiFix.fix.fixed_code} start={aiFix.fix.start_line} highlight={null} tone="green" />
                    </div>
                    {aiFix.fix.notes.length > 0 && (
                      <ul className="list-disc space-y-0.5 pl-5 text-xs text-zinc-500">{aiFix.fix.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
                    )}
                    {(aiFix.checks ?? []).length > 0 && (
                      <p className="text-[11px] text-zinc-500" data-testid="cbom-ai-fix-checks">
                        Checked: {(aiFix.checks ?? []).map((c) => c.note ? `${c.name} (${c.note})` : c.name).join("; ")}
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}
            {(fix?.notes ?? []).length > 0 && (
              <div className="rounded-md bg-blue-50 p-3 text-xs text-blue-800 dark:bg-blue-900/20 dark:text-blue-300">
                <span className="mb-1 flex items-center gap-1.5 font-semibold"><CheckCircle className="h-3.5 w-3.5" />Validation notes</span>
                <ul className="list-disc space-y-1 pl-4">{fix!.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
              </div>
            )}
          </TabsContent>

          <TabsContent value="diff" className="mt-3 space-y-3">
            {data.diff ? <DiffViewer diff={data.diff} /> : !aiDiff && <p className="text-xs text-zinc-500">No code change to show.</p>}
            {aiDiff && aiFix && (
              <div className="space-y-1" data-testid="cbom-ai-fix-diff">
                <span className="text-xs font-medium text-violet-700 dark:text-violet-300">{aiFixLabel(aiFix)}</span>
                <DiffViewer diff={aiDiff} />
              </div>
            )}
          </TabsContent>

          <TabsContent value="exploit" className="mt-3 space-y-3" data-testid="cbom-exploit">
            {demo && (
              <>
                <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 p-2 text-xs text-amber-800 dark:border-amber-800 dark:bg-amber-900/20 dark:text-amber-300">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>{demo.safety}</span>
                </div>
                <p className="text-sm text-zinc-700 dark:text-zinc-300">{demo.description}</p>
                <div className="flex flex-wrap gap-2">
                  <Badge className={difficultyColors[demo.difficulty] ?? difficultyColors.moderate}>{demo.difficulty}</Badge>
                  <Badge variant="outline">{demo.attack_vector}</Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">{demo.family}</Badge>
                </div>
                {demo.poc ? (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">
                        Proof of concept ({demo.poc.language}; needs {demo.poc.requires.join(" + ")}; prints &quot;{demo.poc.expected_marker}&quot;)
                      </span>
                      <CopyButton text={demo.poc.script} />
                    </div>
                    <ScrollArea className="max-h-[320px]">
                      <pre className="text-xs bg-zinc-100 dark:bg-zinc-800 p-3 rounded-md overflow-x-auto whitespace-pre font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700">{demo.poc.script}</pre>
                    </ScrollArea>
                  </div>
                ) : (
                  <p className="text-xs text-zinc-500">No local script applies to this weakness; the read-only commands below confirm it on the real asset.</p>
                )}
                <div><h5 className="mb-1 text-xs font-medium text-zinc-600 dark:text-zinc-400">Impact</h5><p className="text-xs text-zinc-600 dark:text-zinc-400">{demo.impact_demonstration}</p></div>
                <div><h5 className="mb-1 text-xs font-medium text-zinc-600 dark:text-zinc-400">Prerequisites</h5><p className="text-xs text-zinc-600 dark:text-zinc-400">{demo.prerequisites}</p></div>
                {demo.verify.length > 0 && (
                  <div className="space-y-1">
                    <h5 className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Confirm on the real asset (read-only)</h5>
                    {demo.verify.map((v, i) => (
                      <div key={i} className="rounded-md bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100">
                        <div className="mb-0.5 font-sans text-[10px] text-zinc-400"># {v.label}</div>
                        <div className="flex items-center justify-between gap-2"><span className="break-all">{v.command}</span><CopyButton text={v.command} /></div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </TabsContent>

          {standardsTab && (
            <TabsContent value="details" className="mt-3">
              <KbFindingDetails details={data.details ?? []} />
            </TabsContent>
          )}
        </Tabs>
      )}
    </div>
  );
}

/** A status card of the run dialog's Fix & demo tab (a tab trigger: arrow keys, Enter and Space work as for tabs). */
const STATUS_CARD = "h-auto min-h-16 flex flex-col items-start justify-start gap-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-900/60 px-3 py-2 text-left cursor-pointer data-[state=active]:border-blue-500 data-[state=active]:bg-blue-50 dark:data-[state=active]:bg-blue-950/40 data-[state=active]:shadow-none disabled:opacity-60";

/** 404 / 405 from the run-asset remediation route: the server predates it. */
function remediationRouteMissing(err: unknown): boolean {
  const status = (err as { response?: { status?: number } } | null)?.response?.status;
  return status === 404 || status === 405;
}

export default function RemediationPanel(props: RemediationPanelProps) {
  if (props.scanType === "cbom") {
    return <CbomKnowledgePanel {...props} />;
  }
  return <AiRemediationPanel {...props} />;
}

function AiRemediationPanel({
  teamId,
  scanType,
  scanId,
  findingId,
  existingRemediation,
  onRemediationGenerated,
}: RemediationPanelProps) {
  const [remediation, setRemediation] = useState<RemediationData | null>(existingRemediation ?? null);
  const queryClient = useQueryClient();

  const generateMutation = useMutation({
    mutationFn: () =>
      generateFindingRemediation({
        team_id: parseInt(teamId, 10),
        type: scanType,
        scan_id: scanId,
        finding_id: findingId,
      }),
    onSuccess: (data) => {
      setRemediation(data);
      onRemediationGenerated?.(data);
      if (data.status === "completed") {
        queryClient.invalidateQueries({ queryKey: ["teams-dashboard"] });
        queryClient.invalidateQueries({ queryKey: ["team-dashboard"] });
        toast.success("AI remediation generated");
      } else {
        toast.error("Remediation generation failed: " + (data.error || "Unknown error"));
      }
    },
    onError: (err) => {
      showErrorToast(err, "Failed to generate remediation");
    },
    // a completed AI remediation is charged (backend routers/scans.py, REMEDIATION_CREDIT_COST)
    onSettled: () => {
      refreshCreditBalance(queryClient);
    },
  });

  // Already has remediation — show results directly, no generate button
  if (remediation && remediation.status === "completed") {
    return (
      <div className="space-y-4 pt-2">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-green-600 dark:text-green-400" />
          <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">AI Remediation</span>
          <Badge variant="outline" className="ml-auto text-xs gap-1 text-green-700 dark:text-green-400 border-green-300 dark:border-green-700">
            <CheckCircle className="h-3 w-3" /> Generated
          </Badge>
        </div>

        <Tabs defaultValue="fix" className="w-full">
          <TabsList className="!grid h-auto w-full grid-cols-3">
            <TabsTrigger value="fix" className="min-w-0 whitespace-normal px-2 text-xs">Fix Code</TabsTrigger>
            <TabsTrigger value="diff" className="min-w-0 whitespace-normal px-2 text-xs">Diff</TabsTrigger>
            <TabsTrigger value="exploit" className="min-w-0 whitespace-normal px-2 text-xs">Exploit Demo</TabsTrigger>
          </TabsList>

          {/* Fix Code Tab */}
          <TabsContent value="fix" className="space-y-3 pt-2">
            {remediation.fix && (
              <>
                <p className="text-sm text-zinc-700 dark:text-zinc-300">{remediation.fix.description}</p>

                <div className="flex items-center gap-3">
                  <div className="flex-1">
                    <span className="text-xs text-zinc-500 dark:text-zinc-400">Confidence</span>
                    <ConfidenceMeter confidence={remediation.fix.confidence} />
                  </div>
                  <Badge variant="secondary" className="text-xs">{remediation.fix.language}</Badge>
                </div>

                {/* Original code */}
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-semibold uppercase tracking-wide text-red-600 dark:text-red-400">Vulnerable Code</span>
                    <CopyButton text={remediation.fix.original_code} />
                  </div>
                  <pre className="text-xs bg-red-50 dark:bg-red-900/10 p-3 rounded-md overflow-x-auto whitespace-pre-wrap font-mono text-zinc-800 dark:text-zinc-200 border border-red-200 dark:border-red-800">
                    {remediation.fix.original_code}
                  </pre>
                </div>

                {/* Fixed code */}
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-semibold uppercase tracking-wide text-green-600 dark:text-green-400">Fixed Code</span>
                    <CopyButton text={remediation.fix.fixed_code} />
                  </div>
                  <pre className="text-xs bg-green-50 dark:bg-green-900/10 p-3 rounded-md overflow-x-auto whitespace-pre-wrap font-mono text-zinc-800 dark:text-zinc-200 border border-green-200 dark:border-green-800">
                    {remediation.fix.fixed_code}
                  </pre>
                </div>

                {remediation.fix.validation_notes && (
                  <div>
                    <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">Validation Notes</span>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-0.5">{remediation.fix.validation_notes}</p>
                  </div>
                )}

                {remediation.fix.references && remediation.fix.references.length > 0 && (
                  <div>
                    <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">References</span>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {remediation.fix.references.map((ref, i) => (
                        <a key={i} href={ref} target="_blank" rel="noopener noreferrer" className="text-xs text-blue-600 dark:text-blue-400 underline hover:no-underline truncate max-w-[250px]">
                          {ref}
                        </a>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </TabsContent>

          {/* Diff Tab */}
          <TabsContent value="diff" className="pt-2">
            {remediation.diff ? (
              <DiffViewer diff={remediation.diff} />
            ) : (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">No diff available for this remediation.</p>
            )}
          </TabsContent>

          {/* Exploit Payload Tab */}
          <TabsContent value="exploit" className="space-y-3 pt-2">
            {remediation.exploit_payload && (
              <>
                <div className="flex items-center gap-2 p-2 rounded-md bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800">
                  <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0" />
                  <span className="text-xs text-amber-800 dark:text-amber-300">For educational purposes only. Do not use against systems without authorization.</span>
                </div>

                <p className="text-sm text-zinc-700 dark:text-zinc-300">{remediation.exploit_payload.description}</p>

                <div className="flex items-center gap-2 flex-wrap">
                  <Badge className={difficultyColors[remediation.exploit_payload.difficulty] || "bg-zinc-100 text-zinc-800"}>
                    <Zap className="h-3 w-3 mr-1" />{remediation.exploit_payload.difficulty}
                  </Badge>
                  <Badge variant="outline" className="text-xs">
                    {remediation.exploit_payload.attack_vector}
                  </Badge>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">Proof of Concept</span>
                    <CopyButton text={remediation.exploit_payload.payload} />
                  </div>
                  <pre className="text-xs bg-zinc-100 dark:bg-zinc-800 p-3 rounded-md overflow-x-auto whitespace-pre-wrap font-mono text-zinc-800 dark:text-zinc-200 border border-zinc-200 dark:border-zinc-700">
                    {remediation.exploit_payload.payload}
                  </pre>
                </div>

                <div>
                  <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">Impact</span>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-0.5">{remediation.exploit_payload.impact_demonstration}</p>
                </div>

                <div>
                  <span className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">Prerequisites</span>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-0.5">{remediation.exploit_payload.prerequisites}</p>
                </div>
              </>
            )}
          </TabsContent>
        </Tabs>
      </div>
    );
  }

  // No remediation yet — show generate button
  return (
    <div className="pt-2">
      <div className="flex items-center gap-2 mb-3">
        <Shield className="h-4 w-4 text-zinc-500 dark:text-zinc-400" />
        <span className="text-sm font-semibold text-zinc-800 dark:text-zinc-200">AI Remediation</span>
      </div>

      {remediation?.status === "failed" && (
        <div className="mb-3 p-2 rounded-md bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800">
          <p className="text-xs text-red-700 dark:text-red-400">Generation failed: {remediation.error || "Unknown error"}</p>
        </div>
      )}

      <Button
        onClick={() => generateMutation.mutate()}
        disabled={generateMutation.isPending}
        variant="outline"
        className="w-full gap-2"
      >
        {generateMutation.isPending ? (
          <>
            <Loader2 className="h-4 w-4 animate-spin" />
            Generating remediation...
          </>
        ) : (
          <>
            <Shield className="h-4 w-4" />
            Generate AI Remediation
          </>
        )}
      </Button>

      {!generateMutation.isPending && (
        <p className="text-xs text-zinc-500 dark:text-zinc-400 text-center mt-1.5">
          0.05 credits will be used
        </p>
      )}

      {generateMutation.isPending && (
        <p className="text-xs text-zinc-500 dark:text-zinc-400 text-center mt-2">
          This may take 15-30 seconds. Two AI calls are being made for fix code and exploit analysis.
        </p>
      )}
    </div>
  );
}
