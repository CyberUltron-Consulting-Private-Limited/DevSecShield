"use client";

// Scan new assets automatically (Review & Run, below Scheduled runs): when a new asset of a ticked kind appears, the
// scheduler starts a run of that asset's whole source for the policy's owner, charged like Start a scan, at most once
// per source per window and within the daily caps (backend utilities/cbom_sources/new_assets.py). The first save
// creates the policy; after that only its owner or a team admin can change it.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { toast } from "@/utils/toast";

import { runResultsHref } from "@/components/cbom/results/resultsHref";
import { Button } from "@/components/ui/button";
import { FieldLabel, InfoTip } from "@/components/ui/info-tip";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import type { InfoTipId } from "@/content/infotips";
import {
  cbomOpsKeys,
  getCbomNewAssetPolicy,
  putCbomNewAssetPolicy,
  type CbomNewAssetDecision,
  type CbomNewAssetKind,
  type CbomNewAssetPolicyView,
} from "@/utils/api/cbom_ops";

import { formatDateTime } from "./logic";
import { policyBody, policyDraft, setEnabled, skipText, todayLine, validate, type PolicyDraft } from "./newAssetPolicy";
import { Checkbox2, ErrorBlock, Field, LoadingBlock, SectionCard, StatusBadge, type Tone } from "./shared";

const KIND_TIP: Record<CbomNewAssetKind, InfoTipId> = {
  inventory_host: "cbsrc.rr.newasset.kind.inventory_host",
  cmdb_source: "cbsrc.rr.newasset.kind.cmdb_source",
  host_agent: "cbsrc.rr.newasset.kind.host_agent",
};

const DECISION: Record<CbomNewAssetDecision["status"], [Tone, string]> = {
  queued: ["green", "Run started"],
  covered: ["zinc", "Already scanned"],
  skipped: ["amber", "Skipped"],
};

function errorText(err: unknown): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === "string" ? detail : "Could not save the automatic scan settings";
}

function Recent({ teamId, view }: { teamId: number; view: CbomNewAssetPolicyView }) {
  return (
    <div className="space-y-2" data-testid="na-recent">
      <p className="text-sm font-medium text-zinc-900 dark:text-white">
        Recent automatic runs <InfoTip id="cbsrc.rr.newasset.recent" />
      </p>
      {view.recent.length === 0 ? (
        <p className="text-xs text-zinc-500">No automatic runs yet.</p>
      ) : (
        <ul className="divide-y divide-zinc-200 dark:divide-zinc-800">
          {view.recent.map((d, i) => {
            const [tone, label] = DECISION[d.status] ?? DECISION.skipped;
            const what = d.source_name ?? d.assets.join(", ");
            return (
              <li key={`${d.status}-${d.run_id ?? d.source_id}-${d.decided_at}-${i}`} className="py-2 text-sm flex flex-wrap items-center gap-2"
                  data-testid={`na-recent-${i}`}>
                <StatusBadge tone={tone}>{label}</StatusBadge>
                <span className="text-zinc-900 dark:text-white break-all">{what || "—"}</span>
                {d.count > 1 && <span className="text-xs text-zinc-500">{d.count} assets</span>}
                {d.run_id != null && d.status !== "skipped" && (
                  <Link href={runResultsHref(teamId, d.run_id)} className="text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300 hover:underline"
                        data-testid={`na-recent-run-${d.run_id}`}>
                    Run #{d.run_id}
                  </Link>
                )}
                {d.status === "skipped" && <span className="text-xs text-zinc-600 dark:text-zinc-400 break-words">{skipText(d.reason_code, d.reason)}</span>}
                <span className="text-xs text-zinc-500 ml-auto">{formatDateTime(d.decided_at, view.today.timezone)}</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** The form, mounted once the view has loaded (and again after each save: keyed by the row version). */
function PolicyForm({ teamId, view }: { teamId: number; view: CbomNewAssetPolicyView }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<PolicyDraft>(() => policyDraft(view));
  const [error, setError] = useState<string | null>(null);
  const set = <K extends keyof PolicyDraft>(key: K, value: PolicyDraft[K]) => setDraft((d) => ({ ...d, [key]: value }));
  const locked = !view.viewer.can_edit;
  const save = useMutation({
    mutationFn: () => putCbomNewAssetPolicy(teamId, policyBody(draft, view)),
    onSuccess: () => {
      toast.success("Automatic scan settings saved");
      queryClient.invalidateQueries({ queryKey: cbomOpsKeys.newAssetPolicy(teamId) });
    },
    onError: (err) => setError(errorText(err)),
  });
  const submit = () => {
    const problem = validate(draft, view);
    setError(problem);
    if (!problem) save.mutate();
  };
  return (
    <form className="space-y-4" aria-label="Scan new assets automatically" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {locked && (
        <p className="text-xs text-zinc-600 dark:text-zinc-400" data-testid="na-locked">
          Only the person who turned this on or a team admin can change it.
        </p>
      )}
      <div className="flex items-center justify-between gap-3">
        <FieldLabel infoId="cbsrc.rr.newasset.enabled" htmlFor="na-enabled" labelClassName="text-sm">
          Start a run when a new asset is found
        </FieldLabel>
        <Switch id="na-enabled" checked={draft.enabled} disabled={locked} className="cursor-pointer"
                onCheckedChange={(v) => setDraft((d) => setEnabled(d, v, view))} />
      </div>
      <div className="space-y-2 rounded-md border border-zinc-200 dark:border-zinc-700 p-3">
        {view.kinds.map((k) => (
          <div key={k.key} className="space-y-0.5">
            <div className="flex items-center justify-between gap-3">
              <FieldLabel infoId={KIND_TIP[k.key]} htmlFor={`na-kind-${k.key}`} labelClassName="text-sm text-zinc-700 dark:text-zinc-300">
                {k.label}
              </FieldLabel>
              <Switch id={`na-kind-${k.key}`} checked={!!draft.kinds[k.key]} disabled={locked || !k.available} className="cursor-pointer"
                      onCheckedChange={(v) => setDraft((d) => ({ ...d, kinds: { ...d.kinds, [k.key]: v } }))} />
            </div>
            {!k.available && k.reason && <p className="text-xs text-zinc-500">{k.reason}</p>}
          </div>
        ))}
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <Field infoId="cbsrc.rr.newasset.window" label="Minutes between automatic runs of a source" htmlFor="na-window">
          <Input id="na-window" inputMode="numeric" value={draft.window} disabled={locked} onChange={(e) => set("window", e.target.value)} />
        </Field>
        <Field infoId="cbsrc.rr.newasset.run_cap" label="Automatic runs per day" htmlFor="na-run-cap">
          <Input id="na-run-cap" inputMode="numeric" value={draft.runCap} disabled={locked} onChange={(e) => set("runCap", e.target.value)} />
        </Field>
        <Field infoId="cbsrc.rr.newasset.credit_cap" label="Credits per day for automatic runs" htmlFor="na-credit-cap">
          <Input id="na-credit-cap" inputMode="decimal" value={draft.creditCap} disabled={locked} onChange={(e) => set("creditCap", e.target.value)} />
        </Field>
      </div>
      <Checkbox2 infoId="cbsrc.rr.newasset.soc" id="na-soc" checked={draft.soc} disabled={locked} onChange={(v) => set("soc", v)}>
        My SOC has agreed the network ranges and scan windows for automatic runs
      </Checkbox2>
      {error && <p className="text-xs text-red-600 dark:text-red-400" role="alert">{error}</p>}
      <Button type="submit" size="sm" className="cursor-pointer" disabled={locked || save.isPending} data-testid="na-save">
        Save
      </Button>
    </form>
  );
}

export default function NewAssetPolicyCard({ teamId }: { teamId: number }) {
  const q = useQuery({ queryKey: cbomOpsKeys.newAssetPolicy(teamId), queryFn: () => getCbomNewAssetPolicy(teamId),
    enabled: Number.isFinite(teamId), retry: 1 });
  return (
    <SectionCard infoId="cbsrc.rr.newasset.card" title="Scan new assets automatically"
                 description="Collect a new host, CMDB source or host agent soon after it is found, without waiting for a schedule">
      <div className="space-y-4" data-testid="new-asset-policy-card">
        {q.isLoading ? <LoadingBlock /> : q.isError || !q.data ? <ErrorBlock error={q.error} onRetry={() => q.refetch()} /> : (
          <>
            <PolicyForm key={q.data.policy.row_version} teamId={teamId} view={q.data} />
            <p className="text-sm text-zinc-600 dark:text-zinc-400" data-testid="na-today">
              Used today: {todayLine(q.data.today)}
              {q.data.pending > 0 ? ` · ${q.data.pending} new ${q.data.pending === 1 ? "asset" : "assets"} waiting` : ""}
              <InfoTip id="cbsrc.rr.newasset.today" className="ml-1" />
            </p>
            <Recent teamId={teamId} view={q.data} />
          </>
        )}
      </div>
    </SectionCard>
  );
}
