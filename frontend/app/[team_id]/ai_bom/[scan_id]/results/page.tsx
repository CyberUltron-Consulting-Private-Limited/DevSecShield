"use client";

import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { toast } from "@/utils/toast";
import AiBomResults from "@/components/AiBomResults";
import { getAIBOMScanData } from "@/utils/backend_api";
import { scanFailureReason } from "@/utils/scanFailure";

export default function AiBomResultsPage() {
  const params = useParams();
  const team_id = parseInt((params?.team_id as string) ?? "0", 10);
  const scan_id = parseInt((params?.scan_id as string) ?? "0", 10);
  const hasValidIds = !!team_id && !!scan_id;

  const query = useQuery({
    queryKey: ["ai_bom-conversation-data", team_id, scan_id],
    queryFn: getAIBOMScanData,
    enabled: hasValidIds,
  });

  if (!hasValidIds) {
    toast.error("Team or scan id not found");
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <p className="text-zinc-600 dark:text-zinc-400 mb-4">
          Team or scan id not found
        </p>
      </div>
    );
  }

  if (query.isError) {
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <p className="text-zinc-600 dark:text-zinc-400 mb-4">
          Error fetching AI BOM results. Please try again later.
        </p>
      </div>
    );
  }

  if (query.isLoading) {
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <Loader2 className="size-10 animate-spin text-blue-600" />
      </div>
    );
  }

  if (query.data?.scan_status === "failure") {
    // a failed scan has no results: say why, never an empty results page (QA staging round 4, q3 N6)
    const reason = scanFailureReason(query.data);
    return (
      <div className="flex min-h-screen w-full items-center justify-center bg-white dark:bg-zinc-900 p-6">
        <div className="max-w-xl space-y-3 text-center" data-testid="aibom-results-failed">
          <h1 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">This scan failed</h1>
          <p className="text-sm text-red-600 dark:text-red-400 break-words" data-testid="aibom-results-failed-reason">
            {reason ?? "The scan stopped before it produced results."}
          </p>
          <a className="text-sm text-blue-600 hover:underline" href={`/${team_id}/ai_bom/${scan_id}`}>
            Back to the scan
          </a>
        </div>
      </div>
    );
  }

  const scanData = query.data?.data;
  const dashboard = query.data?.dashboard ?? null;
  const findings = query.data?.findings ?? null;
  const scanMetadata = query.data?.scan_metadata ?? null;
  const integrationSettings = query.data?.integration_settings ?? undefined;

  return (
    <div className="min-h-screen bg-white dark:bg-zinc-900">
      <AiBomResults
        data={scanData}
        dashboard={dashboard}
        findings={findings}
        scanMetadata={scanMetadata}
        conversationId={scan_id}
        teamId={String(team_id)}
        integrationSettings={integrationSettings}
        onIntegrationSettingsUpdated={() => query.refetch()}
        onFindingsUpdated={() => query.refetch()}
      />
    </div>
  );
}
