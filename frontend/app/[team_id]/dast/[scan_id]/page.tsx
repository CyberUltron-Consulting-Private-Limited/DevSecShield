"use client";

import { AlertCircle, Loader2 } from "lucide-react";
import { DASTOptionsSidebar } from "@/components/dast-options-sidebar";
import { DastOtpChallengeCard } from "@/components/dast/DastOtpChallengeCard";
import ChatWindow from "@/components/ai/ChatWindow";
import { useEffect, useRef } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getDASTScan, type DASTScanResponse } from "@/utils/backend_api";
import { useParams } from "next/navigation";
import { toast } from "@/utils/toast";
import { ReadOnlyGate } from "@/components/rbac/team-access";
import { scanFailureMessage } from "@/utils/scanFailure";

export default function DASTPage() {
  const params = useParams();
  const team_id = Number(params?.team_id ?? 0);
  const scan_id = Number(params?.scan_id ?? 0);
  const hasValidIds = Boolean(team_id && scan_id);

  const queryClient = useQueryClient();
  const prevStatusRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    if (!hasValidIds) {
      toast.error("Team or scan id not found");
    }
  }, [hasValidIds]);

  const query = useQuery<DASTScanResponse>({
    queryKey: ["dast-scan", team_id, scan_id],
    queryFn: () => getDASTScan(team_id, scan_id),
    enabled: hasValidIds,
    refetchInterval: (q) => {
      const d = q.state.data;
      const st = d?.scan_status;
      if (st !== "pending" && st !== "started") return false;
      // Poll every 2s during pending startup, early auth, or active live OTP challenge so the OTP card & verification stay snappy.
      if (
        st === "pending" ||
        (st === "started" && (d?.info?.otp_challenge || (d?.info?.current ?? 0) <= 10))
      ) {
        return 2_000;
      }
      return 6_000;
    },
  });

  // Invalidate DAST scan list & profiles when this scan reaches a terminal state.
  useEffect(() => {
    const status = query.data?.scan_status;
    const prev = prevStatusRef.current;
    if (
      prev &&
      (prev === "pending" || prev === "started") &&
      (status === "success" || status === "failure" || status === "cancelled")
    ) {
      queryClient.invalidateQueries({ queryKey: ["dast-scans", String(team_id)] });
      queryClient.invalidateQueries({ queryKey: ["dast-profiles", team_id] });
    }
    prevStatusRef.current = status;
  }, [query.data?.scan_status, queryClient, team_id]);

  if (!hasValidIds) {
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <p className="text-zinc-600 dark:text-zinc-400 mb-4">
          Team or scan id not found
        </p>
      </div>
    );
  }

  if (query.isError && !query.data) {
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <p className="text-zinc-600 dark:text-zinc-400 mb-4">
          Error fetching scan data. Please try again later.
        </p>
      </div>
    );
  }
  if (query.isLoading && !query.data) {
    return (
      <div className="flex h-screen w-full items-center justify-center">
        <Loader2 className="size-10 animate-spin text-blue-600" />
      </div>
    );
  }

  const scan_status = query.data?.scan_status ?? "";
  const scanInfo = query.data?.info;
  const isInProgress = scan_status === "pending" || scan_status === "started";
  const progress =
    isInProgress && scanInfo?.current != null ? { current: scanInfo.current } : undefined;
  const otpChallenge = isInProgress ? scanInfo?.otp_challenge : undefined;
  const failureReason = scan_status === "failure" ? scanFailureMessage(query.data) : null;

  return (
    <div className="flex flex-col md:flex-row h-screen overflow-y-auto md:overflow-hidden">
      <div className="flex-1 min-h-[75vh] md:min-h-0 min-w-0 bg-white dark:bg-zinc-900 overflow-auto">
        <div className="mx-auto">
          {otpChallenge ? (
            <ReadOnlyGate permission="scan.run">
              <DastOtpChallengeCard
                key={otpChallenge.challenge_id}
                teamId={team_id}
                scanId={scan_id}
                challenge={otpChallenge}
              />
            </ReadOnlyGate>
          ) : null}
          {failureReason ? (
            <div
              data-testid="dast-scan-failure-banner"
              className="mx-4 mt-4 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-800 dark:text-red-200 flex items-start gap-2"
            >
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0" />
              <span>{failureReason}</span>
            </div>
          ) : null}
          <ChatWindow query={query} progress={progress} />
        </div>
      </div>
      <ReadOnlyGate permission="scan.run" className="contents">
        <DASTOptionsSidebar team_id={team_id} scan_id={scan_id} query={query} />
      </ReadOnlyGate>
    </div>
  );
}
