"use client";

import { useEffect, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import axios, { AxiosError } from "axios";
import { AlertCircle, KeyRound, Loader2, ShieldCheck, Timer } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldLabel, InfoTip } from "@/components/ui/info-tip";
import { Input } from "@/components/ui/input";
import { submitDASTScanOtp, type DastOtpChallenge } from "@/utils/backend_api";
import { handleApiError } from "@/utils/error-handler";
import { toast } from "@/utils/toast";

interface DastOtpChallengeCardProps {
  teamId: number;
  scanId: number;
  challenge: DastOtpChallenge;
}

function secondsUntil(iso?: string): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return Math.max(0, Math.ceil((ms - Date.now()) / 1000));
}

export function DastOtpChallengeCard({ teamId, scanId, challenge }: DastOtpChallengeCardProps) {
  const queryClient = useQueryClient();
  const [otpValue, setOtpValue] = useState("");
  const [submittedChallengeId, setSubmittedChallengeId] = useState<string | null>(null);
  const [expiredByServerForId, setExpiredByServerForId] = useState<string | null>(null);
  const [inlineError, setInlineError] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState<number | null>(() => secondsUntil(challenge.expires_at));

  useEffect(() => {
    if (!challenge.expires_at) return;
    const interval = setInterval(() => {
      setSecondsLeft(secondsUntil(challenge.expires_at));
    }, 1000);
    return () => clearInterval(interval);
  }, [challenge.expires_at]);

  const isWaiting = useMemo(() => {
    if (submittedChallengeId === challenge.challenge_id) return false;
    return challenge.status === "waiting";
  }, [challenge.challenge_id, challenge.status, submittedChallengeId]);

  const expiredByServer = expiredByServerForId === challenge.challenge_id;
  const isFailed = challenge.status === "failed";
  const isExpired =
    !isFailed &&
    (challenge.status === "expired" || expiredByServer || (isWaiting && secondsLeft === 0));

  const submitMutation = useMutation({
    mutationFn: async () => {
      const cleaned = otpValue.replace(/\s+/g, "");
      if (!cleaned) {
        throw new Error("Please enter the OTP code.");
      }
      return submitDASTScanOtp(teamId, scanId, challenge.challenge_id, cleaned);
    },
    onSuccess: () => {
      setSubmittedChallengeId(challenge.challenge_id);
      setOtpValue("");
      setInlineError(null);
      toast.success("OTP submitted — verifying login...");
      queryClient.invalidateQueries({ queryKey: ["dast-scan", teamId, scanId] });
    },
    onError: (err) => {
      if ((err instanceof AxiosError || axios.isAxiosError(err)) && err.response?.status === 409) {
        const body = (err.response.data ?? {}) as { code?: string; detail?: string };
        if (body.code === "otp_already_submitted") {
          setSubmittedChallengeId(challenge.challenge_id);
          setOtpValue("");
          setInlineError(null);
          toast.info("OTP was already submitted for this scan.");
          queryClient.invalidateQueries({ queryKey: ["dast-scan", teamId, scanId] });
          return;
        }
        if (body.code === "otp_expired") {
          setExpiredByServerForId(challenge.challenge_id);
          setOtpValue("");
          setInlineError(null);
          toast.error(body.detail || "This OTP challenge has expired. Please re-run the scan.");
          queryClient.invalidateQueries({ queryKey: ["dast-scan", teamId, scanId] });
          return;
        }
        setInlineError(body.detail || "This OTP challenge is no longer waiting for input.");
        queryClient.invalidateQueries({ queryKey: ["dast-scan", teamId, scanId] });
        return;
      }
      setInlineError(handleApiError(err).message);
    },
  });

  if (challenge.status === "verified" || challenge.status === "superseded") {
    return null;
  }

  return (
    <Card
      data-testid="dast-live-otp-card"
      className="mx-4 mt-4 border-blue-500/40 bg-blue-50/70 dark:bg-blue-950/30 dark:border-blue-500/50 shadow-sm"
    >
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <CardTitle className="text-base flex items-center gap-2 text-blue-950 dark:text-blue-100">
            <KeyRound className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Live OTP Verification Required
            <InfoTip id="dast.live_otp.card" />
            {challenge.attempt && challenge.max_attempts && challenge.attempt > 1 ? (
              <span className="text-xs font-medium px-2 py-0.5 rounded bg-amber-100 text-amber-900 dark:bg-amber-900/50 dark:text-amber-200">
                Attempt {challenge.attempt} of {challenge.max_attempts}
              </span>
            ) : null}
          </CardTitle>
          {secondsLeft !== null && isWaiting ? (
            <span className="text-xs font-mono flex items-center gap-1 text-zinc-700 dark:text-zinc-300">
              <Timer className="h-3.5 w-3.5" />
              {isExpired ? "Expired" : `${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")}`}
            </span>
          ) : null}
        </div>
        <CardDescription className="text-zinc-700 dark:text-zinc-300">
          {challenge.prompt_hint || "Enter the live OTP sent by the target application to continue the authenticated DAST scan."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {isWaiting && !isExpired ? (
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!submitMutation.isPending) {
                submitMutation.mutate();
              }
            }}
          >
            <FieldLabel htmlFor="dast-live-otp-input" infoId="dast.live_otp.code" required>
              One-Time Passcode (OTP)
            </FieldLabel>
            <div className="flex flex-col sm:flex-row gap-2">
              <Input
                id="dast-live-otp-input"
                data-testid="dast-live-otp-input"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="Enter OTP code (e.g. 123456)"
                value={otpValue}
                onChange={(e) => {
                  setOtpValue(e.target.value);
                  if (inlineError) setInlineError(null);
                }}
                disabled={submitMutation.isPending}
                className="max-w-xs bg-white dark:bg-zinc-900"
              />
              <Button
                data-testid="dast-live-otp-submit"
                type="submit"
                disabled={submitMutation.isPending || !otpValue.replace(/\s+/g, "")}
                className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
              >
                {submitMutation.isPending ? (
                  <>
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    Submitting...
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4 mr-2" />
                    Submit OTP
                  </>
                )}
              </Button>
            </div>
          </form>
        ) : isFailed ? (
          <div
            role="alert"
            data-testid="dast-live-otp-failed"
            className="flex items-start gap-2 text-sm text-red-700 dark:text-red-300"
          >
            <AlertCircle className="h-4 w-4 mt-0.5 shrink-0" />
            <span>OTP verification failed. Check scan details.</span>
          </div>
        ) : isExpired ? (
          <p data-testid="dast-live-otp-expired" className="text-sm text-red-700 dark:text-red-300">
            This OTP challenge has expired. Wait for the scan to finish refunding credits, then click Run again.
          </p>
        ) : (
          <div
            data-testid="dast-live-otp-verifying"
            className="flex items-center gap-2 text-sm text-blue-900 dark:text-blue-200"
          >
            <Loader2 className="h-4 w-4 animate-spin" />
            Verifying OTP with target application...
          </div>
        )}
        {inlineError ? (
          <p data-testid="dast-live-otp-error" className="mt-2 text-xs text-red-600 dark:text-red-400">
            {inlineError}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
