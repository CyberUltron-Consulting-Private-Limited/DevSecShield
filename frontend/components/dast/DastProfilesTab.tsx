"use client";

import { useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Play, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { FieldLabel, InfoTip } from "@/components/ui/info-tip";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  createDASTProfile,
  deleteDASTProfile,
  listDASTProfiles,
  runDASTProfile,
  updateDASTProfile,
  type DastScanProfile,
  type DastScheduleKind,
} from "@/utils/backend_api";
import { refreshCreditBalance } from "@/utils/creditBalance";
import { formatDateIst } from "@/utils/datetime";
import { refreshCredits } from "@/utils/creditRefresh";
import { DastScheduleFields, type DastScheduleState } from "@/components/dast/DastScheduleFields";
import { DastAuthFields } from "@/components/dast/DastAuthFields";
import {
  authFormFromPublic,
  buildDastAuthPayload,
  EMPTY_DAST_AUTH_FORM,
  validateDastAuthForm,
  type DastAuthFormState,
} from "@/utils/dastAuthForm";
import { toast } from "@/utils/toast";

function onceAtToIso(local: string): string | null {
  if (!local) return null;
  const trimmed = local.length === 16 ? `${local}:00` : local;
  return `${trimmed}+05:30`;
}

function onceAtFromIso(iso: string | null | undefined): string {
  if (!iso) return "";
  return iso.replace("+05:30", "").replace("Z", "").slice(0, 16);
}

const EMPTY_SCHEDULE: DastScheduleState = {
  kind: "off",
  times: ["09:00"],
  intervalHours: 4,
  weekday: 0,
  monthday: 1,
  onceAt: "",
  cron: "0 9 * * 1-5",
};

const EMPTY_FORM = {
  title: "",
  target_url: "",
  auth: {
    ...EMPTY_DAST_AUTH_FORM,
  } as DastAuthFormState,
  scan_speed: "medium" as "fast" | "medium" | "slow",
  max_urls: 20,
  schedule: EMPTY_SCHEDULE,
  enabled: true,
  consent_ok: false,
};

function authBadgeLabel(profile: DastScanProfile): string {
  const t = profile.auth?.auth_type || "password";
  if (t === "session") return "Session Import";
  if (t === "otp_form") {
    return profile.auth?.otp_source === "totp" ? "OTP (TOTP)" : "OTP (Static)";
  }
  return "Password";
}

function scheduleFromProfile(profile: DastScanProfile): DastScheduleState {
  const cfg = profile.schedule_config || {};
  return {
    kind: (cfg.kind || profile.schedule_kind || "off") as DastScheduleKind,
    times: cfg.times?.length ? cfg.times : [profile.schedule_time || "09:00"],
    intervalHours: cfg.interval_hours || 4,
    weekday: cfg.weekday ?? profile.schedule_weekday ?? 0,
    monthday: cfg.monthday || 1,
    onceAt: onceAtFromIso(cfg.once_at),
    cron: cfg.cron || "0 9 * * 1-5",
  };
}

export function DastProfilesTab() {
  const params = useParams();
  const router = useRouter();
  const teamId = Number(params.team_id);
  const queryClient = useQueryClient();
  const [editingId, setEditingId] = useState<number | null>(null);
  const [originalAuthType, setOriginalAuthType] = useState<string | null>(null);
  const [originalOtpSource, setOriginalOtpSource] = useState<string | null>(null);
  const [runningProfileId, setRunningProfileId] = useState<number | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);

  const query = useQuery({
    queryKey: ["dast-profiles", teamId],
    queryFn: () => listDASTProfiles(teamId),
    enabled: Number.isFinite(teamId),
  });

  const profiles = query.data ?? [];

  const fillFrom = (profile: DastScanProfile) => {
    const hydratedAuth = authFormFromPublic(profile.auth);
    setEditingId(profile.id);
    setOriginalAuthType(hydratedAuth.authType);
    setOriginalOtpSource(hydratedAuth.otpSource);
    setForm({
      title: profile.title,
      target_url: profile.target_url,
      auth: hydratedAuth,
      scan_speed: profile.scan_speed,
      max_urls: profile.max_urls,
      schedule: scheduleFromProfile(profile),
      enabled: profile.enabled,
      consent_ok: profile.consent_ok,
    });
  };

  const resetForm = () => {
    setEditingId(null);
    setOriginalAuthType(null);
    setOriginalOtpSource(null);
    setForm(EMPTY_FORM);
  };

  // Secrets stay optional ONLY while editing the same auth mode (and same OTP source).
  const canKeepSavedSecrets = Boolean(
    editingId &&
      form.auth.authType === originalAuthType &&
      (form.auth.authType !== "otp_form" || form.auth.otpSource === originalOtpSource)
  );

  const authPayload = useMemo(
    () => buildDastAuthPayload(form.auth, { omitBlankSecrets: canKeepSavedSecrets }),
    [form.auth, canKeepSavedSecrets]
  );

  const saveMutation = useMutation({
    mutationFn: async (targetEditId: number | null) => {
      const schedule = form.schedule;
      const body = {
        title: form.title.trim(),
        target_url: form.target_url.trim(),
        auth: authPayload,
        scan_speed: form.scan_speed,
        max_urls: Math.min(10000, Math.max(1, Number(form.max_urls) || 1)),
        schedule_kind: schedule.kind,
        schedule_time: schedule.kind === "off" ? null : schedule.times[0] || "09:00",
        schedule_weekday: schedule.kind === "weekly" ? schedule.weekday : null,
        schedule_config: {
          kind: schedule.kind,
          times: schedule.times,
          interval_hours: schedule.kind === "every_n_hours" ? schedule.intervalHours : null,
          weekday: schedule.kind === "weekly" ? schedule.weekday : null,
          monthday: schedule.kind === "monthly" ? schedule.monthday : null,
          once_at: schedule.kind === "once" ? onceAtToIso(schedule.onceAt) : null,
          cron: schedule.kind === "cron" ? schedule.cron : null,
        },
        enabled: form.enabled,
        consent_ok: form.consent_ok,
      };
      if (targetEditId) {
        return updateDASTProfile(teamId, targetEditId, body);
      }
      return createDASTProfile(teamId, body);
    },
    onSuccess: () => {
      // createDASTProfile / updateDASTProfile already toast success and error once.
      queryClient.invalidateQueries({ queryKey: ["dast-profiles", teamId] });
      resetForm();
    },
  });

  const handleSave = () => {
    if (!form.title.trim()) {
      toast.error("Profile title is required.");
      return;
    }
    if (!form.target_url.trim()) {
      toast.error("Target URL is required.");
      return;
    }
    const authCheck = validateDastAuthForm(form.auth, { requireSecrets: !canKeepSavedSecrets });
    if (!authCheck.valid) {
      toast.error(authCheck.message);
      return;
    }
    saveMutation.mutate(editingId);
  };

  const runMutation = useMutation({
    mutationFn: (profileId: number) => {
      setRunningProfileId(profileId);
      return runDASTProfile(teamId, profileId);
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["dast-profiles", teamId] });
      queryClient.invalidateQueries({ queryKey: ["dast-scans", String(teamId)] });
      if (data?.scan_id) {
        router.refresh();
      }
    },
    // a run is a DAST dispatch: it charges the team, or refunds a failed dispatch (#13)
    onSettled: () => {
      setRunningProfileId(null);
      refreshCredits(queryClient);
      return refreshCreditBalance(queryClient);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (profileId: number) => deleteDASTProfile(teamId, profileId),
    onSuccess: (_data, deletedId) => {
      queryClient.invalidateQueries({ queryKey: ["dast-profiles", teamId] });
      if (editingId === deletedId) {
        resetForm();
      }
    },
  });

  const set = (key: keyof typeof EMPTY_FORM, value: string | number | boolean) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  return (
    <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1">{editingId ? "Edit profile" : "New DAST profile"} <InfoTip id="dast.profile.form" /></CardTitle>
          <CardDescription>
            Save target, login, and schedule once. Times are IST. Passwords, session tokens, OTP codes, and TOTP secrets are write-only and never shown after save.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <FieldLabel htmlFor="dast-profile-title" infoId="dast.profile.title" required>Title</FieldLabel>
              <Input id="dast-profile-title" placeholder="e.g. Staging Customer Portal" value={form.title} onChange={(e) => set("title", e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <FieldLabel htmlFor="dast-profile-target" infoId="dast.cfg.target_url" required>Target URL</FieldLabel>
              <Input id="dast-profile-target" placeholder="https://app.example.com" value={form.target_url} onChange={(e) => set("target_url", e.target.value)} />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <DastAuthFields
                value={form.auth}
                onChange={(auth) => setForm((prev) => ({ ...prev, auth }))}
                variant="card"
                isEditing={canKeepSavedSecrets}
                allowInteractive={false}
                idPrefix="dast-profile"
              />
            </div>
            <div className="space-y-1.5">
              <FieldLabel htmlFor="dast-profile-speed" infoId="dast.cfg.speed">Scan speed</FieldLabel>
              <Select value={form.scan_speed} onValueChange={(v) => set("scan_speed", v)}>
                <SelectTrigger id="dast-profile-speed" className="cursor-pointer">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fast">fast — 10 URLs, all checks parallel</SelectItem>
                  <SelectItem value="medium">medium — 5 URLs, all checks parallel</SelectItem>
                  <SelectItem value="slow">slow — 2 URLs, all checks parallel</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <FieldLabel htmlFor="dast-profile-max-urls" infoId="dast.profile.max_urls">Max URLs</FieldLabel>
              <Input
                id="dast-profile-max-urls"
                type="number"
                min={1}
                max={10000}
                value={Number.isFinite(form.max_urls) && form.max_urls > 0 ? form.max_urls : ""}
                onChange={(e) => {
                  const parsed = parseInt(e.target.value, 10);
                  set("max_urls", Number.isFinite(parsed) && parsed >= 1 ? Math.min(10000, parsed) : 1);
                }}
              />
            </div>
            <DastScheduleFields value={form.schedule} onChange={(schedule) => setForm((prev) => ({ ...prev, schedule }))} />
          </div>
          <div className="flex items-center gap-1">
            <label className="flex items-center gap-2 text-sm text-zinc-700 dark:text-zinc-300">
              <Checkbox checked={form.consent_ok} onCheckedChange={(v) => set("consent_ok", v === true)} />
              I confirm this target is authorized for DAST
            </label>
            <InfoTip id="dast.profile.consent" />
          </div>
          <div className="flex gap-2">
            <Button
              className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
              onClick={handleSave}
              disabled={saveMutation.isPending || !form.consent_ok}
            >
              {saveMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
              {editingId ? "Save changes" : "Save profile"}
            </Button>
            {editingId && (
              <Button variant="outline" className="cursor-pointer" onClick={resetForm}>
                Cancel
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1">Saved profiles <InfoTip id="dast.profile.list" /></CardTitle>
          <CardDescription>Run now creates a new scan. Overlapping runs are skipped. Next run is shown in IST.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {query.isLoading ? (
            <div className="flex justify-center py-8">
              <Loader2 className="h-6 w-6 animate-spin text-blue-600" />
            </div>
          ) : profiles.length === 0 ? (
            <p className="text-sm text-zinc-500 py-6 text-center">No profiles yet.</p>
          ) : (
            profiles.map((profile) => (
              <div key={profile.id} className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <p className="font-medium text-zinc-900 dark:text-white">{profile.title}</p>
                      <span className="text-[11px] font-medium px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                        {authBadgeLabel(profile)}
                      </span>
                    </div>
                    <p className="text-xs text-zinc-500 break-all">{profile.target_url}</p>
                    <p className="text-xs text-zinc-500 mt-1">
                      {profile.schedule_kind === "off"
                        ? "Manual / Jenkins"
                        : `${profile.schedule_kind} ${(profile.schedule_config?.times || (profile.schedule_time ? [profile.schedule_time] : [])).join(", ")} IST`}
                      {profile.next_run_at ? ` · next ${formatDateIst(profile.next_run_at)}` : ""}
                      {profile.last_scan_id ? ` · last scan #${profile.last_scan_id}` : ""}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" className="cursor-pointer" variant="outline" onClick={() => fillFrom(profile)}>
                    Edit
                  </Button>
                  <Button
                    size="sm"
                    className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                    onClick={() => runMutation.mutate(profile.id)}
                    disabled={runningProfileId === profile.id || !profile.consent_ok}
                  >
                    {runningProfileId === profile.id ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Play className="h-3 w-3 mr-1" />}
                    Run now
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-red-600 cursor-pointer"
                    disabled={deleteMutation.isPending}
                    onClick={() => {
                      if (window.confirm(`Delete DAST profile "${profile.title}"?`)) {
                        deleteMutation.mutate(profile.id);
                      }
                    }}
                  >
                    <Trash2 className="h-3 w-3 mr-1" />
                    Delete
                  </Button>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
