"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Server } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  getCbomJobDiscovered,
  promoteCbomJobDiscovered,
  type CbomPromoteResult,
} from "@/utils/backend_api";

import { cbomSourcesKeys } from "./keys";
import { StatusBadge } from "./shared";
import { VAULT_PROVIDERS, type VaultProviderId } from "./vaultProviders";

export default function PromoteDiscoveredDialog({
  teamId,
  jobId,
  open,
  onOpenChange,
}: {
  teamId: number;
  jobId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const [includeLinux, setIncludeLinux] = useState(true);
  const [includeWindows, setIncludeWindows] = useState(true);
  const [syncToFleet, setSyncToFleet] = useState(true);
  const [linuxCred, setLinuxCred] = useState<"node_key" | "vault">("node_key");
  const [linuxVaultProvider, setLinuxVaultProvider] = useState<VaultProviderId>("arcon_pam");
  const [linuxVaultPath, setLinuxVaultPath] = useState("");
  const [windowsCred, setWindowsCred] = useState<"vault" | "password">("vault");
  const [windowsVaultProvider, setWindowsVaultProvider] = useState<VaultProviderId>("arcon_pam");
  const [windowsVaultPath, setWindowsVaultPath] = useState("");
  const [windowsPassword, setWindowsPassword] = useState("");
  const [windowsCaPem, setWindowsCaPem] = useState("");
  const [result, setResult] = useState<CbomPromoteResult | null>(null);

  const discovered = useQuery({
    queryKey: ["cbom-job-discovered", teamId, jobId],
    queryFn: () => getCbomJobDiscovered(teamId, jobId),
    enabled: open && Number.isFinite(teamId),
  });

  const promote = useMutation({
    mutationFn: (dryRun: boolean) =>
      promoteCbomJobDiscovered(teamId, jobId, {
        dry_run: dryRun,
        include_linux: includeLinux,
        include_windows: includeWindows,
        linux_credential_type: linuxCred,
        linux_vault: linuxCred === "vault" && linuxVaultPath.trim() ? { provider: linuxVaultProvider, path: linuxVaultPath.trim() } : null,
        windows_credential_type: windowsCred,
        windows_vault: windowsCred === "vault" && windowsVaultPath.trim() ? { provider: windowsVaultProvider, path: windowsVaultPath.trim() } : null,
        windows_password: windowsCred === "password" && windowsPassword ? windowsPassword : null,
        windows_ca_pem: windowsCaPem.trim() || null,
        sync_to_fleet: syncToFleet,
      }),
    onSuccess: (data) => {
      setResult(data);
      if (!data.dry_run) {
        queryClient.invalidateQueries({ queryKey: cbomSourcesKeys.all(teamId) });
      }
    },
  });

  const counts = discovered.data?.counts;
  const hosts = discovered.data?.hosts ?? [];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[85vh] overflow-y-auto" data-testid="promote-discovered-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Server className="h-4 w-4" />
            Promote discovered hosts to Server sources
          </DialogTitle>
          <DialogDescription>
            Creates scan-ready Linux and Windows sources only for live discovered hosts (0.20 credits per live server; dead IPs are never added).
          </DialogDescription>
        </DialogHeader>

        {discovered.isLoading ? (
          <div className="flex items-center gap-2 text-sm text-zinc-500 py-4">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading discovered hosts…
          </div>
        ) : discovered.isError ? (
          <p className="text-sm text-red-600 dark:text-red-400">Could not load discovered hosts for job #{jobId}.</p>
        ) : (
          <div className="space-y-4 text-sm">
            {counts && (
              <div className="flex flex-wrap gap-2">
                <StatusBadge tone="blue">{counts.total} live host(s)</StatusBadge>
                <StatusBadge tone="green">{counts.linux} Linux</StatusBadge>
                <StatusBadge tone="blue">{counts.windows} Windows ({counts.windows_winrm_ready} WinRM 5986)</StatusBadge>
                {counts.already_covered > 0 && <StatusBadge tone="zinc">{counts.already_covered} already covered</StatusBadge>}
              </div>
            )}

            {hosts.length > 0 && (
              <div className="max-h-40 overflow-y-auto rounded border border-zinc-200 dark:border-zinc-800 p-2 font-mono text-xs space-y-1">
                {hosts.slice(0, 50).map((h) => (
                  <div key={h.key} className="flex items-center justify-between gap-2">
                    <span className="truncate">
                      {h.hostname ? `${h.hostname} (${h.ip ?? "DNS"})` : h.ip ?? h.key}
                    </span>
                    <span className="text-zinc-500 shrink-0">
                      {h.os_family}
                      {h.ports.length ? ` · :${h.ports.join(",:")}` : ""}
                      {h.already_covered ? " · covered" : ""}
                    </span>
                  </div>
                ))}
                {hosts.length > 50 && <div className="text-zinc-500">… and {hosts.length - 50} more</div>}
              </div>
            )}

            <div className="grid sm:grid-cols-2 gap-3">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={includeLinux} onChange={(e) => setIncludeLinux(e.target.checked)} />
                Create Linux SSH source (live :22 / Linux hosts)
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={includeWindows} onChange={(e) => setIncludeWindows(e.target.checked)} />
                Create Windows WinRM source (live Windows hosts)
              </label>
              <label className="flex items-center gap-2 cursor-pointer sm:col-span-2">
                <input type="checkbox" checked={syncToFleet} onChange={(e) => setSyncToFleet(e.target.checked)} />
                Also sync discovered hosts into Fleet Inventory (for tag-policy auto-onboarding)
              </label>
            </div>

            {includeLinux && (counts?.linux ?? 0) > 0 && (
              <div className="space-y-2 rounded border border-zinc-200 dark:border-zinc-800 p-3">
                <p className="font-medium text-xs uppercase tracking-wide text-zinc-500">Linux credential</p>
                <Select value={linuxCred} onValueChange={(v) => setLinuxCred(v as "node_key" | "vault")}>
                  <SelectTrigger className="cursor-pointer"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="node_key" className="cursor-pointer">Scan node SSH key (recommended)</SelectItem>
                    <SelectItem value="vault" className="cursor-pointer">Vault / ARCON PAM runtime lookup</SelectItem>
                  </SelectContent>
                </Select>
                {linuxCred === "vault" && (
                  <div className="grid sm:grid-cols-2 gap-2">
                    <Select value={linuxVaultProvider} onValueChange={(v) => setLinuxVaultProvider(v as VaultProviderId)}>
                      <SelectTrigger className="cursor-pointer"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {VAULT_PROVIDERS.filter((p) => p.available).map((p) => (
                          <SelectItem key={p.value} value={p.value} className="cursor-pointer">{p.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Input value={linuxVaultPath} onChange={(e) => setLinuxVaultPath(e.target.value)} placeholder="cbom/linux/zs-cbom" />
                  </div>
                )}
              </div>
            )}

            {includeWindows && (counts?.windows ?? 0) > 0 && (
              <div className="space-y-2 rounded border border-zinc-200 dark:border-zinc-800 p-3">
                <p className="font-medium text-xs uppercase tracking-wide text-zinc-500">Windows WinRM (HTTPS 5986) credential</p>
                <Select value={windowsCred} onValueChange={(v) => setWindowsCred(v as "vault" | "password")}>
                  <SelectTrigger className="cursor-pointer"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="vault" className="cursor-pointer">Vault / ARCON PAM runtime lookup (recommended for 45-day rotation)</SelectItem>
                    <SelectItem value="password" className="cursor-pointer">Service account password (encrypted)</SelectItem>
                  </SelectContent>
                </Select>
                {windowsCred === "vault" ? (
                  <div className="grid sm:grid-cols-2 gap-2">
                    <Select value={windowsVaultProvider} onValueChange={(v) => setWindowsVaultProvider(v as VaultProviderId)}>
                      <SelectTrigger className="cursor-pointer"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {VAULT_PROVIDERS.filter((p) => p.available).map((p) => (
                          <SelectItem key={p.value} value={p.value} className="cursor-pointer">{p.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Input value={windowsVaultPath} onChange={(e) => setWindowsVaultPath(e.target.value)} placeholder="cbom/windows/svc-zscbom" />
                  </div>
                ) : (
                  <Input type="password" value={windowsPassword} onChange={(e) => setWindowsPassword(e.target.value)} placeholder="Service account password" />
                )}
                <Textarea
                  value={windowsCaPem}
                  onChange={(e) => setWindowsCaPem(e.target.value)}
                  rows={2}
                  placeholder="Optional internal Root CA PEM for WinRM HTTPS certificate verification"
                  className="font-mono text-xs"
                />
              </div>
            )}

            {result && (
              <div className="rounded border border-emerald-500/40 bg-emerald-500/5 p-3 text-xs space-y-1">
                <p className="font-medium">
                  {result.dry_run ? "Preview:" : "Promoted:"} {result.linux_targets.length} Linux, {result.windows_targets.length} Windows
                  {" · "}Est. {result.estimated_credits} credits/run
                </p>
                {result.created_sources.map((s) => (
                  <p key={s.id}>Created {s.kind}: <strong>{s.name}</strong> ({s.targets} target(s))</p>
                ))}
                {result.warnings.map((w, i) => (
                  <p key={i} className="text-amber-700 dark:text-amber-400">{w}</p>
                ))}
              </div>
            )}
          </div>
        )}

        <DialogFooter className="gap-2">
          <Button variant="outline" className="cursor-pointer" disabled={promote.isPending || hosts.length === 0} onClick={() => promote.mutate(true)}>
            Preview
          </Button>
          <Button
            className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
            disabled={promote.isPending || hosts.length === 0}
            onClick={() => promote.mutate(false)}
          >
            {promote.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
            Promote live hosts
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
