"use client";

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "@/utils/toast";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  CheckCircle2,
  Database,
  Download,
  ExternalLink,
  FlaskConical,
  Globe,
  KeyRound,
  Loader2,
  Network,
  RefreshCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  getCbomDiscoveredInventory,
  testAllCbomDiscoveredReachability,
  type CbomDiscoveredInventoryHost,
  type CbomDiscoveredUnreachableHost,
  type CbomTestAllReachabilityResponse,
} from "@/utils/backend_api";

import { cbomSourcesKeys } from "./keys";
import { StatusBadge, type Tone } from "./shared";

const OS_COLORS: Record<string, string> = {
  linux: "#10b981",
  windows: "#3b82f6",
  mixed: "#f59e0b",
  network: "#8b5cf6",
};

const OS_TONE: Record<string, Tone> = {
  linux: "green",
  windows: "blue",
  mixed: "amber",
  network: "zinc",
};

const OS_LABEL: Record<string, string> = {
  linux: "Linux",
  windows: "Windows",
  mixed: "Mixed",
  network: "Network / TLS",
};

type CardFilter = "all" | "linux" | "windows" | "database" | "tls" | "identity";
type ScanStatusFilter = "all" | "scannable" | "network_only" | "not_scannable";

const CARD_META: Record<Exclude<CardFilter, "all">, { title: string; tab: string; tabLabel: string }> = {
  linux: { title: "Linux servers (SSH 22)", tab: "servers", tabLabel: "Open Servers tab" },
  windows: { title: "Windows servers (RDP 3389 / WinRM 5986)", tab: "servers", tabLabel: "Open Servers tab" },
  database: { title: "Databases (SQL Server / Oracle / MySQL / Postgres / Redis / Mongo)", tab: "k8s-db", tabLabel: "Open Kubernetes & Databases" },
  tls: { title: "TLS endpoints & X.509 certificates", tab: "network", tabLabel: "Open Network TLS" },
  identity: { title: "Identity providers, Active Directory & Kubernetes", tab: "cloud", tabLabel: "Open Cloud & Identity" },
};

function resolveScanStatus(h: CbomDiscoveredInventoryHost): {
  status: "scannable" | "network_only" | "not_scannable";
  label: string;
  tone: Tone;
  blockers: string[];
} {
  const status = h.scan_status ?? (h.network_cbom_collected ? "network_only" : "not_scannable");
  const blockers = h.scan_blockers ?? [];
  if (status === "scannable") {
    return { status, label: "Full CBOM ready", tone: "green", blockers };
  }
  if (status === "network_only") {
    return { status, label: "Network TLS ready", tone: "blue", blockers };
  }
  return { status, label: "Blocked", tone: "amber", blockers };
}

function csvEscape(v: string): string {
  if (/[",\n\r]/.test(v)) return `"${v.replace(/"/g, '""')}"`;
  return v;
}

function downloadCsv(hosts: CbomDiscoveredInventoryHost[]) {
  const header = [
    "IP",
    "Hostname",
    "Subnet",
    "OS",
    "Open Ports",
    "Services",
    "Databases",
    "Certificates",
    "TLS Versions",
    "CBOM Scan Status",
    "Why / Blockers",
    "Configured Source",
    "Sources",
  ];
  const rows = hosts.map((h) => {
    const rs = resolveScanStatus(h);
    return [
      h.ip ?? "",
      h.hostname ?? "",
      h.subnet,
      OS_LABEL[h.os_family] ?? h.os_family,
      h.ports.join(";"),
      h.services.join(";"),
      h.databases.join(";"),
      String(h.certificates_count),
      h.tls_versions.join(";"),
      rs.label,
      rs.blockers.join(" | "),
      h.configured_source ? `${h.configured_source.name} (${h.configured_source.enabled ? "enabled" : "disabled"})` : "",
      h.sources.join(";"),
    ];
  });
  const text = [header, ...rows].map((r) => r.map(csvEscape).join(",")).join("\n");
  const blob = new Blob([text], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "zeroshield-discovered-inventory.csv";
  a.click();
  URL.revokeObjectURL(url);
}

function downloadUnreachableCsv(items: CbomDiscoveredUnreachableHost[]) {
  const header = ["Address", "Subnet", "Failure Status", "Error / Reason", "Source", "Observed At"];
  const rows = items.map((u) => [u.ip, u.subnet, u.status, u.reason, u.source, u.seen_at ?? ""]);
  const text = [header, ...rows].map((r) => r.map(csvEscape).join(",")).join("\n");
  const blob = new Blob([text], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "zeroshield-unreachable-and-failed-probes.csv";
  a.click();
  URL.revokeObjectURL(url);
}

export default function DiscoveredInventoryTab({
  teamId,
  onNavigate,
}: {
  teamId: number;
  onNavigate: (tab: string) => void;
}) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [osFilter, setOsFilter] = useState("all");
  const [subnetFilter, setSubnetFilter] = useState("all");
  const [serviceFilter, setServiceFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState<ScanStatusFilter>("all");
  const [cardFilter, setCardFilter] = useState<CardFilter>("all");
  const [namedOnly, setNamedOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [showUnreachable, setShowUnreachable] = useState(true);
  const [unreachSearch, setUnreachSearch] = useState("");
  const [unreachStatusFilter, setUnreachStatusFilter] = useState("all");
  const [certSearch, setCertSearch] = useState("");
  const [lastTestAll, setLastTestAll] = useState<CbomTestAllReachabilityResponse | null>(null);
  const pageSize = 50;

  const query = useQuery({
    queryKey: ["cbom-discovered-inventory", teamId],
    queryFn: () => getCbomDiscoveredInventory(teamId),
    enabled: Number.isFinite(teamId) && teamId > 0,
    refetchInterval: 30_000,
  });

  const testAllMutation = useMutation({
    mutationFn: () => testAllCbomDiscoveredReachability(teamId),
    onSuccess: (res) => {
      setLastTestAll(res);
      toast.success(
        `Reachability recheck started: ${res.hosts_checked} host(s), ${res.hosts_reachable} still answering, ${res.hosts_credential_blocked} blocked on a missing login. ${res.network_subnets_queued} subnet handshake(s) and ${res.discovery_jobs_queued} sweep(s) queued.`
      );
      query.refetch();
      queryClient.invalidateQueries({ queryKey: cbomSourcesKeys.all(teamId) });
    },
  });

  const data = query.data;
  const hosts = useMemo(() => data?.hosts ?? [], [data]);
  const unreachable = useMemo(() => data?.unreachable_hosts ?? [], [data]);
  const breakdown = useMemo(() => data?.non_reachability_breakdown ?? [], [data]);
  const activeJobs = useMemo(() => data?.active_jobs ?? [], [data]);
  const pendingJobs = useMemo(() => data?.pending_jobs ?? {}, [data]);
  const nodes = useMemo(() => data?.nodes ?? [], [data]);
  const subnets = useMemo(() => Array.from(new Set(hosts.map((h) => h.subnet))).sort(), [hosts]);
  const services = useMemo(() => Array.from(new Set(hosts.flatMap((h) => h.services))).sort(), [hosts]);
  const unreachStatuses = useMemo(
    () => Array.from(new Set(unreachable.map((u) => u.status))).sort(),
    [unreachable]
  );

  const filteredUnreachable = useMemo(() => {
    const q = unreachSearch.trim().toLowerCase();
    return unreachable.filter((u) => {
      if (unreachStatusFilter !== "all" && u.status !== unreachStatusFilter) return false;
      if (!q) return true;
      return (
        u.ip.toLowerCase().includes(q) ||
        u.subnet.toLowerCase().includes(q) ||
        u.status.toLowerCase().includes(q) ||
        u.reason.toLowerCase().includes(q) ||
        u.source.toLowerCase().includes(q)
      );
    });
  }, [unreachable, unreachSearch, unreachStatusFilter]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (cardFilter === "linux" && h.os_family !== "linux" && h.os_family !== "mixed") return false;
      if (cardFilter === "windows" && h.os_family !== "windows" && h.os_family !== "mixed") return false;
      if (cardFilter === "database" && !h.services.includes("database") && h.databases.length === 0) return false;
      if (cardFilter === "tls" && !h.services.includes("tls") && h.certificates_count === 0 && !h.ports.includes(443)) return false;
      if (cardFilter === "identity" && !h.services.includes("kubernetes") && !h.services.includes("ldap") && !h.ports.includes(6443)) return false;
      if (osFilter !== "all" && h.os_family !== osFilter) return false;
      if (subnetFilter !== "all" && h.subnet !== subnetFilter) return false;
      if (serviceFilter !== "all" && !h.services.includes(serviceFilter)) return false;
      if (statusFilter !== "all" && resolveScanStatus(h).status !== statusFilter) return false;
      if (namedOnly && !h.hostname) return false;
      if (!q) return true;
      const blockersText = (h.scan_blockers ?? []).join(" ").toLowerCase();
      return (
        (h.ip ?? "").toLowerCase().includes(q) ||
        (h.hostname ?? "").toLowerCase().includes(q) ||
        h.subnet.toLowerCase().includes(q) ||
        h.ports.some((p) => String(p).includes(q)) ||
        h.services.some((s) => s.toLowerCase().includes(q)) ||
        h.databases.some((d) => d.toLowerCase().includes(q)) ||
        blockersText.includes(q)
      );
    });
  }, [hosts, cardFilter, osFilter, subnetFilter, serviceFilter, statusFilter, namedOnly, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const visible = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  const pickCard = (id: CardFilter) => {
    setCardFilter(id);
    setOsFilter("all");
    setServiceFilter("all");
    setPage(1);
    const targetId =
      id === "identity"
        ? "discovered-identity-section"
        : id === "tls"
          ? "discovered-certificates-section"
          : "discovered-hosts-table";
    window.setTimeout(() => {
      document.getElementById(targetId)?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 50);
  };

  if (query.isLoading) {
    return (
      <div className="flex items-center gap-2 py-12 text-sm text-zinc-500">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading discovered estate inventory…
      </div>
    );
  }

  if (query.isError || !data) {
    return (
      <Card>
        <CardContent className="py-8 flex items-center justify-between">
          <p className="text-sm text-red-600 dark:text-red-400">Could not load the discovered inventory.</p>
          <Button variant="outline" size="sm" onClick={() => query.refetch()}>
            Retry
          </Button>
        </CardContent>
      </Card>
    );
  }

  const s = data.summary;
  const scannableCount = s.scannable_hosts ?? 0;
  const networkOnlyCount = s.network_only_hosts ?? 0;
  const notScannableCount = s.not_scannable_hosts ?? hosts.length;
  const offlineNodes = nodes.filter((n) => n.status === "offline");
  const disc = data.discovery_status;

  const cardClass = (id: CardFilter) =>
    `cursor-pointer transition-all hover:border-blue-500/70 ${
      cardFilter === id ? "ring-2 ring-blue-500 border-blue-500" : ""
    }`;

  return (
    <div className="space-y-6" data-testid="discovered-inventory-tab">
      {/* Header actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-zinc-900 dark:text-white">Discovered Estate Inventory</h2>
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            <strong>{s.total_hosts}</strong> host(s) answered across <strong>{s.subnets_discovered}</strong> subnet(s).{" "}
            <span className="text-emerald-600 dark:text-emerald-400 font-medium">{scannableCount} full-CBOM scannable</span> ·{" "}
            <span className="text-blue-600 dark:text-blue-400 font-medium">{networkOnlyCount} network TLS/SSH collected</span> ·{" "}
            <span className="text-amber-600 dark:text-amber-400 font-medium">{notScannableCount} need credentials / protocol</span>.
            Click any card below to inspect all assets in that category.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
            disabled={testAllMutation.isPending || hosts.length === 0}
            onClick={() => testAllMutation.mutate()}
            data-testid="btn-test-all-reachability"
          >
            {testAllMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-1.5 animate-spin" />
            ) : (
              <FlaskConical className="h-4 w-4 mr-1.5" />
            )}
            Test Reachability (All Assets)
          </Button>
          <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => onNavigate("network")}>
            <Network className="h-4 w-4 mr-1.5" />
            Add subnets / sweep
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="cursor-pointer"
            disabled={filtered.length === 0}
            onClick={() => downloadCsv(filtered)}
          >
            <Download className="h-4 w-4 mr-1.5" />
            Export CSV ({filtered.length})
          </Button>
          <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => query.refetch()}>
            <RefreshCcw className="h-4 w-4 mr-1.5" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Last Test-All Reachability Run Summary */}
      {lastTestAll && (
        <div
          className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-900 dark:text-emerald-200 flex flex-wrap items-center justify-between gap-2"
          data-testid="test-all-result-banner"
        >
          <span>
            <strong>Reachability recheck:</strong> {lastTestAll.hosts_checked} host(s) checked ·{" "}
            {lastTestAll.hosts_reachable} still answering · {lastTestAll.hosts_credential_blocked} blocked on a missing login ·{" "}
            {lastTestAll.network_subnets_queued} subnet handshake(s) · {lastTestAll.discovery_jobs_queued} sweep(s) ·{" "}
            {lastTestAll.server_tests_queued} login test(s) where a credential is saved.
          </span>
          <Button variant="ghost" size="sm" className="h-6 text-xs cursor-pointer" onClick={() => setLastTestAll(null)}>
            Dismiss
          </Button>
        </div>
      )}

      {/* Live Scan Node & Sweep Status Banner */}
      {(offlineNodes.length > 0 || activeJobs.length > 0 || Object.keys(pendingJobs).length > 0 || (disc && disc.total > 0)) && (
        <div
          className={`rounded-lg border px-4 py-3 text-sm flex flex-wrap items-center justify-between gap-3 ${
            offlineNodes.length > 0
              ? "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200"
              : "border-blue-500/40 bg-blue-500/10 text-blue-900 dark:text-blue-200"
          }`}
          data-testid="discovery-node-status-banner"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            {offlineNodes.length > 0 ? (
              <WifiOff className="h-4 w-4 mt-0.5 shrink-0 text-amber-500" />
            ) : disc && disc.status === "success" && disc.remaining === 0 && activeJobs.length === 0 ? null : (
              <Loader2 className="h-4 w-4 mt-0.5 shrink-0 animate-spin text-blue-500" />
            )}
            <div className="space-y-1">
              {offlineNodes.length > 0 ? (
                <p className="font-medium">
                  Scan node{" "}
                  <span className="font-mono">
                    {offlineNodes.map((n) => `${n.name}${n.hostname ? ` (${n.hostname})` : ""}`).join(", ")}
                  </span>{" "}
                  is currently offline
                  {offlineNodes[0]?.last_heartbeat_at ? ` (last heartbeat: ${offlineNodes[0].last_heartbeat_at})` : ""}.
                </p>
              ) : disc && disc.status === "success" && disc.remaining === 0 && activeJobs.length === 0 ? (
                <p className="font-medium">
                  Latest sweep is finished
                  {nodes[0]?.name ? (
                    <>
                      {" "}
                      on <span className="font-mono">{nodes.map((n) => n.name).join(", ")}</span>
                    </>
                  ) : null}
                  . Expired sweeps are not shown.
                </p>
              ) : (
                <p className="font-medium">
                  Live discovery & reachability jobs running on{" "}
                  <span className="font-mono">{nodes.map((n) => n.name).join(", ") || "scan node"}</span>
                </p>
              )}
              {activeJobs.length > 0 ? (
                <ul className="text-xs space-y-0.5 opacity-90">
                  {activeJobs.map((aj) => (
                    <li key={aj.job_id}>
                      • <strong>Job #{aj.job_id}</strong> ({aj.kind}): <span className="font-mono">{aj.label}</span>
                      {aj.total > 0
                        ? ` — ${aj.done.toLocaleString()} / ${aj.total.toLocaleString()} (${aj.pct}%, ${aj.remaining.toLocaleString()} remaining)`
                        : " — running"}
                    </li>
                  ))}
                </ul>
              ) : (
                disc &&
                disc.total > 0 && (
                  <p className="text-xs opacity-90">
                    {disc.status === "success" && disc.remaining === 0 ? (
                      <>
                        Latest sweep job #{disc.job_id} finished:{" "}
                        <strong>
                          {disc.done.toLocaleString()} / {disc.total.toLocaleString()}
                        </strong>{" "}
                        addresses checked (100%).
                      </>
                    ) : (
                      <>
                        Sweep job #{disc.job_id} ({disc.status}):{" "}
                        <strong>
                          {disc.done.toLocaleString()} / {disc.total.toLocaleString()}
                        </strong>{" "}
                        addresses checked ({disc.pct}%) — <strong>{disc.remaining.toLocaleString()}</strong> remaining.
                      </>
                    )}
                  </p>
                )
              )}
              {Object.keys(pendingJobs).length > 0 && (
                <p className="text-xs opacity-80">
                  Queued next:{" "}
                  {Object.entries(pendingJobs)
                    .map(([k, v]) => `${v} ${k.replace("_", " ")}`)
                    .join(" · ")}
                </p>
              )}
            </div>
          </div>
          <Button variant="outline" size="sm" className="cursor-pointer shrink-0" onClick={() => onNavigate("scan-nodes")}>
            Check Scan Nodes
          </Button>
        </div>
      )}

      {/* Headline Clickable KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        <Card className={cardClass("all")} onClick={() => pickCard("all")} data-testid="kpi-discovered-hosts">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Server className="h-3.5 w-3.5 text-blue-500" /> Discovered Hosts
            </CardDescription>
            <CardTitle className="text-3xl font-bold">{s.total_hosts}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>{s.named_hosts} with DNS FQDN</div>
            <div>
              {scannableCount} scannable · {networkOnlyCount} net-CBOM
            </div>
          </CardContent>
        </Card>

        <Card className={cardClass("linux")} onClick={() => pickCard("linux")} data-testid="kpi-linux-servers">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Linux Servers</CardDescription>
            <CardTitle className="text-3xl font-bold text-emerald-500">{s.linux_servers}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>{s.ssh_endpoints} SSH keys collected</div>
            <div className="text-amber-500">Click to filter · SSH key needed</div>
          </CardContent>
        </Card>

        <Card className={cardClass("windows")} onClick={() => pickCard("windows")} data-testid="kpi-windows-servers">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Windows Servers</CardDescription>
            <CardTitle className="text-3xl font-bold text-blue-500">{s.windows_servers}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>
              {s.mixed_servers > 0 ? `+${s.mixed_servers} mixed · ` : ""}
              {s.winrm_ready} WinRM · {s.rdp_only} RDP
            </div>
            <div className="text-amber-500">Click to filter · WinRM 5986 needed</div>
          </CardContent>
        </Card>

        <Card className={cardClass("database")} onClick={() => pickCard("database")} data-testid="kpi-databases">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Database className="h-3.5 w-3.5 text-amber-500" /> Databases
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-amber-500">{s.databases}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>SQL Server / Postgres / MySQL / Redis</div>
            <div className="text-amber-500">Click to view all {s.databases}</div>
          </CardContent>
        </Card>

        <Card className={cardClass("tls")} onClick={() => pickCard("tls")} data-testid="kpi-tls-certs">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <ShieldCheck className="h-3.5 w-3.5 text-violet-500" /> TLS & Certificates
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-violet-500">{s.certificates}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>
              {s.tls_endpoints} TLS · {s.ike_endpoints} IKE/VPN
            </div>
            <div className="text-violet-400">Click to view certs & endpoints</div>
          </CardContent>
        </Card>

        <Card className={cardClass("identity")} onClick={() => pickCard("identity")} data-testid="kpi-identity-k8s">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <KeyRound className="h-3.5 w-3.5 text-cyan-500" /> Identity & K8s
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-cyan-500">{s.identity_providers + s.signing_keys}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500 space-y-0.5">
            <div>
              {s.identity_providers} IdP · {s.signing_keys} keys · {s.kubernetes_clusters} K8s
            </div>
            <div className="text-cyan-400">Click to view IdP, AD & K8s</div>
          </CardContent>
        </Card>
      </div>

      {/* Active KPI Filter Callout */}
      {cardFilter !== "all" && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-blue-500/30 bg-blue-500/5 px-4 py-2.5 text-sm">
          <div className="space-y-0.5">
            <p className="font-medium text-zinc-900 dark:text-white">
              Filtered view: {CARD_META[cardFilter].title} ({filtered.length} matching host{filtered.length === 1 ? "" : "s"})
            </p>
            <p className="text-xs text-zinc-500">
              Discovered hosts answered a TCP port; full CBOM collection requires an authorized read-only login and open management port.
              AIBOM and SBOM scan source repositories or container registries, not raw network IPs.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => setCardFilter("all")}>
              Show all ({hosts.length})
            </Button>
            <Button
              size="sm"
              className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
              onClick={() => onNavigate(CARD_META[cardFilter].tab)}
            >
              {CARD_META[cardFilter].tabLabel}
              <ExternalLink className="h-3.5 w-3.5 ml-1.5" />
            </Button>
          </div>
        </div>
      )}

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Discovered Asset Categories</CardTitle>
            <CardDescription>Total inventory discovered across infrastructure</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.charts.by_category} layout="vertical" margin={{ top: 4, right: 20, left: 10, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.3} />
                <XAxis type="number" tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="category" width={115} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">OS & Platform Breakdown</CardTitle>
            <CardDescription>Detected OS / role across {s.total_hosts} discovered hosts</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.charts.by_os}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={78}
                  paddingAngle={2}
                >
                  {data.charts.by_os.map((entry) => (
                    <Cell key={entry.key} fill={OS_COLORS[entry.key] ?? "#64748b"} />
                  ))}
                </Pie>
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Hosts by Subnet (/24)</CardTitle>
            <CardDescription>Top discovered internal subnets (top 12 shown)</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.charts.by_subnet.slice(0, 12)} margin={{ top: 4, right: 12, left: 0, bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.3} />
                <XAxis dataKey="subnet" tick={{ fontSize: 10 }} angle={-20} textAnchor="end" height={45} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="linux" name="Linux" stackId="a" fill="#10b981" />
                <Bar dataKey="windows" name="Windows" stackId="a" fill="#3b82f6" />
                <Bar dataKey="mixed" name="Mixed" stackId="a" fill="#f59e0b" />
                <Bar dataKey="network" name="Network/TLS" stackId="a" fill="#8b5cf6" />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      {/* Services Pill Summary */}
      {data.charts.by_service.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">Discovered Services & Cryptographic Surfaces</CardTitle>
            <CardDescription>Click any service pill to filter the host inventory table below</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {data.charts.by_service.map((svc) => {
              const active = serviceFilter === svc.key;
              return (
                <button
                  key={svc.key}
                  type="button"
                  onClick={() => {
                    setCardFilter("all");
                    setServiceFilter(active ? "all" : svc.key);
                    setPage(1);
                  }}
                  className={`cursor-pointer rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                    active
                      ? "bg-blue-600 text-white border-blue-600"
                      : "border-zinc-300 dark:border-zinc-700 text-zinc-700 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                  }`}
                >
                  {svc.service}: <span className="font-bold">{svc.count}</span>
                </button>
              );
            })}
          </CardContent>
        </Card>
      )}

      {/* Non-Reachability & Failure Reasons Breakdown */}
      {breakdown.length > 0 && (
        <Card data-testid="non-reachability-breakdown-card">
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-500" />
              Non-Reachability & Scan Blocker Breakdown
            </CardTitle>
            <CardDescription>
              Exact reasons why discovered or probed assets cannot be fully CBOM-scanned yet (protocol gaps, refused auth, missing credentials, and network errors)
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {breakdown.map((item) => {
                const badgeTone: Tone =
                  item.category === "auth"
                    ? "red"
                    : item.category === "protocol"
                      ? "amber"
                      : item.category === "credential"
                        ? "blue"
                        : "zinc";
                return (
                  <button
                    key={item.code}
                    type="button"
                    onClick={() => {
                      if (item.code === "auth_failed" || item.code.startsWith("net_") || item.code.startsWith("probe_") || item.code === "silent_no_answer") {
                        setShowUnreachable(true);
                        const st =
                          item.code === "auth_failed"
                            ? "auth_failed"
                            : item.code.includes("refused")
                              ? "refused"
                              : item.code.includes("timeout")
                                ? "timeout"
                                : item.code === "silent_no_answer"
                                  ? "unreachable"
                                  : "all";
                        setUnreachStatusFilter(st);
                        document.getElementById("discovered-unreachable-section")?.scrollIntoView({ behavior: "smooth", block: "start" });
                      } else if (item.code.startsWith("linux")) {
                        pickCard("linux");
                      } else if (item.code.startsWith("windows")) {
                        pickCard("windows");
                      } else if (item.code.startsWith("db_")) {
                        pickCard("database");
                      } else if (item.code.startsWith("k8s_") || item.code.startsWith("ad_")) {
                        pickCard("identity");
                      } else {
                        pickCard("tls");
                      }
                    }}
                    className="cursor-pointer text-left rounded-lg border border-zinc-200 dark:border-zinc-800 hover:border-blue-500/60 p-3 space-y-1 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-zinc-900 dark:text-white">{item.label}</span>
                      <StatusBadge tone={badgeTone}>{item.count.toLocaleString()}</StatusBadge>
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">{item.detail}</p>
                  </button>
                );
              })}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Searchable, Filterable Complete Host Table with Reachability & Scan Readiness */}
      <Card id="discovered-hosts-table">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base">Discovered Hosts & CBOM Scan Readiness ({filtered.length})</CardTitle>
              <CardDescription>
                Shows every host that answered a port, whether it is scannable for full CBOM today, and the exact reason if not
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search IP, hostname, port, blocker…"
                className="w-56 h-8 text-xs"
              />
              <Select
                value={statusFilter}
                onValueChange={(v) => {
                  setStatusFilter(v as ScanStatusFilter);
                  setPage(1);
                }}
              >
                <SelectTrigger className="w-40 h-8 text-xs cursor-pointer">
                  <SelectValue placeholder="Scan readiness" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All readiness states</SelectItem>
                  <SelectItem value="scannable">Full CBOM ready</SelectItem>
                  <SelectItem value="network_only">Network TLS ready</SelectItem>
                  <SelectItem value="not_scannable">Blocked</SelectItem>
                </SelectContent>
              </Select>
              <Select
                value={osFilter}
                onValueChange={(v) => {
                  setOsFilter(v);
                  setPage(1);
                }}
              >
                <SelectTrigger className="w-32 h-8 text-xs cursor-pointer">
                  <SelectValue placeholder="OS" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All OS</SelectItem>
                  <SelectItem value="linux">Linux</SelectItem>
                  <SelectItem value="windows">Windows</SelectItem>
                  <SelectItem value="mixed">Mixed</SelectItem>
                  <SelectItem value="network">Network / TLS</SelectItem>
                </SelectContent>
              </Select>
              <Select
                value={subnetFilter}
                onValueChange={(v) => {
                  setSubnetFilter(v);
                  setPage(1);
                }}
              >
                <SelectTrigger className="w-36 h-8 text-xs cursor-pointer">
                  <SelectValue placeholder="Subnet" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All subnets ({subnets.length})</SelectItem>
                  {subnets.map((sub) => (
                    <SelectItem key={sub} value={sub}>
                      {sub}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={serviceFilter}
                onValueChange={(v) => {
                  setServiceFilter(v);
                  setPage(1);
                }}
              >
                <SelectTrigger className="w-36 h-8 text-xs cursor-pointer">
                  <SelectValue placeholder="Service" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All services</SelectItem>
                  {services.map((svc) => (
                    <SelectItem key={svc} value={svc}>
                      {svc}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <label className="flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={namedOnly}
                  onChange={(e) => {
                    setNamedOnly(e.target.checked);
                    setPage(1);
                  }}
                />
                DNS names only
              </label>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {visible.length === 0 ? (
            <p className="py-8 text-center text-sm text-zinc-500">No discovered hosts match these filters.</p>
          ) : (
            <>
              <div className="overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>IP Address</TableHead>
                      <TableHead>DNS Hostname (FQDN)</TableHead>
                      <TableHead>OS</TableHead>
                      <TableHead>Subnet</TableHead>
                      <TableHead>Open Ports</TableHead>
                      <TableHead>CBOM Scan Readiness & Why</TableHead>
                      <TableHead>Databases / TLS / Certs</TableHead>
                      <TableHead>Discovered Via</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((h) => {
                      const rs = resolveScanStatus(h);
                      return (
                        <TableRow key={h.key}>
                          <TableCell className="font-mono text-xs font-medium">{h.ip ?? "—"}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {h.hostname ?? <span className="text-zinc-500">—</span>}
                          </TableCell>
                          <TableCell>
                            <StatusBadge tone={OS_TONE[h.os_family] ?? "zinc"}>
                              {OS_LABEL[h.os_family] ?? h.os_family}
                            </StatusBadge>
                          </TableCell>
                          <TableCell className="font-mono text-xs text-zinc-500">{h.subnet}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {h.ports.length ? h.ports.join(", ") : "—"}
                          </TableCell>
                          <TableCell className="text-xs max-w-sm">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <StatusBadge tone={rs.tone}>{rs.label}</StatusBadge>
                              {h.last_probe_status && h.last_probe_status !== "ok" && h.last_probe_status !== "ready" && (
                                <StatusBadge tone="red">Probe: {h.last_probe_status}</StatusBadge>
                              )}
                              {h.configured_source && (
                                <span className="text-[11px] text-zinc-500">
                                  {h.configured_source.name} ({h.configured_source.enabled ? h.configured_source.last_test_status : "disabled"})
                                </span>
                              )}
                            </div>
                            {h.last_probe_error && (
                              <p className="mt-1 text-[11px] font-medium text-red-600 dark:text-red-400">
                                Error: {h.last_probe_error}
                              </p>
                            )}
                            {rs.blockers.length > 0 && (
                              <ul className="mt-1 space-y-0.5 text-[11px] text-zinc-500 dark:text-zinc-400">
                                {rs.blockers.map((b, i) => (
                                  <li key={i}>• {b}</li>
                                ))}
                              </ul>
                            )}
                          </TableCell>
                          <TableCell className="text-xs">
                            <div className="flex flex-wrap gap-1">
                              {h.databases.map((db) => (
                                <StatusBadge key={db} tone="amber">
                                  {db}
                                </StatusBadge>
                              ))}
                              {h.certificates_count > 0 && (
                                <StatusBadge tone="blue">{h.certificates_count} cert(s)</StatusBadge>
                              )}
                              {h.tls_versions.map((v) => (
                                <StatusBadge key={v} tone="zinc">
                                  {v}
                                </StatusBadge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs text-zinc-500">{h.sources.join(", ")}</TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
              {totalPages > 1 && (
                <div className="flex items-center justify-between pt-3 text-xs text-zinc-500">
                  <span>
                    Showing {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filtered.length)} of{" "}
                    {filtered.length}
                  </span>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={safePage >= totalPages}
                      onClick={() => setPage(safePage + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {/* Unreachable / Silent / Failed Connection Probes */}
      <Card id="discovered-unreachable-section" data-testid="unreachable-probes-card">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-red-500" />
                Unreachable & Failed Connection Probes ({filteredUnreachable.length} of {s.unreachable_hosts ?? unreachable.length})
              </CardTitle>
              <CardDescription>
                Live connection test failures (auth_failed, refused, timeout, TLS/host-key errors) and silent/filtered addresses with exact error messages
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {showUnreachable && unreachable.length > 0 && (
                <>
                  <Input
                    value={unreachSearch}
                    onChange={(e) => setUnreachSearch(e.target.value)}
                    placeholder="Filter IP, error, status…"
                    className="w-48 h-8 text-xs"
                  />
                  <Select value={unreachStatusFilter} onValueChange={setUnreachStatusFilter}>
                    <SelectTrigger className="w-36 h-8 text-xs cursor-pointer">
                      <SelectValue placeholder="Error status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All error types</SelectItem>
                      {unreachStatuses.map((st) => (
                        <SelectItem key={st} value={st}>
                          {st}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button
                    variant="outline"
                    size="sm"
                    className="cursor-pointer"
                    onClick={() => downloadUnreachableCsv(filteredUnreachable)}
                  >
                    <Download className="h-3.5 w-3.5 mr-1.5" />
                    Export Errors CSV
                  </Button>
                </>
              )}
              {unreachable.length > 0 && (
                <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => setShowUnreachable((v) => !v)}>
                  {showUnreachable ? "Collapse" : `Show ${unreachable.length} recorded`}
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        {showUnreachable && unreachable.length > 0 && (
          <CardContent>
            {filteredUnreachable.length === 0 ? (
              <p className="py-6 text-center text-sm text-zinc-500">No unreachable or failed probes match these filters.</p>
            ) : (
              <div className="max-h-96 overflow-y-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Address</TableHead>
                      <TableHead>Subnet</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Exact Error / Non-Reachability Reason</TableHead>
                      <TableHead>Source / Job</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredUnreachable.slice(0, 200).map((u, idx) => (
                      <TableRow key={`${u.ip}-${u.status}-${idx}`}>
                        <TableCell className="font-mono text-xs font-medium">{u.ip}</TableCell>
                        <TableCell className="font-mono text-xs text-zinc-500">{u.subnet}</TableCell>
                        <TableCell>
                          <StatusBadge tone="red">{u.status}</StatusBadge>
                        </TableCell>
                        <TableCell className="text-xs text-zinc-700 dark:text-zinc-300">{u.reason}</TableCell>
                        <TableCell className="text-xs text-zinc-500">{u.source}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        )}
      </Card>

      {/* Identity Providers & Discovered X.509 Certificates */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card id="discovered-identity-section">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base flex items-center gap-2">
                  <Globe className="h-4 w-4 text-cyan-500" />
                  Identity Providers & Cloud ({data.identity_and_cloud.length})
                </CardTitle>
                <CardDescription>
                  Public OIDC/SAML federation services, signing keys, and cloud key services
                </CardDescription>
              </div>
              <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => onNavigate("cloud")}>
                Manage Identity
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {data.identity_and_cloud.length === 0 ? (
              <p className="text-sm text-zinc-500">No cloud or identity providers connected yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {data.identity_and_cloud.map((item, idx) => (
                  <li
                    key={idx}
                    className="rounded border border-zinc-200 dark:border-zinc-800 p-2.5 flex items-start justify-between gap-2"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <p className="font-medium text-zinc-900 dark:text-white truncate">{item.name}</p>
                      <p className="font-mono text-zinc-500 truncate">{item.details}</p>
                      {item.reason && (
                        <p className="text-[11px] text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                          <CheckCircle2 className="h-3 w-3 shrink-0" />
                          {item.reason}
                        </p>
                      )}
                    </div>
                    <div className="flex flex-col items-end gap-1 shrink-0">
                      <StatusBadge tone="green">Scannable</StatusBadge>
                      <StatusBadge tone="blue">{item.kind}</StatusBadge>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card id="discovered-certificates-section">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-violet-500" />
                  Discovered X.509 Certificates ({s.certificates})
                </CardTitle>
                <CardDescription>
                  Deduplicated certificates from TLS, LDAPS, RDP, DBs, and Certificate Transparency ({s.tls_endpoints} TLS endpoints)
                </CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Input
                  value={certSearch}
                  onChange={(e) => setCertSearch(e.target.value)}
                  placeholder="Search subject, issuer, IP…"
                  className="w-44 h-8 text-xs"
                />
                <Button variant="outline" size="sm" className="cursor-pointer" onClick={() => onNavigate("network")}>
                  Network TLS
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            {data.certificates.length === 0 ? (
              <p className="text-sm text-zinc-500">Run a Network TLS or Certificate Transparency collection to populate discovered certificates.</p>
            ) : (
              <div className="max-h-80 overflow-y-auto space-y-2 text-xs">
                {data.certificates
                  .filter((cert) => {
                    const q = certSearch.trim().toLowerCase();
                    if (!q) return true;
                    return (
                      (cert.subject || "").toLowerCase().includes(q) ||
                      (cert.issuer || "").toLowerCase().includes(q) ||
                      (cert.location || "").toLowerCase().includes(q) ||
                      (cert.target || "").toLowerCase().includes(q)
                    );
                  })
                  .slice(0, 250)
                  .map((cert, idx) => (
                  <div key={idx} className="rounded border border-zinc-200 dark:border-zinc-800 p-2.5 space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-zinc-900 dark:text-white truncate">
                        {cert.subject || cert.location}
                      </span>
                      <span className="font-mono text-zinc-500 shrink-0">
                        {cert.algorithm ?? "X.509"}
                        {cert.key_size ? `-${cert.key_size}` : ""}
                      </span>
                    </div>
                    <p className="font-mono text-zinc-500 truncate">{cert.location}</p>
                    {cert.not_after && (
                      <p className="text-[11px] text-zinc-500">
                        Expires: {cert.not_after}
                        {cert.self_signed ? " · Self-signed" : ""}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
