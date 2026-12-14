"use client";

import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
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
  Database,
  Download,
  Globe,
  KeyRound,
  Loader2,
  Network,
  RefreshCcw,
  Server,
  ShieldCheck,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getCbomDiscoveredInventory, type CbomDiscoveredInventoryHost } from "@/utils/backend_api";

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

function csvEscape(v: string): string {
  if (/[",\n\r]/.test(v)) return `"${v.replace(/"/g, '""')}"`;
  return v;
}

function downloadCsv(hosts: CbomDiscoveredInventoryHost[]) {
  const header = ["IP", "Hostname", "Subnet", "OS", "Open Ports", "Services", "Databases", "Certificates", "TLS Versions", "Sources"];
  const rows = hosts.map((h) => [
    h.ip ?? "",
    h.hostname ?? "",
    h.subnet,
    OS_LABEL[h.os_family] ?? h.os_family,
    h.ports.join(";"),
    h.services.join(";"),
    h.databases.join(";"),
    String(h.certificates_count),
    h.tls_versions.join(";"),
    h.sources.join(";"),
  ]);
  const text = [header, ...rows].map((r) => r.map(csvEscape).join(",")).join("\n");
  const blob = new Blob([text], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "zeroshield-discovered-inventory.csv";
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
  const [search, setSearch] = useState("");
  const [osFilter, setOsFilter] = useState("all");
  const [subnetFilter, setSubnetFilter] = useState("all");
  const [serviceFilter, setServiceFilter] = useState("all");
  const [namedOnly, setNamedOnly] = useState(false);
  const [page, setPage] = useState(1);
  const pageSize = 50;

  const query = useQuery({
    queryKey: ["cbom-discovered-inventory", teamId],
    queryFn: () => getCbomDiscoveredInventory(teamId),
    enabled: Number.isFinite(teamId) && teamId > 0,
    refetchInterval: 30_000,
  });

  const data = query.data;
  const hosts = useMemo(() => data?.hosts ?? [], [data]);
  const subnets = useMemo(() => Array.from(new Set(hosts.map((h) => h.subnet))).sort(), [hosts]);
  const services = useMemo(() => Array.from(new Set(hosts.flatMap((h) => h.services))).sort(), [hosts]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (osFilter !== "all" && h.os_family !== osFilter) return false;
      if (subnetFilter !== "all" && h.subnet !== subnetFilter) return false;
      if (serviceFilter !== "all" && !h.services.includes(serviceFilter)) return false;
      if (namedOnly && !h.hostname) return false;
      if (!q) return true;
      return (
        (h.ip ?? "").toLowerCase().includes(q) ||
        (h.hostname ?? "").toLowerCase().includes(q) ||
        h.subnet.toLowerCase().includes(q) ||
        h.ports.some((p) => String(p).includes(q)) ||
        h.services.some((s) => s.toLowerCase().includes(q)) ||
        h.databases.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [hosts, osFilter, subnetFilter, serviceFilter, namedOnly, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const visible = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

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

  return (
    <div className="space-y-6" data-testid="discovered-inventory-tab">
      {/* Header actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-zinc-900 dark:text-white">Discovered Estate Inventory</h2>
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            Every reachable server, database, TLS endpoint, X.509 certificate, VPN/IKE gateway, and identity service discovered automatically across{" "}
            <strong>{s.subnets_discovered}</strong> subnet(s).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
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

      {/* Headline KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Server className="h-3.5 w-3.5 text-blue-500" /> Reachable Hosts
            </CardDescription>
            <CardTitle className="text-3xl font-bold">{s.total_hosts}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">{s.named_hosts} with DNS FQDN</CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Linux Servers</CardDescription>
            <CardTitle className="text-3xl font-bold text-emerald-500">{s.linux_servers}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">{s.ssh_endpoints} SSH endpoints</CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Windows Servers</CardDescription>
            <CardTitle className="text-3xl font-bold text-blue-500">{s.windows_servers}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">
            {s.mixed_servers > 0 ? `+${s.mixed_servers} mixed · ` : ""}
            {s.winrm_ready} WinRM · {s.rdp_only} RDP
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Database className="h-3.5 w-3.5 text-amber-500" /> Databases
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-amber-500">{s.databases}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">SQL Server / Postgres / MySQL</CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <ShieldCheck className="h-3.5 w-3.5 text-violet-500" /> TLS & Certificates
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-violet-500">{s.certificates}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">{s.tls_endpoints} TLS endpoints · {s.ike_endpoints} IKE/VPN</CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <KeyRound className="h-3.5 w-3.5 text-cyan-500" /> Identity & K8s
            </CardDescription>
            <CardTitle className="text-3xl font-bold text-cyan-500">{s.identity_providers + s.signing_keys}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-zinc-500">
            {s.identity_providers} IdP · {s.signing_keys} keys · {s.kubernetes_clusters} K8s
          </CardContent>
        </Card>
      </div>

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
            <CardTitle className="text-base">Server OS Breakdown</CardTitle>
            <CardDescription>{s.total_hosts} reachable hosts by operating system</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {data.charts.by_os.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-zinc-500">No hosts discovered yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.charts.by_os}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={84}
                    paddingAngle={2}
                  >
                    {data.charts.by_os.map((entry) => (
                      <Cell key={entry.key} fill={OS_COLORS[entry.key] ?? "#64748b"} />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Reachable Hosts by Subnet</CardTitle>
            <CardDescription>Linux vs Windows distribution per VLAN</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {data.charts.by_subnet.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-zinc-500">No subnets swept yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.charts.by_subnet} margin={{ top: 8, right: 12, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.3} />
                  <XAxis dataKey="subnet" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Legend />
                  <Bar dataKey="linux" name="Linux" stackId="a" fill="#10b981" />
                  <Bar dataKey="windows" name="Windows" stackId="a" fill="#3b82f6" />
                  <Bar dataKey="mixed" name="Mixed" stackId="a" fill="#f59e0b" />
                  <Bar dataKey="network" name="Network" stackId="a" fill="#8b5cf6" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Service / Protocol Pills */}
      {data.charts.by_service.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-zinc-500 mr-1">Services detected:</span>
          {data.charts.by_service.map((svc) => (
            <button
              key={svc.key}
              type="button"
              onClick={() => {
                setServiceFilter(serviceFilter === svc.key ? "all" : svc.key);
                setPage(1);
              }}
              className={`rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors ${
                serviceFilter === svc.key
                  ? "border-blue-500 bg-blue-600 text-white"
                  : "border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 text-zinc-700 dark:text-zinc-300 hover:border-blue-400"
              }`}
            >
              {svc.service}: {svc.count}
            </button>
          ))}
        </div>
      )}

      {/* Searchable Reachable Hosts Table */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base">Reachable Servers & Network Assets ({filtered.length})</CardTitle>
              <CardDescription>Complete deduplicated list of every host reachable from your scan node(s)</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search IP, hostname, port, DB…"
                className="w-56 h-8 text-xs"
              />
              <Select value={osFilter} onValueChange={(v) => { setOsFilter(v); setPage(1); }}>
                <SelectTrigger className="w-32 h-8 text-xs cursor-pointer"><SelectValue placeholder="OS" /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All OS</SelectItem>
                  <SelectItem value="linux">Linux ({s.linux_servers})</SelectItem>
                  <SelectItem value="windows">Windows ({s.windows_servers})</SelectItem>
                  <SelectItem value="mixed">Mixed ({s.mixed_servers})</SelectItem>
                  <SelectItem value="network">Network ({s.network_devices})</SelectItem>
                </SelectContent>
              </Select>
              <Select value={subnetFilter} onValueChange={(v) => { setSubnetFilter(v); setPage(1); }}>
                <SelectTrigger className="w-40 h-8 text-xs cursor-pointer"><SelectValue placeholder="Subnet" /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All subnets</SelectItem>
                  {subnets.map((sub) => (
                    <SelectItem key={sub} value={sub}>{sub}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={serviceFilter} onValueChange={(v) => { setServiceFilter(v); setPage(1); }}>
                <SelectTrigger className="w-36 h-8 text-xs cursor-pointer"><SelectValue placeholder="Service" /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All services</SelectItem>
                  {services.map((svc) => (
                    <SelectItem key={svc} value={svc}>{svc}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <label className="flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-300 cursor-pointer">
                <input type="checkbox" checked={namedOnly} onChange={(e) => { setNamedOnly(e.target.checked); setPage(1); }} />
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
                      <TableHead>Databases / TLS / Certs</TableHead>
                      <TableHead>Discovered Via</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visible.map((h) => (
                      <TableRow key={h.key}>
                        <TableCell className="font-mono text-xs font-medium">{h.ip ?? "—"}</TableCell>
                        <TableCell className="font-mono text-xs">{h.hostname ?? <span className="text-zinc-500">—</span>}</TableCell>
                        <TableCell>
                          <StatusBadge tone={OS_TONE[h.os_family] ?? "zinc"}>
                            {OS_LABEL[h.os_family] ?? h.os_family}
                          </StatusBadge>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-zinc-500">{h.subnet}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {h.ports.length ? h.ports.join(", ") : "—"}
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="flex flex-wrap gap-1">
                            {h.databases.map((db) => (
                              <StatusBadge key={db} tone="amber">{db}</StatusBadge>
                            ))}
                            {h.certificates_count > 0 && (
                              <StatusBadge tone="blue">{h.certificates_count} cert(s)</StatusBadge>
                            )}
                            {h.tls_versions.map((v) => (
                              <StatusBadge key={v} tone="zinc">{v}</StatusBadge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-zinc-500">{h.sources.join(", ")}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              {totalPages > 1 && (
                <div className="flex items-center justify-between pt-3 text-xs text-zinc-500">
                  <span>
                    Showing {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filtered.length)} of {filtered.length}
                  </span>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
                      Previous
                    </Button>
                    <Button variant="outline" size="sm" disabled={safePage >= totalPages} onClick={() => setPage(safePage + 1)}>
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {/* Identity Providers & Discovered X.509 Certificates */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Globe className="h-4 w-4 text-cyan-500" />
              Identity Providers & Cloud ({data.identity_and_cloud.length})
            </CardTitle>
            <CardDescription>Public OIDC/SAML federation services, signing keys, and cloud key services</CardDescription>
          </CardHeader>
          <CardContent>
            {data.identity_and_cloud.length === 0 ? (
              <p className="text-sm text-zinc-500">No cloud or identity providers connected yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {data.identity_and_cloud.map((item, idx) => (
                  <li key={idx} className="rounded border border-zinc-200 dark:border-zinc-800 p-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="font-medium text-zinc-900 dark:text-white truncate">{item.name}</p>
                      <p className="font-mono text-zinc-500 truncate">{item.details}</p>
                    </div>
                    <StatusBadge tone="blue">{item.kind}</StatusBadge>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-violet-500" />
              Discovered X.509 Certificates ({s.certificates})
            </CardTitle>
            <CardDescription>Certificates read directly from reachable TLS, LDAPS, RDP, and DB endpoints</CardDescription>
          </CardHeader>
          <CardContent>
            {data.certificates.length === 0 ? (
              <p className="text-sm text-zinc-500">Run a Network TLS collection to populate discovered certificates.</p>
            ) : (
              <div className="max-h-72 overflow-y-auto space-y-2 text-xs">
                {data.certificates.slice(0, 30).map((cert, idx) => (
                  <div key={idx} className="rounded border border-zinc-200 dark:border-zinc-800 p-2.5 space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-zinc-900 dark:text-white truncate">{cert.subject || cert.location}</span>
                      <span className="font-mono text-zinc-500 shrink-0">
                        {cert.algorithm ?? "X.509"}{cert.key_size ? `-${cert.key_size}` : ""}
                      </span>
                    </div>
                    <p className="font-mono text-zinc-500 truncate">{cert.location}</p>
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
