"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, ExternalLink, Loader2, MoreVertical, Pencil, Plus, ShieldCheck, Tags, Trash2, X } from "lucide-react";
import { Fragment, useState, type ReactNode } from "react";
import { toast } from "@/utils/toast";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { ScrollArea, ScrollBar } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { getCbomAwsReaderTemplate, getCbomCloudReaderScript, type CbomAwsOptIns } from "@/utils/api/cbom_cloud";
import {
  createCbomSource,
  deleteCbomSource,
  downloadCbomOciStack,
  getCbomTemplate,
  getCbomSourcesOverview,
  getCbomSourcesSettings,
  listCbomScanNodes,
  listCbomSources,
  testCbomSource,
  updateCbomSource,
  updateCbomSourcesSettings,
  type CbomAwsCheck,
  type CbomScanNode,
  type CbomSource,
  type CbomSourcesSettings,
  type CbomSourceSaveResponse,
  type CbomOrgEstimate,
  type CbomTestResponse,
} from "@/utils/backend_api";

import { AWS_NOT_CONFIGURED, AWS_SUPPORT_EMAIL, awsPrivateCaStatus, worstAwsPrivateCaStatus } from "./awsPrivateCaStatus";
import { CA_API_URL_EXAMPLE, alreadyListed, normalizeDomain } from "./certDomain";
import { caCardStatus, worstCardStatus, type CaCardStatus } from "./caCardStatus";
import { cbomSourcesKeys } from "./keys";
import { keepLiveValidation } from "./liveValidation";
import {
  OCI_GROUP,
  OCI_NEVER_GRANTED,
  OCI_POLICY_GRANTS,
  OCI_STACK_FILENAME,
  OCI_USER_NAME,
  checkOciForm,
  fillOciPublicKey,
  fillOciTenancy,
  ociKeyReady,
  ociMethodOf,
  ociPolicyStatement,
  ociResourceManagerUrl,
  ociSecretsOf,
  type OciKeyOrigin,
  type OciMethod,
  type OciSaved,
} from "./ociTenancy";
import { SourceMetadataDialog } from "./SourceMetadata";
import { LabModeBanner } from "./LabModeBanner";
import { ctProviderSentence, ctRunCredits, formatDateTime, orgEstimateLines, orgEstimateStale, pluralize, readTextFile, splitLines } from "./logic";
import {
  ChoiceCards,
  CodeSnippet,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorBlock,
  Field,
  JobStatusBadge,
  LoadingBlock,
  NodeSelect,
  SecretField,
  SectionCard,
  StatusBadge,
  TestStatusBadge,
  Truncate,
  useMenuReveal,
  usePolledJob,
  type Tone,
} from "./shared";
import { refreshCreditBalance } from "@/utils/creditBalance";
import { InfoTip } from "@/components/ui/info-tip";
import type { InfoTipId } from "@/content/infotips";

// ---------------------------------------------------------------------------- constants
type Provider = "aws" | "azure" | "gcp" | "oci";
/** The providers connected with credentials ZeroShield holds (no role to assume): Save and validate connects them. */
type KeyedProvider = Exclude<Provider, "aws">;
type AwsScope = "account" | "organization";
type CaProvider = "adcs" | "aws_private_ca" | "vault" | "venafi" | "keyfactor" | "digicert" | "ejbca" | "sectigo" | "other";
type IdpProvider = "entra_id" | "okta" | "keycloak" | "adfs";
type MetadataProvider = "saml_metadata" | "oidc_discovery";

const PROVIDERS: { value: Provider; label: string; description: string }[] = [
  { value: "aws", label: "AWS", description: "About five minutes; no keys are exchanged." },
  {
    value: "azure",
    label: "Azure",
    description:
      "Key Vault keys, certificates and secrets (metadata), plus the TLS and encryption settings of storage accounts, App Service, Application Gateway, Front Door and Azure SQL, through a read-only app registration.",
  },
  {
    value: "gcp",
    label: "Google Cloud",
    description:
      "Cloud KMS keys and versions, CA Service, Secret Manager and Certificate Manager (metadata), plus load-balancer TLS policies and certificates and bucket encryption, through a read-only service account.",
  },
  {
    value: "oci",
    label: "Oracle Cloud",
    description:
      "Vault keys, secrets and certificate authorities (metadata), plus load-balancer TLS and bucket encryption, through a read-only user that signs requests with an API key.",
  },
];
const PROVIDER_LABEL: Record<Provider, string> = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" };
const PROVIDER_OF_KIND: Record<string, Provider> = { aws_account: "aws", azure_subscription: "azure", gcp_project: "gcp", oci_tenancy: "oci" };

interface CaRow {
  key: string;
  providers: CaProvider[];
  label: string;
  detail?: string;
}
const CA_ROWS: CaRow[] = [
  { key: "adcs", providers: ["adcs"], label: "Microsoft AD CS", detail: "through a scan node" },
  { key: "vault", providers: ["vault"], label: "HashiCorp Vault PKI and transit", detail: "through a scan node" },
  { key: "ejbca", providers: ["ejbca"], label: "EJBCA", detail: "through a scan node" },
  { key: "aws_private_ca", providers: ["aws_private_ca"], label: "AWS Private CA", detail: "through a connected AWS account" },
  { key: "venafi", providers: ["venafi"], label: "Venafi / CyberArk Certificate Manager", detail: "through a scan node" },
  { key: "keyfactor", providers: ["keyfactor"], label: "Keyfactor", detail: "through a scan node" },
  { key: "digicert", providers: ["digicert"], label: "DigiCert CertCentral", detail: "through a scan node" },
  { key: "sectigo", providers: ["sectigo"], label: "Sectigo Certificate Manager", detail: "through a scan node" },
  { key: "other", providers: ["other"], label: "Other CA or CLM" },
];
// kinds.CA_NODE_PROVIDERS: read by a scan node. "other" has no collector. AWS Private CA is read through the AWS account.
const NODE_CA_PROVIDERS: ReadonlySet<CaProvider> = new Set<CaProvider>(["adcs", "vault", "ejbca", "venafi", "keyfactor", "digicert", "sectigo"]);
const HOST_RE = /^[A-Za-z0-9._:-]{1,253}$/;
const CA_DEFAULT_NAME: Record<CaProvider, string> = {
  adcs: "AD CS",
  aws_private_ca: "AWS Private CA",
  vault: "Vault PKI",
  venafi: "Venafi",
  keyfactor: "Keyfactor",
  digicert: "DigiCert",
  ejbca: "EJBCA",
  sectigo: "Sectigo",
  other: "Other CA",
};
const CA_OTHER_LABEL: Record<string, string> = { ejbca: "EJBCA", sectigo: "Sectigo", other: "Other CA or CLM" };

interface IdpRow {
  provider: IdpProvider;
  label: string;
  detail?: string;
  defaultName: string;
}
const IDP_ROWS: IdpRow[] = [
  { provider: "entra_id", label: "Microsoft Entra ID", detail: "public metadata; no permission needed", defaultName: "Entra ID" },
  { provider: "okta", label: "Okta", detail: "public metadata; no permission needed", defaultName: "Okta" },
  { provider: "keycloak", label: "Keycloak", detail: "public metadata; no permission needed", defaultName: "Keycloak" },
  { provider: "adfs", label: "ADFS", detail: "public metadata; no permission needed", defaultName: "ADFS" },
];
const IDP_ROW_PROVIDERS: ReadonlySet<string> = new Set(IDP_ROWS.map((r) => r.provider));
const METADATA_LABEL: Record<MetadataProvider, string> = { saml_metadata: "SAML metadata", oidc_discovery: "OIDC discovery" };
/** ADFS publishes both documents under its server address (backend idp_collect.discovery_urls). */
const ADFS_OIDC_PATH = "/adfs/.well-known/openid-configuration";
const ADFS_METADATA_PATH = "/FederationMetadata/2007-06/FederationMetadata.xml";

const CHECK_BADGE: Record<CbomAwsCheck["status"], [Tone, string]> = {
  pass: ["green", "Pass"],
  fail: ["red", "Fail"],
  skipped: ["zinc", "Skipped"],
  error: ["amber", "Error"],
  warning: ["amber", "Warning"], // a grant the reader script adds; the run reports the service as a coverage gap
};

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const NAME_ERROR = "Use 1-64 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit.";
const ROLE_ARN_RE = /^arn:aws(-cn|-us-gov)?:iam::(\d{12}):role\/[A-Za-z0-9+=,.@_/-]{1,512}$/;
const REGION_RE = /^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$/; // same as the server's AWS_REGION_RE
const GUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const GCP_PROJECT_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const GCP_SA_RE = /^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/;
const LOGIN_RE = /^[A-Za-z0-9._@$\\:+-]{1,64}$/;
const CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;
const CUSTOMER_URI_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_DOMAINS = 200;
const CLOUDFORMATION_CONSOLE = "https://console.aws.amazon.com/cloudformation/home";
// "other" only: kinds._ca_secrets asks for no key, and the scan node has no collector for it.
const CLM_NOT_COLLECTED = "Not collected: ZeroShield has no connector for this product yet. Nothing is read from it, no key is needed and it is never charged; only its name and API address are saved. Certificates it issued are found where other sources see them: network TLS scans, Certificate Transparency and cloud accounts.";
// Same sentences as the backend's planning.CLOUD_NOT_CONNECTED (the run estimate's skip reason).
const CLOUD_NOT_CONNECTED: Record<KeyedProvider, string> = {
  azure: "Not available until the Azure tenant is connected: Save and validate must pass first",
  gcp: "Not available until the Google Cloud project is connected: Save and validate must pass first",
  oci: "Not available until the Oracle Cloud tenancy is connected: Save and validate must pass first",
};
/** The sentence for an account whose Save and validate has not passed (an unknown kind reads as Azure, as before). */
function notConnected(kind: string): string {
  const provider = PROVIDER_OF_KIND[kind];
  return CLOUD_NOT_CONNECTED[provider && provider !== "aws" ? provider : "azure"];
}
// The exact read-only grants the reader scripts make (templates.AZURE_READER / GCP_READER); nothing else is needed.
const AZURE_READ_ACTIONS = [
  "Microsoft.Resources/subscriptions/read",
  "Microsoft.KeyVault/vaults/read",
  "Microsoft.Storage/storageAccounts/read",
  "Microsoft.Web/sites/read",
  "Microsoft.Web/sites/config/read",
  "Microsoft.Web/certificates/read",
  "Microsoft.Network/applicationGateways/read",
  "Microsoft.Cdn/profiles/read",
  "Microsoft.Cdn/profiles/customdomains/read",
  "Microsoft.Sql/servers/read",
];
const AZURE_DATA_ACCESS = [
  "Key Vault Reader (vaults with Azure RBAC): keys and certificates read, secrets readMetadata",
  "Access policy (other vaults): keys get/list, certificates get/list, secrets list",
];
const GCP_READ_ROLES = ["roles/cloudkms.viewer", "roles/privateca.auditor", "roles/secretmanager.viewer", "roles/certificatemanager.viewer"];
const GCP_READ_PERMISSIONS = [
  "compute.sslPolicies.list",
  "compute.regionSslPolicies.list",
  "compute.sslCertificates.list",
  "compute.regionSslCertificates.list",
  "compute.targetHttpsProxies.list",
  "compute.regionTargetHttpsProxies.list",
  "compute.targetSslProxies.list",
  "compute.forwardingRules.list",
  "compute.globalForwardingRules.list",
  "storage.buckets.list",
];
// idp_collect reads public OIDC / SAML metadata and sends no credential (backend/tests/test_cbom_cb08_promises.py)
const IDP_HOW = "ZeroShield reads the signing keys from your identity provider's public metadata only; a secret is not used yet.";
// Cloud, CLM and IdP secrets never go to a scan node, so the node wording of the default hint would be wrong here.
const STORED_HINT = "Encrypted at rest by ZeroShield. Never shown again.";

// ---------------------------------------------------------------------------- helpers
function httpStatus(error: unknown): number | undefined {
  return (error as { response?: { status?: number } } | null)?.response?.status;
}

function cfgString(source: CbomSource | null | undefined, key: string): string {
  const value = source?.config?.[key];
  return typeof value === "string" ? value : "";
}

function cfgList(source: CbomSource | null | undefined, key: string): string[] {
  const value = source?.config?.[key];
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

function cfgNumber(source: CbomSource | null | undefined, key: string): number | null {
  const value = source?.config?.[key];
  return typeof value === "number" ? value : null;
}

function nameError(name: string): string | null {
  return NAME_RE.test(name.trim()) ? null : NAME_ERROR;
}

function awsAccountId(roleArn: string): string | null {
  return ROLE_ARN_RE.exec(roleArn.trim())?.[2] ?? null;
}

function httpsUrlError(value: string, label: string, maxLength = 512): string | null {
  const text = value.trim();
  if (!text) return `Enter the ${label}`;
  if (text.length > maxLength) return `The ${label} is longer than ${maxLength} characters`;
  if (/[\s'"`<>\\]/.test(text)) return `The ${label} contains characters that are not allowed`;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return `Enter the full ${label}, starting with https://`;
  }
  if (url.protocol !== "https:" || !url.hostname) return `The ${label} must start with https://`;
  if (url.username || url.password) return `The ${label} must not contain a user name or password`;
  return null;
}

/** A unique source name (the server enforces unique names per kind) that matches the name rule. */
function uniqueName(base: string, taken: string[]): string {
  const clean = base.replace(/[^A-Za-z0-9 ._-]/g, "-").replace(/^[^A-Za-z0-9]+/, "").slice(0, 60) || "source";
  const lower = new Set(taken.map((t) => t.toLowerCase()));
  if (!lower.has(clean.toLowerCase())) return clean;
  for (let i = 2; i < 100; i++) {
    const candidate = `${clean.slice(0, 60)}-${i}`;
    if (!lower.has(candidate.toLowerCase())) return candidate;
  }
  return `${clean.slice(0, 50)}-${Date.now().toString(36)}`;
}

function saveTextFile(text: string, filename: string, type: string) {
  saveBlob(new Blob([text], { type }), filename);
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

interface AwsConfig {
  scope: AwsScope;
  role_arn: string;
  regions: string[];
  decrypt_lambda_cmk: boolean;
  read_glue: boolean;
}

function cfgFlag(source: CbomSource | null | undefined, key: string): boolean {
  return source?.config?.[key] === true;
}

function sameAwsConfig(source: CbomSource, config: AwsConfig): boolean {
  const saved = {
    scope: cfgString(source, "scope") || "account",
    role_arn: cfgString(source, "role_arn"),
    regions: cfgList(source, "regions"),
    decrypt_lambda_cmk: cfgFlag(source, "decrypt_lambda_cmk"),
    read_glue: cfgFlag(source, "read_glue"),
  };
  return JSON.stringify(saved) === JSON.stringify({ ...config });
}

interface ValidationView {
  sourceId: number;
  name: string;
  status: string;
  checks: CbomAwsCheck[];
  memberAccounts: number | null;
  estimate: CbomOrgEstimate | null;
  at: string | null;
}

function isAwsResult(test: CbomSourceSaveResponse["test"] | CbomTestResponse | null | undefined): test is CbomTestResponse {
  return !!test && "checks" in test && Array.isArray(test.checks);
}

function viewFromTest(source: CbomSource, test: CbomTestResponse): ValidationView {
  return {
    sourceId: source.id,
    name: source.name,
    status: test.status,
    checks: test.checks ?? [],
    memberAccounts: typeof test.member_accounts === "number" ? test.member_accounts : null,
    estimate: test.estimate ?? null,
    at: test.validated_at ?? null,
  };
}

function viewFromSource(source: CbomSource | null | undefined): ValidationView | null {
  const checks = source?.last_test_result?.checks;
  if (!source || !Array.isArray(checks) || checks.length === 0) return null;
  const members = source.last_test_result.member_accounts;
  return {
    sourceId: source.id,
    name: source.name,
    status: source.last_test_status,
    checks,
    memberAccounts: typeof members === "number" ? members : null,
    estimate: source.last_test_result.estimate ?? null,
    at: source.last_test_at,
  };
}

function toastValidation(test: CbomTestResponse, provider: Provider = "aws") {
  const label = PROVIDER_LABEL[provider];
  if (test.status === "passed") toast.success(`All ${label} checks passed`);
  else if (test.status === "failed") toast.error(`Some ${label} checks did not pass; see Validation`);
  else toast.warning(`ZeroShield could not run every ${label} check; see Validation`);
}

function useInvalidate(teamId: number) {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: cbomSourcesKeys.all(teamId) });
}

// ---------------------------------------------------------------------------- tab
/** The backend's sentence (templates.AWS_NOT_CONFIGURED): the template could only trust a placeholder account. */
export { AWS_NOT_CONFIGURED };

/** AWS_NOT_CONFIGURED with the support address as a link (#223: a SaaS customer has no administrator to ask). */
function AwsNotEnabled() {
  const [before, after] = AWS_NOT_CONFIGURED.split(AWS_SUPPORT_EMAIL);
  return (
    <>
      {before}
      <a href={`mailto:${AWS_SUPPORT_EMAIL}`} className="font-medium underline underline-offset-2">
        {AWS_SUPPORT_EMAIL}
      </a>
      {after}
    </>
  );
}

export default function CloudIdentityTab({ teamId, onNavigate }: { teamId: number; onNavigate: (tab: string) => void }) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const enabled = Number.isFinite(teamId);
  const [form, setForm] = useState<{ provider: Provider; source: CbomSource | null; nonce: number }>({ provider: "aws", source: null, nonce: 0 });
  const [validation, setValidation] = useState<ValidationView | null>(null);
  const [deleting, setDeleting] = useState<CbomSource | null>(null);
  const [metadataFor, setMetadataFor] = useState<CbomSource | null>(null);
  const rowMenu = useMenuReveal();
  const [caDialog, setCaDialog] = useState<{ row: CaRow; source: CbomSource | null; nonce: number } | null>(null);
  const [idpDialog, setIdpDialog] = useState<{ row: IdpRow; source: CbomSource | null; nonce: number } | null>(null);

  const settingsQuery = useQuery({
    queryKey: cbomSourcesKeys.settings(teamId),
    queryFn: () => getCbomSourcesSettings(teamId),
    enabled,
    retry: 1,
  });
  const cloudQuery = useQuery({
    queryKey: cbomSourcesKeys.sources(teamId, "cloud"),
    queryFn: () => listCbomSources(teamId, "cloud"),
    enabled,
    retry: 1,
    refetchInterval: 30000,
  });
  const identityQuery = useQuery({
    queryKey: cbomSourcesKeys.sources(teamId, "identity"),
    queryFn: () => listCbomSources(teamId, "identity"),
    enabled,
    retry: 1,
    // Faster while an AD CS connection test waits for its scan node.
    refetchInterval: (query) => (query.state.data?.sources.some((s) => s.last_test_status === "pending") ? 6000 : 30000),
  });
  const nodesQuery = useQuery({
    queryKey: cbomSourcesKeys.nodes(teamId),
    queryFn: () => listCbomScanNodes(teamId),
    enabled,
    retry: 1,
    refetchInterval: 30000,
  });
  // The planner's own sentence for an AWS Private CA connector: its AWS account source reads it (aws_collect
  // "acm-pca"), is skipped in this run, or was removed (planning._aws_private_ca). One source of truth with Review & Run.
  const overviewQuery = useQuery({
    queryKey: cbomSourcesKeys.overview(teamId),
    queryFn: () => getCbomSourcesOverview(teamId),
    enabled,
    retry: 1,
    refetchInterval: 30000,
  });
  const planReason = (sourceId: number) => overviewQuery.data?.plan.items?.find((i) => i.source_id === sourceId)?.reason ?? null;

  const resetForm = (provider?: Provider) =>
    setForm((f) => ({ provider: provider ?? f.provider, source: null, nonce: f.nonce + 1 }));

  const awsMutation = useMutation({
    mutationFn: async (v: { source: CbomSource | null; name: string; config: AwsConfig }): Promise<{ source: CbomSource; test: CbomSourceSaveResponse["test"]; toasted: boolean }> => {
      if (v.source && v.name === v.source.name && sameAwsConfig(v.source, v.config)) {
        // Nothing changed: validate the saved account (testCbomSource toasts the outcome itself).
        return { source: v.source, test: await testCbomSource(teamId, v.source.id), toasted: true };
      }
      const data = v.source
        ? await updateCbomSource(teamId, v.source.id, { name: v.name, config: v.config, expected_version: v.source.row_version, test_after_save: true })
        : await createCbomSource(teamId, { kind: "aws_account", name: v.name, config: v.config, test_after_save: true });
      return { ...data, toasted: false };
    },
    onSuccess: (data) => {
      // Keep editing the saved account, so fixing the role and validating again updates it instead of adding a copy.
      setForm((f) => ({ provider: "aws", source: data.source, nonce: f.nonce }));
      if (isAwsResult(data.test)) {
        setValidation(viewFromTest(data.source, data.test));
        if (!data.toasted) toastValidation(data.test);
      }
    },
    onError: (err, v) => {
      if (v.source && (httpStatus(err) === 409 || httpStatus(err) === 404)) resetForm("aws");
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const testMutation = useMutation({
    mutationFn: (source: CbomSource) => testCbomSource(teamId, source.id),
    onSuccess: (data, source) => {
      if (isAwsResult(data)) setValidation(viewFromTest(source, data));
    },
    onSettled: invalidate,
  });

  const deleteMutation = useMutation({
    mutationFn: (source: CbomSource) => deleteCbomSource(teamId, source.id),
    onSuccess: (_data, source) => {
      setDeleting(null);
      if (form.source?.id === source.id) resetForm();
      if (validation?.sourceId === source.id) setValidation(null);
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // deleting a source refunds its pending collect jobs
    },
  });

  if (settingsQuery.isLoading || cloudQuery.isLoading || identityQuery.isLoading) return <LoadingBlock />;
  const settings = settingsQuery.data;
  if (!settings || (cloudQuery.isError && !cloudQuery.data) || (identityQuery.isError && !identityQuery.data)) {
    return (
      <ErrorBlock
        error={settingsQuery.error ?? cloudQuery.error ?? identityQuery.error}
        onRetry={() => {
          settingsQuery.refetch();
          cloudQuery.refetch();
          identityQuery.refetch();
        }}
      />
    );
  }

  const cloudSources = cloudQuery.data?.sources ?? [];
  const identitySources = identityQuery.data?.sources ?? [];
  const nodes = nodesQuery.data?.nodes ?? [];
  const awsSources = cloudSources.filter((s) => s.kind === "aws_account");
  const caSources = identitySources.filter((s) => s.kind === "ca_connector");
  const idpSources = identitySources.filter((s) => s.kind === "idp");
  const isEntraMetadata = (s: CbomSource) =>
    s.config?.provider === "oidc_discovery" &&
    typeof s.config?.metadata_url === "string" &&
    s.config.metadata_url.toLowerCase().includes("login.microsoftonline.com");
  // every IdP source is listed somewhere: on its provider's row (including Entra OIDC discovery URLs), or with metadata URLs
  const metadataSources = idpSources.filter(
    (s) => !IDP_ROW_PROVIDERS.has(String(s.config?.provider ?? "")) && !isEntraMetadata(s)
  );
  const identityNames = idpSources.map((s) => s.name);

  // The result this browser just received stays shown while the server still holds it (or while the account, just
  // created, is not in the list yet); once a newer list shows that account's test differently (re-tested, or reset
  // by a connection change so runs skip it) the server's state wins.
  const liveValidation = keepLiveValidation(validation, cloudSources, cloudQuery.data?.server_time, form.source?.id) ? validation : null;
  const editingCloud = form.source ? cloudSources.find((s) => s.id === form.source?.id) : undefined;
  const latestValidated = cloudSources
    .filter((s) => PROVIDER_OF_KIND[s.kind] === form.provider && viewFromSource(s))
    .sort((a, b) => (b.last_test_at ?? "").localeCompare(a.last_test_at ?? ""))[0];
  const shownValidation = liveValidation ?? viewFromSource(editingCloud) ?? viewFromSource(latestValidated);
  const validating =
    awsMutation.isPending || (testMutation.isPending && PROVIDER_OF_KIND[testMutation.variables?.kind ?? ""] === form.provider);
  // Oracle Cloud saves twice (the key pair first, then Save and validate), so the form keeps editing the saved tenancy
  // like AWS does: fixing the user or policy and validating again updates it instead of adding a copy.
  const onOciSaved = (data: CbomSourceSaveResponse) => {
    setForm((f) => ({ provider: "oci", source: data.source, nonce: f.nonce }));
    if (isAwsResult(data.test)) {
      setValidation(viewFromTest(data.source, data.test));
      toastValidation(data.test, "oci");
    }
  };
  const onCloudSaved = (data: CbomSourceSaveResponse) => {
    if (isAwsResult(data.test)) {
      setValidation(viewFromTest(data.source, data.test));
      toastValidation(data.test, PROVIDER_OF_KIND[data.source.kind] ?? "aws");
    }
    resetForm();
  };

  // From the accounts table's row menu: the form is revealed when the menu has closed (reveal.ts), not here.
  const startEdit = (source: CbomSource) => {
    setValidation(null);
    setForm((f) => ({ provider: PROVIDER_OF_KIND[source.kind] ?? "aws", source, nonce: f.nonce + 1 }));
    rowMenu.request("cbom-cloud-connect");
  };

  // Oracle Cloud keeps its form (and the chosen way to connect) mounted when its first save hands it the new source.
  const formKey = form.provider === "oci" ? `oci-${form.nonce}` : `${form.provider}-${form.source?.id ?? "new"}-${form.nonce}`;
  // AWS on a deployment without AWS collection: no form, so the side panel must not ask for one (lab UI r1)
  const awsUnavailable = settings.aws_collection_configured === false;
  const awsOff = form.provider === "aws" && awsUnavailable;
  const provider = PROVIDERS.find((p) => p.value === form.provider) ?? PROVIDERS[0];
  // #223 (a): an AWS Private CA has the status of the AWS account that reads it, never a bare "Connected"
  const awsCaStatus = (s: CbomSource) =>
    awsPrivateCaStatus(awsSources.find((a) => a.id === cfgNumber(s, "aws_source_id")) ?? null, settings.aws_collection_configured,
      new Date(), s.pca_read ?? null);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        <SectionCard
          infoId="cbsrc.cloud.connect"
          id="cbom-cloud-connect"
          className="xl:col-span-2"
          title="Connect a cloud account"
          description={awsOff ? "AWS collection isn't enabled on this deployment" : provider.description}
          actions={
            <div role="group" aria-label="Cloud provider" className="inline-flex flex-wrap gap-1 rounded-lg bg-zinc-100 dark:bg-zinc-800/60 p-1">
              {PROVIDERS.map((p) => {
                const on = form.provider === p.value;
                return (
                  <button
                    key={p.value}
                    type="button"
                    aria-pressed={on}
                    data-testid={`cloud-provider-${p.value}`}
                    onClick={() => !on && resetForm(p.value)}
                    className={cn(
                      "h-7 rounded-md px-3 text-sm font-medium cursor-pointer transition-colors",
                      on ? "bg-blue-600 text-white shadow-sm" : "text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white",
                    )}
                  >
                    {p.label}
                  </button>
                );
              })}
            </div>
          }
        >
          {awsOff && (
            <p role="alert" data-testid="aws-not-configured"
              className="rounded-lg border border-amber-300 dark:border-amber-700 bg-amber-50/60 dark:bg-amber-950/20 p-3 text-sm text-amber-900 dark:text-amber-200">
              <AwsNotEnabled />
            </p>
          )}
          {form.provider === "aws" && !awsOff && settings.aws_lab_same_account === true && (
            <LabModeBanner
              testId="aws-lab-mode"
              className="mb-4"
              detail="This test deployment accepts AWS roles in its own AWS account. Every other check (external ID, data-plane deny) still applies. Production deployments refuse this."
            />
          )}
          {form.provider === "aws" && settings.aws_collection_configured !== false && (
            <AwsForm
              key={formKey}
              teamId={teamId}
              externalId={settings.aws_external_id}
              source={form.source}
              pending={awsMutation.isPending}
              onSubmit={(v) => awsMutation.mutate({ source: form.source, ...v })}
              onCancel={() => resetForm()}
            />
          )}
          {form.provider === "azure" && (
            <AzureForm key={formKey} teamId={teamId} source={form.source} onSaved={onCloudSaved} onCancel={() => resetForm()} />
          )}
          {form.provider === "gcp" && (
            <GcpForm key={formKey} teamId={teamId} source={form.source} onSaved={onCloudSaved} onCancel={() => resetForm()} />
          )}
          {form.provider === "oci" && (
            <OciForm key={formKey} teamId={teamId} source={form.source} onSaved={onOciSaved} onCancel={() => resetForm()} />
          )}
        </SectionCard>

        <SectionCard
          infoId="cbsrc.cloud.validation"
          title="Validation"
          description={
            shownValidation
              ? `${shownValidation.name}${shownValidation.at ? ` · last run ${formatDateTime(shownValidation.at)}` : ""}`
              : awsOff
                ? "AWS collection isn't enabled on this deployment"
                : form.provider === "aws"
                  ? "Results appear after Validate connection"
                  : "Results appear after Save and validate"
          }
        >
          <ValidationPanel view={shownValidation} pending={validating} provider={form.provider} awsNotConfigured={awsOff} />
        </SectionCard>
      </div>

      <SectionCard
        infoId="cbsrc.cloud.list"
        title="Connected cloud accounts"
        description={`${pluralize(cloudSources.length, "account")} · Accounts that pass validation are scanned read-only from ZeroShield's cloud (4 credits per account per run).`}
      >
        {cloudSources.length === 0 && awsUnavailable ? (
          <div data-testid="cloud-accounts-aws-off">
            <EmptyState title="No cloud accounts yet" body={<AwsNotEnabled />} />
          </div>
        ) : cloudSources.length === 0 ? (
          <EmptyState
            title="No cloud accounts yet"
            body="Connect an AWS account: ZeroShield assumes a read-only role in it with your external ID, so no keys are exchanged."
            action={
              <Button
                className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                onClick={() => {
                  resetForm("aws");
                  document.getElementById("cbom-cloud-connect")?.scrollIntoView({ behavior: "smooth", block: "start" });
                }}
              >
                <Plus className="h-4 w-4 mr-2" />
                Connect an AWS account
              </Button>
            }
          />
        ) : (
          <ScrollArea className="w-full border rounded-lg">
            <div className="min-w-max">
              <Table data-testid="cloud-accounts-table">
                <TableHeader>
                  <TableRow>
                    <TableHead>Account <InfoTip id="cbsrc.cloud.col.account" /></TableHead>
                    <TableHead>Name</TableHead>
                    <TableHead>Scope <InfoTip id="cbsrc.cloud.col.scope" /></TableHead>
                    <TableHead className="text-right">Regions <InfoTip id="cbsrc.cloud.col.regions" /></TableHead>
                    <TableHead>Last validated <InfoTip id="cbsrc.cloud.col.validated" /></TableHead>
                    <TableHead>Status <InfoTip id="cbsrc.cloud.col.status" /></TableHead>
                    <TableHead className="w-12">
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {cloudSources.map((s) => {
                    const busy = (testMutation.isPending && testMutation.variables?.id === s.id) || (awsMutation.isPending && form.source?.id === s.id);
                    return (
                      <TableRow key={s.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-800">
                        <TableCell className="max-w-[260px]">
                          <AccountCell source={s} />
                        </TableCell>
                        <TableCell className="font-medium text-zinc-900 dark:text-white max-w-[200px]">
                          <Truncate text={s.name} />
                        </TableCell>
                        <TableCell className="text-zinc-600 dark:text-zinc-400">{scopeLabel(s)}</TableCell>
                        <TableCell className="text-right text-zinc-600 dark:text-zinc-400">
                          {s.kind === "aws_account" ? cfgList(s, "regions").length : s.kind === "oci_tenancy" ? cfgList(s, "regions").length || "All" : "—"}
                        </TableCell>
                        <TableCell className="text-zinc-600 dark:text-zinc-400">{s.last_test_at ? formatDateTime(s.last_test_at) : "Never"}</TableCell>
                        <TableCell>
                          {busy ? <TestStatusBadge status="pending" /> : <TestStatusBadge status={s.last_test_status} title={s.last_test_summary} />}
                          {!busy && s.kind !== "aws_account" && s.last_test_status !== "passed" && s.last_test_status !== "failed" && (
                            <span className="mt-1 block max-w-[220px] text-xs text-zinc-500" data-testid={`cloud-account-not-connected-${s.id}`}>
                              {notConnected(s.kind)}
                            </span>
                          )}
                          {!busy && orgEstimateStale(s) && (
                            <span className="mt-1 block max-w-[220px] text-xs text-amber-700 dark:text-amber-300" data-testid={`aws-org-estimate-stale-${s.id}`}>
                              Re-validate to update the charge estimate: every member account is now read and charged
                            </span>
                          )}
                        </TableCell>
                        <TableCell>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon" className="cursor-pointer" aria-label={`Actions for ${s.name}`} data-testid={`cloud-account-actions-${s.id}`}>
                                <MoreVertical className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" onCloseAutoFocus={rowMenu.onCloseAutoFocus}>
                              <DropdownMenuItem className="cursor-pointer" disabled={busy} onSelect={() => testMutation.mutate(s)}>
                                <ShieldCheck className="h-4 w-4" />
                                Validate connection
                              </DropdownMenuItem>
                              <DropdownMenuItem className="cursor-pointer" onSelect={() => startEdit(s)}>
                                <Pencil className="h-4 w-4" />
                                Edit
                              </DropdownMenuItem>
                              <DropdownMenuItem className="cursor-pointer" onSelect={() => setMetadataFor(s)}
                                                data-testid={`cloud-account-metadata-${s.id}`}>
                                <Tags className="h-4 w-4" />
                                Ownership and data
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem variant="destructive" className="cursor-pointer" onSelect={() => setDeleting(s)}>
                                <Trash2 className="h-4 w-4" />
                                Delete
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
        )}
      </SectionCard>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start">
        <SectionCard infoId="cbsrc.cloud.certificates" title="Certificates" description="Certificate authorities, CLM tools and the domains you own.">
          <div className="space-y-6">
            {settings.ct_discovery_enabled ? (
              <CtDiscovery teamId={teamId} settings={settings} source={identitySources.find((s) => s.kind === "ct_logs") ?? null}
                onDelete={(s) => setDeleting(s)} />
            ) : (
              <CertDomains teamId={teamId} settings={settings} />
            )}
            <div className="space-y-2">
              <p className="text-sm font-medium text-zinc-900 dark:text-white">Certificate authorities and CLM <InfoTip id="cbsrc.cloud.cas" /></p>
              {CA_ROWS.map((row) => {
                const rowSources = caSources.filter((s) => row.providers.includes(s.config?.provider as CaProvider));
                const onNode = NODE_CA_PROVIDERS.has(row.providers[0]);
                return (
                  <ConnectorRow
                    key={row.key}
                    testId={`cloud-ca-${row.key}`}
                    label={row.label}
                    detail={row.detail}
                    sources={rowSources}
                    unavailable={row.key === "aws_private_ca" && awsUnavailable ? AWS_NOT_CONFIGURED : undefined}
                    canTest={onNode}
                    testing={testMutation.isPending ? testMutation.variables?.id ?? null : null}
                    onConnect={() => setCaDialog({ row, source: null, nonce: Date.now() })}
                    onEdit={(s) => setCaDialog({ row, source: s, nonce: Date.now() })}
                    onMetadata={setMetadataFor}
                    onTest={(s) => testMutation.mutate(s)}
                    onDelete={(s) => setDeleting(s)}
                    headerStatus={
                      onNode ? (
                        <CaStatusBadge status={worstCardStatus(rowSources.map((s) => caCardStatus(s)))} />
                      ) : row.key === "aws_private_ca" ? (
                        <CaStatusBadge status={worstAwsPrivateCaStatus(rowSources.map(awsCaStatus))} />
                      ) : (
                        <StatusBadge tone="zinc">Not collected</StatusBadge>
                      )
                    }
                    renderDetail={(s) =>
                      onNode ? (
                        <NodeTestLine teamId={teamId} source={s} showStatus={rowSources.length > 1} />
                      ) : row.key === "aws_private_ca" ? (
                        <span className="text-xs text-zinc-500">
                          through {awsSources.find((a) => a.id === cfgNumber(s, "aws_source_id"))?.name ?? "an AWS account that was removed"}
                          {planReason(s.id) ? ` · ${planReason(s.id)}` : ""}
                          {awsCaStatus(s).detail && (
                            <span className="block break-words" data-testid="cloud-ca-aws-status-detail">
                              {rowSources.length > 1 ? `${awsCaStatus(s).label} · ` : ""}
                              {awsCaStatus(s).detail}
                            </span>
                          )}
                        </span>
                      ) : (
                        <span className="text-xs text-zinc-500">
                          {row.key === "other" ? `${CA_OTHER_LABEL[cfgString(s, "provider")] ?? "Other"} · ` : ""}
                          {CLM_NOT_COLLECTED}
                        </span>
                      )
                    }
                  />
                );
              })}
            </div>
          </div>
        </SectionCard>

        <SectionCard infoId="cbsrc.cloud.idps" title="Identity providers" description="Signing keys and certificates, read from each provider's public OIDC and SAML metadata by ZeroShield's cloud. Free.">
          <div className="space-y-6">
            <div className="space-y-2">
              {IDP_ROWS.map((row) => (
                <ConnectorRow
                  key={row.provider}
                  testId={`cloud-idp-${row.provider}`}
                  label={row.label}
                  detail={row.detail}
                  sources={idpSources.filter(
                    (s) =>
                      s.config?.provider === row.provider ||
                      (row.provider === "entra_id" && isEntraMetadata(s))
                  )}
                  canTest
                  testing={testMutation.isPending ? testMutation.variables?.id ?? null : null}
                  onConnect={() => setIdpDialog({ row, source: null, nonce: Date.now() })}
                  onEdit={(s) => setIdpDialog({ row, source: s, nonce: Date.now() })}
                  onMetadata={setMetadataFor}
                  onTest={(s) => testMutation.mutate(s)}
                  onDelete={(s) => setDeleting(s)}
                  renderDetail={(s) => <IdpTestLine source={s} />}
                />
              ))}
            </div>
            <MetadataUrls
              teamId={teamId}
              sources={metadataSources}
              takenNames={identityNames}
              onDelete={(s) => setDeleting(s)}
              onTest={(s) => testMutation.mutate(s)}
              testing={testMutation.isPending ? testMutation.variables?.id ?? null : null}
            />
          </div>
        </SectionCard>
      </div>

      {caDialog && (
        <CaDialog
          key={`${caDialog.row.key}-${caDialog.source?.id ?? "new"}-${caDialog.nonce}`}
          teamId={teamId}
          row={caDialog.row}
          source={caDialog.source}
          nodes={nodes}
          awsSources={awsSources}
          takenNames={caSources.map((s) => s.name)}
          onClose={() => setCaDialog(null)}
          onNavigate={onNavigate}
        />
      )}
      {idpDialog && (
        <IdpDialog
          key={`${idpDialog.row.provider}-${idpDialog.source?.id ?? "new"}-${idpDialog.nonce}`}
          teamId={teamId}
          row={idpDialog.row}
          source={idpDialog.source}
          takenNames={identityNames}
          onClose={() => setIdpDialog(null)}
        />
      )}

      {metadataFor && (
        <SourceMetadataDialog
          key={`${metadataFor.id}-${metadataFor.row_version}`}
          teamId={teamId}
          source={metadataFor}
          onClose={() => setMetadataFor(null)}
        />
      )}

      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(v) => !v && setDeleting(null)}
        title={deleting?.group === "cloud" ? "Delete cloud account?" : "Delete connector?"}
        description={
          deleting
            ? deleting.kind === "aws_account"
              ? `${deleting.name} is removed from ZeroShield. The read-only role stays in your AWS account until you delete its stack.`
              : deleting.kind === "oci_tenancy"
                ? `${deleting.name} and its API key are removed from ZeroShield. The read-only user, group and policy stay in your tenancy until you destroy the stack or delete them.`
                : `${deleting.name} and any secret stored for it are removed from ZeroShield.`
            : ""
        }
        confirmLabel="Delete"
        destructive
        pending={deleteMutation.isPending}
        onConfirm={() => deleting && deleteMutation.mutate(deleting)}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------- small pieces
function StepTitle({ n, title }: { n: number; title: string }) {
  return (
    <div className="flex items-center gap-3 mb-3">
      <span className="flex h-6 w-6 items-center justify-center rounded-full bg-blue-600 text-xs font-semibold text-white">{n}</span>
      <h3 className="font-medium text-zinc-900 dark:text-white">{title}</h3>
    </div>
  );
}

function Chip({ children, onRemove, removeLabel, tone = "zinc" }: { children: ReactNode; onRemove?: () => void; removeLabel: string; tone?: "blue" | "zinc" }) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1 rounded-full border py-0.5 pl-2.5 pr-1 text-xs font-medium",
        tone === "blue" ? "border-blue-500/50 text-blue-600 dark:text-blue-400" : "border-zinc-400/50 text-zinc-700 dark:text-zinc-300",
      )}
    >
      <span className="truncate">{children}</span>
      {onRemove && (
        <button type="button" aria-label={removeLabel} onClick={onRemove} className="rounded-full p-0.5 hover:bg-zinc-500/15 cursor-pointer">
          <X className="h-3 w-3" />
        </button>
      )}
    </span>
  );
}

function EditingBanner({ name, onCancel }: { name: string; onCancel: () => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-blue-500/40 bg-blue-500/5 px-3 py-2 text-sm">
      <span className="min-w-0 text-zinc-700 dark:text-zinc-300">
        Editing <span className="font-medium text-zinc-900 dark:text-white">{name}</span>
      </span>
      <Button variant="outline" size="sm" className="cursor-pointer" onClick={onCancel}>
        Cancel editing
      </Button>
    </div>
  );
}

function AccountCell({ source }: { source: CbomSource }) {
  if (source.kind === "aws_account") {
    return (
      <div>
        <span className="font-mono text-xs text-zinc-900 dark:text-white">{awsAccountId(cfgString(source, "role_arn")) ?? "—"}</span>
        <span className="block text-xs text-zinc-500">AWS</span>
      </div>
    );
  }
  if (source.kind === "azure_subscription") {
    return (
      <div className="min-w-0">
        <Truncate className="font-mono text-xs text-zinc-900 dark:text-white" text={cfgString(source, "tenant_id") || "—"} />
        <span className="block text-xs text-zinc-500">Azure tenant</span>
      </div>
    );
  }
  if (source.kind === "oci_tenancy") {
    return (
      <div className="min-w-0">
        <Truncate className="font-mono text-xs text-zinc-900 dark:text-white" text={cfgString(source, "tenancy_ocid") || "—"} />
        <span className="block text-xs text-zinc-500">Oracle Cloud tenancy</span>
      </div>
    );
  }
  const org = cfgString(source, "organization_id");
  const projects = cfgList(source, "project_ids");
  return (
    <div className="min-w-0">
      <Truncate
        className="font-mono text-xs text-zinc-900 dark:text-white"
        text={org ? `organizations/${org}` : projects.length ? `${projects[0]}${projects.length > 1 ? ` +${projects.length - 1}` : ""}` : "—"}
      />
      <span className="block text-xs text-zinc-500">Google Cloud</span>
    </div>
  );
}

function scopeLabel(source: CbomSource): string {
  if (source.kind === "aws_account") return cfgString(source, "scope") === "organization" ? "Organization" : "One account";
  if (source.kind === "azure_subscription") {
    const subs = cfgList(source, "subscription_ids").length;
    return subs ? pluralize(subs, "subscription") : "Tenant";
  }
  if (source.kind === "oci_tenancy") {
    const compartments = cfgList(source, "compartment_ocids").length;
    return compartments ? pluralize(compartments, "compartment") : "Tenancy";
  }
  if (cfgString(source, "organization_id")) return "Organization";
  return pluralize(cfgList(source, "project_ids").length, "project");
}

// ---------------------------------------------------------------------------- validation panel
function ValidationPanel({ view, pending, provider, awsNotConfigured = false }: {
  view: ValidationView | null;
  pending: boolean;
  provider: Provider;
  /** AWS on a deployment without AWS collection: the form is replaced by AWS_NOT_CONFIGURED, nothing to validate */
  awsNotConfigured?: boolean;
}) {
  const isAws = provider === "aws";
  if (awsNotConfigured && !view && !pending) {
    return (
      <div data-testid="cloud-validation" aria-live="polite" className="space-y-3">
        <p className="text-sm text-zinc-600 dark:text-zinc-400" data-testid="cloud-validation-aws-off">
          Nothing to validate. <AwsNotEnabled />
        </p>
      </div>
    );
  }
  return (
    <div data-testid="cloud-validation" aria-live="polite" className="space-y-3">
      {pending && (
        <p className="flex items-center gap-2 text-sm text-zinc-600 dark:text-zinc-400">
          <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
          {isAws
            ? "ZeroShield is assuming the role and running read-only checks. This takes up to 20 seconds."
            : `ZeroShield is signing in to ${PROVIDER_LABEL[provider]} and making one read-only list call.`}
        </p>
      )}
      {!pending && !view && (
        <p className="text-sm text-zinc-600 dark:text-zinc-400">
          {isAws
            ? "Fill in the role ARN and regions, then choose Validate connection. Each check AWS answers is listed here."
            : "Fill in the form, then choose Save and validate. ZeroShield signs in and lists what it would read; each check is listed here."}
        </p>
      )}
      {!isAws && (!view || view.checks.some((c) => c.status === "fail" || c.status === "error")) && (
        <p className="text-xs text-amber-700 dark:text-amber-300" data-testid="cloud-validation-not-connected">
          {CLOUD_NOT_CONNECTED[provider as KeyedProvider]}.
        </p>
      )}
      {view && (
        <ul className={cn("divide-y divide-zinc-200 dark:divide-zinc-800", pending && "opacity-50")}>
          {view.checks.map((check) => {
            const [tone, label] = CHECK_BADGE[check.status] ?? CHECK_BADGE.error;
            return (
              <li key={check.check} className="flex items-start gap-2 py-2.5">
                <span className="w-16 shrink-0">
                  <StatusBadge tone={tone}>{label}</StatusBadge>
                </span>
                <span className="min-w-0">
                  <span className="block text-sm text-zinc-900 dark:text-white">{check.check}</span>
                  {check.detail && <span className="block text-xs text-zinc-500 break-words">{check.detail}</span>}
                </span>
              </li>
            );
          })}
          {view.memberAccounts !== null && (
            <li className="flex items-center gap-2 py-2.5">
              <span className="w-16 shrink-0">
                <StatusBadge tone="blue">Found</StatusBadge>
              </span>
              <span className="text-sm text-zinc-900 dark:text-white">{pluralize(view.memberAccounts, "member account")}</span>
            </li>
          )}
          {orgEstimateLines(view.estimate) && (
            <li className="flex items-start gap-2 py-2.5" data-testid="aws-org-estimate">
              <span className="w-16 shrink-0">
                <StatusBadge tone={view.estimate?.changed_from ? "amber" : "blue"}>Charge</StatusBadge>
              </span>
              <span className="min-w-0">
                <span className="block text-sm text-zinc-900 dark:text-white">{orgEstimateLines(view.estimate)?.estimate}</span>
                {orgEstimateLines(view.estimate)?.change && (
                  <span className="block text-xs text-amber-700 dark:text-amber-300">
                    {orgEstimateLines(view.estimate)?.change}. Every member account is read and charged; scheduled runs use this estimate.
                  </span>
                )}
              </span>
            </li>
          )}
        </ul>
      )}
      <p className="text-xs text-zinc-500">
        {isAws
          ? "Every call the role makes lands in your CloudTrail."
          : provider === "azure"
            ? "Every call lands in your Azure Activity Log and the vaults' diagnostic logs."
            : provider === "oci"
              ? "Every call lands in your tenancy's Audit log, under the ZeroShield user."
              : "Every call lands in your Cloud Audit Logs (Data Access logs, where enabled)."}
      </p>
      {!isAws && view?.checks.some((c) => c.status === "warning") && (
        <p className="text-xs text-amber-700 dark:text-amber-300" data-testid="cloud-validation-rerun-script">
          Some services are not granted yet: re-run the reader script above to add them. Until then each run reads everything
          else and lists those services as coverage gaps.
        </p>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------- AWS
function AwsForm({
  teamId,
  externalId,
  source,
  pending,
  onSubmit,
  onCancel,
}: {
  teamId: number;
  externalId: string;
  source: CbomSource | null;
  pending: boolean;
  onSubmit: (v: { name: string; config: AwsConfig }) => void;
  onCancel: () => void;
}) {
  const queryClient = useQueryClient();
  // Mounted with a key per record, so the form starts from the source's values without a sync effect.
  const [scope, setScope] = useState<AwsScope>(cfgString(source, "scope") === "organization" ? "organization" : "account");
  const [roleArn, setRoleArn] = useState(cfgString(source, "role_arn"));
  const [regions, setRegions] = useState<string[]>(() => {
    const saved = cfgList(source, "regions");
    return saved.length ? saved : ["ap-south-1"];
  });
  const [regionInput, setRegionInput] = useState("");
  const [name, setName] = useState(source?.name ?? "");
  const [lambdaCmk, setLambdaCmk] = useState(cfgFlag(source, "decrypt_lambda_cmk"));
  const [glue, setGlue] = useState(cfgFlag(source, "read_glue"));
  const [errors, setErrors] = useState<{ name?: string | null; arn?: string | null; region?: string | null }>({});
  const [downloading, setDownloading] = useState(false);
  const [policyOpen, setPolicyOpen] = useState(false);
  const accountId = awsAccountId(roleArn);
  const optIns: CbomAwsOptIns = { lambdaCmk, glue };
  const templateKey = `aws-${scope}-lambda${lambdaCmk ? 1 : 0}-glue${glue ? 1 : 0}`;

  const addRegion = () => {
    const value = regionInput.trim().toLowerCase();
    if (!value) return;
    if (!REGION_RE.test(value)) {
      setErrors((e) => ({ ...e, region: `${value} is not an AWS region code such as ap-south-1` }));
      return;
    }
    if (!regions.includes(value)) {
      if (regions.length >= 32) {
        setErrors((e) => ({ ...e, region: "At most 32 regions" }));
        return;
      }
      setRegions([...regions, value]);
    }
    setRegionInput("");
    setErrors((e) => ({ ...e, region: null }));
  };

  const download = async () => {
    setDownloading(true);
    try {
      const text = await queryClient.fetchQuery({
        queryKey: cbomSourcesKeys.template(teamId, templateKey),
        queryFn: () => getCbomAwsReaderTemplate(teamId, scope, optIns),
        staleTime: 60_000,
      });
      saveTextFile(text, `zeroshield-cbom-reader-${scope}.yaml`, "application/yaml");
    } catch {
      toast.error("Could not download the template. Please try again.");
    } finally {
      setDownloading(false);
    }
  };

  const submit = () => {
    const arn = roleArn.trim();
    const finalName = name.trim() || (accountId ? `aws-${accountId}` : "");
    const next = {
      arn: ROLE_ARN_RE.test(arn) ? null : "Enter an IAM role ARN like arn:aws:iam::111122223333:role/ZeroShieldCBOMReader",
      region: regions.length ? null : "Add at least one region",
      name: nameError(finalName),
    };
    setErrors(next);
    if (next.arn || next.region || next.name) return;
    onSubmit({ name: finalName, config: { scope, role_arn: arn, regions, decrypt_lambda_cmk: lambdaCmk, read_glue: glue } });
  };

  return (
    <div className="space-y-6">
      {source && <EditingBanner name={source.name} onCancel={onCancel} />}
      <ol className="space-y-8">
        <li>
          <StepTitle n={1} title="Scope" />
          <div data-testid="cloud-aws-scope">
            <ChoiceCards
              infoId="cbsrc.aws.scope"
              name="aws-scope"
              label="Scope"
              value={scope}
              onChange={setScope}
              options={[
                { value: "account", title: "One account", description: "CloudFormation stack" },
                { value: "organization", title: "Whole AWS Organization", description: "StackSet to every member account" },
              ]}
            />
          </div>
        </li>

        <li>
          <StepTitle n={2} title="Your external ID" />
          <div className="flex flex-wrap items-center gap-2">
            <code
              data-testid="cloud-external-id"
              className="flex-1 min-w-[200px] break-all rounded-md border bg-zinc-50 dark:bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-900 dark:text-zinc-100"
            >
              {externalId}
            </code>
            <CopyButton text={externalId} />
          </div>
          <p className="text-xs text-zinc-500 mt-2">Unique to your team. Without it the role cannot be assumed, even by ZeroShield.</p>
        </li>

        <li>
          <StepTitle n={3} title="Create the read-only role" />
          <p className="text-sm text-zinc-600 dark:text-zinc-400 mb-3">
            {scope === "organization"
              ? "Download the template and deploy it from the management account as a StackSet with service-managed permissions."
              : "Download the template and create a stack from it in the account you want inventoried."}{" "}
            Then paste the RoleArn output in step 4.
          </p>
          <div className="mb-4 space-y-3 rounded-lg border border-zinc-200 dark:border-zinc-800 p-4" data-testid="cloud-aws-optins">
            <p className="text-sm font-medium text-zinc-900 dark:text-white">Optional reads (off by default) <InfoTip id="cbsrc.aws.optional_reads" /></p>
            <OptInSwitch
              id="aws-lambda-cmk"
              infoId="cbsrc.aws.lambda_cmk"
              checked={lambdaCmk}
              onChange={setLambdaCmk}
              title="Decrypt Lambda environment variables"
              body={
                <>
                  Lambda decrypts function environment variables with the caller&apos;s KMS permissions, even under the default{" "}
                  <span className="font-mono text-xs">aws/lambda</span> key, and this role denies{" "}
                  <span className="font-mono text-xs">kms:Decrypt</span>. Turning this on lets Lambda, and only Lambda, decrypt them so
                  ZeroShield can check them for keys and passwords (only their shape is kept); every other{" "}
                  <span className="font-mono text-xs">kms:Decrypt</span>{" "}stays denied. A customer-managed key&apos;s key policy must also
                  allow this role. Off: each function&apos;s environment is listed as not inspected.
                </>
              }
            />
            <OptInSwitch
              id="aws-glue"
              infoId="cbsrc.aws.glue"
              checked={glue}
              onChange={setGlue}
              title="Read Glue connections"
              body={
                <>
                  Reports whether each Glue connection enforces TLS and where its password is stored. ZeroShield always asks with
                  HidePassword and keeps only those settings, but the permission itself could return a password stored in plain text
                  when Data Catalog connection password encryption is off.
                </>
              }
            />
            <p className="text-xs text-zinc-500">
              The template&apos;s parameters follow these switches. Changing a switch later means updating the stack, then validating again.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
              disabled={downloading}
              onClick={download}
              data-testid="cloud-aws-download"
            >
              {downloading ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Download className="h-4 w-4 mr-2" />}
              Download template
            </Button>
            <Button variant="outline" className="cursor-pointer" asChild>
              <a href={CLOUDFORMATION_CONSOLE} target="_blank" rel="noopener noreferrer" data-testid="cloud-aws-console">
                <ExternalLink className="h-4 w-4 mr-2" />
                Open CloudFormation console
              </a>
            </Button>
          </div>
          <div className="mt-3 space-y-2 rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 text-sm">
            <p>
              <span className="font-medium text-zinc-900 dark:text-white">Allows: </span>
              <span className="text-zinc-600 dark:text-zinc-400">AWS managed SecurityAudit (describe and list only)</span>
            </p>
            <p className="break-words">
              <span className="font-medium text-zinc-900 dark:text-white">Explicitly denies: </span>
              <span className="font-mono text-xs text-zinc-600 dark:text-zinc-400">
                kms:Decrypt, kms:Sign, kms:GenerateDataKey*, secretsmanager:GetSecretValue, ssm:GetParameter*, s3:GetObject, acm:ExportCertificate,
                ec2:GetPasswordData
              </span>
              <span className="text-zinc-600 dark:text-zinc-400"> and the other data-plane actions</span>
              {lambdaCmk && <span className="text-zinc-600 dark:text-zinc-400"> (kms:Decrypt except through Lambda)</span>}
            </p>
            {glue && (
              <p>
                <span className="font-medium text-zinc-900 dark:text-white">Also allows: </span>
                <span className="font-mono text-xs text-zinc-600 dark:text-zinc-400">glue:GetConnection, glue:GetConnections</span>
              </p>
            )}
            <button
              type="button"
              className="text-sm font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
              onClick={() => setPolicyOpen(true)}
              data-testid="cloud-aws-policy"
            >
              View the full policy
            </button>
          </div>
        </li>

        <li>
          <StepTitle n={4} title="Connect the role" />
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Field
              infoId="cbsrc.aws.role_arn"
              className="md:col-span-2"
              label={scope === "organization" ? "Role ARN in the management account" : "Role ARN"}
              htmlFor="aws-role-arn"
              required
              error={errors.arn}
            >
              <Input
                id="aws-role-arn"
                data-testid="cloud-aws-role-arn"
                className="font-mono text-sm"
                value={roleArn}
                maxLength={600}
                spellCheck={false}
                autoComplete="off"
                placeholder="arn:aws:iam::111122223333:role/ZeroShieldCBOMReader"
                onChange={(e) => setRoleArn(e.target.value)}
              />
            </Field>
            <Field infoId="cbsrc.aws.regions" className="md:col-span-2" label="Regions" htmlFor="aws-region-input" required error={errors.region} hint="The first region is used for the test read.">
              <div className="space-y-2">
                {regions.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5" data-testid="cloud-aws-regions">
                    {regions.map((r) => (
                      <Chip key={r} tone="blue" removeLabel={`Remove region ${r}`} onRemove={() => setRegions(regions.filter((x) => x !== r))}>
                        {r}
                      </Chip>
                    ))}
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  <Input
                    id="aws-region-input"
                    data-testid="cloud-aws-region-input"
                    className="flex-1 min-w-[160px]"
                    value={regionInput}
                    maxLength={32}
                    placeholder="eu-west-1"
                    onChange={(e) => setRegionInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addRegion();
                      }
                    }}
                  />
                  <Button variant="outline" className="cursor-pointer" onClick={addRegion} data-testid="cloud-aws-region-add">
                    <Plus className="h-4 w-4 mr-2" />
                    Add region
                  </Button>
                </div>
              </div>
            </Field>
            <Field
              infoId="cbsrc.aws.name"
              label="Name"
              htmlFor="aws-name"
              error={errors.name}
              hint={accountId ? `Leave blank to use aws-${accountId}` : "A short name such as payments-prod"}
            >
              <Input id="aws-name" data-testid="cloud-aws-name" value={name} maxLength={64} placeholder="payments-prod" onChange={(e) => setName(e.target.value)} />
            </Field>
          </div>
          <div className="mt-6 flex flex-wrap items-center justify-end gap-3">
            <p className="text-xs text-zinc-500 mr-auto">Saves the account, then ZeroShield assumes the role and runs read-only checks.</p>
            <Button className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer" disabled={pending} onClick={submit} data-testid="cloud-aws-validate">
              {pending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <ShieldCheck className="h-4 w-4 mr-2" />}
              Validate connection
            </Button>
          </div>
        </li>
      </ol>
      <PolicyDialog teamId={teamId} scope={scope} optIns={optIns} templateKey={templateKey} open={policyOpen} onOpenChange={setPolicyOpen} />
    </div>
  );
}

function OptInSwitch({ id, checked, onChange, title, body, infoId }: { id: string; checked: boolean; onChange: (v: boolean) => void; title: string; body: ReactNode; infoId: InfoTipId }) {
  return (
    <div className="flex items-start gap-3">
      <Switch id={id} data-testid={id} checked={checked} onCheckedChange={onChange} className="mt-0.5" aria-describedby={`${id}-help`} />
      <div className="min-w-0">
        <div className="flex items-center gap-1">
          <label htmlFor={id} className="text-sm text-zinc-900 dark:text-white cursor-pointer">
            {title}
          </label>
          <InfoTip id={infoId} />
        </div>
        <p id={`${id}-help`} className="text-xs text-zinc-500 break-words">
          {body}
        </p>
      </div>
    </div>
  );
}

function PolicyDialog({
  teamId,
  scope,
  optIns,
  templateKey,
  open,
  onOpenChange,
}: {
  teamId: number;
  scope: AwsScope;
  optIns: CbomAwsOptIns;
  templateKey: string;
  open: boolean;
  onOpenChange: (v: boolean) => void;
}) {
  const query = useQuery({
    queryKey: cbomSourcesKeys.template(teamId, templateKey),
    queryFn: () => getCbomAwsReaderTemplate(teamId, scope, optIns),
    enabled: open && Number.isFinite(teamId),
    retry: 1,
    staleTime: 60_000,
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Read-only role template</DialogTitle>
          <DialogDescription>
            {scope === "organization" ? "For a StackSet across your Organization." : "For a stack in one account."} This is the file Download template
            saves, with your external ID filled in.
          </DialogDescription>
        </DialogHeader>
        <div className="min-w-0" data-testid="cloud-aws-policy-text">
          {query.isLoading ? (
            <LoadingBlock />
          ) : query.isError || !query.data ? (
            <ErrorBlock message="Could not load the template." error={query.error} onRetry={() => query.refetch()} />
          ) : (
            <CodeSnippet code={query.data} language="yaml" />
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" className="cursor-pointer" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------- Azure
type AzureCredential = "client_secret" | "certificate";

function AzureForm({
  teamId,
  source,
  onSaved,
  onCancel,
}: {
  teamId: number;
  source: CbomSource | null;
  onSaved: (data: CbomSourceSaveResponse) => void;
  onCancel: () => void;
}) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const [name, setName] = useState(source?.name ?? "");
  const [tenantId, setTenantId] = useState(cfgString(source, "tenant_id"));
  const [clientId, setClientId] = useState(cfgString(source, "client_id"));
  const [subscriptions, setSubscriptions] = useState(cfgList(source, "subscription_ids").join("\n"));
  const [credential, setCredential] = useState<AzureCredential>(cfgString(source, "credential_type") === "certificate" ? "certificate" : "client_secret");
  const [secret, setSecret] = useState("");
  const [errors, setErrors] = useState<Record<string, string | null>>({});
  const secretField = credential === "certificate" ? "client_certificate" : "client_secret";
  const secretSet = !!source?.secrets_set.includes(secretField);

  const save = useMutation({
    mutationFn: (body: { name: string; config: Record<string, unknown>; secrets: Record<string, string> }) =>
      source
        ? updateCbomSource(teamId, source.id, { ...body, expected_version: source.row_version, test_after_save: true })
        : createCbomSource(teamId, { kind: "azure_subscription", ...body, test_after_save: true }),
    onSuccess: onSaved,
    onError: (err) => {
      if (source && (httpStatus(err) === 409 || httpStatus(err) === 404)) onCancel();
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const submit = () => {
    const tenant = tenantId.trim().toLowerCase();
    const client = clientId.trim().toLowerCase();
    const subs = splitLines(subscriptions).map((s) => s.toLowerCase());
    const badSub = subs.find((s) => !GUID_RE.test(s));
    const whereChanged =
      !!source &&
      (tenant !== cfgString(source, "tenant_id").toLowerCase() ||
        client !== cfgString(source, "client_id").toLowerCase() ||
        credential !== (cfgString(source, "credential_type") || "client_secret"));
    const what = credential === "certificate" ? "certificate and private key" : "client secret";
    const next: Record<string, string | null> = {
      name: nameError(name),
      tenant: GUID_RE.test(tenant) ? null : "Enter the directory (tenant) ID, a GUID like 00000000-0000-0000-0000-000000000000",
      client: GUID_RE.test(client) ? null : "Enter the application (client) ID, a GUID",
      subs: badSub ? `${badSub} is not a subscription GUID` : subs.length > 200 ? "At most 200 subscriptions" : null,
      secret:
        secret && credential === "certificate" && !(/-----BEGIN CERTIFICATE-----/.test(secret) && /PRIVATE KEY-----/.test(secret))
          ? "Paste the PEM certificate together with its unencrypted private key"
          : secret || (secretSet && !whereChanged)
            ? null
            : secretSet
              ? `Re-enter the ${what}: it is cleared when the tenant, client ID or credential type changes`
              : `Enter the ${what}`,
    };
    setErrors(next);
    if (Object.values(next).some(Boolean)) return;
    save.mutate({
      name: name.trim(),
      config: { tenant_id: tenant, client_id: client, subscription_ids: Array.from(new Set(subs)), credential_type: credential },
      secrets: secret ? { [secretField]: secret } : {},
    });
  };

  return (
    <div className="space-y-5">
      {source && <EditingBanner name={source.name} onCancel={onCancel} />}
      <ReaderScript
        teamId={teamId}
        provider="azure"
        text="Run this script in Azure Cloud Shell. It gives the app read-only access: a custom role with read actions only (vault, storage, App Service, Application Gateway, Front Door and SQL settings), the built-in Key Vault Reader role (no decrypt, unwrap, sign or secret values), and list-only secret access on vaults that use access policies."
      />
      <PermissionsHelp provider="azure" />
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Field infoId="cbsrc.azure.name" label="Name" htmlFor="azure-name" required error={errors.name}>
          <Input id="azure-name" data-testid="cloud-azure-name" value={name} maxLength={64} placeholder="azure-prod" onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field infoId="cbsrc.azure.tenant" label="Directory (tenant) ID" htmlFor="azure-tenant" required error={errors.tenant}>
          <Input
            id="azure-tenant"
            data-testid="cloud-azure-tenant"
            className="font-mono text-sm"
            value={tenantId}
            maxLength={36}
            spellCheck={false}
            placeholder="00000000-0000-0000-0000-000000000000"
            onChange={(e) => setTenantId(e.target.value)}
          />
        </Field>
        <Field infoId="cbsrc.azure.client" label="Application (client) ID" htmlFor="azure-client" required error={errors.client}>
          <Input
            id="azure-client"
            data-testid="cloud-azure-client"
            className="font-mono text-sm"
            value={clientId}
            maxLength={36}
            spellCheck={false}
            placeholder="00000000-0000-0000-0000-000000000000"
            onChange={(e) => setClientId(e.target.value)}
          />
        </Field>
        <div className="md:col-span-2" data-testid="cloud-azure-credential">
          <ChoiceCards
            infoId="cbsrc.azure.credential"
            name="azure-credential"
            label="Credential"
            value={credential}
            onChange={(v) => {
              setCredential(v);
              setSecret("");
            }}
            options={[
              { value: "client_secret", title: "Client secret", description: "From Certificates & secrets in the app registration" },
              { value: "certificate", title: "Certificate", description: "PEM certificate with its private key; ZeroShield signs a client assertion" },
            ]}
          />
        </div>
        <SecretField
          infoId="cbsrc.azure.secret"
          id="azure-secret"
          label={credential === "certificate" ? "Certificate and private key (PEM)" : "Client secret"}
          value={secret}
          onChange={setSecret}
          isSet={secretSet}
          multiline={credential === "certificate"}
          required
          error={errors.secret}
          hint={secretSet ? "Saved. Leave blank to keep it; changing the tenant, client ID or credential clears it." : STORED_HINT}
        />
        <Field
          infoId="cbsrc.azure.subs"
          className="md:col-span-2"
          label="Subscription IDs"
          htmlFor="azure-subs"
          error={errors.subs}
          hint="One GUID per line. Optional."
        >
          <Textarea
            id="azure-subs"
            data-testid="cloud-azure-subscriptions"
            className="font-mono text-xs min-h-[88px]"
            value={subscriptions}
            spellCheck={false}
            placeholder={"11111111-2222-3333-4444-555555555555\n66666666-7777-8888-9999-000000000000"}
            onChange={(e) => setSubscriptions(e.target.value)}
          />
        </Field>
      </div>
      <FormFooter pending={save.isPending} onSave={submit} testId="cloud-azure-save" />
    </div>
  );
}

// ---------------------------------------------------------------------------- Google Cloud
function GcpForm({
  teamId,
  source,
  onSaved,
  onCancel,
}: {
  teamId: number;
  source: CbomSource | null;
  onSaved: (data: CbomSourceSaveResponse) => void;
  onCancel: () => void;
}) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const [name, setName] = useState(source?.name ?? "");
  const [orgId, setOrgId] = useState(cfgString(source, "organization_id"));
  const [projects, setProjects] = useState(cfgList(source, "project_ids").join("\n"));
  const [email, setEmail] = useState(cfgString(source, "service_account_email"));
  const [key, setKey] = useState("");
  const [keyFile, setKeyFile] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string | null>>({});
  const keySet = !!source?.secrets_set.includes("service_account_key");

  const save = useMutation({
    mutationFn: (body: { name: string; config: Record<string, unknown>; secrets: Record<string, string> }) =>
      source
        ? updateCbomSource(teamId, source.id, { ...body, expected_version: source.row_version, test_after_save: true })
        : createCbomSource(teamId, { kind: "gcp_project", ...body, test_after_save: true }),
    onSuccess: onSaved,
    onError: (err) => {
      if (source && (httpStatus(err) === 409 || httpStatus(err) === 404)) onCancel();
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const keyError = (text: string): string | null => {
    try {
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "The key must be the JSON key file of the service account";
      const type = (parsed as { type?: unknown }).type;
      if (type !== undefined && type !== "service_account") return "This JSON is not a service account key";
      return null;
    } catch {
      return "The key is not valid JSON; upload the .json key file";
    }
  };

  const submit = () => {
    const org = orgId.trim();
    const projectList = Array.from(new Set(splitLines(projects)));
    const badProject = projectList.find((p) => !GCP_PROJECT_RE.test(p));
    const mail = email.trim();
    const whereChanged = !!source && mail !== cfgString(source, "service_account_email");
    const next: Record<string, string | null> = {
      name: nameError(name),
      org: org && !/^\d{1,32}$/.test(org) ? "The organization ID is numeric" : null,
      projects: badProject
        ? `${badProject} is not a project ID (6-30 lowercase letters, digits and dashes)`
        : projectList.length > 200
          ? "At most 200 projects"
          : !org && projectList.length === 0
            ? "Enter an organization ID or at least one project ID"
            : null,
      email: GCP_SA_RE.test(mail) ? null : "Enter a service account such as zs-cbom@project.iam.gserviceaccount.com",
      key: key
        ? keyError(key)
        : keySet && !whereChanged
          ? null
          : keySet
            ? "Re-enter the key: it is cleared when the service account changes"
            : "Upload or paste the service account key",
    };
    setErrors(next);
    if (Object.values(next).some(Boolean)) return;
    save.mutate({
      name: name.trim(),
      config: { organization_id: org || null, project_ids: projectList, service_account_email: mail },
      secrets: key ? { service_account_key: key } : {},
    });
  };

  return (
    <div className="space-y-5">
      {source && <EditingBanner name={source.name} onCancel={onCancel} />}
      <ReaderScript
        teamId={teamId}
        provider="gcp"
        text="Run this script with gcloud. It grants the service account viewer roles only: Cloud KMS Viewer (no key use), CA Service Auditor, Secret Manager Viewer (metadata, never secret payloads) and Certificate Manager Viewer, plus a custom role with list permissions for load-balancer TLS and buckets."
      />
      <PermissionsHelp provider="gcp" />
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Field infoId="cbsrc.gcp.name" label="Name" htmlFor="gcp-name" required error={errors.name}>
          <Input id="gcp-name" data-testid="cloud-gcp-name" value={name} maxLength={64} placeholder="gcp-prod" onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field infoId="cbsrc.gcp.org" label="Organization ID" htmlFor="gcp-org" error={errors.org} hint="Numeric. Leave blank to list projects instead.">
          <Input
            id="gcp-org"
            data-testid="cloud-gcp-org"
            className="font-mono text-sm"
            inputMode="numeric"
            value={orgId}
            maxLength={32}
            placeholder="123456789012"
            onChange={(e) => setOrgId(e.target.value)}
          />
        </Field>
        <Field infoId="cbsrc.gcp.projects" className="md:col-span-2" label="Project IDs" htmlFor="gcp-projects" error={errors.projects} hint="One per line. Needed when there is no organization ID.">
          <Textarea
            id="gcp-projects"
            data-testid="cloud-gcp-projects"
            className="font-mono text-xs min-h-[88px]"
            value={projects}
            spellCheck={false}
            placeholder={"payments-prod\ncore-banking-dr"}
            onChange={(e) => setProjects(e.target.value)}
          />
        </Field>
        <Field infoId="cbsrc.gcp.email" className="md:col-span-2" label="Service account" htmlFor="gcp-email" required error={errors.email}>
          <Input
            id="gcp-email"
            data-testid="cloud-gcp-email"
            className="font-mono text-sm"
            value={email}
            maxLength={254}
            spellCheck={false}
            placeholder="zs-cbom@project.iam.gserviceaccount.com"
            onChange={(e) => setEmail(e.target.value)}
          />
        </Field>
        <SecretField
          infoId="cbsrc.gcp.key"
          id="gcp-key"
          label="Service account key (JSON)"
          value={key}
          onChange={(v) => {
            setKey(v);
            setKeyFile(null);
          }}
          isSet={keySet}
          required
          error={errors.key}
          placeholder="Paste the key, or upload the file"
          hint={keyFile ? `Loaded ${keyFile}` : keySet ? "Saved. Leave blank to keep it; changing the service account clears it." : STORED_HINT}
        />
        <Field infoId="cbsrc.gcp.key_file" label="Upload the key file" htmlFor="gcp-key-file" error={errors.keyFile} hint="The .json file from IAM > Service accounts > Keys">
          <Input
            id="gcp-key-file"
            data-testid="cloud-gcp-key-file"
            type="file"
            accept=".json,application/json"
            className="cursor-pointer"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              try {
                const text = await readTextFile(file, 64 * 1024);
                setKey(text);
                setKeyFile(file.name);
                setErrors((x) => ({ ...x, keyFile: null, key: null }));
              } catch (err) {
                setErrors((x) => ({ ...x, keyFile: (err as Error).message }));
              }
            }}
          />
        </Field>
      </div>
      <FormFooter pending={save.isPending} onSave={submit} testId="cloud-gcp-save" />
    </div>
  );
}

// ---------------------------------------------------------------------------- Oracle Cloud
const OCI_METHODS: { value: OciMethod; title: string; description: string }[] = [
  {
    value: "stack",
    title: "Deploy to Oracle Cloud",
    description: "Recommended. A Resource Manager stack creates the read-only user, group and policy, and adds the key.",
  },
  {
    value: "console",
    title: "Generate a key, run a script",
    description: "ZeroShield creates the key pair; a Cloud Shell script creates the read-only user, group and policy, and adds the key.",
  },
  { value: "own", title: "Use my own API key", description: "Upload the private key of a user that already has the read-only policy." },
];

function savedOci(source: CbomSource | null): OciSaved | null {
  if (!source) return null;
  const origin: OciKeyOrigin = cfgString(source, "key_origin") === "uploaded" ? "uploaded" : "generated";
  return { tenancy: cfgString(source, "tenancy_ocid"), keyOrigin: origin, keySet: source.secrets_set.includes("api_signing_key") };
}

function OciForm({
  teamId,
  source,
  onSaved,
  onCancel,
}: {
  teamId: number;
  source: CbomSource | null;
  onSaved: (data: CbomSourceSaveResponse) => void;
  onCancel: () => void;
}) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const saved = savedOci(source);
  const [method, setMethod] = useState<OciMethod>(ociMethodOf(saved?.keyOrigin));
  const [name, setName] = useState(source?.name ?? "");
  const [tenancy, setTenancy] = useState(cfgString(source, "tenancy_ocid"));
  const [homeRegion, setHomeRegion] = useState(cfgString(source, "home_region"));
  const [regions, setRegions] = useState(cfgList(source, "regions").join("\n"));
  const [compartments, setCompartments] = useState(cfgList(source, "compartment_ocids").join("\n"));
  const [userOcid, setUserOcid] = useState(cfgString(source, "user_ocid"));
  const [privateKey, setPrivateKey] = useState("");
  const [keyFile, setKeyFile] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string | null>>({});
  const [confirmNewKey, setConfirmNewKey] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const fingerprint = cfgString(source, "fingerprint");
  const publicKey = cfgString(source, "public_key_pem");
  const savedRegion = cfgString(source, "home_region");
  const savedTenancy = cfgString(source, "tenancy_ocid");
  // The generated key pair exists for the tenancy in the form (the server writes its fingerprint on every save).
  const keyReady = ociKeyReady(method, saved, fingerprint, tenancy);
  const tenancyChanged = !!saved && tenancy.trim() !== saved.tenancy;

  const save = useMutation({
    mutationFn: (v: { name: string; config: Record<string, unknown>; secrets: Record<string, string>; clear: string[]; validate: boolean }) =>
      source
        ? updateCbomSource(teamId, source.id, {
            name: v.name,
            config: v.config,
            secrets: v.secrets,
            ...(v.clear.length ? { clear_secrets: v.clear } : {}),
            expected_version: source.row_version,
            test_after_save: v.validate,
          })
        : createCbomSource(teamId, { kind: "oci_tenancy", name: v.name, config: v.config, secrets: v.secrets, test_after_save: v.validate }),
    onSuccess: (data) => {
      setPrivateKey("");
      setKeyFile(null);
      onSaved(data);
    },
    onError: (err) => {
      if (source && (httpStatus(err) === 409 || httpStatus(err) === 404)) onCancel();
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  /** validate: Save and validate (needs the user OCID); otherwise the save that creates (or replaces) the key pair. */
  const submit = (validate: boolean, replaceKey = false) => {
    const values = { method, tenancy, homeRegion, regions, compartments, userOcid, privateKey };
    const check = checkOciForm(values, saved, validate);
    const next: Record<string, string | null> = { name: nameError(name), ...check.errors };
    if (validate && tenancyChanged && saved?.keyOrigin === "generated" && method !== "own") {
      // a different tenancy makes a new key on save, which no user holds yet: validating now could only fail
      next.tenancy = "Save the new tenancy with Save and create key in step 1 first, then add the new key to the user";
    }
    setErrors(next);
    if (Object.values(next).some(Boolean)) return;
    const { secrets, clear } = ociSecretsOf(values, saved, replaceKey);
    save.mutate({ name: name.trim(), config: { ...check.config }, secrets, clear, validate });
  };

  const downloadStack = async () => {
    if (!source) return;
    setDownloading(true);
    try {
      saveBlob(await downloadCbomOciStack(teamId, source.id), OCI_STACK_FILENAME);
    } catch {
      toast.error("Could not download the stack. Please try again.");
    } finally {
      setDownloading(false);
    }
  };

  const nameField = (
    <Field infoId="cbsrc.oci.name" label="Name" htmlFor="oci-name" required error={errors.name}>
      <Input id="oci-name" data-testid="cloud-oci-name" value={name} maxLength={64} placeholder="oci-prod" onChange={(e) => setName(e.target.value)} />
    </Field>
  );
  const tenancyField = (
    <Field
      infoId="cbsrc.oci.tenancy"
      label="Tenancy OCID"
      htmlFor="oci-tenancy"
      required
      error={errors.tenancy}
      hint={
        tenancyChanged && saved?.keyOrigin === "generated" && method !== "own"
          ? "Saving a different tenancy creates a new key; add it to the user again."
          : "Profile menu > Tenancy, then copy the OCID."
      }
    >
      <Input
        id="oci-tenancy"
        data-testid="cloud-oci-tenancy"
        className="font-mono text-sm"
        value={tenancy}
        maxLength={128}
        spellCheck={false}
        autoComplete="off"
        placeholder="ocid1.tenancy.oc1..aaaaaaaa…"
        onChange={(e) => setTenancy(e.target.value)}
      />
    </Field>
  );
  const homeRegionField = (
    <Field infoId="cbsrc.oci.home_region" label="Home region" htmlFor="oci-home-region" required error={errors.homeRegion} hint="Shown on the tenancy's page, such as us-ashburn-1.">
      <Input
        id="oci-home-region"
        data-testid="cloud-oci-home-region"
        className="font-mono text-sm"
        value={homeRegion}
        maxLength={32}
        spellCheck={false}
        autoComplete="off"
        placeholder="us-ashburn-1"
        onChange={(e) => setHomeRegion(e.target.value)}
      />
    </Field>
  );
  const userField = (
    <Field
      infoId="cbsrc.oci.user"
      label="User OCID"
      htmlFor="oci-user"
      required
      error={errors.userOcid}
      hint={method === "stack" ? "The user_ocid output of the stack's Apply job." : "From the user's page in Identity > Users."}
    >
      <Input
        id="oci-user"
        data-testid="cloud-oci-user"
        className="font-mono text-sm"
        value={userOcid}
        maxLength={128}
        spellCheck={false}
        autoComplete="off"
        placeholder="ocid1.user.oc1..aaaaaaaa…"
        onChange={(e) => setUserOcid(e.target.value)}
      />
    </Field>
  );
  const scopeFields = (
    <>
      <Field infoId="cbsrc.oci.regions" label="Regions" htmlFor="oci-regions" error={errors.regions} hint="One per line. Optional: blank reads every region the tenancy subscribes to.">
        <Textarea
          id="oci-regions"
          data-testid="cloud-oci-regions"
          className="font-mono text-xs min-h-[88px]"
          value={regions}
          spellCheck={false}
          placeholder={"us-ashburn-1\neu-frankfurt-1"}
          onChange={(e) => setRegions(e.target.value)}
        />
      </Field>
      <Field
        infoId="cbsrc.oci.compartments"
        label="Compartment OCIDs"
        htmlFor="oci-compartments"
        error={errors.compartments}
        hint="One per line. Optional: blank reads every compartment in the tenancy."
      >
        <Textarea
          id="oci-compartments"
          data-testid="cloud-oci-compartments"
          className="font-mono text-xs min-h-[88px]"
          value={compartments}
          spellCheck={false}
          placeholder={"ocid1.compartment.oc1..aaaaaaaa…"}
          onChange={(e) => setCompartments(e.target.value)}
        />
      </Field>
    </>
  );
  const fingerprintRow = (
    <div className="space-y-1" data-testid="cloud-oci-fingerprint">
      <p className="text-xs text-zinc-500">
        Key fingerprint <InfoTip id="cbsrc.oci.fingerprint" />
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <code className="flex-1 min-w-[200px] break-all rounded-md border bg-zinc-50 dark:bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-900 dark:text-zinc-100">
          {fingerprint}
        </code>
        <Button variant="ghost" size="sm" className="cursor-pointer" disabled={save.isPending} onClick={() => setConfirmNewKey(true)} data-testid="cloud-oci-new-key">
          Generate a new key
        </Button>
      </div>
    </div>
  );

  return (
    <div className="space-y-5">
      {source && <EditingBanner name={source.name} onCancel={onCancel} />}
      <div data-testid="cloud-oci-method">
        <ChoiceCards
          infoId="cbsrc.oci.method"
          name="oci-method"
          label="How to connect"
          columns={3}
          value={method}
          onChange={(v) => {
            setMethod(v);
            setErrors({});
          }}
          options={OCI_METHODS}
        />
      </div>
      <PermissionsHelp provider="oci" />

      {method === "own" ? (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {nameField}
            {tenancyField}
            {userField}
            {homeRegionField}
            <SecretField
              infoId="cbsrc.oci.private_key"
              id="oci-private-key"
              label="Private key (PEM)"
              value={privateKey}
              onChange={(v) => {
                setPrivateKey(v);
                setKeyFile(null);
              }}
              isSet={saved?.keyOrigin === "uploaded" && saved.keySet}
              multiline
              required
              error={errors.privateKey}
              placeholder="-----BEGIN PRIVATE KEY-----"
              hint={
                keyFile
                  ? `Loaded ${keyFile}`
                  : saved?.keyOrigin === "uploaded" && saved.keySet
                    ? "Saved. Leave blank to keep it; changing the tenancy OCID clears it."
                    : STORED_HINT
              }
            />
            <Field infoId="cbsrc.oci.key_file" label="Upload the key file" htmlFor="oci-key-file" error={errors.keyFile} hint="The unencrypted .pem private key of the user's API key">
              <Input
                id="oci-key-file"
                data-testid="cloud-oci-key-file"
                type="file"
                accept=".pem,.key,application/x-pem-file,text/plain"
                className="cursor-pointer"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  try {
                    const text = await readTextFile(file, 64 * 1024);
                    setPrivateKey(text);
                    setKeyFile(file.name);
                    setErrors((x) => ({ ...x, keyFile: null, privateKey: null }));
                  } catch (err) {
                    setErrors((x) => ({ ...x, keyFile: (err as Error).message }));
                  }
                }}
              />
            </Field>
            {scopeFields}
          </div>
          <FormFooter pending={save.isPending} onSave={() => submit(true)} testId="cloud-oci-save" />
        </>
      ) : (
        <ol className="space-y-8">
          <li>
            <StepTitle n={1} title="Tenancy" />
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {nameField}
              {tenancyField}
              {homeRegionField}
              <div className="hidden md:block" aria-hidden />
              {scopeFields}
            </div>
            {!keyReady && (
              <div className="mt-6 flex flex-wrap items-center justify-end gap-3">
                <p className="text-xs text-zinc-500 mr-auto">
                  {saved?.keyOrigin === "uploaded"
                    ? "Replaces the uploaded key with a key pair ZeroShield creates. Nothing is read yet."
                    : saved?.keyOrigin === "generated" && tenancyChanged
                      ? "Saves the new tenancy and creates a new key pair; the key on the old user stops working for ZeroShield. Nothing is read yet."
                      : "Saves the tenancy and creates an API key pair; the private key never leaves ZeroShield. Nothing is read yet."}
                </p>
                <Button
                  className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                  disabled={save.isPending}
                  onClick={() => submit(false)}
                  data-testid="cloud-oci-create-key"
                >
                  {save.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                  Save and create key
                </Button>
              </div>
            )}
          </li>

          <li>
            <StepTitle n={2} title={method === "stack" ? "Deploy the stack" : "Run the script"} />
            {!keyReady ? (
              <p className="text-sm text-zinc-500">Available after step 1 creates the key.</p>
            ) : method === "stack" ? (
              <div className="space-y-4" data-testid="cloud-oci-stack">
                {fingerprintRow}
                <div className="flex flex-wrap gap-2">
                  <Button
                    className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
                    disabled={downloading}
                    onClick={downloadStack}
                    data-testid="cloud-oci-download-stack"
                  >
                    {downloading ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Download className="h-4 w-4 mr-2" />}
                    Download stack
                  </Button>
                  <Button variant="outline" className="cursor-pointer" asChild>
                    <a href={ociResourceManagerUrl(savedRegion)} target="_blank" rel="noopener noreferrer" data-testid="cloud-oci-resource-manager">
                      <ExternalLink className="h-4 w-4 mr-2" />
                      Open Resource Manager
                    </a>
                  </Button>
                </div>
                <ol className="list-decimal space-y-1 pl-5 text-sm text-zinc-600 dark:text-zinc-400">
                  <li>
                    Create a stack from the downloaded .zip (any region; the identity resources go to the home region{" "}
                    <span className="font-mono text-xs text-zinc-900 dark:text-white">{savedRegion}</span>).
                  </li>
                  <li>Enter an email your team reads for the new user (tenancies with identity domains require one).</li>
                  <li>Choose Apply and wait for the job to succeed.</li>
                  <li>Copy the <span className="font-mono text-xs">user_ocid</span> output into step 3.</li>
                </ol>
                <p className="text-xs text-zinc-500">
                  The stack creates a user, the group {OCI_GROUP} and a policy with inspect and read grants only, and adds this key to the user.
                  Destroying the stack removes them. A new key for this source: edit the same stack, upload the new .zip and Apply. Another
                  ZeroShield source in the same tenancy: change the group, user and policy names in the stack form.
                </p>
              </div>
            ) : (
              <div className="space-y-4" data-testid="cloud-oci-console">
                {fingerprintRow}
                <div className="space-y-1 min-w-0" data-testid="cloud-oci-public-key">
                  <p className="text-xs text-zinc-500">
                    Public key <InfoTip id="cbsrc.oci.public_key" />
                  </p>
                  <CodeSnippet code={publicKey} language="text" />
                </div>
                <ReaderScript
                  teamId={teamId}
                  provider="oci"
                  fill={(script) => fillOciTenancy(fillOciPublicKey(script, publicKey), savedTenancy)}
                  text={`Run this script in OCI Cloud Shell as an administrator, in the home region. It creates the group ${OCI_GROUP} and its policy (inspect and read grants only), creates the user ${OCI_USER_NAME}, adds it to the group and adds the public key above to it, then prints the user OCID for step 3. To use a user you already have instead, set USER_OCID at the top of the script; if you already pasted the key on that user in the Console (Identity > Users > the user > API keys > Add API key > Paste public key), the script leaves it.`}
                />
                <p className="text-xs text-zinc-500">Check that the fingerprint the script or the Console shows matches the one above.</p>
              </div>
            )}
          </li>

          <li>
            <StepTitle n={3} title="Connect the user" />
            {!keyReady ? (
              <p className="text-sm text-zinc-500">Available after step 1 creates the key.</p>
            ) : (
              <div className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">{userField}</div>
                <FormFooter pending={save.isPending} onSave={() => submit(true)} testId="cloud-oci-validate" />
              </div>
            )}
          </li>
        </ol>
      )}

      <ConfirmDialog
        open={confirmNewKey}
        onOpenChange={setConfirmNewKey}
        title="Generate a new key?"
        description="ZeroShield replaces the stored key pair at once, so the key on the user stops working for ZeroShield. Add the new public key to the user (edit the existing stack, upload the new .zip and Apply; or run the script again, or paste it in the Console), then Save and validate."
        confirmLabel="Generate a new key"
        destructive
        pending={save.isPending}
        onConfirm={() => {
          setConfirmNewKey(false);
          submit(false, true);
        }}
      />
    </div>
  );
}

function OciPermissionsHelp() {
  return (
    <details className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 text-sm" data-testid="cloud-oci-permissions">
      <summary className="cursor-pointer font-medium text-zinc-900 dark:text-white">Exact permissions ZeroShield needs (read-only)</summary>
      <div className="mt-3 space-y-3 text-zinc-600 dark:text-zinc-400">
        <div>
          <p className="text-xs font-medium text-zinc-500">
            Policy statements <InfoTip id="cbsrc.oci.policy" />
          </p>
          <ul className="mt-1 list-disc pl-5 font-mono text-xs">
            {OCI_POLICY_GRANTS.map((grant) => (
              <li key={grant}>{ociPolicyStatement(grant)}</li>
            ))}
          </ul>
        </div>
        <p className="text-xs">
          Metadata only. Never granted: <span className="font-mono">{OCI_NEVER_GRANTED.join(", ")}</span>, so ZeroShield cannot use a key or read
          the contents of a secret or certificate.
        </p>
      </div>
    </details>
  );
}

function ReaderScript({ teamId, provider, text, fill }: {
  teamId: number;
  provider: KeyedProvider;
  text: string;
  /** Fills in what the script leaves as a placeholder (Oracle Cloud: the source's public key); the cache keeps the raw script. */
  fill?: (script: string) => string;
}) {
  const [open, setOpen] = useState(false);
  const query = useQuery({
    queryKey: cbomSourcesKeys.template(teamId, `${provider}-reader`),
    queryFn: () => getCbomCloudReaderScript(teamId, provider),
    enabled: open && Number.isFinite(teamId),
    retry: 1,
    staleTime: 60_000,
  });
  return (
    <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 text-sm space-y-2" data-testid={`cloud-${provider}-reader`}>
      <p className="text-zinc-600 dark:text-zinc-400">{text}</p>
      <button
        type="button"
        className="text-sm font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        data-testid={`cloud-${provider}-reader-toggle`}
      >
        {open ? `Hide the read-only ${provider === "oci" ? "policy" : "role"} script` : `Show the read-only ${provider === "oci" ? "policy" : "role"} script`}
      </button>
      {open &&
        (query.isLoading ? (
          <LoadingBlock />
        ) : query.isError || !query.data ? (
          <ErrorBlock message="Could not load the script." error={query.error} onRetry={() => query.refetch()} />
        ) : (
          <div className="min-w-0">
            <CodeSnippet code={fill ? fill(query.data) : query.data} language="bash" />
          </div>
        ))}
    </div>
  );
}

function PermissionsHelp({ provider }: { provider: KeyedProvider }) {
  if (provider === "oci") return <OciPermissionsHelp />;
  const azure = provider === "azure";
  return (
    <details className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-4 text-sm" data-testid={`cloud-${provider}-permissions`}>
      <summary className="cursor-pointer font-medium text-zinc-900 dark:text-white">Exact permissions ZeroShield needs (read-only)</summary>
      <div className="mt-3 space-y-3 text-zinc-600 dark:text-zinc-400">
        <div>
          <p className="text-xs font-medium text-zinc-500">{azure ? "Control-plane read actions (custom role, per subscription)" : "Predefined roles"}</p>
          <ul className="mt-1 list-disc pl-5 font-mono text-xs">
            {(azure ? AZURE_READ_ACTIONS : GCP_READ_ROLES).map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <div>
          <p className="text-xs font-medium text-zinc-500">{azure ? "Key Vault data plane" : "Custom role, list permissions only"}</p>
          <ul className={cn("mt-1 list-disc pl-5 text-xs", !azure && "font-mono")}>
            {(azure ? AZURE_DATA_ACCESS : GCP_READ_PERMISSIONS).map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <p className="text-xs">
          {azure
            ? "Metadata only: never secret values, key material, app settings or connection strings (no getSecret, listKeys or config/list). A permission left out shows as a coverage row on the run, naming the action to grant."
            : "Metadata only: never secret payloads or key use (no secretmanager.versions.access, no cloudkms useTo*). An API a project has not enabled, or a permission left out, shows as a coverage row on the run."}
        </p>
      </div>
    </details>
  );
}

function FormFooter({ pending, onSave, testId }: { pending: boolean; onSave: () => void; testId: string }) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-3">
      <p className="text-xs text-zinc-500 mr-auto">Saves the account, then ZeroShield signs in and makes one read-only list call.</p>
      <Button className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer" disabled={pending} onClick={onSave} data-testid={testId}>
        {pending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <ShieldCheck className="h-4 w-4 mr-2" />}
        Save and validate
      </Button>
    </div>
  );
}

// ---------------------------------------------------------------------------- certificate domains
function CertDomains({ teamId, settings }: { teamId: number; settings: CbomSourcesSettings }) {
  const queryClient = useQueryClient();
  const [input, setInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: (next: string[]) => updateCbomSourcesSettings(teamId, { cert_domains: next, expected_version: settings.row_version }),
    onSuccess: (data) => queryClient.setQueryData(cbomSourcesKeys.settings(teamId), data),
    onError: (err) => {
      if (httpStatus(err) === 409) toast.info("Settings were changed elsewhere and have been reloaded. Re-apply your change.");
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: cbomSourcesKeys.all(teamId) }),
  });

  const add = () => {
    const { value, error: err } = normalizeDomain(input);
    if (err) {
      setError(err);
      return;
    }
    if (settings.cert_domains.includes(value)) {
      setError(alreadyListed(input, value)); // a Unicode name is compared in its ASCII form, as the server stores it (#368)
      return;
    }
    if (settings.cert_domains.length >= MAX_DOMAINS) {
      setError(`At most ${MAX_DOMAINS} domains`);
      return;
    }
    setError(null);
    mutation.mutate([...settings.cert_domains, value], { onSuccess: () => setInput("") });
  };

  return (
    <Field
      infoId="cbsrc.cert.domains"
      label="Domains to search in Certificate Transparency logs"
      htmlFor="cert-domain-input"
      error={error}
      hint="When discovery is turned on, these domains move into the Certificate Transparency source."
    >
      <div className="space-y-2">
        {/* #369: say plainly that nothing searches these domains on this deployment, and whom to ask */}
        <p role="status" data-testid="ct-discovery-off"
          className="rounded-lg border border-amber-300 dark:border-amber-700 bg-amber-50/60 dark:bg-amber-950/20 p-3 text-sm text-amber-900 dark:text-amber-200">
          Certificate Transparency discovery is off on this ZeroShield deployment: the domains below are saved but never searched.
          Contact ZeroShield support at{" "}
          <a href={`mailto:${AWS_SUPPORT_EMAIL}`} className="font-medium underline underline-offset-2">{AWS_SUPPORT_EMAIL}</a>{" "}
          to have it turned on.
        </p>
        {settings.cert_domains.length > 0 ? (
          <div className="flex flex-wrap gap-1.5" data-testid="cloud-cert-domains">
            {settings.cert_domains.map((d) => (
              <Chip
                key={d}
                removeLabel={`Remove ${d}`}
                onRemove={mutation.isPending ? undefined : () => mutation.mutate(settings.cert_domains.filter((x) => x !== d))}
              >
                {d}
              </Chip>
            ))}
          </div>
        ) : (
          <p className="text-xs text-zinc-500">No domains yet.</p>
        )}
        <div className="flex flex-wrap gap-2">
          <Input
            id="cert-domain-input"
            data-testid="cloud-cert-domain-input"
            className="flex-1 min-w-[180px]"
            value={input}
            maxLength={253}
            placeholder="Add a domain, e.g. example.com"
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add();
              }
            }}
          />
          <Button variant="outline" className="cursor-pointer" disabled={mutation.isPending} onClick={add} data-testid="cloud-cert-domain-add">
            {mutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
            Add
          </Button>
        </div>
      </div>
    </Field>
  );
}

// ---------------------------------------------------------------------------- certificate transparency
const MAX_CT_DOMAINS = 1000;
const MAX_CT_ISSUERS = 50;
/** What the server says about a refused save (400 detail), for the field instead of only a toast. */
function apiDetail(error: unknown): string | null {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === "string" ? detail : null;
}

/** Certificate Transparency discovery (the server has CBOM_CT_DISCOVERY on): one ct_logs source per team. */
function CtDiscovery({ teamId, settings, source, onDelete }: {
  teamId: number;
  settings: CbomSourcesSettings;
  source: CbomSource | null;
  onDelete: (source: CbomSource) => void;
}) {
  const queryClient = useQueryClient();
  const [domain, setDomain] = useState("");
  const [issuer, setIssuer] = useState("");
  const [error, setError] = useState<string | null>(null);
  const overview = useQuery({
    queryKey: cbomSourcesKeys.overview(teamId),
    queryFn: () => getCbomSourcesOverview(teamId),
    enabled: Number.isFinite(teamId),
    retry: 1,
  });
  const rate = overview.data?.rates?.ct_domain;
  const domains: string[] = cfgList(source, "domains");
  const issuers: string[] = cfgList(source, "expected_issuers");
  const subdomains = source ? cfgFlag(source, "include_subdomains") || source.config?.include_subdomains === undefined : true;
  const saved = settings.cert_domains ?? [];

  const save = useMutation({
    mutationFn: (config: Record<string, unknown>) =>
      source
        ? updateCbomSource(teamId, source.id, { config: { ...source.config, ...config }, expected_version: source.row_version })
        : createCbomSource(teamId, { kind: "ct_logs", name: "Certificate Transparency", config, import_saved_domains: true }),
    onSuccess: () => {
      setError(null);
      setDomain("");
      setIssuer("");
    },
    onError: (err) => {
      if (httpStatus(err) === 409) toast.info("The Certificate Transparency source was changed elsewhere and has been reloaded.");
      setError(apiDetail(err));
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: cbomSourcesKeys.all(teamId) });
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const addDomain = () => {
    const { value, error: err } = normalizeDomain(domain.replace(/^\*\./, ""));
    if (err) return setError(err);
    if (domains.includes(value)) return setError(alreadyListed(domain.replace(/^\*\./, ""), value));
    if (domains.length >= MAX_CT_DOMAINS) return setError(`At most ${MAX_CT_DOMAINS} domains`);
    save.mutate({ domains: [...domains, value], include_subdomains: subdomains, expected_issuers: issuers });
  };
  const addIssuer = () => {
    const value = issuer.trim();
    if (!value) return;
    if (issuers.some((i) => i.toLowerCase() === value.toLowerCase())) return setError(`${value} is already in the list`);
    if (issuers.length >= MAX_CT_ISSUERS) return setError(`At most ${MAX_CT_ISSUERS} certificate authorities`);
    save.mutate({ expected_issuers: [...issuers, value] });
  };
  const perRun = source ? ctRunCredits(rate, source.target_count) : null;

  return (
    <div className="space-y-3" data-testid="cloud-ct">
      <div>
        <p className="text-sm font-medium text-zinc-900 dark:text-white">Certificate Transparency <InfoTip id="cbsrc.ct.discovery" /></p>
        <p className="text-xs text-zinc-500 mt-1" data-testid="cloud-ct-how">
          Every run, ZeroShield&apos;s cloud searches public Certificate Transparency logs through {ctProviderSentence(settings.ct_providers)} for
          the certificates issued for these domains{subdomains ? " and their subdomains" : ""}, including hosts no scan node
          reaches. Each certificate is listed with its issuer, validity, key and signature; expiring, expired, revoked and
          weak certificates, and certificates from CAs you have not listed, are flagged.
          {rate !== undefined ? ` ${rate} credits per domain searched, per run.` : ""}
        </p>
      </div>
      <Field infoId="cbsrc.ct.domains" label="Domains" htmlFor="ct-domain-input" error={error}>
        <div className="space-y-2">
          {domains.length > 0 ? (
            <div className="flex flex-wrap gap-1.5" data-testid="cloud-ct-domains">
              {domains.map((d) => (
                <Chip
                  key={d}
                  removeLabel={`Remove ${d}`}
                  onRemove={save.isPending || domains.length === 1 ? undefined : () => save.mutate({ domains: domains.filter((x) => x !== d) })}
                >
                  {d}
                </Chip>
              ))}
            </div>
          ) : saved.length > 0 ? (
            <p className="text-xs text-zinc-500" data-testid="cloud-ct-saved">
              Saved earlier and not searched yet: {saved.join(", ")}. Add a domain (or press Turn on) to search them too.
            </p>
          ) : (
            <p className="text-xs text-zinc-500">No domains yet.</p>
          )}
          <div className="flex flex-wrap gap-2">
            <Input
              id="ct-domain-input"
              data-testid="cloud-ct-domain-input"
              className="flex-1 min-w-[180px]"
              value={domain}
              maxLength={253}
              placeholder="Add a domain, e.g. example.com"
              onChange={(e) => setDomain(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addDomain();
                }
              }}
            />
            <Button variant="outline" className="cursor-pointer" disabled={save.isPending} onClick={addDomain} data-testid="cloud-ct-domain-add">
              {save.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
              {source ? "Add" : "Add and turn on"}
            </Button>
            {!source && saved.length > 0 && (
              <Button className="cursor-pointer" disabled={save.isPending} data-testid="cloud-ct-turn-on"
                onClick={() => save.mutate({ domains: [], include_subdomains: true, expected_issuers: [] })}>
                Turn on with {pluralize(saved.length, "saved domain")}
              </Button>
            )}
          </div>
        </div>
      </Field>
      {source && (
        <>
          <div className="flex items-center justify-between gap-3">
            <label htmlFor="ct-subdomains" className="text-sm text-zinc-700 dark:text-zinc-300">Include subdomains</label> <InfoTip id="cbsrc.ct.subdomains" />
            <Switch id="ct-subdomains" data-testid="cloud-ct-subdomains" checked={subdomains} disabled={save.isPending}
              onCheckedChange={(v) => save.mutate({ include_subdomains: v })} />
          </div>
          <Field infoId="cbsrc.ct.issuers" label="Certificate authorities you use (optional)" htmlFor="ct-issuer-input"
            hint="A certificate from any other CA is flagged as unexpected. Matched against the CA's name, organisation or CN: the whole value or its first words (at least 3 characters), e.g. Let's Encrypt, DigiCert, Amazon.">
            <div className="space-y-2">
              {issuers.length > 0 && (
                <div className="flex flex-wrap gap-1.5" data-testid="cloud-ct-issuers">
                  {issuers.map((i) => (
                    <Chip key={i} removeLabel={`Remove ${i}`} onRemove={save.isPending ? undefined : () => save.mutate({ expected_issuers: issuers.filter((x) => x !== i) })}>
                      {i}
                    </Chip>
                  ))}
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Input id="ct-issuer-input" data-testid="cloud-ct-issuer-input" className="flex-1 min-w-[180px]" value={issuer} maxLength={128}
                  placeholder="Add a CA, e.g. Let's Encrypt" onChange={(e) => setIssuer(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addIssuer();
                    }
                  }} />
                <Button variant="outline" className="cursor-pointer" disabled={save.isPending} onClick={addIssuer} data-testid="cloud-ct-issuer-add">
                  <Plus className="h-4 w-4 mr-2" />
                  Add
                </Button>
              </div>
            </div>
          </Field>
          <p className="text-xs text-zinc-500" data-testid="cloud-ct-estimate">
            {pluralize(source.target_count, "domain")} searched per run
            {perRun !== null ? ` · ${perRun} credits` : ""}
            {source.target_count < domains.length ? " (subdomains of a listed domain are in its search)" : ""}. Start it from Review &amp; Run.
          </p>
          <Button variant="ghost" size="sm" className="cursor-pointer text-red-600 px-0" data-testid="cloud-ct-turn-off"
            onClick={() => onDelete(source)}>
            Turn off Certificate Transparency discovery
          </Button>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------- connector rows
function ConnectorRow({
  testId,
  label,
  detail,
  sources,
  canTest,
  testing,
  onConnect,
  onEdit,
  onMetadata,
  onTest,
  onDelete,
  renderDetail,
  headerStatus,
  unavailable,
}: {
  testId: string;
  label: string;
  detail?: string;
  sources: CbomSource[];
  canTest: boolean;
  testing: number | null;
  onConnect: () => void;
  onEdit: (s: CbomSource) => void;
  onMetadata: (s: CbomSource) => void;
  onTest: (s: CbomSource) => void;
  onDelete: (s: CbomSource) => void;
  renderDetail: (s: CbomSource) => ReactNode;
  /** replaces "Connected" (a CA a scan node reads shows its one derived status; a CA nothing reads says so) */
  headerStatus?: ReactNode;
  /** why nothing can be connected here on this deployment (#223: AWS Private CA without AWS collection) */
  unavailable?: string;
}) {
  const connected = sources.length > 0;
  return (
    <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 px-4 py-3" data-testid={testId}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <span className="text-sm font-medium text-zinc-900 dark:text-white">{label}</span>
          {detail && <span className="ml-1.5 text-xs text-zinc-500">{detail}</span>}
        </div>
        <div className="flex items-center gap-2">
          {connected ? (
            <>
              {headerStatus ?? <StatusBadge tone="green">Connected</StatusBadge>}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon" className="cursor-pointer" aria-label={`Manage ${label}`} data-testid={`${testId}-manage`}>
                    <MoreVertical className="h-4 w-4" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {sources.map((s) => (
                    <Fragment key={s.id}>
                      <DropdownMenuItem className="cursor-pointer" onSelect={() => onEdit(s)}>
                        <Pencil className="h-4 w-4" />
                        Edit {s.name}
                      </DropdownMenuItem>
                      <DropdownMenuItem className="cursor-pointer" onSelect={() => onMetadata(s)}>
                        <Tags className="h-4 w-4" />
                        Ownership and data for {s.name}
                      </DropdownMenuItem>
                      {canTest && (
                        <DropdownMenuItem className="cursor-pointer" disabled={testing === s.id} onSelect={() => onTest(s)}>
                          <ShieldCheck className="h-4 w-4" />
                          Test {s.name}
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuItem variant="destructive" className="cursor-pointer" onSelect={() => onDelete(s)}>
                        <Trash2 className="h-4 w-4" />
                        Delete {s.name}
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                    </Fragment>
                  ))}
                  <DropdownMenuItem className="cursor-pointer" disabled={!!unavailable} onSelect={onConnect}>
                    <Plus className="h-4 w-4" />
                    Connect another
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </>
          ) : (
            <Button variant="outline" size="sm" className="cursor-pointer" disabled={!!unavailable} title={unavailable}
              onClick={onConnect} data-testid={`${testId}-connect`}>
              Connect
            </Button>
          )}
        </div>
      </div>
      {unavailable && (
        <p className="mt-2 text-xs text-zinc-500 break-words" data-testid={`${testId}-unavailable`}>
          {unavailable}
        </p>
      )}
      {connected && (
        <ul className="mt-2 space-y-2">
          {sources.map((s) => (
            <li key={s.id} className="min-w-0 space-y-1">
              <span className="block text-sm text-zinc-700 dark:text-zinc-300 truncate" title={s.name}>
                {s.name}
              </span>
              {renderDetail(s)}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function CaStatusBadge({ status }: { status: Pick<CaCardStatus, "tone" | "label" | "detail"> & { kind: string } }) {
  return (
    <StatusBadge tone={status.tone} title={status.detail ?? undefined}>
      {status.kind === "testing" && <Loader2 className="animate-spin" />}
      {status.label}
    </StatusBadge>
  );
}

/** A CA read by a scan node: one status, from the newer of its last test and its last collection (caCardStatus); the
 *  queued test job and why it waits while a test is pending. The row header shows the same status (the worst one when
 *  the row has several sources), so this line repeats it only then. */
function NodeTestLine({ teamId, source, showStatus }: { teamId: number; source: CbomSource; showStatus: boolean }) {
  const pendingJobId = source.last_test_status === "pending" ? source.last_test_job_id : null;
  const job = usePolledJob(teamId, pendingJobId);
  const status = caCardStatus(source);
  const samples = status.basis === "test" ? source.last_test_result?.samples ?? [] : [];
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
        <span>through {source.node_name ?? "a scan node that was removed"}</span>
        {pendingJobId && job.data ? <JobStatusBadge status={job.data.status} /> : showStatus && <CaStatusBadge status={status} />}
      </div>
      {pendingJobId ? (
        <p className="text-xs text-zinc-500">{job.data?.waiting_reason ?? source.last_test_summary ?? "Waiting for the scan node"}</p>
      ) : (
        status.detail && <p className="text-xs text-zinc-500 break-words" data-testid="cloud-ca-status-detail">{status.detail}</p>
      )}
      {!pendingJobId && samples.length > 0 && (
        <ul className="text-xs text-zinc-600 dark:text-zinc-400">
          {samples.map((sample) => (
            <li key={sample.target} className="break-words">
              <span className="font-mono">{sample.target}</span>: {sample.status}
              {sample.note ? ` (${sample.note})` : ""}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------- CA dialog
function CaDialog({
  teamId,
  row,
  source,
  nodes,
  awsSources,
  takenNames,
  onClose,
  onNavigate,
}: {
  teamId: number;
  row: CaRow;
  source: CbomSource | null;
  nodes: CbomScanNode[];
  awsSources: CbomSource[];
  takenNames: string[];
  onClose: () => void;
  onNavigate: (tab: string) => void;
}) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const savedProvider = cfgString(source, "provider") as CaProvider;
  const initialProvider: CaProvider = row.providers.includes(savedProvider) ? savedProvider : row.providers[0];
  const [provider, setProvider] = useState<CaProvider>(initialProvider);
  const [name, setName] = useState(source?.name ?? uniqueName(CA_DEFAULT_NAME[initialProvider], takenNames));
  const [nodeId, setNodeId] = useState<number | null>(source?.node_id ?? (nodes.length === 1 ? nodes[0].id : null));
  const [login, setLogin] = useState(cfgString(source, "login"));
  const [host, setHost] = useState(cfgString(source, "host"));
  const [caPem, setCaPem] = useState(cfgString(source, "ca_pem"));
  const [password, setPassword] = useState("");
  const [awsSourceId, setAwsSourceId] = useState<number | null>(cfgNumber(source, "aws_source_id") ?? (awsSources.length === 1 ? awsSources[0].id : null));
  const [apiUrl, setApiUrl] = useState(cfgString(source, "api_url"));
  const [token, setToken] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [clientId, setClientId] = useState(cfgString(source, "client_id"));
  const [customerUri, setCustomerUri] = useState(cfgString(source, "customer_uri"));
  const [clientCert, setClientCert] = useState("");
  const [clientKey, setClientKey] = useState("");
  const [errors, setErrors] = useState<Record<string, string | null>>({});
  const isAdcs = provider === "adcs";
  const isAwsCa = provider === "aws_private_ca";
  const isVault = provider === "vault";
  const isEjbca = provider === "ejbca";
  const isVenafi = provider === "venafi";
  const isKeyfactor = provider === "keyfactor";
  const isDigicert = provider === "digicert";
  const isSectigo = provider === "sectigo";
  const onNode = NODE_CA_PROVIDERS.has(provider);
  const passwordSet = !!source?.secrets_set.includes("password");
  const tokenSet = !!source?.secrets_set.includes("token");
  const apiKeySet = !!source?.secrets_set.includes("api_key");
  const certSet = !!source?.secrets_set.includes("client_cert") && !!source?.secrets_set.includes("client_key");
  const policy = useQuery({
    queryKey: cbomSourcesKeys.template(teamId, "vault-policy"),
    queryFn: () => getCbomTemplate(teamId, "vault-policy"),
    enabled: isVault && Number.isFinite(teamId),
    retry: 1,
    staleTime: Infinity,
  });

  const save = useMutation({
    mutationFn: ({ test }: { test: boolean }) => {
      const config: Record<string, unknown> = { provider };
      const secrets: Record<string, string> = {};
      if (isAdcs) {
        config.login = login.trim();
        config.host = host.trim();
        config.ca_pem = caPem.trim() ? caPem : null;
        if (password) secrets.password = password;
      } else if (isAwsCa) {
        config.aws_source_id = awsSourceId;
      } else if (onNode) {
        config.api_url = apiUrl.trim();
        config.ca_pem = caPem.trim() ? caPem : null;
        if (isVault && token) secrets.token = token;
        if (isEjbca && clientCert.trim()) secrets.client_cert = clientCert.trim() + "\n";
        if (isEjbca && clientKey.trim()) secrets.client_key = clientKey.trim() + "\n";
        if (isVenafi) {
          config.login = login.trim();
          config.client_id = clientId.trim();
          if (password) secrets.password = password;
        }
        if (isKeyfactor && token) secrets.token = token;
        if (isDigicert && apiKey) secrets.api_key = apiKey;
        if (isSectigo) {
          config.login = login.trim();
          config.customer_uri = customerUri.trim();
          if (password) secrets.password = password;
        }
      } else {
        config.api_url = apiUrl.trim(); // "other": no collector, so no key is asked for or sent
      }
      const body = { name: name.trim(), config, secrets, test_after_save: test, ...(onNode && nodeId ? { node_id: nodeId } : {}) };
      return source
        ? updateCbomSource(teamId, source.id, { ...body, expected_version: source.row_version })
        : createCbomSource(teamId, { kind: "ca_connector", ...body });
    },
    onSuccess: onClose,
    onError: (err) => {
      if (source && (httpStatus(err) === 409 || httpStatus(err) === 404)) onClose();
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const submit = (test: boolean) => {
    const providerChanged = !!source && savedProvider !== provider;
    const caChanged = !!source && caPem.trim() !== cfgString(source, "ca_pem").trim();
    const next: Record<string, string | null> = { name: nameError(name) };
    if (onNode) next.node = nodeId ? null : "Choose the scan node that can reach your certificate authority";
    if (caPem.trim() && !caPem.includes("-----BEGIN CERTIFICATE-----")) next.caPem = "Paste a PEM CA certificate (-----BEGIN CERTIFICATE-----)";
    if (isAdcs) {
      const whereChanged =
        !!source && (providerChanged || caChanged || login.trim() !== cfgString(source, "login") || host.trim() !== cfgString(source, "host") || nodeId !== source.node_id);
      next.host = HOST_RE.test(host.trim()) ? null : "Enter the CA server's name, e.g. ca01.corp.example.com";
      next.login = LOGIN_RE.test(login.trim()) ? null : "Enter the read-only Windows account, e.g. CORP\\svc-zscbom";
      next.password =
        password || (passwordSet && !whereChanged) ? null : passwordSet ? "Re-enter the password: it is cleared when the server, account, CA or node changes" : "Enter the password";
    } else if (isAwsCa) {
      next.aws = awsSourceId ? null : "Pick the AWS account that holds the private CA";
    } else {
      const whereChanged =
        !!source &&
        (providerChanged ||
          caChanged ||
          apiUrl.trim() !== cfgString(source, "api_url") ||
          (onNode && nodeId !== source.node_id) ||
          (isVenafi && (login.trim() !== cfgString(source, "login") || clientId.trim() !== cfgString(source, "client_id"))) ||
          (isSectigo && (login.trim() !== cfgString(source, "login") || customerUri.trim() !== cfgString(source, "customer_uri"))));
      next.apiUrl = httpsUrlError(apiUrl, "API address");
      if (isVault) {
        next.token = token || (tokenSet && !whereChanged) ? null : tokenSet ? "Re-enter the token: it is cleared when the address, CA or node changes" : "Enter a token with the read-only policy";
      } else if (isVenafi) {
        next.clientId = CLIENT_ID_RE.test(clientId.trim()) ? null : "Enter the API integration client id";
        next.login = LOGIN_RE.test(login.trim()) ? null : "Enter the Venafi user name, for example local:admin";
        next.password =
          password || (passwordSet && !whereChanged)
            ? null
            : passwordSet
              ? "Re-enter the password: it is cleared when the address, user, client id, CA or node changes"
              : "Enter the password";
      } else if (isKeyfactor) {
        next.token =
          token || (tokenSet && !whereChanged)
            ? null
            : tokenSet
              ? "Re-enter the API token: it is cleared when the address, CA or node changes"
              : "Enter the API token";
      } else if (isDigicert) {
        next.apiKey =
          apiKey || (apiKeySet && !whereChanged)
            ? null
            : apiKeySet
              ? "Re-enter the API key: it is cleared when the address, CA or node changes"
              : "Enter the API key";
      } else if (isSectigo) {
        next.customerUri = CUSTOMER_URI_RE.test(customerUri.trim()) ? null : "Enter the customer URI, for example cst1152";
        next.login = LOGIN_RE.test(login.trim()) ? null : "Enter the Sectigo user name";
        next.password =
          password || (passwordSet && !whereChanged)
            ? null
            : passwordSet
              ? "Re-enter the password: it is cleared when the address, user, customer URI, CA or node changes"
              : "Enter the password";
      } else if (isEjbca) {
        const need = !certSet || whereChanged;
        next.clientCert = clientCert.trim()
          ? clientCert.includes("-----BEGIN CERTIFICATE-----") ? null : "Paste the PEM client certificate"
          : need ? "Paste the PEM client certificate of an EJBCA role that can read CAs" : null;
        next.clientKey = clientKey.trim()
          ? clientKey.includes("PRIVATE KEY-----") && !clientKey.includes("ENCRYPTED PRIVATE KEY") ? null : "Paste the unencrypted PEM private key"
          : need ? "Paste the PEM private key of the client certificate" : null;
      }
    }
    setErrors(next);
    if (Object.values(next).some(Boolean)) return;
    save.mutate({ test });
  };

  const pendingTest = save.isPending && save.variables?.test === true;
  const pendingSave = save.isPending && save.variables?.test === false;

  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="sm:max-w-xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{source ? `Edit ${source.name}` : `Connect ${row.label}`}</DialogTitle>
          <DialogDescription>
            {isAdcs
              ? "A scan node reads the CA server over WinRM HTTPS with a read-only Windows account: its signing hash, its certificate and the templates it publishes."
              : isVault
                ? "A scan node reads PKI issuers and roles and transit key settings with a read-only token; never key material."
                : isEjbca
                  ? "A scan node reads the CAs and certificate profiles through the EJBCA REST API, signing in with a client certificate."
                  : isVenafi
                    ? "A scan node authorizes with the user name and password, then lists certificates. The password is sent only to authorize. Private keys are not downloaded."
                    : isKeyfactor
                      ? "A scan node lists certificates from Keyfactor Command with the API token, sent as a bearer token."
                      : isDigicert
                        ? "A scan node lists issued CertCentral orders and downloads each end-entity certificate. The API key is sent as the X-DC-DEVKEY header."
                        : isSectigo
                          ? "A scan node lists SSL certificates and downloads each one. The user name, password and customer URI are sent as the headers Sectigo requires. Keystores are not downloaded."
                          : isAwsCa
                            ? "Read through the read-only role of a connected AWS account. No new credential is needed."
                            : CLM_NOT_COLLECTED}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          {row.providers.length > 1 && (
            <Field infoId="cbsrc.ca.product" label="Product" htmlFor="ca-provider">
              <Select
                value={provider}
                onValueChange={(v) => {
                  const next = v as CaProvider;
                  if (!source && name === uniqueName(CA_DEFAULT_NAME[provider], takenNames)) setName(uniqueName(CA_DEFAULT_NAME[next], takenNames));
                  setProvider(next);
                }}
              >
                <SelectTrigger id="ca-provider" className="w-full cursor-pointer" data-testid="cloud-ca-provider">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {row.providers.map((p) => (
                    <SelectItem key={p} value={p} className="cursor-pointer">
                      {CA_OTHER_LABEL[p] ?? p}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          <Field infoId="cbsrc.ca.name" label="Name" htmlFor="ca-name" required error={errors.name}>
            <Input id="ca-name" data-testid="cloud-ca-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />
          </Field>

          {onNode && (
            <>
              <Field infoId="cbsrc.ca.node" label="Scan node" htmlFor="ca-node" required error={errors.node} hint="A node in a segment that reaches the certificate authority">
                <NodeSelect id="ca-node" nodes={nodes} value={nodeId} onChange={setNodeId} />
              </Field>
              {nodes.length === 0 && (
                <Button
                  variant="outline"
                  size="sm"
                  className="cursor-pointer"
                  onClick={() => {
                    onClose();
                    onNavigate("scan-nodes");
                  }}
                >
                  Add a scan node first
                </Button>
              )}
            </>
          )}

          {isAdcs && (
            <>
              <Field infoId="cbsrc.ca.host" label="CA server" htmlFor="ca-host" required error={errors.host} hint="Reached over WinRM HTTPS (5986); run the Windows setup script from the Servers tab on it">
                <Input id="ca-host" data-testid="cloud-ca-host" value={host} maxLength={253} placeholder="ca01.corp.example.com" onChange={(e) => setHost(e.target.value)} />
              </Field>
              <Field infoId="cbsrc.ca.login" label="Read-only Windows account" htmlFor="ca-login" required error={errors.login}>
                <Input id="ca-login" data-testid="cloud-ca-login" value={login} maxLength={64} placeholder="svc-zscbom" autoComplete="off" onChange={(e) => setLogin(e.target.value)} />
              </Field>
              <SecretField
                infoId="cbsrc.ca.password"
                id="ca-password"
                label="Password"
                value={password}
                onChange={setPassword}
                isSet={passwordSet}
                required
                error={errors.password}
                hint={passwordSet ? "Saved. Leave blank to keep it; changing the server, account, CA or node clears it." : undefined}
              />
            </>
          )}

          {isAwsCa && (
            <Field infoId="cbsrc.ca.aws" label="AWS account" htmlFor="ca-aws" required error={errors.aws}>
              {awsSources.length === 0 ? (
                <p className="text-sm text-zinc-600 dark:text-zinc-400">Connect an AWS account at the top of this tab first.</p>
              ) : (
                <Select value={awsSourceId ? String(awsSourceId) : ""} onValueChange={(v) => setAwsSourceId(v ? Number(v) : null)}>
                  <SelectTrigger id="ca-aws" className="w-full cursor-pointer" data-testid="cloud-ca-aws">
                    <SelectValue placeholder="Choose an AWS account" />
                  </SelectTrigger>
                  <SelectContent>
                    {awsSources.map((a) => (
                      <SelectItem key={a.id} value={String(a.id)} className="cursor-pointer">
                        {a.name} · {awsAccountId(cfgString(a, "role_arn")) ?? "AWS"}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </Field>
          )}

          {!isAdcs && !isAwsCa && (
            <Field infoId="cbsrc.ca.api_url" label="API address" htmlFor="ca-api-url" required error={errors.apiUrl}>
              <Input
                id="ca-api-url"
                data-testid="cloud-ca-api-url"
                value={apiUrl}
                maxLength={512}
                spellCheck={false}
                placeholder={CA_API_URL_EXAMPLE[provider] ?? CA_API_URL_EXAMPLE.other}
                onChange={(e) => setApiUrl(e.target.value)}
              />
            </Field>
          )}

          {isVault && (
            <>
              <SecretField
                infoId="cbsrc.ca.vault_token"
                id="ca-token"
                label="Vault token (read-only policy)"
                value={token}
                onChange={setToken}
                isSet={tokenSet}
                required
                error={errors.token}
                hint={tokenSet ? "Saved. Leave blank to keep it; changing the address, CA or node clears it." : STORED_HINT}
              />
              <div className="space-y-2">
                <p className="text-sm font-medium">Policy for the token <InfoTip id="cbsrc.ca.vault_policy" /></p>
                {policy.data ? (
                  <div data-testid="cloud-ca-vault-policy">
                    <CodeSnippet code={policy.data} language="hcl" />
                  </div>
                ) : (
                  <p className="text-xs text-zinc-500">{policy.isLoading ? "Loading the policy" : "Could not load the policy"}</p>
                )}
              </div>
            </>
          )}

          {isEjbca && (
            <>
              <SecretField infoId="cbsrc.ca.client_cert" id="ca-client-cert" label="Client certificate (PEM)" multiline value={clientCert} onChange={setClientCert} isSet={certSet} required error={errors.clientCert} />
              <SecretField
                infoId="cbsrc.ca.client_key"
                id="ca-client-key"
                label="Client private key (PEM, unencrypted)"
                multiline
                value={clientKey}
                onChange={setClientKey}
                isSet={certSet}
                required
                error={errors.clientKey}
                hint={certSet ? "Saved. Leave blank to keep it; changing the address, CA or node clears it." : STORED_HINT}
              />
            </>
          )}

          {isVenafi && (
            <>
              <Field infoId="cbsrc.ca.client_id" label="API integration client id" htmlFor="ca-venafi-client-id" required error={errors.clientId} hint="The Client ID of an API integration whose scope includes certificate">
                <Input id="ca-venafi-client-id" data-testid="cloud-ca-venafi-client-id" value={clientId} maxLength={128} autoComplete="off" spellCheck={false} onChange={(e) => setClientId(e.target.value)} />
              </Field>
              <Field infoId="cbsrc.ca.venafi_login" label="Venafi user name" htmlFor="ca-venafi-login" required error={errors.login}>
                <Input id="ca-venafi-login" data-testid="cloud-ca-venafi-login" value={login} maxLength={64} autoComplete="off" placeholder="local:admin" onChange={(e) => setLogin(e.target.value)} />
              </Field>
              <SecretField
                infoId="cbsrc.ca.venafi_password"
                id="ca-venafi-password"
                label="Venafi password"
                value={password}
                onChange={setPassword}
                isSet={passwordSet}
                required
                error={errors.password}
                hint={passwordSet ? "Saved. Leave blank to keep it; changing the address, user, client id, CA or node clears it." : STORED_HINT}
              />
            </>
          )}

          {isKeyfactor && (
            <SecretField
              infoId="cbsrc.ca.keyfactor_token"
              id="ca-keyfactor-token"
              label="Keyfactor API token"
              value={token}
              onChange={setToken}
              isSet={tokenSet}
              required
              error={errors.token}
              hint={tokenSet ? "Saved. Leave blank to keep it; changing the address, CA or node clears it." : "Sent as Authorization: Bearer. " + STORED_HINT}
            />
          )}

          {isDigicert && (
            <SecretField
              infoId="cbsrc.ca.digicert_key"
              id="ca-api-key"
              label="CertCentral API key"
              value={apiKey}
              onChange={setApiKey}
              isSet={apiKeySet}
              required
              error={errors.apiKey}
              hint={apiKeySet ? "Saved. Leave blank to keep it; changing the address, CA or node clears it." : "Sent as the X-DC-DEVKEY header. " + STORED_HINT}
            />
          )}

          {isSectigo && (
            <>
              <Field infoId="cbsrc.ca.customer_uri" label="Sectigo customer URI" htmlFor="ca-sectigo-customer" required error={errors.customerUri}>
                <Input id="ca-sectigo-customer" data-testid="cloud-ca-sectigo-customer" value={customerUri} maxLength={128} autoComplete="off" spellCheck={false} placeholder="cst1152" onChange={(e) => setCustomerUri(e.target.value)} />
              </Field>
              <Field infoId="cbsrc.ca.sectigo_login" label="Sectigo user name" htmlFor="ca-sectigo-login" required error={errors.login}>
                <Input id="ca-sectigo-login" data-testid="cloud-ca-sectigo-login" value={login} maxLength={64} autoComplete="off" onChange={(e) => setLogin(e.target.value)} />
              </Field>
              <SecretField
                infoId="cbsrc.ca.sectigo_password"
                id="ca-sectigo-password"
                label="Sectigo password"
                value={password}
                onChange={setPassword}
                isSet={passwordSet}
                required
                error={errors.password}
                hint={passwordSet ? "Saved. Leave blank to keep it; changing the address, user, customer URI, CA or node clears it." : "Sent as the password header. " + STORED_HINT}
              />
            </>
          )}

          {onNode && (
            <Field
              infoId="cbsrc.ca.ca_pem"
              label={isAdcs ? "CA of the WinRM certificate (optional)" : "CA of the server certificate (optional)"}
              htmlFor="ca-ca-pem"
              error={errors.caPem}
              hint="PEM. Needed when the server's TLS certificate comes from a private CA; the node verifies it before signing in"
            >
              <Textarea id="ca-ca-pem" data-testid="cloud-ca-ca-pem" value={caPem} spellCheck={false} className="font-mono text-xs min-h-[72px]" placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setCaPem(e.target.value)} />
            </Field>
          )}

        </div>
        <DialogFooter>
          <Button variant="outline" className="cursor-pointer" onClick={onClose}>
            Cancel
          </Button>
          {onNode ? (
            <>
              <Button variant="outline" className="cursor-pointer" disabled={save.isPending} onClick={() => submit(false)} data-testid="cloud-ca-save">
                {pendingSave && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                Save
              </Button>
              <Button className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer" disabled={save.isPending} onClick={() => submit(true)} data-testid="cloud-ca-save-test">
                {pendingTest && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                Save and test
              </Button>
            </>
          ) : (
            <Button
              className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer"
              disabled={save.isPending || (isAwsCa && awsSources.length === 0)}
              onClick={() => submit(false)}
              data-testid="cloud-ca-save"
            >
              {save.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Save
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------- IdP dialog
function IdpDialog({
  teamId,
  row,
  source,
  takenNames,
  onClose,
}: {
  teamId: number;
  row: IdpRow;
  source: CbomSource | null;
  takenNames: string[];
  onClose: () => void;
}) {
  const invalidate = useInvalidate(teamId);
  const queryClient = useQueryClient();
  const provider = row.provider;
  const [name, setName] = useState(source?.name ?? uniqueName(row.defaultName, takenNames));
  const [tenantId, setTenantId] = useState(cfgString(source, "tenant_id"));
  const [clientId, setClientId] = useState(cfgString(source, "client_id"));
  const [baseUrl, setBaseUrl] = useState(cfgString(source, "base_url"));
  const [realm, setRealm] = useState(cfgString(source, "realm"));
  const [secret, setSecret] = useState("");
  const [errors, setErrors] = useState<Record<string, string | null>>({});
  const secretName = provider === "okta" ? "api_token" : "client_secret";
  const asksSecret = provider !== "adfs"; // backend kinds._idp_secrets: ADFS stores none
  const secretLabel = provider === "okta" ? "API token" : "Client secret";
  const secretSet = !!source?.secrets_set.includes(secretName);

  const save = useMutation({
    mutationFn: () => {
      const config: Record<string, unknown> = { provider };
      if (provider === "entra_id") Object.assign(config, { tenant_id: tenantId.trim().toLowerCase(), client_id: clientId.trim() });
      if (provider === "okta" || provider === "adfs") Object.assign(config, { base_url: baseUrl.trim() });
      if (provider === "keycloak") Object.assign(config, { base_url: baseUrl.trim(), realm: realm.trim(), client_id: clientId.trim() });
      const body = { name: name.trim(), config, secrets: asksSecret && secret ? { [secretName]: secret } : {} };
      return source
        ? updateCbomSource(teamId, source.id, { ...body, expected_version: source.row_version })
        : createCbomSource(teamId, { kind: "idp", ...body });
    },
    onSuccess: onClose,
    onError: (err) => {
      if (source && (httpStatus(err) === 409 || httpStatus(err) === 404)) onClose();
    },
    onSettled: () => {
      invalidate();
      refreshCreditBalance(queryClient); // a changed connection refunds the source's pending collect jobs
    },
  });

  const submit = () => {
    const next: Record<string, string | null> = { name: nameError(name) };
    if (provider === "entra_id") {
      next.tenant = GUID_RE.test(tenantId.trim()) ? null : "Enter the directory (tenant) ID, a GUID";
      next.client = clientId.trim() ? null : "Enter the application (client) ID";
    } else if (provider === "okta") {
      next.baseUrl = httpsUrlError(baseUrl, "Okta domain");
    } else if (provider === "adfs") {
      next.baseUrl = httpsUrlError(baseUrl, "ADFS server address");
    } else {
      next.baseUrl = httpsUrlError(baseUrl, "Keycloak base URL");
      next.realm = realm.trim() ? null : "Enter the realm";
      next.client = clientId.trim() ? null : "Enter the client ID";
    }
    // Signing keys come from the IdP's public metadata, so the secret is optional.
    next.secret = null;
    setErrors(next);
    if (Object.values(next).some(Boolean)) return;
    save.mutate();
  };

  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="sm:max-w-xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{source ? `Edit ${source.name}` : `Connect ${row.label}`}</DialogTitle>
          <DialogDescription>
            {provider === "entra_id"
              ? "ZeroShield reads this tenant's public OpenID and federation metadata: its signing keys and certificates. No permission is needed; the application ID is kept for API reads that are not built yet."
              : provider === "okta"
                ? "ZeroShield reads your Okta org's public OpenID metadata: its signing keys. No API token is needed or used yet."
                : provider === "adfs"
                  ? `ZeroShield reads your ADFS server's public OpenID metadata (${ADFS_OIDC_PATH}) and federation metadata (${ADFS_METADATA_PATH}): its token-signing keys and certificates. No permission is needed. The Windows servers you add are read for their certificate stores and TLS settings, nothing ADFS-specific.`
                  : "ZeroShield reads the realm's public OpenID and SAML metadata: its signing keys and certificates. The client ID is kept for API reads that are not built yet."}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <Field infoId="cbsrc.idp.name" label="Name" htmlFor="idp-name" required error={errors.name}>
            <Input id="idp-name" data-testid="cloud-idp-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />
          </Field>
          {provider === "entra_id" && (
            <Field infoId="cbsrc.idp.tenant" label="Directory (tenant) ID" htmlFor="idp-tenant" required error={errors.tenant}>
              <Input
                id="idp-tenant"
                className="font-mono text-sm"
                value={tenantId}
                maxLength={36}
                spellCheck={false}
                placeholder="00000000-0000-0000-0000-000000000000"
                onChange={(e) => setTenantId(e.target.value)}
              />
            </Field>
          )}
          {(provider === "okta" || provider === "keycloak" || provider === "adfs") && (
            <Field
              infoId="cbsrc.idp.base_url"
              label={provider === "okta" ? "Okta domain" : provider === "adfs" ? "ADFS server address" : "Base URL"}
              htmlFor="idp-base"
              required
              error={errors.baseUrl}
            >
              <Input
                id="idp-base"
                value={baseUrl}
                maxLength={512}
                spellCheck={false}
                placeholder={provider === "okta" ? "https://example.okta.com" : provider === "adfs" ? "https://adfs.example.com" : "https://sso.example.com"}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </Field>
          )}
          {provider === "keycloak" && (
            <Field infoId="cbsrc.idp.realm" label="Realm" htmlFor="idp-realm" required error={errors.realm}>
              <Input id="idp-realm" value={realm} maxLength={128} placeholder="corp" onChange={(e) => setRealm(e.target.value)} />
            </Field>
          )}
          {(provider === "entra_id" || provider === "keycloak") && (
            <Field infoId="cbsrc.idp.client" label={provider === "entra_id" ? "Application (client) ID" : "Client ID"} htmlFor="idp-client" required error={errors.client}>
              <Input id="idp-client" className="font-mono text-sm" value={clientId} maxLength={128} spellCheck={false} onChange={(e) => setClientId(e.target.value)} />
            </Field>
          )}
          {asksSecret && <SecretField
            infoId="cbsrc.idp.secret"
            id="idp-secret"
            label={secretLabel}
            value={secret}
            onChange={setSecret}
            isSet={secretSet}
            error={errors.secret}
            hint={secretSet ? "Saved. Leave blank to keep it; changing the address or IDs clears it." : `Optional. ${IDP_HOW}`}
          />}
        </div>
        <DialogFooter>
          <Button variant="outline" className="cursor-pointer" onClick={onClose}>
            Cancel
          </Button>
          <Button className="bg-blue-600 hover:bg-blue-700 text-white cursor-pointer" disabled={save.isPending} onClick={submit} data-testid="cloud-idp-save">
            {save.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
            Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------- SAML / OIDC metadata URLs
function MetadataUrls({
  teamId,
  sources,
  takenNames,
  onDelete,
  onTest,
  testing,
}: {
  teamId: number;
  sources: CbomSource[];
  takenNames: string[];
  onDelete: (s: CbomSource) => void;
  onTest: (s: CbomSource) => void;
  testing: number | null;
}) {
  const invalidate = useInvalidate(teamId);
  const [urls, setUrls] = useState<Record<MetadataProvider, string>>({ saml_metadata: "", oidc_discovery: "" });
  const [errors, setErrors] = useState<Partial<Record<MetadataProvider, string | null>>>({});

  const save = useMutation({
    mutationFn: ({ provider, url }: { provider: MetadataProvider; url: string }) => {
      let host = "idp";
      try {
        host = new URL(url).hostname;
      } catch {
        /* validated before; keep the fallback */
      }
      const name = uniqueName(`${provider === "saml_metadata" ? "saml" : "oidc"}-${host}`, takenNames);
      return createCbomSource(teamId, { kind: "idp", name, config: { provider, metadata_url: url } });
    },
    onSuccess: (_data, v) => setUrls((u) => ({ ...u, [v.provider]: "" })),
    onSettled: invalidate,
  });

  const submit = (provider: MetadataProvider) => {
    const url = urls[provider].trim();
    const error = httpsUrlError(url, "URL", 1000);
    const duplicate = sources.some((s) => s.config?.provider === provider && cfgString(s, "metadata_url") === url);
    setErrors((e) => ({ ...e, [provider]: error ?? (duplicate ? "This URL is already saved" : null) }));
    if (error || duplicate) return;
    save.mutate({ provider, url });
  };

  const input = (provider: MetadataProvider, label: string, placeholder: string, testId: string) => (
    <Field infoId={provider === "saml_metadata" ? "cbsrc.idp.saml_url" : "cbsrc.idp.oidc_url"} label={label} htmlFor={`idp-${provider}`} error={errors[provider]}>
      <div className="flex flex-wrap gap-2">
        <Input
          id={`idp-${provider}`}
          data-testid={`${testId}-url`}
          className="flex-1 min-w-[200px]"
          value={urls[provider]}
          maxLength={1000}
          spellCheck={false}
          placeholder={placeholder}
          onChange={(e) => setUrls((u) => ({ ...u, [provider]: e.target.value }))}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              submit(provider);
            }
          }}
        />
        <Button variant="outline" className="cursor-pointer" disabled={save.isPending} onClick={() => submit(provider)} data-testid={`${testId}-save`}>
          {save.isPending && save.variables?.provider === provider && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
          Save
        </Button>
      </div>
    </Field>
  );

  return (
    <div className="space-y-4">
      <p className="text-xs text-zinc-500">
        Public metadata is all ZeroShield reads: signing keys and their rotation. ZeroShield&apos;s cloud reads these URLs when you
        press Test and during each run; only public https addresses can be read.
      </p>
      {input("saml_metadata", "SAML metadata URL", "https://login.example.com/saml/metadata", "cloud-saml")}
      {input("oidc_discovery", "OIDC discovery URL", "https://login.example.com/.well-known/openid-configuration", "cloud-oidc")}
      {sources.length > 0 && (
        <ul className="space-y-1.5" data-testid="cloud-metadata-list">
          {sources.map((s) => (
            <li key={s.id} className="rounded-md border border-zinc-200 dark:border-zinc-800 px-3 py-2 space-y-1">
              <div className="flex items-center gap-2">
                <StatusBadge tone="zinc">{METADATA_LABEL[s.config?.provider as MetadataProvider] ?? (cfgString(s, "provider") || "Identity provider")}</StatusBadge>
                <Truncate
                  className="flex-1 min-w-0 font-mono text-xs text-zinc-700 dark:text-zinc-300"
                  text={cfgString(s, "metadata_url") || cfgString(s, "base_url") || s.name}
                />
                <Button
                  variant="outline"
                  size="sm"
                  className="cursor-pointer shrink-0"
                  disabled={testing === s.id}
                  onClick={() => onTest(s)}
                  data-testid={`cloud-metadata-test-${s.id}`}
                >
                  {testing === s.id && <Loader2 className="h-4 w-4 mr-1.5 animate-spin" />}
                  Test
                </Button>
                <Button variant="ghost" size="icon-sm" className="cursor-pointer shrink-0" aria-label={`Delete ${s.name}`} onClick={() => onDelete(s)}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
              <IdpTestLine source={s} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Last metadata read for an identity provider (the Test button reads it live). */
function IdpTestLine({ source }: { source: CbomSource }) {
  if (!source.last_test_status || source.last_test_status === "never") {
    return <span className="text-xs text-zinc-500">Not tested yet. Test reads the public metadata now.</span>;
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 text-xs text-zinc-500" data-testid={`idp-test-${source.id}`}>
      <TestStatusBadge status={source.last_test_status} />
      <span className="break-words">{source.last_test_summary}</span>
    </span>
  );
}
