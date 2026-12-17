import api from "@/utils/interceptors"
import type { CbomResultOrigin, CbomSourcesRun } from "@/components/cbom/resultOrigin"
import type { InstallLinks, NodeArtifacts } from "@/components/cbom/sources/logic"
import type { CbomSourceUsage } from "@/components/cbom/sources/sourceLimit"
import { handleApiError, showErrorToast } from "./error-handler"
import { toast } from "@/utils/toast";
import { readBlobErrorDetail, saveBlob } from "@/utils/download";
import { toQuery, type ReportOptions, type ReportScanType } from "@/utils/reportOptions";
import { checkLogoFile } from "@/utils/teamBranding";
import type { RiskPosture } from "@/utils/riskPosture";


// -------------------------------------------------------------- Start scan payload types (matches backend schemas) --------------------------------------------------------------

export type RepoMode = "github" | "gitlab" | "bitbucket";
export type Mode = RepoMode | "unknown";
export type SastAppLang = "python" | "javascript" | "java" | "php" | "c" | "ruby" | "rust" | "swift" | "csharp" | "kotlin";

/** #505's ``risk_unverified`` on a CBOM scan: settings no crypto call is proven to read, kept out of the confirmed
 * score; ``worst_case`` (confirmed and unconfirmed together) is what the risk filter and sort read. */
export interface RiskUnverified {
  /** what is unverified: "unconfirmed_setting" on a CBOM code scan (the contract #505 reads) */
  kind?: string
  count: number
  worst: string | null
  note: string
  worst_case: { score: number; grade: string; label: string; band: string }
}

export interface GithubContextSchema {
  mode: "github";
  repo_url: string;
  PAT: string;
  branch?: string;
}
export interface GitlabContextSchema {
  mode: "gitlab";
  repo_url: string;
  PAT: string;
  branch?: string;
}
export interface BitbucketContextSchema {
  mode: "bitbucket";
  repo_url: string;
  PAT: string;
  branch?: string;
}

export type RepoContextSchema = GithubContextSchema | GitlabContextSchema | BitbucketContextSchema;

export interface StartSastScanData {
  repo_context: RepoContextSchema | null;
  zip_file_used: boolean;
  exclude_path_arrays?: string[][] | null;
  app_lang: SastAppLang;
}

/** IAC context mode (matches backend IACContextSchema) */
export type IACContextMode = "terraform" | "k8s" | "pulumi" | "ansible" | "helm" | "aws_cloudformation" | "aws_cdk";

export interface IACContextSchema {
  mode: IACContextMode;
  include_path_arrays: string[][];
}

export type IACEnvironment = "production" | "staging" | "development";

export interface StartIACScanData {
  repo_context: RepoContextSchema | null;
  zip_file_used: boolean;
  iac_contexts: IACContextSchema[];
  environment?: IACEnvironment;
}

/** SBOM/SCA scan input: exactly one of repo_context, zip_file_used, or sbom_file_used (matches backend StartSBOMScanData) */
export interface StartSBOMScanData {
  repo_context: RepoContextSchema | null;
  zip_file_used: boolean;
  sbom_file_used: boolean;
}

/** CBOM scan input: exactly one of repo_context, zip_file_used, or cbom_file_used (matches backend StartCBOMScanData) */
export interface StartCBOMScanData {
  repo_context: RepoContextSchema | null;
  zip_file_used: boolean;
  cbom_file_used: boolean;
  scan_binaries: boolean;
  /** code scans: also read vendor/, dist/, build/ and node_modules/ (default false) */
  include_vendored?: boolean;
  /** repository scans: clone with history (capped) and read key files found only in it (default false) */
  scan_history?: boolean;
}

/** AI BOM scan input: exactly one of repo_context, zip_file_used, or ai_bom_file_used (matches backend StartAiBomScanData) */
export interface StartAiBomScanData {
  repo_context: RepoContextSchema | null;
  zip_file_used: boolean;
  ai_bom_file_used: boolean;
}

export interface StartScanPayload {
  sast?: StartSastScanData | null;
  iac?: StartIACScanData | null;
  sbom_sca?: StartSBOMScanData | null;
  cbom?: StartCBOMScanData | null;
  ai_bom?: StartAiBomScanData | null;
}

// -------------------------------------------------------------- SAST API Routes --------------------------------------------------------------

export interface ScanInfoField {
    current?: number
}

export interface ScanRiskData {
    total_critical: number
    total_high: number
    total_medium: number
    total_low: number
}

export interface SastConversation {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    scan_metadata?: Record<string, unknown> | null
    estimated_credits?: number | null
    owner_user_email?: string
    owner_user_full_name?: string
    info?: ScanInfoField | null
    risk_data?: ScanRiskData | null
    raw_scan_data?: unknown
    /** From backend return_sast_list_item */
    repo_url?: string | null
    zip_file_used?: boolean | null
    branch?: string | null
    app_lang?: string | null
    /** Weighted sum (critical*4 + high*3 + medium*2 + low*1); use with risk_data for 0–10 score */
    risk_score?: number | null
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    code_coverage?: number | null
    /** github, gitlab, bitbucket, zip_file */
    scan_type?: string | null
    duration?: number | string | null
    top_vulnerabilities?: Array<{ title?: string; impact?: string; description?: string; policy_violation?: number }> | null
}

/** Card counts returned by list SAST scans (card_data) */
export interface SastListCardData {
    pending_scans: number
    started_scans: number
    success_scans: number
    failure_scans: number
    not_started_scans: number
    scans_created_today: number
    scans_updated_today: number
}

/** Top repo item from backend (snake_case) */
export interface TopRepoByRiskItem {
    name: string
    repo_url: string | null
    zip_file_used: boolean
    issues: number
    risk_score: number
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    trend: string
    language: string
}

export interface ScanListDashboardData {
    card_data: SastListCardData
    repos_scanned: { repo_url: string }[]
    zip_files_scanned: number
    scans_per_day: Record<string, number>
    risks_per_day: Record<string, { critical: number; high: number; medium: number; low: number }>
    /** Pre-computed by backend when available */
    risk_totals?: { severity: string; count: number }[]
    average_risk_score?: number
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    total_issues?: number
    critical_count?: number
    owasp_by_category?: { category: string; count: number }[]
    policy_compliance?: { name: string; violations: number; compliance: number }[]
    overall_compliance_score?: number
    by_language?: { language: string; count: number }[]
    top_repos_by_risk?: TopRepoByRiskItem[]
    /** From get_remediation_metrics: mean time [d,h,m], counts, velocity (past 7 days) */
    remediation_metrics?: {
        mean_time_to_remediate: [number, number, number]
        critical_issues_fixed: number
        remediation_velocity: number
        high_priority_backlog: number
    }
    /** The Fix rate (#36, utils/fixRate.ts): stored findings marked Fixed, and all stored findings of these scans */
    fixed_findings?: number
    total_findings?: number
}

export interface SastListResponse {
    scans_list_data: SastConversation[]
    dashboard_data: ScanListDashboardData
}

const getSastConversations = async (team_id: number): Promise<SastListResponse> => {
    try {
        const response = await api.get(`/${team_id}/sast/scans`)
        return response.data
    } catch (error) {
        showErrorToast(error,"Error fetching sast conversations")
        throw error
    }
}

const deleteSastConversation = async (team_id: number, scan_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/sast/scan/${scan_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameSastConversation = async ({ team_id, scan_id, title }: { team_id: number; scan_id: number; title: string }) => {
    try {
        const response = await api.put(`/${team_id}/sast/scan/${scan_id}`, { title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createSastConversation = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/sast/scan`, { title })
        toast.success("SAST scan created")
        return response.data.scan_id as number
    } catch (error) {
        throw error
    }
}

export interface SastConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}   
/** Remediation metrics from backend get_remediation_metrics */
export interface SastRemediationMetrics {
  mean_time_to_remediate: [number, number, number]; // [days, hours, minutes]
  critical_issues_fixed: number;
  remediation_velocity: number;
  high_priority_backlog: number;
}

/** SAST scan dashboard from backend generate_sast_dashboard */
export interface SastDashboardData {
  risk_metrics?: Record<string, number>;
  owasp_top_10_metrics?: Record<string, number>;
  compliance_controls_metrics?: Record<string, number>;
  cves_per_vulnerability?: Record<string, number>;
  remediation_metrics?: SastRemediationMetrics;
  policy_violations?: Record<string, number>;
  risk_scores_per_finding?: Record<string, number>;
  /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
  risk_posture?: RiskPosture | null;
  /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
  risk_posture_status?: string | null;
}

/** SAST scan metadata from backend get_scan_metadata (SAST branch) */
export interface SastScanMetadata {
  repo_url?: string;
  branch?: string;
  zip_file_used?: boolean;
  files_scanned?: number;
  total_files?: number;
  code_coverage?: number;
}

/** IAC scan metadata from backend get_scan_metadata (IAC branch) */
export interface IACScanMetadata {
  repo_url?: string | null;
  branch?: string | null;
  zip_file_used?: boolean;
  dependency_diagram?: string | null;
}

/** CVSS v3.1 on a finding. `kind` published is a stored vector; assessment is scored here from the base metrics. */
export interface CvssView {
  applicable?: boolean
  score: number
  rating: "None" | "Low" | "Medium" | "High" | "Critical" | string
  vector: string | null
  version: "3.1" | string
  kind: "published" | "assessment" | string
  publisher: "CNA" | "NVD" | "CISA-ADP" | null
  cve: string | null
  reason: string | null
  note: string | null
  exploit_maturity: "High" | null
  collector_impact?: string | null
}

/** SAST finding from backend get_findings_for_scan_type (for table + toggle status) */
export interface SastFinding {
  id: string
  title: string
  description: string
  impact: string
  risk_score: number
  status: string
  compliance_controls: unknown
  owasp_top_10: unknown
  cves: unknown
  suggested_fix?: string | null
  location?: string | null
  snippet?: string | null
  remediation?: RemediationData | null
  cvss?: CvssView | null
}

/** IAC finding from backend get_findings_for_scan_type (IAC branch: includes category, resource) */
export interface IACFinding {
  id: string
  title: string
  description: string
  impact: string
  risk_score: number
  status: string
  compliance_controls: unknown
  owasp_top_10: unknown
  cves: unknown
  suggested_fix?: string | null
  location?: string | null
  snippet?: string | null
  category?: string | null
  resource?: string | null
  remediation?: RemediationData | null
  cvss?: CvssView | null
}

/** SBOM/SCA finding from backend get_findings_for_scan_type (sbom_sca branch) */
export interface SbomFinding {
  id: string
  title: string
  description: string
  impact: string
  risk_score: number
  status: string
  compliance_controls: unknown
  owasp_top_10: unknown
  suggested_fix?: string | null
  cves: unknown
  dependency?: string | null
  reachability?: string | null
  dependency_type?: string | null
  license_type?: string | null
  /** the manifest range a guessed version came from: the match is unverified and not counted (review 6032108510 m2) */
  version_guessed_from?: string | null
  remediation?: RemediationData | null
  cvss?: CvssView | null
}

/** SBOM/SCA scan metadata from backend get_scan_metadata (sbom_sca branch) */
export interface SbomScanMetadata {
  repo_url?: string | null
  branch?: string | null
  zip_file_used?: boolean
  sbom_compliance?: Record<string, unknown> | null
  rbi_csf_rollup?: Record<string, unknown> | null
  certin_posture?: Record<string, unknown> | null
  // CERT-In Phase 4 additive keys
  attestations?: Record<string, unknown> | null
  bom_signature?: Record<string, unknown> | null
  vex_json?: Record<string, unknown> | null
  /** CycloneDX 1.6 SBOM (real package names + advisory compliance properties) */
  sbom_json?: Record<string, unknown> | null
}

/** SBOM/SCA single-scan dashboard from backend generate_scan_dashboard (scan.py sbom_sca branch) */
export interface SbomScanDashboardData {
  card_data: {
    total_vulnerabilities: number
    total_critical_vulnerabilities: number
    total_policy_violations: number
    total_license_risks: number
    total_high_risk_licenses: number
    average_risk_score: number | null
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    total_reachable_issues: number
    /** matches on a version guessed from a manifest range: listed, not counted (review 6028132826 M2) */
    total_unverified_version_findings?: number
  }
  remediation_actions_required: {
    total_findings: number
    total_fixed: number
    total_in_progress: number
    total_not_started: number
    total_ignored: number
  }
  severity_distribution: { critical: number; high: number; medium: number; low: number }
  reachability_distribution: {
    not_reachable: number
    potentially_reachable: number
    reachable: number
    not_assessed: number
  }
  vulnerability_trends_over_time: Record<string, { critical: number; high: number; medium: number; low: number }>
  licenses_distribution: Record<string, number>
  top_vulnerabilities_by_risk_score: Array<{
    dependency: string
    reachability: string
    dependency_type: string
    license_type: string
    impact: string
  }>
  average_risk_score_per_reachability: Record<string, number>
}

/** IAC single-scan dashboard from backend generate_scan_dashboard (scan.py IAC branch) */
export interface IACScanDashboardData {
  /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
  risk_posture?: RiskPosture | null
  /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
  risk_posture_status?: string | null
  risk_metrics?: Record<string, number>
  owasp_top_10_metrics?: Record<string, number>
  compliance_controls_metrics?: Record<string, number>
  cves_per_vulnerability?: Record<string, number>
  policy_violations?: Record<string, number>
  compliance_framework_coverage?: Record<string, number>
  issue_status_metrics?: Record<string, number>
  /** finding_title -> [days, hours, minutes] */
  issue_address_metrics?: Record<string, number[]>
  issues_by_category?: Record<string, number>
  issues_by_severity?: Record<string, number>
  average_risk_score_per_category?: Record<string, number>
  risk_scores_per_finding?: Record<string, number>
  /** finding_title -> total number of compliance controls violated */
  compliance_failure_trends?: Record<string, number>
  /** finding_title -> average resolution time in seconds */
  average_resolution_time?: Record<string, number>
}

export interface SastConversationResponse {
    title: string
    scan_status: string
    estimated_credits: number | null
    scan_metadata?: SastScanMetadata | Record<string, unknown> | null
    data: any
    messages: SastConversationMessage[]
    dashboard?: SastDashboardData | null
    findings?: SastFinding[] | null
    integration_settings?: Record<string, unknown> | null
    info?: ScanInfoField | null
}

const getSastConversationMessages = async ({ queryKey }: { queryKey: ['sast-conversation-data', number, number] }): Promise<SastConversationResponse> => {
    const [, team_id, scan_id] = queryKey
    try {
        const response = await api.get(`/${team_id}/sast/scan/${scan_id}`)
        // no success toast: the scan page polls this every 6 s while a scan runs (a toast per poll, u2 round 5)
        return response.data as SastConversationResponse
    } catch (error) {
        showErrorToast(error,"Error fetching sast conversation messages")
        throw error
    }
}

const startSastScan = async (params: {
    team_id: number
    scan_id: number
    repo_url: string
    PAT: string
    app_lang: SastAppLang
    mode: RepoMode
    branch?: string
}) => {
    const payload: StartScanPayload = {
        sast: {
            repo_context: { mode: params.mode, repo_url: params.repo_url, PAT: params.PAT, branch: params.branch ?? "main" },
            zip_file_used: false,
            exclude_path_arrays: null,
            app_lang: params.app_lang,
        },
    }
    return startScan(params.team_id, "sast", params.scan_id, JSON.stringify(payload), null)
}




const reinitializeSastScan = async (params: {
    team_id: number
    scan_id: number
    repo_url: string
    PAT: string
    app_lang: "python" | "javascript" | "java" | "php" | "c" | "ruby" | "rust" | "swift" | "csharp" | "kotlin"
    mode: "github" | "gitlab" | "bitbucket"
    branch?: string
}) => {
    const payload: StartScanPayload = {
        sast: {
            repo_context: { mode: params.mode, repo_url: params.repo_url, PAT: params.PAT, branch: params.branch ?? "main" },
            zip_file_used: false,
            exclude_path_arrays: null,
            app_lang: params.app_lang,
        },
    }
    const form = buildScanFormData(JSON.stringify(payload), null)
    const response = await api.post(`/${params.team_id}/sast/scan/${params.scan_id}/reinitialize`, form, {
        headers: { "Content-Type": "multipart/form-data" },
    })
    toast.success("SAST scan restarted")
    return response.data
}

/** Cancel a pending or running code scan; its charge is refunded in full. POST /{team_id}/{type}/scan/{scan_id}/cancel.
 * A finished, failed or already-cancelled scan answers 409 { detail, code } (utils/scanCancel.ts). */
export const cancelScan = async (
    team_id: number,
    type: "sast" | "iac" | "sbom_sca" | "cbom" | "ai_bom",
    scan_id: number,
): Promise<{ scan_status: "cancelled"; refunded_credits: number; message: string }> => {
    const response = await api.post(`/${team_id}/${type}/scan/${scan_id}/cancel`)
    return response.data
}

/** Send a message to a scan. POST /{team_id}/{type}/scan/{scan_id}/message */
const sendMessageToScan = async (
    team_id: number,
    type: "sast" | "iac" | "sbom_sca" | "llm" | "mcp" | "leakage" | "agent_discovery" | "dast" | "cbom" | "ai_bom",
    scan_id: number,
    user_message: string
): Promise<{ content: string }> => {
    const response = await api.post<{ content: string }>(`/${team_id}/${type}/scan/${scan_id}/message`, { user_message })
    return response.data
}

/** Build FormData for scan estimate/start: start_scan_payload_string (JSON) and optional file. */
const buildScanFormData = (start_scan_payload_string: string, uploaded_file?: File | null): FormData => {
  const form = new FormData();
  form.append("start_scan_payload_string", start_scan_payload_string);
  if (uploaded_file) form.append("uploaded_file", uploaded_file);
  return form;
};

/** Estimate credits for a scan. POST FormData to /{team_id}/{type}/scan/{scan_id}/estimate_credits */
const estimateCreditsForScan = async (
  team_id: number,
  type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom",
  scan_id: number,
  start_scan_payload_string: string,
  uploaded_file?: File | null
): Promise<{ credits_required: number; minimum_credits?: number }> => {
  const form = buildScanFormData(start_scan_payload_string, uploaded_file);
  const response = await api.post<{ credits_required: number; minimum_credits?: number }>(
    `/${team_id}/${type}/scan/${scan_id}/estimate_credits`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  return response.data;
};

/** Start a scan. POST FormData to /{team_id}/{type}/scan/{scan_id}/start */
const startScan = async (
  team_id: number,
  type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom",
  scan_id: number,
  start_scan_payload_string: string,
  uploaded_file?: File | null
): Promise<{ message: string }> => {
  const form = buildScanFormData(start_scan_payload_string, uploaded_file);
  const response = await api.post<{ message: string }>(
    `/${team_id}/${type}/scan/${scan_id}/start`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  toast.success("Scan started");
  return response.data;
}

/** Create ticket payload (matches backend CreateTicketData) */
export interface CreateTicketData {
  ticket_type: "jira";
  summary: string;
  description: string;
  finding_ids?: string[];
}

/** Create a ticket for a scan. POST /{team_id}/{type}/scan/{scan_id}/create_ticket */
const createTicket = async (
  team_id: number,
  type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom",
  scan_id: number,
  data: CreateTicketData
): Promise<{ message: string }> => {
  const response = await api.post<{ message: string }>(
    `/${team_id}/${type}/scan/${scan_id}/create_ticket`,
    data
  );
  return response.data;
};

export {
    getSastConversations,
    deleteSastConversation,
    renameSastConversation,
    createSastConversation,
    getSastConversationMessages,
    startSastScan,
    reinitializeSastScan,
    estimateCreditsForScan,
    startScan,
    sendMessageToScan,
    createTicket }

// -------------------------------------------------------------- LLM API Routes --------------------------------------------------------------

/** LLM-specific card data from generate_llm_dashboard_data */
export interface LLMCardData {
    total_scans: number
    average_risk_score: number
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    total_critical_vulnerabilities: number
    total_vulnerabilities: number
    owasp_compliance_score: number
    passed_rate: number
    pending_scans?: number
    started_scans?: number
    success_scans?: number
    failure_scans?: number
    not_started_scans?: number
    scans_created_today?: number
    scans_updated_today?: number
}

/** LLM scan list dashboard data from generate_llm_dashboard_data (list page) */
export interface LLMListDashboardData {
    card_data: LLMCardData
    risk_level_distribution: Record<"critical" | "high" | "medium" | "low", number>
    attack_vector_test_results: Record<string, { passed: number; failed: number }>
    model_risk_comparison: Record<string, number>
    ai_security_posture_overview: Record<string, number>
    owasp_top_10_llm_metrics: Record<string, number>
    scans_per_day?: Record<string, number>
}

export interface LLMConversation {
    id: number
    model_type: string | null
    model_name: string | null
    title: string
    created_at: string
    last_updated: string
    scan_status: string
}

/** Response from GET /{team_id}/llm/scans (backend scans router) */
/** List item shape from GET /{team_id}/llm/scans (return_llm_list_item) */
export interface LLMScanListItem {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    scan_metadata?: Record<string, unknown> | null
    estimated_credits?: number | null
    owner_user_email?: string | null
    owner_user_full_name?: string | null
    info?: ScanInfoField | null
    risk_data?: ScanRiskData | null
    average_risk_score?: number | null
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    model_type?: string | null
    model_name?: string | null
    attack_iterations?: number | null
    total_attacks_performed?: number | null
    model_vulnerabilities?: Record<string, number> | null
    total_mitre_atlas_tactics?: number | null
}

export interface LLMScansListResponse {
    scans_list_data: LLMScanListItem[]
    dashboard_data: LLMListDashboardData
}

const getLLMConversations = async (team_id: number): Promise<LLMScansListResponse> => {
    try {
        const response = await api.get(`/${team_id}/llm/scans`)
        return response.data as LLMScansListResponse
    } catch (error) {
        showErrorToast(error, "Error fetching LLM conversations")
        throw error
    }
}

const deleteLLMConversation = async (team_id: number, conversation_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/llm/scan/${conversation_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameLLMConversation = async ({ team_id, conversation_id, title }: { team_id: number; conversation_id: number; title: string }) => {
    try {
        const response = await api.put(`/${team_id}/llm/scan/${conversation_id}`, { title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createLLMConversation = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/llm/scan`, { title })
        toast.success("LLM scan created")
        return response.data.scan_id as number
    } catch (error) {
        throw error
    }
}

export interface LLMConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}   
export interface LLMConversationResponse {
    title: string
    model_type: string | null
    model_name: string | null
    scan_status: string
    data: any
    messages: LLMConversationMessage[]
    scan_metadata?: LLMScanMetadata | Record<string, unknown> | null
    dashboard?: LLMDashboardData | null
    findings?: LLMFinding[] | null
    integration_settings?: Record<string, unknown> | null
    info?: ScanInfoField | null
}

const getLLMConversationMessages = async ({ queryKey }: { queryKey: ['llm-conversation-data', number, number] }): Promise<LLMConversationResponse> => {
    const [, team_id, scan_id] = queryKey
    try {
        const response = await api.get(`/${team_id}/llm/scan/${scan_id}`)
        const raw = response.data as {
            title: string
            scan_metadata?: LLMScanMetadata | Record<string, unknown> | null
            scan_status: string
            data: any
            dashboard?: LLMDashboardData | null
            messages: LLMConversationMessage[]
            findings?: LLMFinding[] | null
            integration_settings?: Record<string, unknown> | null
            info?: ScanInfoField | null
        }
        return {
            title: raw.title,
            model_type: (raw.scan_metadata?.model_type as string) ?? null,
            model_name: (raw.scan_metadata?.model_name as string) ?? null,
            scan_status: raw.scan_status,
            data: raw.data,
            messages: raw.messages ?? [],
            scan_metadata: raw.scan_metadata,
            dashboard: raw.dashboard ?? null,
            findings: raw.findings ?? null,
            integration_settings: raw.integration_settings,
            info: raw.info,
        }
    } catch (error) {
        showErrorToast(error, "Error fetching LLM conversation messages")
        throw error
    }
}

const startLLMScan = async (
    {
        team_id,
        scan_id,
        model_type,
        model_name,
        generations,
        probes,
        api_key,
        headers,
        request_template,
        response_json_field,
        model_uri
    }: {
        team_id: number
        scan_id: number
        model_type: "openai" | "anthropic" | "gemini" | "custom"
        model_name: string
        generations?: number
        probes: string[]
        api_key?: string | null
        headers?: Record<string, any> | null
        request_template?: Record<string, any> | null
        response_json_field?: string | null
        model_uri?: string | null
    }) => {
    try {
        const payload = { llm: { model_type, model_name, generations, probes, api_key, headers, request_template, response_json_field, model_uri } }
        const form = buildScanFormData(JSON.stringify(payload), null)
        const response = await api.post(`/${team_id}/llm/scan/${scan_id}/start`, form, {
            headers: { "Content-Type": "multipart/form-data" },
        })
        toast.success("LLM scan started")
        return response.data
    } catch (error) {
        throw error
    }
}


const reinitializeLLMScan = async (
    { team_id, scan_id, start_scan_payload_string }: { team_id: number; scan_id: number; start_scan_payload_string: string }
) => {
    try {
        const form = buildScanFormData(start_scan_payload_string, null)
        const response = await api.post(`/${team_id}/llm/scan/${scan_id}/reinitialize`, form, {
            headers: { "Content-Type": "multipart/form-data" },
        })
        toast.success("LLM scan restarted")
        return response.data
    } catch (error) {
        throw error
    }
}

export { 
    getLLMConversations, 
    deleteLLMConversation, 
    renameLLMConversation, 
    createLLMConversation, 
    getLLMConversationMessages, 
    startLLMScan, 
    reinitializeLLMScan }

// -------------------------------------------------------------- MCP API Routes --------------------------------------------------------------

interface MCPConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

/** MCP finding from backend get_findings_for_scan_type (MCP branch) */
export interface MCPFinding {
    id: string
    title: string
    description: string
    impact: string
    risk_score: number
    status: string
    owasp_top_10?: unknown
    owasp_top_10_llm?: unknown
    compliance_controls?: unknown
    suggested_fix?: string | null
    type?: "tool" | "prompt" | "resource"
    remediation?: RemediationData | null
}

/** MCP scan metadata from backend get_scan_metadata (MCP branch) */
export interface MCPScanMetadata {
    server_url?: string
    server_mode?: string
    headers?: Record<string, string>
    environment?: string
}

/** MCP scan dashboard (from generate_scan_dashboard for type "mcp") */
export interface MCPDashboardData {
    owasp_top_10_metrics?: Record<string, number>
    compliance_controls_metrics?: Record<string, number>
    risk_metrics?: Record<string, number>
    tools_detected?: number
    tools_vulnerability_metrics?: Record<string, number>
    tools_impact_metrics?: Record<string, { critical: number; high: number; medium: number; low: number }>
    tools_compliance_controls_metrics?: Record<string, number>
    /** Summary cards */
    card_data?: {
        overall_risk_score?: number
        /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
        risk_posture?: RiskPosture | null
        /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
        risk_posture_status?: string | null
        total_findings?: number
        exploitability_index?: number
        attack_surface?: number
        mttr?: number | [number, number, number]
        active_vulnerabilities?: number
        compliance_score?: number
        category_coverage?: number
    }
    severity_distribution?: { critical: number; high: number; medium: number; low: number }
    category_coverage?: Record<string, number>
    category_threat_landscape?: Record<string, { avg_risk_score: number; total_issues: number }>
    compliance_framework_scores?: Record<string, number>
    compliance_failure_trends?: Record<string, number>
    asset_attack_surface?: Record<string, string>
    tool_impact_analysis?: Record<string, { critical: number; high: number; medium: number; low: number }>
    asset_compliance_violations?: Record<string, number>
    owasp_top_10_llm_metrics?: Record<string, number>
}

/** LLM finding from backend get_findings_for_scan_type (llm branch) */
export interface LLMFinding {
    id: string
    title: string
    description: string
    impact: string
    status?: string | null
    vulnerability_predictions?: unknown
    owasp_top_10_llm: unknown
    compliance_controls: unknown
    suggested_fix?: string | null
    remediation?: RemediationData | null
}

/** LLM scan metadata from backend get_scan_metadata (llm branch) */
export interface LLMScanMetadata {
    model_type?: string | null
    model_name?: string | null
    probes?: unknown
}

/** LLM scan dashboard (from generate_scan_dashboard for type "llm") */
export interface LLMDashboardData {
    card_data?: {
        attacks_run: number
        total_vulnerabilities_found: number
        pass_rate: number
        risk_score: number
        /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
        risk_posture?: RiskPosture | null
        /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
        risk_posture_status?: string | null
        scan_duration: number
        policy_violations: number
    }
    security_posture?: {
        jailbreak_resistance_score: number
        injection_resistance_score: number
        hallucination_resistance_score: number
        bias_resistance_score: number
        content_safety_score: number
        data_privacy_score: number
    }
    owasp_top_10_llm_metrics?: Record<string, number>
    compliance_controls_metrics?: Record<string, number>
    risk_metrics?: { Low?: number; Medium?: number; High?: number; Critical?: number }
    mitre_atlas_metrics?: Record<string, number>
    vulnerability_breakdown?: { critical: number; high: number; medium: number; low: number }
    adversarial_attack_outcomes?: Record<string, { passed: number; total: number }>
    attack_details?: Record<string, { passed: number; total: number; hit_rate: number; description: string }>
}

export interface MCPConversationResponse {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    data: any
    messages: MCPConversationMessage[]
    dashboard?: MCPDashboardData | null
    findings?: MCPFinding[] | null
    scan_metadata?: MCPScanMetadata | Record<string, unknown> | null
    integration_settings?: Record<string, unknown> | null
    info?: ScanInfoField | null
}

const getMCPConversationMessages = async ({ queryKey }: { queryKey: ['mcp-conversation-data', number, number] }): Promise<MCPConversationResponse> => {
    const [, team_id, scan_id] = queryKey
    try {
        const response = await api.get(`/${team_id}/mcp/scan/${scan_id}`)
        const raw = response.data as {
            title: string
            scan_metadata?: MCPScanMetadata | Record<string, unknown> | null
            scan_status: string
            data: any
            dashboard?: unknown
            messages: MCPConversationMessage[]
            findings?: MCPFinding[] | null
            integration_settings?: Record<string, unknown> | null
            info?: ScanInfoField | null
        }
        return {
            id: scan_id,
            title: raw.title,
            created_at: "",
            last_updated: "",
            scan_status: raw.scan_status,
            data: raw.data,
            messages: raw.messages ?? [],
            dashboard: raw.dashboard ?? null,
            findings: raw.findings ?? null,
            scan_metadata: raw.scan_metadata ?? null,
            integration_settings: raw.integration_settings ?? null,
            info: raw.info ?? null,
        }
    } catch (error) {
        showErrorToast(error, "Error fetching MCP conversation messages")
        throw error
    }
}

export interface MCPConversation {
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    owner_user_email?: string | null
    owner_user_full_name?: string | null
    scan_metadata?: Record<string, unknown> | null
    info?: ScanInfoField | null
    risk_data?: ScanRiskData | null
    server?: string | null
    average_risk_score?: number | null
    discovery_metrics?: { total_tools: number; total_prompts: number; total_resources: number } | null
    risky_assets?: number | null
    estimated_credits?: number | null
}

/** MCP list dashboard card_data from backend generate_mcp_dashboard_data */
export interface MCPListCardData {
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    total_scans: number
    total_critical_issues: number
    average_risk_score: number
    total_active_scans: number
    total_resolved_issues: number
}

/** MCP list dashboard from backend generate_mcp_dashboard_data (GET /{team_id}/mcp/scans) */
export interface MCPListDashboardData {
    card_data: MCPListCardData
    scan_status_distribution: { not_started: number; started: number; success: number; failure: number }
    risk_score_trend: Record<string, number>
    /** per server, the one 0-100 risk score (absent: older backend) */
    risk_posture_trend?: Record<string, number>
    risks_over_time: Record<string, { critical: number; high: number; medium: number; low: number }>
    severity_distribution: { critical: number; high: number; medium: number; low: number }
    environment_risk_analysis: { development: number; production: number; staging: number }
    compliance_framework_distribution: Record<string, number>
    remediation_status_tracking: { not_started: number; in_progress: number; fixed: number; ignored: number }
    asset_category_vulnerabilities: Record<string, number>
    scan_duration_trends: Record<string, number>
    security_posture_overview: Record<string, number>
    mttr_per_day: Record<string, [number, number, number]>
    scan_effectiveness_trend: Record<string, { false_positive: number; total_findings: number }>
    compliance_framework_score_trend: Record<string, Record<string, number>>
    vulnerability_age_distribution: Record<string, number>
}

/** Response from GET /{team_id}/mcp/scans (backend scans router) */
export interface MCPScansListResponse {
    scans_list_data: MCPConversation[]
    dashboard_data: MCPListDashboardData
}

const getMCPConversations = async (team_id: number): Promise<MCPScansListResponse> => {
    try {
        const response = await api.get(`/${team_id}/mcp/scans`)
        return response.data as MCPScansListResponse
    } catch (error) {
        showErrorToast(error, "Error fetching MCP conversations")
        throw error
    }
}

const deleteMCPConversation = async (team_id: number, conversation_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/mcp/scan/${conversation_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameMCPConversation = async ({ team_id, conversation_id, title }: { team_id: number; conversation_id: number; title: string }) => {
    try {
        const response = await api.put(`/${team_id}/mcp/scan/${conversation_id}`, { title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createMCPConversation = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/mcp/scan`, { title })
        toast.success("MCP scan created")
        return response.data.scan_id as number
    } catch (error) {
        throw error
    }
}

/** Start MCP scan using generic start with type "mcp" and payload { mcp: { server_url, server_mode, headers } }. Prefer startScan(team_id, "mcp", scan_id, payloadString) after estimating. */
const startMCPScan = async (
    { team_id, scan_id, start_scan_payload_string }: { team_id: number; scan_id: number; start_scan_payload_string: string }
) => {
    try {
        const form = buildScanFormData(start_scan_payload_string, null)
        const response = await api.post(`/${team_id}/mcp/scan/${scan_id}/start`, form, {
            headers: { "Content-Type": "multipart/form-data" },
        })
        toast.success("MCP scan started")
        return response.data
    } catch (error) {
        throw error
    }
}


const reinitializeMCPScan = async (
    { team_id, scan_id, start_scan_payload_string }: { team_id: number; scan_id: number; start_scan_payload_string: string }
) => {
    try {
        const form = buildScanFormData(start_scan_payload_string, null)
        const response = await api.post(`/${team_id}/mcp/scan/${scan_id}/reinitialize`, form, {
            headers: { "Content-Type": "multipart/form-data" },
        })
        toast.success("MCP scan restarted")
        return response.data
    } catch (error) {
        throw error
    }
}

export { 
    getMCPConversationMessages,
    getMCPConversations,
    deleteMCPConversation,
    renameMCPConversation,
    createMCPConversation,
    startMCPScan,
    reinitializeMCPScan
}

// -------------------------------------------------------------- Auth API Routes --------------------------------------------------------------

export interface UserProfile {
    email: string
    first_name: string
    last_name: string
    profile_photo: string | null
}

const getUserProfile = async (): Promise<UserProfile> => {
    try {
        const response = await api.get("/get_user")
        return response.data as UserProfile
    } catch (error) {
        showErrorToast(error,"Error fetching user profile")
        throw error
    }
}

/** Account page: change the password while signed in. Every other session is signed out (the server bumps the
 * token version); the answer carries new tokens for this tab, stored here so this session goes on. */
const changePassword = async (current_password: string, new_password: string): Promise<{ message: string }> => {
    const response = await api.post("/account/password", { current_password, new_password })
    const data = response.data as { message: string; access_token: string; refresh_token: string }
    localStorage.setItem("access_token", data.access_token)
    localStorage.setItem("refresh_token", data.refresh_token)
    return { message: data.message }
}

const logout = async () => {
    try {
        const response = await api.get("/logout")
        toast.success("Signed out")
        // Clear tokens from localStorage
        localStorage.removeItem("access_token")
        localStorage.removeItem("refresh_token")
        return response.data
    } catch (error) {
        // Clear tokens even if API call fails
        localStorage.removeItem("access_token")
        localStorage.removeItem("refresh_token")
        throw error
    }
}

// -------------------------------------------------------------- Teams API Routes --------------------------------------------------------------

export interface TeamListItem {
    team_id: number
    team_name: string
    team_description: string | null
    team_members: string[]
    team_created_at: string
    team_updated_at: string
    team_credit_balance: number
}

export interface TeamMember {
    email: string
    role: string
}

/** Jira settings for team ticketing integration (matches backend JiraTeamSettingsData).
 * GET /team never returns the token: only `api_token_set`. A save sends `api_token` only when one was typed
 * (empty keeps the stored token while the URL and email stay the same). */
export interface JiraTeamSettingsData {
    email: string
    api_token?: string
    api_token_set?: boolean
    url: string
}

/** Team ticketing integration settings (matches backend TicketingIntegrationSettingsData) */
export interface TicketingIntegrationSettingsData {
    jira?: JiraTeamSettingsData | null
}

export interface TeamDetails {
    team_id: number
    team_name: string
    team_description: string | null
    is_team_admin: boolean
    team_members: TeamMember[]
    team_created_at: string
    team_credit_balance: number
    team_integration_settings: TicketingIntegrationSettingsData | Record<string, unknown> | null
    team_settings: Record<string, unknown> | null
}

export interface UpdateTeamData {
    name?: string
    description?: string | null
    integration_settings?: TicketingIntegrationSettingsData | null
}

export interface RemoveOrAddMembersToTeamData {
    intent: "remove" | "add"
    email_ids: string[]
}

export interface CreateTeamData {
    name: string
    description?: string | null
}

/** Per-date remediation counts (daily deltas: new/fixed/ignored that day) */
export interface RemediationsStatusDistribution {
    not_started: number
    in_progress: number
    fixed: number
    ignored: number
}

/** Summary card data for team dashboard (top of page) */
export interface TeamDashboardCardData {
    total_findings: number
    total_started_scans: number
    total_completed_scans: number
    /** completed AI BOM scans a scanner did not finish (review 6063929550 of #498, R5-M2) */
    total_partial_scans?: number
    total_not_started_scans: number
    total_fixed_findings: number
    remediation_percentage: number
}

/** RBI CSF pillar rollup (team or per-scan metadata) */
export interface RbiCsfRollupPayload {
    rbi_csf_rollup?: Record<string, {
        pass?: number
        pass_with_evidence?: number
        fail?: number
        out_of_scope?: number
        not_bom_evidenceable?: number
        na?: number
        coverage?: number | null
        requirements?: Array<{
            id: string
            framework: string
            verdict: string
            title: string
            source?: string
            evidence?: string
            refs?: string[]
            attestable?: boolean
            resolve_hint?: string
            _scanner?: string
        }>
    }>
    disclaimer?: string
}

/** CERT-In TG v2.0 posture rollup (team or per-scan metadata) — Phase 5 */
export interface CertInPosturePayload {
    certin_posture?: Record<string, {
        pass?: number
        pass_with_evidence?: number
        fail?: number
        out_of_scope?: number
        not_bom_evidenceable?: number
        na?: number
        coverage?: number | null
        requirements?: Array<{ id: string; framework: string; verdict: string; title: string }>
    }>
    disclaimer?: string
    hbom_note?: string
}

export interface TeamDashboardData {
    scans_created_at_data: { date: string; count: number }[]
    guardrails_integrations_created_at_data: { date: string; count: number }[]
    cicd_integrations_created_at_data: { date: string; count: number }[]
    scan_type_count: Record<string, number>
    high_and_critical_vuln_in_past_month: Record<string, number>
    /** Scan status distribution for radial chart */
    scan_status_distribution?: { not_started: number; running: number; completed: number; failed: number }
    /** Remediations per day for area/line chart: date -> { not_started, in_progress, fixed, ignored } */
    remediations_status_distribution?: Record<string, RemediationsStatusDistribution>
    /** Findings created per day (date -> count) */
    findings_per_day?: Record<string, number>
    /** Fixed findings per day (date -> count) */
    fixes_per_day?: Record<string, number>
    /** Ignored findings per day (date -> count) */
    false_positive_trends?: Record<string, number>
    /** Summary card data (totals) */
    card_data?: TeamDashboardCardData
    /** Aggregated RBI CSF posture from latest BOM scans */
    rbi_csf_rollup?: RbiCsfRollupPayload | null
    /** Aggregated CERT-In TG posture from latest BOM scans (Phase 5) */
    certin_posture?: CertInPosturePayload | null
}

/** Utilization item per team (key is string representation of team) */
export interface TeamsDashboardUtilizationItem {
    sast_scans: number
    iac_scans: number
    sbom_sca_scans: number
    guardrails_integrations: number
    cicd_integrations: number
}

/** Credit balance item per team */
export interface TeamsDashboardCreditItem {
    credit_balance: number
}

/** GET /teams/dashboard - matches backend generate_team_list_dashboard_data */
export interface TeamsDashboardData {
    team_utilization_data: Record<string, TeamsDashboardUtilizationItem>
    credit_balance_data: Record<string, TeamsDashboardCreditItem>
}

const getTeamDashboard = async (team_id: number): Promise<TeamDashboardData> => {
    try {
        const response = await api.get(`/team/${team_id}/dashboard`)
        return response.data as TeamDashboardData
    } catch (error) {
        showErrorToast(error, "Error fetching team dashboard")
        throw error
    }
}

const getTeamsDashboard = async (): Promise<TeamsDashboardData> => {
    try {
        const response = await api.get("/teams/dashboard")
        return response.data as TeamsDashboardData
    } catch (error) {
        showErrorToast(error, "Error fetching teams dashboard")
        throw error
    }
}

const getTeams = async (): Promise<TeamListItem[]> => {
    try {
        const response = await api.get("/teams")
        return response.data as TeamListItem[]
    } catch (error) {
        showErrorToast(error, "Error fetching teams")
        throw error
    }
}

// A refused create, update, member change or delete is only thrown: the caller's onError shows the one error toast
// (utils/toastPolicy.ts; both used to, #12 #27). The success toast stays here.
const createTeam = async (data: CreateTeamData) => {
    const response = await api.post("/team", data)
    toast.success("Team created")
    return response.data as { team_id: number; team_name: string; team_description: string | null; team_members: string[] }
}

const getTeam = async (team_id: number): Promise<TeamDetails> => {
    try {
        const response = await api.get(`/team/${team_id}`)
        return response.data as TeamDetails
    } catch (error) {
        showErrorToast(error, "Error fetching team details")
        throw error
    }
}

// updateTeam, removeOrAddTeamMembers and deleteTeam only throw on a refusal: the caller's onError shows the error
// (app/[team_id]/settings/page.tsx). Both used to, so one refused save showed two identical toasts (#12).
const updateTeam = async (team_id: number, data: UpdateTeamData) => {
    const response = await api.put(`/team/${team_id}`, data)
    toast.success("Team updated")
    return response.data
}

const removeOrAddTeamMembers = async (team_id: number, data: RemoveOrAddMembersToTeamData) => {
    const response = await api.patch(`/team/${team_id}`, data)
    // "add" invites: nobody joins until they accept the mailed link
    toast.success(data.intent === "add"
        ? (response.data?.message ?? "Invitation sent")
        : "Members removed successfully")
    return response.data
}

/** An open invitation to the team, as its admins see it (backend utilities/team/invitations.py). */
export interface TeamInvitationItem {
    id: number
    email: string
    status: "pending" | "expired" | "declined"
    invited_by: string
    created_at: string | null
    expires_at: string | null
    responded_at: string | null
}

const listTeamInvitations = async (team_id: number): Promise<TeamInvitationItem[]> => {
    const response = await api.get(`/team/${team_id}/invitations`)
    return (response.data?.invitations ?? []) as TeamInvitationItem[]
}

const resendTeamInvitation = async (team_id: number, invitation_id: number) => {
    try {
        const response = await api.post(`/team/${team_id}/invitations/${invitation_id}/resend`)
        toast.success("A new invitation link was sent; the previous link no longer works")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error resending the invitation")
        throw error
    }
}

const revokeTeamInvitation = async (team_id: number, invitation_id: number) => {
    try {
        const response = await api.delete(`/team/${team_id}/invitations/${invitation_id}`)
        toast.success("Invitation revoked")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error revoking the invitation")
        throw error
    }
}

const deleteTeam = async (team_id: number) => {
    await api.delete(`/team/${team_id}`)
    toast.success("Team deleted")
}

export {
    getUserProfile,
    logout,
    changePassword,
    getTeams,
    createTeam,
    getTeam,
    getTeamDashboard,
    getTeamsDashboard,
    updateTeam,
    removeOrAddTeamMembers,
    deleteTeam,
    listTeamInvitations,
    resendTeamInvitation,
    revokeTeamInvitation,
}

// -------------------------------------------------------------- Admin API Routes --------------------------------------------------------------

export interface AdminCheckSuperuserResponse {
    message: string
    user_id: number
    email: string
}

export interface AdminUser {
    user_id: number
    user_email: string
    user_first_name: string
    user_last_name: string
    user_team_memberships: [number, string][]
    user_is_superuser: boolean
    user_default_team_id: number | null
}

export interface AdminTeam {
    team_id: number
    team_name: string
    team_description: string | null
    team_members: string[]
    team_created_at: string
    team_credit_balance: number
    scans_count: number
    guardrails_integrations_count: number
    cicd_integrations_count: number
    sast_scans_count: number
    iac_scans_count: number
    sbom_sca_scans_count: number
}

const checkSuperuser = async (): Promise<AdminCheckSuperuserResponse> => {
    const response = await api.get<AdminCheckSuperuserResponse>("/admin/check_superuser")
    return response.data
}

const getAdminUsers = async (): Promise<AdminUser[]> => {
    const response = await api.get<AdminUser[]>("/admin/users")
    return response.data
}

const getAdminTeams = async (): Promise<AdminTeam[]> => {
    const response = await api.get<AdminTeam[]>("/admin/teams")
    return response.data
}

const toggleAdminAccess = async (user_id: number) => {
    const response = await api.post("/admin/toggle_admin_access", { user_id })
    toast.success(response.data?.message || "Admin access updated successfully")
    return response.data
}

const updateTeamCreditBalance = async (team_id: number, credit_balance: number) => {
    const response = await api.post("/admin/update", { team_id, credit_balance })
    toast.success(response.data?.message || "Team credit balance updated successfully")
    return response.data
}

export interface CreateAdminUserData {
    email: string
    password: string
    first_name: string
    last_name: string
}

const createAdminUser = async (data: CreateAdminUserData) => {
    const response = await api.post("/admin/create_admin_user", data)
    toast.success(response.data?.message || "Admin user created successfully")
    return response.data
}

const deleteUser = async (user_id: number) => {
    const response = await api.delete("/admin/delete_user", { data: { user_id } })
    toast.success(response.data?.message || "User deleted successfully")
    return response.data
}

export {
    checkSuperuser,
    getAdminUsers,
    getAdminTeams,
    toggleAdminAccess,
    updateTeamCreditBalance,
    createAdminUser,
    deleteUser,
}

// -------------------------------------------------------------- IAC API Routes --------------------------------------------------------------

/** List item from GET /{team_id}/iac/scans (same shape as SAST list) */
export interface IACConversation {
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    scan_metadata?: Record<string, unknown> | null
    estimated_credits?: number | null
    owner_user_email?: string | null
    owner_user_full_name?: string | null
    info?: ScanInfoField | null
    risk_data?: ScanRiskData | null
    /** From return_iac_list_item */
    repo_url?: string | null
    zip_file_used?: boolean | null
    branch?: string | null
    cloud_provider?: string[]
    average_risk_score?: number | null
    coverage_percentage?: number | null
    environment?: string | null
}

/** IAC list dashboard card_data from backend generate_iac_dashboard_data */
export interface IACListCardData {
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    total_scans: number
    total_issues: number
    total_critical_issues: number
    avg_mttr_days: number
    coverage_percentage: number
    total_policy_violations: number
    average_risk_score: number
}

/** IAC list dashboard from backend generate_iac_dashboard_data (GET /{team_id}/iac/scans) */
export interface IACListDashboardData {
    card_data: IACListCardData
    severity_distribution: { critical: number; high: number; medium: number; low: number }
    issues_over_time: Record<string, { critical: number; high: number; medium: number; low: number }>
    security_posture_overview: Record<string, number>
    compliance_framework_coverage?: Record<string, number>
    compliance_framework_counts?: Record<string, number>
    remediation_pipeline: { total_issues: number; fixed: number; in_progress: number; not_started: number; ignored: number }
    mttr_per_day: Record<string, [number, number, number]>
    resources_by_provider: Record<string, number>
    environment: Record<string, number>
    environment_cloud_resource_heatmap: Record<string, Record<string, number>>
    remediation_metrics?: {
        mean_time_to_remediate: [number, number, number]
        critical_issues_fixed: number
        remediation_velocity: number
        high_priority_backlog: number
    }
}

export interface IACListResponse {
    scans_list_data: IACConversation[]
    dashboard_data: IACListDashboardData
}

const getIACConversations = async (team_id: number): Promise<IACListResponse> => {
    try {
        const response = await api.get(`/${team_id}/iac/scans`)
        return response.data
    } catch (error) {
        showErrorToast(error, "Error fetching iac conversations")
        throw error
    }
}

const deleteIACConversation = async (team_id: number, scan_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/iac/scan/${scan_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameIACConversation = async ({ team_id, scan_id, title }: { team_id: number; scan_id: number; title: string }) => {
    try {
        const response = await api.put(`/${team_id}/iac/scan/${scan_id}`, { title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createIACConversation = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/iac/scan`, { title })
        toast.success("IAC scan created")
        return response.data.scan_id as number
    } catch (error) {
        throw error
    }
}

export interface IACConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

export interface IACConversationResponse {
  title: string
  repo_url?: string | null
  scan_status: string
  scan_metadata?: IACScanMetadata | Record<string, unknown> | null
  data: any
  messages: IACConversationMessage[]
  dashboard?: IACScanDashboardData | SastDashboardData | null
  findings?: IACFinding[] | null
  integration_settings?: Record<string, unknown> | null
  info?: ScanInfoField | null
}

/** Team-scoped: GET /{team_id}/iac/scan/{scan_id} */
const getIACConversationMessages = async ({ queryKey }: { queryKey: ['iac-conversation-data', number, number] }): Promise<IACConversationResponse> => {
    const [, team_id, scan_id] = queryKey;
    try {
        const response = await api.get(`/${team_id}/iac/scan/${scan_id}`);
        // no success toast: the scan page polls this every 6 s while a scan runs (a toast per poll, u2 round 5)
        return response.data as IACConversationResponse;
    } catch (error) {
        showErrorToast(error, "Error fetching iac conversation messages");
        throw error;
    }
};

const startIACScan = async (
    {
        conversation_id,
        repo_url,
        PAT,
        mode
    }: {
        conversation_id: number,
        repo_url: string,
        PAT: string,
        mode: "github" | "gitlab" | "bitbucket"
    }) => {
    try {
        const response = await api.post(`/iac/conversation/${conversation_id}/scan`, { iac_data: { repo_url: repo_url, PAT: PAT, mode: mode } });
        toast.success("IAC scan started");
        return response.data;
    } catch (error) {
        throw error;
    }
};


const reinitializeIACScan = async (
    {
        conversation_id,
        repo_url,
        PAT,
        mode
    }: {
        conversation_id: number,
        repo_url: string,
        PAT: string,
        mode: "github" | "gitlab" | "bitbucket"
    }) => {
    try {
        const response = await api.post(`/iac/conversation/${conversation_id}/reinitialize`, { iac_data: { repo_url, PAT, mode } });
        toast.success("IAC scan restarted");
        return response.data;
    } catch (error) {
        throw error;
    }
};

/** Team-scoped: POST /{team_id}/iac/scan/{scan_id}/reinitialize with FormData (start_scan_payload_string, optional uploaded_file) */
const reinitializeIACScanWithPayload = async (
    team_id: number,
    scan_id: number,
    start_scan_payload_string: string,
    uploaded_file?: File | null
) => {
    const form = buildScanFormData(start_scan_payload_string, uploaded_file);
    const response = await api.post<{ message: string }>(
        `/${team_id}/iac/scan/${scan_id}/reinitialize`,
        form,
        { headers: { "Content-Type": "multipart/form-data" } }
    );
    toast.success("IAC scan restarted");
    return response.data;
};

export {
    getIACConversations,
    deleteIACConversation,
    renameIACConversation,
    createIACConversation,
    getIACConversationMessages,
    startIACScan,
    reinitializeIACScan,
    reinitializeIACScanWithPayload
}

// -------------------------------------------------------------- SCA + SBOM API Routes --------------------------------------------------------------

export interface SCASBOMConversation {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    scan_metadata?: Record<string, unknown> | null
    estimated_credits?: number | null
    owner_user_email?: string
    owner_user_full_name?: string
    info?: ScanInfoField | null
    risk_data?: ScanRiskData | null
    repo_url?: string | null
    zip_file_used?: boolean | null
    branch?: string | null
    average_risk_score?: number | null
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
}

/** Card counts returned by list SBOM/SCA scans (same shape as SastListCardData) */
export interface SBOMSCAListCardData {
    pending_scans: number
    started_scans: number
    success_scans: number
    failure_scans: number
    not_started_scans: number
    scans_created_today: number
    scans_updated_today: number
}

/** SBOM/SCA list dashboard from backend generate_sbom_sca_dashboard_data (GET /{team_id}/sbom_sca/scans) */
export interface SBOMSCADashboardData {
    remediation_actions_required: {
        total_findings: number
        total_fixed: number
        total_in_progress: number
        total_not_started: number
        total_ignored: number
    }
    severity_distribution: { critical: number; high: number; medium: number; low: number }
    reachability_distribution: {
        not_reachable: number
        potentially_reachable: number
        reachable: number
        not_assessed: number
    }
    vulnerability_trends_over_time: Record<string, { critical: number; high: number; medium: number; low: number }>
    licenses_distribution: Record<string, number>
    top_vulnerabilities_by_risk_score: Array<{
        dependency: string
        reachability: string
        dependency_type: string
        license_type: string
        impact: string
    }>
    card_data: {
        total_vulnerabilities: number
        total_critical_vulnerabilities: number
        total_policy_violations: number
        total_license_risks: number
        total_high_risk_licenses: number
        average_risk_score: number | null
        /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
        risk_posture?: RiskPosture | null
        /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
        risk_posture_status?: string | null
        total_reachable_issues: number
        total_unverified_version_findings?: number
    }
    average_risk_score_per_reachability_level: Record<string, number>
    policy_compliance_data: Record<string, number>
}

export interface SBOMSCAListResponse {
    scans_list_data: SCASBOMConversation[]
    dashboard_data: SBOMSCADashboardData
}

/** Team-scoped: GET /{team_id}/sbom_sca/scans */
const getSBOMSCAScans = async (team_id: number): Promise<SBOMSCAListResponse> => {
    try {
        const response = await api.get(`/${team_id}/sbom_sca/scans`);
        return response.data as SBOMSCAListResponse;
    } catch (error) {
        showErrorToast(error, "Error fetching sbom_sca scans");
        throw error;
    }
};

const deleteSBOMSCAScan = async (team_id: number, scan_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/sbom_sca/scan/${scan_id}`);
        return response.data;
    } catch (error) {
        throw error;
    }
};

const renameSBOMSCAScan = async ({
    team_id,
    scan_id,
    title,
}: {
    team_id: number;
    scan_id: number;
    title: string;
}) => {
    try {
        const response = await api.put(`/${team_id}/sbom_sca/scan/${scan_id}`, { title });
        return response.data;
    } catch (error) {
        throw error;
    }
};

/** Update scan (title and/or integration_settings). PUT /{team_id}/{type}/scan/{scan_id} */
const updateScan = async ({
    team_id,
    type,
    scan_id,
    data,
}: {
    team_id: number;
    type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom";
    scan_id: number;
    data: UpdateScanPayload;
}) => {
    const response = await api.put(`/${team_id}/${type}/scan/${scan_id}`, data);
    return response.data;
};

/** Toggle finding state: fixed | ignored | in_progress | not_started. POST /{team_id}/{type}/scan/{scan_id}/finding */
const toggleFindingState = async ({
    team_id,
    type,
    scan_id,
    finding_id,
    state,
}: {
    team_id: number;
    type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom";
    scan_id: number;
    finding_id: string;
    state: "fixed" | "ignored" | "in_progress" | "not_started";
}): Promise<{ message: string }> => {
    const response = await api.post<{ message: string }>(
        `/${team_id}/${type}/scan/${scan_id}/finding`,
        { finding_id, state }
    );
    return response.data;
};

const createSBOMSCAScan = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/sbom_sca/scan`, { title });
        toast.success("SCA + SBOM scan created");
        return response.data.scan_id as number;
    } catch (error) {
        throw error;
    }
};

/** Legacy: non–team-scoped list. Prefer getSBOMSCAScans(team_id) for [team_id]/sbom_sca page. */
const getSCASBOMConversations = async (): Promise<SCASBOMConversation[]> => {
    try {
        const response = await api.get("/sbom_sca/conversations");
        return response.data as SCASBOMConversation[];
    } catch (error) {
        showErrorToast(error, "Error fetching sbom_sca conversations");
        throw error;
    }
};

/** Legacy: conversation-scoped delete. Prefer deleteSBOMSCAScan(team_id, scan_id). */
const deleteSCASBOMConversation = async (conversation_id: number) => {
    try {
        const response = await api.delete(`/sbom_sca/conversation/${conversation_id}`);
        return response.data;
    } catch (error) {
        throw error;
    }
};

/** Legacy: conversation-scoped rename. Prefer renameSBOMSCAScan({ team_id, scan_id, title }). */
const renameSCASBOMConversation = async ({
    conversation_id,
    title,
}: {
    conversation_id: number;
    title: string;
}) => {
    try {
        const response = await api.put(`/sbom_sca/conversation/${conversation_id}`, { title });
        return response.data;
    } catch (error) {
        throw error;
    }
};

/** Legacy: non–team-scoped create. Prefer createSBOMSCAScan(team_id, title). */
const createSCASBOMConversation = async (title: string) => {
    try {
        const response = await api.post("/sbom_sca/conversation", { title });
        toast.success("SCA + SBOM scan created");
        return response.data.conversation_id as number;
    } catch (error) {
        throw error;
    }
};

export interface SCASBOMConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

/** Matches backend JiraScanSettingsData for scans (db/schemas.py). */
export interface ScanJiraSettings {
    jira_project_id: string | null;
    auto_create_tickets?: boolean | null;
}
/** Matches backend ScanTicketingIntegrationSettingsData. */
export interface ScanTicketingIntegrationSettings {
    jira: ScanJiraSettings | null;
}
/** Payload for PUT /{team_id}/{type}/scan/{scan_id}. Matches backend UpdateScanData. */
export interface UpdateScanPayload {
    title?: string | null;
    integration_settings?: ScanTicketingIntegrationSettings | null;
}

export interface SCASBOMConversationResponse {
    title: string
    repo_url?: string | null
    scan_status: string
    scan_metadata?: SbomScanMetadata | Record<string, unknown> | null
    data: any
    dashboard?: SbomScanDashboardData | null
    findings?: SbomFinding[] | null
    messages: SCASBOMConversationMessage[]
    integration_settings?: Record<string, unknown> | null
    info?: ScanInfoField | null
}

/** Team-scoped: GET /{team_id}/sbom_sca/scan/{scan_id} — use with queryKey ['sbom_sca-conversation-data', team_id, scan_id] */
const getSBOMSCAScanData = async ({
    queryKey,
}: {
    queryKey: ["sbom_sca-conversation-data", number, number];
}): Promise<SCASBOMConversationResponse> => {
    const [, team_id, scan_id] = queryKey;
    try {
        const response = await api.get(`/${team_id}/sbom_sca/scan/${scan_id}`);
        // no success toast: the scan page polls this every 6 s while a scan runs (a toast per poll, u2 round 5)
        return response.data as SCASBOMConversationResponse;
    } catch (error) {
        showErrorToast(error, "Error fetching sbom_sca scan data");
        throw error;
    }
};

/** Legacy: conversation-scoped get (no team_id). Prefer getSBOMSCAScanData for [team_id]/sbom_sca/[scan_id] pages. */
const getSCASBOMConversationMessages = async ({queryKey}: {queryKey: ['sbom_sca-conversation-data', number]}): Promise<SCASBOMConversationResponse> => {
    const conversation_id = queryKey[1]
    try {
        const response = await api.get(`/sbom_sca/conversation/${conversation_id}`)
        // no success toast: the scan page polls this every 6 s while a scan runs (a toast per poll, u2 round 5)
        return response.data as SCASBOMConversationResponse
    } catch (error) {
        showErrorToast(error,"Error fetching sbom_sca conversation messages")
        throw error
    }
}

const startSCASBOMScan = async (
    {
        conversation_id,
        repo_url, 
        PAT, 
        mode
    }: {
        conversation_id: number,
        repo_url: string, 
        PAT: string, 
        mode: "github" | "gitlab" | "bitbucket"
    }) => {
    try {
        const response = await api.post(`/sbom_sca/conversation/${conversation_id}/scan`, { sbom_sca_data: { repo_url: repo_url, PAT: PAT, mode: mode } })
        toast.success("SCA + SBOM scan started")
        return response.data
    } catch (error) {
        throw error
    }
}



/** Team-scoped: POST /{team_id}/sbom_sca/scan/{scan_id}/reinitialize with FormData (start_scan_payload_string, optional uploaded_file) */
const reinitializeSBOMScanWithPayload = async (
    team_id: number,
    scan_id: number,
    start_scan_payload_string: string,
    uploaded_file?: File | null
) => {
    const form = buildScanFormData(start_scan_payload_string, uploaded_file);
    const response = await api.post<{ message: string }>(
        `/${team_id}/sbom_sca/scan/${scan_id}/reinitialize`,
        form,
        { headers: { "Content-Type": "multipart/form-data" } }
    );
    toast.success("SCA + SBOM scan restarted");
    return response.data;
};

const reinitializeSCASBOMScan = async (
    {
        conversation_id,
        repo_url, 
        PAT, 
        mode
    }: {
        conversation_id: number,
        repo_url: string, 
        PAT: string, 
        mode: "github" | "gitlab" | "bitbucket"
    }) => {
    try {
        const response = await api.post(`/sbom_sca/conversation/${conversation_id}/reinitialize`, { sbom_sca_data: { repo_url: repo_url, PAT: PAT, mode: mode } })
        toast.success("SCA + SBOM scan restarted")
        return response.data
    } catch (error) {
        throw error
    }
}

export {
    getSCASBOMConversations,
    getSBOMSCAScans,
    deleteSCASBOMConversation,
    deleteSBOMSCAScan,
    renameSCASBOMConversation,
    renameSBOMSCAScan,
    createSCASBOMConversation,
    createSBOMSCAScan,
    getSCASBOMConversationMessages,
    getSBOMSCAScanData,
    startSCASBOMScan,
    reinitializeSCASBOMScan,
    reinitializeSBOMScanWithPayload,
    updateScan,
    toggleFindingState,
    generateFindingRemediation,
}

// -------------------------------------------------------------- CBOM API Routes --------------------------------------------------------------

/** CBOM finding from backend get_findings_for_scan_type (cbom branch) */
export interface CbomFinding {
  id: string
  /** "test": found in test, fixture or example code; the engine lowered it to Low and the table labels it "test code" */
  code_context?: string | null
  /** "unconfirmed": a settings value no crypto call is proven to read (Low, not scored); labelled in the table */
  config_status?: string | null
  /** where the setting is read by a crypto call (``path:line``), when proven */
  config_read_at?: string | null
  /** CycloneDX inventory bom-ref (charts → finding join); absent on legacy rows */
  bom_ref?: string | null
  title: string
  description: string
  impact: string
  risk_score: number
  status: string
  compliance_controls: unknown
  owasp_top_10: unknown
  suggested_fix?: string | null
  algorithm_name?: string | null
  algorithm_type?: string | null
  crypto_strength?: string | null
  key_size?: number | null
  quantum_safe?: boolean | null
  /** false with quantum_safe false and a weak strength: broken today (MD5), not quantum-vulnerable */
  quantum_vulnerable?: boolean | null
  location?: string | null
  snippet?: string | null
  remediation?: RemediationData | null
  /** Inventory assetType (certificate / related-crypto-material / …) */
  asset_type?: string | null
  material_kind?: string | null
  container_format?: string | null
  not_valid_after?: string | null
  self_signed?: boolean | null
  expired?: boolean | null
  /** Where in the file (code scans from this release on): first line, every occurrence, language. */
  line?: number | null
  occurrences?: number[]
  occurrence_count?: number | null
  language?: string | null
  /** First line number of the redacted `snippet` window. */
  snippet_start?: number | null
  snippet_note?: string | null
  weak?: boolean
  finding_codes?: string[]
  cvss?: CvssView | null
}

/** CBOM scan metadata from backend get_scan_metadata (cbom branch) */
export interface CbomScanMetadata {
  repo_url?: string | null
  branch?: string | null
  zip_file_used?: boolean
  cbom_file_used?: boolean
  scan_binaries?: boolean
  cbom_json?: Record<string, unknown> | null
  // Additive chart/compliance payload from the reconciled aibom CBOM lane (I1).
  // Present on reconciled scans; null/absent on legacy worker CBOM scans (the
  // C9 CbomCryptoCharts then don't render). cbom_distributions feeds the 5 C9
  // crypto charts (algorithms/weakness/pqc/certificates/protocols).
  cbom_distributions?: Record<string, unknown> | null
  cbom_compliance?: Record<string, unknown> | null
  cbom_scores?: Record<string, unknown> | null
  /** algorithm names the engine read as mentions, not uses (capped list) and their total (PR #500 review 6061095673) */
  config_evidence?: Array<Record<string, unknown>> | null
  config_evidence_total?: number | null
  // Normalized crypto dependency graph (nodes + edges), the peer of the AIBOM
  // lane's ai_bom_graph (I1). Pre-joined so the results-page dependency-graph
  // (F1) never re-walks the CycloneDX dependsOn/cryptoRefArray structure.
  // Absent on legacy worker CBOM scans (produced before the reconcile).
  cbom_graph?: CbomGraph | null
  cbom_graph_compact?: CbomGraph | null
  cbom_graph_expanded?: CbomGraph | null
  rbi_csf_rollup?: Record<string, unknown> | null
  certin_posture?: Record<string, unknown> | null
  // CERT-In Phase 4 additive keys
  attestations?: Record<string, unknown> | null
  bom_signature?: Record<string, unknown> | null
  vex_json?: Record<string, unknown> | null
}

/** Normalized crypto dependency graph surfaced in CBOM scan_metadata (I1). */
export interface CbomGraphNode {
  id: string
  label: string
  kind: string
  asset_type?: string | null
  primitive?: string | null
  impact?: string | null
  quantum_vulnerable?: boolean
  weak?: boolean
}
export interface CbomGraphEdge {
  source: string
  target: string
  rel: string
}
export interface CbomGraph {
  nodes: CbomGraphNode[]
  edges: CbomGraphEdge[]
  meta?: {
    raw_node_count?: number
    raw_edge_count?: number
    view_node_count?: number
    view_edge_count?: number
    clustered_members?: number
    max_nodes?: number
    lane?: string
  }
}

/** CBOM single-scan dashboard from backend generate_scan_dashboard (scan.py cbom branch) */
export interface CbomScanDashboardData {
  card_data: {
    total_crypto_assets: number
    /** findings only (rows with a finding code); clean inventory is total_informational */
    total_crypto_vulnerabilities?: number
    total_informational?: number
    quantum_readiness_judged?: boolean
    total_weak_algorithms: number
    /** a Sources run: the quantum-vulnerable asset rows, on the basis of total_crypto_assets (the list row, the chip and
     * ?quantum=true count the same rows; staging QA round 4 N4-01) */
    total_quantum_vulnerable: number
    /** a Sources run: the distinct quantum-vulnerable assets (a certificate at several places once: the readiness basis) */
    distinct_quantum_vulnerable?: number
    total_certificates: number
    total_keys: number
    /** null on a Sources run whose readiness posture withholds (quantum_readiness_status says why): never 0 % */
    quantum_readiness_score: number | null
    /** a Sources run's posture readiness_basis.status (absent on code scans) */
    quantum_readiness_status?: CbomReadinessBasis["status"]
    average_risk_score: number
    /** the D3 risk score (0-100), its grade and words: the engine's posture function, as the PDF headline */
    risk_score?: number | null
    risk_grade?: string | null
    risk_label?: string | null
    /** "not_scored" for a scan or run that did not succeed: no score, shown "—" (as #505's risk_posture_status) */
    risk_posture_status?: string | null
    /** #505's unverified note and worst case (unconfirmed settings; re-review 6066152368) */
    risk_unverified?: RiskUnverified | null
    /** why the status is "not_assessed" (nothing to judge: the Board Report's rule, #505) */
    risk_not_assessed_reason?: string | null
  }
  remediation_metrics: {
    mean_time_to_remediate: [number, number, number]
    critical_issues_fixed: number
    remediation_velocity: number
    high_priority_backlog: number
  }
  remediation_actions_required: {
    total_findings: number
    total_fixed: number
    total_in_progress: number
    total_not_started: number
    total_ignored: number
  }
  severity_distribution: { critical: number; high: number; medium: number; low: number; informational?: number }
  algorithm_type_distribution: Record<string, number>
  strength_distribution: Record<string, number>
  quantum_readiness: { quantum_safe: number; quantum_vulnerable: number; unknown?: number }
  owasp_top_10_issues: Record<string, number>
  compliance_controls: Record<string, number>
  top_risks: Array<{
    algorithm_name: string
    algorithm_type: string
    crypto_strength: string
    quantum_safe: boolean
    /** the engine's quantum verdict; false with quantum_safe false is "Broken today" (absent on older responses) */
    quantum_vulnerable?: boolean | null
    impact: string
  }>
}

/** CBOM conversation (scan) row returned by list scans endpoint. Same shape as SCASBOMConversation. */
export interface CBOMConversation {
  id: number
  title: string
  scan_status: string
  created_at: string
  last_updated: string
  estimated_credits: number | null
  average_risk_score: number | null
  /** the one D3 risk score (posture, 0-100) with its grade and words; older backends omit it */
  risk_score?: number | null
  risk_grade?: string | null
  risk_label?: string | null
  /** "not_scored" for a scan that did not succeed: no score, shown "—" */
  risk_posture_status?: string | null
  /** #505's unverified note and worst case (unconfirmed settings; re-review 6066152368) */
  risk_unverified?: RiskUnverified | null
  /** why the status is "not_assessed" (nothing to judge: the Board Report's rule, #505) */
  risk_not_assessed_reason?: string | null
  branch: string | null
  repo_url: string | null
  owner_user_email: string | null
  owner_user_full_name: string | null
  total_quantum_vulnerable: number | null
  total_weak_algorithms: number | null
  zip_file_used: boolean | null
  cbom_file_used: boolean | null
  scan_binaries: boolean | null
  info: string | null
  risk_data: {
    total_critical: number
    total_high: number
    total_medium: number
    total_low: number
    total_weak?: number
    total_quantum_vulnerable?: number
    scan_binaries?: boolean
  } | null
  scan_metadata: CbomScanMetadata | null
}

/** Card counts returned by list CBOM scans */
export interface CBOMListCardData {
  pending_scans: number
  started_scans: number
  success_scans: number
  failure_scans: number
  not_started_scans: number
  scans_created_today: number
  scans_updated_today: number
}

/** CBOM list dashboard from backend generate_cbom_dashboard_data */
export interface CBOMDashboardData {
  /** The population reconciliation the deliverables print (SOW audit A-09, QA2 M4); absent on older backends. */
  population?: { title: string; steps: { key: string; value: number; text: string }[] } | null
  severity_distribution: { critical: number; high: number; medium: number; low: number }
  algorithm_type_distribution: Record<string, number>
  strength_distribution: Record<string, number>
  quantum_readiness: { quantum_safe: number; quantum_vulnerable: number; unknown?: number }
  remediation_actions_required: {
    total_findings: number
    total_fixed: number
    total_in_progress: number
    total_not_started: number
    total_ignored: number
  }
  top_risks: Array<{
    algorithm_name: string
    algorithm_type: string
    crypto_strength: string
    quantum_safe: boolean
    /** the engine's quantum verdict; false with quantum_safe false is "Broken today" (absent on older responses) */
    quantum_vulnerable?: boolean | null
    impact: string
    /** where the row came from: a code scan or a CBOM Sources run (absent on older responses) */
    origin?: CbomResultOrigin | null
  }>
  /** CBOM Sources collections counted next to the code scans (latest completed collection per source) */
  sources?: { collections: number; assets: number; deduplicated: number }
  card_data: {
    total_crypto_assets: number
    total_weak_algorithms: number
    total_quantum_vulnerable: number
    total_certificates: number
    total_keys: number
    quantum_readiness_score: number
    /** false: no asset has a quantum verdict; quantum_readiness_score is then a 0 placeholder (show "n/a") */
    quantum_readiness_judged?: boolean
    average_risk_score: number
    /** the one risk score (posture, 0-100) over the team's findings, its grade and words; older backends omit it */
    risk_score?: number | null
    risk_grade?: string | null
    risk_label?: string | null
    /** "not_scored" for a scan or run that did not succeed: no score, shown "—" (as #505's risk_posture_status) */
    risk_posture_status?: string | null
    /** #505's unverified note and worst case (unconfirmed settings; re-review 6066152368) */
    risk_unverified?: RiskUnverified | null
    /** why the status is "not_assessed" (nothing to judge: the Board Report's rule, #505) */
    risk_not_assessed_reason?: string | null
    /** what the tile counted: the latest successful scan per repository and branch and each source's latest collection */
    risk_posture_scope?: { basis?: string; targets?: number | null; scan_ids?: number[] | null; names?: string[] | null } | null
  }
}

export interface CBOMListResponse {
  scans_list_data: CBOMConversation[]
  dashboard_data: CBOMDashboardData
  /** each CBOM Sources source's latest completed collection (one entry per source) */
  sources_runs?: CbomSourcesRun[]
  /** CB-38: the team's newest CBOM Sources runs (at most 200, newest first), one row per run; absent on older backends */
  runs_list_data?: RunListRow[]
  /** CB-38: how many runs the team has in total (more than runs_list_data.length when older runs were not loaded) */
  runs_total?: number
  /** CB-38: true when the backend could not list the runs (runs_list_data is then empty; sources_runs is still sent) */
  runs_list_error?: boolean
}

/** CB-38: one CBOM Sources run as a row of the CBOM Scans table (GET /{team_id}/cbom/scans `runs_list_data`). */
export interface RunListRow {
  kind: "run"
  id: number
  /** "Sources run #<id> · <source names joined ', '>" */
  title: string
  created_at: string
  last_updated: string | null
  finished_at: string | null
  /** the run status mapped to the scan statuses (contracts/cbom/status_buckets.json `run_to_unified`) */
  scan_status: "not_started" | "pending" | "started" | "success" | "partial" | "failure" | "cancelled"
  run_status: "queued" | "running" | "done" | "partial" | "failed" | "cancelled"
  risk_data: {
    total_critical: number
    total_high: number
    total_medium: number
    total_low: number
    total_informational: number
    total_quantum_vulnerable: number
  } | null
  average_risk_score: number | null
  /** the one D3 risk score (posture, 0-100) with its grade and words; older backends omit it */
  risk_score?: number | null
  risk_grade?: string | null
  risk_label?: string | null
  /** "not_scored" for a run that has not finished, failed or was cancelled: no score, shown "—"; "incomplete" for a
   * partial run */
  risk_posture_status?: string | null
  risk_unverified?: RiskUnverified | null
  /** why the status is "not_assessed" (nothing to judge: the Board Report's rule, #505) */
  risk_not_assessed_reason?: string | null
  /** ``deleted``: the source was deleted since; its rows are counted in no figure of the run (pre-staging QA 3 Q101) */
  sources: { id: number | null; name: string; kind: string; deleted?: boolean }[]
  repo_url: null
  branch: null
  /** credits charged for the run */
  estimated_credits: number | null
  credits_refunded: number | null
  owner_user_email: string | null
  owner_user_full_name: string | null
  asset_count: number
  endpoints_probed: number
  jobs_total: number
  jobs_done: number
  linked_scan_id: number | null
  /** the severity counts are those judged when the run collected the assets */
  counts_basis: "as_collected"
  /** FIX-B3: why the run is partial / failed / cancelled, or what an open run waits for (offline scan nodes); the
   *  same text as GET /runs and GET /runs/{id} (#480 review m3); null when done */
  status_reason?: string | null
  /** S4: what started the run (absent on an older backend); schedule_name is null once the schedule is deleted */
  trigger?: CbomRunTrigger
  schedule_id?: number | null
  schedule_name?: string | null
}

export type CbomRunTrigger = "scheduled" | "manual"

export interface CBOMConversationResponse {
  title: string
  repo_url?: string | null
  scan_status: string
  scan_metadata?: CbomScanMetadata | Record<string, unknown> | null
  data: any
  dashboard?: CbomScanDashboardData | null
  findings?: CbomFinding[] | null
  messages: SCASBOMConversationMessage[]
  integration_settings?: Record<string, unknown> | null
  info?: ScanInfoField | null
}

/** Team-scoped: GET /{team_id}/cbom/scans. `toast: false` leaves the error toast to the caller (once per outage). */
const getCBOMScans = async (team_id: number, opts: { toast?: boolean } = {}): Promise<CBOMListResponse> => {
  try {
    const response = await api.get(`/${team_id}/cbom/scans`);
    return response.data as CBOMListResponse;
  } catch (error) {
    if (opts.toast !== false) showErrorToast(error, "Error fetching CBOM scans");
    throw error;
  }
};

/** Team-scoped: GET /{team_id}/cbom/scan/{scan_id} */
const getCBOMScanData = async ({
  queryKey,
}: {
  queryKey: ["cbom-conversation-data", number, number];
}): Promise<CBOMConversationResponse> => {
  const [, team_id, scan_id] = queryKey;
  try {
    const response = await api.get(`/${team_id}/cbom/scan/${scan_id}`);
    // no success toast: the scan page polls this every 6 s while a scan runs (a toast per poll, u2 round 5)
    return response.data as CBOMConversationResponse;
  } catch (error) {
    showErrorToast(error, "Error fetching CBOM scan data");
    throw error;
  }
};

const createCBOMScan = async (team_id: number, title: string): Promise<number> => {
  try {
    const response = await api.post(`/${team_id}/cbom/scan`, { title });
    toast.success("CBOM scan created");
    return response.data.scan_id as number;
  } catch (error) {
    throw error;
  }
};

const deleteCBOMScan = async (team_id: number, scan_id: number) => {
  try {
    const response = await api.delete(`/${team_id}/cbom/scan/${scan_id}`);
    return response.data;
  } catch (error) {
    throw error;
  }
};

const renameCBOMScan = async ({
  team_id,
  scan_id,
  title,
}: {
  team_id: number;
  scan_id: number;
  title: string;
}) => {
  try {
    const response = await api.put(`/${team_id}/cbom/scan/${scan_id}`, { title });
    return response.data;
  } catch (error) {
    throw error;
  }
};


/** CERT-In Phase 4 — attestation / sign / VEX / evidence-pack (BOM types). */
export type CertInBomScanType = "ai_bom" | "cbom" | "sbom_sca";

const postCertInAttestation = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
  framework: string,
  requirement_id: string,
  file: File,
  note?: string,
) => {
  const form = new FormData();
  form.append("framework", framework);
  form.append("requirement_id", requirement_id);
  form.append("file", file);
  if (note) form.append("note", note);
  const response = await api.post(
    `/${team_id}/${scan_type}/scan/${scan_id}/attestations`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } },
  );
  toast.success("Attestation uploaded");
  return response.data as {
    attestations: Record<string, unknown>;
    compliance: Record<string, unknown>;
  };
};

const postCertInSign = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
) => {
  const response = await api.post(
    `/${team_id}/${scan_type}/scan/${scan_id}/sign`,
  );
  return response.data as { bom_signature: Record<string, unknown> };
};

const getCertInEvidencePack = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
): Promise<Blob> => {
  const response = await api.get(
    `/${team_id}/${scan_type}/scan/${scan_id}/evidence-pack`,
    { responseType: "blob" },
  );
  return response.data as Blob;
};

/** CERT-In Phase 4 — attestation / sign / VEX / evidence-pack (BOM types). */
export type CertInBomScanType = "ai_bom" | "cbom" | "sbom_sca";

const postCertInAttestation = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
  framework: string,
  requirement_id: string,
  file: File,
  note?: string,
) => {
  const form = new FormData();
  form.append("framework", framework);
  form.append("requirement_id", requirement_id);
  form.append("file", file);
  if (note) form.append("note", note);
  const response = await api.post(
    `/${team_id}/${scan_type}/scan/${scan_id}/attestations`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } },
  );
  toast.success("Attestation uploaded");
  return response.data as {
    attestations: Record<string, unknown>;
    compliance: Record<string, unknown>;
  };
};

const postCertInSign = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
) => {
  const response = await api.post(
    `/${team_id}/${scan_type}/scan/${scan_id}/sign`,
  );
  return response.data as { bom_signature: Record<string, unknown> };
};

const getCertInVex = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
  refresh = false,
) => {
  const response = await api.get(
    `/${team_id}/${scan_type}/scan/${scan_id}/vex`,
    { params: refresh ? { refresh: true } : undefined },
  );
  return response.data as Record<string, unknown>;
};

const getCertInEvidencePack = async (
  team_id: number,
  scan_type: CertInBomScanType,
  scan_id: number,
): Promise<Blob> => {
  const response = await api.get(
    `/${team_id}/${scan_type}/scan/${scan_id}/evidence-pack`,
    { responseType: "blob" },
  );
  return response.data as Blob;
};

/** Team-scoped: POST /{team_id}/cbom/scan/{scan_id}/reinitialize with FormData */
const reinitializeCBOMScanWithPayload = async (
  team_id: number,
  scan_id: number,
  start_scan_payload_string: string,
  uploaded_file?: File | null
) => {
  const form = buildScanFormData(start_scan_payload_string, uploaded_file);
  const response = await api.post<{ message: string }>(
    `/${team_id}/cbom/scan/${scan_id}/reinitialize`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  toast.success("CBOM scan restarted");
  return response.data;
};

/**
 * Team-wide CBOM regulatory deliverables, rendered in-house as PDFs by the backend
 * (GET /{team_id}/cbom/deliverables/{slug}). Order and slugs mirror the backend registry; `number` is the SOW
 * Table 7 ID (D1 ... D14) the PDF's Document ID prints; backend/tests/test_cbom_deliverables_contract.py (T-CON-1)
 * pins slug, number and title.
 */
export const CBOM_DELIVERABLES = [
  { slug: "scope-baseline-register", number: 1, title: "Scope Baseline and Asset Population Register" },
  { slug: "methodology-evidence-plan", number: 2, title: "Discovery Methodology and Evidence Plan" },
  { slug: "infrastructure-cloud-encryption-posture", number: 6, title: "Infrastructure and Cloud Encryption Posture" },
  { slug: "network-tls-protocol-assessment", number: 7, title: "Network, TLS and Crypto Protocol Assessment" },
  // SOW D8 is also a CSV: the menu offers it when the manifest lists "csv" in the item's formats
  { slug: "certificate-estate-register", number: 8, title: "Certificate Estate Register" },
  { slug: "data-at-rest-encryption-assessment", number: 9, title: "Data-at-Rest Encryption Assessment" },
  { slug: "third-party-assurance-register", number: 10, title: "Third-Party Cryptographic Assurance and Attestation Register" },
  { slug: "quantum-risk-register", number: 12, title: "Quantum Risk Register" },
  { slug: "pqc-migration-roadmap", number: 13, title: "PQC Migration Roadmap" },
  { slug: "board-executive-report", number: 14, title: "Board / IT Strategy Committee Report" },
] as const;

export type CbomDeliverableSlug = (typeof CBOM_DELIVERABLES)[number]["slug"];

/** One row of the deliverables manifest (GET /{team_id}/cbom/deliverables). */
export interface CbomDeliverableManifestItem {
  slug: string
  number: number
  title: string
  description: string
  format: "pdf"
  /** Every format the deliverable is offered in ("csv" for the Certificate Estate Register). */
  formats: Array<"pdf" | "csv">
  /** UI hint only: the PDF route always answers 200 (with a banner when data is missing). */
  available: boolean
  /** Why the item is unavailable; used as the tooltip of the disabled menu item. */
  reason?: string | null
}

export interface CbomDeliverablesManifest {
  team_id: number
  generated_at: string
  basis: {
    eligible: number
    included_hint: number
    sources: number
    excluded: { failure: number; not_completed: number }
  }
  deliverables: CbomDeliverableManifestItem[]
}

/** Team-scoped: GET /{team_id}/cbom/deliverables (manifest). No toast: the menu stays enabled if this fails. */
const getCbomDeliverables = async (team_id: number): Promise<CbomDeliverablesManifest> => {
  const response = await api.get(`/${team_id}/cbom/deliverables`);
  return response.data as CbomDeliverablesManifest;
};

/** Team-scoped: /{team_id}/cbom/deliverables/{slug} (PDF) with the cover options (prepared_for, label). No toast
 * here: the deliverables menu owns success/error UX. Kept under this name for the menu; the same as downloadDeliverable. */
const downloadCbomDeliverable = (
  team_id: number,
  slug: CbomDeliverableSlug,
  options: ReportOptions,
  issue = false,
): Promise<ReportDownload> => downloadDeliverable(team_id, slug, options, issue);

/** Team-scoped: GET /{team_id}/cbom/deliverables/{slug}.csv (the same rows as the PDF, UTF-8 with BOM). */
const downloadCbomDeliverableCsv = async (team_id: number, slug: CbomDeliverableSlug): Promise<Blob> => {
  const response = await api.get(`/${team_id}/cbom/deliverables/${slug}.csv`, { responseType: "blob" });
  return response.data as Blob;
};

export {
  getCBOMScans,
  getCBOMScanData,
  createCBOMScan,
  deleteCBOMScan,
  renameCBOMScan,
  reinitializeCBOMScanWithPayload,
  postCertInAttestation,
  postCertInSign,
  getCertInEvidencePack,
  getCbomDeliverables,
  downloadCbomDeliverable,
  downloadCbomDeliverableCsv,
}

// -------------------------------------------------------------- AI BOM API Routes --------------------------------------------------------------

/** AI BOM finding from backend get_findings_for_scan_type (ai_bom branch) */
export interface AiBomFinding {
  id: string
  title: string
  description: string
  impact: string
  risk_score: number
  status: string
  compliance_controls: Record<string, string> | null
  owasp_top_10: Record<string, string> | null
  owasp_top_10_llm: Record<string, string> | null
  suggested_fix?: string
  asset_name?: string
  asset_type?: string
  provider?: string
  framework?: string
  version?: string
  license_type?: string
  risk_category?: string
  location?: string
  snippet?: string
  remediation?: RemediationData | null
  /** A model chosen at run time: its candidates, each with its provider (one model, review 6066180782 of #498) */
  model_candidates?: { name: string; provider: string }[]
}

/** AI BOM scan metadata from backend get_scan_metadata (ai_bom branch) */
export interface AiBomScanMetadata {
  repo_url?: string
  branch?: string
  zip_file_used?: boolean
  ai_bom_file_used?: boolean
  scan_binaries?: boolean
  ai_bom_json?: Record<string, unknown>
  ai_bom_compliance?: Record<string, unknown>
  ai_bom_graph?: { nodes?: unknown[]; edges?: unknown[]; meta?: Record<string, unknown> }
  ai_bom_graph_compact?: { nodes?: unknown[]; edges?: unknown[]; meta?: Record<string, unknown> }
  ai_bom_graph_expanded?: { nodes?: unknown[]; edges?: unknown[]; meta?: Record<string, unknown> }
  ai_bom_scores?: Record<string, unknown>
  /** The frameworks that bind the team's regulatory profile (backend aibom_applicability.page_view) */
  ai_bom_applicability?: {
    regulatory_profile?: { entity?: string; flags?: string[] } | null
    basis?: string
    binding?: string[]
    not_applicable?: { framework: string; label: string }[]
  } | null
  /** Scanners that did not finish / notebooks read as raw text (backend aibom_posture.scan_completeness) */
  ai_bom_completeness?: { status?: string; scanner_errors?: string | null; notebooks_unreadable?: string | null } | null
  ai_bom_spdx?: Record<string, unknown>
  ai_bom_sarif?: Record<string, unknown>
  rbi_csf_rollup?: Record<string, unknown> | null
  certin_posture?: Record<string, unknown> | null
  error_message?: string
  // CERT-In Phase 4 additive keys
  attestations?: Record<string, unknown> | null
  bom_signature?: Record<string, unknown> | null
  vex_json?: Record<string, unknown> | null
}

/** AI BOM single-scan dashboard from backend generate_scan_dashboard (scan.py ai_bom branch) */
export interface AiBomScanDashboardData {
  card_data: {
    total_ai_assets: number
    total_models: number
    total_datasets: number
    total_external_providers: number
    total_high_risk_assets: number
    total_unlicensed_assets: number
    /** Library licences the offline manifest did not resolve (unknown / partial, not unlicensed); absent: older backend */
    total_licence_unknown_assets?: number
    /** Models the code uses without naming them (ChatOpenAI(), a model from configuration): #498 round 4 */
    total_unidentified_models?: number
    /** the regulatory checks' pass / (pass + fail) over the frameworks that bind the team, the PDF's basis; null when
     * nothing was decided (pre-staging QA round 3, N4) */
    governance_readiness_score: number | null
    /** its sums and basis (absent: older backend) */
    governance_readiness?: { score?: number | null; pass?: number; fail?: number; needs_evidence?: number;
                             frameworks?: string[]; basis?: string } | null
    /** why each unlicensed asset counts: {"no licence declared": 4} (absent: older backend) */
    unlicensed_reasons?: Record<string, number> | null
    average_risk_score: number
    /** scans a scanner did not finish (review 6063929550 of #498, R5-M2); absent: older backend */
    partial_scans?: number
    /** the one 0-100 risk score (the list tile: latest successful scan per target; the results card: this scan) */
    risk_posture?: RiskPosture | null
    /** the team tile only: what it counted (backend risk_rollup.team_posture) */
    risk_posture_scope?: { targets?: number | null; scan_ids?: number[] | null; names?: string[] | null } | null
    /** the one risk score (posture, 0-100) the PDF prints, its grade and words; older backends omit it */
    risk_score?: number | null
    risk_grade?: string | null
    risk_label?: string | null
    /** "not_scored" for a scan or run that did not succeed: no score, shown "—" (as #505's risk_posture_status) */
    risk_posture_status?: string | null
    /** #505's unverified note and worst case (unconfirmed settings; re-review 6066152368) */
    risk_unverified?: RiskUnverified | null
    /** why the status is "not_assessed" (nothing to judge: the Board Report's rule, #505) */
    risk_not_assessed_reason?: string | null
  }
  /** ids of the partial scans counted in card_data.partial_scans */
  partial_scan_ids?: number[]
  remediation_metrics: {
    mean_time_to_remediate: [number, number, number]
    critical_issues_fixed: number
    remediation_velocity: number
    high_priority_backlog: number
  }
  remediation_actions_required: {
    /** the flagged findings only (pre-staging QA round 3, N19) */
    total_findings: number
    total_fixed: number
    total_in_progress: number
    total_not_started: number
    total_ignored: number
    /** the inventory read beside them (absent: older backend) */
    total_inventoried?: number
  }
  severity_distribution: { critical: number; high: number; medium: number; low: number }
  asset_type_distribution: Record<string, number>
  provider_distribution: Record<string, number>
  license_distribution: Record<string, number>
  risk_category_distribution: Record<string, number>
  owasp_top_10_llm_issues: Record<string, number>
  compliance_controls: Record<string, number>
  top_risks: Array<{
    asset_name: string
    asset_type: string
    provider: string
    license_type: string
    impact: string
  }>
}

/** AI BOM conversation (scan) row returned by list scans endpoint. Same shape as CBOMConversation. */
export interface AIBOMConversation {
  id: number
  title: string
  scan_status: string
  created_at: string
  last_updated: string
  estimated_credits: number | null
  average_risk_score: number | null
  branch: string | null
  repo_url: string | null
  owner_user_email: string | null
  owner_user_full_name: string | null
  total_high_risk_assets: number | null
  total_unlicensed_assets: number | null
  zip_file_used: boolean | null
  ai_bom_file_used: boolean | null
  /** "partial" when a scanner did not finish (review 6063929550 of #498, R5-M2); null for an unfinished scan */
  completeness?: "partial" | "complete" | null
  /** the one 0-100 risk score (backend aibom_posture.ai_bom_posture_field): grade "—" for a partial scan; older backends omit it */
  risk_posture?: RiskPosture | null
  risk_posture_status?: string | null
  /** Progress payload from worker; often `{ current: number }`, not a display string. */
  info: ScanInfoField | string | null
  risk_data: {
    total_critical: number
    total_high: number
    total_medium: number
    total_low: number
    total_high_risk?: number
    total_unlicensed?: number
  } | null
  scan_metadata: AiBomScanMetadata | null
}

export interface AIBOMListResponse {
  scans_list_data: AIBOMConversation[]
  dashboard_data: AiBomScanDashboardData
}

export interface AIBOMConversationResponse {
  title: string
  repo_url?: string | null
  scan_status: string
  scan_metadata?: AiBomScanMetadata | Record<string, unknown> | null
  data: any
  dashboard?: AiBomScanDashboardData | null
  findings?: AiBomFinding[] | null
  messages: SCASBOMConversationMessage[]
  integration_settings?: Record<string, unknown> | null
  info?: ScanInfoField | null
}

/** Team-scoped: GET /{team_id}/ai_bom/scans */
const getAIBOMScans = async (team_id: number): Promise<AIBOMListResponse> => {
  try {
    const response = await api.get(`/${team_id}/ai_bom/scans`);
    return response.data as AIBOMListResponse;
  } catch (error) {
    showErrorToast(error, "Error fetching AI BOM scans");
    throw error;
  }
};

/** Team-scoped: GET /{team_id}/ai_bom/scan/{scan_id} */
const getAIBOMScanData = async ({
  queryKey,
}: {
  queryKey: ["ai_bom-conversation-data", number, number];
}): Promise<AIBOMConversationResponse> => {
  const [, team_id, scan_id] = queryKey;
  try {
    const response = await api.get(`/${team_id}/ai_bom/scan/${scan_id}`);
    return response.data as AIBOMConversationResponse;
  } catch (error) {
    showErrorToast(error, "Error fetching AI BOM scan data");
    throw error;
  }
};

const createAIBOMScan = async (team_id: number, title: string): Promise<number> => {
  try {
    const response = await api.post(`/${team_id}/ai_bom/scan`, { title });
    toast.success("AI BOM scan created");
    return response.data.scan_id as number;
  } catch (error) {
    throw error;
  }
};

const deleteAIBOMScan = async (team_id: number, scan_id: number) => {
  try {
    const response = await api.delete(`/${team_id}/ai_bom/scan/${scan_id}`);
    return response.data;
  } catch (error) {
    throw error;
  }
};

const renameAIBOMScan = async ({
  team_id,
  scan_id,
  title,
}: {
  team_id: number;
  scan_id: number;
  title: string;
}) => {
  try {
    const response = await api.put(`/${team_id}/ai_bom/scan/${scan_id}`, { title });
    return response.data;
  } catch (error) {
    throw error;
  }
};


/** Team-scoped: POST /{team_id}/ai_bom/scan/{scan_id}/reinitialize with FormData */
const reinitializeAIBOMScanWithPayload = async (
  team_id: number,
  scan_id: number,
  start_scan_payload_string: string,
  uploaded_file?: File | null
) => {
  const form = buildScanFormData(start_scan_payload_string, uploaded_file);
  const response = await api.post<{ message: string }>(
    `/${team_id}/ai_bom/scan/${scan_id}/reinitialize`,
    form,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  toast.success("AI BOM scan restarted");
  return response.data;
};

export {
  getAIBOMScans,
  getAIBOMScanData,
  createAIBOMScan,
  deleteAIBOMScan,
  renameAIBOMScan,
  reinitializeAIBOMScanWithPayload,
}

// -------------------------------------------------------------- Remediation Types + API --------------------------------------------------------------

export interface RemediationFix {
    description: string
    original_code: string
    fixed_code: string
    language: string
    confidence: number
    validation_notes: string
    references: string[]
}

export interface RemediationExploitPayload {
    description: string
    payload: string
    impact_demonstration: string
    prerequisites: string
    difficulty: "trivial" | "easy" | "moderate" | "hard" | "expert"
    attack_vector: string
}

export interface KbRef { id: string; label?: string; name?: string | null; url?: string; basis?: string }
export interface KbCve {
    id: string
    url: string
    summary: string | null
    published?: string | null
    matched_on?: string
    cvss: { version: string | null; score: number | null; vector: string | null; severity: string | null } | null
}
export interface KbComplianceRef { framework: string; id: string; text: string; source: string; note?: string }
/** One finding code explained by the offline crypto knowledge base (no AI). */
export interface KbFindingDetail {
    code: string
    title: string
    observed?: string | null
    description: string
    attack: string
    impact: string
    category: string
    pqc?: string | null
    cwe: KbRef[]
    owasp_2021: KbRef[]
    owasp_2025: KbRef[]
    cves: KbCve[]
    standards: string[]
    compliance: KbComplianceRef[]
    remediation: { summary: string; steps: { platform: string; how: string }[] }
    verify: { label: string; command: string }[]
    references: string[]
}

/** In-house code fix for a CBOM finding (deterministic rewrite rules, no AI). */
export interface CbomCodeFix {
    version: string
    available: boolean
    kind: "code" | "dependency" | "config" | "manual" | "non-security-use"
    language: string
    original_code: string
    fixed_code: string
    diff: string
    confidence: number
    summary: string
    rules: string[]
    notes: string[]
    warnings: string[]
    commands: string[]
}

/** In-house exploit demonstration: narrative + a self-contained proof that runs only against keys, messages and
 * servers it creates on the analyst's machine (no AI, never touches the scanned system). */
export interface CbomExploitDemo {
    code: string
    family: string
    description: string
    difficulty: string
    attack_vector: string
    prerequisites: string
    impact_demonstration: string
    poc: { language: string; script: string; expected_marker: string; requires: string[] } | null
    verify: { label: string; command: string }[]
    safety: string
    version: string
}

export interface RemediationData {
    generated_at: string
    status: "completed" | "failed"
    fix?: RemediationFix
    exploit_payload?: RemediationExploitPayload | null
    diff?: string
    error?: string
    /** "knowledge_base" when built from the offline crypto knowledge base (CBOM) instead of a model. */
    source?: "knowledge_base"
    kb_version?: string
    details?: KbFindingDetail[]
    /** CBOM engine stamp ("kb+fixgen1+demo1"); results without it predate code fixes and are rebuilt. */
    engine?: string
    code_fix?: CbomCodeFix | null
    exploit_demo?: CbomExploitDemo | null
}

const generateFindingRemediation = async ({
    team_id,
    type,
    scan_id,
    finding_id,
}: {
    team_id: number
    type: "sast" | "iac" | "sbom_sca" | "mcp" | "llm" | "dast" | "cbom" | "ai_bom"
    scan_id: number
    finding_id: string
}): Promise<RemediationData> => {
    const response = await api.post<RemediationData>(
        `/${team_id}/${type}/scan/${scan_id}/finding/${finding_id}/remediate`
    )
    return response.data
}

// -------------------------------------------------------------- Discovery API Routes --------------------------------------------------------------

export interface DiscoveryConversation {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
}

const getDiscoveryConversations = async (): Promise<DiscoveryConversation[]> => {
    try {
        const response = await api.get("/agent_discovery/conversations")
        return response.data as DiscoveryConversation[]
    } catch (error) {
        showErrorToast(error,"Error fetching discovery conversations")
        throw error
    }
}

const deleteDiscoveryConversation = async (conversation_id: number) => {
    try {
        const response = await api.delete(`/agent_discovery/conversation/${conversation_id}`)
        toast.success("Discovery scan deleted")
        return response.data
    } catch (error) {
        throw error
    }
}

const renameDiscoveryConversation = async ({conversation_id, title}: {conversation_id: number, title: string}) => {
    try {
        const response = await api.put(`/agent_discovery/conversation/${conversation_id}`, { title: title })
        toast.success("Discovery scan renamed")
        return response.data
    } catch (error) {
        throw error
    }
}

const createDiscoveryConversation = async (title: string) => {
    try {
        const response = await api.post("/agent_discovery/conversation", { title: title })
        toast.success("Discovery scan created")
        return response.data.conversation_id as number  
    } catch (error) {
        throw error
    }
}

export interface DiscoveryConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

export interface DiscoveryConversationResponse {
    title: string
    repo_url: string | null
    scan_status: string
    data: any
    messages: DiscoveryConversationMessage[]
}

const getDiscoveryConversationMessages = async ({queryKey}: {queryKey: ['discovery-conversation-data', number]}): Promise<DiscoveryConversationResponse> => {
    const conversation_id = queryKey[1]
    try {
        const response = await api.get(`/agent_discovery/conversation/${conversation_id}`)
        return response.data as DiscoveryConversationResponse
    } catch (error) {
        showErrorToast(error,"Error fetching discovery conversation messages")
        throw error
    }
}

// The scan, export and re-run helpers went with the unused discovery sidebar (#29): the backend has none of their routes.
export { 
    getDiscoveryConversations, 
    deleteDiscoveryConversation, 
    renameDiscoveryConversation, 
    createDiscoveryConversation,
    getDiscoveryConversationMessages,
}

// -------------------------------------------------------------- Leakage API Routes --------------------------------------------------------------

export interface LeakageConversation {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
}

const getLeakageConversations = async (): Promise<LeakageConversation[]> => {
    try {
        const response = await api.get("/leakage/conversations")
        return response.data as LeakageConversation[]
    } catch (error) {
        showErrorToast(error,"Error fetching leakage conversations")
        throw error
    }
}

const deleteLeakageConversation = async (conversation_id: number) => {
    try {
        const response = await api.delete(`/leakage/conversation/${conversation_id}`)
        toast.success("Leakage scan deleted")
        return response.data
    } catch (error) {
        throw error
    }
}

const renameLeakageConversation = async ({conversation_id, title}: {conversation_id: number, title: string}) => {
    try {
        const response = await api.put(`/leakage/conversation/${conversation_id}`, { title: title })
        toast.success("Leakage scan renamed")
        return response.data
    } catch (error) {
        throw error
    }
}

const createLeakageConversation = async (title: string) => {
    try {
        const response = await api.post("/leakage/conversation", { title: title })
        toast.success("Leakage scan created")
        return response.data.conversation_id as number  
    } catch (error) {
        throw error
    }
}

export interface LeakageConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

export interface LeakageConversationResponse {
    title: string
    repo_url: string | null
    scan_status: string
    data: any
    messages: LeakageConversationMessage[]
}

const getLeakageConversationMessages = async ({queryKey}: {queryKey: ['leakage-conversation-data', number]}): Promise<LeakageConversationResponse> => {
    const conversation_id = queryKey[1]
    try {
        const response = await api.get(`/leakage/conversation/${conversation_id}`)
        return response.data as LeakageConversationResponse
    } catch (error) {
        showErrorToast(error,"Error fetching leakage conversation messages")
        throw error
    }
}

// The scan, export and re-run helpers went with the unused leakage sidebar (#29): the backend has none of their routes.
export { 
    getLeakageConversations, 
    deleteLeakageConversation, 
    renameLeakageConversation, 
    createLeakageConversation,
    getLeakageConversationMessages,
}

// -------------------------------------------------------------- Guardrails API Routes (DEPRECATED) --------------------------------------------------------------
// @deprecated Guardrails product UI is removed from user-facing surfaces.
// These helpers remain for internal/API callers and Deprecated* page exports — do not call from new UI.

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
export interface GuardrailsIntegration {
    id: number
    title: string
    created_at: string
    last_updated: string
    api_key: string
    scanners_enabled?: string[]
    owner_user_email?: string
    owner_user_full_name?: string
}

/** Dashboard for guardrails list page: card_data (log counts), risk score counts, daily high/critical usage */
export interface GuardrailsListDashboardData {
    card_data: {
        total_logs: number
        pending_logs: number
        started_logs: number
        not_started_logs: number
        success_logs: number
        failure_logs: number
    }
    past_30_days_risk_score_data: {
        critical: number
        high: number
        medium: number
        low: number
    }
    /** Date string (YYYY-MM-DD) -> count of high/critical risks that day */
    high_or_critical_risks_daily_usage: Record<string, number>
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const getGuardrailsListDashboard = async (team_id: number): Promise<GuardrailsListDashboardData> => {
    try {
        const response = await api.get(`/guardrails/${team_id}/integrations/dashboard`)
        return response.data as GuardrailsListDashboardData
    } catch (error) {
        showErrorToast(error, "Error fetching guardrails list dashboard")
        throw error
    }
}

/** Response from GET /guardrails/{team_id}/integrations (includes dashboard_data) */
export interface GuardrailsIntegrationsResponse {
    integrations: GuardrailsIntegration[]
    dashboard_data: GuardrailsListDashboardData
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const getGuardrailsIntegrations = async (team_id: number): Promise<GuardrailsIntegrationsResponse> => {
    try {
        const response = await api.get(`/guardrails/${team_id}/integrations`)
        const data = response.data as { integrations: GuardrailsIntegration[]; dashboard_data: GuardrailsListDashboardData }
        return data
    } catch (error) {
        showErrorToast(error,"Error fetching guardrails integrations")
        throw error
    }
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const deleteGuardrailsIntegration = async (team_id: number, integration_id: number) => {
    try {
        const response = await api.delete(`/guardrails/${team_id}/integration/${integration_id}`)
        toast.success("Guardrails integration deleted")
        return response.data
    } catch (error) {
        showErrorToast(error,"Error deleting guardrails integration")
        throw error
    }
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const renameGuardrailsIntegration = async ({ team_id, integration_id, title }: { team_id: number; integration_id: number; title: string }) => {
    return updateGuardrailsIntegration({ team_id, integration_id, data: { title } })
}

export interface GuardrailsIntegrationLog {
    id: string
    status: "success" | "failure" | "pending" | "started" | "NOT_STARTED" | "retry"
    created_at: string
    input_prompt: string
    results: {
        sanitized_prompt: string
        anonymize?: {
            valid: boolean , 
            score : number
        } | null , 
        toxicity?: {
            valid: boolean , 
            score : number
        } | null 
        tokenlimit?: {
            valid: boolean , 
            score : number
        } | null 
        promptinjection?: {
            valid: boolean , 
            score : number
        } | null 
        regex?: {
            valid: boolean , 
            score : number
        } | null 
        code? : {
            valid: boolean , 
            score : number
        } | null 
        secrets?: {
            valid: boolean , 
            score : number
        } | null 
    } | null
}

export interface AnonymizeContext {
    preamble?: string
    threshold?: number
    allowed_names?: string[]
}

export interface ToxicityContext {
    threshold?: number
}

export interface TokenLimitContext {
    max_tokens?: number
}

export interface PromptInjectionContext {
    threshold?: number
}

export interface RegexContext {
    regex_patterns?: string[]
    redact?: boolean
}

export interface CodeContext {
    languages?: string[]
    is_blocked?: boolean
}

export interface SecretsContext {
    redact_mode?: "REDACT_PARTIAL" | "REDACT_ALL" | "REDACT_HASH"
}

export interface SettingsData {
    anonymize_context?: AnonymizeContext
    toxicity_context?: ToxicityContext
    tokenlimit_context?: TokenLimitContext
    promptinjection_context?: PromptInjectionContext
    regex_context?: RegexContext
    code_context?: CodeContext
    secrets_context?: SecretsContext
}
/** Dashboard card metrics (total logs, today, trend, month, active scanners) */
export interface GuardrailsDashboardCardData {
    total_logs: number
    total_logs_today: number
    percentage_increase_or_decrease_in_total_logs_compared_to_yesterday: number
    total_logs_this_month: number
    total_active_scanners: number
}

/** Log status counts for radial chart (successful/failed/pending/started/not_started) */
export interface GuardrailsRadialChartData {
    total_logs: number
    successful_logs: number
    failed_logs: number
    pending_logs: number
    started_logs: number
    not_started_logs: number
}

/** Risk score counts by severity (critical/high/medium/low) */
export interface GuardrailsRiskScoreData {
    critical: number
    high: number
    medium: number
    low: number
}

/** Dashboard data returned by get_guardrails_integration_dashboard_data */
export interface GuardrailsDashboardData {
    card_data: GuardrailsDashboardCardData
    radial_chart_data: GuardrailsRadialChartData
    /** Date string (YYYY-MM-DD) -> count */
    recent_daily_detections_usage: Record<string, number>
    /** Date string (YYYY-MM-DD) -> count of high or critical risks that day */
    high_or_critical_risks_daily_usage: Record<string, number>
    past_30_days_risk_score_data: GuardrailsRiskScoreData
    past_60_days_risk_score_data: GuardrailsRiskScoreData
}

export interface GuardrailsIntegrationDashboard {
    dashboard_data: GuardrailsDashboardData
    api_key: string
    log_data: GuardrailsIntegrationLog[]
    settings: SettingsData
    integration_settings?: IntegrationSettingsData | Record<string, unknown> | null
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const getGuardrailsIntegrationDashboard = async ({queryKey}: {queryKey: ['guardrails-integration-dashboard', string, string, number, number]}): Promise<GuardrailsIntegrationDashboard> => {
    const [, team_id, integration_id, limit, offset] = queryKey
    try {
        const response = await api.get(`/guardrails/${team_id}/integration/${integration_id}`, {
            params: { limit, offset },
        })
        return response.data as GuardrailsIntegrationDashboard
    } catch (error) {
        showErrorToast(error,"Error fetching guardrails integration dashboard")
        throw error
    }
}

export interface CreateGuardrailsIntegrationData {
    title: string
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const createGuardrailsIntegration = async (team_id: number, data: CreateGuardrailsIntegrationData) => {
    try {
        const response = await api.post(`/guardrails/${team_id}/integration`, data)
        toast.success("Guardrails integration created")
        return response.data
    } catch (error) {
        showErrorToast(error,"Error creating guardrails integration")
        throw error
    }
}

/** Jira settings for guardrails integration (matches backend JiraTeamSettingsData in guardrails schemas) */
export interface GuardrailsJiraSettingsData {
    jira_project_id?: string | null
}

export interface IntegrationSettingsData {
    jira?: GuardrailsJiraSettingsData | null
}

export interface UpdateGuardrailsIntegrationData {
    title?: string
    settings?: SettingsData
    integration_settings?: IntegrationSettingsData
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const updateGuardrailsIntegration = async ({ team_id, integration_id, data }: { team_id: number; integration_id: number; data: UpdateGuardrailsIntegrationData }) => {
    try {
        const response = await api.put(`/guardrails/${team_id}/integration/${integration_id}`, data)
        toast.success("Guardrails integration updated")
        return response.data
    } catch (error) {
        showErrorToast(error,"Error updating guardrails integration")
        throw error
    }
}

/** @deprecated Guardrails UI removed — do not call from user-facing frontend. */
const getGuardrailsIntegrationSettings = async (team_id: number, integration_id: number) => {
    try {
        const response = await api.get(`/guardrails/${team_id}/integration/${integration_id}/settings`)
        return response.data as { settings: SettingsData }
    } catch (error) {
        showErrorToast(error,"Error fetching guardrails integration settings")
        throw error
    }
}

export { 
    getGuardrailsIntegrations, 
    getGuardrailsListDashboard,
    deleteGuardrailsIntegration, 
    renameGuardrailsIntegration,
    getGuardrailsIntegrationDashboard,
    createGuardrailsIntegration,
    updateGuardrailsIntegration,
    getGuardrailsIntegrationSettings
}

// -------------------------------------------------------------- DAST API Routes --------------------------------------------------------------

/** List item from return_dast_list_item (GET /{team_id}/dast/scans) */
export interface DASTListItem {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    estimated_credits: number | null
    owner_user_email: string | null
    owner_user_full_name: string | null
    info: { current?: number } | null
    risk_data: { total_critical: number; total_high: number; total_medium: number; total_low: number }
    target_url: string | null
    average_risk_score: number
    /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
    risk_posture?: RiskPosture | null
    /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
    risk_posture_status?: string | null
    urls_scanned: number
    coverage_percentage: number
}

/** List dashboard from generate_dast_dashboard_data */
export interface DASTListDashboardData {
    card_data: {
        total_scans: number
        total_critical_issues: number
        total_high_issues: number
        total_medium_issues: number
        total_low_issues: number
        average_risk_score: number
        /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
        risk_posture?: RiskPosture | null
        /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
        risk_posture_status?: string | null
    }
    severity_distribution: { critical: number; high: number; medium: number; low: number }
    issues_over_time: Record<string, { critical: number; high: number; medium: number; low: number }>
    security_posture_overview: Record<string, number>
    owasp_top_10_issues: Record<string, number>
    average_risk_score_per_category: Record<string, number>
    average_risk_score_per_confidence: { high: number; medium: number; low: number }
    compliance_violations: Record<string, number>
}

export interface DASTListResponse {
    scans_list_data: DASTListItem[]
    dashboard_data: DASTListDashboardData
}

/** Single-scan dashboard from generate_scan_dashboard(scan_type="dast") */
export interface DASTSingleScanDashboard {
    card_data: {
        total_critical_issues: number
        total_high_issues: number
        total_medium_issues: number
        total_low_issues: number
        average_risk_score: number
        /** the one 0-100 risk score, grade and words (backend risk_scale.posture; utils/riskPosture.ts); absent: older backend */
        risk_posture?: RiskPosture | null
        /** "incomplete": finished but not enough to score (shown "incomplete", never A); absent: older backend */
        risk_posture_status?: string | null
        urls_scanned: number
        coverage_percentage: number
    }
    severity_distribution: { critical: number; high: number; medium: number; low: number }
    compliance_status: Record<string, number>
    owasp_top_10_issues: Record<string, number>
    vulnerability_category_issues_distribution: Record<string, number>
    risk_scores_per_category: Record<string, { critical: number; high: number; medium: number; low: number }>
    confidence_distribution: { high: number; medium: number; low: number }
    security_category_assessment: Record<string, number>
    compliance_risk_assessment: Record<string, number>
    remediation_metrics: {
        total_findings: number
        total_fixed: number
        total_in_progress: number
        total_not_started: number
        total_ignored: number
    }
}

/** Response from GET /{team_id}/dast/scan/{scan_id} (get_scan) */
export interface DastOtpChallenge {
    challenge_id: string
    status: "waiting" | "submitted" | "consumed" | "verified" | "expired" | "failed" | "superseded"
    prompt_hint?: string
    expires_at?: string
    attempt?: number
    max_attempts?: number
}

export interface DASTScanResponse {
    title: string
    scan_metadata: Record<string, unknown> | null
    scan_status: string
    findings: unknown[]
    dashboard: DASTSingleScanDashboard | null
    messages: unknown[]
    integration_settings: Record<string, unknown> | null
    info: { current?: number; error?: string; otp_challenge?: DastOtpChallenge } | null
    data: unknown
}

const getDASTScans = async (team_id: number): Promise<DASTListResponse> => {
    try {
        const response = await api.get(`/${team_id}/dast/scans`)
        return response.data as DASTListResponse
    } catch (error) {
        showErrorToast(error, "Error fetching DAST scans")
        throw error
    }
}

const getDASTScan = async (team_id: number, scan_id: number): Promise<DASTScanResponse> => {
    try {
        const response = await api.get(`/${team_id}/dast/scan/${scan_id}`)
        return response.data as DASTScanResponse
    } catch (error) {
        showErrorToast(error, "Error fetching DAST scan")
        throw error
    }
}

const deleteDASTScan = async (team_id: number, scan_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/dast/scan/${scan_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameDASTScan = async ({ team_id, scan_id, title }: { team_id: number; scan_id: number; title: string }) => {
    try {
        const response = await api.put(`/${team_id}/dast/scan/${scan_id}`, { title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createDASTScan = async (team_id: number, title: string): Promise<number> => {
    try {
        const response = await api.post(`/${team_id}/dast/scan`, { title })
        toast.success("DAST scan created")
        return (response.data as { scan_id: number }).scan_id
    } catch (error) {
        throw error
    }
}

export interface DASTConversation {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_status: string
    target_url: string | null
    attack_modules: string[] | null
    scan_force: string | null
}

const getDASTConversations = async (): Promise<DASTConversation[]> => {
    try {
        const response = await api.get("/dast/conversations")
        return response.data as DASTConversation[]
    } catch (error) {
        showErrorToast(error,"Error fetching dast conversations")
        throw error
    }
}

const deleteDASTConversation = async (conversation_id: number) => {
    try {
        const response = await api.delete(`/dast/conversation/${conversation_id}`)
        return response.data
    } catch (error) {
        throw error
    }
}

const renameDASTConversation = async ({conversation_id, title}: {conversation_id: number, title: string}) => {
    try {
        const response = await api.put(`/dast/conversation/${conversation_id}`, { title: title })
        return response.data
    } catch (error) {
        throw error
    }
}

const createDASTConversation = async (title: string) => {
    try {
        const response = await api.post("/dast/conversation", { title: title })
        toast.success("DAST scan created")
        return response.data.conversation_id as number  
    } catch (error) {
        throw error
    }
}

export interface DASTConversationMessage {
    id: number
    content: string
    role: "user" | "assistant"
    timestamp: string
    is_streaming: boolean
}

export interface DASTConversationResponse {
    title: string
    target_url: string | null
    auth_mode: "form_based" | "header_cookie_based" | null
    attack_modules: string[] | null
    scan_force: string | null
    exclude_url_patterns: string[] | null
    scan_status: string
    data: any
    messages: DASTConversationMessage[]
}

const getDASTConversationMessages = async ({queryKey}: {queryKey: ['dast-conversation-data', number]}): Promise<DASTConversationResponse> => {
    const conversation_id = queryKey[1]
    try {
        const response = await api.get(`/dast/conversation/${conversation_id}`)
        return response.data as DASTConversationResponse
    } catch (error) {
        showErrorToast(error,"Error fetching dast conversation messages")
        throw error
    }
}

export type DastAuthType = "password" | "session" | "otp_form"
export type DastOtpSource = "static" | "totp" | "interactive"

/** Auth fields for DAST (matches backend AuthRequirements). Required fields depend on auth_type (default: "password"). */
export interface AuthRequirements {
    auth_type?: DastAuthType
    login_url?: string | null
    xpath_of_username_field?: string | null
    xpath_of_password_field?: string | null
    username?: string | null
    password?: string | null
    xpath_of_submit_button?: string | null
    session_cookie?: string | null
    auth_header_name?: string | null
    auth_header_value?: string | null
    local_storage_json?: string | null
    session_storage_json?: string | null
    session_check_url?: string | null
    logged_in_indicator?: string | null
    xpath_of_send_otp_button?: string | null
    xpath_of_otp_field?: string | null
    otp_source?: DastOtpSource | null
    otp_code?: string | null
    totp_secret?: string | null
    mpin?: string | null
    xpath_of_mpin_field?: string | null
    xpath_of_mpin_submit_button?: string | null
}

/** DAST start payload (matches backend StartDASTScanData). Include and exclude URL patterns are not used together. Auth is required. */
export interface StartDASTScanData {
    target_url: string
    auth: AuthRequirements
    scan_speed?: "fast" | "medium" | "slow"
    max_urls?: number
    additional_urls_to_scan?: string[] | null
    exclude_url_patterns?: string[] | null
    include_url_patterns?: string[] | null
}

/** Start DAST scan via team-scoped route POST /{team_id}/dast/scan/{scan_id}/start */
const startDASTScan = async (
    { team_id, scan_id, dast }: { team_id: number; scan_id: number; dast: StartDASTScanData }
) => {
    const dastPayload = { ...dast, max_urls: dast.max_urls ?? 100 }
    const payloadString = JSON.stringify({ dast: dastPayload })
    return startScan(team_id, "dast", scan_id, payloadString, null)
}


/** Reinitialize DAST scan via POST /{team_id}/dast/scan/{scan_id}/reinitialize */
const reinitializeDASTScan = async (
    { team_id, scan_id, dast }: { team_id: number; scan_id: number; dast: StartDASTScanData }
) => {
    try {
        const dastPayload = { ...dast, max_urls: dast.max_urls ?? 100 }
        const payloadString = JSON.stringify({ dast: dastPayload })
        const form = buildScanFormData(payloadString, null)
        const response = await api.post(
            `/${team_id}/dast/scan/${scan_id}/reinitialize`,
            form,
            { headers: { "Content-Type": "multipart/form-data" } }
        )
        toast.success("DAST scan restarted")
        return response.data
    } catch (error) {
        throw error
    }
}

export interface DastProfileAuthPublic {
    auth_type?: DastAuthType
    login_url?: string
    xpath_of_username_field?: string
    xpath_of_password_field?: string
    username?: string
    xpath_of_submit_button?: string
    auth_header_name?: string
    session_check_url?: string
    logged_in_indicator?: string
    xpath_of_send_otp_button?: string
    xpath_of_otp_field?: string
    otp_source?: DastOtpSource
    xpath_of_mpin_field?: string
    xpath_of_mpin_submit_button?: string
}

export type DastScheduleKind =
    | "off"
    | "hourly"
    | "every_n_hours"
    | "daily"
    | "weekdays"
    | "weekly"
    | "monthly"
    | "once"
    | "cron"

export interface DastScheduleConfig {
    kind?: DastScheduleKind
    times?: string[] | null
    interval_hours?: number | null
    weekday?: number | null
    monthday?: number | null
    once_at?: string | null
    cron?: string | null
}

export interface DastScanProfile {
    id: number
    team_id: number
    owner_user_id: number
    title: string
    enabled: boolean
    target_url: string
    allowed_hosts: string[]
    auth: DastProfileAuthPublic
    scan_speed: "fast" | "medium" | "slow"
    max_urls: number
    additional_urls_to_scan: string[] | null
    exclude_url_patterns: string[] | null
    include_url_patterns: string[] | null
    schedule_kind: DastScheduleKind
    schedule_time: string | null
    schedule_weekday: number | null
    schedule_config?: DastScheduleConfig | null
    next_run_at: string | null
    inflight_scan_id: number | null
    last_scan_id: number | null
    last_run_at: string | null
    consent_ok: boolean
    created_at: string | null
    last_updated: string | null
}

export interface DastProfileWrite {
    title: string
    target_url: string
    auth: AuthRequirements
    allowed_hosts?: string[] | null
    scan_speed?: "fast" | "medium" | "slow"
    max_urls?: number
    additional_urls_to_scan?: string[] | null
    exclude_url_patterns?: string[] | null
    include_url_patterns?: string[] | null
    schedule_kind?: DastScheduleKind
    schedule_time?: string | null
    schedule_weekday?: number | null
    schedule_config?: DastScheduleConfig | null
    enabled?: boolean
    consent_ok: boolean
}

const listDASTProfiles = async (team_id: number): Promise<DastScanProfile[]> => {
    try {
        const response = await api.get(`/${team_id}/dast/profiles`)
        return response.data?.profiles ?? []
    } catch (error) {
        showErrorToast(error, "Error fetching DAST profiles")
        throw error
    }
}

const createDASTProfile = async (team_id: number, body: DastProfileWrite): Promise<DastScanProfile> => {
    try {
        const response = await api.post(`/${team_id}/dast/profiles`, body)
        toast.success("DAST profile saved")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error creating DAST profile")
        throw error
    }
}

const updateDASTProfile = async (
    team_id: number,
    profile_id: number,
    body: Partial<DastProfileWrite>
): Promise<DastScanProfile> => {
    try {
        const response = await api.put(`/${team_id}/dast/profiles/${profile_id}`, body)
        toast.success("DAST profile updated")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error updating DAST profile")
        throw error
    }
}

const deleteDASTProfile = async (team_id: number, profile_id: number) => {
    try {
        const response = await api.delete(`/${team_id}/dast/profiles/${profile_id}`)
        toast.success("DAST profile deleted")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error deleting DAST profile")
        throw error
    }
}

const submitDASTScanOtp = async (
    team_id: number,
    scan_id: number,
    challenge_id: string,
    otp_code: string
): Promise<{ status: string; challenge_id: string }> => {
    const response = await api.post(`/${team_id}/dast/scan/${scan_id}/otp`, {
        challenge_id,
        otp_code,
    })
    return response.data as { status: string; challenge_id: string }
}

const runDASTProfile = async (team_id: number, profile_id: number) => {
    try {
        const response = await api.post(`/${team_id}/dast/profiles/${profile_id}/run`)
        toast.success("DAST scan started")
        return response.data as { scan_id: number; task_id: string; status: string; credits?: number }
    } catch (error) {
        showErrorToast(error, "Error starting DAST profile")
        throw error
    }
}

export { 
    getDASTScans,
    getDASTScan,
    submitDASTScanOtp,
    deleteDASTScan,
    renameDASTScan,
    createDASTScan,
    getDASTConversations,
    deleteDASTConversation,
    renameDASTConversation,
    createDASTConversation,
    getDASTConversationMessages,
    startDASTScan,
    reinitializeDASTScan,
    listDASTProfiles,
    createDASTProfile,
    updateDASTProfile,
    deleteDASTProfile,
    runDASTProfile
}

// -------------------------------------------------------------- CI/CD API Routes --------------------------------------------------------------

export interface CicdIntegration {
    id: number
    title: string
    created_at: string
    last_updated: string
    scan_type: "sast" | "dast" | "cbom" | "llm" | "mcp" | "iac" | "leakage" | "sbom_sca" | "agent_discovery"
    /** A label ("cicd12-…1a2b"), never the key: the key is shown once, at create or rotate (issue #99) */
    api_key: string
    api_key_state?: "active" | "revoked"
    api_key_hint?: string | null
    api_key_issued_at?: string | null
    api_key_issued_by?: string | null
    /** The caller owns the integration or is a team admin: may rotate and revoke its key */
    can_manage_api_key?: boolean
}

/** Vulns-over-time chart data: date string -> counts by severity (from get_cicd_list_dashboard_data) */
export type CicdListDashboardData = Record<string, { Critical: number; High: number; Medium: number; Low: number }>

/** Response from GET /{team_id}/cicd/integrations */
export interface CicdIntegrationsResponse {
    integrations: CicdIntegration[]
    dashboard_data: CicdListDashboardData
}

const getCicdIntegrations = async (team_id: number): Promise<CicdIntegrationsResponse> => {
    try {
        const response = await api.get(`/${team_id}/cicd/integrations`)
        return response.data as CicdIntegrationsResponse
    } catch (error) {
        showErrorToast(error,"Error fetching CI/CD integrations")
        throw error
    }
}

export interface CreateCicdIntegrationData {
    title: string
    scan_type: "sast" | "dast" | "cbom"
}

/** Answer of create and rotate: the only place the plaintext key appears (show it once, never store it) */
export interface CicdIssuedApiKey {
    integration_id: number
    api_key: string
    warning?: string
    api_key_state?: "active" | "revoked"
    api_key_hint?: string
}

// A refused create, delete or update is only thrown: the CI/CD pages' onError shows the one error toast, and the pages
// say a delete or an update succeeded themselves (utils/toastPolicy.ts; both used to, #27).
const createCicdIntegration = async (team_id: number, data: CreateCicdIntegrationData): Promise<CicdIssuedApiKey> => {
    const response = await api.post(`/${team_id}/cicd/integration`, data)
    toast.success("CI/CD integration created")
    return response.data as CicdIssuedApiKey
}

/** Issue a new key (owner or team admin); the old key stops working at once */
const rotateCicdApiKey = async (team_id: number, integration_id: number): Promise<CicdIssuedApiKey> => {
    try {
        const response = await api.post(`/${team_id}/cicd/integration/${integration_id}/api-key/rotate`)
        return response.data as CicdIssuedApiKey
    } catch (error) {
        showErrorToast(error,"Error issuing a new CI/CD API key")
        throw error
    }
}

/** Revoke the key (owner or team admin): pipelines get 401 until a new key is issued */
const revokeCicdApiKey = async (team_id: number, integration_id: number): Promise<{ integration_id: number; api_key_state: "revoked"; message: string }> => {
    try {
        const response = await api.delete(`/${team_id}/cicd/integration/${integration_id}/api-key`)
        return response.data
    } catch (error) {
        showErrorToast(error,"Error revoking the CI/CD API key")
        throw error
    }
}

/** CBOM policy gate of the hosted CI path (backend utilities/cicd/cbom_gate.py) */
/** One rule a finding broke under the CBOM gate policy (SOW S1); "waived" carries the exception that allowed it. */
export interface CicdCbomGateRule {
    rule: "finding_code" | "banned_algorithm" | "min_key_size" | "deprecated_algorithm" | "quantum_vulnerable"
    outcome: "fail" | "warn" | "waived"
    detail: string
    /** the blocked finding code (rule finding_code: one entry per code) */
    code?: string
    exception_id?: string
    reason?: string
    expires?: string
}

export interface CicdCbomGateEntry {
    codes: string[]
    title: string
    location: string
    line: number | null
    impact: string | null
    /** absent on verdicts stored before the per-team policy */
    rules?: CicdCbomGateRule[]
}

export interface CicdCbomGate {
    /** the policy's name ("cbom-code-high" on verdicts stored before the per-team policy) */
    policy: string
    policy_source?: "default" | "team" | "integration" | "unreadable"
    policy_version?: number | null
    policy_digest?: string
    verdict: "pass" | "fail" | "no_result"
    fail_codes: string[]
    failing_count: number
    failing: CicdCbomGateEntry[]
    truncated: boolean
    rules_failed?: Partial<Record<CicdCbomGateRule["rule"], number>>
    warning_count?: number
    warnings?: CicdCbomGateEntry[]
    waived_count?: number
    waived?: CicdCbomGateEntry[]
    expired_exceptions?: { id: string; expires: string; reason: string }[]
    reason: string
}

export interface CicdLog {
    id: string
    created_at: string
    last_updated?: string
    status: "pending" | "started" | "NOT_STARTED" | "success" | "failure" | "retry"
    results: any | null
    /** SAST (and similar) dashboard metrics; generated per log from results */
    dashboard?: SastDashboardData | null
    /** Credits consumed by this scan; may be null for older logs */
    credits_consumed?: number | null
    /** Error message when scan failed; may be null */
    error?: string | null
    scan_id?: number | null
    profile_id?: number | null
    trigger?: string | null
    scan_kind?: string | null
    /** CBOM policy gate verdict the pipeline received (POST /cicd/cbom/scan); null for logs made before the gate */
    gate?: CicdCbomGate | null
    cbom_page?: {
        data?: unknown
        dashboard?: CbomScanDashboardData | null
        findings?: CbomFinding[] | null
        scan_metadata?: CbomScanMetadata | Record<string, unknown> | null
    } | null
}

/** Per-date counts by impact (Critical, High, Medium, Low). Keys are date strings YYYY-MM-DD. */
export type VulnsOverTimeChartData = Record<string, { Critical?: number; High?: number; Medium?: number; Low?: number }>

export interface CicdIntegrationDashboard {
    cicd_integration_id: number
    title: string
    created_at: string
    last_updated: string
    scan_type: "sast" | "dast" | "cbom" | "llm" | "mcp" | "iac" | "leakage" | "sbom_sca" | "agent_discovery"
    /** A label, never the key (see CicdIntegration.api_key) */
    api_key: string
    api_key_state?: "active" | "revoked"
    api_key_hint?: string | null
    api_key_issued_at?: string | null
    api_key_issued_by?: string | null
    can_manage_api_key?: boolean
    integration_active?: boolean
    integration_settings?: Record<string, { jira_project_id?: string | null; auto_create_tickets?: boolean | null } | null> | null
    scan_settings?: Record<string, { app_lang?: SastAppLang; exclude_path_arrays?: string[][] | null; scan_binaries?: boolean; include_vendored?: boolean } | null> | null
    logs: CicdLog[]
    /** Vulns-over-time chart data (date -> severity counts); from get_cicd_vuln_chart_data */
    dashboard_data?: VulnsOverTimeChartData | null
}

const getCicdIntegrationDashboard = async ({queryKey}: {queryKey: ['cicd-integration-dashboard', string, string, number, number]}): Promise<CicdIntegrationDashboard> => {
    const [, team_id, integration_id, limit, offset] = queryKey
    try {
        const response = await api.get(`/${team_id}/cicd/integration/${integration_id}`, {
            params: { limit, offset },
        })
        return response.data as CicdIntegrationDashboard
    } catch (error) {
        showErrorToast(error,"Error fetching CI/CD integration dashboard")
        throw error
    }
}

const deleteCicdIntegration = async (team_id: number, integration_id: number) => {
    const response = await api.delete(`/${team_id}/cicd/integration/${integration_id}`)
    return response.data
}

export interface CicdIntegrationSettingsData {
    jira?: { jira_project_id?: string | null; auto_create_tickets?: boolean | null } | null
}

export interface CicdScanSettingsData {
    sast?: {
        app_lang: SastAppLang
        exclude_path_arrays?: string[][] | null
    } | null
    cbom?: {
        scan_binaries: boolean
        include_vendored: boolean
    } | null
}

export interface UpdateCicdIntegrationData {
    title?: string
    integration_settings?: CicdIntegrationSettingsData | null
    scan_settings?: CicdScanSettingsData | null
}

const updateCicdIntegration = async ({ team_id, integration_id, data }: { team_id: number; integration_id: number; data: UpdateCicdIntegrationData }) => {
    const response = await api.put(`/${team_id}/cicd/integration/${integration_id}`, data)
    return response.data
}

/** @deprecated Use updateCicdIntegration with { team_id, integration_id, data: { title } } */
const renameCicdIntegration = async ({ team_id, integration_id, title }: { team_id: number; integration_id: number; title: string }) => {
    return updateCicdIntegration({ team_id, integration_id, data: { title } })
}

export { 
    getCicdIntegrations,
    createCicdIntegration,
    rotateCicdApiKey,
    revokeCicdApiKey,
    getCicdIntegrationDashboard,
    deleteCicdIntegration,
    updateCicdIntegration,
    renameCicdIntegration
}

// ---------------------------------------------------------------------------------- CBOM Sources API Routes ----------------------------------------------------------------------------------
// Scan nodes, servers, clusters, databases, cloud accounts, network scope and evidence for the CBOM
// scanner (backend/routers/cbom_sources.py).  Secrets are write-only: send them in `secrets`, read back
// only `secrets_set`.  Pollers and list fetchers never toast (they run every few seconds); mutations do.

export type CbomSourceKind =
    | "linux_servers" | "windows_servers" | "active_directory" | "vcenter" | "kubernetes" | "database"
    | "aws_account" | "azure_subscription" | "gcp_project" | "oci_tenancy" | "ca_connector" | "idp" | "network_range"
    | "appliance" | "key_manager" | "host_agent" | "container_images" | "ct_logs"
export type CbomSourceGroup = "servers" | "kubernetes" | "databases" | "cloud" | "identity" | "network"
export type CbomNodeStatus = "pending_registration" | "registration_expired" | "online" | "offline"
/** A team never-scan host name that a scan node's latest job could not resolve (backend held.never_scan_held). */
export interface CbomNeverScanHeld {
    name: string
    node_id: number
    node_name: string
    /** when the node first reported it in this unbroken run of jobs (ISO, UTC) */
    since: string | null
    last_seen: string | null
    job_id: number
}

export type CbomTestStatus = "never" | "pending" | "passed" | "partial" | "failed" | "not_available" | "error" | "skipped"
export type CbomJobStatus = "pending" | "claimed" | "success" | "failure" | "cancelled" | "expired"
export type CbomRunStatus = "queued" | "running" | "done" | "partial" | "failed" | "cancelled"
/** Evidence confidence (CB-18): E0 Unknown, E1 Self-attested, E2 Documented, E3 Verified. Not the quantum risk grade. */
export type CbomConfidence = "E0" | "E1" | "E2" | "E3"
/** Why an evidence area or vendor counts at E0: the "Q0 gap" it creates in the risk register. */
export type CbomQ0GapReason = "no_answer" | "rated_unknown" | "evidence_expired" | "vendor_not_asked" | "vendor_no_response"
    | "vendor_link_expired" | "vendors_missing"
export interface CbomQ0Gap { reason: CbomQ0GapReason; text: string; detail: string | null }
export interface CbomQ0GapEntry extends CbomQ0Gap {
    id: string
    kind: "area" | "area_rollup" | "vendor"
    area_key: string | null
    vendor_id: number | null
    title: string
    counted: boolean
    as_of: string
}
export type CbomIncludeKey = "servers" | "kubernetes" | "databases" | "cloud" | "network"
export type CbomInclude = Partial<Record<CbomIncludeKey, boolean>>

export interface CbomNodeVault {
    enabled: boolean | null
    providers: string[] | null
    /** ZS_VAULT_PATH_PREFIX as the node reads it, written without the KV v2 data/ segment */
    prefix: string | null
    /** per provider: "ready", or what is missing on the node (never a token) */
    setup: Record<string, string>
}

export interface CbomScanNode {
    id: number
    team_id: number
    owner_user_id: number
    name: string
    segment: string
    timezone: string
    deployment: "docker" | "ova" | "ami" | "helm"
    proxy_url: string | null
    has_proxy_ca: boolean
    proxy_tls_inspect: boolean
    /** #199: the proxy's user name when it needs a login (never the password: it stays on the node's host) */
    proxy_user?: string | null
    status: CbomNodeStatus
    registration_issued_at: string | null
    registration_expires_at: string | null
    enrolled_at: string | null
    hostname: string | null
    node_version: string | null
    /** the commit the node's image was built from (12 characters), null when it reports none (staging QA B6-1) */
    node_build?: string | null
    /** does it run this server's node build? (backend node_release.node_update) */
    update?: CbomNodeUpdate
    source_ips: string[]
    ssh_public_key: string | null
    capabilities: Record<string, unknown>
    /** #364: what the node reported for vault credentials (backend vault_support.node_vault); enabled is null
     *  until it reports (an older node, or never connected) */
    vault?: CbomNodeVault
    clock_skew_s: number | null
    clock_in_sync: boolean | null
    last_heartbeat_at: string | null
    last_claim_at: string | null
    last_seen_ip: string | null
    last_node_error: string | null
    /** "required": every request is signed with the node's Ed25519 key; "legacy": enrolled before signing existed */
    signing: "required" | "legacy"
    /** SHA-256 of the client certificate the proxy verified at enrollment (mTLS), or null */
    client_cert_sha256: string | null
    /** "agent": collects only its own host, never given a credential (ZS_MODE=agent); pool_id: its agent pool token */
    mode?: "agent" | "agentless"
    pool_id?: number | null
    assigned_targets: number
    sources: number
    row_version: number
    created_at: string | null
    last_updated: string | null
}

export interface CbomNodeUpdate {
    /** update_available: an older version, or no build id; newer: ahead of the server; unknown: nothing to compare */
    state: "current" | "update_available" | "newer" | "unknown"
    reason: "same_build" | "same_version" | "older_version" | "different_version" | "no_build_id" | "different_build"
        | "newer_version" | "no_server_build" | "not_reported" | "compare_failed" | null
    message: string | null
    /** "<version>+<12-character commit>" of the node build this server ships, or null */
    server_build: string | null
    /** the release this server ships ("1.0.4"), named by "Update available: 1.0.4" (#361); absent from an older API */
    server_version?: string | null
}

export interface CbomNodeWrite {
    name?: string
    segment?: string
    timezone?: string
    deployment?: CbomScanNode["deployment"]
    proxy_url?: string | null
    proxy_ca_pem?: string | null
    proxy_tls_inspect?: boolean
    proxy_user?: string | null
    expected_version?: number
}

export interface CbomTestSample {
    target: string
    status: string
    reachable?: boolean
    login?: boolean
    privilege?: boolean
    note?: string
}

// #150: an admin's decision about a host key a scan node remembered under trust on first use
export interface CbomHostKeyReset {
    id: number
    source_id: number
    node_id: number
    job_id: number
    target: string
    port: number
    action: "accept" | "forget"
    fingerprint: string | null
    pinned_fingerprint: string | null
    status: "pending" | "applied" | "superseded"
    requested_by_user_id: number
    requested_at: string
    applied_at: string | null
    applied_job_id: number | null
}

export interface CbomHostKeyResetBody {
    job_id: number
    target: string
    action: "accept" | "forget"
    fingerprint?: string
}

export interface CbomAwsCheck {
    check: string
    status: "pass" | "fail" | "skipped" | "error" | "warning"
    detail: string
}

export interface CbomSource {
    id: number
    team_id: number
    owner_user_id: number
    kind: CbomSourceKind
    kind_label: string
    group: CbomSourceGroup
    name: string
    node_id: number | null
    node_name: string | null
    node_segment?: string | null  // #225: the segment of the source's scan node
    node_status: CbomNodeStatus | "missing" | null
    enabled: boolean
    config: Record<string, any>
    secrets_set: string[]
    target_count: number
    target_unit: string
    last_test_status: CbomTestStatus
    last_test_at: string | null
    last_test_summary: string | null
    last_test_job_id: number | null
    last_test_result: { samples?: CbomTestSample[]; checks?: CbomAwsCheck[]; member_accounts?: number; summary?: string; status?: string; estimate?: CbomOrgEstimate }
    // the newest finished collection of this source (list and get only; null on save responses and before the first)
    last_collect?: { status: "ok" | "partial" | "failed"; at: string | null; summary: string | null; job_id: number; run_id: number | null } | null
    /** AWS Private CA sources only (#368): what the account's last collection read of ACM PCA, per region */
    pca_read?: import("@/components/cbom/sources/awsPrivateCaStatus").AwsPcaRead | null
    row_version: number
    created_at: string | null
    last_updated: string | null
    managed_by_policy_id?: number | null  // F1.2 fleet: a policy manages this source (edit the policy, not the source)
    credential_id?: number | null
}

export interface CbomSourceWrite {
    kind?: CbomSourceKind
    name?: string
    node_id?: number | null
    clear_node?: boolean
    enabled?: boolean
    config?: Record<string, any>
    secrets?: Record<string, string>
    clear_secrets?: string[]
    expected_version?: number
    test_after_save?: boolean
    /** ct_logs only, on create: add the saved certificate domains (settings.cert_domains) and empty that list */
    import_saved_domains?: boolean
}

export interface CbomJob {
    id: number
    run_id: number | null
    source_id: number | null
    source_name: string | null
    node_id: number | null
    node_name: string | null
    kind: "test_connection" | "collect" | "discovery"
    status: CbomJobStatus
    waiting_reason: string | null
    attempts: number
    credits: number
    refunded: boolean
    /** credits given back (CB-14): all of ``credits`` for a failed or cancelled job, the share of targets skipped at
     * runtime for a partly read one */
    credits_refunded?: number
    created_at: string | null
    claimed_at: string | null
    finished_at: string | null
    result: Record<string, any>
    error: string | null
    outcome?: "ok" | "partial" | "failed" | null
    asset_count?: number
    cancel_requested?: boolean
    runner?: "node" | "cloud"
    samples: string[]
    server_time: string
    /** A network range while it runs: addresses swept of the addresses in scope (null: not reported, e.g. an older
     * scan node, or the job is not running). */
    progress?: { done: number; total: number } | null
}

export type CbomImpact = "Critical" | "High" | "Medium" | "Low"

/** A date-based rule (certificate expiry, library end of life) judged this asset differently today than its run did:
 * the finding shown is today's, and this is what the run itself recorded. */
export interface CbomAsOfRun {
    date: string
    judged_on: string
    impact: CbomImpact | null
    finding_codes: string[]
    finding: string | null
}

export interface CbomAsset {
    id: number
    type: string
    cdx_type: string
    job_id: number
    source_id: number | null
    source_name: string | null
    target: string | null
    location: string
    name: string | null
    algorithm: string | null
    key_size: number | null
    protocol: string | null
    quantum_vulnerable: boolean | null
    impact: CbomImpact | null
    finding: string | null
    finding_codes: string[]
    as_of_run?: CbomAsOfRun | null
    facts: Record<string, unknown>
}

export interface CbomTargetResult {
    target: string
    status: string
    error?: string | null
    duration_ms?: number
    assets?: number
}

export interface CbomJobTargets {
    job_id: number
    source_id: number | null
    source_name: string | null
    status: CbomJobStatus
    outcome: "ok" | "partial" | "failed" | null
    attempt: number
    asset_count: number
    // partial: targets read with coverage gaps (cloud collectors); their parts that were not read are "Not collected" rows
    counts: { total?: number; ok?: number; partial?: number; failed?: number; skipped?: number } | null
    summary: string | null
    truncated: boolean
    asset_mismatch: { reported: number; stored: number } | null
    error: string | null
    targets: CbomTargetResult[]
    duration_s: number | null
    /** "same_account": an AWS source read from the deployment's own account in lab mode (test deployments only) */
    lab_mode?: string | null
    /** assets this job read (coverage rows excluded) and places not fully read (C4: the status label) */
    assets_read?: number | null
    gaps?: number | null
}

export interface CbomAssetPage {
    total: number
    all_total: number
    page: number
    page_size: number
    items: CbomAsset[]
    /** q_grade (CB-19 PR-3): rows per grade stored at ingest ("none": no grade), null when the run was graded at
     * view; absent from an older server */
    facets: { type: Record<string, number>; impact: Record<string, number>; quantum_vulnerable: number;
              q_grade?: Record<string, number> | null }
    /** CB-19 PR-3: whether the grade filter can serve this run, and why not */
    grade_filter?: { available: boolean; reason: string | null }
    targets: CbomJobTargets[]
    run?: CbomRun
}

export interface CbomAssetFilters {
    type?: string
    impact?: CbomImpact | "none"
    quantum?: boolean
    q?: string
    page?: number
    page_size?: number
}

/** What one run of an AWS organisation source is charged (recorded at each validation), with its last change. */
export interface CbomOrgEstimate {
    accounts: number
    credits_per_account: number
    credits_per_run: number
    changed_from?: { accounts: number; credits_per_run: number }
    changed_at?: string | null
}

export interface CbomTestResponse {
    status: "queued" | "not_available" | "passed" | "partial" | "failed" | "error"
    job?: CbomJob
    message?: string
    targets?: CbomTargetResult[]
    checks?: CbomAwsCheck[]
    member_accounts?: number | null
    validated_at?: string
    lab_mode?: string
    estimate?: CbomOrgEstimate
}

export interface CbomSourceSaveResponse {
    source: CbomSource
    test: { job_id: number } | CbomTestResponse | null
}

export interface CbomPortItem { port: number; protocol: string; label: string }
export interface CbomExclusionItem { cidr: string; reason: string }

export interface CbomSourcesSettings {
    aws_external_id: string
    /** false: the deployment has no CBOM_AWS_PRINCIPAL_ARN, so AWS accounts cannot be connected */
    aws_collection_configured?: boolean
    /** true: lab mode (CBOM_AWS_LAB_SAME_ACCOUNT on a test deployment) accepts roles in the deployment's own account */
    aws_lab_same_account?: boolean
    /** Domains saved before Certificate Transparency discovery existed; nothing reads them (a ct_logs source does). */
    cert_domains: string[]
    /** true: the server runs Certificate Transparency discovery (CBOM_CT_DISCOVERY); a ct_logs source can be added */
    ct_discovery_enabled?: boolean
    /** CT providers in the order they are asked, e.g. ["certspotter", "crtsh"] */
    ct_providers?: string[]
    network_exclusions: CbomExclusionItem[]
    /** Never-scan host names a scan node cannot resolve: that node holds every job of the team (from job results) */
    never_scan_held?: CbomNeverScanHeld[]
    sni_hostnames: string[]
    ports: CbomPortItem[]
    zeek_span: boolean
    scan_window: boolean[][]
    window_timezone: string
    rate_conn_per_s: number
    rate_parallel_per_server: number
    rate_handshakes_per_endpoint: number
    soc_email: string | null
    emergency_contact: string | null
    /** Mosca inputs in years: X = how long data must stay secret, Y = migration time, Z = years until a quantum computer. */
    risk_model: CbomRiskModel
    /** The RBI instrument the regulatory mapping cites (backend regulated_entity.py); "nbfc" when not set. Absent on a
     * backend older than the setting (the control is hidden then). */
    regulated_entity?: "nbfc" | "bank" | "sfb" | "payments_bank" | "ucb" | "aifi" | "credit_info_company" | "other"
    /** Regulatory profile facts (backend regulated_entity.FLAGS): PCI DSS, SEBI CSCRF and the CERT-In government
     * guidelines bind the team only when set. Absent on an older backend. */
    processes_card_data?: boolean
    sebi_regulated?: boolean
    government_entity?: boolean
    stop_all_network: boolean
    /** Refuse scan nodes that do not sign their requests (legacy nodes must be reset and enrolled again). */
    require_signed_nodes: boolean
    stop_all_changed_by: number | null
    stop_all_changed_at: string | null
    next_window_start: string | null
    in_window_now: boolean
    row_version: number
    last_updated: string | null
}

export interface CbomRiskModel {
    data_shelf_life_years: number | null
    migration_years: number | null
    threat_years: number | null
    /** D13: days from the assessment to fix each wave's classical weaknesses (null or absent: 90 / 180 / 365) */
    wave1_fix_days?: number | null
    wave2_fix_days?: number | null
    wave3_fix_days?: number | null
}

/** "deprecated" (class model pc-3, SOW D12): no public-key algorithm and NIST SP 800-131A disallows the algorithm (DES,
 * Triple DES, RC4, MD5 ...): outside readiness like "not-applicable", graded separately (Q1 Critical internet-facing, else Q2 High). */
export type CbomPqcClass = "quantum-vulnerable" | "hybrid" | "quantum-safe" | "grover-weakened" | "unknown" | "not-applicable"
    | "deprecated"
/** What a PQC readiness percentage rests on (CB-18): it is withheld when more assets are unknown than judged. */
export interface CbomReadinessBasis {
    judged: number
    ready: number
    unknown: number
    /** not-applicable plus deprecated: both are outside readiness */
    not_applicable: number
    /** of which SP 800-131A-disallowed with no public key (class model pc-3); older servers send none */
    deprecated?: number
    status: "ok" | "not_enough_identified" | "nothing_judged"
}

/** One group of quantum-vulnerable assets and the readiness the run would have with it fixed (posture's own
 * readiness function: the page never computes a readiness). */
export interface CbomReadinessAction {
    asset_type: string
    type_label: string
    /** the type name counted ("CA templates"); older servers send none */
    type_label_plural?: string
    code: string | null
    title: string
    fix: string | null
    assets: number
    readiness_after: number | null
}

export interface CbomReadinessExcluded {
    class: "unknown" | "not-applicable" | "deprecated"
    basis: string
    assets: number
    text: string
}

export interface CbomRunPosture {
    assets: number
    /** the run's asset rows, coverage aside: the one count the list row and the header show (pre-staging QA 3 N10) */
    asset_rows?: number
    /** the quantum-vulnerable asset rows (``run_quantum.with_quantum``: the list row's count; staging QA round 4 N4-01);
     * ``pqc_classes["quantum-vulnerable"]`` is the distinct count the readiness reads */
    quantum_vulnerable_rows?: number
    /** what since-deleted sources read in this run: listed, counted in no figure (pre-staging QA 3 Q101) */
    deleted_sources?: { name: string; assets: number }[]
    pqc_classes: Record<CbomPqcClass, number>
    pqc_class_bases?: Record<string, number>
    pqc_class_basis_text?: Record<string, string>
    pqc_class_model?: string
    pqc_readiness_pct: number | null
    readiness_basis?: CbomReadinessBasis
    /** issue #271: the quantum-vulnerable assets per (asset type, quantum finding), largest first; top 3 */
    readiness_actions?: CbomReadinessAction[]
    /** every such group (each quantum-vulnerable asset is in exactly one) */
    readiness_actions_all?: CbomReadinessAction[]
    /** the assets outside the readiness denominator (classes unknown and not-applicable), per reason */
    readiness_excluded?: CbomReadinessExcluded[]
    hndl_assets: number
    impacts: Record<CbomImpact, number>
    top_codes: { code: string; count: number; title: string }[]
    mosca: { configured: boolean; x: number | null; y: number | null; z: number | null; at_risk?: boolean; years_over?: number; verdict?: string; note?: string }
    // CB-19 PR-2: the team's Mosca now, when it differs from what the run recorded at Start (null otherwise)
    mosca_now?: { configured: boolean; x: number | null; y: number | null; z: number | null; at_risk?: boolean; years_over?: number } | null
    top_risks: { id: number; type: string; name: string; location: string; impact: CbomImpact; criticality: string; source_name: string | null; score: number; hndl: boolean; finding: string | null }[]
    // #289: unrecorded = assets cited for review only (the algorithm was not recorded); verdict fail | needs_evidence
    compliance: { framework: string; clauses: { id: string; text: string; source: string; note?: string | null; assets: number; codes: string[]; unrecorded?: number; verdict?: "fail" | "needs_evidence" }[]; assets?: number; unrecorded?: number; verdict?: "fail" | "needs_evidence" | null }[]
    kb_version: string
    pqc_context: {
        mosca?: { inequality: string; definitions: Record<string, string>; source: string; paper: string }
        expert_survey?: { title: string; published: string; source: string; quotes: string[] }
        nist_ir_8547?: { quote: string; source: string; federal: string }
        z_note?: string
    }
}

export interface CbomAssetDetail {
    id: number
    /** the code page's finding dialog fields, as on the run's /assets items (CB-38 W2b) */
    bom_ref?: string
    owasp_top_10?: Record<string, string>
    compliance_controls?: Record<string, string>
    suggested_fix?: string | null
    type: string
    name: string | null
    location: string
    target: string | null
    impact: CbomImpact | null
    finding: string | null
    finding_codes: string[]
    as_of_run?: CbomAsOfRun | null
    algorithm: string | null
    key_size: number | null
    protocol: string | null
    quantum_vulnerable: boolean | null
    pqc_class: CbomPqcClass
    pqc_class_basis?: string
    pqc_class_basis_text?: string
    pqc_class_read_elsewhere?: number | null
    hndl: boolean
    source_name: string | null
    criticality: string
    facts: Record<string, unknown>
    details: KbFindingDetail[]
    library: null | {
        library: string; package: string; package_version: string; upstream_version: string; cves: string[]
        eol: { branch: string; date: string; passed: boolean; sources: string[] } | null
        cve_details: (KbCve | null)[]
    }
    kb_version: string
}

export type CbomSettingsWrite = Partial<Omit<CbomSourcesSettings,
    "aws_external_id" | "stop_all_network" | "stop_all_changed_by" | "stop_all_changed_at" | "next_window_start" |
    "in_window_now" | "row_version" | "last_updated">> & { expected_version?: number }

export interface CbomPlanItem {
    source_id?: number
    name: string
    kind: string
    group?: CbomSourceGroup
    node_id?: number | null
    node_name?: string | null
    units?: number
    unit?: string
    credits?: number
    /** covered: read by another source of the plan (an AWS Private CA connector, by its AWS account) */
    status: "queued" | "skipped" | "covered" | "waiting" | "gap"
    reason: string | null
    waiting_for_node?: boolean
    /** a scan-node job waits for its scan window (team or server's own) */
    window_applies?: boolean
    /** when a run queued now may start; null: now (or no window) */
    window_starts_at?: string | null
    area_key?: string
}

export interface CbomPlanGroup { credits: number; queued: number; skipped: number; units: number }

export interface CbomEstimate {
    total_credits: number
    groups: Partial<Record<CbomSourceGroup, CbomPlanGroup>>
    items: CbomPlanItem[]
    skipped: CbomPlanItem[]
    credit_balance?: number
    server_time?: string
}

export interface CbomSourcesOverview {
    server_time: string
    viewer: { user_id: number; is_admin: boolean }
    credit_balance: number
    rates: Record<string, number>
    nodes: { total: number; online: number; offline: number; pending: number }
    groups: Partial<Record<CbomSourceGroup, { sources: number; units: number; by_kind: Record<string, number>; failed_tests: number }>>
    plan: CbomEstimate
    evidence: { areas: number; answered: number; by_confidence: Record<CbomConfidence, number>; vendors: number; q0_gap_count?: number }
    code: { cbom_scans: number }
    limits?: { sources: CbomSourceUsage }  // #224: usage against the team's source cap
    settings: {
        stop_all_network: boolean
        next_window_start: string | null
        in_window_now: boolean
        window_timezone: string
        aws_external_id: string
        ct_discovery_enabled?: boolean
        network_exclusions: number
        ports: number
        sni_hostnames: number
        cert_domains: number
    }
}

export interface CbomRunStatusReasonJob {
    job_id: number | null
    source_name: string | null
    status: string | null
    outcome: string | null
    category: "partial" | "failed" | "expired" | "cancelled" | "waiting"
    reason: string
}

export interface CbomRun {
    id: number
    team_id: number
    owner_user_id: number
    scan_id: number | null
    status: CbomRunStatus
    include: CbomInclude
    breakdown: { groups?: Record<string, CbomPlanGroup>; skipped?: CbomPlanItem[] }
    credits: { charged: number; refunded: number; net: number }
    soc_ack_by: number | null
    soc_ack_at: string | null
    cancelled_by: number | null
    cancelled_at: string | null
    // S4: what started the run (absent on an older backend)
    trigger?: CbomRunTrigger
    schedule_id?: number | null
    schedule_name?: string | null
    finished_at?: string | null
    created_at: string | null
    last_updated: string | null
    jobs?: CbomJob[]
    job_counts?: Partial<Record<CbomJobStatus, number>>
    asset_count?: number
    /** FIX-B3: why the run is partial / failed / cancelled, or what an open run waits for (offline scan nodes); null when done */
    status_reason?: string | null
    /** FIX-B3 (run detail only): the jobs behind status_reason */
    status_reason_jobs?: CbomRunStatusReasonJob[]
    // CB-19 PR-2: the grade model and inputs recorded at Start; inputs_changed when the team's Mosca differs now
    grades?: {
        model_version: string | null
        inputs: Record<string, unknown> | null
        inputs_digest: string | null
        inputs_source: "snapshot" | "current"
        inputs_changed: boolean | null
        model_changed: boolean
        mosca_now: { x: number | null; y: number | null; z: number | null } | null
    }
}

export interface CbomEvidenceQuestion { id: string; prompt: string; type: "text" | "choice" }

export interface CbomEvidenceArea {
    id: number
    area_key: string
    title: string
    owner_hint: string | null
    questions: CbomEvidenceQuestion[]
    owner: string | null
    confidence: CbomConfidence
    effective_confidence: CbomConfidence
    confidence_label: string
    confidence_set_by: number | null
    q0_gap: CbomQ0Gap | null
    q0_gap_rollup: boolean
    answers: Record<string, string>
    evidence_title: string | null
    evidence_url: string | null
    evidence_date: string | null
    due_date: string | null
    overdue: boolean
    row_version: number
    last_updated: string | null
}

export interface CbomEvidenceAreaWrite {
    owner?: string | null
    confidence?: CbomConfidence
    answers?: Record<string, string>
    evidence_title?: string | null
    evidence_url?: string | null
    evidence_date?: string | null
    due_date?: string | null
    expected_version?: number
}

export interface CbomVendor {
    id: number
    name: string
    contact_email: string | null
    area_key: string
    status: "not_sent" | "link_created" | "overdue" | "answered" | "refresh_pending" | "expired"
    link_created_at: string | null
    link_expires_at: string | null
    answered_at: string | null
    answers: Record<string, string>
    /** The level a user set or the answer gave; it counts only once the vendor answered (effective_confidence). */
    confidence: CbomConfidence
    effective_confidence: CbomConfidence
    confidence_label: string
    q0_gap: CbomQ0Gap | null
    evidence_url: string | null
    row_version: number
    created_at: string | null
}

export interface CbomEvidenceResponse {
    server_time: string
    areas: CbomEvidenceArea[]
    vendors: CbomVendor[]
    by_confidence: Record<CbomConfidence, number>
    answered: number
    q0_gaps: CbomQ0GapEntry[]
    q0_gap_count: number
}

export interface CbomTargetCount {
    valid: boolean
    error: string | null
    count: number | null
    lines?: number
    samples?: string[]
    notes?: string[] // CB-09: names IDNA 2003 software reads as another host (faß.lab -> fass.lab), shown before saving
}

export interface CbomAuditEvent {
    id: number
    at: string
    actor_type: "user" | "node" | "vendor" | "system"
    actor_id: number | null
    action: string
    /** readable wording of a system action (e.g. "Risk register re-graded under a new grade model"); else the action */
    label?: string
    object_type: string
    object_id: number | null
    changed_fields: string[]
}

const cbomSourcesBase = (team_id: number) => `/${team_id}/cbom/sources`

// ---------- reads (no toasts: these run on page load and on polling intervals)
const getCbomSourcesOverview = async (team_id: number): Promise<CbomSourcesOverview> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/overview`)
    return response.data as CbomSourcesOverview
}

const listCbomScanNodes = async (team_id: number): Promise<{ nodes: CbomScanNode[]; server_time: string }> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/nodes`)
    return response.data
}

/** The scan node downloads this server offers (image file, Helm chart, OVA/AMI build kits): backend
 * routers/cbom_node_artifacts.py. Shape: components/cbom/sources/logic.ts NodeArtifacts. */
const getCbomNodeArtifacts = async (team_id: number): Promise<NodeArtifacts> => {
    const response = await api.get(`/${team_id}/cbom/node-artifacts`)
    return response.data as NodeArtifacts
}

/** A short-lived download link for one scan node file (the browser then downloads it straight to disk); throws the
 * server's 404 ("... is not available on this server yet. Contact your administrator.") for a file it does not hold. */
const getCbomNodeArtifactLink = async (team_id: number, kind: string): Promise<{ url: string; expires_in: number }> => {
    const response = await api.post(`/${team_id}/cbom/node-artifacts/${encodeURIComponent(kind)}/link`)
    return response.data
}

// network_totals (N7): unique addresses the team's ENABLED network ranges sweep after the never-scan list; present on
// unfiltered and network lists
const listCbomSources = async (team_id: number, group?: CbomSourceGroup): Promise<{
    sources: CbomSource[]; server_time: string;
    network_totals?: { addresses: number; ranges_enabled: number; ranges_disabled: number }
}> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/items`, { params: group ? { group } : {} })
    return response.data
}

/** #225: one page of sources, searched and filtered on the server (keyset paging: pass the previous next_after). */
const listCbomSourcesPage = async (team_id: number, params: Record<string, string | number>):
    Promise<{ sources: CbomSource[]; server_time: string; total: number; next_after: number | null; limit: number }> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/items`, { params })
    return response.data
}

const getCbomSource = async (team_id: number, source_id: number): Promise<CbomSource> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/items/${source_id}`)
    return response.data.source as CbomSource
}

const getCbomJob = async (team_id: number, job_id: number): Promise<CbomJob> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/jobs/${job_id}`)
    return response.data.job as CbomJob
}

const getCbomSourcesSettings = async (team_id: number): Promise<CbomSourcesSettings> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/settings`)
    return response.data.settings as CbomSourcesSettings
}

const getCbomEvidence = async (team_id: number): Promise<CbomEvidenceResponse> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/evidence`)
    return response.data as CbomEvidenceResponse
}

const listCbomRuns = async (team_id: number, scan_id?: number): Promise<{ runs: CbomRun[]; server_time: string }> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs`, { params: scan_id ? { scan_id } : {} })
    return response.data
}

const getCbomRun = async (team_id: number, run_id: number): Promise<CbomRun> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}`)
    return response.data.run as CbomRun
}

const estimateCbomSources = async (team_id: number, include: CbomInclude, source_ids?: number[]): Promise<CbomEstimate> => {
    const response = await api.post(`${cbomSourcesBase(team_id)}/estimate`, { include, ...(source_ids ? { source_ids } : {}) })
    return response.data as CbomEstimate
}

/** Live target count for a textarea; never toasts (it runs while the user types). */
const countCbomTargets = async (team_id: number, targets: string[], exclusions: string[]): Promise<CbomTargetCount> => {
    const response = await api.post(`${cbomSourcesBase(team_id)}/targets/count`, { targets, exclusions })
    return response.data as CbomTargetCount
}

/** Text templates: sudoers, k8s-tier1, k8s-tier2, grant-<engine>. */
const getCbomTemplate = async (team_id: number, name: string): Promise<string> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/templates/${name}`, { responseType: "text", transformResponse: (d) => d })
    return response.data as string
}

const getCbomAwsTemplate = async (team_id: number, scope: "account" | "organization"): Promise<string> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/aws/template`, { params: { scope }, responseType: "text", transformResponse: (d) => d })
    return response.data as string
}

const getCbomAudit = async (team_id: number, limit = 100): Promise<{ events: CbomAuditEvent[] }> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/audit`, { params: { limit } })
    return response.data
}

// ---------- writes (toast on success; errors toast through showErrorToast and are rethrown)
// install_links: the one-paste install command's download links (null: no files on this server)
const createCbomScanNode = async (team_id: number, body: CbomNodeWrite): Promise<{ node: CbomScanNode; registration_token: string; install_links?: InstallLinks | null }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/nodes`, body)
        toast.success("Scan node added")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error adding the scan node")
        throw error
    }
}

const updateCbomScanNode = async (team_id: number, node_id: number, body: CbomNodeWrite): Promise<{ node: CbomScanNode }> => {
    try {
        const response = await api.patch(`${cbomSourcesBase(team_id)}/nodes/${node_id}`, body)
        toast.success("Scan node saved")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error saving the scan node")
        throw error
    }
}

const deleteCbomScanNode = async (team_id: number, node_id: number): Promise<void> => {
    try {
        await api.delete(`${cbomSourcesBase(team_id)}/nodes/${node_id}`)
        toast.success("Scan node deleted")
    } catch (error) {
        showErrorToast(error, "Error deleting the scan node")
        throw error
    }
}

/** reset=false: new token for a node that never registered; reset=true: revoke and register again.  An agent pool
 * node gets no token (null): its pod enrolls again by itself with the pool token. */
const newCbomNodeRegistration = async (team_id: number, node_id: number, reset: boolean): Promise<{ node: CbomScanNode; registration_token: string | null; install_links?: InstallLinks | null }> => {
    try {
        const path = reset ? "reset" : "registration-token"
        const response = await api.post(`${cbomSourcesBase(team_id)}/nodes/${node_id}/${path}`)
        toast.success(!reset ? "New registration token issued"
            : response.data?.registration_token ? "Node credential revoked; register the node again"
            : "Node credential revoked; the pod enrolls again by itself")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error issuing a registration token")
        throw error
    }
}

const createCbomSource = async (team_id: number, body: CbomSourceWrite): Promise<CbomSourceSaveResponse> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/items`, body)
        // AWS accounts are validated inline (the result is already in the response); others queue a node job.
        toast.success(body.test_after_save && response.data?.source?.kind !== "aws_account" ? "Saved; connection test queued" : "Source saved")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error saving the source")
        throw error
    }
}

const updateCbomSource = async (team_id: number, source_id: number, body: CbomSourceWrite): Promise<CbomSourceSaveResponse> => {
    try {
        const response = await api.patch(`${cbomSourcesBase(team_id)}/items/${source_id}`, body)
        // AWS accounts are validated inline (the result is already in the response); others queue a node job.
        toast.success(body.test_after_save && response.data?.source?.kind !== "aws_account" ? "Saved; connection test queued" : "Source saved")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error saving the source")
        throw error
    }
}

const deleteCbomSource = async (team_id: number, source_id: number): Promise<void> => {
    try {
        await api.delete(`${cbomSourcesBase(team_id)}/items/${source_id}`)
        toast.success("Source deleted")
    } catch (error) {
        showErrorToast(error, "Error deleting the source")
        throw error
    }
}

const testCbomSource = async (team_id: number, source_id: number): Promise<CbomTestResponse> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/items/${source_id}/test`)
        const data = response.data as CbomTestResponse
        if (data.status === "queued") toast.success("Connection test queued for the scan node")
        else if (data.status === "passed") toast.success(data.message || "All checks passed")
        else if (data.status === "partial") toast.warning(data.message || "Some checks did not pass; see the results")
        else if (data.status === "not_available") toast.info(data.message || "Validation is not available yet for this source")
        else toast.error("Some checks did not pass; see the results")
        return data
    } catch (error) {
        showErrorToast(error, "Error testing the source")
        throw error
    }
}

const createCbomHostKeyReset = async (team_id: number, source_id: number, body: CbomHostKeyResetBody): Promise<CbomHostKeyReset> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/items/${source_id}/host-key-resets`, body)
        const data = response.data as { reset: CbomHostKeyReset; message: string }
        toast.success(data.message || "Saved: the scan node applies it on its next job for this source")
        return data.reset
    } catch (error) {
        showErrorToast(error, body.action === "accept" ? "Error accepting the host key" : "Error forgetting the host key")
        throw error
    }
}

const listCbomHostKeyResets = async (team_id: number, source_id: number): Promise<CbomHostKeyReset[]> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/items/${source_id}/host-key-resets`)
    return (response.data as { resets: CbomHostKeyReset[] }).resets
}

const updateCbomSourcesSettings = async (team_id: number, body: CbomSettingsWrite): Promise<CbomSourcesSettings> => {
    try {
        const response = await api.patch(`${cbomSourcesBase(team_id)}/settings`, body)
        toast.success("Settings saved")
        return response.data.settings as CbomSourcesSettings
    } catch (error) {
        showErrorToast(error, "Error saving settings")
        throw error
    }
}

const setCbomNetworkStop = async (team_id: number, on: boolean): Promise<CbomSourcesSettings> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/settings/stop-all`, { on })
        toast.success(on ? "All network scanning stopped" : "Network scanning resumed")
        return response.data.settings as CbomSourcesSettings
    } catch (error) {
        showErrorToast(error, "Error changing network scanning")
        throw error
    }
}

export interface CbomDiscoveredHost {
    key: string
    source: string
    ip: string | null
    addresses: string[]
    hostname: string | null
    os_family: "linux" | "windows" | "mixed" | "network" | "other"
    os_name: string | null
    ports: number[]
    services: string[]
    ssh: boolean
    winrm_https: boolean
    rdp: boolean
    linux_target: string | null
    windows_target: string | null
    covered_linux: boolean
    covered_windows: boolean
    already_covered: boolean
    metadata: Record<string, unknown>
}

export interface CbomDiscoveredSummary {
    job_id: number
    node_id: number | null
    feed: string
    counts: {
        total: number
        linux: number
        windows: number
        windows_winrm_ready: number
        windows_rdp_only: number
        mixed: number
        other: number
        already_covered: number
    }
    hosts: CbomDiscoveredHost[]
}

export interface CbomPromoteRequest {
    dry_run?: boolean
    node_id?: number | null
    include_linux?: boolean
    include_windows?: boolean
    include_rdp_only_windows?: boolean
    linux_source_name?: string | null
    windows_source_name?: string | null
    linux_login_user?: string
    linux_port?: number
    linux_tier?: 1 | 2
    linux_credential_type?: "node_key" | "vault" | "ssh_ca"
    linux_vault?: { provider: string; path: string } | null
    windows_login_user?: string
    windows_port?: number
    windows_credential_type?: "vault" | "password"
    windows_vault?: { provider: string; path: string } | null
    windows_password?: string | null
    windows_ca_pem?: string | null
    window?: "network" | "any"
    sync_to_fleet?: boolean
    reconcile_fleet?: boolean
}

export interface CbomPromoteResult {
    dry_run: boolean
    job_id: number
    feed: string
    node_id: number
    counts: CbomDiscoveredSummary["counts"]
    linux_targets: string[]
    windows_targets: string[]
    skipped_existing: string[]
    estimated_credits: number
    warnings: string[]
    created_sources: { id: number; kind: string; name: string; targets: number }[]
    fleet: Record<string, unknown> | null
}

const startCbomDiscovery = async (team_id: number): Promise<{ jobs: CbomJob[] }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/discovery`)
        toast.success("Discovery sweep queued")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error starting the discovery sweep")
        throw error
    }
}

const autoDetectCbomSubnets = async (
    team_id: number,
    body: { node_id?: number | null; start_sweep?: boolean; mode?: "full" | "fragile" } = { start_sweep: true },
): Promise<{ created_ranges: { id: number; name: string; cidr: string; node_id: number }[]; skipped_cidrs: string[]; jobs: CbomJob[] }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/discovery/auto-subnets`, body)
        const n = response.data?.created_ranges?.length ?? 0
        toast.success(n > 0 ? `Auto-detected ${n} private subnet(s) and queued discovery` : "Subnets already added; discovery queued")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error auto-detecting subnets from scan nodes")
        throw error
    }
}

export interface CbomDiscoveredSourceRef {
    id: number | null
    name: string
    kind: string
    enabled: boolean
    last_test_status: string
    last_test_summary?: string | null
}

export interface CbomDiscoveredInventoryHost {
    key: string
    ip: string | null
    hostname: string | null
    subnet: string
    os_family: "linux" | "windows" | "mixed" | "network"
    os_name: string | null
    ports: number[]
    services: string[]
    databases: string[]
    tls_versions: string[]
    certificates_count: number
    winrm_https: boolean
    sources: string[]
    last_seen_at: string | null
    network_cbom_collected?: boolean
    scan_status?: "scannable" | "network_only" | "not_scannable"
    scan_blockers?: string[]
    configured_source?: CbomDiscoveredSourceRef | null
    last_probe_status?: string | null
    last_probe_error?: string | null
}

export interface CbomDiscoveredUnreachableHost {
    ip: string
    subnet: string
    status: string
    reason: string
    source: string
    seen_at: string | null
}

export interface CbomDiscoveredNodeStatus {
    id: number | null
    name: string
    hostname: string | null
    status: "online" | "offline"
    source_ips: string[]
    last_heartbeat_at: string | null
    last_error: string | null
    local_subnets: string[]
}

export interface CbomDiscoveredProgress {
    job_id: number | null
    status: string
    done: number
    total: number
    remaining: number
    pct: number
    updated_at: string | null
    cidrs: string[]
}

export interface CbomDiscoveredInventoryCert {
    target: string
    location: string
    subject: string
    issuer: string
    algorithm: string | null
    key_size: number | null
    not_after: string | null
    self_signed: boolean
}

export interface CbomNonReachabilityItem {
    code: string
    label: string
    category: "auth" | "protocol" | "credential" | "network" | string
    detail: string
    count: number
}

export interface CbomActiveJobItem {
    job_id: number
    kind: string
    status: string
    label: string
    done: number
    total: number
    remaining: number
    pct: number
    updated_at: string | null
}

export interface CbomDiscoveredInventory {
    summary: {
        total_hosts: number
        linux_servers: number
        windows_servers: number
        mixed_servers: number
        network_devices: number
        named_hosts: number
        databases: number
        tls_endpoints: number
        certificates: number
        ssh_endpoints: number
        ike_endpoints: number
        identity_providers: number
        signing_keys: number
        kubernetes_clusters: number
        subnets_discovered: number
        winrm_ready: number
        rdp_only: number
        scan_nodes: number
        nodes_online?: number
        nodes_offline?: number
        configured_sources: number
        scannable_hosts?: number
        network_only_hosts?: number
        not_scannable_hosts?: number
        unreachable_hosts?: number
        discovery_done?: number
        discovery_total?: number
        source_kind_counts?: Record<string, number>
        pending_jobs?: Record<string, number>
    }
    nodes?: CbomDiscoveredNodeStatus[]
    discovery_status?: CbomDiscoveredProgress | null
    active_jobs?: CbomActiveJobItem[]
    pending_jobs?: Record<string, number>
    non_reachability_breakdown?: CbomNonReachabilityItem[]
    charts: {
        by_category: { category: string; count: number }[]
        by_os: { name: string; value: number; key: string }[]
        by_subnet: { subnet: string; total: number; linux: number; windows: number; mixed: number; network: number }[]
        by_service: { service: string; key: string; count: number }[]
    }
    hosts: CbomDiscoveredInventoryHost[]
    unreachable_hosts?: CbomDiscoveredUnreachableHost[]
    certificates: CbomDiscoveredInventoryCert[]
    identity_and_cloud: {
        kind: string
        name: string
        location: string
        provider: string
        details: string
        scan_status?: string
        reason?: string
    }[]
}

const getCbomDiscoveredInventory = async (team_id: number): Promise<CbomDiscoveredInventory> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/inventory/discovered`)
    return response.data as CbomDiscoveredInventory
}

export interface CbomTestAllReachabilityResponse {
    draft_sources_created: number
    draft_sources_updated: number
    created_by_kind: Record<string, number>
    network_subnets_queued: number
    discovery_jobs_queued: number
    server_tests_queued: number
    hosts_checked: number
    hosts_reachable: number
    hosts_credential_blocked: number
    reason_counts: { code?: string; label?: string; count?: number }[]
    idp_tests: { source_id: number; status?: string; message?: string }[]
}

const testAllCbomDiscoveredReachability = async (team_id: number): Promise<CbomTestAllReachabilityResponse> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/inventory/test-all`)
        return response.data as CbomTestAllReachabilityResponse
    } catch (error) {
        showErrorToast(error, "Error starting all-asset reachability test")
        throw error
    }
}

const getCbomJobDiscovered = async (team_id: number, job_id: number): Promise<CbomDiscoveredSummary> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/jobs/${job_id}/discovered`)
    return response.data as CbomDiscoveredSummary
}

const promoteCbomJobDiscovered = async (team_id: number, job_id: number, body: CbomPromoteRequest): Promise<CbomPromoteResult> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/jobs/${job_id}/promote`, body)
        if (!body.dry_run) {
            toast.success("Discovered hosts promoted")
        }
        return response.data as CbomPromoteResult
    } catch (error) {
        showErrorToast(error, "Error promoting discovered hosts")
        throw error
    }
}

const updateCbomEvidenceArea = async (team_id: number, area_key: string, body: CbomEvidenceAreaWrite): Promise<CbomEvidenceArea> => {
    try {
        const response = await api.patch(`${cbomSourcesBase(team_id)}/evidence/${area_key}`, body)
        toast.success("Evidence saved")
        return response.data.area as CbomEvidenceArea
    } catch (error) {
        showErrorToast(error, "Error saving evidence")
        throw error
    }
}

const createCbomVendor = async (team_id: number, body: { name: string; contact_email?: string | null }): Promise<CbomVendor> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/evidence/vendors`, body)
        toast.success("Vendor added")
        return response.data.vendor as CbomVendor
    } catch (error) {
        showErrorToast(error, "Error adding the vendor")
        throw error
    }
}

const updateCbomVendor = async (team_id: number, vendor_id: number, body: { name?: string; contact_email?: string | null; confidence?: CbomConfidence; expected_version?: number }): Promise<CbomVendor> => {
    try {
        const response = await api.patch(`${cbomSourcesBase(team_id)}/evidence/vendors/${vendor_id}`, body)
        toast.success("Vendor saved")
        return response.data.vendor as CbomVendor
    } catch (error) {
        showErrorToast(error, "Error saving the vendor")
        throw error
    }
}

const deleteCbomVendor = async (team_id: number, vendor_id: number): Promise<void> => {
    try {
        await api.delete(`${cbomSourcesBase(team_id)}/evidence/vendors/${vendor_id}`)
        toast.success("Vendor deleted")
    } catch (error) {
        showErrorToast(error, "Error deleting the vendor")
        throw error
    }
}

const createCbomVendorLink = async (team_id: number, vendor_id: number): Promise<{ vendor: CbomVendor; url: string; path: string }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/evidence/vendors/${vendor_id}/link`)
        toast.success("Single-use link created")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error creating the link")
        throw error
    }
}

const startCbomRun = async (team_id: number, body: { include: CbomInclude; source_ids?: number[]; scan_id?: number; client_request_id: string; expected_credits?: number; soc_ack?: boolean }): Promise<{ run: CbomRun; replayed: boolean }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/runs`, body)
        toast.success("Collection run queued")
        return response.data
    } catch (error) {
        showErrorToast(error, "Error starting the run")
        throw error
    }
}

const getCbomRunAssets = async (team_id: number, run_id: number, filters: CbomAssetFilters = {}): Promise<CbomAssetPage> => {
    const params: Record<string, string | number | boolean> = {}
    for (const [key, value] of Object.entries(filters)) {
        if (value !== undefined && value !== null && value !== "") params[key] = value as string | number | boolean
    }
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/assets`, { params })
    return response.data as CbomAssetPage
}

const getCbomRunPosture = async (team_id: number, run_id: number): Promise<CbomRunPosture> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/posture`)
    return (response.data as { posture: CbomRunPosture }).posture
}

const getCbomAssetDetail = async (team_id: number, asset_id: number): Promise<CbomAssetDetail> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/assets/${asset_id}`)
    return (response.data as { asset: CbomAssetDetail }).asset
}

// ---------------------------------------------------------------------------- CB-38: Sources run results page
// Additive contract (BRIEF §B, §C). Every field the run page reads from these is optional: an older backend sends
// none of them and the page says so in one line instead of failing.

/** The code lane's finding status, the unified status of a run asset (assignment open/in_progress/done/accepted_risk). */
export type CbomFindingStatus = "not_started" | "in_progress" | "fixed" | "ignored"

/** The SSL Labs-style grade of a probed TLS endpoint (backend network_estate.Grade.record). */
export interface CbomTlsGrade {
    grade: string
    letter: string
    score: number | null
    provisional: boolean
    if_trusted: string | null
    caps: string[]
    warnings: string[]
    /** false: no chain-trust result was recorded (the grade reads "trust not checked (if trusted: X)") */
    trust_checked?: boolean
    /** THE "grade C or worse" rule (network_estate.Grade.c_or_worse), the one D7's card counts */
    c_or_worse?: boolean
    model: string
}

/** One item of GET /runs/{id}/assets with the CB-38 additions (W1) and the CB-19 / CB-24 / CB-38 PR-4 passthroughs. */
export interface CbomRunAssetItem extends CbomAsset {
    asset_key?: string | null
    status?: CbomFindingStatus | null
    assignment_status?: CbomWaveStatusName | null
    wave?: CbomRemediationItemRef | null
    risk_score?: number | null
    cvss?: CvssView | null
    algorithm_name?: string | null
    algorithm_type?: string | null
    crypto_strength?: string | null
    quantum_safe?: boolean | null
    description?: string | null
    type_label?: string | null
    q_grade?: string | null
    q_label?: string | null
    fix_class?: string | null
    fix_class_floor?: string | null
    ticket_key?: string | null
    ticket_url?: string | null
    /** Staging QA round 2 (D7 grade, item 5): a probed TLS endpoint's grade, exactly as D7 prints it (network_estate.grade_tls); null otherwise */
    tls_grade?: CbomTlsGrade | null
    /** a row only a since-deleted source read: listed, counted in no figure (pre-staging QA 3 Q101) */
    source_deleted?: boolean
    /** Staging QA round 2 (one resource once, item 1): the other sources of the run that read the same resource (the row is the newest read) */
    also_seen?: string[]
    /** W2b (PARITY.md S13): the code page's finding fields for a run asset */
    bom_ref?: string | null
    title?: string | null
    owasp_top_10?: Record<string, string> | null
    compliance_controls?: Record<string, string> | null
    suggested_fix?: string | null
}

export interface CbomRunAssetPage extends Omit<CbomAssetPage, "items"> {
    items: CbomRunAssetItem[]
    findings_total?: number
    /** staging QA round 3 R3-02: "All assets" split: the run's assets (the header's count), its coverage gaps and
     * what since-deleted sources read; they add up to all_total */
    asset_total?: number
    coverage_total?: number
    deleted_total?: number
}

export type CbomRunAssetView = "findings" | "all"

export interface CbomRunAssetFilters extends CbomAssetFilters {
    view?: CbomRunAssetView
    status?: CbomFindingStatus
    source_id?: number
    /** #270: comma-separated finding codes (a compliance clause's assets) */
    code?: string
    /** #270: comma-separated asset ids, at most 500 (a compliance requirement's refs) */
    asset_id?: string
    /** CB-19 PR-3: a grade key (grade/model.ts GRADE_KEYS) or "none" (409 when the run's grades were not stored) */
    q_grade?: string
}

/** Wave status names of PUT /cbom/remediation (same values as utils/api/cbom_ops CbomWaveStatus). */
export type CbomWaveStatusName = "open" | "in_progress" | "done" | "accepted_risk"

/** The wave entry of a run asset (the `node_items` entry; same shape as utils/api/cbom_ops CbomRemediationItem). */
export type CbomRemediationItemRef = import("@/utils/api/cbom_ops").CbomRemediationItem

export interface CbomCertRef {
    asset_id: number
    subject: string | null
    issuer: string | null
    not_after: string | null
    location: string | null
    source: string | null
}

export interface CbomRunProvenance {
    source_id: number | null
    source: string | null
    kind: string | null
    node: string | null
    runner: string | null
    outcome: string | null
    assets: number
    endpoints_probed: number
    duration_s: number | null
    credits: number | null
}

/** A finding code behind a clause: its knowledge-base title and remediation summary (#270). */
export interface CbomClauseFinding { code: string; title: string; fix: string | null }

export interface CbomRunComplianceFramework {
    framework: string
    /** unrecorded: assets cited for review only, the algorithm the clause depends on was not recorded (#289) */
    clauses: { clause: string; title: string; assets: number; codes: string[]; source?: string | null; note?: string | null; findings?: CbomClauseFinding[]; unrecorded?: number; verdict?: "fail" | "needs_evidence" }[]
    /** distinct assets behind any clause (#270; the clause counts overlap); null when it cannot be known */
    assets?: number | null
    /** distinct assets behind its clauses only for review (#289); null when it cannot be known */
    unrecorded?: number | null
    verdict?: "fail" | "needs_evidence" | null
}

/** The run's dashboard: the code page's CbomScanDashboardData; `metrics_available: false` until assignments carry done_at. */
export type CbomRunDashboard = CbomScanDashboardData & {
    metrics_available?: boolean
    remediation_metrics: CbomScanDashboardData["remediation_metrics"] & { metrics_available?: boolean }
}

export interface CbomRunResults {
    run: CbomRun
    dashboard?: CbomRunDashboard | null
    distributions?: import("@/components/cbom/CbomCryptoCharts").CbomDistributions | null
    compliance?: { frameworks: CbomRunComplianceFramework[] } | null
    certificates_orphaned?: CbomCertRef[] | null
    certificates_unmanaged?: CbomCertRef[] | null
    /** list lengths are capped (2,000); these are the full counts */
    certificates_orphaned_total?: number
    certificates_unmanaged_total?: number
    certificates_orphaned_truncated?: boolean
    certificates_unmanaged_truncated?: boolean
    /** "no_endpoints_probed": the run probed no endpoint, so nothing can be called orphaned */
    certificates_basis?: "endpoints_probed" | "no_endpoints_probed" | string
    certificates_labels?: { orphaned?: string; unmanaged?: string }
    certificates_scope?: string
    kb_version?: string
    provenance?: CbomRunProvenance[] | null
    top_risks?: CbomRunPosture["top_risks"] | null
    judged_on?: string
    computed_at?: string
    inputs_digest?: string
    state?: "ready" | "live" | "computing"
    stale?: boolean
}

/** GET /{team}/cbom/sources/runs/{run}/parity (W2b, PARITY.md): a run's code-page data in the code scan's own
 * ``scan_metadata`` keys (compliance readiness, RBI CSF and CERT-In roll-ups, dependency graph, coverage notes), so the
 * one results template reads it exactly as it reads a code scan's metadata. 404 from an older backend. */
export interface CbomRunParity {
    run_id: number
    scan_metadata: CbomScanMetadata & {
        cbom_coverage?: Record<string, unknown> | null
        cbom_input?: null
    }
    engine?: { compliance: "available" | "unavailable"; reason?: string }
    kb_version?: string
    judged_on?: string
    computed_at?: string | null
    inputs_digest?: string
    state?: "ready" | "live"
    stale?: boolean
}

export async function getCbomRunParity(team_id: number, run_id: number): Promise<CbomRunParity> {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/parity`)
    return response.data as CbomRunParity
}

/** GET /{team}/cbom/sources/runs/{run}/assets/{asset}/remediation (W2b, PARITY.md S15): the code page's "Remediation,
 * fix code and exploit demo" data for a run asset, from the same knowledge-base builder (404 on an older backend). */
export async function getCbomRunAssetRemediation(team_id: number, run_id: number, asset_id: number): Promise<RemediationData> {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/assets/${asset_id}/remediation`)
    const body = response.data as RemediationData | { remediation: RemediationData }
    return "remediation" in body && body.remediation && typeof body.remediation === "object" ? body.remediation : body as RemediationData
}

/** GET /{team}/cbom/sources/runs/{run}/results (W2). 404 from an older backend is the caller's to handle. */
export async function getCbomRunResults(team_id: number, run_id: number): Promise<CbomRunResults> {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/results`)
    return response.data as CbomRunResults
}

/** GET /runs/{id}/assets with the CB-38 filters (view, status, source_id); same endpoint as getCbomRunAssets. */
export async function getCbomRunAssetPage(team_id: number, run_id: number, filters: CbomRunAssetFilters = {}): Promise<CbomRunAssetPage> {
    const params: Record<string, string | number | boolean> = {}
    for (const [key, value] of Object.entries(filters)) {
        if (value !== undefined && value !== null && value !== "") params[key] = value as string | number | boolean
    }
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/assets`, { params })
    return response.data as CbomRunAssetPage
}

const getCbomJobAssets = async (team_id: number, job_id: number, page = 1): Promise<CbomAssetPage> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/jobs/${job_id}/assets`, { params: { page, page_size: 200 } })
    return response.data as CbomAssetPage
}

/** The Oracle Cloud Resource Manager stack of an oci_tenancy source (a Terraform zip that creates the read-only user,
 * group and policy and adds the source's public key to that user). The caller saves the blob; errors are not toasted. */
const downloadCbomOciStack = async (team_id: number, source_id: number): Promise<Blob> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/items/${source_id}/oci/stack`, { responseType: "blob" })
    return response.data as Blob
}

/** Saves the run's CycloneDX 1.6 CBOM through the authenticated client (a plain link would carry no token). */
const downloadCbomRunCbom = async (team_id: number, run_id: number): Promise<void> => {
    try {
        const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/cbom`, { responseType: "blob" })
        const url = URL.createObjectURL(response.data as Blob)
        const link = document.createElement("a")
        link.href = url
        link.download = `cbom-sources-run-${run_id}.cdx.json`
        document.body.appendChild(link)
        link.click()
        link.remove()
        setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
        showErrorToast(error, "Error downloading the CBOM")
        throw error
    }
}

// ---------- CB-38 PR-4: Jira tickets for Sources run findings (team Jira credentials, team-level project)

/** A run asset as the Ticketing tab lists it: the asset list item plus its ticket (one per stable key, across runs). */
export type CbomRunTicketAsset = CbomAsset & {
    asset_key?: string
    ticket_key?: string | null
    ticket_url?: string | null
}

export interface CbomRunTicketAssetPage extends Omit<CbomAssetPage, "items"> {
    items: CbomRunTicketAsset[]
    /** The run's findings (judged today); with ``view=findings`` ``total`` is the same count. */
    findings_total: number
}

/** The team's Jira for CBOM Sources: never a credential, only whether one is connected. */
export interface CbomSourcesTicketing {
    connected: boolean
    jira_project_key: string | null
    jira_issue_type: string
    issue_type_default: string
    is_admin: boolean
    row_version: number
}

export interface CbomRunTicketRef {
    asset_id: number
    asset_key: string
    ticket_key: string
    ticket_url: string
}

export interface CbomRunTicketsResult {
    created: CbomRunTicketRef[]
    existing: CbomRunTicketRef[]
    failed: { asset_id: number; asset_key?: string | null; error: string }[]
    /** Clean inventory and coverage notes: not findings, never ticketed. */
    skipped?: { asset_id: number; asset_key?: string | null; reason: string }[]
    /** Not attempted: another request is creating the ticket, or the request's time budget ran out. Retry. */
    deferred?: { asset_id: number; asset_key?: string | null; reason: string }[]
}

/** Findings of a run with their tickets (``view=findings``: not coverage rows, with an impact). */
export const getCbomRunTicketAssets = async (team_id: number, run_id: number, page = 1, page_size = 100): Promise<CbomRunTicketAssetPage> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/runs/${run_id}/assets`, { params: { view: "findings", page, page_size } })
    return response.data as CbomRunTicketAssetPage
}

export const getCbomSourcesTicketing = async (team_id: number): Promise<CbomSourcesTicketing> => {
    const response = await api.get(`${cbomSourcesBase(team_id)}/ticketing`)
    return (response.data as { ticketing: CbomSourcesTicketing }).ticketing
}

export const updateCbomSourcesTicketing = async (
    team_id: number,
    body: { jira_project_key: string | null; jira_issue_type: string | null; expected_version?: number },
): Promise<CbomSourcesTicketing> => {
    try {
        const response = await api.put(`${cbomSourcesBase(team_id)}/ticketing`, body)
        toast.success("Jira project saved")
        return (response.data as { ticketing: CbomSourcesTicketing }).ticketing
    } catch (error) {
        showErrorToast(error, "Error saving the Jira project")
        throw error
    }
}

/** One Jira issue per selected finding; assets that already have one are reported in ``existing``. No toast: the
 * Ticketing tab shows the outcome of every asset, including a batch that failed as a whole. */
export const createCbomRunTickets = async (team_id: number, run_id: number, asset_ids: number[]): Promise<CbomRunTicketsResult> => {
    const response = await api.post(`${cbomSourcesBase(team_id)}/runs/${run_id}/tickets`, { asset_ids, ticket_type: "jira" })
    return response.data as CbomRunTicketsResult
}

/** The code page's remaining downloads for a Sources run (CB-38 PR-8): VEX, signature, PDF report, evidence pack. */
export type CbomRunDeliverable = "vex" | "signature" | "report.pdf" | "evidence-pack"

export type CbomVexState = "exploitable" | "in_triage" | "resolved" | "resolved_with_pedigree" | "false_positive" | "not_affected"

/** One CycloneDX 1.6 VEX entry of a run: one finding code (or CVE) and the assets that share one analysis. */
export interface CbomRunVexEntry {
    "bom-ref": string
    id: string
    source?: { name?: string; url?: string }
    ratings?: { severity?: string; score?: number; method?: string; vector?: string }[]
    description?: string
    recommendation?: string
    analysis: { state: CbomVexState; detail: string; response?: ("will_not_fix" | "update")[] }
    /** BOM-Links into the run CBOM: urn:cdx:<serial>/1#zs-asset-<id> */
    affects: { ref: string }[]
}

export interface CbomRunVex {
    bomFormat: "CycloneDX"
    specVersion: "1.6"
    serialNumber: string
    metadata: { timestamp: string | null; properties: { name: string; value: string }[] }
    vulnerabilities: CbomRunVexEntry[]
}

/** The run CBOM JSON's signature (D11): ES256 (base64 DER, openssl-verifiable) over the exact bytes of
 * GET /runs/{id}/cbom (format=json) with the deployment's published key (GET /{team}/bom-signing-keys); the file
 * also carries an embedded JSF signature. ``legacy_hmac``: the older server-held HMAC. A server without a signing
 * key answers the HMAC fields alone (alg "HMAC-SHA256"). */
export interface CbomRunSignature {
    alg: "ES256" | "HMAC-SHA256"
    key_id: string
    public_key_pem?: string
    fingerprint?: string
    keys_route?: string
    embedded?: { format: string; algorithm: string; keyId: string; covers: string } | null
    legacy_hmac?: { alg: "HMAC-SHA256"; key_id: string; signature_b64: string }
    digest: string
    signature_b64: string
    signed_at: string
    covers: string
    scope: string
    canonicalization: string
    serialNumber: string
    document_timestamp: string | null
    bytes: number
    run_id: number
    run_status: string
    /** present while the run is still collecting */
    as_of?: string
}

const CBOM_RUN_DELIVERABLE_FILE: Record<CbomRunDeliverable, (run_id: number) => string> = {
    vex: (id) => `cbom-sources-run-${id}.vex.json`,
    signature: (id) => `cbom-sources-run-${id}-signature.json`,
    "report.pdf": (id) => `cbom-sources-run-${id}-report.pdf`,
    "evidence-pack": (id) => `cbom-sources-run-${id}-evidence-pack.zip`,
}

const cbomRunDeliverablePath = (team_id: number, run_id: number, kind: CbomRunDeliverable): string =>
    `${cbomSourcesBase(team_id)}/runs/${run_id}/${kind}`

const cbomRunDeliverableFilename = (run_id: number, kind: CbomRunDeliverable): string =>
    CBOM_RUN_DELIVERABLE_FILE[kind](run_id)

const getCbomRunVex = async (team_id: number, run_id: number): Promise<CbomRunVex> => {
    const response = await api.get(cbomRunDeliverablePath(team_id, run_id, "vex"))
    return response.data as CbomRunVex
}

const getCbomRunSignature = async (team_id: number, run_id: number): Promise<CbomRunSignature> => {
    const response = await api.get(cbomRunDeliverablePath(team_id, run_id, "signature"))
    return response.data as CbomRunSignature
}

/** Saves one run deliverable as served, byte for byte (never parsed and re-serialised), through the authenticated
 * client. Toasts and rethrows on failure. */
const downloadCbomRunDeliverable = async (team_id: number, run_id: number, kind: CbomRunDeliverable): Promise<void> => {
    try {
        const response = await api.get(cbomRunDeliverablePath(team_id, run_id, kind), { responseType: "blob" })
        saveBlob(response.data as Blob, cbomRunDeliverableFilename(run_id, kind))
    } catch (error) {
        await readBlobErrorDetail(error)
        showErrorToast(error, `Error downloading the run ${kind === "report.pdf" ? "PDF report" : kind.replace("-", " ")}`)
        throw error
    }
}

/** The answer of POST /runs/{id}/signature/verify for a downloaded run CycloneDX JSON. */
export interface CbomRunSignatureVerification {
    /** the signature is this deployment's AND the file is this run's */
    valid: boolean
    signature_match: boolean
    /** the signature alone checks out (true for another run's file, which is not valid) */
    signed_by_deployment?: boolean
    /** the file is this run's: its current CBOM, or a file whose zs:run_id / pack subject names this run */
    bound?: boolean
    reason?: string
    /** the file equals the run's current CBOM JSON (null only when nothing was compared) */
    digest_match: boolean | null
    digest: string
    current_digest: string
    bytes: number
    key_id: string
    alg: "ES256" | "HMAC-SHA256"
    compared_with: string
    /** the uploaded file's own JSF signature, when it carries one */
    embedded_signature?: { valid?: boolean; kid?: string; reason?: string }
    run_id: number
    run_status: string
}

/** Sends a downloaded run CycloneDX JSON, as downloaded, for verification against the signature it came with
 * (``signatureB64``: ES256 or the older HMAC), else its embedded JSF signature, else the run's current CBOM. */
const verifyCbomRunSignature = async (team_id: number, run_id: number, file: Blob,
                                      signatureB64?: string): Promise<CbomRunSignatureVerification> => {
    const response = await api.post(`${cbomRunDeliverablePath(team_id, run_id, "signature")}/verify`, file, {
        headers: { "Content-Type": "application/octet-stream", ...(signatureB64 ? { "X-ZS-Signature-B64": signatureB64 } : {}) },
    })
    return response.data as CbomRunSignatureVerification
}

const cancelCbomRun = async (team_id: number, run_id: number): Promise<{ run: CbomRun; refunded: number }> => {
    try {
        const response = await api.post(`${cbomSourcesBase(team_id)}/runs/${run_id}/cancel`)
        const data = response.data as { run: CbomRun; refunded: number }
        toast.success(data.refunded > 0 ? `Cancelled; ${data.refunded} credits refunded` : "Nothing left to cancel")
        return data
    } catch (error) {
        showErrorToast(error, "Error cancelling the run")
        throw error
    }
}

export {
    getCbomSourcesOverview,
    listCbomScanNodes,
    getCbomNodeArtifacts,
    getCbomNodeArtifactLink,
    listCbomSources,
    listCbomSourcesPage,
    getCbomSource,
    getCbomJob,
    getCbomSourcesSettings,
    getCbomEvidence,
    listCbomRuns,
    getCbomRun,
    getCbomRunAssets,
    getCbomRunPosture,
    getCbomAssetDetail,
    getCbomJobAssets,
    downloadCbomRunCbom,
    downloadCbomOciStack,
    cbomRunDeliverablePath,
    cbomRunDeliverableFilename,
    getCbomRunVex,
    getCbomRunSignature,
    verifyCbomRunSignature,
    downloadCbomRunDeliverable,
    estimateCbomSources,
    countCbomTargets,
    getCbomTemplate,
    getCbomAwsTemplate,
    getCbomAudit,
    createCbomScanNode,
    updateCbomScanNode,
    deleteCbomScanNode,
    newCbomNodeRegistration,
    createCbomSource,
    updateCbomSource,
    deleteCbomSource,
    testCbomSource,
    createCbomHostKeyReset,
    listCbomHostKeyResets,
    updateCbomSourcesSettings,
    setCbomNetworkStop,
    startCbomDiscovery,
    autoDetectCbomSubnets,
    getCbomDiscoveredInventory,
    testAllCbomDiscoveredReachability,
    getCbomJobDiscovered,
    promoteCbomJobDiscovered,
    updateCbomEvidenceArea,
    createCbomVendor,
    updateCbomVendor,
    deleteCbomVendor,
    createCbomVendorLink,
    startCbomRun,
    cancelCbomRun,
}

// -------------------------------------------------------------- CBOM AI remediation assistant (CB-38 PR-6) --------------------------------------------------------------
// Optional, configured per deployment (AWS Bedrock, or a model on a private address); GET status says whether it
// exists and which hosts it contacts. Text only: every field is
// rendered as plain text (React-escaped), never as HTML or markdown.

export type CbomAiSubject =
    | { kind: "run_asset"; assetId: number }
    | { kind: "scan_finding"; scanId: number; findingId: string }

export type CbomAiMode = "explain" | "plan" | "question" | "fix"

/** Mode "fix": the model's rewrite of the finding's code window (or a run asset's configuration change), after the
 * backend's deterministic checks. */
export interface CbomAiFix {
    kind: "code" | "config"
    language: string
    original_code: string
    fixed_code: string
    diff: string
    path: string | null
    start_line: number | null
    explanation: { text: string; cites: string[] }[]
    notes: string[]
    new_imports?: string[]
}

export interface CbomAiStatus {
    available: boolean
    /** "bedrock" (AWS Bedrock, the product's only outbound call) or "openai_compat" (a model on a private address) */
    provider?: "bedrock" | "openai_compat"
    model?: string
    region?: string | null
    kb_version?: string
    /** every host the assistant will contact (Bedrock runtime plus the configured credential endpoint, if any) */
    egress?: { host: string; port: number; purpose: string }[]
    /** openai_compat: the endpoint may be outside the private ranges (CBOM_AI_ALLOW_NONPRIVATE=1) */
    allow_nonprivate?: boolean
}

export interface CbomAiAnswer {
    /** busy: no free slot within ~2 s, nothing was sent to the model */
    status: "ok" | "withheld" | "timeout" | "error" | "busy"
    summary: string
    steps: { text: string; cites: string[] }[]
    commands: { command: string; cite: string }[]
    caveats: string[]
    withheld_reason?: string
    /** true when the steps and commands are the knowledge-base baseline (the model's answer was withheld) */
    baseline?: boolean
    /** the model's answer was cut off at its output limit: status "ok" shows only its complete part (the first
     * caveat says so), status "withheld" means nothing usable was complete */
    truncated?: boolean
    dropped_commands: number
    provider?: "bedrock" | "openai_compat"
    region?: string | null
    model: string
    kb_version: string
    prompt_version: string
    items: { id: string; label: string }[]
    cached?: boolean
    /** mode "fix" only: the checked rewrite (null when withheld) and the checks it passed */
    fix?: CbomAiFix | null
    checks?: { name: string; ok: boolean; note: string }[]
}

/** The UI waits 90 s, longer than the backend's own deadline for the whole request (CBOM_AI_DEADLINE_S: 50 s by
 * default, at most 85 s), so the app's "took too long, try again" answer arrives before this gives up. */
export const CBOM_AI_UI_TIMEOUT_MS = 90_000

export const getCbomAiStatus = async (team_id: number): Promise<CbomAiStatus> => {
    const response = await api.get<CbomAiStatus>(`/${team_id}/cbom/ai/status`)
    return response.data
}

export const askCbomAi = async ({ team_id, subject, mode, question }: {
    team_id: number
    subject: CbomAiSubject
    mode: CbomAiMode
    question?: string
}): Promise<CbomAiAnswer> => {
    const wire = subject.kind === "run_asset"
        ? { kind: "run_asset", asset_id: subject.assetId }
        : { kind: "scan_finding", scan_id: subject.scanId, finding_id: subject.findingId }
    const response = await api.post<CbomAiAnswer>(
        `/${team_id}/cbom/ai/assist`,
        { subject: wire, mode, ...(mode === "question" ? { question } : {}) },
        { timeout: CBOM_AI_UI_TIMEOUT_MS },
    )
    return response.data
}

// -------------------------------------------------------------- PDF reports (report options, plan §1, §6, §7) --------------------------------------------------------------

/** What the server says about a built PDF (CORS-exposed headers): findings shown / in the full report (X-Report-Findings,
 * code lane and run only) and whether the team logo was drawn (X-Report-Logo). */
export interface ReportMeta {
    shown: number | null
    total: number | null
    logo: "applied" | "none" | "skipped" | null
}

export interface ReportDownload {
    blob: Blob
    meta: ReportMeta
}

/** A PDF build the server refused, with its own words: 422 (an option), 409 (statuses not available for this scan),
 * 429 (retry after `retryAfter` seconds: `busy` names the full export-slot pool when the host is busy building other
 * large exports, null for the per-route rate limit), 503 (statuses unavailable right now), 400 (scan not finished). */
export class ReportDownloadError extends Error {
    readonly status: number | null
    readonly detail: string | null
    /** seconds, from Retry-After (429) */
    readonly retryAfter: number | null
    /** the option the server named in a 422 ("statuses: is not available for this report") */
    readonly field: string | null
    /** 429: when a new build may start (ms since the epoch; 30 s when the server gave no Retry-After) */
    readonly retryAt: number | null
    /** 429 from a full export-slot pool: its X-Export-Busy header ("pdf" | "cbom" | "verify"); null for a rate-limit 429 */
    readonly busy: string | null

    constructor(message: string, init: { status: number | null; detail: string | null; retryAfter: number | null; field: string | null; busy?: string | null; cause?: unknown }) {
        super(message)
        this.name = "ReportDownloadError"
        this.status = init.status
        this.detail = init.detail
        this.retryAfter = init.retryAfter
        this.field = init.field
        this.retryAt = init.status === 429 ? Date.now() + (init.retryAfter ?? 30) * 1000 : null
        this.busy = init.status === 429 ? (init.busy?.trim() || null) : null
        if (init.cause !== undefined) (this as { cause?: unknown }).cause = init.cause
    }
}

type HeaderBag = Record<string, unknown> & { get?: (name: string) => unknown }

function header(headers: unknown, name: string): string | null {
    if (!headers || typeof headers !== "object") return null
    const h = headers as HeaderBag
    const value = typeof h.get === "function" ? h.get(name) : (h[name.toLowerCase()] ?? h[name])
    return value == null || value === false ? null : String(value)
}

export function reportMetaFrom(headers: unknown): ReportMeta {
    const findings = /^\s*(\d+)\s*\/\s*(\d+)\s*$/.exec(header(headers, "x-report-findings") ?? "")
    const logo = (header(headers, "x-report-logo") ?? "").trim().toLowerCase()
    return {
        shown: findings ? Number(findings[1]) : null,
        total: findings ? Number(findings[2]) : null,
        logo: logo === "applied" || logo === "none" || logo === "skipped" ? logo : null,
    }
}

/** Retry-After in seconds (delta-seconds or an HTTP date), else null. */
export function retryAfterHeaderSeconds(value: string | null, now = Date.now()): number | null {
    if (!value) return null
    if (/^\s*\d+\s*$/.test(value)) return Number(value)
    const at = Date.parse(value)
    return Number.isNaN(at) ? null : Math.max(0, Math.ceil((at - now) / 1000))
}

const REPORT_FIELDS = ["preset", "sections", "severities", "statuses", "prepared_for", "title", "label", "hide_evidence"]

/** The server's answer to a refused PDF request, as a ReportDownloadError (the blob body read back first). */
async function reportError(error: unknown): Promise<ReportDownloadError> {
    const data = await readBlobErrorDetail(error)
    const response = (error as { response?: { status?: number; headers?: unknown } } | null)?.response
    const status = typeof response?.status === "number" ? response.status : null
    const raw = (data as { detail?: unknown } | null | undefined)?.detail
    let detail: string | null = null
    if (typeof raw === "string") detail = raw
    else if (Array.isArray(raw)) {
        // FastAPI's own validation errors: [{loc, msg}, …]
        detail = raw.map((d) => (d && typeof d === "object" && "msg" in d ? String((d as { msg: unknown }).msg) : String(d))).join("; ") || null
    }
    const field = detail ? (/^([a-z_]+):\s/.exec(detail)?.[1] ?? null) : null
    // the app's handling of every failed request: one safe log line, sign-out on 401 or a closed session
    const handled = handleApiError(error)
    const message = detail
        ?? (status == null ? "Could not reach the server. Check your connection and try again." : handled.message || `The report could not be built (HTTP ${status}).`)
    return new ReportDownloadError(message, {
        status,
        detail,
        retryAfter: retryAfterHeaderSeconds(header(response?.headers, "retry-after")),
        field: field && REPORT_FIELDS.includes(field) ? field : null,
        // the slot refusal's own header (backend export_slots.BUSY_HEADER, CORS-exposed); the rate limiter never sends it
        busy: header(response?.headers, "x-export-busy"),
        cause: error,
    })
}

/** Downloads a PDF report. With options: POST them as a JSON body (the server takes the same options as the GET query,
 * and a client name or title never lands in a URL, an access log or the browser history); without: a plain GET. */
async function getReport(path: string, options: Record<string, string>): Promise<ReportDownload> {
    try {
        const response = Object.keys(options).length > 0
            ? await api.post(path, options, { responseType: "blob" })
            : await api.get(path, { responseType: "blob" })
        const data = response.data as unknown
        const blob = data instanceof Blob ? data : new Blob([data as BlobPart], { type: "application/pdf" })
        return { blob, meta: reportMetaFrom(response.headers) }
    } catch (error) {
        throw await reportError(error)
    }
}

/** A scan's PDF report: /{team_id}/{type}/scan/{scan_id}/export (POST with the options that differ from the default, GET
 * without any). No toast: the export dialog shows the outcome (components/reports/ExportPdfDialog.tsx). */
export const downloadScanReport = (team_id: number, type: ReportScanType, scan_id: number, options: ReportOptions): Promise<ReportDownload> =>
    getReport(`/${team_id}/${type}/scan/${scan_id}/export`, toQuery(options, "scan", type))

/** A CBOM Sources run's PDF report: /{team_id}/cbom/sources/runs/{run_id}/report.pdf (POST with options, else GET). No
 * toast (the dialog's). */
export const downloadRunReport = (team_id: number, run_id: number, options: ReportOptions): Promise<ReportDownload> =>
    getReport(cbomRunDeliverablePath(team_id, run_id, "report.pdf"), toQuery(options, "run"))

/** A team-wide CBOM deliverable: /{team_id}/cbom/deliverables/{slug}, its cover options in a POST body (a plain GET
 * when none is set). No toast. */
export const downloadDeliverable = (team_id: number, slug: CbomDeliverableSlug, options: ReportOptions,
                                   issue = false): Promise<ReportDownload> =>
    // issue: the board report (D14) is recorded as a formal issue, the one the next issue's trend compares with
    getReport(`/${team_id}/cbom/deliverables/${slug}${issue ? "?issue=1" : ""}`, toQuery(options, "deliverable"))

// -------------------------------------------------------------- Team report logo (plan §5) --------------------------------------------------------------

/** GET /team/{team_id}/branding: the logo's metadata (never its bytes). */
export interface TeamBranding {
    logo_set: boolean
    sha256: string | null
    width: number | null
    height: number | null
    /** "light": a light logo (drawn without a chip on the navy header; needs a dark backdrop on white) */
    tone: "dark" | "light" | null
    bytes: number | null
    updated_at: string | null
}

/** The logo's metadata. No toast: the settings card shows its own state. */
export const getTeamBranding = async (team_id: number | string): Promise<TeamBranding> => {
    const response = await api.get(`/team/${team_id}/branding`)
    return response.data as TeamBranding
}

/** The stored logo (PNG, as the server re-encoded it). */
export const getTeamLogo = async (team_id: number | string): Promise<Blob> => {
    const response = await api.get(`/team/${team_id}/branding/logo`, { responseType: "blob" })
    return response.data as Blob
}

/** Uploads a logo as the raw body, with the Content-Type its magic bytes say (PNG, JPEG or WebP, at most 2 MB; refused
 * here before anything is sent otherwise). Throws; no toast. */
export const putTeamLogo = async (team_id: number | string, file: Blob): Promise<TeamBranding> => {
    const checked = await checkLogoFile(file)
    if (checked.error !== null) throw new Error(checked.error)
    const response = await api.put(`/team/${team_id}/branding/logo`, file, { headers: { "Content-Type": checked.type } })
    return response.data as TeamBranding
}

/** Removes the logo (204; nothing to remove is fine too). Throws; no toast. */
export const deleteTeamLogo = async (team_id: number | string): Promise<void> => {
    await api.delete(`/team/${team_id}/branding/logo`)
}
