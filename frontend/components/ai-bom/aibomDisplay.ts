/**
 * AI BOM results-page wording and labels (staging QA round 2, D5).
 *
 * - The AI Governance subtitle follows the team's regulatory profile (CBOM settings ``regulated_entity``, the same
 *   profile the PDF report and the evidence pack's compliance.json use): a bank or an NBFC never reads "Healthcare".
 *   The healthcare wording is kept only for an "other" entity whose AI BOM itself carries the healthcare disclaimer
 *   (the engine's ``regulatory:disclaimer`` names FDA / HIPAA only for a BOM with clinical metadata).
 * - Licence ids can be long (``LicenseRef-Mistral-AI-Non-Production-License``): the chart axis shows a short label
 *   and the tooltip keeps the full id.
 */
import { REGULATED_ENTITY_CHOICES } from "@/components/cbom/sources/regulatedEntity";

type Json = Record<string, unknown>;

const SUBTITLE_TAIL = "compliance readiness, supply-chain lineage, deployment drift and model provenance.";

/** Whether the AI BOM carries the engine's healthcare disclaimer (a BOM with clinical / regulatory metadata). */
export function isHealthcareBom(aiBomJson: Json | null | undefined): boolean {
  const meta = aiBomJson?.metadata as Json | undefined;
  const props = Array.isArray(meta?.properties) ? (meta?.properties as Json[]) : [];
  const disclaimer = props.find((p) => p?.name === "regulatory:disclaimer")?.value;
  return typeof disclaimer === "string" && /\b(?:HIPAA|FDA)\b/.test(disclaimer);
}

/** The AI Governance section subtitle for a team's regulated-entity type. ``null`` / undefined: the team declared no
 * regulated entity, so nothing is filtered and a clinical BOM keeps the healthcare wording (review 6037909737 M4). */
export function governanceSubtitle(entity: string | null | undefined, aiBomJson: Json | null | undefined): string {
  const choice = REGULATED_ENTITY_CHOICES.find((c) => c.value === entity);
  if (choice && choice.value !== "other") return `${choice.label} AI BOM: ${SUBTITLE_TAIL}`;
  if (isHealthcareBom(aiBomJson)) return `Healthcare AI BOM: ${SUBTITLE_TAIL}`;
  return `AI BOM: ${SUBTITLE_TAIL}`;
}

/** The server's ``ai_bom_applicability`` (backend aibom_applicability.page_view): the frameworks that bind the team. */
export type AiBomApplicability = {
  regulatory_profile?: { entity?: string; flags?: string[] } | null;
  basis?: string;
  binding?: string[];
  not_applicable?: { framework: string; label: string }[];
};

/** The engine's compliance report keeping only the frameworks that bind the team (and its disclaimer), so the
 * results page shows what the PDF and the evidence pack show (review 6037909737 of #498, M3). No applicability (an
 * older backend): unchanged. */
export function bindingCompliance<T extends Record<string, unknown>>(
  compliance: T | null | undefined,
  applicability: AiBomApplicability | null | undefined,
): T | null | undefined {
  if (!compliance || !applicability || !Array.isArray(applicability.binding)) return compliance;
  const keep = new Set([...applicability.binding, "disclaimer"]);
  return Object.fromEntries(Object.entries(compliance).filter(([k]) => keep.has(k))) as T;
}

/** The sentence under the framework charts: which profile chose them, and which frameworks it leaves out. */
export function applicabilityNote(applicability: AiBomApplicability | null | undefined): string | null {
  if (!applicability) return null;
  if (!applicability.regulatory_profile) {
    return "Team regulatory profile: regulated entity not set. Every framework this AI BOM is in the scope of is shown.";
  }
  const names = (applicability.not_applicable ?? []).map((n) => n.label);
  if (names.length === 0) return null;
  return `Frameworks shown for this team's regulatory profile (${applicability.basis}). Not applicable to it: ${names.join(", ")}.`;
}

/** The Models tile's note for model calls that name no model (engine ``aibom:model_unnamed_*``, #498 round 3):
 * ``ChatOpenAI()`` runs the library's default model, which depends on the installed release, so the page says so
 * instead of silently showing fewer models. ``null`` when every call names its model. */
export function unnamedModelHint(
  aiBomJson: Json | null | undefined,
  models?: { total?: unknown; unidentified?: unknown },
): string | null {
  const meta = aiBomJson?.metadata as Json | undefined;
  const props = Array.isArray(meta?.properties) ? (meta?.properties as Json[]) : [];
  const value = (name: string) => {
    const v = props.find((p) => p?.name === name)?.value;
    return typeof v === "string" ? v : "";
  };
  // strict: "2abc" is no count (review 6062066749 nit)
  const count = (v: unknown): number | null => {
    const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN;
    return Number.isInteger(n) && n >= 0 ? n : null;
  };
  const library = value("aibom:model_unnamed_library");
  const total = count(models?.total);
  const unidentified = count(models?.unidentified);
  if (total !== null && unidentified !== null && unidentified > 0) {
    // the dashboard's split (#498 round 4, m1): "1 identified + 2 not identified"
    return `${total - unidentified} identified + ${unidentified} not identified${library ? ` (${library})` : ""}`;
  }
  const n = count(value("aibom:model_unnamed_calls"));
  if (n === null || n === 0) return null;
  const calls = n === 1 ? "1 call names no model" : `${n} calls name no model`;
  return `${calls}: library default or configuration${library ? ` (${library})` : ""}`;
}

/** The server's ``ai_bom_completeness`` (backend aibom_posture.scan_completeness): scanners that did not finish and
 * notebooks read as raw text (review 6063080163 of #498, R4-M2). */
export type AiBomCompleteness = {
  status?: string;
  scanner_errors?: string | null;
  notebooks_unreadable?: string | null;
};

/** The warning banner over the tiles; null when the scan read everything. A partial scan withholds the grade. */
export function completenessNotice(c: AiBomCompleteness | null | undefined): string | null {
  if (!c) return null;
  const parts: string[] = [];
  if (c.scanner_errors) {
    // customer wording; the technical detail stays available in the title (review 6063929550 of #498, nit)
    parts.push(
      `Scan incomplete: grade withheld because ${scannersNotFinished(c.scanner_errors)}. ` +
        "Compliance verdicts are based on an incomplete scan.",
    );
  }
  if (c.notebooks_unreadable) {
    parts.push(`Notebooks read as raw text (not valid notebooks): ${c.notebooks_unreadable}.`);
  }
  return parts.length ? parts.join(" ") : null;
}

/** Customer-facing scanner names (backend aibom_posture.SCANNER_LABELS, the engine's scanner ``name``s). */
export const SCANNER_LABELS: Record<string, string> = {
  "cloud-iac": "cloud infrastructure-as-code",
  "code-import": "AI library import",
  docker: "container",
  "licence-coverage": "licence coverage",
  "live-cloud": "live cloud",
  "model-considerations": "model considerations",
  "model-file": "model file",
  "model-graph-link": "model linking",
  "model-ref": "model reference",
  "model-repo": "model repository",
  "net-env": "network/endpoint",
  requirements: "dependency manifest",
  secret: "secret",
  "unnamed-models": "unidentified model",
};

/** "the network/endpoint scanner did not finish" from ``aibom:scanner_errors`` ("net-env: RuntimeError (unexpected)"). */
export function scannersNotFinished(errors: string): string {
  const names = errors
    .split(";")
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => {
      const id = p.split(":")[0].trim();
      return SCANNER_LABELS[id] ?? id;
    });
  if (names.length === 0) return "a scanner did not finish";
  if (names.length === 1) return `the ${names[0]} scanner did not finish`;
  return `the ${names.slice(0, -1).join(", ")} and ${names[names.length - 1]} scanners did not finish`;
}

/** The risk band chip: a partial scan reads "grade withheld", never a band word such as LOW (review 6063929550 of
 * #498, R5-M2); a missing band is "—", not "low". */
export function bandChip(scores: { risk_band?: string; completeness?: string } | null | undefined): {
  label: string;
  withheld: boolean;
} {
  if (scores?.completeness === "partial" || scores?.risk_band === "withheld") {
    return { label: "GRADE WITHHELD", withheld: true };
  }
  // nothing to judge (no AI component): "NOT ASSESSED", never a band (review 6114092591)
  if (scores?.risk_band === "not_assessed") return { label: "NOT ASSESSED", withheld: false };
  return { label: scores?.risk_band ? scores.risk_band.toUpperCase() : "—", withheld: false };
}

/** Whether the band chip is neutral grey: no band word to colour (a failed scan's "—", "NOT ASSESSED") or a
 * withheld grade; a band keeps its colour (review 6127363316 of #516, n3: the "—" chip was the Low blue). */
export function bandChipGrey(scores: { risk_band?: string; completeness?: string } | null | undefined): boolean {
  const chip = bandChip(scores);
  return chip.withheld || !scores?.risk_band || scores.risk_band === "not_assessed";
}

/** "Risk by Component"'s number: "42/100"; "—" when the backend sends none (a scan that did not succeed, m2 of
 * review 6114092591) or there is nothing to judge, never a "0/100" read from a missing value. */
export function headlineScoreText(
  scores: { risk_normalized?: number | null; risk_band?: string | null } | null | undefined,
): string {
  const n = scores?.risk_normalized;
  if (scores?.risk_band === "not_assessed" || typeof n !== "number" || !Number.isFinite(n)) return "—";
  return `${n}/100`;
}

/** The results card's "Risk score" value: "70 · F"; "Not assessed" for a scan with nothing to judge (review
 * 6114092591, as the list row and the tile); "N/A" with no score. */
export function cardRiskText(
  card: { risk_posture_status?: string | null; risk_score?: number | null; risk_grade?: string | null } | null | undefined,
): string {
  if (card?.risk_posture_status === "not_assessed") return "Not assessed";
  const score = card?.risk_score;
  if (typeof score !== "number") return "N/A";
  return card?.risk_grade ? `${score} · ${card.risk_grade}` : `${score}`;
}

const MAX_LABEL = 24;

/** Licence ids in a reader's words (the PDF's backend aibom_license.licence_words; QA stg3 Q3-08). */
const LICENCE_WORDS: Record<string, string> = {
  "licenseref-not-declared": "No licence declared",
  noassertion: "Not asserted",
  "licenseref-not-applicable": "Not applicable",
  "licenseref-proprietary": "Proprietary",
};

/** A short label for a licence id (at most ``max`` characters); the full id belongs in the tooltip / title. */
export function licenceLabel(id: string, max: number = MAX_LABEL): string {
  const known = LICENCE_WORDS[String(id ?? "").toLowerCase()];
  const text = known ?? (id.startsWith("LicenseRef-") ? id.slice("LicenseRef-".length).replace(/-/g, " ") : id);
  return text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`;
}

const PERMISSIVE = /^(MIT|ISC|Zlib|Unlicense|0BSD|BSD-[0-9]-Clause.*|Apache-[0-9.]+|PSF-[0-9.]+|Python-[0-9.]+|BSL-1\.0|CC0-1\.0|CC-BY-[0-9.]+)$/i;
const COPYLEFT = /^(A?GPL|LGPL|MPL|EPL|EUPL|CDDL|CC-BY-SA|OSL)/i;
/** Licence chart colours by what the licence allows (QA stg3 Q3-14: a proprietary licence was drawn green by its
 * position): green open source (permissive), blue copyleft, purple proprietary or custom terms, amber not asserted,
 * red no licence declared, grey not applicable. */
export function licenceFill(id: string): string {
  const low = String(id ?? "").toLowerCase();
  if (low === "licenseref-not-declared" || low === "") return "hsl(0 72% 51%)";
  if (low === "noassertion") return "hsl(45 93% 47%)";
  if (low === "licenseref-not-applicable") return "hsl(240 4% 46%)";
  if (PERMISSIVE.test(id)) return "hsl(142 71% 45%)";
  if (COPYLEFT.test(id)) return "hsl(220 70% 50%)";
  return "hsl(280 65% 55%)"; // proprietary, a vendor's own licence, anything else not known to be open source
}

/** AI BOM component types in a reader's words (the PDF's report_branding.enum_label; QA stg3 Q3-08). */
const ASSET_TYPE_LABELS: Record<string, string> = {
  external_provider: "External provider",
  local_model_file: "Local model file",
  // a model its author documented with a model card (QA stg4 q3 N4)
  local_model: "Local model (model card)",
  local_model_server: "Local model server",
  self_hosted_model_server: "Self-hosted model server",
  self_hosted_model: "Self-hosted model",
  huggingface_model: "Hugging Face model",
  ml_framework: "ML framework",
  ai_framework: "AI framework",
  dataset: "Dataset",
  prompt_asset: "Prompt",
  embedding_model: "Embedding model",
  secret_credential: "Secret / credential",
};
export function assetTypeLabel(type: unknown): string {
  const key = String(type ?? "").trim();
  if (!key) return "—";
  const known = ASSET_TYPE_LABELS[key.toLowerCase()];
  if (known) return known;
  const words = key.replace(/[_-]+/g, " ").trim().toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** AI BOM risk categories in a reader's words (the PDF's report_branding.enum_label; QA stg4 q3 N5: the finding dialog
 * printed "model theft exposure"). */
const RISK_CATEGORY_LABELS: Record<string, string> = {
  model_theft_exposure: "Model access exposure (leaked credential)",
};
export function riskCategoryLabel(raw: unknown): string {
  const key = String(raw ?? "").trim();
  if (!key) return "—";
  const known = RISK_CATEGORY_LABELS[key.toLowerCase()];
  if (known) return known;
  const words = key.replace(/[_-]+/g, " ").trim().toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** A Shadow AI row: an ungoverned or third-party AI surface (no model-card lineage, or an external provider). A model
 * its author documented with a model card in the repository (``local_model``) is governed, never shadow AI (QA stg4 q3
 * N4: a carded model was listed as "Local model file" under Shadow AI). */
export function isShadowAi(f: Json): boolean {
  const type = String(f?.asset_type ?? f?.component_type ?? "");
  if (type === "local_model") return false;
  return String(f?.risk_category ?? "").includes("missing_model_card_lineage") || type === "external_provider";
}

/** Provider ids in a reader's words (the PDF's backend aibom_provider.provider_label). */
const PROVIDER_LABELS: Record<string, string> = {
  openai: "OpenAI", anthropic: "Anthropic", bedrock: "Amazon Bedrock", vertex: "Google Vertex AI", cohere: "Cohere",
  mistral: "Mistral AI", huggingface: "Hugging Face", azure: "Azure OpenAI", ollama: "Ollama (self-hosted)",
  google: "Google", groq: "Groq", together: "Together AI", openrouter: "OpenRouter", deepseek: "DeepSeek", xai: "xAI",
  alibaba: "Alibaba Cloud", pypi: "PyPI", credential: "Not applicable (credential)", local: "Local (in the repository)",
  aws: "AWS",
};
export function providerLabel(provider: unknown): string {
  const key = String(provider ?? "").trim();
  return key ? PROVIDER_LABELS[key.toLowerCase()] ?? key : "—";
}

/** The "Risk by Component" names: each bom-ref the scores key by, as its finding names it (QA stg3 Q3-08: the chart
 * printed bom-refs such as ``modelfile-output/…``). A ref no finding names keeps the ref. */
export function componentNames(findings: Json[] | null | undefined): Record<string, string> {
  const rows = (findings ?? [])
    .map((f) => ({
      ref: String(f?.bom_ref ?? ""),
      name: String(f?.asset_name ?? f?.component_name ?? f?.title ?? ""),
      location: String(f?.location ?? ""),
    }))
    .filter((r) => r.ref && r.name);
  const seen: Record<string, number> = {};
  for (const r of rows) seen[r.name] = (seen[r.name] ?? 0) + 1;
  const out: Record<string, string> = {};
  for (const r of rows) {
    if (r.ref in out) continue;
    // two weight files of one name (layer_0/weights_up.bin, layer_1/weights_up.bin) are told apart by their folder
    const folder = r.location.split("/").slice(-2, -1)[0];
    out[r.ref] = seen[r.name] > 1 && folder ? `${r.name} (${folder})` : r.name;
  }
  return out;
}

/** Mean time to remediate as the card prints it: "—" when nothing was resolved (QA stg3 Q3-14: "<0.1 days" with
 * nothing fixed), else days with one decimal. */
export function mttrText(kpis: { mean_time_to_remediate?: number[]; resolved_count?: number } | null | undefined): {
  text: string;
  days: number | null;
} {
  const [d = 0, h = 0, m = 0] = kpis?.mean_time_to_remediate ?? [];
  const days = d + h / 24 + m / (60 * 24);
  const none = kpis?.resolved_count === 0 || (kpis?.resolved_count === undefined && days <= 0);
  if (none) return { text: "—", days: null };
  return { text: days < 0.1 ? "<0.1 days" : `${days.toFixed(1)} days`, days };
}

/** A candidate of a model chosen at run time (engine row ``model_candidates``). */
export type ModelCandidate = { name: string; provider: string };

/** Candidates shown before the rest collapse into "and N more" (the PDF names the same ten). */
export const CANDIDATES_SHOWN = 10;

/**
 * A model chosen at run time (``ollama.chat(model=OPTIONS[choice])``) is ONE model; its candidates are evidence, shown
 * as a collapsed list: the first ten as "name (provider)", the rest as a count, all of them on expanding
 * (review 6066180782 of #498, R7-M1). Null when the finding has none.
 */
export function candidateList(cands: ModelCandidate[] | null | undefined): {
  total: number;
  summary: string;
  shown: string[];
  more: number;
  all: string[];
} | null {
  if (!Array.isArray(cands) || cands.length === 0) return null;
  const all = cands.map((c) => `${c?.name ?? "?"} (${c?.provider || "unknown"})`);
  return {
    total: all.length,
    summary: `${all.length} candidate${all.length === 1 ? "" : "s"}`,
    shown: all.slice(0, CANDIDATES_SHOWN),
    more: Math.max(0, all.length - CANDIDATES_SHOWN),
    all,
  };
}
