/**
 * (i) tip text of the "aibom" area (ids: aibom.*), loaded on demand by
 * content/infotips/load.ts. The label of each tip is in content/infotips/labels.ts; the rules for the text are in
 * content/infotips/index.ts (checked by content/infotips.test.ts).
 */
import type { TipAreaText } from "../types";

const TEXT = {
  // ────────────────────────────────────────────────────────────── AI BOM: scan configuration (components/ai-bom-options-sidebar.tsx)
  // src: RabbitMQ/worker/helpers/tools/ai_bom_agent/main.py:391-394, RabbitMQ/worker/helpers/tools/ai_bom_agent/main.py:426-447 — repository: model and source files; AI BOM file: AI summariser
  "aibom.cfg.repository": {
    what: "Finds the AI in your code: model files, embedding models, Hugging Face models, AI SDKs and external AI providers, datasets, and their licenses, and builds a CycloneDX AI bill of materials.",
    why: "You cannot govern AI you do not know you use; this finds it in the code.",
    example: "A service that imports the OpenAI SDK and loads a local .onnx model.",
  },
  // src: RabbitMQ/worker/helpers/tools/ai_bom_agent/main.py:122-150 — an existing AI-BOM JSON analysed by the AI model (map-reduce)
  "aibom.cfg.file": {
    what: "An AI bill of materials you already have, as a JSON file. No code is cloned: the file's contents are analysed by the scan's AI model to list risks. Choosing a file clears the repository or zip.",
    why: "Reuses an AI BOM you already produce, so no code has to be cloned.",
    example: "aibom.cdx.json exported from another tool.",
  },
  // src: RabbitMQ/worker/helpers/tools/ai_bom_agent/main.py:426-447, backend/utilities/scan/estimate_scan.py:210 — 2 credits per MB of model/source files + ~0.05; a file is ~0.01
  "aibom.cfg.estimate": {
    what: "A repository or zip costs 2 credits per MB of model and source files plus about 0.05; an uploaded AI BOM file about 0.01. Rounded to 0.01. Nothing is charged until you start the scan.",
    why: "Shows the price before any credits are charged.",
    example: "4 MB of Python and model files: about 8.05 credits.",
  },

  // ────────────────────────────────────────────────────────────── AI BOM: list page (app/[team_id]/ai_bom/page.tsx)
  // src: backend/utilities/dashboard/scan_list.py:1853-1860 — detections of successful scans
  "aibom.kpi.assets": {
    what: "Every AI component detection in successful AI BOM scans: models, datasets, AI libraries and external AI providers, added up across scans.",
    why: "Sizes your AI footprint, the starting point for AI governance.",
    example: "The OpenAI SDK found in 4 files counts 4 here.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1821, backend/utilities/dashboard/scan_list.py:1884-1886, backend/utilities/dashboard/scan_list.py:1956 — distinct (provider, name) of model components
  "aibom.kpi.models": {
    what: "Distinct models (local model files, Hugging Face models, embedding models), counted once per provider and name across all scans.",
    why: "Each model is something to license, document and monitor.",
    example: "bert-base-uncased found in two repositories counts 1.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1890-1892, backend/utilities/dashboard/scan_list.py:1957 — distinct dataset names
  "aibom.kpi.datasets": {
    what: "Distinct datasets the code loads, counted once per name.",
    why: "Datasets carry privacy and licensing obligations.",
    example: "squad loaded by two notebooks counts 1.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1887-1889, backend/utilities/dashboard/scan_list.py:1958 — distinct providers of external_provider detections
  "aibom.kpi.providers": {
    what: "Distinct external AI services your code calls, such as OpenAI or Anthropic, counted once each.",
    why: "Each external AI provider receives your data and is a third-party risk.",
    example: "OpenAI used in 4 files and Anthropic in 1: 2.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1894-1896 — impact critical or high
  "aibom.kpi.high_risk": {
    what: "AI asset detections rated Critical or High.",
    why: "These AI components need review first.",
    example: "A model downloaded without a pinned revision, rated High.",
  },
  // src: backend/utilities/dashboard/aibom_license.py:110-132 — unlicensed_reason, the rule the results card and the PDF share
  "aibom.kpi.unlicensed": {
    what: "AI assets with no usable licence: a model or weight file with no licence declared or one nobody could determine, or an AI library with none. Hosted providers and model servers run under their provider's terms and are not counted. The line below says why each counts.",
    why: "Using a model or code without a clear licence is a legal risk.",
    example: "Four weight files no model card covers: 4 (no licence declared).",
  },
  // src: backend/utilities/compliance/aibom_applicability.py:139-151 — readiness, the PDF's "AI BOM regulatory checks" basis
  "aibom.kpi.governance": {
    what: "The AI BOM regulatory checks (CERT-In AIBOM, RBI FREE-AI, NIST AI RMF, EU AI Act Annex IV and the others that bind your team) that pass, out of those the BOM could decide: pass / (pass + fail). Requirements that need process evidence are not counted. The PDF prints the same number.",
    why: "Shows how much of the AI governance evidence the regulators ask for your BOM already holds.",
    example: "3 pass and 27 fail across the frameworks: 10%. Green only when no check fails.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1956, backend/utilities/pdf/aibom_posture.py:195 — posture over the latest scan per target
  "aibom.kpi.avg_risk": {
    what: "The current AI risk: the AI assets of the latest successful scan of each repository and branch or upload, scored as one: 0-100: 4 × (10 per Critical, 5 per High, 2 per Medium, 1 per Low), set by the worst severity: any Critical 70+, any High 50–69, any Medium 15–49, Low only 0–14. Grades: A <15, B 15–29, C 30–49, D 50–69, F 70+. The grade reads \"—\" when one of those scans did not finish.",
    why: "One number and grade to compare AI risk over time: the same one each scan's row, results page and PDF show.",
    example: "Two repositories, the latest scan of each with one High: 4 × 10 = 40, raised to 50 by the High, grade D (High risk).",
  },
  // src: backend/utilities/dashboard/scan_list.py:1979-2018, backend/utilities/dashboard/finding_metrics.py:18-40 — stored findings of successful scans by status
  "aibom.chart.remediation": {
    what: "Stored findings of successful AI BOM scans by the status your team set: Fixed, In progress, Not started, Ignored.",
    why: "Shows how far the team has got with AI findings.",
    example: "12 findings: 3 Fixed, 9 Not started.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1862-1866 — impact per detection
  "aibom.chart.severity": {
    what: "AI asset detections by severity: Critical, High, Medium, Low.",
    why: "Critical and High detections are the ones to review first.",
    example: "High 3, Medium 7, Low 20.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1868-1869 — component_type per detection
  "aibom.chart.asset_type": {
    what: "Detections by kind of AI component: local model file, Hugging Face model, embedding model, dataset, AI library, external provider and others.",
    why: "Shows what kind of AI your code depends on most.",
    example: "external_provider 5, huggingface_model 2.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1871-1872 — resolved provider per detection
  "aibom.chart.provider": {
    what: "Detections by the AI vendor or source behind them, such as openai, anthropic or huggingface.",
    why: "Shows which vendors your AI use depends on.",
    example: "openai 6, huggingface 3.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1874-1875 — resolved license per detection
  "aibom.chart.license": {
    what: "Detections by license, as declared or resolved for each component (for example MIT, Apache-2.0, a proprietary API's terms, or not declared).",
    why: "Shows the license obligations attached to your AI components.",
    example: "Apache-2.0 8, NOASSERTION 3.",
  },
  // src: backend/utilities/dashboard/scan_list.py:1930-1936, backend/utilities/dashboard/scan_list.py:1973-1977 — the 10 most severe detections
  "aibom.chart.top_risks": {
    what: "The 10 most severe AI asset detections (Critical first), with their type, provider, license and impact.",
    why: "These are the AI components to review first.",
    example: "gpt-4o · external_provider · openai · proprietary · High.",
  },
  // src: backend/utilities/db/scan_list_item.py:489-510 — counts per impact of a successful scan
  "aibom.table.risks": {
    what: "This scan's AI asset findings by severity: Critical (red), High (orange), Medium (amber), Low (blue). Counted once the scan succeeded.",
    why: "Shows at a glance how serious this scan's findings are.",
    example: "0 red, 2 orange, 5 amber, 11 blue.",
  },
  // src: backend/utilities/db/scan_list_item.py:526-529 — weighted 4/3/2/1 average, /4 *10
  "aibom.table.risk": {
    what: "This scan's severity-weighted average, 0 to 10: Critical 4, High 3, Medium 2, Low 1, averaged over its findings, divided by 4 and multiplied by 10.",
    why: "Lets you compare scans by overall severity.",
    example: "1 High and 1 Low: (3+1)/2 = 2, so 5.0.",
  },
} as const satisfies TipAreaText;

export default TEXT;
