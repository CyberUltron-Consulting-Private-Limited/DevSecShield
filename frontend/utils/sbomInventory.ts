/** Project a CycloneDX SBOM into the Software bill of materials table rows. */

export type SbomComplianceStatus = "pass" | "fail" | "unknown";

export type SbomInventoryRow = {
  name: string;
  supplier: string;
  version: string;
  uniqueId: string;
  relationship: string;
  subDependencies: string;
  subSubDependencies: string;
  author: string;
  hash: string;
  cves: string;
  dateAdded: string;
  status: SbomComplianceStatus;
};

type CdxProp = { name?: string; value?: string };
type CdxHash = { alg?: string; content?: string };
type CdxLicense = { license?: { id?: string; name?: string }; expression?: string };
type CdxOccurrence = { location?: string };
type CdxComponent = {
  "bom-ref"?: string;
  type?: string;
  name?: string;
  version?: string;
  purl?: string;
  author?: string;
  publisher?: string;
  supplier?: { name?: string } | string;
  licenses?: CdxLicense[];
  hashes?: CdxHash[];
  properties?: CdxProp[];
  evidence?: { occurrences?: CdxOccurrence[] };
};
type CdxBom = {
  metadata?: {
    timestamp?: string;
    authors?: Array<{ name?: string }>;
    component?: CdxComponent;
    properties?: CdxProp[];
  };
  components?: CdxComponent[];
  dependencies?: Array<{ ref?: string; dependsOn?: string[] }>;
  vulnerabilities?: Array<{ id?: string; affects?: Array<{ ref?: string }> }>;
};

const GIT_SHA = /^[0-9a-f]{40}$/i;

function dash(value: string | undefined | null): string {
  const t = (value || "").trim();
  return t || "—";
}

function joinList(items: string[], empty = "—"): string {
  const uniq = [...new Set(items.map((s) => s.trim()).filter(Boolean))];
  return uniq.length ? uniq.join(", ") : empty;
}

function canonicalPurl(purl: string | undefined): string {
  return (purl || "").trim().split("?")[0];
}

function identityKey(comp: CdxComponent): string {
  const purl = canonicalPurl(comp.purl).toLowerCase();
  if (purl) return purl;
  return `${(comp.name || "").trim().toLowerCase()}@${(comp.version || "").trim().toLowerCase()}`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "3 Dec 2026": a date no reader can take for another (MM.DD.YY read 12.03.26 as 12 March; staging QA r3 m-Q2-16). */
export function formatBomDate(iso: string | undefined): string {
  const raw = (iso || "").trim();
  const day = raw.slice(0, 10);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (m && Number(m[2]) >= 1 && Number(m[2]) <= 12) {
    return `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]} ${m[1]}`;
  }
  return dash(day);
}

export function formatComponentVersion(version: string | undefined): string {
  const v = (version || "")
    .trim()
    .replace(/\s*\((python|pypi|pip|npm|node|javascript|js|maven|java|golang|go|gem|ruby|cargo|rust|nuget|composer|php|github)\)\s*$/i, "");
  if (!v) return "—";
  if (GIT_SHA.test(v)) return `${v.slice(0, 7)} (commit)`;
  return v.split("/")[0].trim() || v;
}

/**
 * The version cell: a version the scanner guessed from a manifest range (dss:version_source=range_lower_bound,
 * review 6028132826 B2) reads "≥ 10.0 (range >=10.0,<11)", never as a pin.
 */
export function componentVersionText(comp: { version?: string; properties?: { name?: string; value?: string }[] }): string {
  const base = formatComponentVersion(comp.version);
  const prop = (name: string) => (comp.properties || []).find((p) => p.name === name)?.value || "";
  if (prop("dss:version_source") !== "range_lower_bound" || base === "—") return base;
  const constraint = prop("dss:version_constraint").trim();
  return constraint ? `≥ ${base} (range ${constraint})` : `≥ ${base} (range)`;
}

const GITHUB_MIT_ORGS = new Set(["actions", "github", "pypa"]);
const GITHUB_OWN_ORGS = new Set(["actions", "github"]);

function licenseText(comp: CdxComponent): string {
  const bits: string[] = [];
  for (const item of comp.licenses || []) {
    const id = item.license?.id || item.license?.name || item.expression;
    if (id) bits.push(id);
  }
  if (bits.length) return bits.join(", ");
  const org = githubOrg(comp.purl);
  if (org && GITHUB_MIT_ORGS.has(org)) return "MIT";
  return "";
}

function githubOrg(purl: string | undefined): string {
  const body = canonicalPurl(purl);
  if (!body.startsWith("pkg:github/")) return "";
  return body.slice("pkg:github/".length).split("@")[0].split("/")[0] || "";
}

// Package registries distribute components; they are not their supplier (staging QA round 3, m-Q2-15): the table
// shows "—" rather than "PyPI", as the NTIA / CERT-In supplier checks count it.
const REGISTRIES = new Set(["pypi", "pypi.org", "npm", "npmjs", "maven", "maven central", "nuget", "crates.io", "go",
                            "rubygems", "hex", "packagist", "debian", "alpine", "rpm", "github"]);

function supplierText(comp: CdxComponent): string {
  const org = githubOrg(comp.purl);
  if (org) return GITHUB_OWN_ORGS.has(org.toLowerCase()) ? "GitHub" : org;
  const s = comp.supplier;
  const named = (typeof s === "string" ? s : s && typeof s === "object" ? s.name || "" : "").trim()
    || (comp.publisher || "").trim();
  if (named && !REGISTRIES.has(named.toLowerCase())) return named.toLowerCase() === "actions" ? "GitHub" : named;
  const purl = canonicalPurl(comp.purl);
  if (purl.startsWith("pkg:maven/")) {
    const rest = purl.slice("pkg:maven/".length).split("@")[0];
    return rest.includes("/") ? rest.split("/").slice(0, -1).join("/") : rest || "Maven";
  }
  return "";
}

function authorText(comp: CdxComponent): string {
  const org = githubOrg(comp.purl);
  if (org) return org;
  const author = (comp.author || "").trim();
  if (author && author.toLowerCase() !== "devsecshield") return author;
  const pub = (comp.publisher || "").trim();
  if (pub && pub.toLowerCase() !== "devsecshield") return pub;
  return "";
}

function shortHash(content: string): string {
  const t = content.trim();
  if (t.length > 16) return `${t.slice(0, 12)}…`;
  return t;
}

function hashText(comp: CdxComponent): string {
  const h = (comp.hashes || []).find((x) => x.content);
  if (h?.content) return `${h.alg || "hash"}:${shortHash(h.content)}`;
  const v = (comp.version || "").trim();
  if (GIT_SHA.test(v)) return `SHA-1:${shortHash(v.toLowerCase())}`;
  return "";
}

function uniqueIdText(comp: CdxComponent): string {
  return licenseText(comp);
}

function declaredDepends(comp: CdxComponent): string[] {
  const out: string[] = [];
  for (const p of comp.properties || []) {
    if (p.name === "declared:depends" && p.value) {
      out.push(...p.value.split(",").map((s) => s.trim()).filter(Boolean));
    }
  }
  return out;
}

function hasDeclaredDepends(comp: CdxComponent): boolean {
  return (comp.properties || []).some((p) => p.name === "declared:depends");
}

function occurrenceFiles(comp: CdxComponent): string[] {
  const files: string[] = [];
  const add = (loc: string) => {
    const t = loc.trim();
    if (!t) return;
    files.push(t.split("/").filter(Boolean).slice(-1)[0] || t);
  };
  for (const o of comp.evidence?.occurrences || []) add(o.location || "");
  for (const p of comp.properties || []) {
    if (/^syft:location:\d+:path$/.test(p.name || "")) add(p.value || "");
  }
  return [...new Set(files)];
}

function propStatus(props: CdxProp[] | undefined): SbomComplianceStatus | null {
  for (const p of props || []) {
    if (p.name === "dss:compliance" && (p.value === "pass" || p.value === "fail" || p.value === "unknown")) {
      return p.value;
    }
  }
  return null;
}

export function overallComplianceFromBom(bom: unknown): SbomComplianceStatus {
  if (!bom || typeof bom !== "object") return "unknown";
  return propStatus((bom as CdxBom).metadata?.properties) || "unknown";
}

// the PDF's minimum-elements table counts the same way (backend/utilities/compliance/sbom_minimum_elements.py)
const UNKNOWN_LICENCE = new Set(["", "noassertion", "none", "unknown", "not_declared", "licenseref-not-declared"]);

export type BomCoverage = { total: number; licensed: number; hashed: number; registry: string; graph: string };

/**
 * How many components carry a licence and a hash (review 6032108510 M-1): an offline scan resolves fewer, and the
 * licence-risk checks report the unlicensed ones as not assessed, so the table says how complete it is.
 */
/** The page's words for ``dss:dependency_graph`` (merge_inventory.graph_completeness). */
export function graphStateText(graph: string): string {
  switch (graph) {
    case "declared":
    case "complete":
      return "Dependency graph: complete";
    case "partial":
      return "Dependency graph: partial";
    case "flat":
      return "Dependency graph: flat (direct only)";
    case "none":
      return "Dependency graph: none declared";
    default:
      return "";
  }
}

export function bomCoverage(bom: unknown): BomCoverage {
  const doc = (bom && typeof bom === "object" ? bom : {}) as CdxBom;
  const comps = (Array.isArray(doc.components) ? doc.components : []).filter(
    (c) => c && typeof c === "object" && String(c.name || "").trim(),
  );
  const licensed = comps.filter((c) =>
    (Array.isArray(c.licenses) ? c.licenses : []).some((item) => {
      const token = item?.license?.id || item?.license?.name || item?.expression || "";
      return !UNKNOWN_LICENCE.has(String(token).trim().toLowerCase());
    }),
  ).length;
  const hashed = comps.filter((c) =>
    (Array.isArray(c.hashes) ? c.hashes : []).some((h) => String(h?.content || "").trim()),
  ).length;
  const registry = (doc.metadata?.properties || []).find((p) => p?.name === "dss:registry")?.value || "";
  // the dependency graph's state as the worker recorded it (declared / partial / flat / none; "" on an older SBOM)
  const graph = (doc.metadata?.properties || []).find((p) => p?.name === "dss:dependency_graph")?.value || "";
  return { total: comps.length, licensed, hashed, registry, graph };
}

function nameByRef(bom: CdxBom): Map<string, string> {
  const map = new Map<string, string>();
  const meta = bom.metadata?.component;
  if (meta?.["bom-ref"] && meta.name) map.set(meta["bom-ref"], meta.name);
  for (const c of bom.components || []) {
    const ref = c["bom-ref"] || canonicalPurl(c.purl);
    if (ref && c.name) map.set(ref, c.name);
  }
  return map;
}

function parentMap(bom: CdxBom): Map<string, string> {
  const parents = new Map<string, string>();
  for (const dep of bom.dependencies || []) {
    const parent = dep.ref || "";
    for (const child of dep.dependsOn || []) {
      if (child && parent && !parents.has(child)) parents.set(child, parent);
    }
  }
  return parents;
}

function childrenMap(bom: CdxBom): Map<string, string[]> {
  const kids = new Map<string, string[]>();
  for (const dep of bom.dependencies || []) {
    if (dep.ref) kids.set(dep.ref, [...(dep.dependsOn || [])]);
  }
  return kids;
}

function cvesForComp(bom: CdxBom, comp: CdxComponent): string[] {
  const refs = new Set(
    [comp["bom-ref"], canonicalPurl(comp.purl), comp.purl].filter(Boolean) as string[],
  );
  const ids: string[] = [];
  for (const v of bom.vulnerabilities || []) {
    const id = (v.id || "").trim();
    if (!id) continue;
    if ((v.affects || []).some((a) => refs.has(a.ref || ""))) {
      if (!ids.includes(id)) ids.push(id);
    }
  }
  return ids;
}

function mergeComponents(comps: CdxComponent[]): CdxComponent[] {
  const merged = new Map<string, CdxComponent>();
  const order: string[] = [];
  for (const c of comps) {
    const key = identityKey(c);
    if (!key) continue;
    const prev = merged.get(key);
    if (!prev) {
      merged.set(key, { ...c, purl: canonicalPurl(c.purl) || c.purl });
      order.push(key);
      continue;
    }
    const locs = [
      ...(prev.evidence?.occurrences || []),
      ...(c.evidence?.occurrences || []),
    ];
    const seen = new Set<string>();
    const occurrences = locs.filter((o) => {
      const loc = o.location || "";
      if (!loc || seen.has(loc)) return false;
      seen.add(loc);
      return true;
    });
    merged.set(key, {
      ...prev,
      licenses: prev.licenses?.length ? prev.licenses : c.licenses,
      hashes: prev.hashes?.length ? prev.hashes : c.hashes,
      author: prev.author || c.author,
      supplier: prev.supplier || c.supplier,
      evidence: occurrences.length ? { occurrences } : prev.evidence,
    });
  }
  return order.map((k) => merged.get(k)!);
}

function relationshipText(
  comp: CdxComponent,
  bom: CdxBom,
  names: Map<string, string>,
  parents: Map<string, string>,
): string {
  const ref = comp["bom-ref"] || canonicalPurl(comp.purl) || "";
  const appName = bom.metadata?.component?.name || "";
  const files = occurrenceFiles(comp);
  const via = files.length ? ` via ${files.join(", ")}` : "";
  if (ref && ref === bom.metadata?.component?.["bom-ref"]) return `Primary${via}`;
  const parentRef = parents.get(ref);
  const parentName = parentRef ? names.get(parentRef) || appName : "";
  // direct / transitive when the declared graph says so (staging QA round 3, m-Q2-16)
  const rootRef = bom.metadata?.component?.["bom-ref"];
  if (parentRef && rootRef && parentRef === rootRef) return `Direct dependency of ${appName || parentName}${via}`;
  if (parentName) return `${rootRef ? "Transitive, via" : "Included in"} ${parentName}${via}`;
  if (githubOrg(comp.purl) && appName) return `GitHub Action included in ${appName}${via}`;
  if (appName) return `Third-party library included in ${appName}${via}`;
  return files.length ? `Used in ${files.join(", ")}` : "Third-party library";
}

export function inventoryRowsFromCycloneDx(bom: unknown): SbomInventoryRow[] {
  if (!bom || typeof bom !== "object") return [];
  const doc = bom as CdxBom;
  const comps = mergeComponents((doc.components || []).filter((c) => (c.name || "").trim()));
  if (!comps.length) return [];
  const names = nameByRef(doc);
  const parents = parentMap(doc);
  const children = childrenMap(doc);
  const overall = overallComplianceFromBom(doc);
  const dateAdded = formatBomDate(doc.metadata?.timestamp);
  const childByName = new Map<string, CdxComponent>();
  for (const other of comps) {
    const n = (other.name || "").trim().toLowerCase();
    if (n && !childByName.has(n)) childByName.set(n, other);
  }

  // Only treat the inventory as CVE-assessed when the BOM carries a vulnerabilities[]
  // array (possibly empty). Missing the key means the scan never linked advisories —
  // that is the real "N/A". An assessed package with no matches is "None".
  const vulnsAssessed = Array.isArray(doc.vulnerabilities);
  const rows = comps.map((c) => {
    const ref = c["bom-ref"] || canonicalPurl(c.purl) || "";
    const kidRefs = children.get(ref) || [];
    const kidNames = kidRefs.map((r) => names.get(r) || "").filter(Boolean);
    const grandNames = kidRefs.flatMap((r) => (children.get(r) || []).map((g) => names.get(g) || "")).filter(Boolean);
    const declared = declaredDepends(c);
    const direct = kidNames.length ? kidNames : declared;
    const knownLeaf = hasDeclaredDepends(c);
    let nested = grandNames;
    if (!nested.length) {
      nested = direct.flatMap((dep) => declaredDepends(childByName.get(dep.toLowerCase()) || {}));
    }
    const cveList = cvesForComp(doc, c);
    return {
      name: c.name!.trim(),
      supplier: dash(supplierText(c)),
      version: componentVersionText(c),
      uniqueId: dash(uniqueIdText(c)),
      relationship: relationshipText(c, doc, names, parents),
      subDependencies: joinList(direct, knownLeaf ? "None" : "—"),
      subSubDependencies: joinList(nested, knownLeaf || kidNames.length ? "None" : "—"),
      author: dash(authorText(c)),
      hash: dash(hashText(c)),
      cves: cveList.length ? cveList.join(", ") : vulnsAssessed ? "None" : "N/A",
      dateAdded,
      status: propStatus(c.properties) || overall,
    };
  });
  // Vulnerable packages first so Known vulnerabilities is not buried under clean inventory.
  return rows.sort((a, b) => {
    const aHit = a.cves !== "None" && a.cves !== "N/A" && a.cves !== "—" ? 0 : 1;
    const bHit = b.cves !== "None" && b.cves !== "N/A" && b.cves !== "—" ? 0 : 1;
    if (aHit !== bHit) return aHit - bHit;
    return a.name.localeCompare(b.name) || a.version.localeCompare(b.version);
  });
}
