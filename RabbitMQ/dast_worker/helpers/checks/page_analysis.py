from __future__ import annotations

import re
import tempfile
import urllib.parse

from langchain_core.documents import Document
from rich.console import Console

from helpers.agent.BaseTest import BaseTest
from helpers.agent.BaseUtilities import BaseUtilities
from helpers.agent.context import AuthRequirements
from helpers.checks.nuclei.construct_temp import (
    construct_login_template,
    construct_navigate_template,
)
from helpers.checks.nuclei.run_nuclei import run_nuclei
from helpers.enums import (
    ComplianceControls,
    DASTConfidence,
    DASTVulnerabilityGroup,
    Impact,
    OWASPTop10,
)
from helpers.schema import DASTVulnerability

console = Console(markup=False)

# Observable URL query parameter patterns carrying anti-CSRF, session, or access tokens.
_TOKEN_IN_URL_RE = re.compile(
    r"""(?P<path>[A-Za-z0-9_./:\-]*?(?:\.action|\.do|\.jsp|\.php|\.aspx|/[A-Za-z0-9_\-]+))"""
    r"""\?(?P<query>[^'"\s<>()]{1,240})""",
    re.IGNORECASE,
)
_SENSITIVE_PARAM_RE = re.compile(
    r"(?:^|&)(?P<name>struts\.token\.name|token|csrf[_-]?token|xsrf[_-]?token|access[_-]?token|id[_-]?token|session[_-]?id|jsessionid|auth[_-]?token)=(?P<val>[^&'\"\s<>]{4,})",
    re.IGNORECASE,
)
_MIXED_SCRIPT_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*['"]?(http://[^'"\s>]+)""",
    re.IGNORECASE,
)
_MIXED_FORM_RE = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*['"]?(http://[^'"\s>]+)""",
    re.IGNORECASE,
)
_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*['"]?password['"]?""",
    re.IGNORECASE,
)
# Legacy Apache Wicket <= 7.x listener URLs (removed in Wicket 8.0+)
_WICKET_LEGACY_RE = re.compile(
    r"\b(I(?:FormSubmit|Link|Behavior|Ajax)Listener-[A-Za-z0-9_.\-]{1,60})\b"
)
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*['"]([^'"\s>]+)['"]""",
    re.IGNORECASE,
)
_JQUERY_VER_RE = re.compile(r"jquery[-.](\d+)\.(\d+)\.(\d+)(?:\.min)?\.js\b", re.IGNORECASE)
_ANGULARJS_VER_RE = re.compile(r"angular(?:js)?[-.]?(1\.\d+(?:\.\d+)?)(?:\.min)?\.js\b", re.IGNORECASE)
_BOOTSTRAP3_VER_RE = re.compile(r"bootstrap[-./](3\.\d+(?:\.\d+)?)(?:\.min)?\.js\b", re.IGNORECASE)


def _redact_query_values(query: str) -> str:
    return re.sub(r"(=)([^&]+)", r"\1[redacted]", query)


def analyze_page_html(html: str, url: str) -> list[DASTVulnerability]:
    """Deterministic passive HTML analysis — reports only directly observable facts.

    Matches industry passive DAST rules (OWASP ZAP / Burp / Invicti / Palo Alto Bright):
    never files speculative XSS, SQLi, or session-fixation claims from static HTML alone.
    Active vulnerabilities (XSS, SQLi) require verified request/response proof.
    """
    if not html or not html.strip():
        return []

    found: list[DASTVulnerability] = []
    parsed_page = urllib.parse.urlparse(url or "")
    scheme = (parsed_page.scheme or "").lower()

    # 1. CWE-598: Sensitive / anti-CSRF token transmitted in URL query string
    observed_examples: list[str] = []
    seen_paths: set[str] = set()
    param_names: set[str] = set()
    for match in _TOKEN_IN_URL_RE.finditer(html):
        query = match.group("query")
        hit_params = [m.group("name") for m in _SENSITIVE_PARAM_RE.finditer(query)]
        if not hit_params:
            continue
        path = match.group("path").strip()
        # Ignore javascript: pseudo-prefixes or external static assets
        low_path = path.lower()
        if any(low_path.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".gif", ".svg", ".ico")):
            continue
        for name in hit_params:
            param_names.add(name)
        if path not in seen_paths:
            seen_paths.add(path)
            observed_examples.append(f"{path}?{_redact_query_values(query)}")
            if len(observed_examples) >= 6:
                break

    if observed_examples:
        params_label = ", ".join(sorted(param_names)[:5])
        examples_text = ", ".join(observed_examples[:5])
        found.append(
            DASTVulnerability(
                title="Anti-CSRF or session token exposed in URL query parameters",
                description=(
                    f"The page embeds token parameter(s) ({params_label}) in action URL query strings "
                    f"(observed on: {examples_text}). Tokens placed in URLs can leak through browser history, "
                    "server and proxy access logs, and Referer headers."
                ),
                impact=Impact.LOW,
                owasp_top_10=[
                    OWASPTop10.SECURITY_MISCONFIGURATION,
                    OWASPTop10.IDENTIFICATION_AND_AUTHENTICATION_FAILURES,
                ],
                compliance_controls=[
                    ComplianceControls.NIST80053_SC,
                    ComplianceControls.ISO27001_A13_COMMUNICATIONS_SECURITY,
                    ComplianceControls.PCI_DSS_REQ_4,
                ],
                suggested_fix=(
                    "Do not place anti-CSRF or session tokens in URL query parameters. "
                    "Transmit tokens exclusively in POST request bodies (hidden form fields) or custom HTTP headers "
                    "(such as X-CSRF-Token), and set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."
                ),
                category=DASTVulnerabilityGroup.SESSION_AND_STATE,
                confidence=DASTConfidence.HIGH,
                cwe=["CWE-598"],
                finding_codes=["DAST_TOKEN_IN_URL"],
                verification_status="observed",
            )
        )

    # 2. CWE-319: Active mixed content (http:// scripts or form submissions on an https:// page)
    if scheme == "https":
        mixed_urls: list[str] = []
        for regex in (_MIXED_SCRIPT_RE, _MIXED_FORM_RE):
            for match in regex.finditer(html):
                u = match.group(1).split("?", 1)[0]
                if u not in mixed_urls:
                    mixed_urls.append(u)
                if len(mixed_urls) >= 5:
                    break
        if mixed_urls:
            found.append(
                DASTVulnerability(
                    title="Mixed content: HTTPS page references plaintext HTTP script or form action",
                    description=(
                        "An HTTPS page loads active script content or submits a form over unencrypted HTTP: "
                        + ", ".join(mixed_urls)
                        + "."
                    ),
                    impact=Impact.MEDIUM,
                    owasp_top_10=[OWASPTop10.CRYPTOGRAPHIC_FAILURES],
                    compliance_controls=[ComplianceControls.NIST80053_SC, ComplianceControls.PCI_DSS_REQ_4],
                    suggested_fix=(
                        "Serve all scripts and form targets over HTTPS and enforce upgrade-insecure-requests in Content-Security-Policy."
                    ),
                    category=DASTVulnerabilityGroup.CRYPTO_AND_TRANSPORT,
                    confidence=DASTConfidence.HIGH,
                    cwe=["CWE-319"],
                    finding_codes=["DAST_MIXED_CONTENT"],
                    verification_status="observed",
                )
            )

    # 3. CWE-319: Password input served over plaintext HTTP
    if scheme == "http" and _PASSWORD_INPUT_RE.search(html):
        found.append(
            DASTVulnerability(
                title="Password field served over unencrypted HTTP",
                description="The page renders a password input field over plaintext HTTP, exposing credentials to interception on the network.",
                impact=Impact.HIGH,
                owasp_top_10=[OWASPTop10.CRYPTOGRAPHIC_FAILURES],
                compliance_controls=[ComplianceControls.NIST80053_SC, ComplianceControls.PCI_DSS_REQ_4],
                suggested_fix="Serve all authentication pages strictly over HTTPS and redirect HTTP requests to HTTPS with HSTS enabled.",
                category=DASTVulnerabilityGroup.CRYPTO_AND_TRANSPORT,
                confidence=DASTConfidence.HIGH,
                cwe=["CWE-319"],
                finding_codes=["DAST_PASSWORD_OVER_HTTP"],
                verification_status="observed",
            )
        )

    # 4. CWE-1104: Legacy Apache Wicket <= 7.x framework indicator (I*Listener URLs removed in Wicket 8+)
    wicket_markers = sorted(set(_WICKET_LEGACY_RE.findall(html)))
    if wicket_markers:
        found.append(
            DASTVulnerability(
                title="Legacy Apache Wicket framework version indicator (EOL <= 7.x)",
                description=(
                    "The page emits Apache Wicket listener URLs containing interface names "
                    f"({', '.join(wicket_markers[:5])}). Apache Wicket 8.0 removed I*Listener names from URLs, "
                    "indicating Apache Wicket 7.x or earlier, which is End-of-Life and no longer receives security patches. "
                    "Confirm the exact Wicket version with the application team."
                ),
                impact=Impact.MEDIUM,
                owasp_top_10=[OWASPTop10.VULNERABLE_AND_OUTDATED_COMPONENTS],
                compliance_controls=[ComplianceControls.NIST80053_SI, ComplianceControls.PCI_DSS_REQ_6],
                suggested_fix=(
                    "Confirm the deployed Apache Wicket version and upgrade to a currently supported release "
                    "(Wicket 9.x or 10.x LTS) that receives upstream security fixes."
                ),
                category=DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                confidence=DASTConfidence.MEDIUM,
                cwe=["CWE-1104"],
                finding_codes=["DAST_OUTDATED_FRAMEWORK"],
                verification_status="observed",
            )
        )

    # 5. CWE-1104: Outdated / EOL client-side JS libraries referenced in <script src>
    outdated_libs: list[str] = []
    for src_match in _SCRIPT_SRC_RE.finditer(html):
        src = src_match.group(1).strip()
        jq = _JQUERY_VER_RE.search(src)
        if jq:
            ver = (int(jq.group(1)), int(jq.group(2)), int(jq.group(3)))
            if ver < (3, 5, 0):
                outdated_libs.append(f"jQuery {ver[0]}.{ver[1]}.{ver[2]} ({src})")
        ang = _ANGULARJS_VER_RE.search(src)
        if ang:
            outdated_libs.append(f"AngularJS {ang.group(1)} EOL ({src})")
        bs3 = _BOOTSTRAP3_VER_RE.search(src)
        if bs3:
            outdated_libs.append(f"Bootstrap {bs3.group(1)} EOL ({src})")
    if outdated_libs:
        uniq_libs = list(dict.fromkeys(outdated_libs))
        found.append(
            DASTVulnerability(
                title="Outdated or End-of-Life client-side JavaScript library detected",
                description=(
                    "The page loads outdated or End-of-Life JavaScript library version(s): "
                    + ", ".join(uniq_libs[:5])
                    + "."
                ),
                impact=Impact.MEDIUM,
                owasp_top_10=[OWASPTop10.VULNERABLE_AND_OUTDATED_COMPONENTS],
                compliance_controls=[ComplianceControls.NIST80053_SI, ComplianceControls.PCI_DSS_REQ_6],
                suggested_fix=(
                    "Upgrade the referenced client-side JavaScript libraries to currently supported, patched releases "
                    "and track front-end dependencies via SBOM/SCA."
                ),
                category=DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                confidence=DASTConfidence.HIGH,
                cwe=["CWE-1104"],
                finding_codes=["DAST_OUTDATED_JS_LIBRARY"],
                verification_status="observed",
            )
        )

    return found


class PageAnalysisCheck(BaseTest, BaseUtilities):
    def __init__(self, url: str, auth: AuthRequirements):
        self.url = url
        self.auth = auth
        self.login_url = auth.login_url
        self.xpath_of_username_field = auth.xpath_of_username_field
        self.xpath_of_password_field = auth.xpath_of_password_field
        self.username = auth.username
        self.password = auth.password
        self.xpath_of_submit_button = auth.xpath_of_submit_button

    def run(
        self,
        documents: list[Document] | None = None,
        timeout_seconds: int = 90,
        egress_proxy: str | None = None,
    ) -> list[DASTVulnerability]:
        """Run deterministic passive HTML analysis over the captured page documents."""
        try:
            result = documents
            if result is None:
                new_login_template = construct_login_template(self.auth)
                new_navigate_template = construct_navigate_template(self.url)
                new_template = new_login_template + new_navigate_template
                temp_yaml_file = tempfile.NamedTemporaryFile(delete=False, suffix=".yaml")
                with open(temp_yaml_file.name, "w+") as f:
                    f.write(new_template)
                result = run_nuclei(
                    template_path=temp_yaml_file.name,
                    url=self.url,
                    timeout_seconds=timeout_seconds,
                    egress_proxy=egress_proxy,
                )

            if not result:
                console.print(
                    f"No page documents for {self.url}; page analysis has nothing to inspect",
                    style="dim yellow",
                )
                return []

            combined_html = "\n".join(doc.page_content or "" for doc in result)
            return analyze_page_html(combined_html, self.url)

        except Exception as e:
            console.print(f"Error while running page analysis check: {e}", style="bold red")
            return []
