import re
from urllib.error import HTTPError, URLError
from urllib.request import Request

from rich.console import Console
from helpers.agent.BaseTest import BaseTest
from helpers.agent.BaseUtilities import BaseUtilities
from helpers.enums import (
    ComplianceControls,
    DASTConfidence,
    DASTVulnerabilityGroup,
    Impact,
    OWASPTop10,
)
from helpers.schema import DASTVulnerability, FinalVulnResponse
from pydantic import BaseModel
from helpers.net.egress import EgressRefused, ScanEgress

console = Console(markup=False)

_REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; DevSecShield-DAST/1.0)",
    "Accept": "text/html,application/xhtml+xml",
}


def findings_from_headers(headers: dict) -> list[str]:
    normalized = {str(name).lower(): value for name, value in (headers or {}).items()}
    findings: list[str] = []

    csp = normalized.get("content-security-policy")
    if csp is None:
        findings.append("Content-Security-Policy header is missing!")
    else:
        findings.append(f"Content-Security-Policy header found with value : {csp} !")

    hsts = normalized.get("strict-transport-security")
    if hsts is None:
        findings.append("Strict-Transport-Security header is missing!")
    else:
        findings.append(f"Strict-Transport-Security header found with value : {hsts} !")

    xfo = normalized.get("x-frame-options")
    if xfo is None:
        findings.append("X-Frame-Options header is missing!")
    else:
        findings.append(f"X-Frame-Options header found with value : {xfo} !")

    xcto = normalized.get("x-content-type-options")
    if xcto is None:
        findings.append("X-Content-Type-Options header is missing!")
    else:
        findings.append(f"X-Content-Type-Options header found with value : {xcto} !")

    return findings


_NONPROD_HOST = re.compile(
    r"(?:^|[.\-])(?:stg|uat|sandbox|payments-test)[a-z0-9\-]*",
    re.IGNORECASE,
)
_CSP_SOURCE_DIRECTIVES = (
    "script-src",
    "script-src-elem",
    "default-src",
    "connect-src",
    "frame-src",
    "frame-ancestors",
)
_UNSAFE_SCRIPT = ("'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'")


def _normalized_headers(headers: dict) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in (headers or {}).items()}


def _csp_directives(policy: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for chunk in (policy or "").split(";"):
        piece = chunk.strip()
        if not piece:
            continue
        name, _, rest = piece.partition(" ")
        found[name.lower()] = rest.strip()
    return found


def _nonprod_hosts(policy: str) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    directives = _csp_directives(policy)
    for name in _CSP_SOURCE_DIRECTIVES:
        for token in directives.get(name, "").split():
            host = token.strip().strip("'\"")
            if "://" in host:
                host = host.split("://", 1)[1]
            host = host.split("/", 1)[0].lower()
            if host.startswith("*."):
                host = host[2:]
            if not host or host in seen or not _NONPROD_HOST.search(host):
                continue
            seen.add(host)
            hosts.append(host)
    return hosts


def _cookie_gaps(set_cookie: str) -> list[str]:
    parts = [part.strip() for part in (set_cookie or "").split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return []
    flags = {part.split("=", 1)[0].lower() for part in parts[1:]}
    missing = []
    if "secure" not in flags:
        missing.append("Secure")
    if "httponly" not in flags:
        missing.append("HttpOnly")
    if "samesite" not in flags:
        missing.append("SameSite")
    return missing


def _posture(
    title: str,
    description: str,
    impact: Impact,
    category: DASTVulnerabilityGroup,
    owasp: list[OWASPTop10],
    suggested_fix: str,
) -> DASTVulnerability:
    return DASTVulnerability(
        title=title,
        description=description,
        impact=impact,
        owasp_top_10=owasp,
        compliance_controls=[ComplianceControls.NIST80053_SC],
        suggested_fix=suggested_fix,
        category=category,
        confidence=DASTConfidence.HIGH,
    )


def deterministic_header_findings(headers: dict) -> list[DASTVulnerability]:
    """Header issues a scan can prove without an LLM.

    The model pass still runs. These findings are the ones that pass was missing on
    https://www.cholaone.com/: no Referrer-Policy, no COOP, CSP script sources that
    allow inline and eval, and a production policy that trusts staging or sandbox hosts.
    """
    normalized = _normalized_headers(headers)
    found: list[DASTVulnerability] = []
    if "referrer-policy" not in normalized:
        found.append(
            _posture(
                "Referrer-Policy header is missing",
                "The response does not set Referrer-Policy, so the browser may send the full URL to other sites.",
                Impact.MEDIUM,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Send Referrer-Policy: strict-origin-when-cross-origin on every response. "
                "Set it on the reverse proxy or the application filter so a single action cannot omit it. "
                "Use no-referrer where the full path must never leave the site.",
            )
        )
    if "cross-origin-opener-policy" not in normalized:
        found.append(
            _posture(
                "Cross-Origin-Opener-Policy header is missing",
                "The response does not set Cross-Origin-Opener-Policy, so a popup can keep a reference to this window.",
                Impact.LOW,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Send Cross-Origin-Opener-Policy: same-origin on every document response, including redirects and error pages. "
                "That severs the opener relationship, so a popup cannot keep a reference to this window. "
                "Use same-origin-allow-popups only on the pages that must talk to a trusted popup.",
            )
        )
    policy = normalized.get("content-security-policy") or ""
    directives = _csp_directives(policy)
    script_sources = " ".join(
        directives.get(name, "") for name in ("script-src", "script-src-elem", "default-src")
    ).lower()
    unsafe = [token for token in _UNSAFE_SCRIPT if token in script_sources]
    if unsafe:
        found.append(
            _posture(
                "Content-Security-Policy allows unsafe script execution",
                "script-src, script-src-elem, or default-src contains " + ", ".join(unsafe) + ".",
                Impact.HIGH,
                DASTVulnerabilityGroup.XSS_AND_CLIENT_SIDE,
                [OWASPTop10.INJECTION, OWASPTop10.SECURITY_MISCONFIGURATION],
                "Remove 'unsafe-inline', 'unsafe-eval', and 'wasm-unsafe-eval' from script-src, script-src-elem, and default-src. "
                "Serve scripts from files and allow each one with a nonce or a hash. "
                "Replace eval and new Function with ordinary calls, and apply the same policy on every page.",
            )
        )
    nonprod = _nonprod_hosts(policy)
    if nonprod:
        shown = ", ".join(nonprod[:8])
        found.append(
            _posture(
                "Production Content-Security-Policy trusts non-production hosts",
                "connect-src, frame-src, frame-ancestors, or script-src names staging, UAT, or sandbox hosts: " + shown + ".",
                Impact.HIGH,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Remove staging, UAT, and sandbox hosts from connect-src, frame-src, frame-ancestors, and script-src. "
                "A production response must name only production origins. "
                "Keep the non-production hosts in the CSP used by those environments.",
            )
        )
    gaps = _cookie_gaps(normalized.get("set-cookie", ""))
    if gaps:
        found.append(
            _posture(
                "Session cookie is missing " + ", ".join(gaps),
                "A Set-Cookie response is missing " + ", ".join(gaps) + ".",
                Impact.HIGH if "Secure" in gaps or "HttpOnly" in gaps else Impact.MEDIUM,
                DASTVulnerabilityGroup.SESSION_AND_STATE,
                [OWASPTop10.IDENTIFICATION_AND_AUTHENTICATION_FAILURES],
                "Set the " + ", ".join(gaps) + " attribute on every session cookie. "
                "Secure keeps the cookie off plaintext HTTP, HttpOnly keeps it out of script, and SameSite limits which sites can send it.",
            )
        )
    return found


def fetch_http_headers(
    url: str,
    timeout: int = 15,
    egress: ScanEgress | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict:
    """GET through the scan's egress (pinned to checked addresses, redirects included); never without it."""
    if egress is None:
        raise EgressRefused(f"security headers not fetched for {url}: the scan's egress guard is missing")
    headers = dict(_REQUEST_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    request = Request(url, headers=headers, method="GET")
    try:
        opened = egress.urlopen(request, timeout=timeout)
    except HTTPError as exc:
        # A 4xx/5xx response still carries the headers the check exists to read.
        # Raising here made every Wicket listener URL abort the whole scan.
        if exc.headers:
            return dict(exc.headers.items())
        raise
    with opened as response:
        return dict(response.headers.items())


def security_headers_check(
    url: str,
    timeout: int = 15,
    egress: ScanEgress | None = None,
    extra_headers: dict[str, str] | None = None,
) -> list[str]:
    try:
        console.print(f"Security Headers Test for URL: {url}", style="bold yellow")
        return findings_from_headers(
            fetch_http_headers(url, timeout=timeout, egress=egress, extra_headers=extra_headers)
        )
    except (URLError, TimeoutError, OSError) as exc:
        console.print(f"Error while testing security headers: {exc}", style="bold red")
        raise


class SecurityHeadersCheck(BaseTest, BaseUtilities):

    def __init__(self, url: str, vulnerability_model: type[BaseModel], timeout: int = 15,
                 egress: ScanEgress | None = None, extra_headers: dict[str, str] | None = None,
                 known_headers: dict[str, str] | None = None):
        if not url:
            raise ValueError("URL is required")
        if not url.startswith("http"):
            url = f"https://{url}"
        self.url = url
        self.vulnerability_model = vulnerability_model
        self.timeout = timeout
        self.egress = egress
        self.extra_headers = extra_headers
        self.known_headers = known_headers

    def run(self) -> type[BaseModel]:
        headers = (
            self.known_headers
            if self.known_headers is not None
            else fetch_http_headers(
                self.url, timeout=self.timeout, egress=self.egress, extra_headers=self.extra_headers
            )
        )
        findings = findings_from_headers(headers)
        try:
            output = self.generate_structured_response(
                prompt=f"Analyze the following findings and generate a vulnerability report: {findings}",
                system_prompt="You are a security expert and you are tasked with analyzing the security headers of a target URL and generating a vulnerability report.",
                output_model=self.vulnerability_model,
            )
        except Exception as exc:
            console.print(f"Header model pass failed; keeping deterministic findings: {exc}", style="bold red")
            output = FinalVulnResponse(vulnerabilities=[])
        output.vulnerabilities.extend(deterministic_header_findings(headers))
        return output
