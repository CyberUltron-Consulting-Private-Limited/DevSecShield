from __future__ import annotations

import re
import urllib.parse
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request

from pydantic import BaseModel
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
from helpers.net.egress import EgressRefused, ScanEgress
from helpers.schema import DASTVulnerability, FinalVulnResponse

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
_NONPROD_TARGET_HOST = re.compile(
    r"(?:^|[.\-])(?:qar|qa|uat|stg|staging|dev|sandbox|test|preprod|nonprod|payments-test)[a-z0-9\-]*(?:$|[.\-])",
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
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


class HeaderSessionLostError(RuntimeError):
    """Raised when a header check is redirected to an auth/logout page or error page after session loss."""


_AUTH_REDIRECT_SEGMENTS = frozenset({
    "auth", "login", "signin", "sign-in", "logon", "tokenlogin", "logout", "signout", "sign-out", "logoff",
})
_EXPIRED_YEAR_RE = re.compile(r"\b1970\b")


def _normalized_headers(headers: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in (headers or {}).items():
        key = str(name).lower()
        if key == "set-cookie":
            if isinstance(value, (list, tuple)):
                out[key] = [str(v) for v in value if v is not None]
            else:
                out[key] = [line for line in str(value).splitlines() if line.strip()]
        else:
            out[key] = str(value)
    return out


def _extract_response_headers(msg: Any) -> dict[str, Any]:
    """Build a header dict from urllib's HTTPMessage while preserving ALL Set-Cookie headers."""
    if msg is None:
        return {}
    out: dict[str, Any] = {}
    for name, value in msg.items():
        if str(name).lower() == "set-cookie":
            continue
        out[str(name)] = str(value)
    if hasattr(msg, "get_all"):
        cookies = msg.get_all("Set-Cookie") or []
        if cookies:
            out["Set-Cookie"] = [str(c) for c in cookies if c is not None]
    return out


def _looks_like_auth_redirect_or_session_error(
    requested_url: str,
    final_url: str,
    status_code: int,
    *,
    authenticated: bool,
) -> bool:
    req_path = (urllib.parse.urlparse(requested_url or "").path or "/").rstrip("/").lower()
    fin_path = (urllib.parse.urlparse(final_url or "").path or "/").rstrip("/").lower()
    redirected = bool(fin_path and fin_path != req_path)
    fin_segments = {seg for seg in fin_path.split("/") if seg}
    req_segments = {seg for seg in req_path.split("/") if seg}
    landed_on_auth = bool(
        (fin_segments & _AUTH_REDIRECT_SEGMENTS)
        and not (req_segments & _AUTH_REDIRECT_SEGMENTS)
    )
    if redirected and landed_on_auth:
        return True
    if redirected and status_code in (401, 403, 404):
        return True
    if authenticated and status_code in (401, 403):
        return True
    return False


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


def is_non_production_target(url: str | None, target_environment: str = "auto") -> bool:
    """Return True when the scanned target is a non-production environment.

    Respects explicit operator selection (``production`` / ``non_production``);
    in ``auto`` mode inspects the target hostname for QA/UAT/staging/dev tokens.
    """
    env = (target_environment or "auto").strip().lower()
    if env == "production":
        return False
    if env == "non_production":
        return True
    if not url:
        return False
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "127.0.0.1") or host.endswith((".local", ".internal", ".test")):
        return True
    return bool(_NONPROD_TARGET_HOST.search(host))


def _is_https_url(url: str | None) -> bool:
    if not url:
        return False
    return (urllib.parse.urlparse(url).scheme or "").lower() == "https"


def _single_cookie_gaps(set_cookie: str) -> list[str]:
    parts = [part.strip() for part in (set_cookie or "").split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return []
    cookie_name, _, _cookie_val = parts[0].partition("=")
    # Ignore malformed blank-name cookies (e.g., "=secure; Max-Age=0" / "=httpOnly; Max-Age=0")
    if not cookie_name.strip():
        return []
    # Ignore deletion/expiration cookies (Max-Age=0 or Expires in 1970)
    for attr in parts[1:]:
        k, _, v = attr.partition("=")
        kl = k.strip().lower()
        vl = v.strip()
        if kl == "max-age" and vl in ("0", "-1"):
            return []
        if kl == "expires" and _EXPIRED_YEAR_RE.search(vl):
            return []
    flags = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
    missing = []
    if "secure" not in flags:
        missing.append("Secure")
    if "httponly" not in flags:
        missing.append("HttpOnly")
    if "samesite" not in flags:
        missing.append("SameSite")
    return missing


def _cookie_gaps(set_cookie: Any) -> list[str]:
    """Return missing cookie flags across all valid non-deletion Set-Cookie headers."""
    if isinstance(set_cookie, (list, tuple)):
        entries = [str(item) for item in set_cookie if item]
    elif isinstance(set_cookie, str) and set_cookie.strip():
        entries = [line for line in set_cookie.splitlines() if line.strip()]
    else:
        return []
    missing_all: list[str] = []
    for entry in entries:
        for flag in _single_cookie_gaps(entry):
            if flag not in missing_all:
                missing_all.append(flag)
    return missing_all


def _posture(
    title: str,
    description: str,
    impact: Impact,
    category: DASTVulnerabilityGroup,
    owasp: list[OWASPTop10],
    suggested_fix: str,
    *,
    cwe: list[str],
    finding_code: str,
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
        cwe=cwe,
        finding_codes=[finding_code],
        verification_status="observed",
    )


def deterministic_header_findings(
    headers: dict,
    *,
    url: str | None = None,
    target_environment: str = "auto",
) -> list[DASTVulnerability]:
    """100% deterministic HTTP security header evaluation (no LLM pass).

    Follows OWASP ZAP / Burp Suite / Invicti / Palo Alto Cortex DAST rules:
    - Evaluates exact observed response headers only.
    - Suppresses X-Frame-Options missing when CSP frame-ancestors is present.
    - Suppresses "Production CSP trusts non-production hosts" on non-production targets.
    - Checks HSTS only on HTTPS targets (or when HSTS max-age=0 explicitly disables it).
    - Attaches CWEs and stable finding codes so CVSS v3.1 scoring is deterministic.
    """
    normalized = _normalized_headers(headers)
    found: list[DASTVulnerability] = []

    policy = normalized.get("content-security-policy") or ""
    directives = _csp_directives(policy)

    if not policy.strip():
        found.append(
            _posture(
                "Content-Security-Policy header is missing",
                "The HTTP response does not include a Content-Security-Policy (CSP) header to restrict script and resource origins.",
                Impact.MEDIUM,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Add a Content-Security-Policy header restricting default-src and script-src to trusted origins using nonces or hashes instead of 'unsafe-inline' or 'unsafe-eval'.",
                cwe=["CWE-693"],
                finding_code="DAST_MISSING_CSP",
            )
        )
    else:
        script_sources = " ".join(
            directives.get(name, "") for name in ("script-src", "script-src-elem", "default-src")
        ).lower()
        unsafe = [token for token in _UNSAFE_SCRIPT if token in script_sources]
        if unsafe:
            found.append(
                _posture(
                    "Content-Security-Policy allows unsafe script execution",
                    "script-src, script-src-elem, or default-src contains " + ", ".join(unsafe) + ".",
                    Impact.MEDIUM,
                    DASTVulnerabilityGroup.XSS_AND_CLIENT_SIDE,
                    [OWASPTop10.INJECTION, OWASPTop10.SECURITY_MISCONFIGURATION],
                    "Remove 'unsafe-inline', 'unsafe-eval', and 'wasm-unsafe-eval' from script-src, script-src-elem, and default-src. "
                    "Serve scripts from files and allow each one with a nonce or a hash. "
                    "Replace eval and new Function with ordinary calls, and apply the same policy on every page.",
                    cwe=["CWE-693"],
                    finding_code="DAST_WEAK_CSP",
                )
            )
        nonprod = _nonprod_hosts(policy)
        if nonprod and not is_non_production_target(url, target_environment):
            shown = ", ".join(nonprod[:8])
            found.append(
                _posture(
                    "Production Content-Security-Policy trusts non-production hosts",
                    "connect-src, frame-src, frame-ancestors, or script-src names staging, UAT, or sandbox hosts: " + shown + ".",
                    Impact.MEDIUM,
                    DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                    [OWASPTop10.SECURITY_MISCONFIGURATION],
                    "Remove staging, UAT, and sandbox hosts from connect-src, frame-src, frame-ancestors, and script-src. "
                    "A production response must name only production origins. "
                    "Keep the non-production hosts in the CSP used by those environments.",
                    cwe=["CWE-693"],
                    finding_code="DAST_CSP_NONPROD_HOSTS",
                )
            )

    hsts = normalized.get("strict-transport-security")
    if hsts is not None:
        m = _HSTS_MAX_AGE_RE.search(hsts)
        if m is None or int(m.group(1)) <= 0:
            found.append(
                _posture(
                    "Strict-Transport-Security header is weak or disabled",
                    f"The Strict-Transport-Security header has an invalid or zero max-age ({hsts[:120]}).",
                    Impact.MEDIUM,
                    DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                    [OWASPTop10.SECURITY_MISCONFIGURATION, OWASPTop10.CRYPTOGRAPHIC_FAILURES],
                    "Set Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
                    cwe=["CWE-319"],
                    finding_code="DAST_MISSING_HSTS",
                )
            )
    elif _is_https_url(url):
        found.append(
            _posture(
                "Strict-Transport-Security header is missing",
                "The HTTPS response does not send a Strict-Transport-Security header to enforce HTTPS connections.",
                Impact.MEDIUM,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION, OWASPTop10.CRYPTOGRAPHIC_FAILURES],
                "Set Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
                cwe=["CWE-319"],
                finding_code="DAST_MISSING_HSTS",
            )
        )

    xfo = (normalized.get("x-frame-options") or "").strip().upper()
    has_frame_ancestors = "frame-ancestors" in directives and bool(directives["frame-ancestors"].strip())
    if not has_frame_ancestors and xfo not in ("DENY", "SAMEORIGIN"):
        found.append(
            _posture(
                "Anti-clickjacking header is missing",
                "The response sets neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors, leaving the page open to clickjacking.",
                Impact.LOW,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY (or SAMEORIGIN) on every HTML response.",
                cwe=["CWE-1021"],
                finding_code="DAST_MISSING_XFO",
            )
        )

    xcto = (normalized.get("x-content-type-options") or "").strip().lower()
    if xcto != "nosniff":
        found.append(
            _posture(
                "X-Content-Type-Options header is missing",
                "The response does not set X-Content-Type-Options: nosniff, allowing MIME-type sniffing by browsers.",
                Impact.LOW,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Send X-Content-Type-Options: nosniff on every response.",
                cwe=["CWE-693"],
                finding_code="DAST_MISSING_XCTO",
            )
        )

    if "referrer-policy" not in normalized:
        found.append(
            _posture(
                "Referrer-Policy header is missing",
                "The response does not set Referrer-Policy, so the browser may send the full URL to other sites.",
                Impact.LOW,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Send Referrer-Policy: strict-origin-when-cross-origin on every response. "
                "Set it on the reverse proxy or the application filter so a single action cannot omit it. "
                "Use no-referrer where the full path must never leave the site.",
                cwe=["CWE-200"],
                finding_code="DAST_MISSING_REFERRER_POLICY",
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
                cwe=["CWE-1021"],
                finding_code="DAST_MISSING_COOP",
            )
        )

    gaps = _cookie_gaps(normalized.get("set-cookie", ""))
    if gaps:
        cwe_list: list[str] = []
        if "Secure" in gaps:
            cwe_list.append("CWE-614")
        if "HttpOnly" in gaps:
            cwe_list.append("CWE-1004")
        if "SameSite" in gaps:
            cwe_list.append("CWE-1275")
        found.append(
            _posture(
                "Session cookie is missing " + ", ".join(gaps),
                "A Set-Cookie response is missing " + ", ".join(gaps) + ".",
                Impact.MEDIUM if "Secure" in gaps or "HttpOnly" in gaps else Impact.LOW,
                DASTVulnerabilityGroup.SESSION_AND_STATE,
                [OWASPTop10.IDENTIFICATION_AND_AUTHENTICATION_FAILURES],
                "Set the " + ", ".join(gaps) + " attribute on every session cookie. "
                "Secure keeps the cookie off plaintext HTTP, HttpOnly keeps it out of script, and SameSite limits which sites can send it.",
                cwe=cwe_list or ["CWE-614"],
                finding_code="DAST_INSECURE_COOKIE",
            )
        )

    acao = (normalized.get("access-control-allow-origin") or "").strip()
    if acao and acao != "*" and (";" in acao or "," in acao or "*" in acao):
        found.append(
            _posture(
                "Invalid Access-Control-Allow-Origin wildcard or multi-origin list",
                f"Access-Control-Allow-Origin contains a non-standard wildcard or multi-origin list ({acao[:180]}), "
                "which browsers ignore under the Fetch specification.",
                Impact.LOW,
                DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
                [OWASPTop10.SECURITY_MISCONFIGURATION],
                "Validate the request Origin header against an explicit server-side allowlist and echo a single exact "
                "origin (scheme://host[:port]) in Access-Control-Allow-Origin along with Vary: Origin.",
                cwe=["CWE-942"],
                finding_code="DAST_INVALID_CORS_HEADER",
            )
        )
    return found


_STATIC_ASSET_TAG_RE = re.compile(
    r"""<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)\s*=\s*['"]([^'"\s>]+(?:\.js|\.css)(?:\?[^'"\s>]*)?)['"]""",
    re.IGNORECASE,
)


def extract_same_origin_static_assets(html: str, page_url: str, *, limit: int = 5) -> list[str]:
    """Extract up to ``limit`` distinct same-origin .js/.css URLs referenced by an HTML page."""
    if not html or not page_url:
        return []
    base = urllib.parse.urlparse(page_url)
    base_key = ((base.scheme or "").lower(), (base.hostname or "").lower(), base.port)
    assets: list[str] = []
    seen: set[str] = set()
    for match in _STATIC_ASSET_TAG_RE.finditer(html):
        raw = match.group(1).strip()
        if not raw or raw.startswith("data:"):
            continue
        full = urllib.parse.urljoin(page_url, raw)
        parsed = urllib.parse.urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if ((parsed.scheme or "").lower(), (parsed.hostname or "").lower(), parsed.port) != base_key:
            continue
        clean = parsed._replace(fragment="").geturl()
        if clean not in seen:
            seen.add(clean)
            assets.append(clean)
            if len(assets) >= limit:
                break
    return assets


def check_static_asset_headers(
    asset_urls: list[str],
    *,
    egress: ScanEgress | None,
    timeout: int = 10,
) -> list[DASTVulnerability]:
    """Check sampled same-origin static .js/.css assets and emit at most ONE consolidated Low finding."""
    if not asset_urls or egress is None:
        return []
    missing_xcto: list[str] = []
    missing_hsts: list[str] = []
    for asset_url in asset_urls[:5]:
        req = Request(asset_url, headers=_REQUEST_HEADERS, method="GET")
        try:
            with egress.urlopen(req, timeout=timeout) as resp:
                hdrs = _normalized_headers(_extract_response_headers(resp.headers))
        except Exception:
            continue
        if (hdrs.get("x-content-type-options") or "").strip().lower() != "nosniff":
            missing_xcto.append(asset_url)
        if _is_https_url(asset_url) and "strict-transport-security" not in hdrs:
            missing_hsts.append(asset_url)

    affected = list(dict.fromkeys([*missing_xcto, *missing_hsts]))
    if not affected:
        return []
    gaps: list[str] = []
    if missing_xcto:
        gaps.append("X-Content-Type-Options: nosniff")
    if missing_hsts:
        gaps.append("Strict-Transport-Security")
    v = _posture(
        "Security headers missing on static script/stylesheet assets",
        f"Sampled static assets omit {', '.join(gaps)} (observed on {len(affected)} asset(s): "
        + ", ".join(affected[:5])
        + "). While HTML documents may set these headers at the application layer, static assets and error pages "
        "should also inherit them from the web server or reverse proxy.",
        Impact.LOW,
        DASTVulnerabilityGroup.SECURITY_HEADERS_AND_HARDENING,
        [OWASPTop10.SECURITY_MISCONFIGURATION],
        "Configure X-Content-Type-Options: nosniff and Strict-Transport-Security at the reverse proxy or CDN "
        "so static .js/.css files and error responses receive the same baseline hardening headers as HTML pages.",
        cwe=["CWE-693"],
        finding_code="DAST_STATIC_ASSET_MISSING_HEADERS",
    )
    v.affected_urls = affected
    v.affected_url_count = len(affected)
    return [v]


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
    authenticated = bool(extra_headers)
    try:
        opened = egress.urlopen(request, timeout=timeout)
    except HTTPError as exc:
        final_url = getattr(exc, "url", None) or (exc.geturl() if hasattr(exc, "geturl") else url)
        if _looks_like_auth_redirect_or_session_error(
            url, str(final_url or ""), int(getattr(exc, "code", 0) or 0), authenticated=authenticated
        ):
            raise HeaderSessionLostError(
                f"Header check for {url} redirected to {final_url} (HTTP {exc.code}); session lost"
            ) from None
        # A direct 4xx/5xx response without an auth redirect still carries headers to inspect.
        if exc.headers:
            return _extract_response_headers(exc.headers)
        raise
    with opened as response:
        final_url = response.geturl() if hasattr(response, "geturl") else url
        status_code = int(getattr(response, "status", 200) or 200)
        if _looks_like_auth_redirect_or_session_error(
            url, str(final_url or ""), status_code, authenticated=authenticated
        ):
            raise HeaderSessionLostError(
                f"Header check for {url} redirected to {final_url} (HTTP {status_code}); session lost"
            )
        return _extract_response_headers(response.headers)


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
    def __init__(
        self,
        url: str,
        vulnerability_model: type[BaseModel],
        timeout: int = 15,
        egress: ScanEgress | None = None,
        extra_headers: dict[str, str] | None = None,
        known_headers: dict[str, str] | None = None,
        target_environment: str = "auto",
    ):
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
        self.target_environment = target_environment

    def run(self) -> FinalVulnResponse:
        headers = (
            self.known_headers
            if self.known_headers is not None
            else fetch_http_headers(
                self.url, timeout=self.timeout, egress=self.egress, extra_headers=self.extra_headers
            )
        )
        vulns = deterministic_header_findings(
            headers,
            url=self.url,
            target_environment=self.target_environment,
        )
        return FinalVulnResponse(vulnerabilities=vulns)
