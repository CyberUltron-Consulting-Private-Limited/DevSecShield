from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import threading
import urllib.parse
import urllib.request
import yaml
from rich.console import Console
from helpers.checks.security_headers import (
    HeaderSessionLostError,
    SecurityHeadersCheck,
    check_static_asset_headers,
    deterministic_header_findings,
    extract_same_origin_static_assets,
)
from helpers.crawler.crawler import Crawler, does_url_match_pattern
from helpers.agent.BaseTest import BaseTest
from helpers.schema import FinalVulnResponse, DASTVulnerability
from helpers.agent.xss_agent import XSSAgent
from helpers.agent.sqli_agent import SQLiAgent
from helpers.checks.page_analysis import PageAnalysisCheck, analyze_page_html
from helpers.progress_writer import StateUpdateWriter
from helpers.agent.context import StartDASTScanData, AuthRequirements, validate_auth_for_worker
import time
from helpers.agent.base_vuln import parse_vuln_list
from helpers.agent.scan_config import ScanRuntime
from helpers.agent.session_auth import (
    CapturedSession,
    DastAuthError,
    build_session_nuclei_template,
    discover_authenticated_urls,
    establish_session,
)
from helpers.agent.utils import fetch_authenticated_page, get_auth_login_template
from helpers.checks.nuclei.run_nuclei import reap_orphan_browsers, set_nuclei_concurrency
from helpers.net.address_rule import DastSsrfError
from helpers.net.egress import (
    AUTH_LOGIN_CDN_HOSTS,
    AUTH_TRACKING_CDN_HOSTS,
    EgressProxy,
    ScanEgress,
)
console = Console(markup=False)


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if parsed.port is not None:
        port = parsed.port
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = 0
    return (scheme, host, port)


def _session_uses_nuclei_setheader(session: CapturedSession) -> bool:
    """Return True when Nuclei headless templates for ``session`` emit global ``setheader`` actions.

    Nuclei's ``setheader`` applies to every outbound request (non-origin-scoped), and
    ``EgressProxy`` is a TCP-level SOCKS5 proxy that cannot strip headers inside TLS.
    Fails closed (returns True) whenever ``cookie_header`` or ``extra_headers`` are
    present and template inspection cannot confirm that no ``setheader`` step is emitted.
    """
    if not (session.cookie_header or session.extra_headers):
        return False
    try:
        tpl = build_session_nuclei_template(session, session.origin, extract_html=False, placeholder=True)
        parsed = yaml.safe_load(tpl)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("headless"), list):
            return True
        for block in parsed["headless"]:
            if not isinstance(block, dict) or not isinstance(block.get("steps"), list):
                return True
            for step in block["steps"]:
                if isinstance(step, dict) and str(step.get("action") or "").strip().lower() == "setheader":
                    return True
        return False
    except Exception:
        return True

# Checks whose failure is recorded per URL. A check that could not run is not "no findings": when one of them failed
# on every scanned URL the scan cannot be reported as a clean "Completed" (found on the local stack, round 5: with
# Amazon Bedrock unavailable every XSS, SQLi and page-analysis check raised, each was logged and turned into an empty
# list, and Juice Shop came back "Completed, 0 findings, coverage 100%").
CHECK_LABELS = {
    "headers": "security headers",
    "page": "page analysis",
    "xss": "XSS",
    "sqli": "SQL injection",
}


class DastChecksDidNotRun(Exception):
    """One or more checks failed on every URL of the scan; the message names them and the first error of each."""



_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Merge identical site-wide findings across crawled URLs into one row with ``affected_urls``.

    Preserves finding order of first appearance, keeps ``url`` set to the first affected URL
    for backward compatibility, records ``affected_urls`` and ``affected_url_count``, and
    unions OWASP / compliance mappings.
    """
    merged: list[dict] = []
    index_by_key: dict[tuple, int] = {}
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        row = dict(raw)
        codes = tuple(sorted(str(c).strip().upper() for c in (row.get("finding_codes") or []) if str(c).strip()))
        cwes = tuple(sorted(str(c).strip().upper() for c in (row.get("cwe") or []) if str(c).strip()))
        title = str(row.get("title") or "").strip().lower()
        category = str(row.get("category") or "").strip().lower()
        key = (codes if codes else (title,), category, cwes)

        row_urls: list[str] = []
        for u in row.get("affected_urls") or []:
            s = str(u or "").strip()
            if s and s not in row_urls:
                row_urls.append(s)
        primary = str(row.get("url") or "").strip()
        if primary and primary not in row_urls:
            row_urls.insert(0, primary)

        if key not in index_by_key:
            row["affected_urls"] = row_urls
            row["affected_url_count"] = max(1, len(row_urls))
            if row_urls and not primary:
                row["url"] = row_urls[0]
            index_by_key[key] = len(merged)
            merged.append(row)
            continue

        existing = merged[index_by_key[key]]
        ex_urls = list(existing.get("affected_urls") or [])
        for u in row_urls:
            if u not in ex_urls:
                ex_urls.append(u)
        existing["affected_urls"] = ex_urls
        existing["affected_url_count"] = max(1, len(ex_urls))

        # Union OWASP and compliance mappings when dicts
        for field_name in ("owasp_top_10", "compliance_controls"):
            if isinstance(existing.get(field_name), dict) and isinstance(row.get(field_name), dict):
                existing[field_name] = {**existing[field_name], **row[field_name]}

        # Keep higher confidence
        cur_rank = _CONFIDENCE_RANK.get(str(existing.get("confidence") or "").strip().lower(), 0)
        new_rank = _CONFIDENCE_RANK.get(str(row.get("confidence") or "").strip().lower(), 0)
        if new_rank > cur_rank:
            existing["confidence"] = row.get("confidence")

        # Keep richer description / remediation if current is shorter
        if len(str(row.get("description") or "")) > len(str(existing.get("description") or "")):
            existing["description"] = row["description"]
        if len(str(row.get("suggested_fix") or "")) > len(str(existing.get("suggested_fix") or "")):
            existing["suggested_fix"] = row["suggested_fix"]

    return merged


class DASTAgent():


    def __init__(
        self,
        dast_context: StartDASTScanData,
        state_update_writer: StateUpdateWriter | None = None,
        task_id: str | None = None,
        is_cancelled = None,
        ):



        self.url = dast_context.target_url
        self.max_urls = dast_context.max_urls
        self.target_environment = getattr(dast_context, "target_environment", "auto") or "auto"
        self.additional_urls_to_scan = dast_context.additional_urls_to_scan
        self.include_url_patterns = dast_context.include_url_patterns
        self.exclude_url_patterns = dast_context.exclude_url_patterns
        self.auth_requirements : AuthRequirements = dast_context.auth
        self.scan_id: int | None = getattr(dast_context, "scan_id", None)
        self.team_id: int | None = getattr(dast_context, "team_id", None)
        self.task_id: str | None = task_id
        self.is_cancelled = is_cancelled
        self.runtime = ScanRuntime.from_speed(dast_context.scan_speed)
        self.interval_between_requests = self.runtime.interval_between_requests
        set_nuclei_concurrency(self.runtime.nuclei_concurrency)
    
        self.vulnerabilities : list[dict] = []
        self.metadata = {}
        self.urls = []
        self.state_update_writer = state_update_writer
        # check -> {url: first error message}; written from the URL worker threads
        self.check_errors: dict[str, dict[str, str]] = {name: {} for name in CHECK_LABELS}
        # url -> fetch failure reason (exception or empty HTML); written from URL worker threads
        self.failed_page_fetches: dict[str, str] = {}
        # Coverage telemetry (AWS Security Hub NOT_AVAILABLE pattern): never turn missing telemetry into findings
        self.headers_not_captured: list[str] = []
        self.active_probes_session_blocked: list[str] = []
        self._sampled_static_assets: list[str] = []
        # The scan's network scope, checked again here with the backend's rule and pinned (helpers/net/egress.py):
        # set by run()/estimate_credits(); no scan connection is made without it.
        self.egress: ScanEgress | None = None
        self.egress_proxy: str | None = None
        self.captured_session: CapturedSession | None = None
        self._errors_lock = threading.Lock()
        self._reauth_lock = threading.Lock()
        self._reauth_attempts = 0

        validate_auth_for_worker(self.auth_requirements)

        # checks 
        self.checks : list[BaseTest] = []


    def _attach_url(self, parsed_vulnerabilities: list[dict], url: str) -> list[dict]:
        for parsed_vulnerability in parsed_vulnerabilities:
            parsed_vulnerability["url"] = url
        return parsed_vulnerabilities

    def _run_headers(self, url: str) -> list[dict]:
        try:
            known_headers = None
            if self.captured_session is not None and self.captured_session.rendered_html_for(url):
                known_headers = self.captured_session.rendered_headers_for(url)
                if known_headers is None:
                    # Never turn uncaptured response headers into {} (which falsely flags every
                    # security header as missing). Record NOT_AVAILABLE in scan metadata instead.
                    with self._errors_lock:
                        if url not in self.headers_not_captured:
                            self.headers_not_captured.append(url)
                    console.print(
                        f"Skipping header check for {url}: response headers were not captured (NOT_AVAILABLE)",
                        style="dim yellow",
                    )
                    return []
            security_headers_check = SecurityHeadersCheck(
                url=url,
                vulnerability_model=FinalVulnResponse,
                timeout=self.runtime.http_timeout_seconds,
                egress=self.egress,
                extra_headers=self.captured_session.http_headers() if self.captured_session else None,
                known_headers=known_headers,
                target_environment=self.target_environment,
            )
            security_headers_output : type[FinalVulnResponse] = security_headers_check.run()
            parsed = parse_vuln_list(security_headers_output.vulnerabilities)
            console.print(f"Security headers check completed for {url}",style="bold green")
            console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
            return self._attach_url(parsed, url)
        except HeaderSessionLostError as exc:
            with self._errors_lock:
                if url not in self.headers_not_captured:
                    self.headers_not_captured.append(url)
                if url not in self.active_probes_session_blocked:
                    self.active_probes_session_blocked.append(url)
            console.print(
                f"Skipping header check for {url}: {self._scrubbed_error_text(exc)}",
                style="dim yellow",
            )
            return []
        except Exception as e:
            console.print(
                f"Error in security headers check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("headers", url, e)
            return []

    def _fetch_page(self, url: str):
        try:
            page_content, documents = fetch_authenticated_page(
                url,
                self.auth_requirements,
                timeout_seconds=self.runtime.nuclei_timeout_seconds,
                egress_proxy=self.egress_proxy,
                session=self.captured_session,
            )
        except Exception as e:
            err_msg = self._scrubbed_error_text(e)
            console.print(
                f"Error fetching page content for {url}: {err_msg}",
                style="dim red",
            )
            self._record_page_fetch_error(url, err_msg or type(e).__name__)
            return "", []
        if not page_content or not str(page_content).strip():
            console.print(
                f"Empty HTML returned when fetching page content for {url}",
                style="dim red",
            )
            self._record_page_fetch_error(url, "empty HTML returned by headless page fetch")
            return "", documents or []
        return page_content, documents

    def _run_page_analysis(self, url: str, documents) -> list[dict]:
        try:
            page_analysis_check = PageAnalysisCheck(url=url,auth=self.auth_requirements)
            vulnerabilities : list[DASTVulnerability] = page_analysis_check.run(
                documents=documents,
                timeout_seconds=self.runtime.nuclei_timeout_seconds,
                egress_proxy=self.egress_proxy,
            )
            parsed = parse_vuln_list(vulnerabilities or [])
            console.print(f"Page analysis check completed for {url}",style="bold green")
            console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
            return self._attach_url(parsed, url)
        except Exception as e:
            console.print(
                f"Error in page analysis check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("page", url, e)
            return []

    def _try_reauth_once(self) -> bool:
        """Bounded single Playwright re-authentication for password portals when an active probe drops the session."""
        auth_type = getattr(self.auth_requirements, "auth_type", None) or "password"
        if auth_type != "password" or not self.egress_proxy:
            return False
        with self._reauth_lock:
            if self._reauth_attempts >= 1:
                return False
            self._reauth_attempts += 1
            try:
                fresh = establish_session(
                    self.url,
                    self.auth_requirements,
                    egress=self.egress,
                    egress_proxy=self.egress_proxy,
                    timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 60),
                    state_update_writer=None,
                    scan_id=self.scan_id,
                    team_id=self.team_id,
                    task_id=self.task_id,
                    is_cancelled=self.is_cancelled,
                )
                if self.captured_session is not None and self.captured_session.rendered_html:
                    fresh.rendered_html.update(self.captured_session.rendered_html)
                    fresh.rendered_headers.update(self.captured_session.rendered_headers)
                self.captured_session = fresh
                return True
            except Exception as exc:
                console.print(
                    f"Bounded re-auth for active probes failed: {self._scrubbed_error_text(exc)}",
                    style="dim yellow",
                )
                return False

    def _record_probe_session_blocked(self, url: str) -> None:
        with self._errors_lock:
            if url not in self.active_probes_session_blocked:
                self.active_probes_session_blocked.append(url)

    def _run_xss(self, url: str, page_content: str, auth_login_template: str) -> list[dict]:
        try:
            if not page_content or not str(page_content).strip():
                raise RuntimeError("page content unavailable (empty HTML)")
            tpl = auth_login_template
            for attempt in range(2):
                xss_agent = XSSAgent(
                    target_url=url,
                    page_content=page_content,
                    auth_login_template=tpl,
                    exploit_retries=self.runtime.exploit_retries,
                    validation_retries=self.runtime.validation_retries,
                    nuclei_timeout_seconds=self.runtime.nuclei_timeout_seconds,
                    egress_proxy=self.egress_proxy,
                    captured_session=self.captured_session,
                )
                vulnerabilities : list[DASTVulnerability] = xss_agent.run_xss_agent_graph()
                if getattr(xss_agent, "last_session_lost", False):
                    if attempt == 0 and self._try_reauth_once():
                        tpl = get_auth_login_template(url, self.auth_requirements, session=self.captured_session)
                        continue
                    self._record_probe_session_blocked(url)
                    return []
                parsed = parse_vuln_list(vulnerabilities)
                for row in parsed:
                    if not row.get("cwe"):
                        row["cwe"] = ["CWE-79"]
                    if not row.get("finding_codes"):
                        row["finding_codes"] = ["DAST_CONFIRMED_XSS"]
                    row["verification_status"] = "confirmed"
                console.print(f"XSS check completed for {url}",style="bold green")
                console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
                return self._attach_url(parsed, url)
            return []
        except Exception as e:
            console.print(
                f"Error in XSS check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("xss", url, e)
            return []

    def _run_sqli(self, url: str, page_content: str, auth_login_template: str) -> list[dict]:
        try:
            if not page_content or not str(page_content).strip():
                raise RuntimeError("page content unavailable (empty HTML)")
            tpl = auth_login_template
            for attempt in range(2):
                sqli_agent = SQLiAgent(
                    target_url=url,
                    page_content=page_content,
                    auth_login_template=tpl,
                    exploit_retries=self.runtime.exploit_retries,
                    validation_retries=self.runtime.validation_retries,
                    nuclei_timeout_seconds=self.runtime.nuclei_timeout_seconds,
                    egress_proxy=self.egress_proxy,
                    captured_session=self.captured_session,
                )
                vulnerabilities : list[DASTVulnerability] = sqli_agent.run_sqli_agent_graph()
                if getattr(sqli_agent, "last_session_lost", False):
                    if attempt == 0 and self._try_reauth_once():
                        tpl = get_auth_login_template(url, self.auth_requirements, session=self.captured_session)
                        continue
                    self._record_probe_session_blocked(url)
                    return []
                parsed = parse_vuln_list(vulnerabilities)
                for row in parsed:
                    if not row.get("cwe"):
                        row["cwe"] = ["CWE-89"]
                    if not row.get("finding_codes"):
                        row["finding_codes"] = ["DAST_CONFIRMED_SQLI"]
                    row["verification_status"] = "confirmed"
                console.print(f"SQLi check completed for {url}",style="bold green")
                console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
                return self._attach_url(parsed, url)
            return []
        except Exception as e:
            console.print(
                f"Error in SQLi check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("sqli", url, e)
            return []

    def _scrubbed_error_text(self, error: BaseException, *, limit: int = 300) -> str:
        """Scrub session secrets first, then truncate (slice-before-scrub truncates JWTs mid-token)."""
        msg = str(error).replace("\n", " ")
        if self.captured_session is not None:
            msg = self.captured_session.scrub_text(msg)
        return msg[:limit]

    def _record_check_error(self, check: str, url: str, error: Exception) -> None:
        msg = self._scrubbed_error_text(error)
        with self._errors_lock:
            self.check_errors[check].setdefault(url, msg)

    def _record_page_fetch_error(self, url: str, reason: str) -> None:
        msg = str(reason or "page fetch failed").replace("\n", " ")
        if self.captured_session is not None:
            msg = self.captured_session.scrub_text(msg)
        with self._errors_lock:
            self.failed_page_fetches.setdefault(url, msg[:300])

    def _page_fetch_error(self, url: str) -> str | None:
        with self._errors_lock:
            return self.failed_page_fetches.get(url)

    def _checks_that_never_ran(self) -> list[str]:
        """Checks that failed on every scanned URL."""
        if not self.urls:
            return []
        return [name for name, by_url in self.check_errors.items() if len(by_url) >= len(self.urls)]

    def _judge_checks(self) -> None:
        """Record partial check failures in the metadata; refuse to report a scan whose checks did not run."""
        partial = {name: len(by_url) for name, by_url in self.check_errors.items() if by_url}
        if partial:
            self.metadata["check_errors"] = {"urls_scanned": len(self.urls), "failed_urls_per_check": partial}
        if self.failed_page_fetches:
            self.metadata["page_fetch_errors"] = {
                "urls_scanned": len(self.urls),
                "failed_urls": len(self.failed_page_fetches),
            }
        never = self._checks_that_never_ran()
        if never:
            reasons = "; ".join(
                f"{CHECK_LABELS[name]}: {next(iter(self.check_errors[name].values()))}" for name in never
            )
            raise DastChecksDidNotRun(
                f"The scan could not run its {', '.join(CHECK_LABELS[n] for n in never)} check(s) on any of the "
                f"{len(self.urls)} URLs, so its results would be incomplete ({reasons[:600]})"
            )
        if self.urls and len(self.failed_page_fetches) >= len(self.urls):
            first_reason = next(iter(self.failed_page_fetches.values()))
            raise DastChecksDidNotRun(
                f"The scan could not fetch page HTML on any of the {len(self.urls)} URLs, "
                f"so its results would be incomplete ({first_reason[:600]})"
            )

    def _report_progress(self, completed: int, total: int):
        if not self.state_update_writer or total <= 0:
            return
        pct = 30 + int(69 * completed / total)
        self.state_update_writer.write_progress_percentage(min(pct, 99))
        self.state_update_writer.write_progress_out_of_total(completed, total)

    def _scan_url(self, url: str) -> list[dict]:
        started = time.time()
        found: list[dict] = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            headers_future = pool.submit(self._run_headers, url)
            page_future = pool.submit(self._fetch_page, url)
            found.extend(headers_future.result())
            page_content, documents = page_future.result()

        if not page_content or not str(page_content).strip():
            reason = self._page_fetch_error(url) or "empty HTML returned by headless page fetch"
            self._record_page_fetch_error(url, reason)
            err = RuntimeError(reason)
            self._record_check_error("page", url, err)
            self._record_check_error("xss", url, err)
            self._record_check_error("sqli", url, err)
            console.print(
                f"Skipping page analysis, XSS, and SQLi checks for {url}: {reason}",
                style="dim red",
            )
        else:
            for asset in extract_same_origin_static_assets(page_content, url, limit=5):
                with self._errors_lock:
                    if asset not in self._sampled_static_assets and len(self._sampled_static_assets) < 5:
                        self._sampled_static_assets.append(asset)
            auth_login_template = ""
            try:
                auth_login_template = get_auth_login_template(url, self.auth_requirements, session=self.captured_session)
            except Exception as e:
                console.print(f"Error building auth template for {url}: {e}", style="dim red")

            with ThreadPoolExecutor(max_workers=3) as pool:
                page_future = pool.submit(self._run_page_analysis, url, documents)
                xss_future = pool.submit(self._run_xss, url, page_content, auth_login_template)
                sqli_future = pool.submit(self._run_sqli, url, page_content, auth_login_template)
                found.extend(page_future.result())
                found.extend(xss_future.result())
                found.extend(sqli_future.result())

        if self.runtime.interval_between_requests:
            time.sleep(self.runtime.interval_between_requests)
        elapsed = time.time() - started
        console.print(
            f"URL completed in {elapsed:.1f}s findings={len(found)} url={url}",
            style="bold yellow1",
        )
        return found


    def run(self):
        """
        1. run crawl with filters and additonal urls to scan 
        2. for each url, run the following steps :
            ( each check generates vulns that gets appended to the vulns list )
            a. run security header check ( tested and working  ✅) 
            b. run xss check
            c. run sql injection check
            d. run page analysis check 
        3. return the vulns list with metadata 
        """
        try :
            # STEP [ 0 ] : the scan's checked, pinned network scope (raises before any connection when a host fails)
            with self._egress_scope():
                return self._run()
        except Exception as e:
            safe_e = self.captured_session.scrub_auth_error(str(e)) if self.captured_session else str(e)
            console.print(f"Error in running DAST agent: {type(e).__name__}: {safe_e[:240]}", style="dim red")
            raise e
        finally:
            reap_orphan_browsers()

    def scan_urls(self) -> list[str]:
        """Every URL the scan opens itself; their hosts are the scan's network scope."""
        return [
            u
            for u in [
                self.url,
                getattr(self.auth_requirements, "login_url", None),
                getattr(self.auth_requirements, "session_check_url", None),
                *(self.additional_urls_to_scan or []),
            ]
            if u and str(u).strip()
        ]

    @contextmanager
    def _egress_scope(self):
        """The scan's network scope: in-scope hosts checked with the backend's rule and pinned, and the SOCKS5 guard
        nuclei and Chromium connect through. Raises (DastSsrfError) before any connection when a host fails."""
        self.egress = ScanEgress(self.scan_urls())
        proxy = EgressProxy(self.egress)
        self.egress_proxy = proxy.url
        try:
            yield self.egress
        finally:
            proxy.close()
            self.egress_proxy = None

    def _record_egress(self) -> None:
        refused = self.egress.metadata() if self.egress else {}
        if refused:
            self.metadata["egress"] = refused

    def _allowed_scan_origins(self) -> set[tuple[str, str, int]]:
        origins: set[tuple[str, str, int]] = set()
        target_origin = _origin_tuple(self.url)
        if target_origin[1]:
            origins.add(target_origin)
            if target_origin[0] == "http" and target_origin[2] == 80:
                origins.add(("https", target_origin[1], 443))
        if self.captured_session is not None and getattr(self.captured_session, "origin", None):
            sess_origin = _origin_tuple(self.captured_session.origin)
            if sess_origin[1]:
                origins.add(sess_origin)
        return origins

    def _collect_priority_auth_urls(self, seed_urls: list[str] | None) -> list[str]:
        """Collect in-scope authenticated priority URLs (post_login_url + discovered SPA routes)."""
        candidates: list[str] = []
        post_login = (getattr(self.captured_session, "post_login_url", None) or "").strip() if self.captured_session else ""
        if post_login:
            candidates.append(post_login)
        for u in seed_urls or []:
            s = str(u or "").strip()
            if s:
                candidates.append(s)
        if not candidates:
            return []

        allowed = self._allowed_scan_origins()
        kept: list[str] = []
        for cand in dict.fromkeys(candidates):
            parsed = urllib.parse.urlparse(cand)
            if parsed.scheme not in ("http", "https") or _origin_tuple(cand) not in allowed:
                continue
            if self.include_url_patterns:
                if not any(does_url_match_pattern(cand, pat) for pat in self.include_url_patterns):
                    continue
            elif self.exclude_url_patterns:
                if any(does_url_match_pattern(cand, pat) for pat in self.exclude_url_patterns):
                    continue
            kept.append(cand)
        return kept

    def _rendered_scan_urls(self) -> list[str] | None:
        """Pages already saved from the login window. Fetching them again logs the user out."""
        session = self.captured_session
        if session is None or not session.rendered_html:
            return None
        urls = list(session.rendered_html)
        if self.max_urls is not None and int(self.max_urls) > 0:
            urls = urls[: int(self.max_urls)]
        return urls

    def _authenticated_crawl_plan(self) -> tuple[str, list[str] | None]:
        """Crawl the page the login landed on, and do not re-GET the login URL.

        A stateful portal keeps that page in the server session. Requesting the
        login URL again with the session cookie drops the page, and every later
        request for it is HTTP 404, so the header checks never run.
        """
        landed = ""
        if self.captured_session is not None:
            landed = (getattr(self.captured_session, "post_login_url", None) or "").strip()
        if not landed or landed == self.url:
            return self.url, None
        return landed, [self.url]

    def _merge_priority_auth_urls(self, crawled_urls: list[str], priority_urls: list[str]) -> list[str]:
        """Ensure authenticated SPA/hash routes survive native_crawler and stay prioritized within max_urls."""
        deduped_crawled = list(dict.fromkeys(crawled_urls))
        if not priority_urls:
            return deduped_crawled
        additional = [str(u).strip() for u in (self.additional_urls_to_scan or []) if u and str(u).strip()]
        additional_set = set(additional)
        merged = list(dict.fromkeys([*priority_urls, *deduped_crawled]))
        if self.max_urls is not None and int(self.max_urls) > 0:
            non_additional = [u for u in merged if u not in additional_set][: int(self.max_urls)]
            kept_additional = [u for u in merged if u in additional_set]
            merged = list(dict.fromkeys([*non_additional, *kept_additional]))
        return merged

    def _run(self):
        # STEP [ 0.5 ] : ----------------------- Establish & Verify Session (Password / OTP / Session Import) --
        auth_type = getattr(self.auth_requirements, "auth_type", None) or "password"
        if auth_type in ("password", "session", "otp_form"):
            if self.state_update_writer:
                self.state_update_writer.write_progress_percentage(5)
            if self.egress:
                self.egress.set_phase("auth")
            try:
                self.captured_session = establish_session(
                    self.url,
                    self.auth_requirements,
                    egress=self.egress,
                    egress_proxy=self.egress_proxy,
                    timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 60),
                    state_update_writer=self.state_update_writer,
                    scan_id=self.scan_id,
                    team_id=self.team_id,
                    task_id=self.task_id,
                    is_cancelled=self.is_cancelled,
                )
            except DastAuthError as auth_err:
                refused = [r["destination"] for r in (self.egress.refusals[:5] if self.egress else [])]
                if refused and "blocked egress hosts" not in str(auth_err):
                    raise DastAuthError(
                        f"{auth_err} (blocked egress hosts: {', '.join(refused)})"
                    ) from None
                raise

        # STEP [ 1 ] : ----------------------- Run Crawler ----------------------------------------
        if self.state_update_writer:
            self.state_update_writer.write_progress_percentage(10)

        seed_urls: list[str] = []
        if (
            self.captured_session is not None
            and self.egress_proxy
            and not self.captured_session.rendered_html
        ):
            if self.egress:
                self.egress.set_phase("discover")
            seed_urls = discover_authenticated_urls(
                self.url,
                self.captured_session,
                egress_proxy=self.egress_proxy,
                max_urls=min(self.max_urls, 50),
                timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 30),
            )

        priority_auth_urls = self._collect_priority_auth_urls(seed_urls)

        # SECURITY: Unpin third-party auth CDN hosts BEFORE Nuclei runs.
        # - When Nuclei templates emit non-origin-scoped `setheader` actions (Cookie/Authorization),
        #   unpin ALL AUTH_LOGIN_CDN_HOSTS (including www.gstatic.com) because EgressProxy is a
        #   TCP-level SOCKS5 proxy and cannot strip HTTP headers inside TLS.
        # - When no global `setheader` is emitted (e.g. origin-scoped localStorage/sessionStorage
        #   only), unpin tracking/consent/Firebase hosts while keeping Flutter CanvasKit/font CDNs
        #   pinned so Flutter web apps hydrate cleanly without leaking credentials.
        if self.egress is not None and self.captured_session is not None:
            if _session_uses_nuclei_setheader(self.captured_session):
                self.egress.unpin_hosts(AUTH_LOGIN_CDN_HOSTS)
            else:
                self.egress.unpin_hosts(AUTH_TRACKING_CDN_HOSTS)
        if self.egress:
            self.egress.set_phase("scan")

        rendered_urls = self._rendered_scan_urls()
        if rendered_urls:
            urls = rendered_urls
            metadata = {"urls_included": list(urls), "urls_excluded": []}
        else:
            crawl_url, skip_urls = self._authenticated_crawl_plan()
            crawler = Crawler(
                url=crawl_url,
                max_urls=self.max_urls,
                additional_urls_to_scan=self.additional_urls_to_scan,
                include_url_patterns=self.include_url_patterns,
                exclude_url_patterns=self.exclude_url_patterns,
                egress=self.egress,
                extra_headers=self.captured_session.http_headers() if self.captured_session else None,
                seed_urls=priority_auth_urls or None,
                skip_urls=skip_urls,
            )
            urls = self._merge_priority_auth_urls(crawler.crawl(), priority_auth_urls)
            metadata = crawler.metadata
            if priority_auth_urls and isinstance(metadata, dict):
                metadata["urls_included"] = list(urls)
        if self.captured_session is not None:
            metadata["auth_type"] = self.auth_requirements.auth_type
            metadata["auth_verified"] = bool(self.captured_session.verified)
        console.print(f"Scanning {len(urls)} unique URLs", style="bold yellow1")
        console.print(
            f"Scan runtime speed workers={self.runtime.url_workers} "
            f"checks={self.runtime.check_workers} nuclei_slots={self.runtime.nuclei_concurrency} "
            f"interval={self.runtime.interval_between_requests}s "
            f"nuclei_timeout={self.runtime.nuclei_timeout_seconds}s "
            f"all_stages=headers,nuclei,page,xss,sqli",
            style="bold yellow1",
        )
        if not len(urls)>0 : 
            raise Exception("No Urls to crawl") 

        self.metadata = metadata
        self.urls = urls

        if self.state_update_writer:
            self.state_update_writer.write_progress_percentage(30)

        
        # STEP [ 3 ] : ----------------------- Cycle through each url and run the checks ----------------------------------------

        workers = max(1, min(self.runtime.url_workers, len(self.urls)))
        completed = 0
        if workers == 1:
            for url in self.urls:
                self.vulnerabilities.extend(self._scan_url(url))
                completed += 1
                self._report_progress(completed, len(self.urls))
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(self._scan_url, url): url for url in self.urls}
                for future in as_completed(futures):
                    url = futures[future]
                    try:
                        self.vulnerabilities.extend(future.result())
                    except Exception as e:
                        console.print(f"Error scanning {url}: {e}", style="dim red")
                    completed += 1
                    self._report_progress(completed, len(self.urls))

        
        # STEP [ 3.5 ] : --------------- Passive audit of public login page & sampled static assets --------------------
        if self.captured_session is not None and self.captured_session.login_page_url:
            lp_url = self.captured_session.login_page_url
            if self.captured_session.login_page_headers:
                lp_hdr_vulns = deterministic_header_findings(
                    self.captured_session.login_page_headers,
                    url=lp_url,
                    target_environment=self.target_environment,
                )
                self.vulnerabilities.extend(self._attach_url(parse_vuln_list(lp_hdr_vulns), lp_url))
            if self.captured_session.login_page_html:
                lp_html_vulns = analyze_page_html(self.captured_session.login_page_html, lp_url)
                self.vulnerabilities.extend(self._attach_url(parse_vuln_list(lp_html_vulns), lp_url))
                for asset in extract_same_origin_static_assets(self.captured_session.login_page_html, lp_url, limit=5):
                    if asset not in self._sampled_static_assets and len(self._sampled_static_assets) < 5:
                        self._sampled_static_assets.append(asset)

        if self._sampled_static_assets and self.egress is not None:
            static_vulns = check_static_asset_headers(
                self._sampled_static_assets,
                egress=self.egress,
                timeout=min(int(self.runtime.http_timeout_seconds), 10),
            )
            if static_vulns:
                parsed_static = parse_vuln_list(static_vulns)
                for row in parsed_static:
                    urls_for_row = row.get("affected_urls") or []
                    row["url"] = urls_for_row[0] if urls_for_row else self.url
                self.vulnerabilities.extend(parsed_static)

        # STEP [ 4 ] : ----------------------- Deduplicate & Return the Vulnerabilities ----------------------------------------
        raw_count = len(self.vulnerabilities)
        self.vulnerabilities = deduplicate_findings(self.vulnerabilities)
        if raw_count != len(self.vulnerabilities):
            console.print(
                f"Deduplicated {raw_count} per-URL findings into {len(self.vulnerabilities)} unique finding(s)",
                style="bold yellow1",
            )
        if self.headers_not_captured:
            self.metadata["headers_not_captured"] = list(self.headers_not_captured)
        if self.active_probes_session_blocked:
            self.metadata["active_probes_session_blocked"] = list(self.active_probes_session_blocked)
        self._record_egress()
        self._judge_checks()
        if self.state_update_writer:
            self.state_update_writer.write_progress_percentage(100)

        
        return self.vulnerabilities , self.metadata


    def estimate_credits(self):
        """Estimate credits without burning single-use OTPs or swallowing auth/SSRF errors.

        - ``session``: verifies the reusable session live and discovers authenticated URLs.
        - ``otp_form`` (static / totp / interactive): validates egress SSRF + reachability
          without triggering Send OTP or burning an OTP code during estimation, and prices
          deterministically from ``max_urls`` so login-walled apps are not under-quoted.
        - ``DastAuthError`` and ``DastSsrfError`` are re-raised so the backend returns HTTP 400
          with the scrubbed reason instead of an opaque 500.
        """
        try:
            with self._egress_scope():
                auth_type = getattr(self.auth_requirements, "auth_type", None) or "password"
                if auth_type == "otp_form":
                    # Probe target/login reachability through pinned ScanEgress without burning OTPs.
                    probe_url = (getattr(self.auth_requirements, "login_url", None) or self.url).strip()
                    req = urllib.request.Request(
                        probe_url,
                        headers={"User-Agent": "Mozilla/5.0 (compatible; DevSecShield-DAST/1.0)"},
                        method="GET",
                    )
                    try:
                        with self.egress.urlopen(req, timeout=min(int(self.runtime.http_timeout_seconds), 15)) as resp:
                            resp.read(1024)
                    except urllib.error.HTTPError:
                        # Any HTTP response proves the host is reachable; auth happens on /start.
                        pass
                    except Exception as exc:
                        raise DastAuthError(
                            f"Target login URL could not be reached during estimation: {type(exc).__name__}"
                        ) from None
                    return round(max(1, int(self.max_urls)) * 0.08, 2)

                extra_headers = None
                seed_urls: list[str] = []
                if auth_type in ("session", "password"):
                    self.egress.set_phase("estimate_auth")
                    self.captured_session = establish_session(
                        self.url,
                        self.auth_requirements,
                        egress=self.egress,
                        egress_proxy=self.egress_proxy,
                        timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 60),
                    )
                    if self.captured_session is not None:
                        extra_headers = self.captured_session.http_headers()
                        if self.egress_proxy and not self.captured_session.rendered_html:
                            seed_urls = discover_authenticated_urls(
                                self.url,
                                self.captured_session,
                                egress_proxy=self.egress_proxy,
                                max_urls=min(self.max_urls, 50),
                                timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 30),
                            )
                rendered_urls = self._rendered_scan_urls()
                if rendered_urls:
                    urls = rendered_urls
                else:
                    priority_auth_urls = self._collect_priority_auth_urls(seed_urls)
                    crawl_url, skip_urls = self._authenticated_crawl_plan()
                    crawler = Crawler(
                            url=crawl_url,
                            max_urls=self.max_urls,
                            additional_urls_to_scan=self.additional_urls_to_scan,
                            include_url_patterns=self.include_url_patterns,
                            exclude_url_patterns=self.exclude_url_patterns,
                            egress=self.egress,
                            extra_headers=extra_headers,
                            seed_urls=priority_auth_urls or None,
                            skip_urls=skip_urls,
                    )
                    urls = self._merge_priority_auth_urls(crawler.crawl(), priority_auth_urls)

            if not len(urls)>0 : 
                raise Exception("No Urls to crawl") 

            self.urls = urls

            if not len(self.urls)>0 : 
                return -1 
            
            total_credits = len(self.urls) * 0.08 # 0.08 credits per url
            return total_credits
    
        except (DastAuthError, DastSsrfError):
            raise
        except Exception as e:
            safe_e = self.captured_session.scrub_auth_error(str(e)) if self.captured_session else str(e)
            console.print(f"Error in estimating credits: {type(e).__name__}: {safe_e[:240]}", style="dim red")
            return -1 
        finally:
            reap_orphan_browsers()
