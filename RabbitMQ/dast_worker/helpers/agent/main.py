from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import threading
from rich.console import Console
from helpers.checks.security_headers import SecurityHeadersCheck
from helpers.crawler.crawler import Crawler
from helpers.agent.BaseTest import BaseTest
from helpers.schema import FinalVulnResponse, DASTVulnerability
from helpers.agent.xss_agent import XSSAgent
from helpers.agent.sqli_agent import SQLiAgent
from helpers.checks.page_analysis import PageAnalysisCheck
from helpers.progress_writer import StateUpdateWriter
from helpers.agent.context import StartDASTScanData, AuthRequirements, validate_auth_for_worker
import time
from helpers.agent.base_vuln import parse_vuln_list
from helpers.agent.scan_config import ScanRuntime
from helpers.agent.session_auth import (
    CapturedSession,
    DastAuthError,
    discover_authenticated_urls,
    establish_session,
)
from helpers.agent.utils import fetch_authenticated_page, get_auth_login_template
from helpers.checks.nuclei.run_nuclei import reap_orphan_browsers, set_nuclei_concurrency
from helpers.net.address_rule import DastSsrfError
from helpers.net.egress import AUTH_LOGIN_CDN_HOSTS, EgressProxy, ScanEgress
import urllib.request
console = Console(markup=False)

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
        # The scan's network scope, checked again here with the backend's rule and pinned (helpers/net/egress.py):
        # set by run()/estimate_credits(); no scan connection is made without it.
        self.egress: ScanEgress | None = None
        self.egress_proxy: str | None = None
        self.captured_session: CapturedSession | None = None
        self._errors_lock = threading.Lock()

        validate_auth_for_worker(self.auth_requirements)

        # checks 
        self.checks : list[BaseTest] = []


    def _attach_url(self, parsed_vulnerabilities: list[dict], url: str) -> list[dict]:
        for parsed_vulnerability in parsed_vulnerabilities:
            parsed_vulnerability["url"] = url
        return parsed_vulnerabilities

    def _run_headers(self, url: str) -> list[dict]:
        try:
            security_headers_check = SecurityHeadersCheck(
                url=url,
                vulnerability_model=FinalVulnResponse,
                timeout=self.runtime.http_timeout_seconds,
                egress=self.egress,
                extra_headers=self.captured_session.http_headers() if self.captured_session else None,
            )
            security_headers_output : type[FinalVulnResponse] = security_headers_check.run()
            parsed = parse_vuln_list(security_headers_output.vulnerabilities)
            console.print(f"Security headers check completed for {url}",style="bold green")
            console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
            return self._attach_url(parsed, url)
        except Exception as e:
            console.print(
                f"Error in security headers check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("headers", url, e)
            return []

    def _fetch_page(self, url: str):
        try:
            return fetch_authenticated_page(
                url,
                self.auth_requirements,
                timeout_seconds=self.runtime.nuclei_timeout_seconds,
                egress_proxy=self.egress_proxy,
                session=self.captured_session,
            )
        except Exception as e:
            console.print(
                f"Error fetching page content for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            return "", []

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

    def _run_xss(self, url: str, page_content: str, auth_login_template: str) -> list[dict]:
        try:
            if page_content is None:
                raise Exception("page content unavailable")
            xss_agent = XSSAgent(
                target_url=url,
                page_content=page_content,
                auth_login_template=auth_login_template,
                exploit_retries=self.runtime.exploit_retries,
                validation_retries=self.runtime.validation_retries,
                nuclei_timeout_seconds=self.runtime.nuclei_timeout_seconds,
                egress_proxy=self.egress_proxy,
                captured_session=self.captured_session,
            )
            vulnerabilities : list[DASTVulnerability] = xss_agent.run_xss_agent_graph()
            parsed = parse_vuln_list(vulnerabilities)
            console.print(f"XSS check completed for {url}",style="bold green")
            console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
            return self._attach_url(parsed, url)
        except Exception as e:
            console.print(
                f"Error in XSS check for {url}: {self._scrubbed_error_text(e)}",
                style="dim red",
            )
            self._record_check_error("xss", url, e)
            return []

    def _run_sqli(self, url: str, page_content: str, auth_login_template: str) -> list[dict]:
        try:
            if page_content is None:
                raise Exception("page content unavailable")
            sqli_agent = SQLiAgent(
                target_url=url,
                page_content=page_content,
                auth_login_template=auth_login_template,
                exploit_retries=self.runtime.exploit_retries,
                validation_retries=self.runtime.validation_retries,
                nuclei_timeout_seconds=self.runtime.nuclei_timeout_seconds,
                egress_proxy=self.egress_proxy,
                captured_session=self.captured_session,
            )
            vulnerabilities : list[DASTVulnerability] = sqli_agent.run_sqli_agent_graph()
            parsed = parse_vuln_list(vulnerabilities)
            console.print(f"SQLi check completed for {url}",style="bold green")
            console.print(f"Number of vulnerabilities found: {len(parsed)}",style="bold green")
            return self._attach_url(parsed, url)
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
        never = self._checks_that_never_ran()
        if never:
            reasons = "; ".join(
                f"{CHECK_LABELS[name]}: {next(iter(self.check_errors[name].values()))}" for name in never
            )
            raise DastChecksDidNotRun(
                f"The scan could not run its {', '.join(CHECK_LABELS[n] for n in never)} check(s) on any of the "
                f"{len(self.urls)} URLs, so its results would be incomplete ({reasons[:600]})"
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

        auth_login_template = ""
        try:
            auth_login_template = get_auth_login_template(url, self.auth_requirements, session=self.captured_session)
        except Exception as e:
            console.print(f"Error building auth template for {url}: {e}", style="dim red")

        with ThreadPoolExecutor(max_workers=3) as pool:
            page_future = pool.submit(self._run_page_analysis, url, documents)
            xss_future = pool.submit(self._run_xss, url, page_content or "", auth_login_template)
            sqli_future = pool.submit(self._run_sqli, url, page_content or "", auth_login_template)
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

    def _run(self):
        # STEP [ 0.5 ] : ----------------------- Establish & Verify Session (OTP / Session Import) --
        auth_type = getattr(self.auth_requirements, "auth_type", None) or "password"
        if auth_type in ("session", "otp_form"):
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
        if self.captured_session is not None and self.egress_proxy:
            if self.egress:
                self.egress.set_phase("discover")
            seed_urls = discover_authenticated_urls(
                self.url,
                self.captured_session,
                egress_proxy=self.egress_proxy,
                max_urls=min(self.max_urls, 50),
                timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 30),
            )

        # SECURITY: Unpin third-party auth CDN hosts BEFORE Nuclei runs so Nuclei's non-origin-scoped
        # setheader (Cookie/Authorization) can never leak session credentials to third-party CDNs.
        if (
            self.egress is not None
            and self.captured_session is not None
            and (self.captured_session.cookie_header or self.captured_session.extra_headers)
        ):
            self.egress.unpin_hosts(AUTH_LOGIN_CDN_HOSTS)
        if self.egress:
            self.egress.set_phase("scan")

        crawler = Crawler(
            url=self.url,
            max_urls=self.max_urls,
            additional_urls_to_scan=self.additional_urls_to_scan,
            include_url_patterns=self.include_url_patterns,
            exclude_url_patterns=self.exclude_url_patterns,
            egress=self.egress,
            extra_headers=self.captured_session.http_headers() if self.captured_session else None,
            seed_urls=seed_urls or None,
        )
        urls = list(dict.fromkeys(crawler.crawl()))
        metadata = crawler.metadata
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

        
        # STEP [ 4 ] : ----------------------- Return the Vulnerabilities ----------------------------------------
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
                if auth_type == "session":
                    self.egress.set_phase("estimate_auth")
                    self.captured_session = establish_session(
                        self.url,
                        self.auth_requirements,
                        egress=self.egress,
                        egress_proxy=self.egress_proxy,
                        timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 60),
                    )
                    extra_headers = self.captured_session.http_headers()
                    if self.egress_proxy:
                        seed_urls = discover_authenticated_urls(
                            self.url,
                            self.captured_session,
                            egress_proxy=self.egress_proxy,
                            max_urls=min(self.max_urls, 50),
                            timeout_seconds=min(int(self.runtime.nuclei_timeout_seconds), 30),
                        )
                crawler = Crawler(
                        url=self.url,
                        max_urls=self.max_urls,
                        additional_urls_to_scan=self.additional_urls_to_scan,
                        include_url_patterns=self.include_url_patterns,
                        exclude_url_patterns=self.exclude_url_patterns,
                        egress=self.egress,
                        extra_headers=extra_headers,
                        seed_urls=seed_urls or None,
                )
                urls = crawler.crawl()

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
