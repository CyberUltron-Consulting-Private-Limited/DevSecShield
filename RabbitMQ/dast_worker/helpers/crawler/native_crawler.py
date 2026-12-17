#!/usr/bin/env python3
"""
Web Crawler - Enumerates all child URLs from a target web app.
Usage: python crawler.py <url> <max_urls>
Dependencies: Python stdlib only (no scrapy, no bs4)
"""

import sys
import re
import urllib.request
import urllib.parse
import urllib.error
from collections import deque

from helpers.net.egress import EgressRefused, ScanEgress


def normalize_url(base: str, href: str) -> str | None:
    """Resolve a href against base and normalize it."""
    try:
        full = urllib.parse.urljoin(base, href.strip())
        parsed = urllib.parse.urlparse(full)
        # Strip fragment
        clean = parsed._replace(fragment="").geturl()
        if parsed.scheme in ("http", "https"):
            return clean
    except Exception:
        pass
    return None


def extract_urls(html: str, base_url: str) -> list[str]:
    """Extract all URLs from raw HTML using regex (no bs4)."""
    # Match href and src attributes
    pattern = re.compile(
        r"""(?:href|src|action)\s*=\s*['"]([^'">\s]+)['"]""",
        re.IGNORECASE,
    )
    urls = []
    for match in pattern.finditer(html):
        url = normalize_url(base_url, match.group(1))
        if url:
            urls.append(url)
    return urls


def fetch(
    url: str,
    egress: ScanEgress,
    timeout: int = 10,
    extra_headers: dict[str, str] | None = None,
) -> str | None:
    """Fetch a URL through the scan's egress (pinned to checked addresses, redirects included)."""
    try:
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (compatible; PyCrawler/1.0)"
            )
        }
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, headers=headers)
        with egress.urlopen(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            if "html" not in content_type.lower():
                return None
            charset = "utf-8"
            ct_match = re.search(r"charset=([\w-]+)", content_type, re.I)
            if ct_match:
                charset = ct_match.group(1)
            return resp.read().decode(charset, errors="replace")
    except Exception as e:
        print(f"  [!] Failed to fetch {url}: {e}", file=sys.stderr)
        return None


def _origin_key(url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlparse(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    port = p.port if p.port is not None else (443 if scheme == "https" else (80 if scheme == "http" else 0))
    return (scheme, host, port)


_STATIC_ASSET_EXTENSIONS: frozenset[str] = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".json",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pdf",
    ".wasm",
})


def _is_static_asset_url(url: str) -> bool:
    path = (urllib.parse.urlparse(url).path or "").lower()
    return any(path.endswith(ext) for ext in _STATIC_ASSET_EXTENSIONS)


_LOGIN_SEGMENTS = frozenset({"login", "signin", "sign-in", "logon", "tokenlogin"})
# Apache Wicket page versions (?0, ?1) and listener callbacks (?1-3.IFormSubmitListener-..., ?1-3.ILinkListener-...)
_WICKET_QUERY_RE = re.compile(r"^\d+(?:-\d+\.[A-Za-z0-9_.\-]+)?$")


def canonical_crawl_key(url: str) -> str:
    """Collapse Apache Wicket page-version and form/link listener query strings onto one page key.

    Leaves ordinary query strings (e.g. ``?id=42``, ``?tab=orders``) intact so distinct
    parameterized endpoints are still crawled separately.
    """
    parsed = urllib.parse.urlparse(url or "")
    query = (parsed.query or "").strip()
    if query and _WICKET_QUERY_RE.match(query):
        return urllib.parse.urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, "", "", ""))
    return urllib.parse.urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.params, query, ""))


def _authenticated_fetch_would_end_session(url: str) -> bool:
    """True when a cookie-bearing GET of this URL signs the session out.

    Apache Wicket (and the same pattern on other stateful portals) keeps the
    page the login landed on in the server session. A later GET of the login
    URL, or of a sign-out link, drops that page and every following request
    for it is a 404. The crawl must not send the session cookie there.
    """
    parsed = urllib.parse.urlparse(url or "")
    blob = f"{parsed.path}?{parsed.query}".lower()
    if any(tok in blob for tok in ("logout", "signout", "sign-out", "logoff")):
        return True
    for seg in (parsed.path or "").lower().split("/"):
        if seg in _LOGIN_SEGMENTS or seg.endswith(".login") or seg.endswith(".tokenlogin"):
            return True
    return False


def crawl(
    start_url: str,
    max_urls: int,
    egress: ScanEgress | None = None,
    extra_headers: dict[str, str] | None = None,
    seed_urls: list[str] | None = None,
    skip_urls: list[str] | None = None,
) -> list[str]:
    """BFS crawl starting from start_url, stay on same domain (and same scheme/port when auth headers are used)."""
    if egress is None:
        raise EgressRefused(f"crawl of {start_url} not started: the scan's egress guard is missing")
    parsed_start = urllib.parse.urlparse(start_url)
    base_domain = parsed_start.netloc
    base_origin = _origin_key(start_url)

    def _in_scope(candidate: str) -> bool:
        if extra_headers:
            return _origin_key(candidate) == base_origin
        return urllib.parse.urlparse(candidate).netloc == base_domain

    visited: set[str] = set()
    queued_keys: set[str] = set()
    hold_session = bool(extra_headers)
    skipped = {u for u in (skip_urls or []) if u}

    def _keep(candidate: str) -> bool:
        if not candidate or candidate in skipped or _is_static_asset_url(candidate):
            return False
        if hold_session and _authenticated_fetch_would_end_session(candidate):
            return False
        return _in_scope(candidate)

    initial: list[str] = []
    if _keep(start_url):
        initial.append(start_url)
        queued_keys.add(canonical_crawl_key(start_url))
    for s in seed_urls or []:
        s_key = canonical_crawl_key(s)
        if _keep(s) and s_key not in queued_keys:
            initial.append(s)
            queued_keys.add(s_key)
    if not initial:
        initial = [start_url]
        queued_keys.add(canonical_crawl_key(start_url))
    queue: deque[str] = deque(initial)
    found: list[str] = []

    print(f"\n[*] Starting crawl: {start_url}")
    print(f"[*] Max URLs      : {max_urls}")
    print(f"[*] Domain scope  : {base_domain}\n")

    while queue and len(visited) < max_urls:
        url = queue.popleft()
        url_key = canonical_crawl_key(url)

        if url_key in visited:
            continue
        if _is_static_asset_url(url):
            continue
        if hold_session and (url in skipped or _authenticated_fetch_would_end_session(url)):
            continue
        visited.add(url_key)

        print(f"[+] ({len(visited)}/{max_urls}) Crawling: {url}")

        html = fetch(url, egress, extra_headers=extra_headers)
        if html is None:
            continue
        found.append(url)

        child_urls = extract_urls(html, url)
        for child in child_urls:
            child_key = canonical_crawl_key(child)
            if child_key in visited or _is_static_asset_url(child):
                continue
            if hold_session and (child in skipped or _authenticated_fetch_would_end_session(child)):
                continue
            # Stay within the same domain (and same origin when auth headers are attached)
            if not _in_scope(child):
                continue
            if child_key not in queued_keys:
                queue.append(child)
                queued_keys.add(child_key)

    if not found:
        found.append(start_url)

    return found


def main():
    if len(sys.argv) != 3:
        print("Usage: python crawler.py <url> <max_urls>")
        sys.exit(1)

    start_url = sys.argv[1]
    try:
        max_urls = int(sys.argv[2])
        if max_urls < 1:
            raise ValueError
    except ValueError:
        print("[!] max_urls must be a positive integer.")
        sys.exit(1)

    # Ensure scheme is present
    if not start_url.startswith(("http://", "https://")):
        start_url = "https://" + start_url

    results = crawl(start_url, max_urls, ScanEgress([start_url]))

    print(f"\n{'='*60}")
    print(f"[*] Crawl complete. {len(results)} URL(s) found:\n")
    for i, url in enumerate(results, 1):
        print(f"  {i:>4}. {url}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()