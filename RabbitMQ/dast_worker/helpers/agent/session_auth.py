"""Single-login session management for DAST (Session Import & 2-Step Mobile/OTP Form).

All network traffic runs strictly through the scan's ``ScanEgress`` / ``EgressProxy``.
Secrets (cookies, Bearer tokens, localStorage, OTP codes, TOTP secrets, MPINs) are never
logged and never sent to the LLM prompt.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

import yaml
from rich.console import Console

from helpers.agent.context import AuthRequirements
from helpers.net.egress import AUTH_LOGIN_CDN_HOSTS, ScanEgress

console = Console(markup=False)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection", "cookie"})
_USER_AGENT = "Mozilla/5.0 (compatible; DevSecShield-DAST/1.0)"

COOKIE_PLACEHOLDER = "__DSS_SESSION_COOKIE__"
HEADER_PLACEHOLDER_PREFIX = "__DSS_SESSION_HEADER_"
STORAGE_SCRIPT_PLACEHOLDER = "__DSS_STORAGE_INJECT__"


class DastAuthError(RuntimeError):
    """Raised when an imported session is expired/invalid or OTP login fails (triggers fail-fast + credit refund)."""


def _origin_of(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _normalized_origin_tuple(url: str) -> tuple[str, str, int]:
    """Return normalized (scheme, hostname, port) for true same-origin comparison (RFC 6454)."""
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


def _scrub_secrets(text: str, *secrets: str | None) -> str:
    out = text
    for secret in secrets:
        if secret and len(secret) >= 3:
            out = out.replace(secret, "[REDACTED]")
    return out


def _install_same_origin_headers(context: Any, origin: str, extra_headers: dict[str, str]) -> None:
    """Attach auth headers ONLY to requests matching the exact target origin (scheme, host, normalized port)."""
    if not extra_headers:
        return
    origin_key = _normalized_origin_tuple(origin)
    extra_lower = {k.lower() for k in extra_headers}

    def _route_handler(route: Any) -> None:
        req = route.request
        if _normalized_origin_tuple(req.url) == origin_key:
            merged = {k: v for k, v in (req.headers or {}).items() if k.lower() not in extra_lower}
            merged.update(extra_headers)
            route.continue_(headers=merged)
        else:
            route.continue_()

    context.route("**/*", _route_handler)


def _sanitize_header_val(val: str, label: str) -> str:
    if "\r" in val or "\n" in val:
        raise DastAuthError(f"{label} must not contain newline characters")
    return val.strip()


def _parse_storage_map(raw: str | None, label: str) -> dict[str, str]:
    if not raw or not str(raw).strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DastAuthError(f"{label} must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise DastAuthError(f"{label} must be a JSON object")
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not k.strip():
            raise DastAuthError(f"{label} keys must be non-empty strings")
        out[k] = v if isinstance(v, str) else json.dumps(v)
    return out


def generate_totp(secret: str, *, timestamp: int | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP (HMAC-SHA1), pure stdlib. Supports raw Base32 and otpauth://totp/... URIs."""
    raw = (secret or "").strip()
    if raw.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        raw = (qs.get("secret") or [""])[0]
    cleaned = re.sub(r"[\s-]+", "", raw).rstrip("=").upper()
    if not cleaned:
        raise DastAuthError("TOTP secret is empty")
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        key = base64.b32decode(cleaned + pad, casefold=True)
    except Exception as exc:
        raise DastAuthError("TOTP secret is not valid Base32") from exc
    if timestamp is None:
        now = time.time()
        remaining = step - (now % step)
        if remaining < 8.0:
            time.sleep(remaining + 0.1)
            now = time.time()
        counter = int(now // step)
    else:
        counter = int(timestamp // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


_EPHEMERAL_TAB_LOCK_KEYS: frozenset[str] = frozenset({
    "chola_active_tab",
    "chola_tab_replaced",
})

_IGNORED_NOISE_COOKIE_EXACT: frozenset[str] = frozenset({
    "_ga",
    "_gid",
    "_gat",
    "_fbp",
    "_fbc",
    "_gcl_au",
    "awsalb",
    "awsalbcors",
    "__cf_bm",
    "cf_clearance",
    "_clck",
    "_clsk",
    "optanonconsent",
    "optanonalertboxclosed",
})

_IGNORED_NOISE_COOKIE_PREFIXES: tuple[str, ...] = (
    "_ga_",
    "_gat_",
    "_hj",
    "_pk_",
    "awsalb",
    "__utm",
    "amp_",
)

_AUTH_STORAGE_KEY_TOKENS: tuple[str, ...] = (
    "token",
    "tok",
    "auth",
    "sess",
    "sid",
    "jwt",
    "bearer",
    "login",
    "logged",
    "user",
    "account",
    "profile",
    "member",
    "cred",
    "bff",
    "refresh",
    "access",
    "csrf",
    "xsrf",
    "key",
)


def _is_ephemeral_tab_lock_key(key: str) -> bool:
    """True for ephemeral single-tab coordination keys that cause false tab-replaced kickout."""
    return (key or "").strip().lower() in _EPHEMERAL_TAB_LOCK_KEYS


def _filter_storage_for_seed(storage: dict[str, str]) -> dict[str, str]:
    """Return a copy of browser storage omitting ephemeral single-tab coordination keys."""
    return {
        str(k): str(v)
        for k, v in (storage or {}).items()
        if not _is_ephemeral_tab_lock_key(str(k))
    }


# Keys a verify browser may rotate (csrf/jwt/session). Substring "user" is intentionally
# absent: it also matches one-shot Flutter flags (user_seen_intro, userDeviceId) whose
# overwrite hides the logged-in surface on the next Session Import.
_ROTATING_AUTH_STORAGE_TOKENS: tuple[str, ...] = (
    "token",
    "csrf",
    "xsrf",
    "jwt",
    "bearer",
    "refresh",
    "access",
    "sess",
    "sid",
    "auth",
    "logged",
    "login",
)


def _is_rotating_auth_storage_key(key: str) -> bool:
    """True when a verify browser is allowed to overwrite this storage key."""
    if _is_ephemeral_tab_lock_key(key):
        return False
    lowered = (key or "").lower()
    return any(tok in lowered for tok in _ROTATING_AUTH_STORAGE_TOKENS)


def _merge_refreshed_storage(dest: dict[str, str], refreshed: dict[str, str]) -> None:
    """Copy only rotated credential keys from the verify browser.

    One-shot UI flags (intro seen, consent, device id) stay at their login-time
    values, including when the verify browser creates them. Otherwise Session
    Import replays a dismissed Flutter greeting and the logged-in indicator is gone.
    """
    for key, value in _filter_storage_for_seed(refreshed).items():
        if value == "":
            continue
        if _is_rotating_auth_storage_key(key):
            dest[key] = value


def _has_seed_storage(session: CapturedSession) -> bool:
    return bool(
        _filter_storage_for_seed(session.local_storage)
        or _filter_storage_for_seed(session.session_storage)
    )


def _is_noise_cookie(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low:
        return True
    if low in _IGNORED_NOISE_COOKIE_EXACT:
        return True
    return any(low.startswith(prefix) for prefix in _IGNORED_NOISE_COOKIE_PREFIXES)


def _significant_cookies(cookie_header: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in (cookie_header or "").split(";"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k = k.strip()
        if k and not _is_noise_cookie(k):
            out[k] = v.strip()
    return out


def _significant_storage(storage: dict[str, str], *, auth_keys_only: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (storage or {}).items():
        ks = str(k).strip()
        kl = ks.lower()
        if not ks or _is_ephemeral_tab_lock_key(ks):
            continue
        if kl.startswith(("_ga", "_gid", "_fbp", "firebase:heartbeat", "amplitude_", "gtm")):
            continue
        if auth_keys_only and not any(tok in kl for tok in _AUTH_STORAGE_KEY_TOKENS):
            continue
        out[ks] = str(v)
    return out


def _auth_state_changed(
    *,
    pre_cookies: str,
    post_cookies: str,
    pre_ls: dict[str, str],
    post_ls: dict[str, str],
    pre_ss: dict[str, str] | None,
    post_ss: dict[str, str] | None,
    pre_headers: dict[str, str],
    post_headers: dict[str, str],
    auth_storage_keys_only: bool = False,
) -> bool:
    """True when non-analytics auth cookies, auth storage, or Authorization headers changed."""
    if _significant_cookies(post_cookies) != _significant_cookies(pre_cookies):
        return True
    if _significant_storage(post_ls, auth_keys_only=auth_storage_keys_only) != _significant_storage(
        pre_ls, auth_keys_only=auth_storage_keys_only
    ):
        return True
    if pre_ss is not None and post_ss is not None:
        if _significant_storage(post_ss, auth_keys_only=auth_storage_keys_only) != _significant_storage(
            pre_ss, auth_keys_only=auth_storage_keys_only
        ):
            return True
    if post_headers != pre_headers:
        return True
    return False


def _apex_www_peer(host: str) -> str | None:
    """Return the www.<host> or apex peer for a domain hostname (None for IPs/localhost)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or ":" in h or re.fullmatch(r"[\d.]+", h):
        return None
    if h.startswith("www."):
        apex = h[4:]
        return apex if "." in apex else None
    return f"www.{h}" if "." in h else None


def _is_apex_www_pair(host_a: str, host_b: str) -> bool:
    """True when host_a and host_b are equal or an apex <-> www. pair (e.g. cholaone.com <-> www.cholaone.com)."""
    a = (host_a or "").strip().lower().rstrip(".")
    b = (host_b or "").strip().lower().rstrip(".")
    if not a or not b:
        return False
    if a == b:
        return True
    peer_a = _apex_www_peer(a)
    return bool(peer_a and peer_a == b)


@dataclass
class CapturedSession:
    """Authenticated browser/HTTP state reused across crawl, headers, page analysis, XSS, and SQLi."""

    origin: str
    cookie_header: str = field(default="", repr=False)
    extra_headers: dict[str, str] = field(default_factory=dict, repr=False)
    local_storage: dict[str, str] = field(default_factory=dict, repr=False)
    session_storage: dict[str, str] = field(default_factory=dict, repr=False)
    # Login-flow credentials (OTP / MPIN / TOTP) for post-establish error scrubbing.
    credential_secrets: list[str] = field(default_factory=list, repr=False)
    verified: bool = False
    verify_url: str | None = field(default=None, repr=False)
    post_login_url: str | None = field(default=None, repr=False)
    challenge_id: str | None = field(default=None, repr=False)
    # HTML and document headers captured in the login browser. A second request
    # to some portals (Pine Labs agent portal) is the logout page, so later
    # checks must reuse this snapshot instead of fetching the URL again.
    rendered_html: dict[str, str] = field(default_factory=dict, repr=False)
    rendered_headers: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    # Public pre-login page snapshot captured before credentials are entered so the
    # login page's headers, framework markers, and script tags can be passively audited
    # without re-fetching login_url after authentication (which can end stateful sessions).
    login_page_url: str | None = field(default=None, repr=False)
    login_page_html: str | None = field(default=None, repr=False)
    login_page_headers: dict[str, Any] | None = field(default=None, repr=False)

    def rendered_html_for(self, url: str) -> str | None:
        return self.rendered_html.get(_page_key(url))

    def rendered_headers_for(self, url: str) -> dict[str, str] | None:
        return self.rendered_headers.get(_page_key(url))

    def secret_values(self) -> list[str]:
        vals: list[str] = []
        if self.cookie_header:
            vals.append(self.cookie_header)
            for pair in self.cookie_header.split(";"):
                if "=" in pair:
                    _k, v = pair.split("=", 1)
                    if len(v.strip()) >= 4:
                        vals.append(v.strip())
        for v in self.extra_headers.values():
            if v:
                vals.append(v)
                parts = v.split(" ", 1)
                if len(parts) == 2 and len(parts[1].strip()) >= 4:
                    vals.append(parts[1].strip())
        for store in (self.local_storage, self.session_storage):
            for v in store.values():
                if v and len(v) >= 4:
                    vals.append(v)
        for cred in self.credential_secrets:
            s = str(cred).strip() if cred else ""
            # Keep short (<6 chars, e.g. 4-digit MPIN/years) out of global Nuclei doc scrubbing;
            # scrub_auth_error() still redacts all credential_secrets in auth error paths.
            if len(s) >= 6:
                vals.append(s)
        # Replace longest secrets first so substrings don't break longer matches
        return sorted(set(vals), key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        return _scrub_secrets(text, *self.secret_values())

    def scrub_auth_error(self, text: str) -> str:
        """Scrub all session material AND all credential_secrets (including short MPINs) from auth errors."""
        if not text:
            return text
        vals = list(self.secret_values())
        for cred in self.credential_secrets:
            s = str(cred).strip() if cred else ""
            if len(s) >= 3:
                vals.append(s)
        return _scrub_secrets(text, *sorted(set(vals), key=len, reverse=True))

    def scrub_documents(self, documents: list[Any]) -> list[Any]:
        """Scrub all session secrets from Nuclei -me Document outputs before passing to LLM prompts."""
        if not documents or not self.has_material():
            return documents
        secrets = self.secret_values()
        if not secrets:
            return documents
        cleaned: list[Any] = []
        for doc in documents:
            content = getattr(doc, "page_content", None)
            if isinstance(content, str):
                new_content = _scrub_secrets(content, *secrets)
                meta = getattr(doc, "metadata", None)
                new_meta = (
                    {
                        k: (_scrub_secrets(v, *secrets) if isinstance(v, str) else v)
                        for k, v in meta.items()
                    }
                    if isinstance(meta, dict)
                    else meta
                )
                try:
                    cleaned.append(type(doc)(page_content=new_content, metadata=new_meta or {}))
                except Exception:
                    doc.page_content = new_content
                    cleaned.append(doc)
            else:
                cleaned.append(doc)
        return cleaned

    def http_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.cookie_header:
            headers["Cookie"] = self.cookie_header
        for k, v in self.extra_headers.items():
            headers[k] = v
        return headers

    def has_material(self) -> bool:
        return bool(self.cookie_header or self.extra_headers or self.local_storage or self.session_storage)

    def playwright_cookies(self) -> list[dict[str, Any]]:
        if not self.cookie_header:
            return []
        cookies: list[dict[str, Any]] = []
        for pair in self.cookie_header.split(";"):
            part = pair.strip()
            if "=" not in part:
                continue
            name, value = part.split("=", 1)
            name = name.strip()
            if name:
                cookies.append({"name": name, "value": value.strip(), "url": self.origin})
        return cookies

    def storage_init_js(self) -> str:
        lines: list[str] = []
        for k, v in _filter_storage_for_seed(self.local_storage).items():
            lines.append(f"window.localStorage.setItem({json.dumps(k)}, {json.dumps(v)});")
        for k, v in _filter_storage_for_seed(self.session_storage).items():
            lines.append(f"window.sessionStorage.setItem({json.dumps(k)}, {json.dumps(v)});")
        return "\n".join(lines)


def session_from_import(target_url: str, auth: AuthRequirements) -> CapturedSession:
    cookie = _sanitize_header_val(auth.session_cookie, "session_cookie") if auth.session_cookie else ""
    extra: dict[str, str] = {}
    if auth.auth_header_value and auth.auth_header_value.strip():
        header_name = (auth.auth_header_name or "Authorization").strip()
        if not _HEADER_NAME_RE.match(header_name) or header_name.lower() in _FORBIDDEN_HEADERS:
            raise DastAuthError(f"Invalid auth header name: {header_name!r}")
        extra[header_name] = _sanitize_header_val(auth.auth_header_value, "auth_header_value")
    ls = _parse_storage_map(auth.local_storage_json, "local_storage_json")
    ss = _parse_storage_map(auth.session_storage_json, "session_storage_json")
    sess = CapturedSession(
        origin=_origin_of(target_url),
        cookie_header=cookie,
        extra_headers=extra,
        local_storage=ls,
        session_storage=ss,
    )
    if not sess.has_material():
        raise DastAuthError("Session import has no cookie, header, or browser storage data")
    return sess


def _launch_browser_kwargs(egress_proxy: str, playwright_browser_type: Any = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "headless": True,
        "proxy": {"server": egress_proxy},
        "args": [
            "--proxy-bypass-list=<-loopback>",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-sandbox",
            "--disable-dev-shm-usage",
        ],
    }
    override = (os.environ.get("DAST_CHROMIUM_PATH") or "").strip()
    if override and os.path.isfile(override):
        kwargs["executable_path"] = override
    elif playwright_browser_type is not None:
        expected = getattr(playwright_browser_type, "executable_path", "")
        if expected and not os.path.isfile(expected):
            sys_chrome = shutil.which("chromium") or shutil.which("google-chrome")
            if sys_chrome:
                kwargs["executable_path"] = sys_chrome
    return kwargs


# Flutter web hides aria-label form nodes until the operator enables semantics
# (flt-semantics-placeholder / "Enable accessibility"). Cookie banners sometimes
# cover the control; both are best-effort clicks before username fill.
_ASSISTIVE_SURFACE_SELECTORS: tuple[str, ...] = (
    "flt-semantics-placeholder",
    '[aria-label="Enable accessibility"]',
    'xpath=//*[@aria-label="Enable accessibility"]',
    'xpath=//*[@role="button" and contains(normalize-space(.), "Enable accessibility")]',
)
# Cookie/CMP banners — container-scoped on every frame; bare "Allow All" ONLY in
# child iframes (collector.consent.in often has no dialog wrapper). Never run the
# bare CTA xpath on the main frame (would hit "Accept all terms…").
_CONSENT_CTA_TEXT = (
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"accept all") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"accept cookies") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"allow all cookies") or '
    'translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")="allow all"'
)
_CONSENT_SCOPED_SELECTORS: tuple[str, ...] = (
    'xpath=//*[@role="dialog" or @id="consent" or contains(translate(@class,'
    '"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"cookie") or '
    'contains(translate(@class,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"consent") or '
    'contains(translate(@id,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"cookie") or '
    'contains(translate(@id,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"consent")]'
    f'//*[@role="button" or self::button][{_CONSENT_CTA_TEXT}]',
)
# Bare CMP text — iframe-only (see _try_click_consent).
_CONSENT_FRAME_BARE_SELECTORS: tuple[str, ...] = (
    f'xpath=//*[@role="button" or self::button][{_CONSENT_CTA_TEXT}]',
)
# Back-compat alias for tests / callers that inspect the scoped list.
_CONSENT_SURFACE_SELECTORS: tuple[str, ...] = _CONSENT_SCOPED_SELECTORS


def _bounding_box_actionable(box: dict[str, Any] | None) -> bool:
    """False for off-viewport Flutter placeholders (QA: x/y=-1, w/h=1) that defeat Playwright click."""
    if not isinstance(box, dict):
        return False
    try:
        x = float(box.get("x", 0))
        y = float(box.get("y", 0))
        w = float(box.get("width", 0))
        h = float(box.get("height", 0))
    except (TypeError, ValueError):
        return False
    return x >= 0 and y >= 0 and w > 1 and h > 1


def _click_locator_resilient(loc: Any, *, budget_ms: int) -> bool:
    """Actionable box: normal → force → JS; off-box/Flutter 1x1: JS el.click() FIRST → force."""
    budget = max(100, int(budget_ms))
    probe_ms = min(budget, 2_000)
    try:
        count_fn = getattr(loc, "count", None)
        if callable(count_fn) and count_fn() == 0:
            return False
    except Exception:
        pass

    box = None
    try:
        try:
            box = loc.bounding_box(timeout=probe_ms)
        except TypeError:
            box = loc.bounding_box()
    except Exception:
        box = None

    if _bounding_box_actionable(box):
        try:
            loc.click(timeout=budget)
            return True
        except Exception:
            pass

        try:
            loc.click(force=True, timeout=budget)
            return True
        except Exception:
            pass

        try:
            try:
                loc.evaluate("el => { el.click(); }", timeout=probe_ms)
            except TypeError:
                loc.evaluate("el => { el.click(); }")
            return True
        except Exception:
            return False

    # Off-viewport / 1x1 Flutter placeholder (e.g. flt-semantics-placeholder at (-1, -1)):
    # Playwright force=True at negative coords can succeed silently without firing Blink's
    # accessibility trigger, so invoke JS el.click() FIRST before falling back to force=True.
    try:
        try:
            loc.evaluate("el => { el.click(); }", timeout=probe_ms)
        except TypeError:
            loc.evaluate("el => { el.click(); }")
        return True
    except Exception:
        pass

    try:
        loc.click(force=True, timeout=budget)
        return True
    except Exception:
        return False


def _click_xpath_resilient(page: Any, xpath: str, *, timeout_ms: int) -> None:
    """Wait for an xpath control, then click via normal → force → JS (Flutter Verify / Get OTP).

    Plain ``locator.click()`` times out on Chola One ``flt-semantics`` Verify buttons
    (invalid / off-box geometry) even when Session Import's JS ``el.click()`` works on
    the same control. Raises ``DastAuthError`` when every strategy fails.
    """
    xp = (xpath or "").strip()
    if not xp:
        raise DastAuthError("OTP login click xpath is empty")
    loc = page.locator(f"xpath={xp}").first
    budget = max(500, int(timeout_ms))
    try:
        loc.wait_for(state="attached", timeout=budget)
    except Exception:
        loc.wait_for(state="visible", timeout=budget)
    click_budget = min(budget, 8_000, max(1_000, budget // 2))
    if not _click_locator_resilient(loc, budget_ms=click_budget):
        raise DastAuthError(
            "OTP login control not clickable after normal/force/JS attempts "
            f"(xpath={xp[:160]})"
        )


def _click_roots(page: Any) -> list[Any]:
    """Main page plus child frames (CMP iframes like collector.consent.in)."""
    roots: list[Any] = [page]
    try:
        frames = list(getattr(page, "frames", []) or [])
    except Exception:
        frames = []
    for frame in frames:
        try:
            if frame is None or frame == getattr(page, "main_frame", None):
                continue
        except Exception:
            pass
        roots.append(frame)
    return roots


def _try_click_selectors_on_roots(
    roots: list[Any],
    selectors: tuple[str, ...],
    *,
    deadline: float,
    per_ms: int,
) -> bool:
    """Shared click loop over roots × selectors. Best-effort; never raises."""
    for root in roots:
        for sel in selectors:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms < 100:
                return False
            budget = min(per_ms, remaining_ms)
            try:
                loc = root.locator(sel).first
                try:
                    if loc.count() == 0:
                        continue
                except Exception:
                    pass
                # Prefer attached over visible — Flutter placeholder can be "present"
                # with an off-viewport 1x1 box that fails Playwright visibility/click.
                try:
                    loc.wait_for(state="attached", timeout=budget)
                except Exception:
                    try:
                        loc.wait_for(state="visible", timeout=budget)
                    except Exception:
                        continue
                if _click_locator_resilient(loc, budget_ms=budget):
                    return True
            except Exception:
                continue
    return False


def _try_click_first_visible(page: Any, selectors: tuple[str, ...], *, timeout_ms: int) -> bool:
    """Click the first matching control across page + iframes. Best-effort; never raises.

    Uses a shared deadline so missing Flutter/consent UI on ordinary pages does not
    multiply into multi-second waits per selector. Falls back to force/JS when the
    bounding box is invalid (Flutter Enable accessibility).
    """
    total_ms = max(400, min(int(timeout_ms), 4_000))
    deadline = time.monotonic() + (total_ms / 1000.0)
    roots = _click_roots(page)
    per = max(150, min(total_ms // max(1, len(selectors) * max(1, len(roots))), 600))
    return _try_click_selectors_on_roots(roots, selectors, deadline=deadline, per_ms=per)


def _child_frames(page: Any) -> list[Any]:
    """Child frames only (excludes main page / main_frame)."""
    roots = _click_roots(page)
    return [r for r in roots[1:]] if roots else []


def _try_click_consent(page: Any, *, timeout_ms: int) -> bool:
    """Dismiss CMP: scoped selectors on all roots, then bare Allow All on iframes only."""
    total_ms = max(400, min(int(timeout_ms), 2_000))
    deadline = time.monotonic() + (total_ms / 1000.0)
    all_roots = _click_roots(page)
    per = max(150, min(total_ms // max(1, len(_CONSENT_SCOPED_SELECTORS) * max(1, len(all_roots))), 600))
    if _try_click_selectors_on_roots(all_roots, _CONSENT_SCOPED_SELECTORS, deadline=deadline, per_ms=per):
        return True
    frames = _child_frames(page)
    if not frames:
        return False
    remaining = max(100, int((deadline - time.monotonic()) * 1000))
    per_f = max(150, min(remaining // max(1, len(_CONSENT_FRAME_BARE_SELECTORS) * len(frames)), 600))
    return _try_click_selectors_on_roots(frames, _CONSENT_FRAME_BARE_SELECTORS, deadline=deadline, per_ms=per_f)


def enable_assistive_login_surface(page: Any, *, timeout_ms: int = 3_000) -> bool:
    """Unlock Flutter/aria semantics (and narrow consent UI) so OTP form xpaths resolve.

    Returns True when at least one control was clicked. Absence of the controls is not an
    error (non-Flutter targets). Callers still fail closed if the username field never
    becomes visible afterward.

    Order: dismiss consent overlays first (they cover Flutter's Enable accessibility),
    then click the assistive-semantics control so aria-label form nodes materialize.
    Bare Allow All is iframe-only; Flutter a11y uses force/JS when geometry is bad.
    """
    clicked = False
    # Consent overlays often sit above the Flutter a11y placeholder.
    if _try_click_consent(page, timeout_ms=min(timeout_ms, 2_000)):
        clicked = True
        try:
            page.wait_for_timeout(250)
        except Exception:
            pass
    if _try_click_first_visible(page, _ASSISTIVE_SURFACE_SELECTORS, timeout_ms=timeout_ms):
        clicked = True
        try:
            page.wait_for_timeout(400)
        except Exception:
            pass
    return clicked


# Flutter web often exposes the OTP control as flt-semantics role=group with an
# accessible name ("Please enter OTP…"), not as <input aria-label=…>. Configured
# xpaths that require //input[…] then time out even when SMS has fired.
_FLUTTER_OTP_FALLBACK_SELECTORS: tuple[str, ...] = (
    'xpath=//*[@aria-label and contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"otp")]',
    'xpath=//*[@role="group" and @aria-label and contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"otp")]',
    'xpath=//*[@role="textbox" and @aria-label and contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"otp")]',
    'flt-semantics[aria-label*="OTP" i]',
    'flt-semantics[aria-label*="otp" i]',
)


def _otp_locator_candidates(page: Any, xpath: str, *, allow_otp_fallbacks: bool = True) -> list[Any]:
    """Configured xpath first, then Flutter semantics accessible-name fallbacks (when allowed)."""
    locs: list[Any] = []
    raw = (xpath or "").strip()
    if raw:
        locs.append(page.locator(f"xpath={raw}"))
    if allow_otp_fallbacks:
        for sel in _FLUTTER_OTP_FALLBACK_SELECTORS:
            try:
                locs.append(page.locator(sel))
            except Exception:
                continue
    return locs


_IS_ELEMENT_HIDDEN_JS = """el => {
    if (!el) return true;
    let cur = el;
    while (cur && cur.nodeType === 1) {
        if (cur.hidden) return true;
        const cs = window.getComputedStyle ? window.getComputedStyle(cur) : null;
        if (cs && cs.display === 'none') return true;
        cur = cur.parentElement;
    }
    const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;
    if (cs && cs.visibility === 'hidden') return true;
    return false;
}"""


def _is_locator_hidden(target: Any) -> bool:
    """True when an element (or ancestor) is display:none / hidden / visibility:hidden.

    Accepts Flutter flt-semantics elements that have off-box/1x1 geometry without
    being CSS-hidden.
    """
    try:
        return bool(target.evaluate(_IS_ELEMENT_HIDDEN_JS))
    except Exception:
        return False


def _wait_for_otp_field(
    page: Any,
    xpath: str,
    *,
    timeout_ms: int,
    allow_otp_fallbacks: bool = True,
) -> Any:
    """Wait until an OTP/MPIN control is attached and not CSS-hidden (input OR Flutter semantics group)."""
    deadline = time.monotonic() + max(500, int(timeout_ms)) / 1000.0
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        candidates = _otp_locator_candidates(page, xpath, allow_otp_fallbacks=allow_otp_fallbacks)
        remaining = max(100, int((deadline - time.monotonic()) * 1000))
        per = max(150, min(remaining // max(1, len(candidates)), 1_500))
        for loc in candidates:
            try:
                target = loc.first
                if target.count() == 0:
                    continue
                try:
                    target.wait_for(state="attached", timeout=per)
                except Exception:
                    target.wait_for(state="visible", timeout=per)
                if _is_locator_hidden(target):
                    continue
                return loc
            except Exception as exc:
                last_exc = exc
                continue
        try:
            page.wait_for_timeout(150)
        except Exception:
            pass
    raise DastAuthError(
        "OTP field not visible after Get OTP "
        "(Flutter may expose a semantics group with aria-label 'Please enter OTP…', not an <input>): "
        f"{type(last_exc).__name__ if last_exc else 'Timeout'}: {str(last_exc or '')[:160]}"
    )


def _fill_split_otp_boxes(
    page: Any,
    box_locator: Any,
    value: str,
    *,
    timeout_ms: int,
    clear_first: bool,
) -> None:
    """Fill split digit OTP/MPIN inputs with bounded short timeouts and resilient click fallback."""
    box_timeout = min(max(1_000, int(timeout_ms)), 3_000)
    for idx, ch in enumerate(value):
        cell = box_locator.nth(idx)
        try:
            try:
                cell.click(timeout=box_timeout)
            except TypeError:
                cell.click()
        except Exception:
            if not _click_locator_resilient(cell, budget_ms=box_timeout):
                try:
                    try:
                        cell.evaluate(
                            "el => { el.focus && el.focus(); el.click && el.click(); }",
                            timeout=box_timeout,
                        )
                    except TypeError:
                        cell.evaluate("el => { el.focus && el.focus(); el.click && el.click(); }")
                except Exception:
                    pass
        try:
            try:
                cell.fill(ch, timeout=box_timeout)
            except TypeError:
                cell.fill(ch)
        except Exception:
            if clear_first:
                try:
                    page.keyboard.press("Backspace")
                except Exception:
                    pass
            page.keyboard.type(ch, delay=40)


def _fill_otp_or_pin(
    page: Any,
    xpath: str,
    value: str,
    timeout_ms: int = 15_000,
    *,
    allow_otp_fallbacks: bool = True,
    clear_first: bool = False,
) -> None:
    """Fill a single OTP/MPIN box, split digit inputs, or Flutter semantics group via keyboard."""
    value = re.sub(r"\s+", "", str(value or ""))
    locator = _wait_for_otp_field(
        page,
        xpath,
        timeout_ms=timeout_ms,
        allow_otp_fallbacks=allow_otp_fallbacks,
    )
    count = locator.count()
    if count > 1 and count >= len(value):
        _fill_split_otp_boxes(page, locator, value, timeout_ms=timeout_ms, clear_first=clear_first)
        return

    first = locator.first
    tag = ""
    try:
        tag = (first.evaluate("el => el.tagName.toLowerCase()") or "").strip()
    except Exception:
        tag = ""

    def _clear_active_input() -> None:
        if not clear_first:
            return
        try:
            page.keyboard.press("Control+A")
            page.keyboard.press("Backspace")
            for _ in range(max(len(value), 8)):
                page.keyboard.press("Backspace")
        except Exception:
            pass

    if tag != "input":
        nested = first.locator("input")
        try:
            ncount = nested.count()
        except Exception:
            ncount = 0
        if ncount >= len(value) and ncount > 1:
            _fill_split_otp_boxes(page, nested, value, timeout_ms=timeout_ms, clear_first=clear_first)
            return
        if ncount == 1:
            first = nested.first
            tag = "input"
        else:
            # Flutter flt-semantics group / textbox: focus then type (no nested <input>).
            if not _click_locator_resilient(first, budget_ms=min(timeout_ms, 3_000)):
                try:
                    first.evaluate("el => { el.focus && el.focus(); el.click && el.click(); }")
                except Exception:
                    pass
            _clear_active_input()
            page.keyboard.type(value, delay=40)
            return

    max_len = first.get_attribute("maxlength")
    try:
        first.click(timeout=min(timeout_ms, 3_000))
    except Exception:
        _click_locator_resilient(first, budget_ms=min(timeout_ms, 3_000))
    if max_len == "1" and len(value) > 1:
        # Many React/Next OTP widgets auto-advance focus on each keystroke when maxlength="1"
        _clear_active_input()
        page.keyboard.type(value, delay=40)
    else:
        try:
            first.fill(value)
        except Exception:
            _clear_active_input()
            page.keyboard.type(value, delay=40)


def _wait_after_submit(
    page: Any,
    prev_url: str,
    *,
    timeout_ms: int = 12_000,
    target_url: str = "",
    login_url: str | None = None,
    indicator: str = "",
) -> None:
    """Wait for an SPA fetch/form submit after clicking Verify/Submit to complete and settle.

    Allows up to min(timeout_ms / 1000.0, 12.0)s while the page remains on a login route,
    exiting early as soon as the URL leaves the login route or logged_in_indicator appears.
    """
    page.wait_for_timeout(350)
    try:
        page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
    except Exception:
        pass
    start = time.monotonic()
    full_deadline = start + min(timeout_ms / 1000.0, 12.0)
    short_deadline = start + min(timeout_ms / 1000.0, 4.0)
    while time.monotonic() < full_deadline:
        cur_url = page.url or ""
        still_login = (
            _is_login_redirect(target_url or "", cur_url, login_url)
            if (target_url or login_url)
            else False
        )
        if indicator and page_has_logged_in_indicator(page, indicator):
            try:
                page.wait_for_load_state("domcontentloaded", timeout=3_000)
                page.wait_for_load_state("networkidle", timeout=3_000)
            except Exception:
                pass
            return
        if cur_url != prev_url and not still_login:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=3_000)
                page.wait_for_load_state("networkidle", timeout=3_000)
            except Exception:
                pass
            return
        if not still_login and time.monotonic() >= short_deadline:
            return
        page.wait_for_timeout(200)


def _merge_cookies(existing: str, pw_cookies: list[dict[str, Any]]) -> str:
    jar: dict[str, str] = {}
    for pair in (existing or "").split(";"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            if k.strip():
                jar[k.strip()] = v.strip()
    for c in pw_cookies or []:
        name = str(c.get("name") or "").strip()
        if name:
            jar[name] = str(c.get("value") or "")
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def _fill_username_resilient(page: Any, xpath: str, username: str, *, timeout_ms: int) -> None:
    """Fill mobile/email field with Flutter a11y retry + resilient click/semantics keyboard fallback."""
    user_loc = page.locator(f"xpath={xpath}").first
    try:
        user_loc.wait_for(state="visible", timeout=min(timeout_ms, 8_000))
    except Exception:
        enable_assistive_login_surface(page, timeout_ms=min(timeout_ms, 3_000))
        try:
            user_loc.wait_for(state="attached", timeout=timeout_ms)
        except Exception as exc:
            raise DastAuthError(
                "OTP login username field not visible after accessibility/consent prep "
                f"(check Flutter 'Enable accessibility' / consent overlays): {exc}"
            ) from exc
    if not _click_locator_resilient(user_loc, budget_ms=min(timeout_ms, 5_000)):
        raise DastAuthError(
            f"OTP login username field not clickable after normal/force/JS attempts (xpath={xpath[:160]})"
        )
    try:
        user_loc.fill(username)
    except Exception:
        try:
            user_loc.evaluate("el => { el.focus && el.focus(); }")
        except Exception:
            pass
        page.keyboard.type(username, delay=30)


def _cookie_scope_urls(page: Any, urls: list[str]) -> list[str]:
    """URLs Playwright should use when reading the cookie jar.

    ``context.cookies(urls)`` returns only cookies that would be sent to those
    URLs. A session cookie with ``Path=/csr`` is invisible when the only URL is
    the bare origin (path ``/``). The live page URL keeps path-scoped cookies.
    """
    scoped: list[str] = []
    for raw in urls or []:
        if raw and raw not in scoped:
            scoped.append(raw)
    try:
        current = page.url or ""
    except Exception:
        current = ""
    if current and current not in scoped:
        scoped.append(current)
    return scoped


def _route_looks_like_logout(url: str) -> bool:
    """True when the portal ended on a sign-out / authorization-failed page."""
    path = (urllib.parse.urlparse(url or "").path or "").lower()
    return "logout" in path


def _snapshot_browser_state(context: Any, page: Any, origins: list[str]) -> tuple[str, dict[str, str]]:
    """Capture current target-origin cookies + localStorage snapshot for pre/post Verify diffing."""
    try:
        pw_cookies = context.cookies(_cookie_scope_urls(page, origins))
    except Exception:
        pw_cookies = []
    try:
        ls = page.evaluate("() => Object.assign({}, window.localStorage)") or {}
    except Exception:
        ls = {}
    return _merge_cookies("", pw_cookies), (
        {str(k): str(v) for k, v in ls.items()} if isinstance(ls, dict) else {}
    )


def _snapshot_session_storage(page: Any) -> dict[str, str]:
    """Best-effort snapshot of window.sessionStorage for pre/post OTP diffing."""
    try:
        ss = page.evaluate("() => Object.assign({}, window.sessionStorage)") or {}
    except Exception:
        ss = {}
    return {str(k): str(v) for k, v in ss.items()} if isinstance(ss, dict) else {}


def _is_xpath_attached_visible(page: Any, xpath: str) -> bool:
    """True when xpath currently has a matching DOM element that is not hidden."""
    xp = (xpath or "").strip()
    if not xp:
        return False
    try:
        loc = page.locator(f"xpath={xp}").first
        return loc.count() > 0 and not _is_locator_hidden(loc)
    except Exception:
        return False


def _otp_diag_summary(
    page: Any,
    *,
    otp_xpath: str,
    submit_xpath: str,
    secrets: list[str] | None = None,
) -> str:
    """Return a concise, secret-scrubbed diagnostic snapshot of the post-OTP page."""
    cur_url = (getattr(page, "url", "") or "").strip()
    otp_present = _otp_field_still_present(page, otp_xpath) if otp_xpath else False
    submit_present = _is_xpath_attached_visible(page, submit_xpath) if submit_xpath else False
    controls: list[str] = []
    try:
        raw_controls = page.evaluate(
            """() => {
                const nodes = Array.from(document.querySelectorAll(
                    "button, [role='button'], [role='alert'], [role='dialog'], flt-semantics[role='button']"
                ));
                const out = [];
                for (const el of nodes) {
                    const label = (el.getAttribute && el.getAttribute('aria-label')) || el.innerText || el.textContent || '';
                    const clean = String(label).replace(/\\s+/g, ' ').trim();
                    if (clean && !out.includes(clean)) {
                        out.push(clean.slice(0, 60));
                        if (out.length >= 6) break;
                    }
                }
                return out;
            }"""
        )
        if isinstance(raw_controls, list):
            controls = [str(c) for c in raw_controls if str(c).strip()][:6]
    except Exception:
        controls = []
    raw_summary = (
        f"url={cur_url[:140]} otp_present={otp_present} "
        f"submit_present={submit_present} controls={controls!r}"
    )
    scrub_list = [s for s in (secrets or []) if s]
    return _scrub_secrets(raw_summary, *scrub_list)[:320]


def _dismiss_error_dialog_best_effort(page: Any) -> None:
    """Best-effort dismiss of a post-OTP error modal (OK/Close/Retry) before Attempt 2."""
    for xp in (
        "//*[@role='dialog']//*[@role='button' or self::button]",
        "//*[@role='alertdialog']//*[@role='button' or self::button]",
        "//*[@role='button' and (normalize-space(.)='OK' or normalize-space(.)='Ok' or normalize-space(.)='Close' or normalize-space(.)='Try Again' or normalize-space(.)='Retry')]",
        "//button[normalize-space(.)='OK' or normalize-space(.)='Ok' or normalize-space(.)='Close' or normalize-space(.)='Try Again' or normalize-space(.)='Retry']",
    ):
        try:
            loc = page.locator(f"xpath={xp}").first
            if loc.count() > 0 and not _is_locator_hidden(loc):
                _click_locator_resilient(loc, budget_ms=1_500)
                try:
                    page.wait_for_timeout(250)
                except Exception:
                    pass
                return
        except Exception:
            continue


def _otp_field_still_present(page: Any, xpath: str) -> bool:
    """Best-effort check whether the OTP entry control is still visible (indicating rejected OTP)."""
    for loc in _otp_locator_candidates(page, xpath, allow_otp_fallbacks=True):
        try:
            target = loc.first
            if target.count() > 0 and not _is_locator_hidden(target):
                return True
        except Exception:
            continue
    return False


_IS_CONTROL_DISABLED_JS = """el => {
    if (!el) return false;
    if (el.disabled === true) return true;
    const ariaDis = (el.getAttribute && el.getAttribute('aria-disabled')) || '';
    if (ariaDis.toLowerCase() === 'true') return true;
    const ariaBusy = (el.getAttribute && el.getAttribute('aria-busy')) || '';
    if (ariaBusy.toLowerCase() === 'true') return true;
    return false;
}"""


def _is_locator_disabled_or_busy(target: Any) -> bool:
    """True when a control is disabled, aria-disabled='true', or aria-busy='true'."""
    try:
        return bool(target.evaluate(_IS_CONTROL_DISABLED_JS))
    except Exception:
        return False


_RESEND_OTP_SELECTORS: tuple[str, ...] = (
    'xpath=//*[@role="button" or self::button or self::a]['
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"resend otp") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"send otp again") or '
    'translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")="resend" or '
    'contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"resend otp") or '
    'contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"send otp again") or '
    'translate(normalize-space(@aria-label),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")="resend"'
    ']',
)


def _retrigger_otp_for_retry(
    page: Any,
    auth: AuthRequirements,
    *,
    otp_source: str,
    timeout_ms: int,
) -> bool:
    """Before Attempt 2, click a visible enabled Resend OTP control or re-trigger Send OTP if bounced back."""
    if otp_source == "interactive":
        for sel in _RESEND_OTP_SELECTORS:
            try:
                loc = page.locator(sel).first
                if loc.count() > 0 and not _is_locator_hidden(loc) and not _is_locator_disabled_or_busy(loc):
                    if _click_locator_resilient(loc, budget_ms=min(timeout_ms, 2_000)):
                        try:
                            page.wait_for_timeout(400)
                        except Exception:
                            pass
                        return True
            except Exception:
                continue

    # If the OTP input disappeared (portal bounced back to mobile/username screen), re-trigger OTP cleanly.
    if not _otp_field_still_present(page, auth.xpath_of_otp_field or ""):
        user_xp = (auth.xpath_of_username_field or "").strip()
        send_xp = (auth.xpath_of_send_otp_button or "").strip()
        try:
            if user_xp and _is_xpath_attached_visible(page, user_xp):
                _fill_username_resilient(
                    page,
                    user_xp,
                    (auth.username or "").strip(),
                    timeout_ms=min(timeout_ms, 8_000),
                )
            if send_xp and _is_xpath_attached_visible(page, send_xp):
                _click_xpath_resilient(page, send_xp, timeout_ms=min(timeout_ms, 8_000))
                try:
                    page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
                except Exception:
                    page.wait_for_timeout(400)
                _wait_for_otp_field(
                    page,
                    auth.xpath_of_otp_field or "",
                    timeout_ms=min(timeout_ms, 15_000),
                    allow_otp_fallbacks=True,
                )
                return True
        except Exception:
            pass
    return False


def _otp_auto_submitted(
    page: Any,
    context: Any,
    *,
    origin: str,
    target_url: str,
    login_url: str | None,
    pre_otp_url: str,
    indicator: str,
    pre_cookies: str,
    pre_ls: dict[str, str],
    pre_headers: dict[str, str],
    observed_auth_headers: dict[str, str],
    otp_xpath: str,
    submit_xpath: str,
    mpin_xpath: str = "",
    pre_ss: dict[str, str] | None = None,
    cookie_origins: list[str] | None = None,
) -> bool:
    """True when entering the final OTP digit already auto-submitted the form.

    Many banking/Flutter OTP widgets (including CholaOne) auto-verify as soon as the
    last digit is typed, immediately detaching the Verify button and navigating to the
    authenticated dashboard (or MPIN step). Detecting that prevents falsely failing on a
    Verify button that vanished because login already succeeded.
    """
    cur_url = page.url or ""
    if mpin_xpath and mpin_xpath.strip():
        try:
            if _is_xpath_attached_visible(page, mpin_xpath):
                return True
        except Exception:
            pass
    if indicator and page_has_logged_in_indicator(page, indicator):
        return True
    if pre_otp_url and cur_url != pre_otp_url and not _is_login_redirect(target_url, cur_url, login_url):
        return True
    post_cookies, post_ls = _snapshot_browser_state(context, page, cookie_origins or [origin])
    post_ss = _snapshot_session_storage(page) if pre_ss is not None else None
    state_changed = _auth_state_changed(
        pre_cookies=pre_cookies,
        post_cookies=post_cookies,
        pre_ls=pre_ls,
        post_ls=post_ls,
        pre_ss=pre_ss,
        post_ss=post_ss,
        pre_headers=pre_headers,
        post_headers=observed_auth_headers,
    )
    if state_changed and not _otp_field_still_present(page, otp_xpath):
        xp = (submit_xpath or "").strip()
        if not xp:
            return True
        try:
            if page.locator(f"xpath={xp}").count() == 0:
                return True
        except Exception:
            return True
    return False


def login_with_otp_form(
    target_url: str,
    auth: AuthRequirements,
    *,
    egress_proxy: str,
    timeout_seconds: int = 60,
    otp_store: Any = None,
    state_update_writer: Any = None,
    scan_id: int | None = None,
    team_id: int | None = None,
    task_id: str | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    interactive_timeout_seconds: int | None = None,
) -> CapturedSession:
    """Run a 2-step mobile/email + OTP login (static, TOTP, or interactive live SMS) in Chromium."""
    if not egress_proxy:
        raise DastAuthError("OTP login cannot run without the scan's egress guard")
    if not auth.login_url:
        raise DastAuthError("login_url is required for OTP form login")

    from playwright.sync_api import sync_playwright

    otp_source = getattr(auth, "otp_source", None) or "static"
    origin = _origin_of(target_url)
    allowed_origin_keys = _allowed_origin_keys(target_url, auth.login_url) | _allowed_origin_keys(
        auth.login_url, target_url
    )

    timeout_ms = max(10_000, int(timeout_seconds) * 1000)
    observed_auth_headers: dict[str, str] = {}
    static_otp = re.sub(r"\s+", "", (auth.otp_code or "")) if otp_source == "static" else ""
    otp_value = static_otp
    if otp_source == "static" and not otp_value:
        raise DastAuthError("OTP value could not be resolved")

    if otp_source == "interactive":
        from helpers.agent.otp_challenge import OtpChallengeStore, mask_identifier

        store = otp_store if otp_store is not None else OtpChallengeStore()
        # Prevent duplicate SMS on task_acks_late worker crash redelivery
        if store.has_existing_challenge(scan_id, task_id):
            raise DastAuthError(
                "DAST worker restarted while waiting for live OTP; please re-run the scan (credits refunded)"
            )
    else:
        store = None
        mask_identifier = None

    active_challenge_id: str | None = None
    all_submitted_otps: list[str] = []
    if static_otp:
        all_submitted_otps.append(static_otp)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                context = browser.new_context(ignore_https_errors=False, user_agent=_USER_AGENT)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)

                def _on_request(req: Any) -> None:
                    try:
                        if _normalized_origin_tuple(req.url) not in allowed_origin_keys:
                            return
                        hdrs = req.headers or {}
                        auth_val = hdrs.get("authorization")
                        if auth_val and "\r" not in auth_val and "\n" not in auth_val:
                            observed_auth_headers["Authorization"] = auth_val
                    except Exception:
                        pass

                page.on("request", _on_request)
                page.goto(auth.login_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
                except Exception:
                    page.wait_for_timeout(300)

                # Flutter web: aria-label nodes (e.g. Mobile Number) only exist after
                # "Enable accessibility". Consent banners may also block the control.
                enable_assistive_login_surface(page, timeout_ms=min(timeout_ms, 4_000))

                # Step 1: Enter mobile number / email
                _fill_username_resilient(
                    page,
                    auth.xpath_of_username_field or "",
                    (auth.username or "").strip(),
                    timeout_ms=timeout_ms,
                )

                # Step 2 (optional): Click "Send OTP" / "Continue", then wait for OTP UI
                if auth.xpath_of_send_otp_button and auth.xpath_of_send_otp_button.strip():
                    _click_xpath_resilient(
                        page, auth.xpath_of_send_otp_button, timeout_ms=timeout_ms
                    )
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
                    except Exception:
                        page.wait_for_timeout(400)
                    _wait_for_otp_field(
                        page,
                        auth.xpath_of_otp_field or "",
                        timeout_ms=min(timeout_ms, 20_000),
                        allow_otp_fallbacks=True,
                    )
                elif otp_source == "interactive":
                    # Even without a Send OTP button, confirm the OTP input rendered before prompting.
                    _wait_for_otp_field(
                        page,
                        auth.xpath_of_otp_field or "",
                        timeout_ms=min(timeout_ms, 15_000),
                        allow_otp_fallbacks=True,
                    )

                has_mpin = bool(auth.mpin and auth.mpin.strip() and auth.xpath_of_mpin_field)
                max_attempts = 2 if otp_source in ("interactive", "totp") else 1
                wait_ttl = (
                    int(interactive_timeout_seconds)
                    if interactive_timeout_seconds is not None
                    else int(os.getenv("DAST_OTP_WAIT_SECONDS", "180"))
                )
                indicator = (auth.logged_in_indicator or "").strip()

                def _snapshot_origins() -> list[str]:
                    origins_list = [origin]
                    cur_page_url = page.url or ""
                    if cur_page_url and _normalized_origin_tuple(cur_page_url) in allowed_origin_keys:
                        cur_orig = _origin_of(cur_page_url)
                        if cur_orig and cur_orig not in origins_list:
                            origins_list.append(cur_orig)
                    return origins_list

                for attempt in range(1, max_attempts + 1):
                    if attempt > 1:
                        _retrigger_otp_for_retry(
                            page,
                            auth,
                            otp_source=otp_source,
                            timeout_ms=timeout_ms,
                        )

                    # Step 3: Resolve OTP (TOTP at fill time, interactive via MongoDB challenge)
                    if otp_source == "totp":
                        otp_value = generate_totp(auth.totp_secret or "")
                    elif otp_source == "interactive" and store is not None and mask_identifier is not None:
                        masked = mask_identifier(auth.username or "")
                        hint = (
                            f"Enter the OTP sent to {masked}"
                            if attempt == 1
                            else f"Previous OTP was not accepted. Enter the OTP sent to {masked} (attempt {attempt}/{max_attempts})"
                        )
                        meta = store.create_challenge(
                            scan_id=scan_id,
                            team_id=team_id,
                            task_id=task_id,
                            prompt_hint=hint,
                            attempt=attempt,
                            max_attempts=max_attempts,
                            ttl_seconds=wait_ttl,
                        )
                        active_challenge_id = meta["challenge_id"]
                        if state_update_writer is not None:
                            try:
                                state_update_writer.update_state_with_meta(
                                    {"current": 5, "otp_challenge": meta}
                                )
                            except Exception:
                                pass

                        def _keep_page_alive() -> None:
                            try:
                                page.wait_for_timeout(500)
                            except Exception:
                                time.sleep(0.5)

                        otp_value = re.sub(
                            r"\s+",
                            "",
                            store.wait_for_otp(
                                active_challenge_id,
                                timeout_seconds=wait_ttl,
                                poll_interval=0.5,
                                is_cancelled=is_cancelled,
                                on_tick=_keep_page_alive,
                            ),
                        )
                    if not otp_value:
                        raise DastAuthError("OTP value could not be resolved")
                    all_submitted_otps.append(otp_value)

                    # Snapshot pre-OTP state right BEFORE filling OTP (NOT before 180s wait_for_otp)
                    # so analytics/CMP cookies written while waiting cannot mask a rejected OTP.
                    snap_origins = _snapshot_origins()
                    pre_cookies, pre_ls = _snapshot_browser_state(context, page, snap_origins)
                    pre_ss = _snapshot_session_storage(page)
                    pre_headers = dict(observed_auth_headers)
                    pre_otp_url = page.url or ""

                    _fill_otp_or_pin(page, auth.xpath_of_otp_field or "", otp_value, timeout_ms=min(timeout_ms, 20_000), allow_otp_fallbacks=True, clear_first=(attempt > 1))
                    try:
                        page.wait_for_timeout(250)
                    except Exception:
                        pass
                    submit_xpath = (auth.xpath_of_submit_button or "").strip()

                    def _check_auto_submitted() -> bool:
                        return _otp_auto_submitted(
                            page,
                            context,
                            origin=origin,
                            target_url=target_url,
                            login_url=auth.login_url,
                            pre_otp_url=pre_otp_url,
                            indicator=indicator,
                            pre_cookies=pre_cookies,
                            pre_ls=pre_ls,
                            pre_ss=pre_ss,
                            pre_headers=pre_headers,
                            observed_auth_headers=observed_auth_headers,
                            otp_xpath=auth.xpath_of_otp_field or "",
                            submit_xpath=submit_xpath,
                            mpin_xpath=(auth.xpath_of_mpin_field or "") if has_mpin else "",
                            cookie_origins=_snapshot_origins(),
                        )

                    auto_submitted = _check_auto_submitted()
                    if not auto_submitted and submit_xpath:
                        # Async auto-submit portals (e.g. CholaOne Flutter) detach or disable Verify
                        # immediately on digit 6 while showing "Verifying OTP..." before /dashboard
                        # mounts. Wait through grace_deadline (1.5s) and skip clicking while disabled/busy.
                        grace_deadline = time.monotonic() + 1.5
                        poll_deadline = time.monotonic() + min(max(timeout_ms / 1000.0, 2.0), 10.0)
                        submit_ready = False
                        while True:
                            if _check_auto_submitted():
                                auto_submitted = True
                                break
                            attached_now = _is_xpath_attached_visible(page, submit_xpath)
                            disabled_now = False
                            if attached_now:
                                try:
                                    disabled_now = _is_locator_disabled_or_busy(
                                        page.locator(f"xpath={submit_xpath}").first
                                    )
                                except Exception:
                                    disabled_now = False
                            now = time.monotonic()
                            if attached_now and not disabled_now and now >= grace_deadline:
                                submit_ready = True
                                break
                            if now >= poll_deadline:
                                submit_ready = attached_now and not disabled_now
                                break
                            try:
                                page.wait_for_timeout(250)
                            except Exception:
                                break

                        if not auto_submitted and submit_ready:
                            # Final guard: if Verify flipped to disabled/busy just before click,
                            # wait briefly for auto-submit completion instead of double-submitting.
                            try:
                                btn_loc = page.locator(f"xpath={submit_xpath}").first
                                if _is_locator_disabled_or_busy(btn_loc):
                                    busy_deadline = time.monotonic() + 3.0
                                    while time.monotonic() < busy_deadline:
                                        if _check_auto_submitted():
                                            auto_submitted = True
                                            break
                                        if not _is_locator_disabled_or_busy(btn_loc):
                                            break
                                        page.wait_for_timeout(200)
                                    if not auto_submitted and _is_locator_disabled_or_busy(btn_loc):
                                        submit_ready = False
                            except Exception:
                                pass

                        if not auto_submitted and submit_ready:
                            try:
                                _click_xpath_resilient(
                                    page, submit_xpath, timeout_ms=min(timeout_ms, 8_000)
                                )
                            except Exception as click_exc:
                                settle_deadline = time.monotonic() + 8.0
                                while time.monotonic() < settle_deadline:
                                    if _check_auto_submitted():
                                        auto_submitted = True
                                        break
                                    try:
                                        page.wait_for_timeout(250)
                                    except Exception:
                                        break
                                if not auto_submitted:
                                    diag = _otp_diag_summary(
                                        page,
                                        otp_xpath=auth.xpath_of_otp_field or "",
                                        submit_xpath=submit_xpath,
                                        secrets=all_submitted_otps
                                        + [auth.mpin or "", auth.totp_secret or ""]
                                        + list(observed_auth_headers.values()),
                                    )
                                    console.print(
                                        f"[DAST OTP] submit click failed without auto-submit: {type(click_exc).__name__} ({diag})"
                                    )
                                    cur_url = page.url or ""
                                    if (
                                        attempt < max_attempts
                                        and otp_source in ("interactive", "totp")
                                        and (
                                            _is_login_redirect(target_url, cur_url, auth.login_url)
                                            or cur_url == pre_otp_url
                                        )
                                    ):
                                        _dismiss_error_dialog_best_effort(page)
                                        if store is not None and active_challenge_id:
                                            store.mark_result(active_challenge_id, "failed", "OTP not accepted")
                                        continue
                                    if isinstance(click_exc, DastAuthError):
                                        raise
                                    raise DastAuthError(
                                        f"OTP login control not clickable (xpath={submit_xpath[:160]}): {type(click_exc).__name__} [{diag}]"
                                    ) from None
                        elif not auto_submitted and not submit_ready:
                            diag = _otp_diag_summary(
                                page,
                                otp_xpath=auth.xpath_of_otp_field or "",
                                submit_xpath=submit_xpath,
                                secrets=all_submitted_otps
                                + [auth.mpin or "", auth.totp_secret or ""]
                                + list(observed_auth_headers.values()),
                            )
                            console.print(
                                f"[DAST OTP] submit control stayed detached/disabled without completing login: {diag}"
                            )
                            cur_url = page.url or ""
                            if (
                                attempt < max_attempts
                                and otp_source in ("interactive", "totp")
                                and (
                                    _is_login_redirect(target_url, cur_url, auth.login_url)
                                    or cur_url == pre_otp_url
                                )
                            ):
                                _dismiss_error_dialog_best_effort(page)
                                if store is not None and active_challenge_id:
                                    store.mark_result(active_challenge_id, "failed", "OTP not accepted")
                                continue
                            raise DastAuthError(
                                f"OTP login control not clickable (xpath={submit_xpath[:160]}): submit control detached without completing login [{diag}]"
                            )
                    elif not auto_submitted and not submit_xpath:
                        raise DastAuthError("OTP login click xpath is empty")

                    if not has_mpin:
                        _wait_after_submit(
                            page,
                            pre_otp_url,
                            timeout_ms=min(timeout_ms, 12_000),
                            target_url=target_url,
                            login_url=auth.login_url,
                            indicator=indicator,
                        )
                        cur_url = page.url or ""
                        post_cookies, post_ls = _snapshot_browser_state(context, page, _snapshot_origins())
                        post_ss = _snapshot_session_storage(page)
                        auth_changed = _auth_state_changed(
                            pre_cookies=pre_cookies,
                            post_cookies=post_cookies,
                            pre_ls=pre_ls,
                            post_ls=post_ls,
                            pre_ss=pre_ss,
                            post_ss=post_ss,
                            pre_headers=pre_headers,
                            post_headers=observed_auth_headers,
                            auth_storage_keys_only=True,
                        )
                        still_on_login = _is_login_redirect(target_url, cur_url, auth.login_url) or (
                            cur_url == pre_otp_url and _otp_field_still_present(page, auth.xpath_of_otp_field or "")
                        )
                        indicator_found = bool(indicator) and page_has_logged_in_indicator(page, indicator)
                        if still_on_login and not auth_changed and not indicator_found:
                            if attempt < max_attempts:
                                _dismiss_error_dialog_best_effort(page)
                                if store is not None and active_challenge_id:
                                    store.mark_result(active_challenge_id, "failed", "OTP not accepted")
                                continue
                            raise DastAuthError(
                                "OTP verification failed: incorrect or expired OTP (portal stayed on login screen)."
                            )
                    else:
                        # Wait briefly for MPIN step to mount or OTP screen to transition away.
                        # Allow Attempt 2 retry for interactive/TOTP even when has_mpin=True!
                        mpin_xp = (auth.xpath_of_mpin_field or "").strip()
                        mpin_wait_deadline = time.monotonic() + min(timeout_ms / 1000.0, 5.0)
                        mpin_appeared = False
                        otp_transitioned = False
                        while True:
                            if mpin_xp and _is_xpath_attached_visible(page, mpin_xp):
                                mpin_appeared = True
                                break
                            cur_url = page.url or ""
                            if not _otp_field_still_present(page, auth.xpath_of_otp_field or ""):
                                otp_transitioned = True
                                break
                            if indicator and page_has_logged_in_indicator(page, indicator):
                                otp_transitioned = True
                                break
                            if cur_url != pre_otp_url and not _is_login_redirect(target_url, cur_url, auth.login_url):
                                otp_transitioned = True
                                break
                            if time.monotonic() >= mpin_wait_deadline:
                                break
                            try:
                                page.wait_for_timeout(250)
                            except Exception:
                                break

                        if not mpin_appeared and not otp_transitioned:
                            cur_url = page.url or ""
                            post_cookies, post_ls = _snapshot_browser_state(context, page, _snapshot_origins())
                            post_ss = _snapshot_session_storage(page)
                            auth_changed = _auth_state_changed(
                                pre_cookies=pre_cookies,
                                post_cookies=post_cookies,
                                pre_ls=pre_ls,
                                post_ls=post_ls,
                                pre_ss=pre_ss,
                                post_ss=post_ss,
                                pre_headers=pre_headers,
                                post_headers=observed_auth_headers,
                                auth_storage_keys_only=True,
                            )
                            still_on_login = _is_login_redirect(target_url, cur_url, auth.login_url) or (
                                cur_url == pre_otp_url and _otp_field_still_present(page, auth.xpath_of_otp_field or "")
                            )
                            indicator_found = bool(indicator) and page_has_logged_in_indicator(page, indicator)
                            if still_on_login and not auth_changed and not indicator_found:
                                if attempt < max_attempts:
                                    _dismiss_error_dialog_best_effort(page)
                                    if store is not None and active_challenge_id:
                                        store.mark_result(active_challenge_id, "failed", "OTP not accepted")
                                    continue
                                raise DastAuthError(
                                    "OTP verification failed: incorrect or expired OTP (portal stayed on login screen)."
                                )
                    break

                # Step 4 (optional): Post-OTP MPIN step — NEVER fall back to OTP selectors!
                if has_mpin and auth.xpath_of_mpin_field:
                    _fill_otp_or_pin(
                        page,
                        auth.xpath_of_mpin_field,
                        (auth.mpin or "").strip(),
                        timeout_ms=min(timeout_ms, 20_000),
                        allow_otp_fallbacks=False,
                    )
                    pre_mpin_url = page.url or ""
                    if auth.xpath_of_mpin_submit_button and auth.xpath_of_mpin_submit_button.strip():
                        _click_xpath_resilient(
                            page, auth.xpath_of_mpin_submit_button, timeout_ms=timeout_ms
                        )
                    _wait_after_submit(
                        page,
                        pre_mpin_url,
                        timeout_ms=min(timeout_ms, 12_000),
                        target_url=target_url,
                        login_url=auth.login_url,
                        indicator=indicator,
                    )

                # Allow slow Flutter post-login hydration (/verify_otp + /bff_api/session/init -> /#/dashboard)
                # to finish writing storage and navigating before capturing cookies/storage/post_login_url.
                hydration_deadline = time.monotonic() + min(timeout_ms / 1000.0, 8.0)
                last_hydration_a11y = 0.0
                while True:
                    cur_url_h = page.url or ""
                    still_on_login_h = _is_login_redirect(target_url, cur_url_h, auth.login_url)
                    ind_ready = (not indicator) or page_has_logged_in_indicator(page, indicator)
                    if not still_on_login_h and ind_ready:
                        break
                    now_h = time.monotonic()
                    if now_h >= hydration_deadline:
                        break
                    if (now_h - last_hydration_a11y) >= 2.0:
                        last_hydration_a11y = now_h
                        try:
                            rem_ms = max(400, min(2_000, int((hydration_deadline - time.monotonic()) * 1000)))
                            enable_assistive_login_surface(page, timeout_ms=rem_ms)
                        except Exception:
                            pass
                    try:
                        page.wait_for_timeout(350)
                    except Exception:
                        break

                final_url = page.url or ""
                # Handle HTTP -> HTTPS upgrade and apex <-> www. same-site redirect on final URL
                # (never permitting HTTPS -> HTTP downgrade) so Secure cookies & LS use the final origin.
                p_orig = urllib.parse.urlparse(origin)
                p_final = urllib.parse.urlparse(final_url)
                orig_scheme = (p_orig.scheme or "").lower()
                final_scheme = (p_final.scheme or "").lower()
                scheme_ok = (orig_scheme == final_scheme) or (orig_scheme == "http" and final_scheme == "https")
                if (
                    final_url
                    and scheme_ok
                    and _is_apex_www_pair(p_orig.hostname or "", p_final.hostname or "")
                ):
                    origin = _origin_of(final_url)

                pw_cookies = context.cookies(_cookie_scope_urls(page, [origin]))
                ls = page.evaluate("() => Object.assign({}, window.localStorage)") or {}
                ss = page.evaluate("() => Object.assign({}, window.sessionStorage)") or {}
            finally:
                browser.close()
    except DastAuthError as auth_err:
        if store is not None and active_challenge_id:
            try:
                store.mark_result(active_challenge_id, "failed", str(auth_err))
            except Exception:
                pass
        raise
    except Exception as exc:
        safe_msg = _scrub_secrets(
            str(exc), *all_submitted_otps, auth.mpin, auth.totp_secret, *observed_auth_headers.values()
        )[:240]
        if store is not None and active_challenge_id:
            try:
                store.mark_result(active_challenge_id, "failed", f"{type(exc).__name__}: {safe_msg}")
            except Exception:
                pass
        raise DastAuthError(f"OTP login failed during browser flow: {type(exc).__name__}: {safe_msg}") from None

    creds = [c for c in (*all_submitted_otps, auth.mpin, auth.totp_secret) if c and str(c).strip()]
    post_login_url: str | None = None
    if (
        final_url
        and _normalized_origin_tuple(final_url) in _allowed_origin_keys(origin, target_url)
        and not _is_login_redirect(target_url, final_url, auth.login_url)
    ):
        post_login_url = final_url
    session = CapturedSession(
        origin=origin,
        cookie_header=_merge_cookies("", pw_cookies),
        extra_headers=observed_auth_headers,
        local_storage={str(k): str(v) for k, v in ls.items()} if isinstance(ls, dict) else {},
        session_storage={str(k): str(v) for k, v in ss.items()} if isinstance(ss, dict) else {},
        credential_secrets=creds,
        post_login_url=post_login_url,
        challenge_id=active_challenge_id,
    )
    if not session.has_material():
        if store is not None and active_challenge_id:
            try:
                store.mark_result(active_challenge_id, "failed", "No session material captured")
            except Exception:
                pass
        raise DastAuthError(
            "OTP login failed: no session cookie, Authorization header, or browser storage was "
            f"established (final URL: {final_url or 'unknown'})."
        )
    safe_post_route = _sanitize_url_for_log(post_login_url) if post_login_url else ""
    console.print(
        f"OTP login completed (cookies={'yes' if session.cookie_header else 'no'}, "
        f"headers={list(session.extra_headers.keys())}, localStorage_keys={len(session.local_storage)}, "
        f"sessionStorage_keys={len(session.session_storage)}, post_login_route={safe_post_route or 'none'})",
        style="bold green",
    )
    return session


_PASSWORD_USERNAME_AUTO_SELECTORS: tuple[str, ...] = (
    'input[autocomplete="username"]',
    'input[type="email"]',
    'input[name*="userid" i]',
    'input[id*="userid" i]',
    'input[name*="user" i]:not([type="hidden"]):not([type="password"])',
    'input[id*="user" i]:not([type="hidden"]):not([type="password"])',
    'input[name*="login" i]:not([type="hidden"]):not([type="password"])',
    'input[id*="login" i]:not([type="hidden"]):not([type="password"])',
    'input[name*="email" i]:not([type="hidden"]):not([type="password"])',
    'input[id*="email" i]:not([type="hidden"]):not([type="password"])',
    'input[name*="uid" i]:not([type="hidden"]):not([type="password"])',
    'input[id*="uid" i]:not([type="hidden"]):not([type="password"])',
    'input[placeholder*="user" i]:not([type="hidden"]):not([type="password"])',
    'input[placeholder*="id" i]:not([type="hidden"]):not([type="password"])',
    'input[placeholder*="email" i]:not([type="hidden"]):not([type="password"])',
    'input[placeholder*="login" i]:not([type="hidden"]):not([type="password"])',
    'form:has(input[type="password"]) input[type="text"]',
    'form:has(input[type="password"]) input:not([type])',
    'input[type="text"]',
    'input:not([type])',
    'flt-semantics[role="textbox"]',
)

_PASSWORD_FIELD_AUTO_SELECTORS: tuple[str, ...] = (
    'input[type="password"]',
    'input[autocomplete="current-password"]',
    'input[name*="pass" i]:not([type="hidden"])',
    'input[id*="pass" i]:not([type="hidden"])',
    'input[placeholder*="pass" i]:not([type="hidden"])',
    'flt-semantics[role="textbox"][aria-label*="pass" i]',
)

_PASSWORD_SUBMIT_AUTO_SELECTORS: tuple[str, ...] = (
    'form:has(input[type="password"]) button[type="submit"]',
    'form:has(input[type="password"]) input[type="submit"]',
    'button[type="submit"]',
    'input[type="submit"]',
    'xpath=//*[@role="button" or self::button or self::a or self::input[@type="button"]]['
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"log in") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"login") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"sign in") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"signin") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"submit") or '
    'contains(translate(normalize-space(.),"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"continue") or '
    'contains(translate(@value,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"log in") or '
    'contains(translate(@value,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"login") or '
    'contains(translate(@value,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"sign in") or '
    'contains(translate(@value,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"submit") or '
    'contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"log in") or '
    'contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"login") or '
    'contains(translate(@aria-label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"sign in")'
    ']',
)


def _resolve_password_locator(
    page: Any,
    explicit_xpath: str | None,
    fallback_selectors: tuple[str, ...],
    *,
    timeout_ms: int,
    label: str,
) -> Any | None:
    """Resolve explicit XPath strictly, or auto-detect standard login controls when XPath is blank."""
    raw_xp = (explicit_xpath or "").strip()
    deadline = time.monotonic() + max(500, int(timeout_ms)) / 1000.0
    if raw_xp:
        while time.monotonic() < deadline:
            for root in _click_roots(page):
                try:
                    loc = root.locator(f"xpath={raw_xp}")
                    cnt = loc.count()
                    for idx in range(min(cnt, 5)):
                        cand = loc.nth(idx)
                        if not _is_locator_hidden(cand):
                            return cand
                except Exception:
                    continue
            try:
                page.wait_for_timeout(200)
            except Exception:
                break
        raise DastAuthError(
            f"Password login {label} field not found or hidden (xpath={raw_xp[:160]})."
        )

    while time.monotonic() < deadline:
        for root in _click_roots(page):
            for sel in fallback_selectors:
                try:
                    loc = root.locator(sel)
                    cnt = loc.count()
                    for idx in range(min(cnt, 5)):
                        cand = loc.nth(idx)
                        if not _is_locator_hidden(cand) and not _is_locator_disabled_or_busy(cand):
                            return cand
                except Exception:
                    continue
        try:
            page.wait_for_timeout(200)
        except Exception:
            break
    return None


def _fill_locator_resilient(page: Any, target: Any, value: str, *, timeout_ms: int) -> None:
    """Fill an input or Flutter/SPA textbox with native fill -> keyboard -> JS setter fallback."""
    per_ms = max(800, min(int(timeout_ms), 5_000))
    try:
        target.fill(value, timeout=per_ms)
        return
    except Exception:
        pass
    try:
        _click_locator_resilient(target, budget_ms=min(per_ms, 2_000))
        try:
            target.focus(timeout=min(per_ms, 1_500))
        except Exception:
            pass
        try:
            page.keyboard.press("Control+a")
            page.keyboard.press("Backspace")
        except Exception:
            pass
        page.keyboard.type(value, delay=15)
        return
    except Exception:
        pass
    target.evaluate(
        """(el, val) => {
            el.focus();
            const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
            if (proto && proto.set && el.tagName === 'INPUT') {
                proto.set.call(el, val);
            } else if ('value' in el) {
                el.value = val;
            }
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }""",
        value,
    )


def _has_visible_password_input(page: Any) -> bool:
    """True when a visible password input is still rendered (indicates page is still a login wall)."""
    for root in _click_roots(page):
        try:
            loc = root.locator('input[type="password"]')
            cnt = loc.count()
            for idx in range(min(cnt, 4)):
                if not _is_locator_hidden(loc.nth(idx)):
                    return True
        except Exception:
            continue
    return False


def _adopt_application_popup(
    context: Any,
    page: Any,
    *,
    allowed_origin_keys: set[tuple[str, str, int]],
    timeout_ms: int,
) -> Any:
    """Use the application window when login opens one.

    The Pine Labs agent portal leaves the original tab on a "you are logged in,
    the application is in the popup" notice and puts the authenticated UI in a
    second window. Scanning the notice page never sees that UI.
    """
    deadline = time.monotonic() + min(max(int(timeout_ms), 1000) / 1000.0, 8.0)
    while time.monotonic() < deadline:
        chosen = None
        for candidate in list(getattr(context, "pages", []) or []):
            if candidate is page:
                continue
            try:
                if candidate.is_closed():
                    continue
                url = candidate.url or ""
            except Exception:
                continue
            if not url.startswith("http"):
                continue
            if _normalized_origin_tuple(url) not in allowed_origin_keys:
                continue
            if _route_looks_like_login(url) or _route_looks_like_logout(url):
                continue
            chosen = candidate
        if chosen is not None:
            try:
                chosen.set_default_timeout(timeout_ms)
            except Exception:
                pass
            try:
                chosen.wait_for_load_state("domcontentloaded", timeout=min(int(timeout_ms), 5_000))
            except Exception:
                pass
            return chosen
        try:
            page.wait_for_timeout(250)
        except Exception:
            break
    return page


def _collect_rendered_pages(
    page: Any,
    rendered_html: dict[str, str],
    rendered_headers: dict[str, dict[str, str]],
    document_headers: dict[str, dict[str, str]],
    *,
    max_pages: int,
) -> None:
    """Save the open authenticated pages. Do not fetch them again afterwards."""

    def _store(current: Any) -> bool:
        try:
            url = current.url or ""
        except Exception:
            return False
        if not url.startswith("http") or _route_looks_like_logout(url) or _route_looks_like_login(url):
            return False
        key = _page_key(url)
        try:
            html = current.content() or ""
        except Exception:
            return False
        if not html.strip():
            return False
        rendered_html[key] = html
        if key in document_headers:
            rendered_headers[key] = document_headers[key]
        return True

    if not _store(page):
        return
    seen = set(rendered_html)
    labels: list[str] = []
    try:
        raw_labels = page.eval_on_selector_all(
            "a",
            "els => els.map(e => (e.innerText || '').trim()).filter(Boolean)",
        )
    except Exception:
        raw_labels = []
    for label in raw_labels or []:
        text = " ".join(str(label).split())
        low = text.lower()
        if not text or text in labels:
            continue
        if any(tok in low for tok in ("signout", "sign out", "logout", "log off", "logoff")):
            continue
        if len(text) > 40:
            continue
        labels.append(text)
    for label in labels:
        if len(rendered_html) >= max_pages:
            break
        try:
            page.get_by_text(label, exact=True).first.click(timeout=3000)
            page.wait_for_timeout(700)
        except Exception:
            continue
        key = ""
        try:
            key = _page_key(page.url or "")
        except Exception:
            continue
        if key in seen:
            if key not in rendered_headers and key in document_headers:
                rendered_headers[key] = document_headers[key]
            continue
        if not _store(page):
            break
        seen.add(key)


def login_with_password_form(
    target_url: str,
    auth: AuthRequirements,
    *,
    egress_proxy: str,
    timeout_seconds: int = 60,
) -> CapturedSession:
    """Run a single-page username + password login in Chromium and return a reusable CapturedSession.

    Supports both explicit XPaths and automatic form-field detection when XPaths are omitted,
    preserves stateful query URLs (e.g. Apache Wicket ``tokenlogin?0``) and double-slash paths,
    and scrubs the password from every log/error/Nuclei artifact.
    """
    if not egress_proxy:
        raise DastAuthError("Password login cannot run without the scan's egress guard")
    if not auth.login_url:
        raise DastAuthError("login_url is required for password login")
    if not (auth.username and str(auth.username).strip()):
        raise DastAuthError("username is required for password login")
    if not (auth.password and str(auth.password)):
        raise DastAuthError("password is required for password login")

    from playwright.sync_api import sync_playwright

    origin = _origin_of(target_url)
    allowed_origin_keys = _allowed_origin_keys(target_url, auth.login_url) | _allowed_origin_keys(
        auth.login_url, target_url
    )
    timeout_ms = max(10_000, int(timeout_seconds) * 1000)
    observed_auth_headers: dict[str, str] = {}
    indicator = (auth.logged_in_indicator or "").strip()
    raw_password = str(auth.password)
    rendered_html: dict[str, str] = {}
    rendered_headers: dict[str, dict[str, Any]] = {}
    document_headers: dict[str, dict[str, Any]] = {}
    login_page_url: str | None = None
    login_page_html: str | None = None
    login_page_headers: dict[str, Any] | None = None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                context = browser.new_context(ignore_https_errors=False, user_agent=_USER_AGENT)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)

                def _capture_auth_hdr(obj: Any) -> None:
                    try:
                        if _normalized_origin_tuple(obj.url) not in allowed_origin_keys:
                            return
                        hdrs = obj.headers or {}
                        auth_val = hdrs.get("authorization")
                        if auth_val and "\r" not in auth_val and "\n" not in auth_val:
                            observed_auth_headers["Authorization"] = auth_val
                    except Exception:
                        pass

                page.on("request", _capture_auth_hdr)
                page.on("response", _capture_auth_hdr)

                def _remember_document(resp: Any) -> None:
                    try:
                        request = resp.request
                        if getattr(request, "resource_type", "") != "document":
                            return
                        key = _page_key(resp.url or "")
                        if not key:
                            return
                        hdr_map: dict[str, Any] = {}
                        set_cookies: list[str] = []
                        if hasattr(resp, "headers_array"):
                            try:
                                for item in resp.headers_array() or []:
                                    n = str(item.get("name") or "")
                                    v = item.get("value")
                                    if not n or v is None:
                                        continue
                                    if n.lower() == "set-cookie":
                                        set_cookies.append(str(v))
                                    else:
                                        hdr_map[n] = str(v)
                            except Exception:
                                hdr_map = {}
                        if not hdr_map:
                            hdr_map = {
                                str(name): str(value)
                                for name, value in (resp.headers or {}).items()
                                if name and value is not None
                            }
                        elif set_cookies:
                            hdr_map["Set-Cookie"] = set_cookies
                        document_headers[key] = hdr_map
                    except Exception:
                        pass

                def _watch_popup(new_page: Any) -> None:
                    try:
                        new_page.on("request", _capture_auth_hdr)
                        new_page.on("response", _capture_auth_hdr)
                        new_page.on("response", _remember_document)
                    except Exception:
                        pass

                page.on("response", _remember_document)
                context.on("page", _watch_popup)
                # Context-level listeners capture the very first document response of any popup
                # window (such as Home.action) before context.on("page") fires.
                try:
                    context.on("response", _remember_document)
                    context.on("request", _capture_auth_hdr)
                    context.on("response", _capture_auth_hdr)
                except Exception:
                    pass

                page.goto(auth.login_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
                except Exception:
                    page.wait_for_timeout(300)

                enable_assistive_login_surface(page, timeout_ms=min(timeout_ms, 4_000))

                def _snapshot_origins() -> list[str]:
                    origins_list = [origin]
                    for u in (auth.login_url or "", page.url or ""):
                        if u and _normalized_origin_tuple(u) in allowed_origin_keys:
                            orig_u = _origin_of(u)
                            if orig_u and orig_u not in origins_list:
                                origins_list.append(orig_u)
                    return origins_list

                pre_url = page.url or auth.login_url
                login_page_url = pre_url
                try:
                    login_page_html = page.content() or ""
                except Exception:
                    login_page_html = None
                login_page_headers = document_headers.get(_page_key(pre_url))
                pre_cookies, pre_ls = _snapshot_browser_state(context, page, _snapshot_origins())
                pre_ss = _snapshot_session_storage(page)
                pre_headers = dict(observed_auth_headers)

                user_loc = _resolve_password_locator(
                    page,
                    auth.xpath_of_username_field,
                    _PASSWORD_USERNAME_AUTO_SELECTORS,
                    timeout_ms=min(timeout_ms, 15_000),
                    label="username",
                )
                if user_loc is None:
                    raise DastAuthError(
                        "Password login could not auto-detect a visible username input; "
                        "provide xpath_of_username_field explicitly."
                    )
                _fill_locator_resilient(page, user_loc, str(auth.username).strip(), timeout_ms=timeout_ms)

                pass_loc = _resolve_password_locator(
                    page,
                    auth.xpath_of_password_field,
                    _PASSWORD_FIELD_AUTO_SELECTORS,
                    timeout_ms=min(timeout_ms, 15_000),
                    label="password",
                )
                if pass_loc is None:
                    raise DastAuthError(
                        "Password login could not auto-detect a visible password input; "
                        "provide xpath_of_password_field explicitly."
                    )
                _fill_locator_resilient(page, pass_loc, raw_password, timeout_ms=timeout_ms)

                submit_xp = (auth.xpath_of_submit_button or "").strip()
                submit_loc = _resolve_password_locator(
                    page,
                    submit_xp or None,
                    _PASSWORD_SUBMIT_AUTO_SELECTORS,
                    timeout_ms=min(timeout_ms, 8_000),
                    label="submit button",
                )
                if submit_loc is not None:
                    clicked = _click_locator_resilient(submit_loc, budget_ms=min(timeout_ms, 8_000))
                    if not clicked:
                        if submit_xp:
                            raise DastAuthError(
                                f"Password login submit control not clickable (xpath={submit_xp[:160]})."
                            )
                        pass_loc.press("Enter")
                else:
                    pass_loc.press("Enter")

                _wait_after_submit(
                    page,
                    pre_url,
                    timeout_ms=min(timeout_ms, 12_000),
                    target_url=target_url,
                    login_url=auth.login_url,
                    indicator=indicator,
                )
                page = _adopt_application_popup(
                    context,
                    page,
                    allowed_origin_keys=allowed_origin_keys,
                    timeout_ms=min(timeout_ms, 8_000),
                )

                # Allow SPA post-login hydration (JWT / storage / hash route) to settle.
                hydration_deadline = time.monotonic() + min(timeout_ms / 1000.0, 8.0)
                last_hydration_a11y = 0.0
                while True:
                    cur_url_h = page.url or ""
                    still_login_h = (
                        _route_key(cur_url_h) == _route_key(auth.login_url)
                        or _is_login_redirect(target_url, cur_url_h, auth.login_url)
                        or _has_visible_password_input(page)
                    )
                    ind_ready = (not indicator) or page_has_logged_in_indicator(page, indicator)
                    if not still_login_h and ind_ready:
                        break
                    now_h = time.monotonic()
                    if now_h >= hydration_deadline:
                        break
                    if (now_h - last_hydration_a11y) >= 2.0:
                        last_hydration_a11y = now_h
                        try:
                            rem_ms = max(400, min(2_000, int((hydration_deadline - time.monotonic()) * 1000)))
                            enable_assistive_login_surface(page, timeout_ms=rem_ms)
                        except Exception:
                            pass
                    try:
                        page.wait_for_timeout(350)
                    except Exception:
                        break

                final_url = page.url or ""
                p_orig = urllib.parse.urlparse(origin)
                p_final = urllib.parse.urlparse(final_url)
                orig_scheme = (p_orig.scheme or "").lower()
                final_scheme = (p_final.scheme or "").lower()
                scheme_ok = (orig_scheme == final_scheme) or (orig_scheme == "http" and final_scheme == "https")
                if (
                    final_url
                    and scheme_ok
                    and _is_apex_www_pair(p_orig.hostname or "", p_final.hostname or "")
                ):
                    origin = _origin_of(final_url)

                pw_cookies = context.cookies(_cookie_scope_urls(page, _snapshot_origins()))
                ls = page.evaluate("() => Object.assign({}, window.localStorage)") or {}
                ss = page.evaluate("() => Object.assign({}, window.sessionStorage)") or {}

                post_cookies = _merge_cookies("", pw_cookies)
                post_ls = {str(k): str(v) for k, v in ls.items()} if isinstance(ls, dict) else {}
                post_ss = {str(k): str(v) for k, v in ss.items()} if isinstance(ss, dict) else {}
                auth_changed = _auth_state_changed(
                    pre_cookies=pre_cookies,
                    post_cookies=post_cookies,
                    pre_ls=pre_ls,
                    post_ls=post_ls,
                    pre_ss=pre_ss,
                    post_ss=post_ss,
                    pre_headers=pre_headers,
                    post_headers=observed_auth_headers,
                )
                indicator_found = bool(indicator) and page_has_logged_in_indicator(page, indicator)
                still_on_login = (
                    _route_key(final_url) == _route_key(auth.login_url)
                    or _is_login_redirect(target_url, final_url, auth.login_url)
                    or _has_visible_password_input(page)
                )
                if still_on_login and not indicator_found:
                    if not auth_changed or _has_visible_password_input(page):
                        raise DastAuthError(
                            "Password login failed: portal remained on the login screen "
                            "(check username, password, or login form selectors)."
                        )
                if _route_looks_like_logout(final_url):
                    raise DastAuthError(
                        "Password login failed: the portal ended on a logout page "
                        "(authorization failed, or the account was signed out)."
                    )
                _collect_rendered_pages(
                    page,
                    rendered_html,
                    rendered_headers,
                    document_headers,
                    max_pages=8,
                )
            finally:
                browser.close()
    except DastAuthError:
        raise
    except Exception as exc:
        safe_msg = _scrub_secrets(str(exc), raw_password, *observed_auth_headers.values())[:240]
        raise DastAuthError(f"Password login failed during browser flow: {type(exc).__name__}: {safe_msg}") from None

    post_login_url: str | None = None
    if (
        final_url
        and _normalized_origin_tuple(final_url) in _allowed_origin_keys(origin, target_url)
        and _route_key(final_url) != _route_key(auth.login_url)
        and not _is_login_redirect(target_url, final_url, auth.login_url)
        and not _route_looks_like_login(final_url)
    ):
        post_login_url = final_url

    session = CapturedSession(
        origin=origin,
        cookie_header=post_cookies,
        extra_headers=observed_auth_headers,
        local_storage=post_ls,
        session_storage=post_ss,
        credential_secrets=[raw_password],
        post_login_url=post_login_url,
        rendered_html=rendered_html,
        rendered_headers=rendered_headers,
        login_page_url=login_page_url,
        login_page_html=login_page_html,
        login_page_headers=login_page_headers,
    )
    if not session.has_material():
        raise DastAuthError(
            "Password login failed: no session cookie, Authorization header, or browser storage was "
            f"established (final URL: {_sanitize_url_for_log(final_url) or 'unknown'})."
        )
    safe_post_route = _sanitize_url_for_log(post_login_url) if post_login_url else ""
    console.print(
        f"Password login completed (cookies={'yes' if session.cookie_header else 'no'}, "
        f"headers={list(session.extra_headers.keys())}, localStorage_keys={len(session.local_storage)}, "
        f"sessionStorage_keys={len(session.session_storage)}, post_login_route={safe_post_route or 'none'})",
        style="bold green",
    )
    return session


def _page_key(url: str) -> str:
    """Scheme, host, and path. One-time query tokens must not change the page identity."""
    parsed = urllib.parse.urlparse(url or "")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))


def _sanitize_url_for_log(url: str) -> str:
    """Return scheme://netloc/path[#safe-route] with query strings and fragment params stripped."""
    if not url:
        return ""
    parsed = urllib.parse.urlparse(url)
    base = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
    frag = (parsed.fragment or "").strip()
    if frag:
        # Strip SPA query params inside hash routes (e.g. #/dashboard?token=SECRET) and
        # drop OAuth/token key=value fragments (e.g. #access_token=SECRET).
        frag_route = frag.split("?", 1)[0].split("&", 1)[0]
        if frag_route and "=" not in frag_route:
            return f"{base}#{frag_route}"
    return base


def _route_key(url: str) -> str:
    """Normalized path + hash route (e.g. '/#/login' or '/login') for SPA/Flutter redirect detection."""
    parsed = urllib.parse.urlparse(url or "")
    path = (parsed.path or "").rstrip("/").lower()
    frag = (parsed.fragment or "").strip().lower()
    if frag:
        frag_norm = "/" + frag.lstrip("/")
        frag_norm = frag_norm.rstrip("/")
        return f"{path}#{frag_norm}"
    return path


def _has_hash_route(parsed: urllib.parse.ParseResult) -> bool:
    """Return True when the URL carries an active SPA hash route (e.g. '#/dashboard', '#!/home')."""
    raw_frag = (parsed.fragment or "").strip()
    return raw_frag.startswith("/") or raw_frag.startswith("!/")


def _is_login_redirect(check_url: str, final_url: str, login_url: str | None) -> bool:
    check_key = _route_key(check_url)
    final_key = _route_key(final_url)
    if final_key == check_key:
        return False
    p_final = urllib.parse.urlparse(final_url or "")
    final_path = (p_final.path or "").rstrip("/").lower()
    raw_frag = (p_final.fragment or "").strip()
    has_hash_route = _has_hash_route(p_final)
    final_frag = "/" + raw_frag.lstrip("!/").rstrip("/").lower()
    if login_url:
        login_key = _route_key(login_url)
        login_path = (urllib.parse.urlparse(login_url).path or "").rstrip("/").lower()
        if login_key and final_key == login_key:
            return True
        if (
            login_path
            and login_path != ""
            and final_path == login_path
            and not urllib.parse.urlparse(login_url).fragment
            and not has_hash_route
        ):
            return True
    # In hash-routed SPAs (Flutter/Angular/Vue), the hash fragment IS the active route while
    # the shell HTML path stays unchanged after login (e.g. /login#/dashboard). Only inspect
    # the shell path when no active hash route is present.
    candidates = (final_frag,) if has_hash_route else (final_path, final_frag)
    for candidate in candidates:
        if any(tok in candidate for tok in ("/login", "/signin", "/sign-in", "/otp", "/tokenlogin", "/logon")):
            return True
    return False


_COLLECT_ARIA_TEXT_JS = """() => {
    const out = [];
    const walk = (root) => {
        if (!root || !root.querySelectorAll) return;
        const nodes = root.querySelectorAll('[aria-label], flt-semantics, [role]');
        for (const el of nodes) {
            const label = el.getAttribute && el.getAttribute('aria-label');
            if (label) out.push(label);
            const txt = (el.textContent || '').trim();
            if (txt && txt.length <= 500) out.push(txt);
            if (el.shadowRoot) walk(el.shadowRoot);
        }
        const hosts = root.querySelectorAll('*');
        for (const el of hosts) {
            if (el.shadowRoot) walk(el.shadowRoot);
        }
    };
    walk(document);
    return out.join('\\n');
}"""

# Nuclei headless extractors read the script return value, not Playwright's aria tree.
# Flutter CanvasKit keeps dashboard labels in shadow roots / split semantics nodes, so
# outerHTML alone omits text that verify_session already matched (Loan Application Status).
_PAGE_EXTRACT_JS = """() => {
    const html = document.documentElement ? document.documentElement.outerHTML : '';
    const extra = [];
    const walk = (root) => {
        if (!root || !root.querySelectorAll) return;
        let nodes;
        try { nodes = root.querySelectorAll('[aria-label], flt-semantics, [role]'); }
        catch (e) { nodes = []; }
        for (const el of nodes) {
            const label = el.getAttribute && el.getAttribute('aria-label');
            if (label) extra.push(label);
            const txt = (el.textContent || '').trim();
            if (txt && txt.length <= 500) extra.push(txt);
            if (el.shadowRoot) walk(el.shadowRoot);
        }
        let hosts;
        try { hosts = root.querySelectorAll('*'); }
        catch (e) { hosts = []; }
        for (const el of hosts) {
            if (el.shadowRoot) walk(el.shadowRoot);
        }
    };
    try { walk(document); } catch (e) {}
    return html + '\\n<!-- dast-a11y-text -->\\n' + extra.join('\\n');
}"""


def _a11y_snapshot_text(node: Any) -> str:
    """Flatten Playwright accessibility.snapshot() names for substring indicator checks."""
    if not isinstance(node, dict):
        return ""
    parts: list[str] = []
    name = node.get("name")
    if isinstance(name, str) and name.strip():
        parts.append(name)
    for child in node.get("children") or ():
        chunk = _a11y_snapshot_text(child)
        if chunk:
            parts.append(chunk)
    return "\n".join(parts)


def page_has_logged_in_indicator(page: Any, indicator: str) -> bool:
    """True when *indicator* is visible via HTML, rendered text, DOM aria-labels, or a11y tree."""
    needle = (indicator or "").strip()
    if not needle:
        return False
    needle_l = needle.lower()

    try:
        html = re.sub(
            r"<(script|style)\b[^>]*>.*?</\1>",
            " ",
            page.content() or "",
            flags=re.IGNORECASE | re.DOTALL,
        ).lower()
        if needle_l in html:
            return True
    except Exception:
        pass

    for sel in ("body", "flt-semantics-host", "flt-glass-pane", "html"):
        try:
            # Never wait 60s default_timeout on absent Flutter tags (e.g. non-Flutter pages).
            loc_fn = getattr(page, "locator", None)
            if callable(loc_fn) and loc_fn(sel).count() == 0:
                continue
            try:
                text = (page.inner_text(sel, timeout=500) or "").lower()
            except TypeError:
                text = (page.inner_text(sel) or "").lower()
            if needle_l in text:
                return True
        except Exception:
            continue

    try:
        if page.get_by_text(needle, exact=False).count() > 0:
            return True
    except Exception:
        pass

    # Playwright 1.58+ removed page.accessibility.snapshot(); walk DOM aria-labels & shadow roots.
    try:
        aria_blob = page.evaluate(_COLLECT_ARIA_TEXT_JS)
        if isinstance(aria_blob, str) and needle_l in aria_blob.lower():
            return True
    except Exception:
        pass

    try:
        a11y = getattr(page, "accessibility", None)
        if a11y is not None:
            snap = a11y.snapshot()
            if snap and needle_l in _a11y_snapshot_text(snap).lower():
                return True
    except Exception:
        pass

    return False


def _visible_text_hint(page: Any, session: CapturedSession) -> str:
    """Short scrubbed aria/text sample for DAST_AUTH_TEXT_DEBUG verify misses. Empty in production."""
    try:
        blob = page.evaluate(_COLLECT_ARIA_TEXT_JS) or ""
    except Exception:
        return ""
    if not isinstance(blob, str) or not blob.strip():
        return ""
    lines: list[str] = []
    seen: set[str] = set()
    for raw in blob.splitlines():
        text = " ".join(raw.split())
        if not text or len(text) > 90:
            continue
        if sum(ch.isdigit() for ch in text) >= 6:
            continue
        lowered = text.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        lines.append(text)
        if len(lines) >= 12:
            break
    if not lines:
        return ""
    hint = " Visible text: " + " | ".join(lines)
    try:
        hint = session.scrub_auth_error(hint)
    except Exception:
        pass
    return hint[:500]


def _pin_auth_login_cdn(egress: ScanEgress) -> None:
    """Best-effort pin of Flutter/CMP CDN hosts for Chromium CONNECT during auth verify."""
    try:
        egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)
    except Exception:
        pass


def _format_origin(scheme: str, host: str, port: int) -> str:
    """Format a normalized (scheme, host, port) tuple into a browser window.location.origin string."""
    if scheme not in ("http", "https") or not host:
        return ""
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    return f"{scheme}://{host_fmt}" if port == default_port else f"{scheme}://{host_fmt}:{port}"


def _allowed_storage_origins(session: CapturedSession) -> list[str]:
    """Browser origins permitted to receive session storage (exact origin + HTTP->HTTPS upgrade)."""
    scheme, host, port = _normalized_origin_tuple(session.origin)
    primary = _format_origin(scheme, host, port)
    if not primary:
        return []
    origins = [primary]
    # Permit HTTP -> HTTPS upgrade on same host (e.g. Session Import given http:// that 301s to https://),
    # while NEVER allowing HTTPS -> HTTP downgrade.
    if scheme == "http" and port == 80:
        upgraded = _format_origin("https", host, 443)
        if upgraded and upgraded not in origins:
            origins.append(upgraded)
    return origins


def _allowed_origin_keys(target_url: str, session_origin: str | None) -> set[tuple[str, str, int]]:
    """Origin tuples permitted for target_url, including HTTP -> HTTPS upgrade and apex <-> www. same-site."""
    t_key = _normalized_origin_tuple(target_url)
    keys = {t_key}
    if t_key[0] == "http" and t_key[2] == 80 and t_key[1]:
        keys.add(("https", t_key[1], 443))
    t_peer = _apex_www_peer(t_key[1])
    if t_peer and t_key[0] in ("http", "https"):
        keys.add((t_key[0], t_peer, t_key[2]))
        if t_key[0] == "http" and t_key[2] == 80:
            keys.add(("https", t_peer, 443))
    if session_origin:
        s_key = _normalized_origin_tuple(session_origin)
        if s_key in keys:
            keys.add(s_key)
        elif (
            s_key[0] == "https"
            and t_key[0] == "http"
            and _is_apex_www_pair(t_key[1], s_key[1])
        ):
            keys.add(s_key)
        elif s_key[0] == t_key[0] and _is_apex_www_pair(t_key[1], s_key[1]):
            keys.add(s_key)
    return keys


def _playwright_storage_state(session: CapturedSession) -> dict[str, Any] | None:
    """Build native Playwright storage_state for one-shot Chromium localStorage seeding.

    Unlike context.add_init_script(), Playwright storage_state writes localStorage directly
    into the browser origin's storage database before first navigation — so secrets are never
    injected into third-party iframe JS contexts, and an app logout calling localStorage.clear()
    is never undone on subsequent redirects. Ephemeral single-tab lock keys are stripped.
    """
    filtered = _filter_storage_for_seed(session.local_storage)
    if not filtered:
        return None
    origins = _allowed_storage_origins(session)
    if not origins:
        return None
    items = [{"name": k, "value": v} for k, v in filtered.items()]
    return {
        "cookies": [],
        "origins": [{"origin": o, "localStorage": items} for o in origins],
    }


def _origin_init_storage_js(session: CapturedSession) -> str:
    """Origin-scoped init script for sessionStorage only (localStorage uses native storage_state).

    Guards on exact normalized window.location.origin (including IPv6 brackets and HTTP->HTTPS
    upgrade), skips login routes, omits ephemeral single-tab lock keys, and runs only when
    sessionStorage is empty so logout/clear and in-app state updates are never overwritten.
    """
    filtered = _filter_storage_for_seed(session.session_storage)
    if not filtered:
        return ""
    origins = _allowed_storage_origins(session)
    if not origins:
        return ""
    lines = [
        f"window.sessionStorage.setItem({json.dumps(k)}, {json.dumps(v)});"
        for k, v in filtered.items()
    ]
    body = "\n    ".join(lines)
    return (
        "(() => {\n"
        "  try {\n"
        f"    const allowed = {json.dumps(origins)};\n"
        "    if (!allowed.includes(window.location.origin)) return;\n"
        "    const hash = (window.location.hash || '');\n"
        "    const path = (window.location.pathname || '').toLowerCase();\n"
        "    const hashRoute = hash.startsWith('#/') || hash.startsWith('#!/');\n"
        "    const route = hashRoute ? hash.replace(/^#!?/, '').toLowerCase() : path;\n"
        "    if (/(?:^|\\/)(login|signin|sign-in|otp)(?:$|[/?#&])/.test(route)) return;\n"
        "    if (window.sessionStorage.length > 0) return;\n"
        f"    {body}\n"
        "  } catch (e) {}\n"
        "})();\n"
    )


def _select_session_check_url(
    target_url: str,
    auth: AuthRequirements,
    session: CapturedSession,
) -> str:
    """Choose the URL used to verify an established session.

    Precedence:
      1. Explicit auth.session_check_url (always honoured verbatim).
      2. Captured session.post_login_url when target_url is the bare origin/root
         entry point (with no query string) or the same path without a query/hash
         while post_login_url landed on a same-origin (or HTTP->HTTPS upgraded)
         SPA hash route (e.g. ``/#/dashboard``). Many SPAs (including Flutter web
         shells) unconditionally redirect ``/`` to ``/#/login`` via their splash
         screen even when authenticated.
      3. target_url.
    """
    explicit = (auth.session_check_url or "").strip()
    if explicit:
        return explicit
    post_login = (session.post_login_url or "").strip()
    allowed_keys = _allowed_origin_keys(target_url, session.origin)
    if (
        post_login
        and _normalized_origin_tuple(post_login) in allowed_keys
        and not _is_login_redirect(target_url, post_login, auth.login_url)
    ):
        p_target = urllib.parse.urlparse(target_url)
        p_post = urllib.parse.urlparse(post_login)
        has_target_query = bool((p_target.query or "").strip())
        target_is_root = (
            (p_target.path or "").rstrip("/") == ""
            and not has_target_query
            and not (p_target.fragment or "").strip()
        )
        post_is_hash_child = (
            bool((p_post.fragment or "").strip())
            and not has_target_query
            and not (p_target.fragment or "").strip()
            and (p_post.path or "").rstrip("/") == (p_target.path or "").rstrip("/")
        )
        target_is_login = (
            _route_looks_like_login(target_url)
            or (bool(auth.login_url) and _route_key(target_url) == _route_key(auth.login_url))
        )
        if target_is_root or post_is_hash_child or target_is_login:
            return post_login
    return target_url


def _verify_session_browser(
    session: CapturedSession,
    check_url: str,
    login_url: str | None,
    indicator: str | None,
    *,
    egress_proxy: str,
    timeout_seconds: int = 25,
) -> None:
    from playwright.sync_api import sync_playwright

    timeout_ms = max(10_000, int(timeout_seconds) * 1000)
    safe_check_url = _sanitize_url_for_log(check_url)
    found_indicator = False
    has_login_wall = False
    miss_hint = ""
    verify_allowed_keys = _allowed_origin_keys(check_url, session.origin)
    refreshed_auth_headers: dict[str, str] = {}
    refreshed_cookies: list[dict[str, Any]] = []
    refreshed_ls: dict[str, str] = {}
    refreshed_ss: dict[str, str] = {}

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                ctx_kwargs: dict[str, Any] = {
                    "ignore_https_errors": False,
                    "user_agent": _USER_AGENT,
                }
                storage_state = _playwright_storage_state(session)
                if storage_state is not None:
                    ctx_kwargs["storage_state"] = storage_state
                context = browser.new_context(**ctx_kwargs)
                _install_same_origin_headers(context, session.origin, session.extra_headers)
                pw_cookies = session.playwright_cookies()
                if pw_cookies:
                    context.add_cookies(pw_cookies)
                init_js = _origin_init_storage_js(session)
                if init_js:
                    # Seed sessionStorage synchronously before any page/SPA script boots.
                    context.add_init_script(init_js)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)

                def _on_verify_request(req: Any) -> None:
                    try:
                        if _normalized_origin_tuple(req.url) not in verify_allowed_keys:
                            return
                        hdrs = req.headers or {}
                        auth_val = hdrs.get("authorization")
                        if auth_val and "\r" not in auth_val and "\n" not in auth_val:
                            refreshed_auth_headers["Authorization"] = auth_val
                    except Exception:
                        pass

                def _on_verify_response(resp_obj: Any) -> None:
                    try:
                        if _normalized_origin_tuple(resp_obj.url) not in verify_allowed_keys:
                            return
                        hdrs = resp_obj.headers or {}
                        auth_val = hdrs.get("authorization")
                        if auth_val and "\r" not in auth_val and "\n" not in auth_val:
                            refreshed_auth_headers["Authorization"] = auth_val
                    except Exception:
                        pass

                page.on("request", _on_verify_request)
                page.on("response", _on_verify_response)

                resp = page.goto(check_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=6_000)
                except Exception:
                    page.wait_for_timeout(800)
                # Flutter Session Import / OTP verify needs semantics tree for Welcome / EMI text.
                try:
                    enable_assistive_login_surface(page, timeout_ms=min(3_000, timeout_ms))
                except Exception:
                    pass
                status_code = resp.status if resp is not None else 0
                final_url = page.url or check_url
                if indicator:
                    # Honor full timeout_seconds (NOT capped at 12s) and periodically re-enable
                    # Flutter semantics (~2.5s) while flt-semantics is absent or indicator unmatched.
                    poll_deadline = time.monotonic() + (timeout_ms / 1000.0)
                    last_a11y_attempt = time.monotonic()
                    while True:
                        found_indicator = page_has_logged_in_indicator(page, indicator)
                        final_url = page.url or check_url
                        if found_indicator or _is_login_redirect(check_url, final_url, login_url):
                            break
                        now = time.monotonic()
                        if now >= poll_deadline:
                            break
                        if (now - last_a11y_attempt) >= 2.5:
                            last_a11y_attempt = now
                            try:
                                # Keep unlocking semantics until the indicator appears. A partial
                                # flt-semantics tree (shell only) used to stop the retry, so the
                                # dashboard greeting never materialized on Session Import.
                                rem_ms = max(400, min(2_000, int((poll_deadline - time.monotonic()) * 1000)))
                                enable_assistive_login_surface(page, timeout_ms=rem_ms)
                            except Exception:
                                pass
                        try:
                            page.wait_for_timeout(400)
                        except Exception:
                            break
                if (
                    indicator
                    and not found_indicator
                    and os.environ.get("DAST_AUTH_TEXT_DEBUG", "").strip().lower() in {"1", "true", "yes"}
                ):
                    miss_hint = _visible_text_hint(page, session)

                if not indicator:
                    has_login_wall = _has_visible_password_input(page)

                # Capture post-hydration cookies & storage before closing browser;
                # merge onto session ONLY after verification checks succeed below.
                cookie_origins = _allowed_storage_origins(session) or [session.origin]
                if final_url and _normalized_origin_tuple(final_url) in verify_allowed_keys:
                    final_orig = _origin_of(final_url)
                    if final_orig and final_orig not in cookie_origins:
                        cookie_origins = [*cookie_origins, final_orig]
                try:
                    refreshed_cookies = context.cookies(_cookie_scope_urls(page, cookie_origins))
                except Exception:
                    refreshed_cookies = []
                try:
                    if _normalized_origin_tuple(page.url or "") in verify_allowed_keys:
                        raw_ls = page.evaluate("() => Object.assign({}, window.localStorage)") or {}
                        if isinstance(raw_ls, dict):
                            refreshed_ls = {str(k): str(v) for k, v in raw_ls.items()}
                        raw_ss = page.evaluate("() => Object.assign({}, window.sessionStorage)") or {}
                        if isinstance(raw_ss, dict):
                            refreshed_ss = {str(k): str(v) for k, v in raw_ss.items()}
                except Exception:
                    pass
            finally:
                browser.close()
    except DastAuthError:
        raise
    except Exception as exc:
        safe_msg = session.scrub_auth_error(str(exc))[:200]
        raise DastAuthError(
            f"Session verification failed in browser for {safe_check_url}: {type(exc).__name__}: {safe_msg}"
        ) from None

    safe_final_url = _sanitize_url_for_log(final_url)
    if status_code in (401, 403):
        raise DastAuthError(
            f"Session verification failed (HTTP {status_code}) on {safe_check_url}: session cookie/token is expired or rejected."
        )
    if _is_login_redirect(check_url, final_url, login_url):
        raise DastAuthError(
            f"Session verification failed: {safe_check_url} redirected to login ({safe_final_url}). Session is expired or invalid."
        )
    if not indicator and has_login_wall:
        raise DastAuthError(
            f"Session verification failed: {safe_check_url} still rendered a login password form. Session is expired or invalid."
        )
    if indicator and not found_indicator:
        raise DastAuthError(
            f"Session verification failed: expected logged-in text {indicator!r} was not found on {safe_check_url}.{miss_hint}"
        )

    # Verification succeeded: merge refreshed cookies, rotated auth storage (not one-shot UI
    # flags), and rotated same-origin Authorization headers.
    if refreshed_cookies:
        session.cookie_header = _merge_cookies(session.cookie_header, refreshed_cookies)
    if refreshed_ls:
        _merge_refreshed_storage(session.local_storage, refreshed_ls)
    if refreshed_ss:
        _merge_refreshed_storage(session.session_storage, refreshed_ss)
    if refreshed_auth_headers:
        for k, v in refreshed_auth_headers.items():
            if v and v.strip():
                session.extra_headers[k] = v.strip()


def verify_session(
    session: CapturedSession,
    auth: AuthRequirements,
    target_url: str,
    *,
    egress: ScanEgress,
    egress_proxy: str | None = None,
    timeout_seconds: int = 20,
    require_indicator: bool = True,
) -> None:
    """Confirm the session is active before crawling/scanning; raises DastAuthError on failure (fail-fast)."""
    if not session.has_material():
        raise DastAuthError(
            "Session verification failed: no cookie, Authorization header, or browser storage is available to verify."
        )
    indicator = (auth.logged_in_indicator or "").strip() or None
    # The login browser already showed the indicator. A new navigation to that
    # URL is the logout page on portals that bind the view to one window.
    if indicator and session.rendered_html:
        blob = "\n".join(session.rendered_html.values()).lower()
        if indicator.lower() in blob:
            session.verified = True
            session.verify_url = session.post_login_url or target_url
            return
    check_url = _select_session_check_url(target_url, auth, session)
    safe_check_url = _sanitize_url_for_log(check_url)
    if require_indicator and not indicator:
        raise DastAuthError(
            "Session verification failed: logged_in_indicator is required "
            "(text that only appears when logged in). Without it a public HTTP 200 page would false-verify."
        )

    def _fallback_post_login() -> str | None:
        p_chk = urllib.parse.urlparse(check_url)
        chk_is_bare_root = (
            (p_chk.path or "").rstrip("/") == ""
            and not (p_chk.query or "").strip()
            and not (p_chk.fragment or "").strip()
        )
        chk_is_login = (
            _route_looks_like_login(check_url)
            or (bool(auth.login_url) and _route_key(check_url) == _route_key(auth.login_url))
        )
        post_login = (session.post_login_url or "").strip()
        allowed_keys = _allowed_origin_keys(target_url, session.origin)
        if (
            (chk_is_bare_root or chk_is_login)
            and post_login
            and post_login != check_url
            and _normalized_origin_tuple(post_login) in allowed_keys
            and not _is_login_redirect(target_url, post_login, auth.login_url)
            and not _route_looks_like_login(post_login)
        ):
            return post_login
        return None

    # Browser storage sessions must be verified in Chromium so JS can read localStorage/sessionStorage.
    if (session.local_storage or session.session_storage) and egress_proxy:
        try:
            _verify_session_browser(
                session, check_url, auth.login_url, indicator, egress_proxy=egress_proxy, timeout_seconds=timeout_seconds
            )
            session.verified = True
            session.verify_url = check_url
            return
        except DastAuthError as first_err:
            # If the user entered the bare root URL (e.g. https://app.example.com/) as
            # session_check_url on a Flutter/SPA app whose root splash redirects to /#/login
            # even when authenticated, fall back once to the captured non-login post_login_url.
            # Verification remains strictly fail-closed (redirect + logged_in_indicator required).
            post_login = _fallback_post_login()
            if "redirected to login" in str(first_err).lower() and post_login:
                _verify_session_browser(
                    session,
                    post_login,
                    auth.login_url,
                    indicator,
                    egress_proxy=egress_proxy,
                    timeout_seconds=timeout_seconds,
                )
                session.verified = True
                session.verify_url = post_login
                return
            raise

    def _http_verify_once(url_to_check: str) -> None:
        safe_url = _sanitize_url_for_log(url_to_check)
        headers = {"User-Agent": _USER_AGENT, "Accept": "text/html,application/json,*/*", **session.http_headers()}
        req = urllib.request.Request(url_to_check, headers=headers, method="GET")
        try:
            with egress.urlopen(req, timeout=timeout_seconds) as resp:
                status_code = getattr(resp, "status", 200)
                final_url = resp.geturl() or url_to_check
                body = resp.read(262_144).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise DastAuthError(
                    f"Session verification failed (HTTP {exc.code}) on {safe_url}: session cookie or token is expired or invalid."
                ) from None
            raise DastAuthError(f"Session verification failed (HTTP {exc.code}) on {safe_url}") from None
        except Exception as exc:
            safe_msg = session.scrub_auth_error(str(exc))[:200]
            raise DastAuthError(f"Session verification could not reach {safe_url}: {safe_msg}") from None

        safe_final_url = _sanitize_url_for_log(final_url)
        if status_code in (401, 403):
            raise DastAuthError(
                f"Session verification failed (HTTP {status_code}) on {safe_url}: session cookie or token is expired or invalid."
            )
        if _is_login_redirect(url_to_check, final_url, auth.login_url):
            raise DastAuthError(
                f"Session verification failed: {safe_url} redirected to login ({safe_final_url}). Capture a fresh session and try again."
            )
        if indicator and indicator.lower() not in body.lower():
            # SPA pages may render indicator only after JS runs; try browser once if proxy available
            if egress_proxy:
                _verify_session_browser(
                    session, url_to_check, auth.login_url, indicator, egress_proxy=egress_proxy, timeout_seconds=timeout_seconds
                )
            else:
                raise DastAuthError(
                    f"Session verification failed: expected logged-in text {indicator!r} was not found on {safe_url}."
                )

    try:
        _http_verify_once(check_url)
        session.verified = True
        session.verify_url = check_url
    except DastAuthError as first_err:
        post_login = _fallback_post_login()
        if "redirected to login" in str(first_err).lower() and post_login:
            _http_verify_once(post_login)
            session.verified = True
            session.verify_url = post_login
            return
        raise


def establish_session(
    target_url: str,
    auth: AuthRequirements,
    *,
    egress: ScanEgress,
    egress_proxy: str | None = None,
    timeout_seconds: int = 60,
    otp_store: Any = None,
    state_update_writer: Any = None,
    scan_id: int | None = None,
    team_id: int | None = None,
    task_id: str | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    interactive_timeout_seconds: int | None = None,
) -> CapturedSession | None:
    """Establish and verify a reusable session for 'password', 'session', or 'otp_form' auth."""
    if auth.auth_type == "password":
        if not egress_proxy:
            return None
        _pin_auth_login_cdn(egress)
        session = login_with_password_form(
            target_url,
            auth,
            egress_proxy=egress_proxy,
            timeout_seconds=timeout_seconds,
        )
        verify_session(
            session,
            auth,
            target_url,
            egress=egress,
            egress_proxy=egress_proxy,
            timeout_seconds=min(timeout_seconds, 25),
            require_indicator=False,
        )
        return session
    if auth.auth_type == "session":
        # Session Import verify reloads Flutter shells through Chromium; pin the same
        # auth CDN hosts otp_form uses (gstatic / consent / firebase / gtm) or verify 404s assets.
        _pin_auth_login_cdn(egress)
        session = session_from_import(target_url, auth)
        verify_session(session, auth, target_url, egress=egress, egress_proxy=egress_proxy, timeout_seconds=min(timeout_seconds, 25))
        return session
    if auth.auth_type == "otp_form":
        if not egress_proxy:
            raise DastAuthError("OTP login requires the scan's egress proxy")
        # Flutter + CMP shells often load consent.in / gstatic before OTP UI appears.
        # Pin them best-effort for Chromium CONNECT; crawl/nuclei scope stays scan URLs.
        _pin_auth_login_cdn(egress)
        is_interactive = (getattr(auth, "otp_source", None) or "static") == "interactive"
        effective_store = otp_store
        if is_interactive and effective_store is None:
            from helpers.agent.otp_challenge import OtpChallengeStore

            effective_store = OtpChallengeStore()
        login_kwargs: dict[str, Any] = {
            "egress_proxy": egress_proxy,
            "timeout_seconds": timeout_seconds,
        }
        if is_interactive:
            login_kwargs.update(
                otp_store=effective_store,
                state_update_writer=state_update_writer,
                scan_id=scan_id,
                team_id=team_id,
                task_id=task_id,
                is_cancelled=is_cancelled,
                interactive_timeout_seconds=interactive_timeout_seconds,
            )
        session = login_with_otp_form(target_url, auth, **login_kwargs)
        try:
            verify_session(
                session,
                auth,
                target_url,
                egress=egress,
                egress_proxy=egress_proxy,
                timeout_seconds=min(timeout_seconds, 25),
            )
        except Exception as verify_err:
            if is_interactive and effective_store is not None and session.challenge_id:
                try:
                    effective_store.mark_result(
                        session.challenge_id,
                        "failed",
                        session.scrub_auth_error(str(verify_err))[:240],
                    )
                except Exception:
                    pass
            raise
        if is_interactive and effective_store is not None and session.challenge_id:
            try:
                effective_store.mark_result(session.challenge_id, "verified")
            except Exception:
                pass
        return session
    raise DastAuthError(f"Unsupported auth_type: {auth.auth_type!r}")


_JSON_API_PATH_RE = re.compile(
    r"(?:^|/)(?:api|bff_api|graphql|rpc|v\d+)(?:/|$)|\.json$",
    re.IGNORECASE,
)


def _route_looks_like_login(url: str) -> bool:
    parsed = urllib.parse.urlparse(url or "")
    path = (parsed.path or "").rstrip("/").lower()
    raw_frag = (parsed.fragment or "").strip()
    has_hash_route = _has_hash_route(parsed)
    frag = "/" + raw_frag.lstrip("!/").rstrip("/").lower()
    candidates = (frag,) if has_hash_route else (path, frag)
    return any(
        any(tok in cand for tok in ("/login", "/signin", "/sign-in", "/otp", "/tokenlogin", "/logon"))
        for cand in candidates
    )


def _clean_discovered_url(url: str, *, strip_query: bool = False) -> str:
    """Normalize a discovered URL while preserving safe SPA hash routes (#/dashboard, #/loans).

    Hash fragments are preserved ONLY when they start with '/' and contain no '=' token params
    (query/param suffixes inside hash routes such as '#/dashboard?token=SECRET' are stripped).
    Non-route anchors (#section) and OAuth fragments (#access_token=...) are dropped.
    """
    parsed = urllib.parse.urlparse(url)
    query = "" if strip_query else parsed.query
    base = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, ""))
    frag = (parsed.fragment or "").strip()
    if frag.startswith("/"):
        frag_route = frag.split("?", 1)[0].split("&", 1)[0].strip()
        if frag_route.startswith("/") and "=" not in frag_route:
            return f"{base}#{frag_route}"
    return base


def _looks_like_json_api_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url or "")
    if (parsed.fragment or "").strip().startswith("/"):
        return False
    return bool(_JSON_API_PATH_RE.search(parsed.path or ""))


def _collect_authenticated_seed_urls(
    target_url: str,
    session: CapturedSession,
    allowed_keys: set[tuple[str, str, int]],
    *,
    verify_is_json: bool = False,
) -> list[str]:
    """Build sanitized, same-origin, non-login seed URLs from session.post_login_url and HTML verify_url."""
    seeds: list[str] = []
    seen: set[str] = set()

    def _maybe_add(raw_url: str | None, *, require_non_api: bool = False) -> None:
        raw = (raw_url or "").strip()
        if not raw:
            return
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            return
        if _normalized_origin_tuple(raw) not in allowed_keys:
            return
        if _route_looks_like_login(raw) or _is_login_redirect(target_url, raw, None):
            return
        if require_non_api and (verify_is_json or _looks_like_json_api_url(raw)):
            return
        clean = _clean_discovered_url(raw, strip_query=True)
        if clean and clean not in seen:
            seen.add(clean)
            seeds.append(clean)

    _maybe_add(session.post_login_url, require_non_api=False)
    _maybe_add(session.verify_url, require_non_api=True)
    return seeds


def discover_authenticated_urls(
    target_url: str,
    session: CapturedSession,
    *,
    egress_proxy: str,
    max_urls: int = 50,
    timeout_seconds: int = 25,
) -> list[str]:
    """Single headless pass with session injected to discover SPA/JS-rendered same-origin links."""
    if not egress_proxy:
        return []
    allowed_keys = _allowed_origin_keys(target_url, session.origin)
    verify_is_json = False
    raw_links: list[str] = []
    base_for_join = target_url
    try:
        from playwright.sync_api import sync_playwright

        # Prefer post_login_url over verify_url so a JSON session_check_url (e.g. /api/me)
        # doesn't shadow an HTML dashboard; fall back to target_url if start_url yields 0 links.
        start_url = (session.post_login_url or session.verify_url or target_url).strip() or target_url
        if _normalized_origin_tuple(start_url) not in allowed_keys:
            start_url = target_url
        timeout_ms = max(8_000, int(timeout_seconds) * 1000)
        base_for_join = start_url
        _extract_links_js = """() => {
            const urls = [];
            document.querySelectorAll('a[href], form[action]').forEach(el => {
                const attr = el.getAttribute('href') || el.getAttribute('action');
                if (attr) urls.push(attr);
            });
            return urls;
        }"""
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                ctx_kwargs: dict[str, Any] = {
                    "ignore_https_errors": False,
                    "user_agent": _USER_AGENT,
                }
                storage_state = _playwright_storage_state(session)
                if storage_state is not None:
                    ctx_kwargs["storage_state"] = storage_state
                context = browser.new_context(**ctx_kwargs)
                _install_same_origin_headers(context, session.origin, session.extra_headers)
                pw_cookies = session.playwright_cookies()
                if pw_cookies:
                    context.add_cookies(pw_cookies)
                init_js = _origin_init_storage_js(session)
                if init_js:
                    context.add_init_script(init_js)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)
                resp = page.goto(start_url, wait_until="domcontentloaded", timeout=timeout_ms)
                if resp is not None and session.verify_url and start_url == session.verify_url.strip():
                    ct = ((resp.headers or {}).get("content-type") or "").lower()
                    if "json" in ct and "html" not in ct:
                        verify_is_json = True
                try:
                    page.wait_for_load_state("networkidle", timeout=6_000)
                except Exception:
                    page.wait_for_timeout(800)
                raw_links = page.evaluate(_extract_links_js) or []
                base_for_join = page.url or start_url
                # If start_url (e.g. a JSON session_check_url like /api/me) had no HTML links,
                # retry once on target_url within the same authenticated context.
                if not raw_links and start_url != target_url:
                    page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
                    try:
                        page.wait_for_load_state("networkidle", timeout=6_000)
                    except Exception:
                        page.wait_for_timeout(800)
                    raw_links = page.evaluate(_extract_links_js) or []
                    base_for_join = page.url or target_url
            finally:
                browser.close()
    except Exception as exc:
        console.print(f"Headless authenticated link discovery skipped: {type(exc).__name__}", style="dim yellow")

    out: list[str] = []
    seen: set[str] = set()
    # Always include sanitized same-origin non-login post_login_url and HTML verify_url so
    # CanvasKit SPAs with 0 <a href> tags still return authenticated routes (e.g. /#/dashboard).
    for seed in _collect_authenticated_seed_urls(
        target_url, session, allowed_keys, verify_is_json=verify_is_json
    ):
        if seed not in seen:
            seen.add(seed)
            out.append(seed)
            if len(out) >= max_urls:
                return out

    for href in raw_links:
        full = urllib.parse.urljoin(base_for_join, str(href).strip())
        parsed = urllib.parse.urlparse(full)
        if parsed.scheme not in ("http", "https") or _normalized_origin_tuple(full) not in allowed_keys:
            continue
        clean = _clean_discovered_url(full, strip_query=False)
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= max_urls:
                break
    return out


def _header_placeholder(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
    return f"{HEADER_PLACEHOLDER_PREFIX}{safe}__"


_FLUTTER_A11Y_ACTIVATE_JS = (
    "async () => {\n"
    "  try {\n"
    "    const sel = 'flt-semantics-placeholder[role=\"button\"], flt-semantics-placeholder';\n"
    "    const findPh = () => {\n"
    "      let ph = document.querySelector(sel);\n"
    "      if (!ph) {\n"
    "        const gp = document.querySelector('flt-glass-pane');\n"
    "        if (gp && gp.shadowRoot) ph = gp.shadowRoot.querySelector(sel);\n"
    "      }\n"
    "      return ph;\n"
    "    };\n"
    "    const isFlutter = () => Boolean(\n"
    "      findPh() || document.querySelector('flt-glass-pane, flt-semantics, script[src*=\"main.dart.js\"], script[src*=\"flutter\"]')\n"
    "    );\n"
    "    if (!isFlutter()) return;\n"
    "    const deadline = Date.now() + 6000;\n"
    "    while (Date.now() < deadline) {\n"
    "      const ph = findPh();\n"
    "      if (ph && typeof ph.click === 'function') {\n"
    "        ph.click();\n"
    "        await new Promise(r => setTimeout(r, 800));\n"
    "        return;\n"
    "      }\n"
    "      if (document.querySelector('flt-semantics') && !findPh()) return;\n"
    "      await new Promise(r => setTimeout(r, 250));\n"
    "    }\n"
    "  } catch (e) {}\n"
    "}"
)


def _storage_seed_url(origin: str, target_url: str | None = None) -> str:
    """Same-origin non-app URL used to seed localStorage/sessionStorage in Nuclei before target_url.

    Navigating to a lightweight path (``/robots.txt``, or ``/favicon.ico`` if target_url itself
    is ``/robots.txt``) establishes the target origin for ``window.localStorage``/``sessionStorage``
    writes AND guarantees that the subsequent ``navigate`` to ``target_url`` is a true path-changing
    frame-0 document load (even for ``origin/`` or hash-routed SPAs like ``origin/#/dashboard`` or
    ``origin/login#/dashboard``). Using ``about:blank`` fails in Nuclei v3.4.x headless mode with
    ``-32000 Cannot navigate to invalid URL /about:blank``.
    """
    base = (origin or "").rstrip("/")
    target_path = (urllib.parse.urlparse(target_url or "").path or "").rstrip("/").lower()
    if target_path == "/robots.txt":
        return f"{base}/favicon.ico"
    return f"{base}/robots.txt"


def _session_steps(
    session: CapturedSession,
    *,
    placeholder: bool,
    target_url: str | None = None,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if session.cookie_header:
        steps.append(
            {
                "action": "setheader",
                "args": {
                    "part": "request",
                    "key": "Cookie",
                    "value": COOKIE_PLACEHOLDER if placeholder else session.cookie_header,
                },
            }
        )
    for k, v in session.extra_headers.items():
        steps.append(
            {
                "action": "setheader",
                "args": {
                    "part": "request",
                    "key": k,
                    "value": _header_placeholder(k) if placeholder else v,
                },
            }
        )
    if _has_seed_storage(session):
        steps.append({"action": "navigate", "args": {"url": _storage_seed_url(session.origin, target_url)}})
        steps.append({"action": "waitload"})
        code = (
            f"() => {{ /* {STORAGE_SCRIPT_PLACEHOLDER} */ }}"
            if placeholder
            else f"() => {{\n{session.storage_init_js()}\n}}"
        )
        steps.append({"action": "script", "args": {"code": code}})
    return steps


def build_session_nuclei_template(
    session: CapturedSession,
    target_url: str,
    *,
    extract_html: bool = False,
    placeholder: bool = False,
) -> str:
    """Build a valid Nuclei headless template that injects the captured session and navigates to target_url."""
    steps = _session_steps(session, placeholder=placeholder, target_url=target_url)
    steps.append({"action": "navigate", "args": {"url": target_url}})
    steps.append({"action": "waitload"})
    headless_entry: dict[str, Any] = {"steps": steps}
    if extract_html:
        steps.append(
            {
                "action": "script",
                "name": "enable_flutter_a11y",
                "args": {"code": _FLUTTER_A11Y_ACTIVATE_JS},
            }
        )
        steps.append(
            {
                "action": "script",
                "name": "extract_html",
                "args": {"code": _PAGE_EXTRACT_JS},
            }
        )
        headless_entry["extractors"] = [
            {"type": "regex", "part": "extract_html", "regex": ["(?s)(.*)"]}
        ]
    doc = {
        "id": "template_template_name",
        "info": {"name": "template_template_name", "author": "pdteam", "severity": "high"},
        "headless": [headless_entry],
    }
    return yaml.safe_dump(doc, sort_keys=False)


def materialize_session_template(yaml_text: str, session: CapturedSession | None) -> str:
    """Inject real session secrets into a placeholder template right before run_nuclei writes a 0600 file.

    Fails closed (raises ValueError) if the template is not valid Nuclei headless YAML so untrusted
    or malformed templates can never trigger raw string-replace YAML injection.
    """
    if session is None or not session.has_material():
        return yaml_text
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError("Refusing to materialize session secrets into invalid YAML template") from exc

    if (
        not isinstance(parsed, dict)
        or not isinstance(parsed.get("headless"), list)
        or not parsed["headless"]
        or not isinstance(parsed["headless"][0], dict)
        or not isinstance(parsed["headless"][0].get("steps"), list)
    ):
        raise ValueError("Refusing to materialize session secrets into non-headless Nuclei template")

    has_seed_storage = _has_seed_storage(session)
    for block in parsed["headless"]:
        if not isinstance(block, dict) or not isinstance(block.get("steps"), list):
            continue
        for step in block["steps"]:
            if not isinstance(step, dict) or not isinstance(step.get("args"), dict):
                continue
            args = step["args"]
            if step.get("action") == "setheader":
                val = args.get("value")
                if val == COOKIE_PLACEHOLDER and session.cookie_header:
                    args["value"] = session.cookie_header
                for k, v in session.extra_headers.items():
                    if val == _header_placeholder(k):
                        args["value"] = v
            elif step.get("action") == "script" and isinstance(args.get("code"), str):
                if STORAGE_SCRIPT_PLACEHOLDER in args["code"]:
                    args["code"] = f"() => {{\n{session.storage_init_js()}\n}}" if has_seed_storage else "() => {}"

    # If the LLM dropped any session step, prepend the missing ones into EVERY headless block.
    for block in parsed["headless"]:
        if not isinstance(block, dict) or not isinstance(block.get("steps"), list):
            continue
        block_has_cookie = any(
            isinstance(s, dict)
            and s.get("action") == "setheader"
            and isinstance(s.get("args"), dict)
            and str(s["args"].get("key") or "").lower() == "cookie"
            for s in block["steps"]
        )
        block_headers_lower = {
            str(s["args"].get("key") or "").lower()
            for s in block["steps"]
            if isinstance(s, dict)
            and s.get("action") == "setheader"
            and isinstance(s.get("args"), dict)
        }
        block_has_storage = any(
            isinstance(s, dict)
            and s.get("action") == "script"
            and isinstance(s.get("args"), dict)
            and isinstance(s["args"].get("code"), str)
            and ("localStorage.setItem" in s["args"]["code"] or "sessionStorage.setItem" in s["args"]["code"])
            for s in block["steps"]
        )
        missing: list[dict[str, Any]] = []
        if session.cookie_header and not block_has_cookie:
            missing.append({"action": "setheader", "args": {"part": "request", "key": "Cookie", "value": session.cookie_header}})
        for k, v in session.extra_headers.items():
            if k.lower() not in block_headers_lower:
                missing.append({"action": "setheader", "args": {"part": "request", "key": k, "value": v}})
        if has_seed_storage and not block_has_storage:
            missing.append({"action": "navigate", "args": {"url": _storage_seed_url(session.origin)}})
            missing.append({"action": "waitload"})
            missing.append({"action": "script", "args": {"code": f"() => {{\n{session.storage_init_js()}\n}}"}})
        if missing:
            block["steps"] = missing + block["steps"]

    return yaml.safe_dump(parsed, sort_keys=False)
