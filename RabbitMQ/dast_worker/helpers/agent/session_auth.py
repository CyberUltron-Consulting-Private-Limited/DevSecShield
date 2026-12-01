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
from typing import Any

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
    """RFC 6238 TOTP (HMAC-SHA1), pure stdlib."""
    cleaned = re.sub(r"[\s-]+", "", (secret or "")).upper()
    if not cleaned:
        raise DastAuthError("TOTP secret is empty")
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        key = base64.b32decode(cleaned + pad, casefold=True)
    except Exception as exc:
        raise DastAuthError("TOTP secret is not valid Base32") from exc
    counter = int((time.time() if timestamp is None else timestamp) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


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
    verify_url: str | None = None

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
            if cred and len(str(cred).strip()) >= 4:
                vals.append(str(cred).strip())
        # Replace longest secrets first so substrings don't break longer matches
        return sorted(set(vals), key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        return _scrub_secrets(text, *self.secret_values())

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
        for k, v in self.local_storage.items():
            lines.append(f"window.localStorage.setItem({json.dumps(k)}, {json.dumps(v)});")
        for k, v in self.session_storage.items():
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
    """Normal click → force → JS el.click(). Handles Flutter flt-semantics off-box geometry."""
    budget = max(100, int(budget_ms))
    box = None
    try:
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
        loc.evaluate("el => { el.click(); }")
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
    click_budget = min(budget, max(1_000, budget // 2))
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


def _otp_locator_candidates(page: Any, xpath: str) -> list[Any]:
    """Configured xpath first, then Flutter semantics accessible-name fallbacks."""
    locs: list[Any] = []
    raw = (xpath or "").strip()
    if raw:
        locs.append(page.locator(f"xpath={raw}"))
    for sel in _FLUTTER_OTP_FALLBACK_SELECTORS:
        try:
            locs.append(page.locator(sel))
        except Exception:
            continue
    return locs


def _wait_for_otp_field(page: Any, xpath: str, *, timeout_ms: int) -> Any:
    """Wait until an OTP control is attached/visible (input OR Flutter semantics group)."""
    deadline = time.monotonic() + max(500, int(timeout_ms)) / 1000.0
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        remaining = max(100, int((deadline - time.monotonic()) * 1000))
        per = max(150, min(remaining // max(1, len(_otp_locator_candidates(page, xpath))), 1_500))
        for loc in _otp_locator_candidates(page, xpath):
            try:
                target = loc.first
                if target.count() == 0:
                    continue
                try:
                    target.wait_for(state="attached", timeout=per)
                except Exception:
                    target.wait_for(state="visible", timeout=per)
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


def _fill_otp_or_pin(page: Any, xpath: str, value: str, timeout_ms: int = 15_000) -> None:
    """Fill a single OTP/MPIN box, split digit inputs, or Flutter semantics group via keyboard."""
    locator = _wait_for_otp_field(page, xpath, timeout_ms=timeout_ms)
    count = locator.count()
    if count > 1 and count >= len(value):
        for idx, ch in enumerate(value):
            locator.nth(idx).click()
            try:
                locator.nth(idx).fill(ch)
            except Exception:
                page.keyboard.type(ch, delay=40)
        return

    first = locator.first
    tag = ""
    try:
        tag = (first.evaluate("el => el.tagName.toLowerCase()") or "").strip()
    except Exception:
        tag = ""

    if tag != "input":
        nested = first.locator("input")
        try:
            ncount = nested.count()
        except Exception:
            ncount = 0
        if ncount >= len(value) and ncount > 1:
            for idx, ch in enumerate(value):
                nested.nth(idx).click()
                nested.nth(idx).fill(ch)
            return
        if ncount == 1:
            first = nested.first
            tag = "input"
        else:
            # Flutter flt-semantics group / textbox: focus then type (no nested <input>).
            try:
                first.click(timeout=min(timeout_ms, 3_000))
            except Exception:
                try:
                    first.click(force=True, timeout=min(timeout_ms, 3_000))
                except Exception:
                    try:
                        first.evaluate("el => { el.focus && el.focus(); el.click && el.click(); }")
                    except Exception:
                        pass
            page.keyboard.type(value, delay=40)
            return

    max_len = first.get_attribute("maxlength")
    first.click()
    if max_len == "1" and len(value) > 1:
        # Many React/Next OTP widgets auto-advance focus on each keystroke when maxlength="1"
        page.keyboard.type(value, delay=40)
    else:
        try:
            first.fill(value)
        except Exception:
            page.keyboard.type(value, delay=40)


def _wait_after_submit(page: Any, prev_url: str, *, timeout_ms: int = 8_000) -> None:
    """Wait for an SPA fetch/form submit after clicking Verify/Submit to complete and settle."""
    page.wait_for_timeout(350)
    try:
        page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
    except Exception:
        pass
    deadline = time.monotonic() + min(timeout_ms / 1000.0, 4.0)
    while time.monotonic() < deadline:
        if (page.url or "") != prev_url:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=3_000)
                page.wait_for_load_state("networkidle", timeout=3_000)
            except Exception:
                pass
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


def login_with_otp_form(
    target_url: str,
    auth: AuthRequirements,
    *,
    egress_proxy: str,
    timeout_seconds: int = 60,
) -> CapturedSession:
    """Run a 2-step mobile/email + OTP login (with optional MPIN) once in Chromium via egress_proxy."""
    if not egress_proxy:
        raise DastAuthError("OTP login cannot run without the scan's egress guard")
    if not auth.login_url:
        raise DastAuthError("login_url is required for OTP form login")

    from playwright.sync_api import sync_playwright

    origin = _origin_of(target_url)
    allowed_origin_keys = {
        _normalized_origin_tuple(target_url),
        _normalized_origin_tuple(auth.login_url),
    }
    timeout_ms = max(10_000, int(timeout_seconds) * 1000)
    observed_auth_headers: dict[str, str] = {}
    # Static OTP is known up-front; TOTP is generated immediately before fill (30s window).
    static_otp = (auth.otp_code or "").strip() if auth.otp_source != "totp" else ""
    otp_value = static_otp
    if auth.otp_source != "totp" and not otp_value:
        raise DastAuthError("OTP value could not be resolved")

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
                # One short retry covers late-hydrating Flutter shells.
                enable_assistive_login_surface(page, timeout_ms=min(timeout_ms, 4_000))

                # Step 1: Enter mobile number / email
                user_loc = page.locator(f"xpath={auth.xpath_of_username_field}").first
                try:
                    user_loc.wait_for(state="visible", timeout=min(timeout_ms, 8_000))
                except Exception:
                    enable_assistive_login_surface(page, timeout_ms=min(timeout_ms, 3_000))
                    try:
                        user_loc.wait_for(state="visible", timeout=timeout_ms)
                    except Exception as exc:
                        raise DastAuthError(
                            "OTP login username field not visible after accessibility/consent prep "
                            f"(check Flutter 'Enable accessibility' / consent overlays): {exc}"
                        ) from exc
                user_loc.click()
                user_loc.fill((auth.username or "").strip())

                # Step 2 (optional): Click "Send OTP" / "Continue", then wait for OTP UI
                if auth.xpath_of_send_otp_button and auth.xpath_of_send_otp_button.strip():
                    # Flutter Get OTP can be flt-semantics — same resilient path as Verify.
                    _click_xpath_resilient(
                        page, auth.xpath_of_send_otp_button, timeout_ms=timeout_ms
                    )
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5_000))
                    except Exception:
                        page.wait_for_timeout(400)
                    # Flutter may surface OTP as a semantics group, not //input[…].
                    _wait_for_otp_field(
                        page,
                        auth.xpath_of_otp_field or "",
                        timeout_ms=min(timeout_ms, 20_000),
                    )

                # Step 3: Resolve OTP as late as possible (TOTP), fill, and submit
                if auth.otp_source == "totp":
                    otp_value = generate_totp(auth.totp_secret or "")
                if not otp_value:
                    raise DastAuthError("OTP value could not be resolved")
                _fill_otp_or_pin(page, auth.xpath_of_otp_field or "", otp_value, timeout_ms=min(timeout_ms, 20_000))
                pre_otp_url = page.url or ""
                # P0: Chola One Verify is flt-semantics; plain .click() times out 60s.
                _click_xpath_resilient(
                    page, auth.xpath_of_submit_button or "", timeout_ms=timeout_ms
                )
                if not (auth.mpin and auth.mpin.strip() and auth.xpath_of_mpin_field):
                    _wait_after_submit(page, pre_otp_url, timeout_ms=min(timeout_ms, 8_000))
                else:
                    page.wait_for_timeout(350)

                # Step 4 (optional): Post-OTP MPIN step
                if auth.mpin and auth.mpin.strip() and auth.xpath_of_mpin_field:
                    _fill_otp_or_pin(page, auth.xpath_of_mpin_field, auth.mpin.strip(), timeout_ms=min(timeout_ms, 20_000))
                    pre_mpin_url = page.url or ""
                    if auth.xpath_of_mpin_submit_button and auth.xpath_of_mpin_submit_button.strip():
                        _click_xpath_resilient(
                            page, auth.xpath_of_mpin_submit_button, timeout_ms=timeout_ms
                        )
                    _wait_after_submit(page, pre_mpin_url, timeout_ms=min(timeout_ms, 8_000))

                # Capture cookies for the *target* origin only. Merging login-origin host-only
                # cookies into a name→value jar and re-injecting with url=target would rebind
                # them to the wrong host (and collide same-name cookies across origins).
                # Domain=.parent cookies set during login still appear under the target URL.
                pw_cookies = context.cookies([origin])
                ls = page.evaluate("() => Object.assign({}, window.localStorage)") or {}
                ss = page.evaluate("() => Object.assign({}, window.sessionStorage)") or {}
                final_url = page.url or ""
            finally:
                browser.close()
    except DastAuthError:
        raise
    except Exception as exc:
        safe_msg = _scrub_secrets(str(exc), otp_value, static_otp, auth.mpin, auth.totp_secret)[:240]
        raise DastAuthError(f"OTP login failed during browser flow: {type(exc).__name__}: {safe_msg}") from None

    creds = [c for c in (otp_value, static_otp, auth.mpin, auth.totp_secret) if c and str(c).strip()]
    session = CapturedSession(
        origin=origin,
        cookie_header=_merge_cookies("", pw_cookies),
        extra_headers=observed_auth_headers,
        local_storage={str(k): str(v) for k, v in ls.items()} if isinstance(ls, dict) else {},
        session_storage={str(k): str(v) for k, v in ss.items()} if isinstance(ss, dict) else {},
        credential_secrets=creds,
    )
    # Fail closed: leaving the login URL without capturing any session material must never
    # continue into crawl/verify (unauthenticated scans would otherwise look "successful").
    if not session.has_material():
        raise DastAuthError(
            "OTP login failed: no session cookie, Authorization header, or browser storage was "
            f"established (final URL: {final_url or 'unknown'})."
        )
    console.print(
        f"OTP login completed (cookies={'yes' if session.cookie_header else 'no'}, "
        f"headers={list(session.extra_headers.keys())}, localStorage_keys={len(session.local_storage)})",
        style="bold green",
    )
    return session


def _is_login_redirect(check_url: str, final_url: str, login_url: str | None) -> bool:
    check_path = urllib.parse.urlparse(check_url).path.rstrip("/").lower()
    final_path = urllib.parse.urlparse(final_url).path.rstrip("/").lower()
    if final_path == check_path:
        return False
    if login_url:
        login_path = urllib.parse.urlparse(login_url).path.rstrip("/").lower()
        if login_path and final_path == login_path:
            return True
    return any(tok in final_path for tok in ("/login", "/signin", "/sign-in", "/otp"))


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
    """True when *indicator* is visible via HTML, rendered text, or a11y (Flutter canvas).

    Flutter web paints copy onto a canvas: ``page.content()`` stays a shell without
    ``Welcome``, while ``inner_text`` / ``get_by_text`` / the a11y tree expose it after
    assistive semantics are enabled. Prefer those over HTML-only matching.
    """
    needle = (indicator or "").strip()
    if not needle:
        return False
    needle_l = needle.lower()

    try:
        html = (page.content() or "").lower()
        if needle_l in html:
            return True
    except Exception:
        pass

    for sel in ("body", "flt-semantics-host", "flt-glass-pane", "html"):
        try:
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

    try:
        snap = page.accessibility.snapshot()
        if snap and needle_l in _a11y_snapshot_text(snap).lower():
            return True
    except Exception:
        pass

    return False


def _pin_auth_login_cdn(egress: ScanEgress) -> None:
    """Best-effort pin of Flutter/CMP CDN hosts for Chromium CONNECT during auth verify."""
    try:
        egress.allow_hosts(AUTH_LOGIN_CDN_HOSTS)
    except Exception:
        pass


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
    found_indicator = False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                context = browser.new_context(
                    ignore_https_errors=False,
                    user_agent=_USER_AGENT,
                )
                _install_same_origin_headers(context, session.origin, session.extra_headers)
                pw_cookies = session.playwright_cookies()
                if pw_cookies:
                    context.add_cookies(pw_cookies)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)
                if session.local_storage or session.session_storage:
                    page.goto(session.origin, wait_until="domcontentloaded", timeout=timeout_ms)
                    page.evaluate(f"() => {{ {session.storage_init_js()} }}")
                resp = page.goto(check_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=6_000)
                except Exception:
                    page.wait_for_timeout(800)
                # Flutter Session Import verify needs semantics tree for Welcome / EMI text.
                try:
                    enable_assistive_login_surface(page, timeout_ms=min(3_000, timeout_ms))
                except Exception:
                    pass
                try:
                    page.wait_for_timeout(400)
                except Exception:
                    pass
                status_code = resp.status if resp is not None else 0
                final_url = page.url or check_url
                if indicator:
                    found_indicator = page_has_logged_in_indicator(page, indicator)
                # Merge any refreshed cookies set after storage hydration
                refreshed = context.cookies([session.origin])
                if refreshed:
                    session.cookie_header = _merge_cookies(session.cookie_header, refreshed)
            finally:
                browser.close()
    except DastAuthError:
        raise
    except Exception as exc:
        safe_msg = _scrub_secrets(
            str(exc),
            session.cookie_header,
            *session.extra_headers.values(),
            *session.local_storage.values(),
            *session.session_storage.values(),
        )[:200]
        raise DastAuthError(
            f"Session verification failed in browser for {check_url}: {type(exc).__name__}: {safe_msg}"
        ) from None

    if status_code in (401, 403):
        raise DastAuthError(
            f"Session verification failed (HTTP {status_code}) on {check_url}: session cookie/token is expired or rejected."
        )
    if _is_login_redirect(check_url, final_url, login_url):
        raise DastAuthError(
            f"Session verification failed: {check_url} redirected to login ({final_url}). Session is expired or invalid."
        )
    if indicator and not found_indicator:
        raise DastAuthError(
            f"Session verification failed: expected logged-in text {indicator!r} was not found on {check_url}."
        )


def verify_session(
    session: CapturedSession,
    auth: AuthRequirements,
    target_url: str,
    *,
    egress: ScanEgress,
    egress_proxy: str | None = None,
    timeout_seconds: int = 20,
) -> None:
    """Confirm the session is active before crawling/scanning; raises DastAuthError on failure (fail-fast)."""
    if not session.has_material():
        raise DastAuthError(
            "Session verification failed: no cookie, Authorization header, or browser storage is available to verify."
        )
    check_url = (auth.session_check_url or "").strip() or target_url
    indicator = (auth.logged_in_indicator or "").strip() or None
    if not indicator:
        raise DastAuthError(
            "Session verification failed: logged_in_indicator is required "
            "(text that only appears when logged in). Without it a public HTTP 200 page would false-verify."
        )

    # Browser storage sessions must be verified in Chromium so JS can read localStorage/sessionStorage.
    if (session.local_storage or session.session_storage) and egress_proxy:
        _verify_session_browser(
            session, check_url, auth.login_url, indicator, egress_proxy=egress_proxy, timeout_seconds=timeout_seconds
        )
        session.verified = True
        session.verify_url = check_url
        return

    headers = {"User-Agent": _USER_AGENT, "Accept": "text/html,application/json,*/*", **session.http_headers()}
    req = urllib.request.Request(check_url, headers=headers, method="GET")
    try:
        with egress.urlopen(req, timeout=timeout_seconds) as resp:
            status_code = getattr(resp, "status", 200)
            final_url = resp.geturl() or check_url
            body = resp.read(262_144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise DastAuthError(
                f"Session verification failed (HTTP {exc.code}) on {check_url}: session cookie or token is expired or invalid."
            ) from None
        raise DastAuthError(f"Session verification failed (HTTP {exc.code}) on {check_url}") from None
    except Exception as exc:
        safe_msg = _scrub_secrets(
            str(exc),
            session.cookie_header,
            *session.extra_headers.values(),
            *session.local_storage.values(),
            *session.session_storage.values(),
        )[:200]
        raise DastAuthError(f"Session verification could not reach {check_url}: {safe_msg}") from None

    if status_code in (401, 403):
        raise DastAuthError(
            f"Session verification failed (HTTP {status_code}) on {check_url}: session cookie or token is expired or invalid."
        )
    if _is_login_redirect(check_url, final_url, auth.login_url):
        raise DastAuthError(
            f"Session verification failed: {check_url} redirected to login ({final_url}). Capture a fresh session and try again."
        )
    if indicator and indicator.lower() not in body.lower():
        # SPA pages may render indicator only after JS runs; try browser once if proxy available
        if egress_proxy:
            _verify_session_browser(
                session, check_url, auth.login_url, indicator, egress_proxy=egress_proxy, timeout_seconds=timeout_seconds
            )
        else:
            raise DastAuthError(
                f"Session verification failed: expected logged-in text {indicator!r} was not found on {check_url}."
            )

    session.verified = True
    session.verify_url = check_url


def establish_session(
    target_url: str,
    auth: AuthRequirements,
    *,
    egress: ScanEgress,
    egress_proxy: str | None = None,
    timeout_seconds: int = 60,
) -> CapturedSession | None:
    """Establish and verify a reusable session for 'session' or 'otp_form' auth; returns None for 'password'."""
    if auth.auth_type == "password":
        return None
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
        session = login_with_otp_form(target_url, auth, egress_proxy=egress_proxy, timeout_seconds=timeout_seconds)
        verify_session(session, auth, target_url, egress=egress, egress_proxy=egress_proxy, timeout_seconds=min(timeout_seconds, 25))
        return session
    raise DastAuthError(f"Unsupported auth_type: {auth.auth_type!r}")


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
    try:
        from playwright.sync_api import sync_playwright

        base_origin_key = _normalized_origin_tuple(target_url)
        timeout_ms = max(8_000, int(timeout_seconds) * 1000)
        raw_links: list[str] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_browser_kwargs(egress_proxy, p.chromium))
            try:
                context = browser.new_context(
                    ignore_https_errors=False,
                    user_agent=_USER_AGENT,
                )
                _install_same_origin_headers(context, session.origin, session.extra_headers)
                pw_cookies = session.playwright_cookies()
                if pw_cookies:
                    context.add_cookies(pw_cookies)
                page = context.new_page()
                page.set_default_timeout(timeout_ms)
                if session.local_storage or session.session_storage:
                    page.goto(session.origin, wait_until="domcontentloaded", timeout=timeout_ms)
                    page.evaluate(f"() => {{ {session.storage_init_js()} }}")
                page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    page.wait_for_load_state("networkidle", timeout=6_000)
                except Exception:
                    page.wait_for_timeout(800)
                raw_links = page.evaluate(
                    """() => {
                        const urls = [];
                        document.querySelectorAll('a[href], form[action]').forEach(el => {
                            const attr = el.getAttribute('href') || el.getAttribute('action');
                            if (attr) urls.push(attr);
                        });
                        return urls;
                    }"""
                ) or []
            finally:
                browser.close()
        out: list[str] = []
        seen: set[str] = set()
        for href in raw_links:
            full = urllib.parse.urljoin(target_url, str(href).strip())
            parsed = urllib.parse.urlparse(full)
            if parsed.scheme not in ("http", "https") or _normalized_origin_tuple(full) != base_origin_key:
                continue
            clean = parsed._replace(fragment="").geturl()
            if clean not in seen:
                seen.add(clean)
                out.append(clean)
                if len(out) >= max_urls:
                    break
        return out
    except Exception as exc:
        console.print(f"Headless authenticated link discovery skipped: {type(exc).__name__}", style="dim yellow")
        return []


def _header_placeholder(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
    return f"{HEADER_PLACEHOLDER_PREFIX}{safe}__"


def _session_steps(session: CapturedSession, *, placeholder: bool) -> list[dict[str, Any]]:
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
    if session.local_storage or session.session_storage:
        steps.append({"action": "navigate", "args": {"url": session.origin}})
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
    steps = _session_steps(session, placeholder=placeholder)
    steps.append({"action": "navigate", "args": {"url": target_url}})
    steps.append({"action": "waitload"})
    headless_entry: dict[str, Any] = {"steps": steps}
    if extract_html:
        steps.append(
            {
                "action": "script",
                "name": "extract_html",
                "args": {"code": "() => {\n  return document.documentElement.outerHTML;\n}"},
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

    replaced_cookie = False
    replaced_headers: set[str] = set()
    replaced_storage = False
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
                    replaced_cookie = True
                for k, v in session.extra_headers.items():
                    if val == _header_placeholder(k):
                        args["value"] = v
                        replaced_headers.add(k)
            elif step.get("action") == "script" and isinstance(args.get("code"), str):
                if STORAGE_SCRIPT_PLACEHOLDER in args["code"]:
                    args["code"] = f"() => {{\n{session.storage_init_js()}\n}}"
                    replaced_storage = True

    # If the LLM dropped any session step, prepend the missing ones so authenticated testing still works.
    missing: list[dict[str, Any]] = []
    if session.cookie_header and not replaced_cookie:
        missing.append({"action": "setheader", "args": {"part": "request", "key": "Cookie", "value": session.cookie_header}})
    for k, v in session.extra_headers.items():
        if k not in replaced_headers:
            missing.append({"action": "setheader", "args": {"part": "request", "key": k, "value": v}})
    if (session.local_storage or session.session_storage) and not replaced_storage:
        missing.append({"action": "navigate", "args": {"url": session.origin}})
        missing.append({"action": "waitload"})
        missing.append({"action": "script", "args": {"code": f"() => {{\n{session.storage_init_js()}\n}}"}})

    if missing and isinstance(parsed["headless"][0], dict) and isinstance(parsed["headless"][0].get("steps"), list):
        parsed["headless"][0]["steps"] = missing + parsed["headless"][0]["steps"]

    return yaml.safe_dump(parsed, sort_keys=False)
