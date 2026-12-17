"""Remediation text for DAST findings.

Header checks used to store the description again as the suggested fix. A stored
fix that only repeats the description is replaced with the action that removes
the issue. A fix that already says something else is left as written.
"""
from __future__ import annotations

_BY_TITLE: tuple[tuple[str, str], ...] = (
    (
        "cross-origin-opener-policy header is missing",
        "Send Cross-Origin-Opener-Policy: same-origin on every document response, including redirects and error pages. "
        "That severs the opener relationship, so a popup cannot keep a reference to this window. "
        "Use same-origin-allow-popups only on the pages that must talk to a trusted popup.",
    ),
    (
        "referrer-policy header is missing",
        "Send Referrer-Policy: strict-origin-when-cross-origin on every response. "
        "Set it on the reverse proxy or the application filter so a single action cannot omit it. "
        "Use no-referrer where the full path must never leave the site.",
    ),
    (
        "content-security-policy allows unsafe script execution",
        "Remove 'unsafe-inline', 'unsafe-eval', and 'wasm-unsafe-eval' from script-src, script-src-elem, and default-src. "
        "Serve scripts from files and allow each one with a nonce or a hash. "
        "Replace eval and new Function with ordinary calls, and apply the same policy on every page.",
    ),
    (
        "production content-security-policy trusts non-production hosts",
        "Remove staging, UAT, and sandbox hosts from connect-src, frame-src, frame-ancestors, and script-src. "
        "A production response must name only production origins. "
        "Keep the non-production hosts in the CSP used by those environments.",
    ),
    (
        "session cookie is missing",
        "Set the Secure, HttpOnly, and SameSite attributes on every session cookie. "
        "Secure keeps the cookie off plaintext HTTP, HttpOnly keeps it out of script, "
        "and SameSite limits which sites can send it.",
    ),
)


def remediation_text(title: str | None, description: str | None, suggested_fix: str | None) -> str:
    """The remediation to show. Never the description repeated as the fix."""
    fix = (suggested_fix or "").strip()
    description_text = (description or "").strip()
    if fix and fix != description_text:
        return fix
    title_text = (title or "").strip().lower()
    for needle, replacement in _BY_TITLE:
        if needle in title_text:
            return replacement
    return ""
