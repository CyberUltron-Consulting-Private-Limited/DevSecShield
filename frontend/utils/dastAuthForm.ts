/**
 * Pure form helpers for DAST authentication modes:
 * - "password": single-page username + password form (existing)
 * - "session":  Session Import (cookies, Authorization/custom header, localStorage/sessionStorage)
 * - "otp_form": 2-step mobile/email + OTP form (static test OTP or TOTP, optional MPIN)
 */
import type { AuthRequirements, DastAuthType, DastOtpSource, DastProfileAuthPublic } from "./backend_api";

export interface DastAuthFormState {
  authType: DastAuthType;
  loginUrl: string;
  xpathUsername: string;
  xpathPassword: string;
  username: string;
  password: string;
  xpathSubmit: string;
  // Session import
  sessionCookie: string;
  authHeaderName: string;
  authHeaderValue: string;
  localStorageJson: string;
  sessionStorageJson: string;
  sessionCheckUrl: string;
  loggedInIndicator: string;
  // 2-step OTP form
  xpathSendOtp: string;
  xpathOtp: string;
  otpSource: DastOtpSource;
  otpCode: string;
  totpSecret: string;
  mpin: string;
  xpathMpin: string;
  xpathMpinSubmit: string;
}

export const EMPTY_DAST_AUTH_FORM: DastAuthFormState = {
  authType: "password",
  loginUrl: "",
  xpathUsername: "",
  xpathPassword: "",
  username: "",
  password: "",
  xpathSubmit: "",
  sessionCookie: "",
  authHeaderName: "Authorization",
  authHeaderValue: "",
  localStorageJson: "",
  sessionStorageJson: "",
  sessionCheckUrl: "",
  loggedInIndicator: "",
  xpathSendOtp: "",
  xpathOtp: "",
  otpSource: "static",
  otpCode: "",
  totpSecret: "",
  mpin: "",
  xpathMpin: "",
  xpathMpinSubmit: "",
};

const t = (v: string | null | undefined): string => (v ?? "").trim();

/** Mirror backend `_MAX_STORAGE_JSON_BYTES` (65_536). */
const MAX_STORAGE_JSON_BYTES = 65_536;
const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
const FORBIDDEN_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection", "cookie"]);

function hasCrlf(value: string | null | undefined): boolean {
  return Boolean(value && /[\r\n]/.test(value));
}

/** Mirror backend `validate_totp_secret` shape checks (supports otpauth:// URIs and '=' padding). */
function isLikelyBase32Secret(secret: string): boolean {
  let raw = (secret ?? "").trim();
  if (raw.toLowerCase().startsWith("otpauth://")) {
    try {
      const parsed = new URL(raw);
      raw = parsed.searchParams.get("secret") ?? "";
    } catch {
      return false;
    }
  }
  const cleaned = raw.replace(/[\s-]+/g, "").replace(/=+$/, "").toUpperCase();
  if (cleaned.length < 8) return false;
  if (!/^[A-Z2-7]+$/.test(cleaned)) return false;
  const rem = cleaned.length % 8;
  // Valid unpadded Base32 lengths never have remainder 1, 3, or 6.
  return rem !== 1 && rem !== 3 && rem !== 6;
}

/** Mirror backend `validate_storage_json` (object, primitive values, size). */
function validateStorageJsonClient(
  raw: string,
  label: string
): { valid: true } | { valid: false; message: string } {
  if (new TextEncoder().encode(raw).length > MAX_STORAGE_JSON_BYTES) {
    return { valid: false, message: `${label} exceeds ${MAX_STORAGE_JSON_BYTES} bytes.` };
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { valid: false, message: `${label} must be a JSON object (e.g. {"token": "..."}).` };
    }
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (!k.trim()) {
        return { valid: false, message: `${label} keys must be non-empty strings.` };
      }
      const ty = typeof v;
      if (ty !== "string" && ty !== "number" && ty !== "boolean") {
        return {
          valid: false,
          message: `${label}[${JSON.stringify(k)}] must be a string or primitive value.`,
        };
      }
    }
  } catch {
    return { valid: false, message: `${label} is not valid JSON.` };
  }
  return { valid: true };
}

/** Reset fields that belong to other auth modes when the user switches type. */
export function authFormForTypeSwitch(
  prev: DastAuthFormState,
  nextType: DastAuthType
): DastAuthFormState {
  const next: DastAuthFormState = { ...prev, authType: nextType };
  if (nextType === "session") {
    // Session UI has no Login URL; sticky values cause opaque SSRF failures.
    next.loginUrl = "";
  }
  if (nextType !== "otp_form") {
    next.otpCode = "";
    next.totpSecret = "";
    next.mpin = "";
  }
  if (nextType !== "password") {
    next.password = "";
  }
  if (nextType !== "session") {
    next.sessionCookie = "";
    next.authHeaderValue = "";
    next.localStorageJson = "";
    next.sessionStorageJson = "";
  }
  return next;
}

export function validateDastAuthForm(
  form: DastAuthFormState,
  options: { requireSecrets?: boolean } = {}
): { valid: true } | { valid: false; message: string } {
  const requireSecrets = options.requireSecrets ?? true;

  if (form.authType === "password") {
    if (
      !t(form.loginUrl) ||
      !t(form.username) ||
      (requireSecrets && !t(form.password))
    ) {
      return {
        valid: false,
        message: "Authentication is required: fill login URL, username, and password (XPaths are optional and auto-detected if left blank).",
      };
    }
    return { valid: true };
  }

  if (form.authType === "session") {
    if (hasCrlf(form.sessionCookie) || hasCrlf(form.authHeaderName) || hasCrlf(form.authHeaderValue)) {
      return {
        valid: false,
        message: "Cookie and auth header fields must not contain newline characters.",
      };
    }
    const hdrName = t(form.authHeaderName);
    if (hdrName && (!HEADER_NAME_RE.test(hdrName) || FORBIDDEN_HEADERS.has(hdrName.toLowerCase()))) {
      return {
        valid: false,
        message: `Invalid auth header name: "${hdrName}". Use letters, numbers, and hyphens only (not Host or Cookie).`,
      };
    }
    const hasSecret = Boolean(
      t(form.sessionCookie) ||
        t(form.authHeaderValue) ||
        t(form.localStorageJson) ||
        t(form.sessionStorageJson)
    );
    if (requireSecrets && !hasSecret) {
      return {
        valid: false,
        message: "Session import requires at least one of Cookie header, Auth header value, or browser storage JSON.",
      };
    }
    if (t(form.localStorageJson)) {
      const ls = validateStorageJsonClient(t(form.localStorageJson), "localStorage JSON");
      if (!ls.valid) return ls;
    }
    if (t(form.sessionStorageJson)) {
      const ss = validateStorageJsonClient(t(form.sessionStorageJson), "sessionStorage JSON");
      if (!ss.valid) return ss;
    }
    if (!t(form.loggedInIndicator)) {
      return {
        valid: false,
        message: "Logged-in text is required (text that only appears when authenticated, e.g. Logout).",
      };
    }
    return { valid: true };
  }

  // otp_form
  if (!t(form.loginUrl) || !t(form.username) || !t(form.xpathUsername) || !t(form.xpathOtp) || !t(form.xpathSubmit)) {
    return {
      valid: false,
      message: "OTP login requires Login URL, mobile/email, identifier XPath, OTP input XPath, and Verify button XPath.",
    };
  }
  if (!t(form.loggedInIndicator)) {
    return {
      valid: false,
      message: "Logged-in text is required (text that only appears when authenticated, e.g. Logout).",
    };
  }
  if (form.otpSource === "totp") {
    if (requireSecrets && !t(form.totpSecret)) {
      return { valid: false, message: "TOTP authenticator secret (Base32) is required." };
    }
    if (t(form.totpSecret) && !isLikelyBase32Secret(form.totpSecret)) {
      return { valid: false, message: "TOTP secret must be valid Base32 (A–Z and 2–7, optional spaces/dashes/padding or otpauth:// URI)." };
    }
  } else if (form.otpSource === "interactive") {
    // Live SMS / Email OTP is entered interactively once the scan starts; no upfront OTP secret required.
  } else if (requireSecrets && !t(form.otpCode)) {
    return { valid: false, message: "Static test OTP code is required (e.g. 123456)." };
  }
  if (t(form.mpin) && !t(form.xpathMpin)) {
    return { valid: false, message: "MPIN input XPath is required when MPIN is provided." };
  }
  return { valid: true };
}

export function buildDastAuthPayload(
  form: DastAuthFormState,
  options: { omitBlankSecrets?: boolean } = {}
): AuthRequirements {
  const omitBlank = options.omitBlankSecrets ?? false;

  if (form.authType === "password") {
    const out: AuthRequirements = {
      auth_type: "password",
      login_url: t(form.loginUrl),
      username: t(form.username),
    };
    if (t(form.xpathUsername)) out.xpath_of_username_field = t(form.xpathUsername);
    if (t(form.xpathPassword)) out.xpath_of_password_field = t(form.xpathPassword);
    if (t(form.xpathSubmit)) out.xpath_of_submit_button = t(form.xpathSubmit);
    if (!omitBlank || t(form.password)) {
      out.password = t(form.password);
    }
    if (t(form.sessionCheckUrl)) out.session_check_url = t(form.sessionCheckUrl);
    if (t(form.loggedInIndicator)) out.logged_in_indicator = t(form.loggedInIndicator);
    return out;
  }

  if (form.authType === "session") {
    const out: AuthRequirements = { auth_type: "session" };
    // Never attach sticky login_url from a prior password/OTP mode (session UI has no Login URL field).
    if (t(form.sessionCheckUrl)) out.session_check_url = t(form.sessionCheckUrl);
    if (t(form.loggedInIndicator)) out.logged_in_indicator = t(form.loggedInIndicator);
    if (t(form.sessionCookie)) out.session_cookie = t(form.sessionCookie);
    if (t(form.authHeaderValue)) {
      out.auth_header_name = t(form.authHeaderName) || "Authorization";
      out.auth_header_value = t(form.authHeaderValue);
    } else if (t(form.authHeaderName)) {
      // Include auth_header_name even when reset back to "Authorization" during profile edits.
      if (omitBlank || form.authHeaderName.trim() !== "Authorization") {
        out.auth_header_name = t(form.authHeaderName);
      }
    }
    if (t(form.localStorageJson)) out.local_storage_json = t(form.localStorageJson);
    if (t(form.sessionStorageJson)) out.session_storage_json = t(form.sessionStorageJson);
    return out;
  }

  // otp_form
  const out: AuthRequirements = {
    auth_type: "otp_form",
    login_url: t(form.loginUrl),
    username: t(form.username),
    xpath_of_username_field: t(form.xpathUsername),
    xpath_of_otp_field: t(form.xpathOtp),
    xpath_of_submit_button: t(form.xpathSubmit),
    otp_source: form.otpSource,
  };
  if (t(form.xpathSendOtp)) out.xpath_of_send_otp_button = t(form.xpathSendOtp);
  if (form.otpSource === "totp") {
    if (!omitBlank || t(form.totpSecret)) out.totp_secret = t(form.totpSecret);
  } else if (form.otpSource === "static") {
    if (!omitBlank || t(form.otpCode)) out.otp_code = t(form.otpCode);
  }
  if (t(form.mpin)) out.mpin = t(form.mpin);
  if (t(form.xpathMpin)) out.xpath_of_mpin_field = t(form.xpathMpin);
  if (t(form.xpathMpinSubmit)) out.xpath_of_mpin_submit_button = t(form.xpathMpinSubmit);
  if (t(form.sessionCheckUrl)) out.session_check_url = t(form.sessionCheckUrl);
  if (t(form.loggedInIndicator)) out.logged_in_indicator = t(form.loggedInIndicator);
  return out;
}

export function authFormFromPublic(pub: DastProfileAuthPublic | null | undefined): DastAuthFormState {
  const a = pub ?? {};
  const authType: DastAuthType =
    a.auth_type === "session" || a.auth_type === "otp_form" ? a.auth_type : "password";
  const otpSource: DastOtpSource =
    a.otp_source === "totp" || a.otp_source === "interactive" ? a.otp_source : "static";
  return {
    ...EMPTY_DAST_AUTH_FORM,
    authType,
    loginUrl: a.login_url ?? "",
    xpathUsername: a.xpath_of_username_field ?? "",
    xpathPassword: a.xpath_of_password_field ?? "",
    username: a.username ?? "",
    xpathSubmit: a.xpath_of_submit_button ?? "",
    authHeaderName: a.auth_header_name || "Authorization",
    sessionCheckUrl: a.session_check_url ?? "",
    loggedInIndicator: a.logged_in_indicator ?? "",
    xpathSendOtp: a.xpath_of_send_otp_button ?? "",
    xpathOtp: a.xpath_of_otp_field ?? "",
    otpSource,
    xpathMpin: a.xpath_of_mpin_field ?? "",
    xpathMpinSubmit: a.xpath_of_mpin_submit_button ?? "",
  };
}
