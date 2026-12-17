/**
 * Tests for DAST 3-mode authentication form logic (Password, Session Import, 2-Step Mobile/OTP)
 * and rerun secret stripping.
 * Run: npx --yes tsx utils/dastAuthForm.test.ts
 */
import assert from "node:assert/strict";

import {
  authFormForTypeSwitch,
  authFormFromPublic,
  buildDastAuthPayload,
  EMPTY_DAST_AUTH_FORM,
  validateDastAuthForm,
} from "./dastAuthForm";
import { dastRerunPrefill } from "./dastRerun";

// 1. Password validation
assert.equal(validateDastAuthForm(EMPTY_DAST_AUTH_FORM).valid, false);
assert.equal(
  validateDastAuthForm({
    ...EMPTY_DAST_AUTH_FORM,
    authType: "password",
    loginUrl: "https://shop.example/login",
    xpathUsername: "//input[@name='u']",
    xpathPassword: "//input[@name='p']",
    username: "alice",
    password: "secret",
    xpathSubmit: "//button",
  }).valid,
  true
);

// 2. Session import validation + payload
assert.equal(validateDastAuthForm({ ...EMPTY_DAST_AUTH_FORM, authType: "session" }).valid, false);
assert.equal(
  validateDastAuthForm({
    ...EMPTY_DAST_AUTH_FORM,
    authType: "session",
    localStorageJson: "not-json",
  }).valid,
  false
);
const sessionForm = {
  ...EMPTY_DAST_AUTH_FORM,
  authType: "session" as const,
  sessionCookie: "sid=abc123",
  authHeaderName: "Authorization",
  authHeaderValue: "Bearer tok999",
  localStorageJson: '{"access_token":"ls123"}',
  sessionCheckUrl: "https://portal.example/dashboard",
  loggedInIndicator: "My Loans",
};
assert.equal(validateDastAuthForm(sessionForm).valid, true);
assert.equal(
  validateDastAuthForm({ ...sessionForm, loggedInIndicator: "" }).valid,
  false,
  "session without logged-in text must fail"
);
const sessionPayload = buildDastAuthPayload(sessionForm);
assert.equal(sessionPayload.auth_type, "session");
assert.equal(sessionPayload.session_cookie, "sid=abc123");
assert.equal(sessionPayload.auth_header_name, "Authorization");
assert.equal(sessionPayload.auth_header_value, "Bearer tok999");
assert.equal(sessionPayload.session_check_url, "https://portal.example/dashboard");
assert.equal(sessionPayload.local_storage_json, '{"access_token":"ls123"}');
assert.equal(sessionPayload.login_url, undefined, "session payload must never carry sticky login_url");
assert.equal(
  validateDastAuthForm({
    ...sessionForm,
    localStorageJson: '{"nested":{"a":1}}',
  }).valid,
  false,
  "nested storage JSON must fail client-side"
);
assert.equal(
  buildDastAuthPayload({ ...sessionForm, loginUrl: "https://stale.example" }).login_url,
  undefined,
  "session builder drops sticky login_url even if present in form state"
);

// 3. 2-step OTP form validation + payload (static OTP + MPIN, and TOTP)
const otpForm = {
  ...EMPTY_DAST_AUTH_FORM,
  authType: "otp_form" as const,
  loginUrl: "https://portal.example/login",
  username: "7011554991",
  xpathUsername: "//input[@name='mobile']",
  xpathSendOtp: "//button[@id='send']",
  xpathOtp: "//div[@id='otp-boxes']",
  xpathSubmit: "//button[@id='verify']",
  otpSource: "static" as const,
  otpCode: "123456",
  mpin: "4321",
  xpathMpin: "//input[@name='mpin']",
  xpathMpinSubmit: "//button[@id='confirm']",
  loggedInIndicator: "My Loans",
};
assert.equal(validateDastAuthForm(otpForm).valid, true);
assert.equal(
  validateDastAuthForm({ ...otpForm, loggedInIndicator: "" }).valid,
  false,
  "otp without logged-in text must fail"
);
assert.equal(validateDastAuthForm({ ...otpForm, xpathMpin: "" }).valid, false, "mpin without xpath is invalid");
const otpPayload = buildDastAuthPayload(otpForm);
assert.equal(otpPayload.auth_type, "otp_form");
assert.equal(otpPayload.otp_source, "static");
assert.equal(otpPayload.otp_code, "123456");
assert.equal(otpPayload.mpin, "4321");
assert.equal(otpPayload.xpath_of_otp_field, "//div[@id='otp-boxes']");
assert.equal(otpPayload.xpath_of_send_otp_button, "//button[@id='send']");
assert.equal(otpPayload.xpath_of_mpin_field, "//input[@name='mpin']");

// Blank secrets omitted on profile edit
const editPayload = buildDastAuthPayload({ ...otpForm, otpCode: "", mpin: "" }, { omitBlankSecrets: true });
assert.equal(editPayload.otp_code, undefined);
assert.equal(editPayload.mpin, undefined);

// TOTP source validation + payload
const totpForm = { ...otpForm, otpSource: "totp" as const, otpCode: "", totpSecret: "JBSWY3DPEHPK3PXP", mpin: "", xpathMpin: "" };
assert.equal(validateDastAuthForm(totpForm).valid, true);
assert.equal(validateDastAuthForm({ ...totpForm, totpSecret: "" }).valid, false);
assert.equal(
  validateDastAuthForm({ ...totpForm, totpSecret: "not!!base32" }).valid,
  false,
  "invalid Base32 TOTP secret must fail client-side"
);
const totpPayload = buildDastAuthPayload(totpForm);
assert.equal(totpPayload.otp_source, "totp");
assert.equal(totpPayload.totp_secret, "JBSWY3DPEHPK3PXP");
assert.equal(totpPayload.otp_code, undefined);

// Auth-type switch clears sticky login_url when entering session mode
const switched = authFormForTypeSwitch(
  { ...otpForm, loginUrl: "https://auth.evil.example/login" },
  "session"
);
assert.equal(switched.loginUrl, "");

// 4. Rerun prefill preserves OTP/session non-secret fields and NEVER copies secrets
const otpRerun = dastRerunPrefill({
  scan_metadata: {
    target_url: "https://portal.example",
    scan_speed: "medium",
    max_urls: 25,
    auth: {
      auth_type: "otp_form",
      login_url: "https://portal.example/login",
      username: "7011554991",
      xpath_of_username_field: "//input[@name='mobile']",
      xpath_of_send_otp_button: "//button[@id='send']",
      xpath_of_otp_field: "//div[@id='otp-boxes']",
      xpath_of_submit_button: "//button[@id='verify']",
      otp_source: "static",
      otp_code: "Canary-OTP-999",
      mpin: "Canary-MPIN-888",
      session_cookie: "Canary-Cookie-777",
    },
  },
});
assert.equal(otpRerun?.auth_type, "otp_form");
assert.equal(otpRerun?.xpath_otp, "//div[@id='otp-boxes']");
assert.ok(!JSON.stringify(otpRerun).includes("Canary-"));

// 5. Public profile hydration leaves secrets empty
const hydrated = authFormFromPublic({
  auth_type: "otp_form",
  login_url: "https://portal.example/login",
  username: "7011554991",
  xpath_of_username_field: "//input[@name='mobile']",
  xpath_of_otp_field: "//input[@name='otp']",
  xpath_of_submit_button: "//button",
  otp_source: "totp",
});
assert.equal(hydrated.authType, "otp_form");
assert.equal(hydrated.otpSource, "totp");
assert.equal(hydrated.totpSecret, "");
assert.equal(hydrated.otpCode, "");

// 6. Interactive live-OTP mode requires no upfront otpCode / totpSecret and survives rerun prefill
const interactiveForm = {
  ...otpForm,
  otpSource: "interactive" as const,
  otpCode: "",
  totpSecret: "",
  mpin: "",
  xpathMpin: "",
};
assert.equal(validateDastAuthForm(interactiveForm).valid, true);
const interactivePayload = buildDastAuthPayload(interactiveForm);
assert.equal(interactivePayload.otp_source, "interactive");
assert.equal(interactivePayload.otp_code, undefined);
assert.equal(interactivePayload.totp_secret, undefined);

const interactiveRerun = dastRerunPrefill({
  scan_metadata: {
    target_url: "https://www.cholaone.com/",
    scan_speed: "medium",
    max_urls: 3,
    auth: {
      auth_type: "otp_form",
      login_url: "https://www.cholaone.com/#/login",
      username: "7011554991",
      xpath_of_username_field: "//input",
      xpath_of_otp_field: "//*[@role='group']",
      xpath_of_submit_button: "//*[@role='button']",
      otp_source: "interactive",
      logged_in_indicator: "Welcome",
    },
  },
});
assert.equal(interactiveRerun?.otp_source, "interactive");

// 7. Padded Base32, otpauth:// URI, CRLF, forbidden headers, and authHeaderName reset parity
assert.equal(validateDastAuthForm({ ...totpForm, totpSecret: "JBSWY3DPEHPK3PXP====" }).valid, true);
assert.equal(
  validateDastAuthForm({
    ...totpForm,
    totpSecret: "otpauth://totp/App:u@example.com?secret=JBSWY3DPEHPK3PXP&issuer=App",
  }).valid,
  true
);
assert.equal(validateDastAuthForm({ ...sessionForm, sessionCookie: "sid=abc\r\nX-Evil: 1" }).valid, false);
assert.equal(validateDastAuthForm({ ...sessionForm, authHeaderName: "Host" }).valid, false);
assert.equal(validateDastAuthForm({ ...sessionForm, authHeaderName: "Bad Header!" }).valid, false);
const resetHdrPayload = buildDastAuthPayload(
  { ...sessionForm, authHeaderValue: "", authHeaderName: "Authorization" },
  { omitBlankSecrets: true }
);
assert.equal(resetHdrPayload.auth_header_name, "Authorization");

// 8. Password mode accepts optional XPaths (auto-detect) and carries optional session check / indicator
const pwAutoForm = {
  ...EMPTY_DAST_AUTH_FORM,
  authType: "password" as const,
  loginUrl: "https://portal.example/csr/mpts/auth/tokenlogin?0",
  username: "Infosec",
  password: "R@nd0m:Pass#1",
  sessionCheckUrl: "https://portal.example/csr/mpts/home",
  loggedInIndicator: "CSR Dashboard",
};
assert.equal(validateDastAuthForm(pwAutoForm).valid, true);
assert.equal(validateDastAuthForm({ ...pwAutoForm, password: "" }).valid, false);
const pwAutoPayload = buildDastAuthPayload(pwAutoForm);
assert.equal(pwAutoPayload.auth_type, "password");
assert.equal(pwAutoPayload.xpath_of_username_field, undefined);
assert.equal(pwAutoPayload.session_check_url, "https://portal.example/csr/mpts/home");
assert.equal(pwAutoPayload.logged_in_indicator, "CSR Dashboard");

console.log("dast auth form: tests passed");
