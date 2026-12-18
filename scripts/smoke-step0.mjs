#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Standalone Step 0 live smoke-test for direct Linux-native XiaXiaoZhi HTTPS endpoints.
 * Node.js 20+ built-ins only, zero npm dependencies.
 *
 * Usage (SMS):
 *   XXZ_PHONE=138xxxxxxxx node scripts/smoke-step0.mjs --check-only
 *   XXZ_PHONE=138xxxxxxxx node scripts/smoke-step0.mjs --send [--check]
 *   XXZ_PHONE=138xxxxxxxx XXZ_CODE=123456 node scripts/smoke-step0.mjs --verify [--checkin]
 *
 * Usage (Enterprise SSO + optional WeChat QR phone binding):
 *   node scripts/smoke-step0.mjs --sso-start
 *   node scripts/smoke-step0.mjs --sso-step [--checkin] [--refresh-qr] [--bind-qr]
 *   node scripts/smoke-step0.mjs --sso-cancel
 *
 * Scope: strictly login + balance/usage + models + check-in (+ Hangyan balance status).
 * Chat completion probing (Probe 7) is omitted per updated scope (no VPS OpenAI proxy).
 *
 * Optional env / flags:
 *   XXZ_BASE_URL         default https://fxz.cmfj-ai.com
 *   XXZ_NETWORK_PROFILE  default school
 *   XXZ_TENANT_ID        default 10 for SSO (optional for SMS)
 *   XXZ_COMPLETION       optional completion token or relay URL from browser callback
 *   XXZ_TIMEOUT_MS       default 15000
 *   --minimal-headers    send only Content-Type/Accept on unauthenticated auth calls
 *
 * Secrets (phone, SMS code, tokens, macKey, uid, verifier, attemptToken, pollToken)
 * are never accepted via argv and are redacted from all output.
 * SSO mode stores ONLY short-lived attempt state in xxz_sso_attempt.tmp (mode 0600)
 * and deletes both xxz_sso_attempt.tmp and xxz_bind_qr.png on completion or cancel.
 */

import {
  constants as cryptoConstants,
  createHash,
  createHmac,
  createPublicKey,
  publicEncrypt,
  randomBytes,
  randomUUID,
} from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const SSO_TMP_PATH = path.join(SCRIPT_DIR, "xxz_sso_attempt.tmp");
const SSO_QR_PATH = path.join(SCRIPT_DIR, "xxz_bind_qr.png");
const DEFAULT_ENTERPRISE_REDIRECT_URI =
  "http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/callback";

const INSTALL_ID = randomUUID();

const DEFAULT_BASE_URL = "https://fxz.cmfj-ai.com";
const DEFAULT_NETWORK_PROFILE = "school";
const DEFAULT_TIMEOUT_MS = 15_000;

const RSA_PUBLIC_KEYS = {
  login:
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCHSKnI5sAVZjJgTvz3LPIAtZpUVLXLkjhiusYQmSX2tcuExAjpA+1+tsPtf6az7zcI76DBMLsr7fIZ/ekZVEOv0D6rniPL/rjjJLcDNtWviWoLG5tGH4IDelxVrIa6GpRXtT6whqj+Inykkc7eNI+cZwwC+Xu0b2kiwvHWu6xWDQIDAQAB",
  check:
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvrz8jdw6T5lH0lOOilhj1pZgz4/0hE0A67i0+lxINtw3AD7FpQmiYO/P2qofEVS5F/Hq/vrLeKVeEjyK8E3VFn2MB8ibVqFbBRxnbxMIpm+X95DSR6irDBQIc8Nq41HJy1bULE8KQrc5uvWStee2h7KyIIAWLQUhiV1vbm6CWMwIDAQAB",
};

const PATHS = {
  smsSend: "/uni-interface-service/assistant/auth/sms/send",
  loginCheck: "/uni-interface-service/assistant/auth/login/check",
  smsLogin: "/uni-interface-service/assistant/auth/login",
  currentUser: "/uni-interface-service/assistant/auth/current",
  enterpriseAttempts: "/uni-interface-service/assistant/auth/enterprise/desktop/attempts",
  wechatQrSessions: "/uni-interface-service/assistant/auth/wechat/qr/sessions",
  activityConfig: "/fee-meter-service/assistant/activity/power/config",
  activityEligibility: "/fee-meter-service/assistant/activity/power/eligibility",
  activitySummary: "/fee-meter-service/assistant/activity/power/account/summary",
  activityReceive: "/fee-meter-service/assistant/activity/power/gifts/receive",
  tokenAccount: "/fee-meter-service/api/token-accounts/getAccountInfo",
  models: "/fee-meter-service/api/openresty/models/options",
  hangyanBalance: "/fee-meter-service/assistant/hangyan/balance",
};

const SUCCESS_CODES = new Set(["0", "200", "1", "0000", "SUCCESS", "OK"]);
const KNOWN_SERVICE_PREFIXES = [
  "/uni-interface-service",
  "/fee-meter-service",
  "/ability-center",
];
const NESTED_LOGIN_KEYS = [
  "user",
  "currentUser",
  "session",
  "auth",
  "tokenInfo",
  "loginResult",
  "credentials",
];

const secretLiterals = new Set();

function registerSecret(value) {
  const s = typeof value === "string" ? value.trim() : "";
  if (s.length >= 4) secretLiterals.add(s);
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function redact(input, maxLen = 400) {
  let out = String(input ?? "");
  for (const secret of secretLiterals) {
    out = out.replace(new RegExp(escapeRegExp(secret), "g"), "[REDACTED]");
  }
  out = out
    .replace(/\b1[3-9]\d{9}\b/g, "[PHONE]")
    .replace(/\b1[3-9]\d\*{4}\d{4}\b/g, "[PHONE_MASKED]")
    .replace(/MAC\s+id="[^"]*"[^,\s]*/gi, "MAC [REDACTED]")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/\bsk-[A-Za-z0-9._-]{16,}\b/g, "[KEY]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[JWT]")
    .replace(/("(?:accessToken|access_token|macKey|mac_key|refreshToken|refresh_token|phone|mobile|mobileMasked|phoneCipher|smsCode|password|apiKey|token|secret)"\s*:\s*")([^"]*)(")/gi, "$1[REDACTED]$3")
    .replace(/[\r\n\t]+/g, " ")
    .trim();
  if (out.length > maxLen) return `${out.slice(0, maxLen)}…`;
  return out;
}

function encryptRsaPkcs1(value, publicKeyBase64) {
  const body = publicKeyBase64.match(/.{1,64}/g)?.join("\n") ?? publicKeyBase64;
  const pem = `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----`;
  return publicEncrypt(
    {
      key: createPublicKey(pem),
      padding: cryptoConstants.RSA_PKCS1_PADDING,
    },
    Buffer.from(String(value), "utf8"),
  ).toString("base64");
}

function validatePhone(raw) {
  const phone = String(raw ?? "").trim();
  if (!/^1[3-9]\d{9}$/.test(phone)) {
    throw new Error("XXZ_PHONE must be a valid 11-digit mainland China mobile number.");
  }
  registerSecret(phone);
  return phone;
}

function validateCode(raw) {
  const code = String(raw ?? "").trim();
  if (!/^\d{4,8}$/.test(code)) {
    throw new Error("XXZ_CODE must be a 4-8 digit SMS verification code (typically 6 digits).");
  }
  registerSecret(code);
  return code;
}

function isObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function parseJsonSafe(text) {
  if (typeof text !== "string" || !text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function normalizeKey(k) {
  return String(k ?? "")
    .replace(/[_\-\s]/g, "")
    .toLowerCase();
}

function pickField(raw, names) {
  if (!isObject(raw)) return undefined;
  const candidates = [raw];
  for (const key of NESTED_LOGIN_KEYS) {
    if (isObject(raw[key])) candidates.push(raw[key]);
  }
  for (const obj of candidates) {
    const byNorm = new Map();
    for (const [k, v] of Object.entries(obj)) {
      byNorm.set(normalizeKey(k), v);
    }
    for (const name of names) {
      const val = byNorm.get(normalizeKey(name));
      if (val !== undefined && val !== null && val !== "") return val;
    }
  }
  return undefined;
}

function pickString(raw, names) {
  const v = pickField(raw, names);
  return v === undefined || v === null ? "" : String(v).trim();
}

function normalizeExpiryMs(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    if (value < 1e11) return Math.round(value * 1000);
    if (value < 1e14) return Math.round(value);
  }
  const text = String(value).trim();
  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    if (Number.isFinite(n) && n > 0) {
      if (n < 1e11) return Math.round(n * 1000);
      if (n < 1e14) return Math.round(n);
    }
  }
  const parsed = Date.parse(text);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

function formatTtl(expiresMs, nowMs = Date.now()) {
  if (!expiresMs) return null;
  const diffMs = expiresMs - nowMs;
  const hours = Math.round((diffMs / 3_600_000) * 100) / 100;
  const days = Math.round((diffMs / 86_400_000) * 100) / 100;
  return { hours, days, expired: diffMs <= 0 };
}

function shanghaiDateKey(nowMs = Date.now()) {
  const shifted = new Date(nowMs + 8 * 3_600_000);
  const y = shifted.getUTCFullYear();
  const m = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const d = String(shifted.getUTCDate()).padStart(2, "0");
  return `${y}${m}${d}`;
}

function stripServicePrefix(pathname) {
  for (const prefix of KNOWN_SERVICE_PREFIXES) {
    if (pathname === prefix) return "/";
    if (pathname.startsWith(`${prefix}/`)) return pathname.slice(prefix.length);
  }
  return pathname;
}

function buildMacHeaders({
  url,
  method,
  auth,
  networkProfile,
  stripPrefix = false,
  accept = "application/json",
  extraHeaders = {},
}) {
  const target = url instanceof URL ? url : new URL(url);
  const verb = String(method).toUpperCase();
  const now = Date.now() + (Number.isFinite(auth.clockDiffMs) ? auth.clockDiffMs : 0);
  const nonce = `${now}:${randomBytes(4).toString("hex").toUpperCase()}`;
  const signedPath = stripPrefix ? stripServicePrefix(target.pathname) : target.pathname;
  const signingText = `${nonce}\n${verb}\n${signedPath}${target.search}\n${target.host}\n`;
  const mac = createHmac("sha256", auth.macKey).update(signingText).digest("base64");
  const tenantId = auth.tenantId || "0";

  const headers = new Headers(extraHeaders);
  headers.set("accept", accept);
  headers.set("request-url", target.href);
  headers.set("x-trace-id", randomBytes(16).toString("hex"));
  headers.set("x-request-id", randomUUID());
  headers.set("x-install-id", INSTALL_ID);
  headers.set("x-client-type", "DESKTOP");
  headers.set("x-source-system", "FXZ-DESKTOP");
  headers.set("x-fxz-network-profile", networkProfile);
  headers.set("tenantid", tenantId);
  headers.set("x-tenant-id", tenantId);
  if (auth.phoneCipher) headers.set("login-no", auth.phoneCipher);
  headers.set("authorization", `MAC id="${auth.accessToken}",nonce="${nonce}",mac="${mac}"`);
  return headers;
}

function envelopeMeta(payload) {
  if (!isObject(payload)) return { code: null, message: null, data: payload, okCode: null };
  const hasCode = "code" in payload;
  const code = hasCode ? String(payload.code ?? "").trim() : null;
  const message =
    typeof payload.message === "string"
      ? payload.message
      : typeof payload.msg === "string"
        ? payload.msg
        : typeof payload.error === "string"
          ? payload.error
          : isObject(payload.error) && typeof payload.error.message === "string"
            ? payload.error.message
            : null;
  const okCode = hasCode ? SUCCESS_CODES.has(code.toUpperCase()) : null;
  const data = "data" in payload ? payload.data : payload;
  const requestId = typeof payload.requestId === "string" ? payload.requestId : null;
  return { code, message, data, okCode, requestId };
}

async function readBoundedText(response, maxBytes = 65_536) {
  if (!response.body || typeof response.body.getReader !== "function") {
    const t = await response.text();
    return { text: t.slice(0, maxBytes), truncated: t.length > maxBytes };
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        chunks.push(value.subarray(0, maxBytes - total));
        total = maxBytes;
        truncated = true;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    if (truncated) {
      try {
        await reader.cancel();
      } catch {}
    }
    try {
      reader.releaseLock();
    } catch {}
  }
  return { text: Buffer.concat(chunks, total).toString("utf8"), truncated };
}

async function httpRequest(url, { method = "GET", headers, body, timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = 262_144 } = {}) {
  const started = Date.now();
  const response = await fetch(url, {
    method,
    headers,
    body,
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });
  const contentType = response.headers.get("content-type") ?? "";
  const { text, truncated } = await readBoundedText(response, maxBytes);
  return {
    status: response.status,
    ok: response.ok,
    contentType,
    elapsedMs: Date.now() - started,
    text,
    truncated,
    json: parseJsonSafe(text),
  };
}

function plainHeaders(url, networkProfile, hasBody, { minimal = false, tenantId = "" } = {}) {
  const h = new Headers({
    accept: "application/json",
  });
  if (hasBody) h.set("content-type", "application/json");
  if (!minimal) {
    h.set("request-url", url);
    h.set("x-trace-id", randomBytes(16).toString("hex"));
    h.set("x-request-id", randomUUID());
    h.set("x-install-id", INSTALL_ID);
    h.set("x-client-type", "DESKTOP");
    h.set("x-source-system", "FXZ-DESKTOP");
    h.set("x-fxz-network-profile", networkProfile);
    if (tenantId) {
      h.set("tenantid", tenantId);
      h.set("x-tenant-id", tenantId);
    }
  }
  return h;
}

function extractModelsList(data) {
  const arr = Array.isArray(data)
    ? data
    : Array.isArray(data?.models)
      ? data.models
      : Array.isArray(data?.options)
        ? data.options
        : Array.isArray(data?.list)
          ? data.list
          : Array.isArray(data?.records)
            ? data.records
            : [];
  const ids = [];
  for (const item of arr) {
    if (!isObject(item) || item.enabled === false) continue;
    const id = String(item.modelCode ?? item.id ?? item.model ?? "").trim();
    if (id && !ids.includes(id)) ids.push(id);
  }
  return ids;
}

function extractTenantIdFromCurrent(current) {
  if (!isObject(current)) return "";
  const direct = pickString(current, ["loginTenantId", "tenantId", "curTenantId"]);
  if (direct) return direct;
  if (Array.isArray(current.tenantList) && current.tenantList.length) {
    const match =
      current.tenantList.find((t) => t?.isDefault === true || t?.current === true) ??
      current.tenantList[0];
    if (match?.tenantId !== undefined && match?.tenantId !== null) {
      return String(match.tenantId).trim();
    }
  }
  return "";
}

function printStep(name, info) {
  console.log(JSON.stringify({ step: name, ...info }));
}

function parseArgs(argv) {
  const allowed = new Set([
    "--send",
    "--verify",
    "--checkin",
    "--check",
    "--check-only",
    "--minimal-headers",
    "--sso-start",
    "--sso-step",
    "--sso-cancel",
    "--refresh-qr",
    "--bind-qr",
    "--help",
    "-h",
  ]);
  const flags = new Set();
  for (const arg of argv) {
    if (/\b1[3-9]\d{9}\b/.test(arg) || /^--(?:phone|code|sms|token|key)/i.test(arg)) {
      throw new Error("Do not pass phone numbers, SMS codes, or secrets via argv; use XXZ_PHONE / XXZ_CODE env vars.");
    }
    if (!allowed.has(arg)) {
      throw new Error(`Unknown argument: ${arg}. Use --help for usage.`);
    }
    flags.add(arg);
  }
  return flags;
}

async function runLoginCheck(phone, { baseUrl, networkProfile, timeoutMs, minimalHeaders, tenantId }) {
  const checkUrl = `${baseUrl}${PATHS.loginCheck}`;
  const checkRes = await httpRequest(checkUrl, {
    method: "POST",
    headers: plainHeaders(checkUrl, networkProfile, true, { minimal: minimalHeaders, tenantId }),
    body: JSON.stringify({
      phone: encryptRsaPkcs1(phone, RSA_PUBLIC_KEYS.check),
      loginType: "SMS",
      clientType: "DESKTOP",
      networkProfile,
    }),
    timeoutMs,
  });
  const meta = envelopeMeta(checkRes.json);
  const dataObj = isObject(meta.data) ? meta.data : null;
  printStep("login_check", {
    httpStatus: checkRes.status,
    elapsedMs: checkRes.elapsedMs,
    code: meta.code,
    okCode: meta.okCode,
    requestId: meta.requestId,
    message: meta.message ? redact(meta.message, 160) : null,
    hasActiveSession: dataObj && "hasActiveSession" in dataObj ? Boolean(dataObj.hasActiveSession) : null,
    dataKeys: dataObj ? Object.keys(dataObj).slice(0, 20) : [],
    ...(dataObj
      ? Object.fromEntries(
          Object.entries(dataObj)
            .filter(([k, v]) => typeof v === "boolean" && k !== "hasActiveSession")
            .slice(0, 10),
        )
      : {}),
  });
  return { checkRes, meta };
}

async function runSend({ baseUrl, networkProfile, timeoutMs, withCheck, minimalHeaders, tenantId }) {
  const phone = validatePhone(process.env.XXZ_PHONE);
  if (withCheck) {
    await runLoginCheck(phone, { baseUrl, networkProfile, timeoutMs, minimalHeaders, tenantId });
  }

  const sendUrl = `${baseUrl}${PATHS.smsSend}`;
  const res = await httpRequest(sendUrl, {
    method: "POST",
    headers: plainHeaders(sendUrl, networkProfile, true, { minimal: minimalHeaders, tenantId }),
    body: JSON.stringify({
      phone: encryptRsaPkcs1(phone, RSA_PUBLIC_KEYS.login),
      clientType: "DESKTOP",
    }),
    timeoutMs,
  });
  const meta = envelopeMeta(res.json);
  printStep("sms_send", {
    httpStatus: res.status,
    elapsedMs: res.elapsedMs,
    code: meta.code,
    okCode: meta.okCode,
    requestId: meta.requestId,
    message: meta.message ? redact(meta.message, 200) : redact(res.text, 120),
  });
  if (!res.ok || meta.okCode === false) process.exitCode = 1;
}

async function runVerify({ baseUrl, networkProfile, timeoutMs, doCheckin, minimalHeaders, tenantId: envTenantId }) {
  const phone = validatePhone(process.env.XXZ_PHONE);
  const code = validateCode(process.env.XXZ_CODE);

  // 0. SMS Login
  const loginUrl = `${baseUrl}${PATHS.smsLogin}`;
  const loginRes = await httpRequest(loginUrl, {
    method: "POST",
    headers: plainHeaders(loginUrl, networkProfile, true, { minimal: minimalHeaders, tenantId: envTenantId }),
    body: JSON.stringify({
      phone: encryptRsaPkcs1(phone, RSA_PUBLIC_KEYS.login),
      smsCode: code,
      loginType: "SMS",
      clientType: "DESKTOP",
      networkProfile,
      campusEditionAutoRegister: false,
      collegePackageRulesJson: null,
    }),
    timeoutMs,
  });
  const loginMeta = envelopeMeta(loginRes.json);
  const raw = isObject(loginMeta.data) ? loginMeta.data : {};

  const accessToken = pickString(raw, ["accessToken", "access_token", "access", "token"]);
  const macKey = pickString(raw, ["macKey", "mac_key", "signKey"]);
  const refreshToken = pickString(raw, ["refreshToken", "refresh_token", "refresh"]);
  const phoneCipher = pickString(raw, ["phoneCipher", "phone_cipher"]);
  const sessionId = pickString(raw, ["sessionId", "session_id"]);
  const uid = pickString(raw, ["userId", "user_id", "ownerUserId", "owner_user_id", "externalUserId"]);
  const tenantId = extractTenantIdFromCurrent(raw) || envTenantId;
  const expiresMs = normalizeExpiryMs(
    pickField(raw, ["expiresAt", "expireAt", "expiration", "expiredAt", "expires"]),
  );
  const serverTimeMs = normalizeExpiryMs(
    pickField(raw, ["serverTime"]) ?? (isObject(loginRes.json) ? loginRes.json.timestamp : null),
  );
  const clockDiffMs = serverTimeMs ? serverTimeMs - Date.now() : 0;

  for (const s of [accessToken, macKey, refreshToken, phoneCipher, sessionId, uid]) {
    registerSecret(s);
  }
  if (isObject(raw)) {
    for (const k of ["mobile", "mobileMasked", "phone", "loginName", "displayName", "realName", "nickname"]) {
      registerSecret(pickString(raw, [k]));
    }
  }

  printStep("sms_login", {
    httpStatus: loginRes.status,
    elapsedMs: loginRes.elapsedMs,
    code: loginMeta.code,
    okCode: loginMeta.okCode,
    message: loginMeta.message ? redact(loginMeta.message, 160) : null,
    present: {
      accessToken: Boolean(accessToken),
      macKey: Boolean(macKey),
      refreshToken: Boolean(refreshToken),
      tenantId: Boolean(tenantId),
      uid: Boolean(uid),
    },
    isXmuTenant10: tenantId === "10",
    expiresTtl: formatTtl(expiresMs),
    clockDiffSec: Math.round(clockDiffMs / 1000),
    topKeys: isObject(raw) ? Object.keys(raw).slice(0, 25) : [],
  });

  if (!loginRes.ok || loginMeta.okCode === false || !accessToken || !macKey) {
    process.exitCode = 1;
    return;
  }

  await runPostLoginProbes(
    { accessToken, macKey, tenantId, phoneCipher, uid, clockDiffMs },
    { baseUrl, networkProfile, timeoutMs, doCheckin },
  );
}

async function runPostLoginProbes(auth, { baseUrl, networkProfile, timeoutMs, doCheckin }) {
  const stripByPrefix = new Map();
  const servicePrefixOf = (apiPath) =>
    KNOWN_SERVICE_PREFIXES.find((p) => apiPath === p || apiPath.startsWith(`${p}/`)) ?? "";

  function isAuthInvalid(res) {
    if (res.status === 401) return true;
    const code = String(envelopeMeta(res.json).code ?? "").toUpperCase();
    return code === "UC/AUTH_TOKEN_INVALID" || code === "401" || code === "TOKEN_INVALID";
  }

  async function macCall(method, apiPath, { bodyObj, accept = "application/json", maxBytes = 262_144, reqTimeoutMs = timeoutMs } = {}) {
    const url = `${baseUrl}${apiPath}`;
    const prefix = servicePrefixOf(apiPath);
    const hasBody = bodyObj !== undefined;
    const body = hasBody ? JSON.stringify(bodyObj) : undefined;
    const extraHeaders = hasBody ? { "content-type": "application/json" } : {};
    const initialStrip = stripByPrefix.has(prefix) ? stripByPrefix.get(prefix) : false;

    const sendOnce = (sp) =>
      httpRequest(url, {
        method,
        headers: buildMacHeaders({ url, method, auth, networkProfile, stripPrefix: sp, accept, extraHeaders }),
        body,
        timeoutMs: reqTimeoutMs,
        maxBytes,
      });

    let res = await sendOnce(initialStrip);
    let usedStrip = initialStrip;
    if (prefix && !stripByPrefix.has(prefix) && isAuthInvalid(res)) {
      const alt = await sendOnce(!initialStrip);
      if (!isAuthInvalid(alt)) {
        res = alt;
        usedStrip = !initialStrip;
        stripByPrefix.set(prefix, usedStrip);
      } else {
        printStep("mac_signing_fallback_check", {
          service: prefix,
          fullPathStatus: res.status,
          fullPathCode: envelopeMeta(res.json).code,
          strippedPathStatus: alt.status,
          strippedPathCode: envelopeMeta(alt.json).code,
        });
      }
    } else if (prefix && !stripByPrefix.has(prefix) && !isAuthInvalid(res)) {
      stripByPrefix.set(prefix, initialStrip);
    }
    return { ...res, macSigningMode: usedStrip ? "stripped-service-prefix" : "full-path" };
  }

  const macGet = (apiPath) => macCall("GET", apiPath);
  const macPost = (apiPath, bodyObj, opts = {}) =>
    macCall("POST", apiPath, { bodyObj, maxBytes: 65_536, ...opts });

  // Probe 0: /auth/current (also enriches tenantId/uid & checks MAC path signing mode)
  const curRes = await macGet(PATHS.currentUser);
  const curMeta = envelopeMeta(curRes.json);
  if (isObject(curMeta.data)) {
    for (const k of ["mobile", "mobileMasked", "phone", "loginName", "displayName", "realName", "nickname", "userId", "ownerUserId", "externalUserId", "rawUserId"]) {
      registerSecret(pickString(curMeta.data, [k]));
    }
    const enrichedTenant = extractTenantIdFromCurrent(curMeta.data);
    if (enrichedTenant) auth.tenantId = enrichedTenant;
    const enrichedUid = pickString(curMeta.data, ["userId", "ownerUserId", "externalUserId"]);
    if (enrichedUid && !auth.uid) auth.uid = enrichedUid;
  }
  printStep("probe_0_auth_current", {
    path: PATHS.currentUser,
    macSigningMode: curRes.macSigningMode,
    httpStatus: curRes.status,
    elapsedMs: curRes.elapsedMs,
    code: curMeta.code,
    okCode: curMeta.okCode,
    message: curMeta.message ? redact(curMeta.message, 160) : null,
    hasTenantId: Boolean(auth.tenantId),
    isXmuTenant10: auth.tenantId === "10",
    tenantCount: Array.isArray(curMeta.data?.tenantList) ? curMeta.data.tenantList.length : null,
    hasUid: Boolean(auth.uid),
    authMode: isObject(curMeta.data) && typeof curMeta.data.authMode === "string" ? curMeta.data.authMode : null,
  });

  // Probe 1: activity config
  const cfgRes = await macGet(PATHS.activityConfig);
  const cfgMeta = envelopeMeta(cfgRes.json);
  const cfg = isObject(cfgMeta.data) ? cfgMeta.data : {};
  printStep("probe_1_activity_config", {
    path: PATHS.activityConfig,
    macSigningMode: cfgRes.macSigningMode,
    httpStatus: cfgRes.status,
    elapsedMs: cfgRes.elapsedMs,
    code: cfgMeta.code,
    okCode: cfgMeta.okCode,
    enabled: cfg.enabled ?? null,
    activityActive: cfg.activityActive ?? null,
    firstGiftEnabled: cfg.firstGiftEnabled ?? null,
    dailyGiftEnabled: cfg.dailyGiftEnabled ?? null,
    message: cfgMeta.okCode === false ? redact(cfgMeta.message ?? cfgRes.text, 160) : null,
  });

  // Probe 2: activity eligibility
  const elgRes = await macGet(PATHS.activityEligibility);
  const elgMeta = envelopeMeta(elgRes.json);
  const elg = isObject(elgMeta.data) ? elgMeta.data : {};
  printStep("probe_2_activity_eligibility", {
    path: PATHS.activityEligibility,
    httpStatus: elgRes.status,
    elapsedMs: elgRes.elapsedMs,
    code: elgMeta.code,
    okCode: elgMeta.okCode,
    activityActive: elg.activityActive ?? null,
    showActivity: elg.showActivity ?? null,
    firstCanReceive: elg.firstGift?.canReceive ?? null,
    firstReceivedToday: elg.firstGift?.receivedToday ?? null,
    firstAmount: elg.firstGift?.amount ?? null,
    dailyCanReceive: elg.dailyGift?.canReceive ?? null,
    dailyReceivedToday: elg.dailyGift?.receivedToday ?? null,
    dailyAmount: elg.dailyGift?.amount ?? null,
    blockReason: elg.dailyGift?.blockReason ?? elg.firstGift?.blockReason ?? elg.blockReason ?? null,
    message: elgMeta.okCode === false ? redact(elgMeta.message ?? elgRes.text, 160) : null,
  });

  // Probe 3: activity summary
  const sumRes = await macGet(PATHS.activitySummary);
  const sumMeta = envelopeMeta(sumRes.json);
  const sum = isObject(sumMeta.data) ? sumMeta.data : {};
  printStep("probe_3_activity_summary", {
    path: PATHS.activitySummary,
    httpStatus: sumRes.status,
    elapsedMs: sumRes.elapsedMs,
    code: sumMeta.code,
    okCode: sumMeta.okCode,
    balance: sum.balance ?? null,
    totalReceived: sum.totalReceived ?? null,
    totalConsumed: sum.totalConsumed ?? null,
    message: sumMeta.okCode === false ? redact(sumMeta.message ?? sumRes.text, 160) : null,
  });

  // Probe 4: token account info
  const accRes = await macGet(PATHS.tokenAccount);
  const accMeta = envelopeMeta(accRes.json);
  const acc = isObject(accMeta.data) ? accMeta.data : {};
  printStep("probe_4_token_account", {
    path: PATHS.tokenAccount,
    httpStatus: accRes.status,
    elapsedMs: accRes.elapsedMs,
    code: accMeta.code,
    okCode: accMeta.okCode,
    quotaDisplayUnit: acc.quotaDisplayUnit ?? acc.quotaUnit ?? null,
    tokenUsedMonthly: acc.tokenUsedMonthly ?? acc.usedQuota ?? null,
    tokenLimitMonthly: acc.tokenLimitMonthly ?? acc.totalQuota ?? null,
    cloudPowerExchangeRate: acc.cloudPowerExchangeRate ?? null,
    message: accMeta.okCode === false ? redact(accMeta.message ?? accRes.text, 160) : null,
  });

  // Probe 5: models/options
  let modPath = PATHS.models;
  let modRes = await macGet(modPath);
  let modMeta = envelopeMeta(modRes.json);
  let modelIds = extractModelsList(modMeta.data);
  if (modRes.ok && modMeta.okCode !== false && modelIds.length === 0) {
    modPath = `${PATHS.models}?pageNum=1&pageSize=100`;
    modRes = await macGet(modPath);
    modMeta = envelopeMeta(modRes.json);
    modelIds = extractModelsList(modMeta.data);
  }
  const aqModels = modelIds.filter((id) => id.startsWith("aq-gateway-"));
  const hangyanModels = modelIds.filter((id) => id.startsWith("lingxi-hangyan-"));
  printStep("probe_5_models_options", {
    path: modPath,
    httpStatus: modRes.status,
    elapsedMs: modRes.elapsedMs,
    code: modMeta.code,
    okCode: modMeta.okCode,
    modelCount: modelIds.length,
    aqGatewayCount: aqModels.length,
    hangyanCount: hangyanModels.length,
    first5: modelIds.slice(0, 5),
    message: modMeta.okCode === false ? redact(modMeta.message ?? modRes.text, 160) : null,
  });

  // Probe 6: hangyan balance (status/code only)
  const hyRes = await macGet(PATHS.hangyanBalance);
  const hyMeta = envelopeMeta(hyRes.json);
  printStep("probe_6_hangyan_balance", {
    path: PATHS.hangyanBalance,
    httpStatus: hyRes.status,
    elapsedMs: hyRes.elapsedMs,
    code: hyMeta.code,
    okCode: hyMeta.okCode,
  });

  // Probe 7 (chat completions) intentionally skipped per updated scope (no VPS OpenAI proxy).

  // Probe 8 (optional, explicit --checkin only)
  if (doCheckin) {
    const giftType =
      elg.firstGift?.canReceive === true && cfg.firstGiftEnabled !== false
        ? "FIRST_LOGIN"
        : elg.dailyGift?.canReceive === true && cfg.dailyGiftEnabled !== false
          ? "DAILY"
          : null;
    if (!giftType) {
      printStep("probe_8_checkin", { skipped: true, reason: "no_claimable_gift_in_eligibility" });
    } else {
      const idempotencyKey = `${auth.uid || "user"}-${giftType}-${shanghaiDateKey()}`;
      const chkRes = await macPost(PATHS.activityReceive, { giftType, idempotencyKey });
      const chkMeta = envelopeMeta(chkRes.json);
      printStep("probe_8_checkin", {
        path: PATHS.activityReceive,
        giftType,
        httpStatus: chkRes.status,
        elapsedMs: chkRes.elapsedMs,
        code: chkMeta.code,
        okCode: chkMeta.okCode,
        amount: isObject(chkMeta.data) ? (chkMeta.data.amount ?? null) : null,
        message: chkMeta.message ? redact(chkMeta.message, 160) : null,
      });
    }
  }
}

async function unlinkSafe(filePath) {
  try {
    await fs.unlink(filePath);
  } catch {}
}

async function saveSsoState(stateObj) {
  const raw = JSON.stringify(stateObj);
  await fs.writeFile(SSO_TMP_PATH, raw, { encoding: "utf8", mode: 0o600 });
  try {
    await fs.chmod(SSO_TMP_PATH, 0o600);
  } catch {}
}

async function loadSsoState() {
  let raw;
  try {
    raw = await fs.readFile(SSO_TMP_PATH, "utf8");
  } catch {
    throw new Error("No pending SSO attempt found. Run --sso-start first.");
  }
  const parsed = parseJsonSafe(raw);
  if (!isObject(parsed) || !parsed.attemptId || !parsed.attemptToken) {
    throw new Error("Pending SSO attempt file is invalid. Run --sso-cancel and start again.");
  }
  for (const s of [parsed.attemptToken, parsed.verifier, parsed.state, parsed.qr?.scene, parsed.qr?.pollToken]) {
    registerSecret(s);
  }
  return parsed;
}

async function cleanupSsoFiles() {
  await unlinkSafe(SSO_TMP_PATH);
  await unlinkSafe(SSO_QR_PATH);
}

function parseCompletionInput(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return "";
  if (text.startsWith("http://") || text.startsWith("https://")) {
    try {
      const u = new URL(text);
      const comp = u.searchParams.get("completion") ?? u.searchParams.get("code") ?? "";
      if (comp) {
        registerSecret(comp);
        return comp;
      }
    } catch {}
  }
  registerSecret(text);
  return text;
}

function buildAuthFromRaw(raw, fallbackTenantId, serverTimeHint = null) {
  if (!isObject(raw)) return null;
  const accessToken = pickString(raw, ["accessToken", "access_token", "access", "token"]);
  const macKey = pickString(raw, ["macKey", "mac_key", "signKey"]);
  if (!accessToken || !macKey) return null;
  const refreshToken = pickString(raw, ["refreshToken", "refresh_token", "refresh"]);
  const phoneCipher = pickString(raw, ["phoneCipher", "phone_cipher"]);
  const sessionId = pickString(raw, ["sessionId", "session_id"]);
  const uid = pickString(raw, ["userId", "user_id", "ownerUserId", "owner_user_id", "externalUserId"]);
  const tenantId = extractTenantIdFromCurrent(raw) || fallbackTenantId || "10";
  const expiresMs = normalizeExpiryMs(
    pickField(raw, ["expiresAt", "expireAt", "expiration", "expiredAt", "expires"]),
  );
  const serverTimeMs = normalizeExpiryMs(pickField(raw, ["serverTime"]) ?? serverTimeHint);
  const clockDiffMs = serverTimeMs ? serverTimeMs - Date.now() : 0;
  for (const s of [accessToken, macKey, refreshToken, phoneCipher, sessionId, uid]) registerSecret(s);
  for (const k of ["mobile", "mobileMasked", "phone", "loginName", "displayName", "realName", "nickname"]) {
    registerSecret(pickString(raw, [k]));
  }
  return {
    auth: { accessToken, macKey, tenantId, phoneCipher, uid, clockDiffMs },
    summary: {
      present: {
        accessToken: true,
        macKey: true,
        refreshToken: Boolean(refreshToken),
        tenantId: Boolean(tenantId),
        uid: Boolean(uid),
      },
      isXmuTenant10: tenantId === "10",
      expiresTtl: formatTtl(expiresMs),
      clockDiffSec: Math.round(clockDiffMs / 1000),
      topKeys: Object.keys(raw).slice(0, 25),
    },
  };
}

async function runSsoStart({ baseUrl, networkProfile, timeoutMs, tenantId }) {
  const tid = tenantId || "10";
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const state = randomBytes(32).toString("base64url");
  registerSecret(verifier);
  registerSecret(state);

  const url = `${baseUrl}${PATHS.enterpriseAttempts}`;
  const res = await httpRequest(url, {
    method: "POST",
    headers: plainHeaders(url, networkProfile, true),
    body: JSON.stringify({
      tenantId: tid,
      callbackMode: "LOOPBACK",
      redirectUri: DEFAULT_ENTERPRISE_REDIRECT_URI,
      state,
      challenge,
    }),
    timeoutMs,
  });
  const meta = envelopeMeta(res.json);
  const data = isObject(meta.data) ? meta.data : {};
  if (!res.ok || meta.okCode === false || !data.attemptId || !data.authorizeUrl) {
    printStep("sso_start", {
      httpStatus: res.status,
      code: meta.code,
      okCode: meta.okCode,
      message: meta.message ? redact(meta.message, 200) : redact(res.text, 120),
    });
    process.exitCode = 1;
    return;
  }
  registerSecret(String(data.attemptToken ?? ""));
  await saveSsoState({
    attemptId: String(data.attemptId),
    attemptToken: String(data.attemptToken ?? ""),
    verifier,
    state,
    tenantId: tid,
    deviceId: INSTALL_ID,
    expiresAt: data.expiresAt ?? null,
    createdAt: Date.now(),
  });
  await unlinkSafe(SSO_QR_PATH);

  // authorizeUrl is printed intentionally so the user can open it in their browser.
  printStep("sso_start", {
    httpStatus: res.status,
    code: meta.code,
    attemptId: String(data.attemptId),
    tenantId: tid,
    callbackMode: data.callbackMode ?? null,
    status: data.status ?? null,
    ttlSec: data.expiresAt ? Math.round((Number(data.expiresAt) - Date.now()) / 1000) : null,
    authorizeUrl: String(data.authorizeUrl),
    next: "Open authorizeUrl in your browser, finish XMU login, then run --sso-step.",
  });
}

async function runSsoStep({ baseUrl, networkProfile, timeoutMs, doCheckin, forceRefreshQr, forceBindQr }) {
  const sso = await loadSsoState();
  const attemptBase = `${baseUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(sso.attemptId)}`;
  const postAttempt = (subpath, bodyObj = {}) => {
    const url = `${attemptBase}${subpath}`;
    const headers = plainHeaders(url, networkProfile, true);
    headers.set("x-fxz-enterprise-attempt", sso.attemptToken);
    return httpRequest(url, { method: "POST", headers, body: JSON.stringify(bodyObj), timeoutMs });
  };

  const completion = parseCompletionInput(process.env.XXZ_COMPLETION);
  const pollPath = completion ? "/relay-resume" : "/resume";
  const pollBody = completion
    ? { completion, state: sso.state, verifier: sso.verifier }
    : {};
  const pollRes = await postAttempt(pollPath, pollBody);
  const pollMeta = envelopeMeta(pollRes.json);
  const pollData = isObject(pollMeta.data) ? pollMeta.data : {};
  let status = String(pollData.status ?? "").trim().toUpperCase();
  printStep("sso_poll", {
    subpath: pollPath,
    httpStatus: pollRes.status,
    code: pollMeta.code,
    okCode: pollMeta.okCode,
    status: status || null,
    dataKeys: Object.keys(pollData).slice(0, 20),
    message: pollMeta.message ? redact(pollMeta.message, 160) : null,
  });

  async function tryFinalizeFrom(initialData, serverTs) {
    let found = buildAuthFromRaw(initialData, sso.tenantId, serverTs);
    if (found) return found;
    for (const [sub, body] of [
      ["/result", {}],
      ["/exchange", { verifier: sso.verifier }],
      ["/claim", { verifier: sso.verifier }],
    ]) {
      const r = await postAttempt(sub, body);
      const m = envelopeMeta(r.json);
      const d = isObject(m.data) ? m.data : {};
      printStep("sso_finalize_try", {
        subpath: sub,
        httpStatus: r.status,
        code: m.code,
        okCode: m.okCode,
        status: d.status ?? null,
        dataKeys: Object.keys(d).slice(0, 20),
      });
      if (d.status) status = String(d.status).trim().toUpperCase();
      found = buildAuthFromRaw(d, sso.tenantId, isObject(r.json) ? r.json.timestamp : null);
      if (found) return found;
      if (status === "NEED_PHONE") return null;
    }
    return null;
  }

  let extracted = buildAuthFromRaw(pollData, sso.tenantId, isObject(pollRes.json) ? pollRes.json.timestamp : null);

  if (!extracted && status === "NEED_PHONE") {
    const writeQrPng = async (b64) => {
      const clean = String(b64 ?? "").replace(/^data:image\/\w+;base64,/, "").trim();
      if (!clean) return 0;
      const buf = Buffer.from(clean, "base64");
      await fs.writeFile(SSO_QR_PATH, buf);
      return buf.byteLength;
    };

    if (!sso.qr) {
      const devId = sso.deviceId || INSTALL_ID;
      const qrRes = await postAttempt("/qr", {
        edition: "SCHOOL",
        brand: "xia",
        deviceId: devId,
        deviceName: "Linux-Smoke",
        clientType: "DESKTOP",
        clientInstanceId: `desktop:${devId}`,
        windowId: "main",
        consent: { agreed: true, confirmedAt: new Date().toISOString() },
      });
      const qrMeta = envelopeMeta(qrRes.json);
      const qrData = isObject(qrMeta.data) ? qrMeta.data : {};
      if (!qrRes.ok || qrMeta.okCode === false || !qrData.scene) {
        printStep("sso_qr_create", {
          httpStatus: qrRes.status,
          code: qrMeta.code,
          message: qrMeta.message ? redact(qrMeta.message, 160) : null,
        });
        process.exitCode = 1;
        return;
      }
      registerSecret(String(qrData.scene));
      registerSecret(String(qrData.pollToken ?? ""));
      const bytes = await writeQrPng(qrData.qrCodeBase64);
      sso.qr = {
        scene: String(qrData.scene),
        pollToken: String(qrData.pollToken ?? ""),
        expiresAt: qrData.expiresAt ?? null,
      };
      await saveSsoState(sso);
      printStep("sso_qr_create", {
        httpStatus: qrRes.status,
        code: qrMeta.code,
        qrStatus: qrData.status ?? "WAITING",
        qrFile: SSO_QR_PATH,
        qrBytes: bytes,
        expiresAt: qrData.expiresAt ?? null,
        next: "Scan xxz_bind_qr.png with WeChat and confirm, then run --sso-step again.",
      });
      return;
    }

    if (forceRefreshQr) {
      const rfRes = await postAttempt("/refresh-qr", { scene: sso.qr.scene, pollToken: sso.qr.pollToken });
      const rfMeta = envelopeMeta(rfRes.json);
      const rfData = isObject(rfMeta.data) ? rfMeta.data : {};
      if (rfRes.ok && rfMeta.okCode !== false && rfData.scene) {
        registerSecret(String(rfData.scene));
        registerSecret(String(rfData.pollToken ?? ""));
        const bytes = await writeQrPng(rfData.qrCodeBase64);
        sso.qr = { scene: String(rfData.scene), pollToken: String(rfData.pollToken ?? ""), expiresAt: rfData.expiresAt ?? null };
        await saveSsoState(sso);
        printStep("sso_qr_refresh", { httpStatus: rfRes.status, code: rfMeta.code, qrFile: SSO_QR_PATH, qrBytes: bytes });
      } else {
        printStep("sso_qr_refresh", { httpStatus: rfRes.status, code: rfMeta.code, message: rfMeta.message ? redact(rfMeta.message, 160) : null });
      }
      return;
    }

    // Poll standalone WeChat QR status endpoint
    const stUrl = `${baseUrl}${PATHS.wechatQrSessions}/${encodeURIComponent(sso.qr.scene)}/status`;
    const stHeaders = plainHeaders(stUrl, networkProfile, false);
    stHeaders.set("x-fxz-qr-poll-token", sso.qr.pollToken);
    const stRes = await httpRequest(stUrl, { method: "GET", headers: stHeaders, timeoutMs });
    const stMeta = envelopeMeta(stRes.json);
    const stData = isObject(stMeta.data) ? stMeta.data : {};
    const qrStatus = String(stData.status ?? "UNKNOWN").trim().toUpperCase();
    printStep("sso_qr_status", {
      httpStatus: stRes.status,
      code: stMeta.code,
      qrStatus,
      message: stData.message ? redact(stData.message, 160) : null,
    });

    if (qrStatus === "EXPIRED") {
      const rfRes = await postAttempt("/refresh-qr", { scene: sso.qr.scene, pollToken: sso.qr.pollToken });
      const rfMeta = envelopeMeta(rfRes.json);
      const rfData = isObject(rfMeta.data) ? rfMeta.data : {};
      if (rfRes.ok && rfMeta.okCode !== false && rfData.scene) {
        const bytes = await writeQrPng(rfData.qrCodeBase64);
        sso.qr = { scene: String(rfData.scene), pollToken: String(rfData.pollToken ?? ""), expiresAt: rfData.expiresAt ?? null };
        await saveSsoState(sso);
        printStep("sso_qr_refreshed", { qrFile: SSO_QR_PATH, qrBytes: bytes });
      }
      return;
    }

    if (qrStatus === "CONSUMED") {
      sso.qr = null;
      await saveSsoState(sso);
      printStep("sso_qr_terminal", {
        qrStatus,
        message: "QR session already consumed; re-run --sso-step to generate a fresh QR or verify status.",
      });
      return;
    }

    if (forceBindQr || ["AUTHORIZED", "DELIVERING", "CONFIRMED", "SCANNED_CONFIRMED"].includes(qrStatus)) {
      const consumeRequestId = sso.qr.consumeRequestId || randomUUID();
      sso.qr.consumeRequestId = consumeRequestId;
      await saveSsoState(sso);
      const bdRes = await postAttempt("/bind-qr", {
        scene: sso.qr.scene,
        pollToken: sso.qr.pollToken,
        consumeRequestId,
      });
      const bdMeta = envelopeMeta(bdRes.json);
      const bdData = isObject(bdMeta.data) ? bdMeta.data : {};
      printStep("sso_bind_qr", {
        httpStatus: bdRes.status,
        code: bdMeta.code,
        okCode: bdMeta.okCode,
        status: bdData.status ?? null,
        dataKeys: Object.keys(bdData).slice(0, 20),
        message: bdMeta.message ? redact(bdMeta.message, 160) : null,
      });
      if (bdRes.ok && bdMeta.okCode !== false) {
        extracted = await tryFinalizeFrom(bdData, isObject(bdRes.json) ? bdRes.json.timestamp : null);
      }
    } else {
      return;
    }
  } else if (!extracted && ["RESULT_READY", "LOGIN_SUCCEEDED", "VERIFYING", "RECOVERY_REQUIRED"].includes(status)) {
    extracted = await tryFinalizeFrom(pollData, isObject(pollRes.json) ? pollRes.json.timestamp : null);
  }

  if (extracted) {
    printStep("sso_login", extracted.summary);
    if (sso.qr?.scene && sso.qr?.pollToken && sso.qr?.consumeRequestId) {
      const ackUrl = `${baseUrl}${PATHS.wechatQrSessions}/${encodeURIComponent(sso.qr.scene)}/ack`;
      const ackHeaders = plainHeaders(ackUrl, networkProfile, true);
      ackHeaders.set("x-fxz-qr-poll-token", sso.qr.pollToken);
      await httpRequest(ackUrl, {
        method: "POST",
        headers: ackHeaders,
        body: JSON.stringify({ consumeRequestId: sso.qr.consumeRequestId }),
        timeoutMs,
      }).catch(() => {});
    }
    try {
      await runPostLoginProbes(extracted.auth, { baseUrl, networkProfile, timeoutMs, doCheckin });
    } finally {
      await cleanupSsoFiles();
      printStep("sso_cleanup", { removedTmp: true, removedQr: true });
    }
    return;
  }

  if (["EXPIRED", "CANCELLED", "RESTART_REQUIRED", "FAILED"].includes(status)) {
    printStep("sso_terminal", { status, cleanedUp: ["EXPIRED", "CANCELLED"].includes(status) });
    if (["EXPIRED", "CANCELLED"].includes(status)) await cleanupSsoFiles();
  }
}

async function runSsoCancel({ baseUrl, networkProfile, timeoutMs }) {
  let cancelled = false;
  try {
    const sso = await loadSsoState();
    const url = `${baseUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(sso.attemptId)}/cancel`;
    const headers = plainHeaders(url, networkProfile, true);
    headers.set("x-fxz-enterprise-attempt", sso.attemptToken);
    const res = await httpRequest(url, { method: "POST", headers, body: "{}", timeoutMs });
    cancelled = res.ok;
  } catch {}
  await cleanupSsoFiles();
  printStep("sso_cancel", { cancelled, cleanedUp: true });
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));
  if (flags.has("--help") || flags.has("-h") || flags.size === 0) {
    console.log(
      [
        "Usage:",
        "  XXZ_PHONE=138xxxxxxxx node scripts/smoke-step0.mjs --check-only [--minimal-headers]",
        "  XXZ_PHONE=138xxxxxxxx node scripts/smoke-step0.mjs --send [--check] [--minimal-headers]",
        "  XXZ_PHONE=138xxxxxxxx XXZ_CODE=123456 node scripts/smoke-step0.mjs --verify [--checkin]",
        "  node scripts/smoke-step0.mjs --sso-start",
        "  node scripts/smoke-step0.mjs --sso-step [--checkin] [--refresh-qr] [--bind-qr]",
        "  node scripts/smoke-step0.mjs --sso-cancel",
        "Env: XXZ_PHONE, XXZ_CODE, XXZ_COMPLETION, optional XXZ_BASE_URL, XXZ_NETWORK_PROFILE, XXZ_TENANT_ID, XXZ_TIMEOUT_MS",
      ].join("\n"),
    );
    return;
  }

  const doCheckOnly = flags.has("--check-only");
  const doSend = flags.has("--send");
  const doVerify = flags.has("--verify");
  const doSsoStart = flags.has("--sso-start");
  const doSsoStep = flags.has("--sso-step");
  const doSsoCancel = flags.has("--sso-cancel");
  const modeCount =
    Number(doCheckOnly) +
    Number(doSend) +
    Number(doVerify) +
    Number(doSsoStart) +
    Number(doSsoStep) +
    Number(doSsoCancel);
  if (modeCount !== 1) {
    throw new Error("Specify exactly one mode: --check-only, --send, --verify, --sso-start, --sso-step, or --sso-cancel.");
  }
  if (flags.has("--checkin") && !doVerify && !doSsoStep) {
    throw new Error("--checkin requires --verify or --sso-step.");
  }

  const baseUrl = String(process.env.XXZ_BASE_URL ?? DEFAULT_BASE_URL)
    .trim()
    .replace(/\/+$/, "");
  const parsedBase = new URL(baseUrl);
  if (parsedBase.protocol !== "https:") {
    throw new Error("XXZ_BASE_URL must use https://.");
  }
  const networkProfile = String(process.env.XXZ_NETWORK_PROFILE ?? DEFAULT_NETWORK_PROFILE).trim() || DEFAULT_NETWORK_PROFILE;
  const tenantId = String(process.env.XXZ_TENANT_ID ?? "").trim();
  const minimalHeaders = flags.has("--minimal-headers");
  const timeoutMs = Math.min(Math.max(Number(process.env.XXZ_TIMEOUT_MS ?? DEFAULT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS, 2000), 60_000);

  if (doCheckOnly) {
    const phone = validatePhone(process.env.XXZ_PHONE);
    const { checkRes, meta } = await runLoginCheck(phone, { baseUrl, networkProfile, timeoutMs, minimalHeaders, tenantId });
    if (!checkRes.ok || meta.okCode === false) process.exitCode = 1;
  } else if (doSend) {
    await runSend({ baseUrl, networkProfile, timeoutMs, withCheck: flags.has("--check"), minimalHeaders, tenantId });
  } else if (doVerify) {
    await runVerify({ baseUrl, networkProfile, timeoutMs, doCheckin: flags.has("--checkin"), minimalHeaders, tenantId });
  } else if (doSsoStart) {
    await runSsoStart({ baseUrl, networkProfile, timeoutMs, tenantId });
  } else if (doSsoStep) {
    await runSsoStep({
      baseUrl,
      networkProfile,
      timeoutMs,
      doCheckin: flags.has("--checkin"),
      forceRefreshQr: flags.has("--refresh-qr"),
      forceBindQr: flags.has("--bind-qr"),
    });
  } else {
    await runSsoCancel({ baseUrl, networkProfile, timeoutMs });
  }
}

main().catch((error) => {
  console.error(JSON.stringify({ error: redact(error?.message ?? String(error), 300) }));
  process.exit(1);
});
