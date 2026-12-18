// SPDX-License-Identifier: AGPL-3.0-only
// Direct Linux-native HTTPS client for XiaXiaoZhi cloud endpoints (no local desktop backend).

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { requestWithProxy } from "../proxy-agent.mjs";
import { redactText } from "../redact.mjs";
import {
  AUTH_FAILURE_CODES,
  DEFAULT_BASE_URL,
  DEFAULT_ENTERPRISE_REDIRECT_URI,
  DEFAULT_HANGYAN_BASE_URL,
  DEFAULT_HANGYAN_OPENAI_BASE_URL,
  DEFAULT_NETWORK_PROFILE,
  DEFAULT_TENANT_ID,
  DEFAULT_WECHAT_BRAND,
  DEFAULT_WECHAT_EDITION,
  GRANT_OUTCOMES,
  NON_CMCC_CODES,
  PATHS,
  SUCCESS_CODES,
} from "./constants.mjs";
import { loginWithCas as runLoginWithCas } from "./cas.mjs";
import { buildMacHeaders, servicePrefixOf } from "./mac.mjs";
import { encryptPhoneForCheck, encryptPhoneForSms, validatePhone } from "./rsa.mjs";

const NESTED_LOGIN_KEYS = ["user", "currentUser", "session", "auth", "tokenInfo", "loginResult", "credentials"];
const ALL_AUTH_FAILURE_CODES = new Set([
  ...AUTH_FAILURE_CODES,
  "AUTH_FAILED",
  "UC/AUTH_TOKEN_EXPIRED",
  "UC/AUTH_TOKEN_INVALID",
  "LOGIN_KICKED_OUT",
  "KICKED_OUT",
  "40301",
  "40102",
]);

function isObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function parseJsonSafe(text) {
  if (typeof text !== "string" || !text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function normalizeKey(key) {
  return String(key ?? "")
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
    for (const [k, v] of Object.entries(obj)) byNorm.set(normalizeKey(k), v);
    for (const name of names) {
      const value = byNorm.get(normalizeKey(name));
      if (value !== undefined && value !== null && value !== "") return value;
    }
  }
  return undefined;
}

function pickString(raw, names) {
  const value = pickField(raw, names);
  return value === undefined || value === null ? "" : String(value).trim();
}

const ACCESS_TOKEN_KEYS = ["accessToken", "access_token", "access", "token"];
const MAC_KEY_KEYS = ["macKey", "mac_key", "signKey"];
const ABS_EXPIRY_KEYS = ["expiresAt", "expireAt", "expireTime", "expiration", "expiredAt", "expires"];
const REL_EXPIRY_KEYS = ["expiresIn", "expires_in"];
const ATTEMPT_OR_SCENE_KEYS = ["attemptId", "attempt_id", "scene"];

function pickFromObject(obj, names) {
  if (!isObject(obj)) return null;
  const byNorm = new Map();
  for (const [k, v] of Object.entries(obj)) byNorm.set(normalizeKey(k), { key: k, value: v });
  for (const name of names) {
    const hit = byNorm.get(normalizeKey(name));
    if (hit && hit.value !== undefined && hit.value !== null && hit.value !== "") return hit;
  }
  return null;
}

function pickFromSources(sources, names) {
  for (const src of sources) {
    const hit = pickFromObject(src.obj, names);
    if (hit) return { source: src.name, ...hit };
  }
  return null;
}

function pickStringFromSources(sources, names) {
  const hit = pickFromSources(sources, names);
  return hit ? String(hit.value).trim() : "";
}

function hasAttemptOrScene(obj) {
  return Boolean(pickFromObject(obj, ATTEMPT_OR_SCENE_KEYS));
}

function normalizeExpiryIso(value) {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    const ms = value < 1e11 ? Math.round(value * 1000) : Math.round(value);
    return new Date(ms).toISOString();
  }
  const text = String(value).trim();
  if (!text) return undefined;
  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    if (Number.isFinite(n) && n > 0) {
      const ms = n < 1e11 ? Math.round(n * 1000) : Math.round(n);
      return new Date(ms).toISOString();
    }
  }
  // Parse naive datetimes without an explicit timezone offset as Asia/Shanghai (+08:00).
  let candidate = text;
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?$/.test(text)) {
    candidate = `${text.replace(" ", "T")}+08:00`;
  } else if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    candidate = `${text}T00:00:00+08:00`;
  }
  const parsed = Date.parse(candidate);
  return Number.isFinite(parsed) && parsed > 0 ? new Date(parsed).toISOString() : undefined;
}

function normalizeRelativeExpiryIso(value, nowMs) {
  if (value === undefined || value === null || value === "") return undefined;
  const n = typeof value === "number" ? value : Number(String(value).trim());
  if (!Number.isFinite(n) || n <= 0) return undefined;
  const baseMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  return new Date(baseMs + Math.round(n * 1000)).toISOString();
}

function extractTenantId(sources, fallbackTenantId) {
  const direct = pickStringFromSources(sources, ["loginTenantId", "tenantId", "curTenantId"]);
  if (direct) return direct;
  const listHit = pickFromSources(sources, ["tenantList", "tenants", "tenant_list"]);
  const list = listHit?.value;
  if (Array.isArray(list) && list.length) {
    const match = list.find((item) => item?.isDefault === true || item?.current === true) ?? list[0];
    if (match?.tenantId !== undefined && match?.tenantId !== null) {
      return String(match.tenantId).trim();
    }
  }
  return String(fallbackTenantId ?? DEFAULT_TENANT_ID).trim() || DEFAULT_TENANT_ID;
}

function locateCredentialObject(raw) {
  const nested = [];
  for (const key of NESTED_LOGIN_KEYS) {
    if (isObject(raw[key])) {
      nested.push({ name: key, obj: raw[key] });
      for (const subKey of NESTED_LOGIN_KEYS) {
        if (isObject(raw[key][subKey])) {
          nested.push({ name: `${key}.${subKey}`, obj: raw[key][subKey] });
        }
      }
    }
  }
  for (const entry of nested) {
    if (pickFromObject(entry.obj, ACCESS_TOKEN_KEYS) && pickFromObject(entry.obj, MAC_KEY_KEYS)) {
      return { credObj: entry.obj, credSource: entry.name, nested };
    }
  }
  if (pickFromObject(raw, ACCESS_TOKEN_KEYS) && pickFromObject(raw, MAC_KEY_KEYS)) {
    return { credObj: raw, credSource: "raw", nested };
  }
  return { credObj: null, credSource: "mixed", nested };
}

function collectExpiryKeyNames(sources) {
  const seen = new Set();
  const out = [];
  for (const src of sources) {
    if (!isObject(src.obj)) continue;
    for (const key of Object.keys(src.obj)) {
      if (!/expir/i.test(key)) continue;
      const safeKey = String(key).replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40);
      if (!safeKey) continue;
      const label = `${src.name}.${safeKey}`;
      if (!seen.has(label)) {
        seen.add(label);
        out.push(label);
        if (out.length >= 20) return out;
      }
    }
  }
  return out;
}

function extractAccount(raw, fallbackTenantId, fallbackPhoneCipher = "", { nowMs = Date.now(), logger = null } = {}) {
  if (!isObject(raw)) return null;
  const { credObj, credSource, nested } = locateCredentialObject(raw);
  const sources = [];
  if (credObj && credObj !== raw) sources.push({ name: credSource, obj: credObj });
  for (const entry of nested) {
    if (entry.obj !== credObj) sources.push(entry);
  }
  sources.push({ name: "raw", obj: raw });

  const accessToken = pickStringFromSources(sources, ACCESS_TOKEN_KEYS);
  const macKey = pickStringFromSources(sources, MAC_KEY_KEYS);
  if (!accessToken || !macKey) return null;

  const account = {
    accessToken,
    macKey,
    tenantId: extractTenantId(sources, fallbackTenantId),
  };
  const refreshToken = pickStringFromSources(sources, ["refreshToken", "refresh_token", "refresh"]);
  if (refreshToken) account.refreshToken = refreshToken;

  // Never inherit expiry fields from an object carrying attemptId or scene (outer attempt TTL is ~60s).
  let expiresAt;
  let expirySource = "none";
  for (const src of sources) {
    if (hasAttemptOrScene(src.obj)) continue;
    const absHit = pickFromObject(src.obj, ABS_EXPIRY_KEYS);
    if (absHit) {
      const iso = normalizeExpiryIso(absHit.value);
      if (iso) {
        expiresAt = iso;
        expirySource = `${src.name}.${absHit.key}`;
        break;
      }
    }
    const relHit = pickFromObject(src.obj, REL_EXPIRY_KEYS);
    if (relHit) {
      const iso = normalizeRelativeExpiryIso(relHit.value, nowMs);
      if (iso) {
        expiresAt = iso;
        expirySource = `${src.name}.${relHit.key}`;
        break;
      }
    }
  }
  if (expiresAt) account.expiresAt = expiresAt;

  const uid = pickStringFromSources(sources, ["userId", "user_id", "ownerUserId", "owner_user_id", "externalUserId"]);
  if (uid) account.uid = uid;
  const phoneCipher = pickStringFromSources(sources, ["phoneCipher", "phone_cipher"]) || fallbackPhoneCipher;
  if (phoneCipher) account.phoneCipher = phoneCipher;

  logger?.info?.("xxz account extracted", {
    credSource,
    expirySource,
    expiryKeys: collectExpiryKeyNames(sources),
  });
  return account;
}

function unwrapEnvelope(status, json, rawText) {
  if (!isObject(json)) {
    const rawTrimmed = String(rawText ?? "").trim();
    const ok = status >= 200 && status < 300 && (json !== null || rawTrimmed === "");
    return {
      ok,
      status,
      code: String(status),
      message: ok ? "" : redactText(rawText).slice(0, 200) || `HTTP ${status}`,
      data: json,
      authExpired: status === 401,
    };
  }
  const hasCodeKey = Object.prototype.hasOwnProperty.call(json, "code");
  const rawCode = hasCodeKey && json.code !== null && json.code !== undefined ? String(json.code).trim() : "";
  const hasNonEmptyCode = rawCode.length > 0;
  const code = hasNonEmptyCode ? rawCode : hasCodeKey ? "" : String(status);
  const upper = rawCode.toUpperCase();
  const message = String(
    json.message ?? json.msg ?? (typeof json.error === "string" ? json.error : json.error?.message) ?? "",
  ).trim();
  const hasExplicitError = Boolean(json.error) || json.success === false || json.ok === false;
  const hasNonNullData =
    Object.prototype.hasOwnProperty.call(json, "data") && json.data !== null && json.data !== undefined;
  const authExpired = status === 401 || (hasNonEmptyCode && ALL_AUTH_FAILURE_CODES.has(upper));
  let ok = false;
  if (!authExpired && status >= 200 && status < 300 && !hasExplicitError) {
    if (hasNonEmptyCode) {
      ok = SUCCESS_CODES.has(upper);
    } else if (hasCodeKey) {
      // Blank/null `code` on HTTP 2xx: accept only when an explicit payload or success=true is present.
      ok = hasNonNullData || json.success === true;
    } else {
      // Non-envelope JSON object on HTTP 2xx with no explicit error marker.
      ok = true;
    }
  }
  const data = "data" in json ? json.data : json;
  return {
    ok,
    status,
    code,
    message: redactText(message).slice(0, 240),
    data,
    authExpired,
  };
}

function classifyGiftReason(rawReason, rawMessage = "") {
  const key = String(rawReason ?? "").trim().toUpperCase();
  const msg = String(rawMessage ?? "").trim();
  if (
    GRANT_OUTCOMES.already.has(key) ||
    key.endsWith("_RECEIVED_TODAY") ||
    key.includes("ALREADY_RECEIVED") ||
    /已领取|已签到|already/i.test(msg)
  ) {
    return { outcome: "already", message: "今日福利已领取。" };
  }
  if (key.includes(GRANT_OUTCOMES.quota) || key === "QUOTA_EXHAUSTED") {
    return { outcome: "skipped", message: "今日福利名额已用完。" };
  }
  if (key.includes(GRANT_OUTCOMES.totalLimit)) {
    return { outcome: "skipped", message: "累计领取已达上限。" };
  }
  if (key.includes(GRANT_OUTCOMES.firstPriority)) {
    return { outcome: "skipped", message: "请先领取新人福利。" };
  }
  if (key.includes(GRANT_OUTCOMES.notVisible) || key.includes(GRANT_OUTCOMES.disabled)) {
    return { outcome: "skipped", message: "当前活动暂不可参与或已关闭。" };
  }
  if (/NOT_ELIGIBLE|NOT_COLLEGE_USER|NOT_PACKAGE_USER|NO_ELIGIBILITY|NOT_ACTIVE/.test(key)) {
    return { outcome: "skipped", message: "当前账号暂不可参与该活动。" };
  }
  return null;
}

function normalizeQrBase64(raw) {
  let text = String(raw ?? "").trim();
  if (!text) return "";
  text = text.replace(/^data:image\/[a-z0-9.+-]+;base64,/i, "");
  text = text.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const rem = text.length % 4;
  if (rem === 2) text += "==";
  else if (rem === 3) text += "=";
  return text;
}

function detectQrMimeType(b64, declaredMime = "") {
  if (b64.startsWith("/9j/")) return "image/jpeg";
  if (b64.startsWith("iVBOR")) return "image/png";
  if (b64.startsWith("UklGR")) return "image/webp";
  const declared = String(declaredMime ?? "").trim().toLowerCase();
  if (declared === "image/jpeg" || declared === "image/png" || declared === "image/webp") {
    return declared;
  }
  return "application/octet-stream";
}

function parseQrSessionPayload(rawData) {
  if (!isObject(rawData)) return null;
  const nested = isObject(rawData.qrSession)
    ? rawData.qrSession
    : isObject(rawData.qr)
      ? rawData.qr
      : rawData;
  const scene = String(nested.scene ?? rawData.scene ?? "").trim();
  if (!scene) return null;
  const pollToken = String(nested.pollToken ?? nested.poll_token ?? rawData.pollToken ?? "").trim();
  const rawImage =
    nested.qrCodeBase64 ??
    nested.qr_code_base64 ??
    nested.qrBase64 ??
    nested.qrCode ??
    nested.imageBase64 ??
    nested.qrCodeImage ??
    rawData.qrCodeBase64 ??
    rawData.qr_code_base64 ??
    rawData.qrBase64 ??
    rawData.qrCode ??
    rawData.imageBase64 ??
    rawData.qrCodeImage ??
    "";
  const qrCodeBase64 = normalizeQrBase64(rawImage);
  const mimeType = detectQrMimeType(qrCodeBase64, nested.mimeType ?? nested.mime_type ?? rawData.mimeType);
  return {
    scene,
    pollToken,
    qrCodeBase64,
    mimeType,
    status: String(nested.status ?? rawData.status ?? "WAITING").trim().toUpperCase() || "WAITING",
    expiresAt: nested.expiresAt ?? nested.expires_at ?? rawData.expiresAt,
  };
}

function sanitizeWarnMessage(msg, extraSecrets = []) {
  return redactText(String(msg ?? ""), extraSecrets)
    .replace(/\d/g, "*")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 80);
}

function sanitizeDataKeys(data) {
  if (!isObject(data)) return [];
  return Object.keys(data)
    .slice(0, 20)
    .map((k) => String(k).replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40))
    .filter(Boolean);
}

function normalizeHangyanBaseUrl(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return DEFAULT_HANGYAN_OPENAI_BASE_URL;
  try {
    const parsed = new URL(text);
    const allowedOrigin = new URL(DEFAULT_HANGYAN_BASE_URL).origin;
    if (parsed.protocol !== "https:" || parsed.origin !== allowedOrigin || parsed.username || parsed.password) {
      return DEFAULT_HANGYAN_OPENAI_BASE_URL;
    }
    const clean = parsed.href.replace(/\/+$/, "");
    return clean.endsWith("/v1") ? clean : `${clean}/ai/llm/gw/v1`;
  } catch {
    return DEFAULT_HANGYAN_OPENAI_BASE_URL;
  }
}

/**
 * Create a stateless, multi-user-safe XiaXiaoZhi cloud HTTPS client.
 */
export function createXxzClient({
  baseUrl = DEFAULT_BASE_URL,
  tenantId = DEFAULT_TENANT_ID,
  networkProfile = DEFAULT_NETWORK_PROFILE,
  macMode = "auto",
  socks5Proxy = null,
  timeoutMs = 15000,
  logger = null,
  fetchImpl = (...args) => globalThis.fetch(...args),
  nowImpl = () => Date.now(),
} = {}) {
  const rootUrl = String(baseUrl ?? DEFAULT_BASE_URL).trim().replace(/\/+$/, "");
  const defaultTenantId = String(tenantId ?? DEFAULT_TENANT_ID).trim() || DEFAULT_TENANT_ID;
  const profile = String(networkProfile ?? DEFAULT_NETWORK_PROFILE).trim() || DEFAULT_NETWORK_PROFILE;
  const mode = macMode === "full" || macMode === "stripped" ? macMode : "auto";
  const installId = randomUUID();
  // Per-client-instance learned MAC path mode keyed by service prefix (never shared across instances).
  const stripByPrefix = new Map();

  function plainHeaders(url, { hasBody = false, extra = {} } = {}) {
    const h = new Headers({
      accept: "application/json",
      "request-url": url,
      "x-trace-id": randomBytes(16).toString("hex"),
      "x-request-id": randomUUID(),
      "x-install-id": installId,
      "x-client-type": "DESKTOP",
      "x-source-system": "FXZ-DESKTOP",
      "x-fxz-network-profile": profile,
      ...extra,
    });
    if (hasBody && !h.has("content-type")) h.set("content-type", "application/json");
    return h;
  }

  async function doJson(url, { method = "GET", headers, bodyObj, reqTimeoutMs = timeoutMs } = {}) {
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    try {
      const response = await requestWithProxy(
        url,
        { method, headers, body, redirect: "manual" },
        { socks5Proxy, timeoutMs: reqTimeoutMs, fetchImpl },
      );
      const rawText = await response.text();
      const json = parseJsonSafe(rawText);
      const env = unwrapEnvelope(response.status, json, rawText);
      if (response.headers.get("x-fxz-auth-failure")) {
        env.authExpired = true;
        env.ok = false;
      }
      return env;
    } catch (error) {
      const msg = error?.name === "TimeoutError" ? "请求超时，请稍后重试。" : `网络请求失败：${redactText(error?.message || "unknown")}`;
      logger?.warn?.("xxz http request error", { path: new URL(url).pathname, error: msg });
      return {
        ok: false,
        status: 0,
        code: "NETWORK_ERROR",
        message: msg,
        data: null,
        authExpired: false,
      };
    }
  }

  function initialStripFor(apiPath) {
    if (mode === "full") return false;
    if (mode === "stripped") return true;
    const prefix = servicePrefixOf(apiPath);
    return stripByPrefix.has(prefix) ? stripByPrefix.get(prefix) : false;
  }

  async function macJson(method, apiPath, account, { bodyObj } = {}) {
    if (!account?.accessToken || !account?.macKey) {
      return { ok: false, status: 401, code: "401", message: "登录已失效，请重新登录。", data: null, authExpired: true };
    }
    const url = `${rootUrl}${apiPath}`;
    const prefix = servicePrefixOf(apiPath);
    const hasBody = bodyObj !== undefined;
    const sendWith = (stripPrefix) =>
      doJson(url, {
        method,
        headers: buildMacHeaders({
          url,
          method,
          account: { ...account, tenantId: account.tenantId || defaultTenantId },
          networkProfile: profile,
          stripPrefix,
          installId,
          now: nowImpl(),
          extraHeaders: hasBody ? { "content-type": "application/json" } : {},
        }),
        bodyObj,
      });

    const cleanPath = String(apiPath ?? "").split("?")[0];
    const extraSecrets = [account?.accessToken, account?.macKey, account?.phoneCipher, account?.uid, account?.qq];
    const logMacFailure = (resp, stripPrefix) => {
      logger?.warn?.("xxz mac request failed", {
        path: cleanPath,
        macMode: stripPrefix ? "stripped" : "full",
        status: resp.status,
        code: resp.code || "(blank)",
        message: sanitizeWarnMessage(resp.message, extraSecrets),
        dataKeys: sanitizeDataKeys(resp.data),
        hasToken: Boolean(account?.accessToken),
        hasMacKey: Boolean(account?.macKey),
        hasPhoneCipher: Boolean(account?.phoneCipher),
        authExpired: Boolean(resp.authExpired),
      });
    };

    const firstStrip = initialStripFor(apiPath);
    let res = await sendWith(firstStrip);
    if (res.ok) {
      if (mode === "auto" && prefix) stripByPrefix.set(prefix, firstStrip);
      return res;
    }

    if (mode === "auto" && prefix && res.status !== 0) {
      const alt = await sendWith(!firstStrip);
      if (alt.ok) {
        stripByPrefix.set(prefix, !firstStrip);
        logger?.info?.("xxz mac signing mode selected", {
          service: prefix,
          mode: !firstStrip ? "stripped" : "full",
        });
        return alt;
      }
      logMacFailure(res, firstStrip);
      logMacFailure(alt, !firstStrip);
      if (res.authExpired && !alt.authExpired && alt.status !== 0) {
        return alt;
      }
      return res;
    }

    logMacFailure(res, firstStrip);
    return res;
  }

  const api = {
    async checkLogin(phone) {
      let cleanPhone;
      try {
        cleanPhone = validatePhone(phone);
      } catch (error) {
        return { ok: false, code: "INVALID_PHONE", message: error.message, hasActiveSession: false };
      }
      const url = `${rootUrl}${PATHS.loginCheck}`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, { hasBody: true }),
        bodyObj: {
          phone: encryptPhoneForCheck(cleanPhone),
          loginType: "SMS",
          clientType: "DESKTOP",
          networkProfile: profile,
        },
      });
      return {
        ok: res.ok,
        code: res.code,
        message: redactText(res.message, [cleanPhone]),
        hasActiveSession: isObject(res.data) ? Boolean(res.data.hasActiveSession) : false,
      };
    },

    async sendSmsCode(phone) {
      let cleanPhone;
      try {
        cleanPhone = validatePhone(phone);
      } catch (error) {
        return { ok: false, code: "INVALID_PHONE", message: error.message, isNonCmcc: false };
      }
      const url = `${rootUrl}${PATHS.smsSend}`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, { hasBody: true }),
        bodyObj: {
          phone: encryptPhoneForSms(cleanPhone),
          clientType: "DESKTOP",
        },
      });
      const isNonCmcc =
        NON_CMCC_CODES.has(String(res.code)) || /仅支持中国移动|非移动号码/.test(res.message);
      const message = isNonCmcc
        ? "当前仅支持中国移动手机号接收短信验证码，非移动号码请使用企业认证 + 微信扫码绑定。"
        : redactText(res.message || (res.ok ? "验证码已发送。" : "短信发送失败。"), [cleanPhone]);
      return {
        ok: res.ok,
        code: res.code,
        message,
        isNonCmcc,
      };
    },

    async loginBySms(phone, code) {
      let cleanPhone;
      try {
        cleanPhone = validatePhone(phone);
      } catch (error) {
        return { ok: false, code: "INVALID_PHONE", message: error.message };
      }
      const cleanCode = String(code ?? "").trim();
      if (!/^\d{4,8}$/.test(cleanCode)) {
        return { ok: false, code: "INVALID_CODE", message: "请输入正确的短信验证码。" };
      }
      const phoneCipher = encryptPhoneForSms(cleanPhone);
      const url = `${rootUrl}${PATHS.smsLogin}`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, { hasBody: true }),
        bodyObj: {
          phone: phoneCipher,
          smsCode: cleanCode,
          loginType: "SMS",
          clientType: "DESKTOP",
          networkProfile: profile,
          campusEditionAutoRegister: false,
          collegePackageRulesJson: null,
        },
      });
      if (!res.ok) {
        return {
          ok: false,
          code: res.code,
          message: redactText(res.message || "短信登录失败。", [cleanPhone, cleanCode]),
        };
      }
      const account = extractAccount(res.data, defaultTenantId, phoneCipher, { nowMs: nowImpl(), logger });
      if (!account) {
        return {
          ok: false,
          code: "INCOMPLETE_LOGIN",
          message: "登录响应缺少必要凭据，请稍后重试。",
        };
      }
      // Best-effort enrichment of tenantId/uid without touching any shared global state.
      const current = await this.getCurrentUser(account);
      if (current.ok && isObject(current.data)) {
        account.tenantId = extractTenantId(current.data, account.tenantId);
        const uid = pickString(current.data, ["userId", "ownerUserId", "externalUserId"]);
        if (uid) account.uid = uid;
      }
      return {
        ok: true,
        code: res.code,
        message: "登录成功。",
        account,
      };
    },

    async startEnterpriseSso(targetTenantId) {
      const tid = String(targetTenantId ?? defaultTenantId).trim() || defaultTenantId;
      const verifier = randomBytes(32).toString("base64url");
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const state = randomBytes(32).toString("base64url");
      const url = `${rootUrl}${PATHS.enterpriseAttempts}`;
      // Live-verified: server requires callbackMode='LOOPBACK' + redirectUri on create,
      // and returns callbackMode='CLOUD_HTTPS' with an authorizeUrl redirecting to XMU OAuth 2.0.
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, { hasBody: true }),
        bodyObj: {
          tenantId: tid,
          callbackMode: "LOOPBACK",
          redirectUri: DEFAULT_ENTERPRISE_REDIRECT_URI,
          state,
          challenge,
        },
      });
      if (!res.ok || !isObject(res.data) || !res.data.attemptId || !res.data.authorizeUrl) {
        return {
          ok: false,
          code: res.code,
          message: res.message || "无法发起企业统一身份认证。",
        };
      }
      return {
        ok: true,
        code: res.code,
        message: res.message || "授权已创建。",
        attempt: {
          attemptId: String(res.data.attemptId),
          attemptToken: String(res.data.attemptToken ?? ""),
          verifier,
          state,
          authorizeUrl: String(res.data.authorizeUrl),
          expiresAt: res.data.expiresAt,
          callbackMode: String(res.data.callbackMode ?? "CLOUD_HTTPS"),
          tenantId: tid,
        },
      };
    },

    /**
     * Poll and exchange a pending enterprise SSO attempt.
     * Uses live-verified POST subpaths under /enterprise/desktop/attempts/{id}:
     *   POST /resume, POST /relay-resume, POST /result, POST /exchange, POST /claim.
     * NOTE: Exact post-callback payload shapes for /result, /exchange, and /claim
     * remain subject to 1-account live SSO callback confirmation.
     */
    async pollEnterpriseSso(attempt, { completion = "" } = {}) {
      if (!attempt?.attemptId || !attempt?.attemptToken) {
        return { status: "FAILED", code: "INVALID_ATTEMPT", message: "缺少企业认证事务信息。" };
      }
      const attemptBase = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}`;
      const attemptHeaders = (url) =>
        plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        });

      const postAttempt = (subpath, bodyObj = {}) => {
        const url = `${attemptBase}${subpath}`;
        return doJson(url, { method: "POST", headers: attemptHeaders(url), bodyObj });
      };

      const cleanCompletion = String(completion ?? "").trim();
      let res = cleanCompletion
        ? await postAttempt("/relay-resume", {
            completion: cleanCompletion,
            ...(attempt.state ? { state: attempt.state } : {}),
            ...(attempt.verifier ? { verifier: attempt.verifier } : {}),
          })
        : await postAttempt("/resume", {});

      let data = isObject(res.data) ? res.data : {};
      let status = String(data.status ?? (res.ok ? "WAITING_AUTH" : "FAILED")).trim().toUpperCase();

      if (status === "NEED_PHONE") {
        return {
          status: "NEED_PHONE",
          code: res.code,
          message: "首次企业认证需要先绑定手机号（支持微信扫码或中国移动短信）。",
          needPhone: true,
        };
      }

      let account = extractAccount(data, attempt.tenantId || defaultTenantId, "", { nowMs: nowImpl(), logger });

      // If /resume or /relay-resume succeeded without inline credentials, attempt
      // /result -> /exchange -> /claim using the PKCE verifier.
      const terminalFailure = new Set(["FAILED", "EXPIRED", "CANCELLED", "CANCELED", "RESTART_REQUIRED"]);
      const shouldFollowExchange =
        !account &&
        (status === "RESULT_READY" ||
          status === "LOGIN_SUCCEEDED" ||
          status === "VERIFYING" ||
          status === "AUTHORIZED" ||
          status === "COMPLETED" ||
          (Boolean(cleanCompletion) && res.ok && !terminalFailure.has(status)));
      if (shouldFollowExchange) {
        for (const [subpath, bodyObj] of [
          ["/result", {}],
          ["/exchange", { verifier: attempt.verifier }],
          ["/claim", { verifier: attempt.verifier }],
        ]) {
          const stepRes = await postAttempt(subpath, bodyObj);
          const stepData = isObject(stepRes.data) ? stepRes.data : {};
          const stepStatus = String(stepData.status ?? "").trim().toUpperCase();
          if (stepStatus === "NEED_PHONE") {
            return {
              status: "NEED_PHONE",
              code: stepRes.code,
              message: "首次企业认证需要先绑定手机号（支持微信扫码或中国移动短信）。",
              needPhone: true,
            };
          }
          if (stepStatus) status = stepStatus;
          account = extractAccount(stepData, attempt.tenantId || defaultTenantId, "", { nowMs: nowImpl(), logger });
          if (account) {
            res = stepRes;
            break;
          }
        }
      }

      if (account) {
        return {
          status: "LOGIN_SUCCEEDED",
          code: res.code,
          message: "企业认证登录成功。",
          account,
          needPhone: false,
        };
      }

      return {
        status,
        code: res.code,
        message: res.message || "仍在等待认证完成。",
        needPhone: false,
      };
    },

    async startPhoneQr(
      attempt,
      {
        edition = DEFAULT_WECHAT_EDITION,
        brand = DEFAULT_WECHAT_BRAND,
        deviceId = installId,
        deviceName = "Linux-Bot",
        windowId = "main",
      } = {},
    ) {
      if (!attempt?.attemptId || !attempt?.attemptToken) {
        return { ok: false, code: "INVALID_ATTEMPT", message: "缺少企业认证事务信息。" };
      }
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/qr`;
      const dev = String(deviceId || installId).trim();
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: {
          edition,
          brand,
          deviceId: dev,
          deviceName,
          clientType: "DESKTOP",
          clientInstanceId: `desktop:${dev}`,
          windowId,
          consent: { agreed: true, confirmedAt: new Date(nowImpl()).toISOString() },
        },
      });
      const qr = res.ok ? parseQrSessionPayload(res.data) : null;
      if (!qr) {
        return { ok: false, code: res.code, message: res.message || "生成微信绑定二维码失败。" };
      }
      return {
        ok: true,
        code: res.code,
        message: res.message || "二维码创建成功。",
        qr,
      };
    },

    async refreshPhoneQr(attempt, qrSession) {
      if (!attempt?.attemptId || !attempt?.attemptToken || !qrSession?.scene || !qrSession?.pollToken) {
        return { ok: false, code: "INVALID_QR_SESSION", message: "缺少二维码会话信息。" };
      }
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/refresh-qr`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: { scene: qrSession.scene, pollToken: qrSession.pollToken },
      });
      const qr = res.ok ? parseQrSessionPayload(res.data) : null;
      if (!qr) {
        return { ok: false, code: res.code, message: res.message || "刷新微信绑定二维码失败。" };
      }
      return {
        ok: true,
        code: res.code,
        message: res.message || "二维码已刷新。",
        qr,
      };
    },

    async getWechatQrStatus(qrSession) {
      if (!qrSession?.scene || !qrSession?.pollToken) {
        return { ok: false, code: "INVALID_QR_SESSION", status: "UNKNOWN", message: "缺少二维码会话信息。" };
      }
      const url = `${rootUrl}${PATHS.wechatQrSessions}/${encodeURIComponent(qrSession.scene)}/status`;
      const res = await doJson(url, {
        method: "GET",
        headers: plainHeaders(url, {
          hasBody: false,
          extra: { "x-fxz-qr-poll-token": qrSession.pollToken },
        }),
      });
      const data = isObject(res.data) ? res.data : {};
      return {
        ok: res.ok,
        code: res.code,
        status: String(data.status ?? "UNKNOWN").trim().toUpperCase(),
        expiresAt: data.expiresAt,
        message: redactText(data.message || res.message || ""),
      };
    },

    async bindPhoneQr(attempt, qrSessionOrPayload) {
      if (!attempt?.attemptId || !attempt?.attemptToken) {
        return { ok: false, code: "INVALID_ATTEMPT", message: "缺少企业认证事务信息。" };
      }
      const scene = String(qrSessionOrPayload?.scene ?? "").trim();
      const pollToken = String(qrSessionOrPayload?.pollToken ?? "").trim();
      const consumeRequestId = String(qrSessionOrPayload?.consumeRequestId ?? randomUUID()).trim();
      if (!scene || !pollToken) {
        return { ok: false, code: "INVALID_QR_SESSION", message: "缺少二维码会话信息。" };
      }
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/bind-qr`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: { scene, pollToken, consumeRequestId },
      });
      const data = isObject(res.data) ? res.data : {};
      let account = extractAccount(data, attempt.tenantId || defaultTenantId, "", { nowMs: nowImpl(), logger });
      let status = String(data.status ?? (res.ok ? "RESULT_READY" : "FAILED")).trim().toUpperCase();
      if (res.ok && !account) {
        const polled = await this.pollEnterpriseSso(attempt);
        status = polled.status;
        account = polled.account ?? null;
      }
      if (account) {
        // Best-effort QR session acknowledgement (matching official frontend VHt.xe).
        const ackUrl = `${rootUrl}${PATHS.wechatQrSessions}/${encodeURIComponent(scene)}/ack`;
        await doJson(ackUrl, {
          method: "POST",
          headers: plainHeaders(ackUrl, {
            hasBody: true,
            extra: { "x-fxz-qr-poll-token": pollToken },
          }),
          bodyObj: { consumeRequestId },
        }).catch(() => {});
      }
      return {
        ok: res.ok && Boolean(account || status === "RESULT_READY" || status === "LOGIN_SUCCEEDED"),
        code: res.code,
        status,
        message: res.message || (account ? "微信绑定并登录成功。" : "微信绑定状态已更新。"),
        consumeRequestId,
        ...(account ? { account } : {}),
      };
    },

    async sendBindSms(attempt, phone) {
      if (!attempt?.attemptId || !attempt?.attemptToken) {
        return { ok: false, code: "INVALID_ATTEMPT", message: "缺少企业认证事务信息。", isNonCmcc: false };
      }
      let cleanPhone;
      try {
        cleanPhone = validatePhone(phone);
      } catch (error) {
        return { ok: false, code: "INVALID_PHONE", message: error.message, isNonCmcc: false };
      }
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/sms`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: { phone: encryptPhoneForSms(cleanPhone), clientType: "DESKTOP" },
      });
      const isNonCmcc =
        NON_CMCC_CODES.has(String(res.code)) || /仅支持中国移动|非移动号码/.test(res.message);
      return {
        ok: res.ok,
        code: res.code,
        isNonCmcc,
        message: isNonCmcc
          ? "非移动号码请微信扫码绑定。"
          : redactText(res.message || (res.ok ? "绑定验证码已发送。" : "绑定短信发送失败。"), [cleanPhone]),
      };
    },

    async bindPhoneSms(attempt, phone, code) {
      if (!attempt?.attemptId || !attempt?.attemptToken) {
        return { ok: false, code: "INVALID_ATTEMPT", message: "缺少企业认证事务信息。" };
      }
      let cleanPhone;
      try {
        cleanPhone = validatePhone(phone);
      } catch (error) {
        return { ok: false, code: "INVALID_PHONE", message: error.message };
      }
      const cleanCode = String(code ?? "").trim();
      if (!/^\d{4,8}$/.test(cleanCode)) {
        return { ok: false, code: "INVALID_CODE", message: "请输入正确的短信验证码。" };
      }
      const phoneCipher = encryptPhoneForSms(cleanPhone);
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/bind-sms`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: {
          phone: phoneCipher,
          smsCode: cleanCode,
          loginType: "SMS",
          clientType: "DESKTOP",
        },
      });
      const data = isObject(res.data) ? res.data : {};
      let account = extractAccount(data, attempt.tenantId || defaultTenantId, phoneCipher, { nowMs: nowImpl(), logger });
      let status = String(data.status ?? (res.ok ? "RESULT_READY" : "FAILED")).trim().toUpperCase();
      if (res.ok && !account) {
        const polled = await this.pollEnterpriseSso(attempt);
        status = polled.status;
        account = polled.account ?? null;
      }
      return {
        ok: res.ok && Boolean(account || status === "RESULT_READY" || status === "LOGIN_SUCCEEDED"),
        code: res.code,
        status,
        message: redactText(res.message || (account ? "手机号绑定并登录成功。" : "手机号绑定失败。"), [cleanPhone, cleanCode]),
        ...(account ? { account } : {}),
      };
    },

    async cancelEnterpriseSso(attempt) {
      if (!attempt?.attemptId || !attempt?.attemptToken) return { ok: false };
      const url = `${rootUrl}${PATHS.enterpriseAttempts}/${encodeURIComponent(attempt.attemptId)}/cancel`;
      const res = await doJson(url, {
        method: "POST",
        headers: plainHeaders(url, {
          hasBody: true,
          extra: { "x-fxz-enterprise-attempt": attempt.attemptToken },
        }),
        bodyObj: {},
      });
      return { ok: res.ok };
    },

    async getCurrentUser(account) {
      const res = await macJson("GET", PATHS.currentUser, account);
      return {
        ok: res.ok,
        code: res.code,
        ...(res.authExpired ? { authExpired: true } : {}),
        ...(res.ok ? { data: res.data } : {}),
      };
    },

    async getActivitySummary(account) {
      const [configRes, eligibilityRes, summaryRes, tokenAccountRes] = await Promise.all([
        macJson("GET", PATHS.activityConfig, account),
        macJson("GET", PATHS.activityEligibility, account),
        macJson("GET", PATHS.activitySummary, account),
        macJson("GET", PATHS.tokenAccount, account),
      ]);
      const authExpired = [configRes, eligibilityRes, summaryRes, tokenAccountRes].some(
        (r) => r.authExpired,
      );
      if (authExpired) {
        return { ok: false, code: "401", authExpired: true };
      }
      const anyOk = [configRes, eligibilityRes, summaryRes, tokenAccountRes].some((r) => r.ok);
      const firstErr = [configRes, eligibilityRes, summaryRes, tokenAccountRes].find((r) => !r.ok);
      return {
        ok: anyOk,
        code: anyOk ? "200" : (firstErr?.code ?? "ERROR"),
        config: configRes.ok ? configRes.data : null,
        eligibility: eligibilityRes.ok ? eligibilityRes.data : null,
        summary: summaryRes.ok ? summaryRes.data : null,
        tokenAccount: tokenAccountRes.ok ? tokenAccountRes.data : null,
        // Cloud gateway has no /fee-meter-service/assistant/hangyan/balance route (404 in v1.6.17).
        hangyanBalance: null,
      };
    },

    async receiveGift(account, giftType, idempotencyKey) {
      const res = await macJson("POST", PATHS.activityReceive, account, {
        bodyObj: { giftType, idempotencyKey },
      });
      if (res.authExpired) {
        return { ok: false, code: res.code, authExpired: true, outcome: "failed", message: "登录已失效，请重新登录。" };
      }
      if (!res.ok) {
        const mapped = classifyGiftReason(res.code, res.message);
        if (mapped) return { ok: mapped.outcome === "already", code: res.code, ...mapped };
        return { ok: false, code: res.code, outcome: "failed", message: res.message || "领取失败。" };
      }
      const data = isObject(res.data) ? res.data : {};
      if (data.success === false) {
        const mapped = classifyGiftReason(data.code ?? data.blockReason ?? data.reason, data.message ?? res.message);
        if (mapped) return { ok: mapped.outcome === "already", code: res.code, ...mapped };
        return { ok: false, code: res.code, outcome: "failed", message: redactText(data.message || "领取失败。") };
      }
      if (
        data.success === true ||
        data.receiveRecordId !== undefined ||
        data.amount !== undefined ||
        data.balance !== undefined ||
        data.giftType
      ) {
        const amount = Number(data.amount);
        const credit = Number.isFinite(amount) && amount > 0 ? amount : undefined;
        return {
          ok: true,
          code: res.code,
          outcome: "claimed",
          ...(credit !== undefined ? { credit } : {}),
          message: redactText(data.message || "领取成功。"),
        };
      }
      const mapped = classifyGiftReason(data.code ?? data.blockReason ?? data.reason, data.message ?? res.message);
      if (mapped) return { ok: mapped.outcome === "already", code: res.code, ...mapped };
      return {
        ok: true,
        code: res.code,
        outcome: "claimed",
        message: redactText(data.message || "领取成功。"),
      };
    },

    async getHangyanToken(account) {
      // Optional direct personal-package Hangyan gateway token (no VPS chat proxy).
      const res = await macJson("GET", PATHS.hangyanToken, account);
      if (res.authExpired) {
        return { ok: false, code: res.code, authExpired: true };
      }
      if (!res.ok || !isObject(res.data)) {
        return { ok: false, code: res.code };
      }
      const token = pickString(res.data, ["accessToken", "access_token", "token"]);
      if (!token) {
        return { ok: false, code: String(res.data.status ?? res.code ?? "NO_TOKEN") };
      }
      return {
        ok: true,
        code: res.code,
        token,
        baseUrl: normalizeHangyanBaseUrl(res.data.baseUrl),
      };
    },

    async loginWithCas(opts = {}) {
      return runLoginWithCas({
        ...opts,
        client: api,
        tenantId: opts.tenantId ?? defaultTenantId,
        socks5Proxy: opts.socks5Proxy !== undefined ? opts.socks5Proxy : socks5Proxy,
        timeoutMs: opts.timeoutMs !== undefined ? opts.timeoutMs : timeoutMs,
        fetchImpl: opts.fetchImpl !== undefined ? opts.fetchImpl : fetchImpl,
        fxzBaseUrl: opts.fxzBaseUrl ?? rootUrl,
        logger: opts.logger !== undefined ? opts.logger : logger,
      });
    },
  };

  return api;
}
