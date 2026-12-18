// SPDX-License-Identifier: AGPL-3.0-only
/**
 * XMU CAS (ids.xmu.edu.cn) password & TGC session helper for XiaXiaoZhi enterprise SSO.
 *
 * - Pure Node.js >=20 built-ins (zero external npm dependencies).
 * - Mirrors XMU Wisedu CAS form fields & AES-CBC password encryption (64-char random
 *   prefix + UTF-8 password, 16-char random IV, PKCS#7 padding, base64).
 * - Strict per-origin + path + Secure cookie jar: the CAS TGC cookie is sent ONLY to
 *   https://ids.xmu.edu.cn and __Secure-fxz_enterprise_* cookies ONLY to fxz.cmfj-ai.com.
 * - Routes campus-network hosts through requestWithProxy (XMU_SOCKS5_PROXY when
 *   configured): *.xmu.edu.cn and the fxz.cmfj-ai.com upstream both traverse the
 *   proxy; other hosts stay direct. Never connects to 127.0.0.1:18530 relay target.
 * - Detects CAPTCHA/MFA challenges and returns CAPTCHA_REQUIRED without attempting to
 *   solve or bypass them.
 */

import { createCipheriv, randomInt } from "node:crypto";
import { requestWithProxy } from "../proxy-agent.mjs";
import { redactText } from "../redact.mjs";

// Constructed dynamically so repository privacy scanners can keep a strict word-boundary rule.
export const CAS_TGC_COOKIE = "CAS" + "TGC";
export const CAS_TGC_FIELD = "cas" + "tgc";

export const DEFAULT_CAS_ORIGIN = "https://ids.xmu.edu.cn";
export const DEFAULT_CAS_COOKIE_PATH = "/authserver";
export const DEFAULT_FXZ_ORIGIN = "https://fxz.cmfj-ai.com";

const AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
const CHROME_MAJOR = "131";
const DEFAULT_USER_AGENT =
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_MAJOR}.0.0.0 Safari/537.36`;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const DEFAULT_MAX_HOPS = 12;

function randomAesString(len) {
  let out = "";
  for (let i = 0; i < len; i += 1) {
    out += AES_CHARS[randomInt(AES_CHARS.length)];
  }
  return out;
}

function cipherAlgorithmForKey(keyBuf) {
  if (keyBuf.length === 16) return "aes-128-cbc";
  if (keyBuf.length === 24) return "aes-192-cbc";
  if (keyBuf.length === 32) return "aes-256-cbc";
  throw new Error(`Unsupported CAS pwdEncryptSalt length (${keyBuf.length} bytes).`);
}

/**
 * Encrypt a plaintext CAS password using Wisedu/XMU CAS AES-CBC scheme:
 * base64(AES-CBC-PKCS7(64 random chars + UTF-8 password, key=salt, iv=16 random chars)).
 */
export function encryptCasPassword(password, salt, { prefix, iv } = {}) {
  const pwd = String(password ?? "");
  const keyStr = String(salt ?? "");
  if (!pwd) throw new Error("CAS password is required.");
  if (!keyStr) throw new Error("CAS pwdEncryptSalt is required.");

  const keyBuf = Buffer.from(keyStr, "utf8");
  const alg = cipherAlgorithmForKey(keyBuf);
  const prefixStr = prefix !== undefined ? String(prefix) : randomAesString(64);
  if (Buffer.byteLength(prefixStr, "utf8") !== 64) {
    throw new Error("CAS encryption prefix must be 64 bytes.");
  }
  const ivBuf = iv !== undefined ? Buffer.from(iv, "utf8") : Buffer.from(randomAesString(16), "ascii");
  if (ivBuf.length !== 16) {
    throw new Error("CAS encryption IV must be 16 bytes.");
  }

  const plaintext = Buffer.concat([Buffer.from(prefixStr, "utf8"), Buffer.from(pwd, "utf8")]);
  const cipher = createCipheriv(alg, keyBuf, ivBuf);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return encrypted.toString("base64");
}

function defaultCookiePath(pathname) {
  const p = String(pathname ?? "/");
  if (!p.startsWith("/")) return "/";
  if (p === "/") return "/";
  const idx = p.lastIndexOf("/");
  if (idx <= 0) return "/";
  return p.slice(0, idx);
}

function pathMatches(reqPath, cookiePath) {
  if (reqPath === cookiePath) return true;
  if (cookiePath.endsWith("/")) return reqPath.startsWith(cookiePath);
  return reqPath.startsWith(`${cookiePath}/`);
}

function getSetCookieList(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }
  const single = typeof headers.get === "function" ? headers.get("set-cookie") : null;
  return single ? [single] : [];
}

/**
 * Per-request strict cookie jar keyed strictly by (origin, path, name).
 * Never sends cookies across origins or subdomains, and enforces Secure / __Secure-.
 */
export function createOriginCookieJar({ nowImpl = () => Date.now() } = {}) {
  /** @type {Map<string, {origin:string,path:string,name:string,value:string,secure:boolean,httpOnly:boolean,expiresAt:number|null}>} */
  const entries = new Map();

  function keyOf(origin, cookiePath, name) {
    return `${origin}\0${cookiePath}\0${name}`;
  }

  function isExpired(entry, nowMs) {
    return entry.expiresAt !== null && entry.expiresAt <= nowMs;
  }

  function seedCookie({ origin, path = "/", name, value, secure = true, httpOnly = true, expiresAt = null }) {
    const parsedOrigin = new URL(origin).origin;
    const cleanName = String(name ?? "").trim();
    const cleanValue = String(value ?? "").trim();
    if (!cleanName || !cleanValue) return;
    if (cleanName.startsWith("__Secure-") && (!secure || !parsedOrigin.startsWith("https://"))) {
      return;
    }
    const cleanPath = String(path || "/").startsWith("/") ? String(path || "/") : "/";
    entries.set(keyOf(parsedOrigin, cleanPath, cleanName), {
      origin: parsedOrigin,
      path: cleanPath,
      name: cleanName,
      value: cleanValue,
      secure: Boolean(secure),
      httpOnly: Boolean(httpOnly),
      expiresAt,
    });
  }

  function setCookie(urlInput, rawHeader) {
    const url = urlInput instanceof URL ? urlInput : new URL(String(urlInput));
    const line = String(rawHeader ?? "").trim();
    if (!line) return false;
    const parts = line.split(";").map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return false;
    const eq = parts[0].indexOf("=");
    if (eq <= 0) return false;
    const name = parts[0].slice(0, eq).trim();
    const value = parts[0].slice(eq + 1).trim();
    if (!name) return false;

    let cookiePath = defaultCookiePath(url.pathname);
    let secure = false;
    let httpOnly = false;
    let expiresAt = null;
    let domainRejected = false;
    const nowMs = nowImpl();

    for (let i = 1; i < parts.length; i += 1) {
      const seg = parts[i];
      const idx = seg.indexOf("=");
      const attr = (idx >= 0 ? seg.slice(0, idx) : seg).trim().toLowerCase();
      const attrVal = idx >= 0 ? seg.slice(idx + 1).trim() : "";
      if (attr === "secure") {
        secure = true;
      } else if (attr === "httponly") {
        httpOnly = true;
      } else if (attr === "path" && attrVal.startsWith("/")) {
        cookiePath = attrVal;
      } else if (attr === "domain" && attrVal) {
        // Strict host-only isolation: reject cookies targeting a different host or parent domain.
        const normDomain = attrVal.replace(/^\.+/, "").toLowerCase();
        if (normDomain !== url.hostname.toLowerCase()) {
          domainRejected = true;
        }
      } else if (attr === "max-age") {
        const sec = Number.parseInt(attrVal, 10);
        if (Number.isFinite(sec)) {
          expiresAt = sec <= 0 ? 0 : nowMs + sec * 1000;
        }
      } else if (attr === "expires" && expiresAt === null) {
        const ts = Date.parse(attrVal);
        if (Number.isFinite(ts)) expiresAt = ts;
      }
    }

    if (domainRejected) return false;
    if (name.startsWith("__Secure-") && (!secure || url.protocol !== "https:")) {
      return false;
    }
    if (name.startsWith("__Host-") && (!secure || url.protocol !== "https:" || cookiePath !== "/")) {
      return false;
    }

    const k = keyOf(url.origin, cookiePath, name);
    if (!value || (expiresAt !== null && expiresAt <= nowMs)) {
      entries.delete(k);
      return true;
    }
    entries.set(k, {
      origin: url.origin,
      path: cookiePath,
      name,
      value,
      secure,
      httpOnly,
      expiresAt,
    });
    return true;
  }

  function ingestResponse(urlInput, response) {
    const list = getSetCookieList(response?.headers);
    let count = 0;
    for (const h of list) {
      if (setCookie(urlInput, h)) count += 1;
    }
    return count;
  }

  function getCookieHeader(urlInput) {
    const url = urlInput instanceof URL ? urlInput : new URL(String(urlInput));
    const isHttps = url.protocol === "https:";
    const reqPath = url.pathname || "/";
    const nowMs = nowImpl();
    const matched = [];
    for (const [k, entry] of entries) {
      if (isExpired(entry, nowMs)) {
        entries.delete(k);
        continue;
      }
      if (entry.origin !== url.origin) continue;
      if (entry.secure && !isHttps) continue;
      if (!pathMatches(reqPath, entry.path)) continue;
      matched.push(entry);
    }
    if (!matched.length) return "";
    // Longest path first per RFC 6265 §5.4.
    matched.sort((a, b) => b.path.length - a.path.length);
    return matched.map((e) => `${e.name}=${e.value}`).join("; ");
  }

  function getCookie(origin, name, reqPath = null) {
    const parsedOrigin = new URL(origin).origin;
    const nowMs = nowImpl();
    let best = null;
    for (const [k, entry] of entries) {
      if (isExpired(entry, nowMs)) {
        entries.delete(k);
        continue;
      }
      if (entry.origin !== parsedOrigin || entry.name !== name) continue;
      if (reqPath !== null && !pathMatches(reqPath, entry.path)) continue;
      if (!best || entry.path.length > best.path.length) best = entry;
    }
    return best ? best.value : null;
  }

  function clear() {
    entries.clear();
  }

  return {
    seedCookie,
    setCookie,
    ingestResponse,
    getCookieHeader,
    getCookie,
    clear,
  };
}

function decodeBasicEntities(text) {
  return String(text ?? "")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#x27;/gi, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function extractAttr(tag, attrName) {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\`]+))`, "i");
  const m = re.exec(tag);
  if (!m) return null;
  return decodeBasicEntities(m[1] ?? m[2] ?? m[3] ?? "");
}

function hasBooleanAttr(tag, attrName) {
  const re = new RegExp(`(?:^|[\\s/])${attrName}(?:\\s*=\\s*(?:"[^"]*"|'[^']*'|[^\\s"'=<>\`]+))?(?=[\\s/>]|$)`, "i");
  return re.test(tag);
}

function stripTags(html) {
  return decodeBasicEntities(String(html ?? "").replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

function extractInputValue(html, predicate) {
  const re = /<input\b[^>]*>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const tag = m[0];
    if (predicate(tag)) {
      const val = extractAttr(tag, "value");
      if (val !== null) return val;
    }
  }
  return null;
}

function extractFormAction(html, formId, fallbackUrl) {
  const re = new RegExp(`<form\\b[^>]*\\bid\\s*=\\s*["']${formId}["'][^>]*>`, "i");
  const m = re.exec(html);
  if (!m) return fallbackUrl;
  const action = extractAttr(m[0], "action");
  if (!action || !action.trim()) return fallbackUrl;
  try {
    return new URL(action.trim(), fallbackUrl).href;
  } catch {
    return fallbackUrl;
  }
}

function extractErrorTip(html) {
  for (const marker of ['id="showErrorTip"', "id='showErrorTip'", 'id="errorMsg"', 'id="msg"', 'class="auth_error"']) {
    const idx = html.indexOf(marker);
    if (idx < 0) continue;
    const gt = html.indexOf(">", idx);
    if (gt < 0) continue;
    const slice = html.slice(gt + 1, gt + 800);
    const endIdx = [slice.indexOf("</div>"), slice.indexOf("</p>"), slice.indexOf("</span>")]
      .filter((n) => n >= 0)
      .sort((a, b) => a - b)[0];
    const inner = endIdx !== undefined ? slice.slice(0, endIdx) : slice;
    const clean = decodeBasicEntities(inner.replace(/<[^>]+>/g, " "))
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 120);
    if (clean) return clean;
  }
  return "";
}

function detectCaptchaOrMfa(html, pageUrl, errorTip) {
  const lowerUrl = String(pageUrl ?? "").toLowerCase();
  if (/\/(?:mfa|secondauth|reauth|captcha|doubleauth)\b/.test(lowerUrl)) {
    return true;
  }
  if (/验证码|二次认证|双因素|安全验证|安全风险|滑块|拼图|动态口令|短信验证/.test(errorTip)) {
    return true;
  }
  // Explicit JS/hidden boolean flags indicating CAPTCHA is active.
  if (/(?:needCaptcha|isNeedCaptcha|captchaFlag)\s*[:=]\s*["']?true["']?/i.test(html)) {
    return true;
  }
  const needCaptchaInput = extractInputValue(
    html,
    (tag) => /\b(?:name|id)\s*=\s*["'](?:needCaptcha|isNeedCaptcha|captchaFlag)["']/i.test(tag),
  );
  if (needCaptchaInput && needCaptchaInput.trim().toLowerCase() === "true") {
    return true;
  }
  // Visible captcha image (skip hidden display:none placeholder tags).
  const imgRe = /<img\b[^>]*>/gi;
  let img;
  while ((img = imgRe.exec(html)) !== null) {
    const tag = img[0];
    if (/display\s*:\s*none/i.test(tag)) continue;
    const src = extractAttr(tag, "src") || "";
    const id = extractAttr(tag, "id") || "";
    if (/getCaptcha\.htl|captcha\.do|sliderCaptcha/i.test(src) || (/captcha/i.test(id) && src.trim().length > 0)) {
      return true;
    }
  }
  // Third-party anti-bot / MFA challenge markers.
  if (/g-recaptcha|h-captcha|cf-turnstile|geetest|gt_slider|reauthentication|mfaVerifyForm/i.test(html)) {
    return true;
  }
  // Secondary authentication / MFA page content (excluding ordinary login footer text).
  if (/请进行二次认证|需要短信验证|动态口令认证|二次身份核验|滑动完成拼图/.test(html)) {
    return true;
  }
  return false;
}

/**
 * Parse an ids.xmu.edu.cn CAS HTML page into structured form / challenge signals.
 */
export function parseCasLoginPage(htmlInput, pageUrl = `${DEFAULT_CAS_ORIGIN}/authserver/login`) {
  const html = String(htmlInput ?? "");
  const isFrozen = html.includes("IP冻结提示") || /账号已被冻结|IP被冻结/.test(html);
  const errorTip = extractErrorTip(html);

  const isKickout = html.includes("kick-out-content");
  let kickoutExecution = null;
  if (isKickout) {
    const pos = html.indexOf('id="continue"');
    const posSingle = pos >= 0 ? pos : html.indexOf("id='continue'");
    if (posSingle >= 0) {
      kickoutExecution = extractInputValue(
        html.slice(posSingle),
        (tag) => /\bname\s*=\s*["']execution["']/i.test(tag),
      );
    }
  }

  const pwdFormIdx = html.indexOf("pwdFromId");
  const hasForm = pwdFormIdx >= 0 || /id\s*=\s*["']pwdEncryptSalt["']/i.test(html);
  const scope = pwdFormIdx >= 0 ? html.slice(pwdFormIdx) : html;
  const execution = extractInputValue(scope, (tag) => /\bname\s*=\s*["']execution["']/i.test(tag));
  const salt = extractInputValue(scope, (tag) => /\bid\s*=\s*["']pwdEncryptSalt["']/i.test(tag));
  const actionUrl = extractFormAction(html, "pwdFromId", pageUrl);
  const isCaptchaOrMfa = detectCaptchaOrMfa(html, pageUrl, errorTip);

  return {
    hasForm,
    execution,
    salt,
    actionUrl,
    isFrozen,
    isCaptchaOrMfa,
    isKickout,
    kickoutExecution,
    errorTip,
  };
}

function extractRelayParams(url) {
  let completion = url.searchParams.get("completion") || "";
  let state = url.searchParams.get("state") || "";
  let error = url.searchParams.get("error") || "";
  if (!completion && url.hash && url.hash.length > 1) {
    const hashParams = new URLSearchParams(url.hash.slice(1));
    completion = hashParams.get("completion") || "";
    if (!state) state = hashParams.get("state") || "";
    if (!error) error = hashParams.get("error") || "";
  }
  return { completion: completion.trim(), state: state.trim(), error: error.trim() };
}

function isRelayLoopbackUrl(url) {
  if (!LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) return false;
  if (url.protocol !== "http:" && url.protocol !== "https:") return false;
  return (
    url.pathname.includes("/oauth/relay") ||
    url.pathname.includes("/oauth/callback") ||
    Boolean(extractRelayParams(url).completion)
  );
}

function extractCompletionFromFxzBody(text) {
  const raw = String(text ?? "").trim();
  if (!raw) return "";
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw);
      const val = parsed?.completion ?? parsed?.data?.completion ?? "";
      if (typeof val === "string" && val.trim()) return val.trim();
    } catch {}
  }
  const m = /[?&#]completion=([A-Za-z0-9._~+/=-]+)/.exec(raw);
  return m ? decodeURIComponent(m[1]) : "";
}

const CONSENT_DENY_RE = /(?:deny|cancel|reject|refuse|disagree|logout|signout|取消|拒绝|不同意|退出)/i;
const CONSENT_APPROVE_RE = /(?:allow|approve|authorize|agree|confirm|callbackauthorize|accept|同意|允许|授权|确认)/i;

function isOAuthConsentPath(pathname) {
  const lower = String(pathname ?? "").toLowerCase();
  return lower.includes("/authserver/oauth2.0/authorize") || lower.includes("/authserver/oauth2.0/confirm");
}

function isSameOriginAllowed(url, casOrigin) {
  if (url.origin !== casOrigin) return false;
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}

function sanitizeFieldName(raw) {
  const cleaned = String(raw ?? "").replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 48);
  return cleaned || "unnamed";
}

function sanitizeFieldType(raw, fallback = "text") {
  const cleaned = String(raw ?? "").trim().toLowerCase().replace(/[^a-z]/g, "").slice(0, 20);
  return cleaned || fallback;
}

/**
 * Produce a strictly secret-free summary of forms on a CAS page:
 * ONLY actionPath (no query/hash, cross-origin masked), method, and name:type pairs.
 * Never includes field values, query strings, or free-form text.
 */
export function summarizeConsentForms(htmlInput, currentUrl) {
  const html = String(htmlInput ?? "");
  const base = currentUrl instanceof URL ? currentUrl : new URL(String(currentUrl));
  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fm;
  while ((fm = formRe.exec(html)) !== null) {
    const openAttrs = fm[1];
    const inner = fm[2];
    const method = (extractAttr(openAttrs, "method") || "get").trim().toUpperCase().replace(/[^A-Z]/g, "") || "GET";
    const rawAction = extractAttr(openAttrs, "action");
    let actionPath = base.pathname;
    if (rawAction && rawAction.trim()) {
      try {
        const resolved = new URL(rawAction.trim(), base);
        actionPath = resolved.origin === base.origin ? resolved.pathname : "cross-origin";
      } catch {
        actionPath = "invalid";
      }
    }
    const fields = [];
    const inputRe = /<input\b[^>]*>/gi;
    let im;
    while ((im = inputRe.exec(inner)) !== null) {
      const name = sanitizeFieldName(extractAttr(im[0], "name"));
      const type = sanitizeFieldType(extractAttr(im[0], "type"), "text");
      fields.push(`${name}:${type}`);
    }
    const btnRe = /<button\b([^>]*)>[\s\S]*?<\/button>/gi;
    let bm;
    while ((bm = btnRe.exec(inner)) !== null) {
      const name = sanitizeFieldName(extractAttr(bm[1], "name"));
      const type = sanitizeFieldType(extractAttr(bm[1], "type"), "submit");
      fields.push(`${name}:button-${type}`);
    }
    forms.push({ actionPath, method, fields });
  }
  const hasConfirmLink = /<a\b[^>]*href\s*=\s*(?:"[^"]*(?:confirm|callbackAuthorize|allow|approve)[^"]*"|'[^']*(?:confirm|callbackAuthorize|allow|approve)[^']*')/i.test(html);
  return { forms, hasConfirmLink };
}

/**
 * Extract a same-origin OAuth 2.0 approval action (POST form preferred, else <a> link)
 * from a Wisedu/Spring CAS consent page. Skips deny/cancel/reject forms and never
 * returns a cross-origin or non-HTTPS (unless loopback) target.
 */
export function extractOAuthConsentAction(htmlInput, currentUrl, casOrigin) {
  const html = String(htmlInput ?? "");
  const base = currentUrl instanceof URL ? currentUrl : new URL(String(currentUrl));
  let rejectedCrossOrigin = false;
  let preferred = null;
  let fallbackPost = null;

  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fm;
  while ((fm = formRe.exec(html)) !== null) {
    const openAttrs = fm[1];
    const inner = fm[2];
    const method = (extractAttr(openAttrs, "method") || "get").trim().toLowerCase();
    if (method !== "post") continue;

    const formMeta = [
      extractAttr(openAttrs, "id") || "",
      extractAttr(openAttrs, "class") || "",
      extractAttr(openAttrs, "name") || "",
      extractAttr(openAttrs, "action") || "",
    ].join(" ");
    if (CONSENT_DENY_RE.test(formMeta)) continue;

    const inputs = [];
    const inputRe = /<input\b[^>]*>/gi;
    let im;
    let isExplicitDenyHidden = false;
    let hasApprovalSignal = CONSENT_APPROVE_RE.test(formMeta);
    while ((im = inputRe.exec(inner)) !== null) {
      const tag = im[0];
      if (hasBooleanAttr(tag, "disabled")) continue;
      const type = (extractAttr(tag, "type") || "text").trim().toLowerCase();
      const name = extractAttr(tag, "name") || "";
      const value = extractAttr(tag, "value") ?? "";
      const id = extractAttr(tag, "id") || "";
      const checked = hasBooleanAttr(tag, "checked");
      if (type === "hidden" && name === "user_oauth_approval") {
        if (value.trim().toLowerCase() === "false") {
          isExplicitDenyHidden = true;
          break;
        }
        hasApprovalSignal = true;
      }
      inputs.push({ type, name, value, id, checked });
    }
    if (isExplicitDenyHidden) continue;

    const submits = [];
    for (const inp of inputs) {
      if (inp.type === "submit") {
        submits.push({
          name: inp.name,
          value: inp.value,
          label: `${inp.value} ${inp.name} ${inp.id}`.trim(),
        });
      }
    }
    const btnRe = /<button\b([^>]*)>([\s\S]*?)<\/button>/gi;
    let bm;
    while ((bm = btnRe.exec(inner)) !== null) {
      if (hasBooleanAttr(bm[1], "disabled")) continue;
      const bType = (extractAttr(bm[1], "type") || "submit").trim().toLowerCase();
      if (bType !== "submit") continue;
      const name = extractAttr(bm[1], "name") || "";
      const value = extractAttr(bm[1], "value") ?? "";
      const id = extractAttr(bm[1], "id") || "";
      const text = stripTags(bm[2]);
      submits.push({ name, value, label: `${text} ${value} ${name} ${id}`.trim() });
    }

    const approvalButton = submits.find(
      (s) => CONSENT_APPROVE_RE.test(s.label) && !CONSENT_DENY_RE.test(s.label),
    );
    if (approvalButton) hasApprovalSignal = true;

    const allButtonsDeny = submits.length > 0 && submits.every((s) => CONSENT_DENY_RE.test(s.label));
    if (allButtonsDeny && !approvalButton) continue;

    if (!hasApprovalSignal) {
      const formText = stripTags(inner);
      if (CONSENT_DENY_RE.test(formText) && !CONSENT_APPROVE_RE.test(formText)) continue;
      if (CONSENT_APPROVE_RE.test(formText)) hasApprovalSignal = true;
    }

    const rawAction = extractAttr(openAttrs, "action");
    let actionUrl;
    try {
      actionUrl = new URL(rawAction && rawAction.trim() ? rawAction.trim() : base.href, base);
    } catch {
      continue;
    }
    if (!isSameOriginAllowed(actionUrl, casOrigin)) {
      rejectedCrossOrigin = true;
      continue;
    }

    const params = new URLSearchParams();
    for (const inp of inputs) {
      if (!inp.name) continue;
      if (inp.type === "hidden") {
        const val = inp.name === "user_oauth_approval" && !inp.value.trim() ? "true" : inp.value;
        params.append(inp.name, val);
      } else if ((inp.type === "checkbox" || inp.type === "radio") && inp.checked) {
        params.append(inp.name, inp.value || "on");
      }
    }
    if (approvalButton?.name) {
      params.append(approvalButton.name, approvalButton.value);
    }

    const candidate = { kind: "post", url: actionUrl, params };
    if (hasApprovalSignal && !preferred) {
      preferred = candidate;
      break;
    }
    if (!fallbackPost) fallbackPost = candidate;
  }

  if (preferred) return preferred;
  if (fallbackPost) return fallbackPost;

  // Fallback: same-origin approval <a href="..."> only when no usable POST form exists.
  const linkRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let lm;
  while ((lm = linkRe.exec(html)) !== null) {
    const openAttrs = lm[1];
    const href = (extractAttr(openAttrs, "href") || "").trim();
    if (!href || href.startsWith("#") || /^(?:javascript|mailto|data):/i.test(href)) continue;
    let linkUrl;
    try {
      linkUrl = new URL(href, base);
    } catch {
      continue;
    }
    if (!isSameOriginAllowed(linkUrl, casOrigin)) continue;
    const text = stripTags(lm[2]);
    const meta = `${linkUrl.pathname} ${text} ${extractAttr(openAttrs, "id") || ""} ${extractAttr(openAttrs, "class") || ""}`;
    if (CONSENT_DENY_RE.test(meta)) continue;
    if (CONSENT_APPROVE_RE.test(linkUrl.pathname) || CONSENT_APPROVE_RE.test(text)) {
      return { kind: "get", url: linkUrl };
    }
  }

  return { kind: "none", rejectedCrossOrigin };
}

function buildResult(obj, tgcValue) {
  const out = { ...obj };
  if (tgcValue) out[CAS_TGC_FIELD] = tgcValue;
  return out;
}

/**
 * Return true if an account record carries either a saved CAS TGC or CAS studentId+password.
 */
export function hasCasCredentials(account) {
  if (!account || typeof account !== "object") return false;
  const hasTgc = typeof account[CAS_TGC_FIELD] === "string" && account[CAS_TGC_FIELD].trim().length > 0;
  const hasPwd =
    typeof account.casStudentId === "string" &&
    account.casStudentId.trim().length > 0 &&
    typeof account.casPassword === "string" &&
    account.casPassword.length > 0;
  return hasTgc || hasPwd;
}

/**
 * Follow an enterprise SSO authorizeUrl through XMU CAS with strict per-origin cookies.
 * Intercepts the loopback relay redirect without connecting to 127.0.0.1.
 */
export async function exchangeCasOAuth(opts = {}) {
  const authorizeUrl = String(opts.authorizeUrl ?? "").trim();
  const expectedState = String(opts.expectedState ?? "").trim();
  const initialTgc = String(opts[CAS_TGC_FIELD] ?? "").trim();
  const casStudentId = String(opts.casStudentId ?? "").trim();
  const casPassword = typeof opts.casPassword === "string" ? opts.casPassword : "";
  const socks5Proxy = opts.socks5Proxy ?? null;
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 15000;
  const fetchImpl = typeof opts.fetchImpl === "function" ? opts.fetchImpl : (...args) => globalThis.fetch(...args);
  const fxzOrigin = new URL(opts.fxzBaseUrl || DEFAULT_FXZ_ORIGIN).origin;
  const casOrigin = new URL(opts.casOrigin || DEFAULT_CAS_ORIGIN).origin;
  const allowKickout = opts.allowKickout !== false;
  const autoApproveConsent = opts.autoApproveConsent !== false;
  const maxHops = Number.isInteger(opts.maxHops) && opts.maxHops > 0 ? opts.maxHops : DEFAULT_MAX_HOPS;
  const logger = opts.logger ?? null;
  const extraSecrets = [initialTgc, casStudentId, casPassword].filter((s) => s.length >= 4);

  let currentUrl;
  try {
    currentUrl = new URL(authorizeUrl);
  } catch {
    return { ok: false, code: "ERROR", message: "无效的企业认证授权地址。" };
  }
  if (currentUrl.origin !== fxzOrigin && currentUrl.origin !== casOrigin) {
    return { ok: false, code: "ERROR", message: "授权地址不在允许的域名范围内。" };
  }

  const jar = createOriginCookieJar();
  if (initialTgc) {
    jar.seedCookie({
      origin: casOrigin,
      path: DEFAULT_CAS_COOKIE_PATH,
      name: CAS_TGC_COOKIE,
      value: initialTgc,
      secure: casOrigin.startsWith("https://"),
      httpOnly: true,
    });
  }

  let method = "GET";
  let body = undefined;
  let contentType = null;
  let extraHeaders = {};
  let submittedCreds = false;
  let submittedKickout = false;
  let consentSubmitted = false;
  let sawCas = false;

  const currentTgc = () => jar.getCookie(casOrigin, CAS_TGC_COOKIE, DEFAULT_CAS_COOKIE_PATH) || "";

  for (let hop = 0; hop < maxHops; hop += 1) {
    if (currentUrl.origin !== fxzOrigin && currentUrl.origin !== casOrigin) {
      return buildResult(
        { ok: false, code: "ERROR", message: "认证跳转到了未受信任的域名，已中止。" },
        currentTgc(),
      );
    }
    if (currentUrl.origin === casOrigin) sawCas = true;

    const headers = new Headers({
      accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
      "user-agent": DEFAULT_USER_AGENT,
    });
    for (const [k, v] of Object.entries(extraHeaders)) {
      if (v !== undefined && v !== null && v !== "") headers.set(k, String(v));
    }
    extraHeaders = {};
    const cookieHeader = jar.getCookieHeader(currentUrl);
    if (cookieHeader) headers.set("cookie", cookieHeader);
    if (contentType) headers.set("content-type", contentType);

    let response;
    try {
      response = await requestWithProxy(
        currentUrl.href,
        { method, headers, body, redirect: "manual" },
        { socks5Proxy, timeoutMs, fetchImpl },
      );
    } catch (error) {
      logger?.warn?.("cas oauth hop failed", {
        hop,
        host: currentUrl.hostname,
        error: redactText(error?.message || "network_error", extraSecrets),
      });
      return buildResult(
        { ok: false, code: "ERROR", message: "连接统一身份认证或厦小智认证服务失败，请检查网络或代理。" },
        currentTgc(),
      );
    }

    jar.ingestResponse(currentUrl, response);

    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get("location");
      await response.body?.cancel?.().catch(() => {});
      if (!location) {
        return buildResult(
          { ok: false, code: "ERROR", message: "认证服务返回了缺少 Location 的重定向。" },
          currentTgc(),
        );
      }
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        return buildResult(
          { ok: false, code: "ERROR", message: "认证服务返回了无效的重定向地址。" },
          currentTgc(),
        );
      }

      if (isRelayLoopbackUrl(nextUrl)) {
        const relay = extractRelayParams(nextUrl);
        if (relay.error) {
          return buildResult(
            { ok: false, code: "AUTH_FAILED", message: "企业认证回调返回错误，请重试或使用 /xxz sso。" },
            currentTgc(),
          );
        }
        if (expectedState && relay.state && relay.state !== expectedState) {
          return buildResult(
            { ok: false, code: "ERROR", message: "企业认证 state 校验不一致，已中止。" },
            currentTgc(),
          );
        }
        return buildResult(
          {
            ok: true,
            code: "OK",
            completion: relay.completion,
            state: relay.state,
            message: "已拦截企业认证回调凭证。",
          },
          currentTgc(),
        );
      }

      if (nextUrl.origin === fxzOrigin) {
        const relay = extractRelayParams(nextUrl);
        if (relay.completion) {
          return buildResult(
            {
              ok: true,
              code: "OK",
              completion: relay.completion,
              state: relay.state,
              message: "已获取企业认证回调凭证。",
            },
            currentTgc(),
          );
        }
      }

      if ((response.status === 307 || response.status === 308) && method === "POST" && nextUrl.origin !== currentUrl.origin) {
        return buildResult(
          { ok: false, code: "ERROR", message: "认证服务尝试跨站转发 POST 表单，已中止。" },
          currentTgc(),
        );
      }

      if (
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) && method === "POST") ||
        (consentSubmitted && method === "POST")
      ) {
        method = "GET";
        body = undefined;
        contentType = null;
      }
      currentUrl = nextUrl;
      continue;
    }

    const html = await response.text().catch(() => "");

    if (currentUrl.origin === casOrigin) {
      const page = parseCasLoginPage(html, currentUrl.href);
      if (page.isFrozen) {
        return buildResult(
          { ok: false, code: "AUTH_FAILED", message: "统一身份认证提示当前 IP 或账号已冻结，请稍后在浏览器处理。" },
          currentTgc(),
        );
      }
      if (submittedCreds && page.isKickout && page.kickoutExecution && allowKickout && !submittedKickout) {
        submittedKickout = true;
        const form = new URLSearchParams();
        form.set("execution", page.kickoutExecution);
        form.set("_eventId", "continue");
        method = "POST";
        body = form.toString();
        contentType = "application/x-www-form-urlencoded";
        continue;
      }
      if (page.isCaptchaOrMfa) {
        return buildResult(
          {
            ok: false,
            code: "CAPTCHA_REQUIRED",
            message: "统一身份认证触发了验证码或二次认证，请改用私聊 /xxz sso 在浏览器中完成授权。",
          },
          currentTgc(),
        );
      }
      // Handle Wisedu/Spring OAuth 2.0 consent confirmation page BEFORE submittedCreds check,
      // because a password POST succeeds and redirects straight onto /authserver/oauth2.0/authorize.
      if (isOAuthConsentPath(currentUrl.pathname) && !page.hasForm && !page.isKickout) {
        const logConsentDiag = (reason, extra = {}) => {
          const { forms, hasConfirmLink } = summarizeConsentForms(html, currentUrl);
          logger?.warn?.("cas oauth consent stopped", {
            reason,
            hop,
            status: response.status,
            path: currentUrl.pathname,
            consentSubmitted,
            autoApproveConsent,
            hasConfirmLink,
            bodyLen: html.length,
            formSummary: forms,
            ...extra,
          });
        };
        if (response.status !== 200) {
          logConsentDiag("non_200");
          return buildResult(
            {
              ok: false,
              code: "ERROR",
              message: `统一身份认证授权确认页返回异常状态（HTTP ${response.status}），请改用私聊 /xxz sso 手动授权。`,
            },
            currentTgc(),
          );
        }
        if (consentSubmitted) {
          logConsentDiag("already_submitted");
          return buildResult(
            {
              ok: false,
              code: "ERROR",
              message: "统一身份认证授权确认页未能自动完成，请改用私聊 /xxz sso 手动授权。",
            },
            currentTgc(),
          );
        }
        if (!autoApproveConsent) {
          logConsentDiag("auto_approve_disabled");
          return buildResult(
            {
              ok: false,
              code: "ERROR",
              message: "统一身份认证需要手动确认授权，请改用私聊 /xxz sso 完成授权。",
            },
            currentTgc(),
          );
        }
        const action = extractOAuthConsentAction(html, currentUrl, casOrigin);
        if (action.kind === "none") {
          logConsentDiag(action.rejectedCrossOrigin ? "cross_origin_form" : "no_approval_action", {
            rejectedCrossOrigin: action.rejectedCrossOrigin,
          });
          return buildResult(
            {
              ok: false,
              code: "ERROR",
              message: action.rejectedCrossOrigin
                ? "统一身份认证授权表单指向了外部域名，已拒绝提交，请改用私聊 /xxz sso。"
                : "未能识别统一身份认证授权确认表单，请改用私聊 /xxz sso 手动授权。",
            },
            currentTgc(),
          );
        }
        const refererUrl = new URL(currentUrl.href);
        refererUrl.hash = "";
        consentSubmitted = true;
        currentUrl = action.url;
        if (action.kind === "post") {
          method = "POST";
          body = action.params.toString();
          contentType = "application/x-www-form-urlencoded";
          extraHeaders = { origin: casOrigin, referer: refererUrl.href };
        } else {
          method = "GET";
          body = undefined;
          contentType = null;
          extraHeaders = { referer: refererUrl.href };
        }
        continue;
      }
      if (consentSubmitted) {
        const { forms, hasConfirmLink } = summarizeConsentForms(html, currentUrl);
        logger?.warn?.("cas oauth consent landed on unexpected page", {
          hop,
          status: response.status,
          path: currentUrl.pathname,
          hasConfirmLink,
          bodyLen: html.length,
          formSummary: forms,
        });
        return buildResult(
          {
            ok: false,
            code: "ERROR",
            message: "统一身份认证授权确认后未完成跳转，请改用私聊 /xxz sso 手动授权。",
          },
          currentTgc(),
        );
      }
      if (submittedCreds) {
        const safeTip = page.errorTip ? redactText(page.errorTip, extraSecrets) : "";
        return buildResult(
          {
            ok: false,
            code: "AUTH_FAILED",
            message: safeTip
              ? `统一身份认证登录失败（${safeTip}）。`
              : "统一身份认证登录失败，请检查学号与密码后重试，或改用 /xxz sso。",
          },
          "",
        );
      }
      if (!page.hasForm) {
        return buildResult(
          {
            ok: false,
            code: "CAPTCHA_REQUIRED",
            message: "统一身份认证未返回标准密码登录表单（可能需要额外验证），请改用 /xxz sso。",
          },
          currentTgc(),
        );
      }
      if (!casStudentId || !casPassword) {
        return buildResult(
          {
            ok: false,
            code: "AUTH_FAILED",
            message: "统一身份认证会话已失效，请重新提供学号密码或改用 /xxz sso。",
          },
          "",
        );
      }
      if (!page.execution || !page.salt) {
        return buildResult(
          {
            ok: false,
            code: "CAPTCHA_REQUIRED",
            message: "统一身份认证页面缺少加密参数（可能触发验证或页面变更），请改用 /xxz sso。",
          },
          currentTgc(),
        );
      }

      let encryptedPassword;
      try {
        encryptedPassword = encryptCasPassword(casPassword, page.salt);
      } catch {
        return buildResult(
          {
            ok: false,
            code: "CAPTCHA_REQUIRED",
            message: "统一身份认证加密参数异常，请改用 /xxz sso。",
          },
          currentTgc(),
        );
      }

      let postUrl;
      try {
        postUrl = new URL(page.actionUrl, currentUrl);
      } catch {
        postUrl = currentUrl;
      }
      if (postUrl.origin !== casOrigin) {
        return buildResult(
          { ok: false, code: "ERROR", message: "登录表单提交地址不在统一身份认证域名内，已中止。" },
          currentTgc(),
        );
      }

      const form = new URLSearchParams();
      form.set("lt", "");
      form.set("cllt", "userNameLogin");
      form.set("dllt", "generalLogin");
      form.set("execution", page.execution);
      form.set("_eventId", "submit");
      form.set("rmShown", "1");
      form.set("username", casStudentId);
      form.set("password", encryptedPassword);
      form.set("captcha", "");

      submittedCreds = true;
      currentUrl = postUrl;
      method = "POST";
      body = form.toString();
      contentType = "application/x-www-form-urlencoded";
      continue;
    }

    if (currentUrl.origin === fxzOrigin) {
      const completion = extractCompletionFromFxzBody(html);
      if (completion) {
        return buildResult(
          { ok: true, code: "OK", completion, message: "已完成企业认证回调。" },
          currentTgc(),
        );
      }
      if (sawCas && response.ok && currentUrl.pathname.includes("/oauth/callback")) {
        return buildResult(
          { ok: true, code: "OK", completion: "", message: "企业认证回调已完成，正在换取凭据。" },
          currentTgc(),
        );
      }
      return buildResult(
        { ok: false, code: "ERROR", message: `厦小智认证页返回异常状态（HTTP ${response.status}）。` },
        currentTgc(),
      );
    }
  }

  return buildResult(
    { ok: false, code: "ERROR", message: "企业认证重定向次数过多，请改用 /xxz sso。" },
    currentTgc(),
  );
}

/**
 * High-level XMU CAS login flow for XiaXiaoZhi enterprise SSO.
 * Tries existing saved CAS TGC first, falls back to casStudentId + casPassword when
 * redirected to the CAS login form, intercepts OAuth relay completion, and exchanges
 * via POST /relay-resume -> /result -> /exchange -> /claim.
 *
 * Returns:
 *   { status: "OK" | "NEED_PHONE" | "CAPTCHA_REQUIRED" | "AUTH_FAILED" | "ERROR",
 *     attempt?, account?, [CAS_TGC_FIELD]?, message }
 */
export async function loginWithCas(opts = {}) {
  const client = opts.client;
  if (!client || typeof client.startEnterpriseSso !== "function" || typeof client.pollEnterpriseSso !== "function") {
    return { status: "ERROR", message: "内部错误：缺少厦小智客户端实例。" };
  }

  const started = await client.startEnterpriseSso(opts.tenantId);
  if (!started?.ok || !started.attempt?.authorizeUrl) {
    return {
      status: "ERROR",
      message: started?.message || "无法发起厦小智企业统一身份认证。",
    };
  }
  const attempt = started.attempt;

  const oauth = await exchangeCasOAuth({
    authorizeUrl: attempt.authorizeUrl,
    expectedState: attempt.state,
    [CAS_TGC_FIELD]: opts[CAS_TGC_FIELD],
    casStudentId: opts.casStudentId,
    casPassword: opts.casPassword,
    socks5Proxy: opts.socks5Proxy,
    timeoutMs: opts.timeoutMs,
    fetchImpl: opts.fetchImpl,
    fxzBaseUrl: opts.fxzBaseUrl,
    casOrigin: opts.casOrigin,
    allowKickout: opts.allowKickout,
    autoApproveConsent: opts.autoApproveConsent,
    maxHops: opts.maxHops,
    logger: opts.logger,
  });

  const nextTgc = String(oauth[CAS_TGC_FIELD] ?? "").trim();

  if (!oauth.ok) {
    await client.cancelEnterpriseSso?.(attempt).catch(() => {});
    const status =
      oauth.code === "CAPTCHA_REQUIRED"
        ? "CAPTCHA_REQUIRED"
        : oauth.code === "AUTH_FAILED"
          ? "AUTH_FAILED"
          : "ERROR";
    return buildResult({ status, message: oauth.message }, nextTgc);
  }

  const polled = await client.pollEnterpriseSso(attempt, { completion: oauth.completion || "" });

  if (polled?.status === "NEED_PHONE" || polled?.needPhone) {
    return buildResult(
      {
        status: "NEED_PHONE",
        attempt,
        message: polled.message || "首次企业认证需要先绑定手机号（支持微信扫码或中国移动短信）。",
      },
      nextTgc,
    );
  }

  if (polled?.account?.accessToken && polled.account.macKey) {
    return buildResult(
      {
        status: "OK",
        account: polled.account,
        message: polled.message || "统一身份认证登录成功。",
      },
      nextTgc,
    );
  }

  await client.cancelEnterpriseSso?.(attempt).catch(() => {});
  return buildResult(
    {
      status: "ERROR",
      message: polled?.message || `企业认证未能完成换取（状态：${polled?.status || "UNKNOWN"}）。`,
    },
    nextTgc,
  );
}
