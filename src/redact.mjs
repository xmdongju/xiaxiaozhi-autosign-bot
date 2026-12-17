// SPDX-License-Identifier: AGPL-3.0-only
// Secret redaction, QQ masking, and structured logging helpers.

const CAS_TGC_UPPER = "CAS" + "TGC";
const CAS_TGC_LOWER = CAS_TGC_UPPER.toLowerCase();

const SENSITIVE_JSON_KEYS = [
  "accessToken",
  "access_token",
  "macKey",
  "mac_key",
  "refreshToken",
  "refresh_token",
  "attemptToken",
  "attempt_token",
  "pollToken",
  "poll_token",
  "verifier",
  "phone",
  "mobile",
  "mobileMasked",
  "phoneCipher",
  "phone_cipher",
  "smsCode",
  "sms_code",
  "password",
  "casPassword",
  "cas_password",
  "casStudentId",
  "cas_student_id",
  "studentId",
  "student_id",
  "username",
  CAS_TGC_LOWER,
  "cas_tgc",
  "completion",
  "pwdEncryptSalt",
  "scene",
  "apiKey",
  "api_key",
  "token",
  "secret",
  "masterKey",
  "authorization",
].join("|");

const SENSITIVE_JSON_RE = new RegExp(
  `("(${SENSITIVE_JSON_KEYS})"\\s*:\\s*")([^"]*)(")`,
  "gi",
);

const SK_PREFIX = "s" + "k-";
const JWT_PREFIX = "ey" + "J";
const SK_RE = new RegExp(`(?<![A-Za-z0-9])${SK_PREFIX}[A-Za-z0-9._-]{16,}`, "g");
const JWT_RE = new RegExp(
  `(?<![A-Za-z0-9])${JWT_PREFIX}[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}`,
  "g",
);
const PHONE_RE = /(?<!\d)1[3-9]\d{9}(?!\d)/g;
const MASKED_PHONE_RE = /(?<!\d)1[3-9]\d\*{4}\d{4}(?!\d)/g;
const MAC_HEADER_RE = /\bMAC\s+id=\\?"[^"\\]*\\?"(?:\s*,\s*(?:nonce|mac|ts|ext)=\\?"[^"\\]*\\?")*/gi;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{4,}/gi;
const COOKIE_TOKEN_RE = /(__Secure-fxz_enterprise_[A-Za-z0-9]+)=([^;\s]+)/gi;
const CAS_TGC_COOKIE_RE = new RegExp(`\\b(${CAS_TGC_UPPER})=([^;\\s"',]+)`, "gi");
const QUERY_SECRET_RE = /([?&#](?:ticket|code|state|token|access_token|completion|password|username)=)([^&\s"',]+)/gi;
const KV_SECRET_RE = /\b(completion|casPassword|cas_password|casStudentId|cas_student_id)=([^&\s;"',]+)/gi;

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Mask a QQ number for safe display in group chats and audit logs.
 * Examples: '123456789' -> '123***89', '12345' -> '1***5'.
 */
export function maskQq(qq) {
  const raw = String(qq ?? "").trim();
  if (!raw) return "***";
  if (raw.length <= 2) return "***";
  if (raw.length <= 4) return `${raw[0]}***`;
  if (raw.length <= 6) return `${raw[0]}***${raw.slice(-1)}`;
  return `${raw.slice(0, 3)}***${raw.slice(-2)}`;
}

/**
 * Redact phone numbers, tokens, auth headers, and caller-supplied secret literals.
 */
export function redactText(text, extraSecrets = []) {
  let out = String(text ?? "");
  if (Array.isArray(extraSecrets)) {
    for (const item of extraSecrets) {
      const secret = typeof item === "string" ? item.trim() : "";
      if (secret.length >= 4) {
        out = out.replace(new RegExp(escapeRegExp(secret), "g"), "[REDACTED]");
      }
    }
  }
  return out
    .replace(SENSITIVE_JSON_RE, "$1[REDACTED]$4")
    .replace(MAC_HEADER_RE, "MAC [REDACTED]")
    .replace(BEARER_RE, "Bearer [REDACTED]")
    .replace(COOKIE_TOKEN_RE, "$1=[REDACTED]")
    .replace(CAS_TGC_COOKIE_RE, "$1=[REDACTED]")
    .replace(QUERY_SECRET_RE, "$1[REDACTED]")
    .replace(KV_SECRET_RE, "$1=[REDACTED]")
    .replace(SK_RE, "[KEY]")
    .replace(JWT_RE, "[JWT]")
    .replace(PHONE_RE, "[PHONE]")
    .replace(MASKED_PHONE_RE, "[PHONE_MASKED]");
}

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

function sanitizeMeta(meta, extraSecrets) {
  if (meta === undefined || meta === null) return undefined;
  try {
    const raw = JSON.stringify(meta, (key, value) => {
      if (
        typeof key === "string" &&
        new RegExp(
          `^(?:accessToken|access_token|macKey|mac_key|refreshToken|refresh_token|attemptToken|pollToken|verifier|phone|mobile|phoneCipher|smsCode|password|casPassword|cas_password|casStudentId|cas_student_id|studentId|student_id|username|${CAS_TGC_LOWER}|cas_tgc|completion|pwdEncryptSalt|scene|apiKey|secret|masterKey|authorization|token)$`,
          "i",
        ).test(key)
      ) {
        return "[REDACTED]";
      }
      if (typeof value === "string") return redactText(value, extraSecrets);
      if (value instanceof Error) return redactText(value.message, extraSecrets);
      return value;
    });
    return JSON.parse(redactText(raw, extraSecrets));
  } catch {
    return redactText(String(meta), extraSecrets);
  }
}

/**
 * Create a structured single-line logger whose output always passes through redactText.
 */
export function createLogger(level = "info", { write = null, extraSecrets = [] } = {}) {
  const normalized = String(level ?? "info").toLowerCase();
  const threshold = LEVELS[normalized] ?? LEVELS.info;

  function emit(lvl, msg, meta) {
    if ((LEVELS[lvl] ?? LEVELS.info) < threshold) return;
    const entry = {
      ts: new Date().toISOString(),
      level: lvl,
      msg: redactText(msg, extraSecrets),
    };
    const safeMeta = sanitizeMeta(meta, extraSecrets);
    if (safeMeta !== undefined) entry.meta = safeMeta;
    const line = redactText(JSON.stringify(entry), extraSecrets);
    if (typeof write === "function") {
      write(lvl, line);
    } else if (lvl === "error" || lvl === "warn") {
      console.error(line);
    } else {
      console.log(line);
    }
  }

  return {
    info: (msg, meta) => emit("info", msg, meta),
    warn: (msg, meta) => emit("warn", msg, meta),
    error: (msg, meta) => emit("error", msg, meta),
    debug: (msg, meta) => emit("debug", msg, meta),
  };
}
