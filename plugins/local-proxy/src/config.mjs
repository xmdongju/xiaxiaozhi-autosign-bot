// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Configuration loader, loopback guards, Bearer token hashing, and secret redaction.
 * Completely standalone (zero imports outside Node.js built-ins).
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 18540;
export const DEFAULT_MODE = "local";
export const DEFAULT_UPSTREAM_URL = "http://127.0.0.1:18530";
export const DEFAULT_HANGYAN_BASE_URL = "https://ai.soho.komect.com/ai/llm/gw/v1";
export const DEFAULT_HANGYAN_CHAT_SUFFIX = "/chat/completions";
export const DEFAULT_HANGYAN_MODELS_SUFFIX = "/models/getAvailableModels";
export const DEFAULT_HANGYAN_ROOT_CHAT_PATH = "/ai/llm/gw/v1/chat/completions";
export const DEFAULT_HANGYAN_ROOT_MODELS_PATH = "/ai/llm/gw/v1/models/getAvailableModels";
export const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 120_000;
export const DEFAULT_MODELS_TIMEOUT_MS = 5_000;

export const VALID_MODES = new Set(["local", "hangyan", "auto"]);
export const VALID_HISTORY_MODES = new Set(["auto", "full", "last_user"]);

function stripBrackets(host) {
  const s = String(host ?? "").trim();
  if (s.startsWith("[") && s.endsWith("]")) return s.slice(1, -1);
  return s;
}

/**
 * Returns true strictly for loopback hostnames/IP literals:
 * localhost, 127.0.0.0/8, ::1, and IPv4-mapped ::ffff:127.0.0.0/8 (dotted or hex).
 */
export function isLoopbackHost(rawHost) {
  const host = stripBrackets(rawHost).toLowerCase();
  if (!host) return false;
  if (host === "localhost") return true;
  if (host === "::1" || host === "0:0:0:0:0:0:0:1") return true;

  const ipVer = isIP(host);
  if (ipVer === 4) {
    const first = Number(host.split(".")[0]);
    return first === 127;
  }
  if (ipVer === 6) {
    if (host.startsWith("::ffff:")) {
      const mapped = host.slice("::ffff:".length);
      if (isIP(mapped) === 4) return Number(mapped.split(".")[0]) === 127;
      // Node URL parser normalizes ::ffff:127.0.0.1 to ::ffff:7f00:1.
      const hexParts = mapped.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        if (Number.isFinite(hi) && Number.isFinite(lo) && hi >= 0 && hi <= 0xffff) {
          return (hi >> 8) === 127;
        }
      }
    }
    return false;
  }
  return false;
}

function parseBool(value, fallback = false) {
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === "true" || raw === "1" || raw === "yes") return true;
  if (raw === "false" || raw === "0" || raw === "no") return false;
  return fallback;
}

function parsePositiveInt(value, name, fallback, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = String(value ?? "").trim();
  if (!raw) return fallback;
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${name} must be a positive integer.`);
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be between ${min} and ${max}.`);
  }
  return parsed;
}

function parseHttpUrl(raw, name) {
  let parsed;
  try {
    parsed = new URL(String(raw ?? "").trim());
  } catch {
    throw new Error(`${name} must be a valid http(s) URL.`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${name} must use http: or https: protocol.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${name} must not embed credentials in the URL.`);
  }
  return parsed;
}

function normalizeRelativePath(value, fallback) {
  const raw = String(value ?? "").trim();
  if (!raw) return fallback;
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
    throw new Error(`Invalid relative endpoint path: must start with a single '/'.`);
  }
  return raw;
}

function parseModelList(raw) {
  const out = [];
  const seen = new Set();
  for (const part of String(raw ?? "").split(",")) {
    const id = part.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  return out;
}

export function sha256Buffer(value) {
  return createHash("sha256").update(String(value ?? ""), "utf8").digest();
}

export function verifyBearerToken(authHeader, expectedHash) {
  if (!expectedHash) return true;
  if (typeof authHeader !== "string") return false;
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match) return false;
  const presented = sha256Buffer(match[1]);
  if (presented.length !== expectedHash.length) return false;
  return timingSafeEqual(presented, expectedHash);
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function createRedactor(secrets = []) {
  const unique = [];
  const seen = new Set();
  for (const secret of secrets) {
    const s = String(secret ?? "").trim();
    if (s.length < 4 || seen.has(s)) continue;
    seen.add(s);
    unique.push(s);
  }
  unique.sort((a, b) => b.length - a.length);
  const literalRegexes = unique.map((s) => new RegExp(escapeRegExp(s), "g"));

  return function redact(input, maxLen = 300) {
    let out = String(input ?? "");
    for (const re of literalRegexes) {
      out = out.replace(re, "[REDACTED]");
    }
    out = out
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, "Bearer [REDACTED]")
      .replace(/MAC\s+id=\\?"[^"]*\\?"[^,\s]*/gi, "MAC [REDACTED]")
      .replace(new RegExp("\\bsk-[A-Za-z0-9._-]{16,}\\b", "g"), "[REDACTED_KEY]")
      .replace(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g, "[REDACTED_JWT]")
      .replace(
        /("(?:apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|macKey|mac_key|token|secret|password|authorization|key)"\s*:\s*")([^"]*)(")/gi,
        "$1[REDACTED]$3",
      )
      .replace(/[\r\n\t]+/g, " ")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (out.length > maxLen) {
      return `${out.slice(0, maxLen)}…`;
    }
    return out;
  };
}

export function resolveHangyanUrls(baseUrlRaw, { chatPath = "", modelsPath = "" } = {}) {
  const parsed = parseHttpUrl(baseUrlRaw || DEFAULT_HANGYAN_BASE_URL, "HANGYAN_BASE_URL");
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  const isBareOrigin = normalizedPath === "";
  const baseHref = `${parsed.origin}${normalizedPath}`;

  if (chatPath || modelsPath) {
    const cPath = normalizeRelativePath(
      chatPath,
      isBareOrigin ? DEFAULT_HANGYAN_ROOT_CHAT_PATH : `${normalizedPath}${DEFAULT_HANGYAN_CHAT_SUFFIX}`,
    );
    const mPath = normalizeRelativePath(
      modelsPath,
      isBareOrigin ? DEFAULT_HANGYAN_ROOT_MODELS_PATH : `${normalizedPath}${DEFAULT_HANGYAN_MODELS_SUFFIX}`,
    );
    return {
      url: parsed,
      baseUrl: baseHref,
      chatUrl: new URL(cPath, parsed.origin).href,
      modelsUrl: new URL(mPath, parsed.origin).href,
    };
  }

  return {
    url: parsed,
    baseUrl: baseHref,
    chatUrl: isBareOrigin
      ? `${parsed.origin}${DEFAULT_HANGYAN_ROOT_CHAT_PATH}`
      : `${baseHref}${DEFAULT_HANGYAN_CHAT_SUFFIX}`,
    modelsUrl: isBareOrigin
      ? `${parsed.origin}${DEFAULT_HANGYAN_ROOT_MODELS_PATH}`
      : `${baseHref}${DEFAULT_HANGYAN_MODELS_SUFFIX}`,
  };
}

export function loadConfig(env = process.env) {
  const host = stripBrackets(env.LOCAL_PROXY_HOST || DEFAULT_HOST) || DEFAULT_HOST;
  const port = parsePositiveInt(env.LOCAL_PROXY_PORT, "LOCAL_PROXY_PORT", DEFAULT_PORT, {
    min: 0,
    max: 65535,
  });
  const allowNonLoopback = parseBool(env.LOCAL_PROXY_ALLOW_NON_LOOPBACK, false);
  const hostIsLoopback = isLoopbackHost(host);
  if (!hostIsLoopback && !allowNonLoopback) {
    throw new Error(
      `Refusing to bind non-loopback host "${host}". Set LOCAL_PROXY_HOST=127.0.0.1 (recommended) or explicitly set LOCAL_PROXY_ALLOW_NON_LOOPBACK=true.`,
    );
  }

  const mode = String(env.LOCAL_PROXY_MODE || DEFAULT_MODE).trim().toLowerCase();
  if (!VALID_MODES.has(mode)) {
    throw new Error(`LOCAL_PROXY_MODE must be one of: local, hangyan, auto.`);
  }

  const historyMode = String(env.LOCAL_PROXY_HISTORY_MODE || "auto").trim().toLowerCase();
  if (!VALID_HISTORY_MODES.has(historyMode)) {
    throw new Error(`LOCAL_PROXY_HISTORY_MODE must be one of: auto, full, last_user.`);
  }

  const allowRemoteUpstream = parseBool(env.LOCAL_PROXY_ALLOW_REMOTE_UPSTREAM, false);
  const upstreamParsed = parseHttpUrl(
    env.LOCAL_PROXY_UPSTREAM_URL || DEFAULT_UPSTREAM_URL,
    "LOCAL_PROXY_UPSTREAM_URL",
  );
  if ((mode === "local" || mode === "auto") && !isLoopbackHost(upstreamParsed.hostname) && !allowRemoteUpstream) {
    throw new Error(
      `Refusing non-loopback LOCAL_PROXY_UPSTREAM_URL host "${upstreamParsed.hostname}". Use http://127.0.0.1:18530 or explicitly set LOCAL_PROXY_ALLOW_REMOTE_UPSTREAM=true.`,
    );
  }
  const upstreamUrl = upstreamParsed.href.replace(/\/+$/, "");
  const upstreamKey = String(env.LOCAL_PROXY_UPSTREAM_KEY ?? "").trim();

  const hangyanUrls = resolveHangyanUrls(env.HANGYAN_BASE_URL || DEFAULT_HANGYAN_BASE_URL, {
    chatPath: env.HANGYAN_CHAT_PATH,
    modelsPath: env.HANGYAN_MODELS_PATH,
  });
  const allowInsecureHangyan = parseBool(env.LOCAL_PROXY_ALLOW_INSECURE_HANGYAN, false);
  if (
    hangyanUrls.url.protocol !== "https:" &&
    !isLoopbackHost(hangyanUrls.url.hostname) &&
    !allowInsecureHangyan
  ) {
    throw new Error(
      `Refusing plain-HTTP non-loopback HANGYAN_BASE_URL host "${hangyanUrls.url.hostname}". Use https:// or explicitly set LOCAL_PROXY_ALLOW_INSECURE_HANGYAN=true.`,
    );
  }
  const hangyanApiKey = String(env.HANGYAN_API_KEY || env.HANGYAN_TOKEN || "").trim();
  const hangyanStripPrefix = parseBool(env.LOCAL_PROXY_HANGYAN_STRIP_PREFIX, true);

  const apiKey = String(env.LOCAL_PROXY_API_KEY ?? "").trim();
  const apiKeyHash = apiKey ? sha256Buffer(apiKey) : null;

  const maxBodyBytes = parsePositiveInt(
    env.LOCAL_PROXY_MAX_BODY_BYTES,
    "LOCAL_PROXY_MAX_BODY_BYTES",
    DEFAULT_MAX_BODY_BYTES,
    { min: 1024, max: 32 * 1024 * 1024 },
  );
  const timeoutMs = parsePositiveInt(
    env.LOCAL_PROXY_TIMEOUT_MS,
    "LOCAL_PROXY_TIMEOUT_MS",
    DEFAULT_TIMEOUT_MS,
    { min: 100, max: 600_000 },
  );
  const modelsTimeoutMs = parsePositiveInt(
    env.LOCAL_PROXY_MODELS_TIMEOUT_MS,
    "LOCAL_PROXY_MODELS_TIMEOUT_MS",
    DEFAULT_MODELS_TIMEOUT_MS,
    { min: 100, max: 60_000 },
  );

  const extraModels = parseModelList(env.LOCAL_PROXY_MODELS);

  const config = {
    host,
    port,
    hostIsLoopback,
    allowNonLoopback,
    mode,
    historyMode,
    apiKeyHash,
    local: {
      baseUrl: upstreamUrl,
      origin: upstreamParsed.origin,
      apiKey: upstreamKey,
      allowRemote: allowRemoteUpstream,
    },
    hangyan: {
      baseUrl: hangyanUrls.baseUrl,
      chatUrl: hangyanUrls.chatUrl,
      modelsUrl: hangyanUrls.modelsUrl,
      origin: hangyanUrls.url.origin,
      apiKey: hangyanApiKey,
      stripPrefix: hangyanStripPrefix,
    },
    extraModels,
    maxBodyBytes,
    timeoutMs,
    modelsTimeoutMs,
    redact: createRedactor([apiKey, upstreamKey, hangyanApiKey]),
  };

  return config;
}
