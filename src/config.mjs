// SPDX-License-Identifier: AGPL-3.0-only
// Environment configuration loader and validator.

function parseMasterKey(raw) {
  const value = String(raw ?? "").trim();
  if (!value) {
    throw new Error(
      "XXZ_MASTER_KEY is required (32 bytes as 64 hex chars or base64). Generate one with: openssl rand -hex 32",
    );
  }
  if (/^[0-9a-fA-F]{64}$/.test(value)) {
    return Buffer.from(value, "hex");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.length === 32 && decoded.toString("base64").replace(/=+$/, "") === value.replace(/=+$/, "")) {
    return decoded;
  }
  throw new Error(
    "XXZ_MASTER_KEY must decode to exactly 32 bytes (64 hex chars or standard base64).",
  );
}

function parseIntInRange(raw, name, fallback, min, max) {
  const text = raw === undefined || raw === null ? "" : String(raw).trim();
  if (!text) return fallback;
  if (!/^-?\d+$/.test(text)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  const value = Number.parseInt(text, 10);
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new Error(`${name} must be between ${min} and ${max}.`);
  }
  return value;
}

function parseCsvIds(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return [];
  const out = [];
  for (const part of text.split(",")) {
    const item = part.trim();
    if (!item) continue;
    if (!/^\d{4,16}$/.test(item)) {
      throw new Error("QQ and group ID lists must contain comma-separated numeric IDs.");
    }
    if (!out.includes(item)) out.push(item);
  }
  return out;
}

function parseHttpsBaseUrl(raw, fallback) {
  const text = String(raw ?? "").trim() || fallback;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error("XXZ_BASE_URL must be a valid https:// URL.");
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    throw new Error("XXZ_BASE_URL must use https:// without embedded credentials.");
  }
  return parsed.href.replace(/\/+$/, "");
}

function parseWsUrl(raw, fallback) {
  const text = String(raw ?? "").trim() || fallback;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error("ONEBOT_WS_URL must be a valid ws:// or wss:// URL.");
  }
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error("ONEBOT_WS_URL must use ws:// or wss://.");
  }
  return parsed.href;
}

function parseSocks5Proxy(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return null;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error("XMU_SOCKS5_PROXY must be a valid socks5h://host:port URL.");
  }
  if (parsed.protocol !== "socks5h:") {
    throw new Error("XMU_SOCKS5_PROXY must use socks5h:// so DNS resolves inside the proxy.");
  }
  if (!parsed.hostname || !parsed.port) {
    throw new Error("XMU_SOCKS5_PROXY must include both host and port (e.g. socks5h://securelink:1080).");
  }
  if (parsed.username || parsed.password) {
    throw new Error("XMU_SOCKS5_PROXY does not support embedded credentials.");
  }
  return `${parsed.protocol}//${parsed.hostname}:${parsed.port}`;
}

/**
 * Load and validate runtime configuration from environment variables.
 */
export function loadConfig(env = process.env) {
  const source = env && typeof env === "object" ? env : {};
  const dataDir = String(source.DATA_DIR ?? source.XXZ_DATA_DIR ?? "./data").trim() || "./data";
  const masterKey = parseMasterKey(source.XXZ_MASTER_KEY);

  const onebotMode = String(source.ONEBOT_MODE ?? "forward").trim().toLowerCase() || "forward";
  if (onebotMode !== "forward" && onebotMode !== "reverse") {
    throw new Error("ONEBOT_MODE must be 'forward' or 'reverse'.");
  }

  const onebotWsUrl = parseWsUrl(source.ONEBOT_WS_URL, "ws://127.0.0.1:3001");
  const onebotListenHost = String(source.ONEBOT_LISTEN_HOST ?? "127.0.0.1").trim() || "127.0.0.1";
  const onebotListenPort = parseIntInRange(source.ONEBOT_LISTEN_PORT, "ONEBOT_LISTEN_PORT", 8081, 1, 65535);
  const onebotAccessToken = String(source.ONEBOT_ACCESS_TOKEN ?? "").trim();

  const commandPrefix = String(source.COMMAND_PREFIX ?? "/").trim() || "/";
  const adminQqIds = new Set(parseCsvIds(source.ADMIN_QQ_IDS));
  const allowedGroupIds = new Set(parseCsvIds(source.ALLOWED_GROUP_IDS));

  const checkinCronHour = parseIntInRange(source.CHECKIN_CRON_HOUR, "CHECKIN_CRON_HOUR", 8, 0, 23);
  const checkinCronMinute = parseIntInRange(source.CHECKIN_CRON_MINUTE, "CHECKIN_CRON_MINUTE", 10, 0, 59);
  const checkinJitterSec = parseIntInRange(source.CHECKIN_JITTER_SEC, "CHECKIN_JITTER_SEC", 300, 0, 3600);
  const checkinNotifyGroups = parseCsvIds(source.CHECKIN_NOTIFY_GROUPS);

  const xxzBaseUrl = parseHttpsBaseUrl(source.XXZ_BASE_URL, "https://fxz.cmfj-ai.com");
  const xxzTenantId = String(source.XXZ_TENANT_ID ?? "10").trim() || "10";
  const xxzNetworkProfile = String(source.XXZ_NETWORK_PROFILE ?? "school").trim() || "school";

  const xxzMacMode = String(source.XXZ_MAC_MODE ?? "auto").trim().toLowerCase() || "auto";
  if (xxzMacMode !== "auto" && xxzMacMode !== "full" && xxzMacMode !== "stripped") {
    throw new Error("XXZ_MAC_MODE must be 'auto', 'full', or 'stripped'.");
  }

  const xmuSocks5Proxy = parseSocks5Proxy(source.XMU_SOCKS5_PROXY);
  const casReauthLeadSec = parseIntInRange(source.CAS_REAUTH_LEAD_SEC, "CAS_REAUTH_LEAD_SEC", 600, 0, 86400);
  const casAllowKickoutRaw = String(source.CAS_ALLOW_KICKOUT ?? "true").trim().toLowerCase();
  const casAllowKickout = casAllowKickoutRaw !== "false" && casAllowKickoutRaw !== "0";
  const healthPort = parseIntInRange(source.HEALTH_PORT, "HEALTH_PORT", 0, 0, 65535);
  const requestTimeoutMs = parseIntInRange(source.REQUEST_TIMEOUT_MS, "REQUEST_TIMEOUT_MS", 15000, 1000, 120000);

  const logLevel = String(source.LOG_LEVEL ?? "info").trim().toLowerCase() || "info";
  if (logLevel !== "info" && logLevel !== "debug") {
    throw new Error("LOG_LEVEL must be 'info' or 'debug'.");
  }

  return {
    dataDir,
    masterKey,
    onebotMode,
    onebotWsUrl,
    onebotListenHost,
    onebotListenPort,
    onebotAccessToken,
    commandPrefix,
    adminQqIds,
    allowedGroupIds,
    checkinCronHour,
    checkinCronMinute,
    checkinJitterSec,
    checkinNotifyGroups,
    xxzBaseUrl,
    xxzTenantId,
    xxzNetworkProfile,
    xxzMacMode,
    xmuSocks5Proxy,
    casReauthLeadSec,
    casAllowKickout,
    healthPort,
    requestTimeoutMs,
    logLevel,
  };
}
