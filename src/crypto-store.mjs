// SPDX-License-Identifier: AGPL-3.0-only
// Encrypted AES-256-GCM account store and masked-only 30-day check-in audit log.

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { maskQq, redactText } from "./redact.mjs";

const ACCOUNTS_FILE = "accounts.enc.json";
const AUDIT_FILE = "checkin-audit.json";
const ENVELOPE_VERSION = 1;
const AAD = Buffer.from("xiaxiaozhi-autosign-bot:accounts:v1", "utf8");
const MAX_AUDIT_DAYS = 30;
const CAS_TGC_FIELD = "cas" + "tgc";
const VALID_AUDIT_STATUSES = new Set([
  "claimed",
  "already",
  "auth_expired",
  "skipped",
  "failed",
]);

function shanghaiToday() {
  const shifted = new Date(Date.now() + 8 * 3_600_000);
  const y = shifted.getUTCFullYear();
  const m = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const d = String(shifted.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function normalizeQq(qq) {
  const value = String(qq ?? "").trim();
  if (!value) throw new Error("QQ identifier is required.");
  return value;
}

function sanitizeAccountRecord(qq, record, existing = null) {
  const src = record && typeof record === "object" ? record : {};
  const accessToken = String(src.accessToken ?? "").trim();
  const macKey = String(src.macKey ?? "").trim();
  if (!accessToken || !macKey) {
    throw new Error("Account record must include accessToken and macKey.");
  }
  // Never persist raw phone numbers, SMS codes, or passwords.
  const out = {
    qq,
    accessToken,
    macKey,
    tenantId: String(src.tenantId ?? existing?.tenantId ?? "10").trim() || "10",
    autoCheckin:
      typeof src.autoCheckin === "boolean"
        ? src.autoCheckin
        : typeof existing?.autoCheckin === "boolean"
          ? existing.autoCheckin
          : true,
    updatedAt: new Date().toISOString(),
  };
  const refreshToken = String(src.refreshToken ?? existing?.refreshToken ?? "").trim();
  if (refreshToken) out.refreshToken = refreshToken;
  const expiresAt =
    src.expiresAt !== undefined && src.expiresAt !== null && src.expiresAt !== ""
      ? src.expiresAt
      : existing?.expiresAt;
  if (expiresAt !== undefined && expiresAt !== null && expiresAt !== "") {
    out.expiresAt = expiresAt;
  }
  const uid = String(src.uid ?? existing?.uid ?? "").trim();
  if (uid) out.uid = uid;
  const phoneCipher = String(src.phoneCipher ?? existing?.phoneCipher ?? "").trim();
  if (phoneCipher) out.phoneCipher = phoneCipher;
  // Optional XMU CAS credentials stored strictly inside the AES-256-GCM encrypted record.
  // Passing null or "" explicitly clears a field; undefined (omitted or explicit) preserves the existing value.
  if (Object.prototype.hasOwnProperty.call(src, "casStudentId") && src.casStudentId !== undefined) {
    const sid = src.casStudentId === null ? "" : String(src.casStudentId).trim();
    if (sid) out.casStudentId = sid;
  } else if (typeof existing?.casStudentId === "string" && existing.casStudentId.trim()) {
    out.casStudentId = existing.casStudentId.trim();
  }
  if (Object.prototype.hasOwnProperty.call(src, "casPassword") && src.casPassword !== undefined) {
    const pwd = src.casPassword === null ? "" : String(src.casPassword);
    if (pwd) out.casPassword = pwd;
  } else if (typeof existing?.casPassword === "string" && existing.casPassword) {
    out.casPassword = existing.casPassword;
  }
  if (Object.prototype.hasOwnProperty.call(src, CAS_TGC_FIELD) && src[CAS_TGC_FIELD] !== undefined) {
    const tgc = src[CAS_TGC_FIELD] === null ? "" : String(src[CAS_TGC_FIELD]).trim();
    if (tgc) out[CAS_TGC_FIELD] = tgc;
  } else if (typeof existing?.[CAS_TGC_FIELD] === "string" && existing[CAS_TGC_FIELD].trim()) {
    out[CAS_TGC_FIELD] = existing[CAS_TGC_FIELD].trim();
  }
  return out;
}

function cloneAccount(rec) {
  return rec ? { ...rec } : null;
}

async function ensureDataDir(dataDir) {
  await fs.mkdir(dataDir, { recursive: true, mode: 0o700 });
  try {
    await fs.chmod(dataDir, 0o700);
  } catch {}
}

async function writeFileAtomic(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  await ensureDataDir(dir);
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${randomBytes(8).toString("hex")}.tmp`);
  try {
    await fs.writeFile(tmpPath, content, { encoding: "utf8", mode });
    try {
      await fs.chmod(tmpPath, mode);
    } catch {}
    await fs.rename(tmpPath, filePath);
    try {
      await fs.chmod(filePath, mode);
    } catch {}
  } catch (error) {
    try {
      await fs.unlink(tmpPath);
    } catch {}
    throw error;
  }
}

function encryptPayload(masterKey, obj) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", masterKey, iv);
  cipher.setAAD(AAD);
  const plaintext = Buffer.from(JSON.stringify(obj), "utf8");
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    version: ENVELOPE_VERSION,
    alg: "aes-256-gcm",
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ct: ct.toString("base64"),
  });
}

function decryptPayload(masterKey, rawText) {
  let envelope;
  try {
    envelope = JSON.parse(rawText);
  } catch {
    throw new Error("Encrypted account store is corrupted (invalid JSON).");
  }
  if (
    !envelope ||
    typeof envelope !== "object" ||
    envelope.version !== ENVELOPE_VERSION ||
    envelope.alg !== "aes-256-gcm" ||
    typeof envelope.iv !== "string" ||
    typeof envelope.tag !== "string" ||
    typeof envelope.ct !== "string"
  ) {
    throw new Error("Encrypted account store has an unsupported envelope format.");
  }
  const iv = Buffer.from(envelope.iv, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  const ct = Buffer.from(envelope.ct, "base64");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error("Encrypted account store has invalid IV or authentication tag length.");
  }
  const decipher = createDecipheriv("aes-256-gcm", masterKey, iv);
  decipher.setAAD(AAD);
  decipher.setAuthTag(tag);
  try {
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
    const parsed = JSON.parse(plain);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    throw new Error("Failed to decrypt account store (wrong XXZ_MASTER_KEY or tampered file).");
  }
}

function createMutex() {
  let tail = Promise.resolve();
  return (fn) => {
    const next = tail.then(fn, fn);
    tail = next.then(
      () => {},
      () => {},
    );
    return next;
  };
}

/**
 * Create a file-backed encrypted account store and masked check-in audit log.
 */
export function createStore({ dataDir, masterKey, logger = null }) {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
    throw new Error("createStore requires a 32-byte Buffer masterKey.");
  }
  const rootDir = String(dataDir ?? "").trim();
  if (!rootDir) throw new Error("createStore requires a non-empty dataDir.");

  const accountsPath = path.join(rootDir, ACCOUNTS_FILE);
  const auditPath = path.join(rootDir, AUDIT_FILE);
  const withAccountsLock = createMutex();
  const withAuditLock = createMutex();

  async function readAccountsMap() {
    let raw;
    try {
      raw = await fs.readFile(accountsPath, "utf8");
    } catch (error) {
      if (error?.code === "ENOENT") return {};
      throw error;
    }
    const parsed = decryptPayload(masterKey, raw);
    const map = parsed.accounts && typeof parsed.accounts === "object" ? parsed.accounts : parsed;
    return map && typeof map === "object" && !Array.isArray(map) ? map : {};
  }

  async function writeAccountsMap(map) {
    const serialized = encryptPayload(masterKey, { version: ENVELOPE_VERSION, accounts: map });
    await writeFileAtomic(accountsPath, serialized, 0o600);
  }

  async function readAuditDoc() {
    let raw;
    try {
      raw = await fs.readFile(auditPath, "utf8");
    } catch (error) {
      if (error?.code === "ENOENT") return { version: 1, days: {} };
      throw error;
    }
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && parsed.days && typeof parsed.days === "object") {
        return parsed;
      }
    } catch {
      logger?.warn?.("checkin audit file corrupted; resetting", { file: AUDIT_FILE });
    }
    return { version: 1, days: {} };
  }

  return {
    async getAccount(qq) {
      const key = normalizeQq(qq);
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        return cloneAccount(map[key] ?? null);
      });
    },

    async saveAccount(qq, record) {
      const key = normalizeQq(qq);
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        const saved = sanitizeAccountRecord(key, record, map[key] ?? null);
        map[key] = saved;
        await writeAccountsMap(map);
        return cloneAccount(saved);
      });
    },

    async deleteAccount(qq) {
      const key = normalizeQq(qq);
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        if (!Object.prototype.hasOwnProperty.call(map, key)) return false;
        delete map[key];
        await writeAccountsMap(map);
        return true;
      });
    },

    async listAccounts() {
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        return Object.values(map).map((item) => cloneAccount(item));
      });
    },

    async setAutoCheckin(qq, enabled) {
      const key = normalizeQq(qq);
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        if (!Object.prototype.hasOwnProperty.call(map, key)) return null;
        map[key] = {
          ...map[key],
          autoCheckin: Boolean(enabled),
          updatedAt: new Date().toISOString(),
        };
        await writeAccountsMap(map);
        return cloneAccount(map[key]);
      });
    },

    async clearCasCredentials(qq) {
      const key = normalizeQq(qq);
      return withAccountsLock(async () => {
        const map = await readAccountsMap();
        if (!Object.prototype.hasOwnProperty.call(map, key)) return null;
        const next = { ...map[key], updatedAt: new Date().toISOString() };
        delete next.casStudentId;
        delete next.casPassword;
        delete next[CAS_TGC_FIELD];
        map[key] = next;
        await writeAccountsMap(map);
        return cloneAccount(next);
      });
    },

    async recordCheckinAudit(dateStr, entry) {
      const date = String(dateStr ?? "").trim() || shanghaiToday();
      const src = entry && typeof entry === "object" ? entry : {};
      const status = VALID_AUDIT_STATUSES.has(src.status) ? src.status : "failed";
      // Ensure qqMasked never contains a raw unmasked numeric QQ.
      const rawMasked = String(src.qqMasked ?? "").trim();
      const qqMasked = /^\d{5,16}$/.test(rawMasked) ? maskQq(rawMasked) : rawMasked || "***";
      const safeEntry = {
        date,
        qqMasked,
        status,
        at: typeof src.at === "string" && src.at.trim() ? src.at.trim() : new Date().toISOString(),
      };
      if (typeof src.credit === "number" && Number.isFinite(src.credit)) {
        safeEntry.credit = src.credit;
      }
      if (typeof src.message === "string" && src.message.trim()) {
        safeEntry.message = redactText(src.message.trim()).slice(0, 200);
      }
      return withAuditLock(async () => {
        const doc = await readAuditDoc();
        const list = Array.isArray(doc.days[date]) ? doc.days[date] : [];
        const idx = list.findIndex((item) => item?.qqMasked === qqMasked);
        let stored = safeEntry;
        if (idx >= 0) {
          const prev = list[idx];
          if (prev?.status === "claimed" && safeEntry.status === "already") {
            stored = {
              ...safeEntry,
              status: "claimed",
              ...(typeof prev.credit === "number" && Number.isFinite(prev.credit) ? { credit: prev.credit } : {}),
            };
          }
          list[idx] = stored;
        } else {
          list.push(stored);
        }
        doc.days[date] = list;

        const keys = Object.keys(doc.days).sort().reverse();
        if (keys.length > MAX_AUDIT_DAYS) {
          for (const stale of keys.slice(MAX_AUDIT_DAYS)) {
            delete doc.days[stale];
          }
        }
        await writeFileAtomic(auditPath, JSON.stringify({ version: 1, days: doc.days }, null, 2), 0o600);
        return { ...stored };
      });
    },

    async getCheckinAudit(dateStr) {
      const date = String(dateStr ?? "").trim() || shanghaiToday();
      return withAuditLock(async () => {
        const doc = await readAuditDoc();
        const list = Array.isArray(doc.days[date]) ? doc.days[date] : [];
        return list.map((item) => ({ ...item }));
      });
    },
  };
}
