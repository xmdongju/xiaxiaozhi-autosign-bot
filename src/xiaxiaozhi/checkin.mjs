// SPDX-License-Identifier: AGPL-3.0-only
// Daily welfare check-in eligibility, per-account locking, batch runner, and masked reporting.
// Eligibility evaluation referenced from Nana7mi0721/xiaxiaozhi (MIT).

import { maskQq, redactText } from "../redact.mjs";
import { DEFAULT_REAUTH_LEAD_SEC, isAccountExpiringSoon, reauthAccountWithCas } from "../scheduler.mjs";
import { hasCasCredentials } from "./cas.mjs";
import { GRANT_OUTCOMES } from "./constants.mjs";

const CST_OFFSET_MS = 8 * 3_600_000;
const storeLocks = new WeakMap();

function getLockMap(store) {
  const key = store && typeof store === "object" ? store : storeLocks;
  let map = storeLocks.get(key);
  if (!map) {
    map = new Map();
    storeLocks.set(key, map);
  }
  return map;
}

function isObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

/**
 * Return the date in Asia/Shanghai as 'YYYY-MM-DD'.
 */
export function shanghaiDateKey(now = new Date()) {
  const ms = now instanceof Date ? now.getTime() : Number(now);
  const shifted = new Date((Number.isFinite(ms) ? ms : Date.now()) + CST_OFFSET_MS);
  const y = shifted.getUTCFullYear();
  const m = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const d = String(shifted.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function parseBeijingTime(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value)) {
    return value < 1e11 ? value * 1000 : value;
  }
  const text = String(value).trim();
  if (!text) return null;
  let candidate = text;
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?$/.test(text)) {
    candidate = `${text.replace(" ", "T")}+08:00`;
  } else if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    candidate = `${text}T00:00:00+08:00`;
  }
  const parsed = Date.parse(candidate);
  return Number.isFinite(parsed) ? parsed : null;
}

function mapBlockReason(value) {
  const key = String(value ?? "").trim().toUpperCase();
  if (!key) return null;
  if (
    GRANT_OUTCOMES.already.has(key) ||
    key.endsWith("_RECEIVED_TODAY") ||
    key.includes("ALREADY_RECEIVED")
  ) {
    return { status: "already", message: "今日福利已领取。" };
  }
  if (key.includes(GRANT_OUTCOMES.quota)) {
    return { status: "skipped", message: "今日福利名额已用完。" };
  }
  if (key.includes(GRANT_OUTCOMES.totalLimit)) {
    return { status: "skipped", message: "累计领取已达上限。" };
  }
  if (key.includes(GRANT_OUTCOMES.firstPriority)) {
    return { status: "skipped", message: "请先领取新人福利。" };
  }
  if (key.includes(GRANT_OUTCOMES.notVisible) || key.includes(GRANT_OUTCOMES.disabled)) {
    return { status: "skipped", message: "活动暂不可参与或已关闭。" };
  }
  if (/NOT_ELIGIBLE|NOT_COLLEGE_USER|NOT_PACKAGE_USER|NO_ELIGIBILITY|NOT_ACTIVE/.test(key)) {
    return { status: "skipped", message: "当前账号暂不可参与该活动。" };
  }
  return null;
}

export function evaluateCheckin({ config = null, eligibility = null, nowMs = Date.now() } = {}) {
  if (isObject(config)) {
    if (config.enabled === false || config.activityActive === false) {
      return { action: null, status: "skipped", message: "每日福利活动未开启。" };
    }
    const startAt = parseBeijingTime(config.startAt);
    if (startAt !== null && startAt > nowMs) {
      return { action: null, status: "skipped", message: "每日福利活动尚未开始。" };
    }
    const endAt = parseBeijingTime(config.endAt);
    if (endAt !== null && endAt < nowMs) {
      return { action: null, status: "skipped", message: "每日福利活动已结束。" };
    }
  }
  if (!isObject(eligibility)) {
    return { action: null, status: "failed", message: "未能读取活动资格信息。" };
  }
  if (eligibility.activityActive === false) {
    return { action: null, status: "skipped", message: "每日福利活动当前未进行。" };
  }
  if (eligibility.showActivity === false || eligibility.eligibilityUnknown === true) {
    return { action: null, status: "skipped", message: "当前账号暂不可参与活动。" };
  }
  const first = isObject(eligibility.firstGift) ? eligibility.firstGift : null;
  const daily = isObject(eligibility.dailyGift) ? eligibility.dailyGift : null;
  if (first?.canReceive === true && config?.firstGiftEnabled !== false) {
    return { action: "FIRST_LOGIN", status: "claim", fallbackAmount: first.amount };
  }
  if (daily?.canReceive === true && config?.dailyGiftEnabled !== false) {
    return { action: "DAILY", status: "claim", fallbackAmount: daily.amount };
  }
  for (const reason of [
    first?.receivedToday === true ? "ALREADY_RECEIVED_TODAY" : "",
    daily?.receivedToday === true ? "ALREADY_RECEIVED_TODAY" : "",
    daily?.blockReason,
    first?.blockReason,
    eligibility.blockReason,
  ]) {
    const mapped = mapBlockReason(reason);
    if (mapped) return { action: null, ...mapped };
  }
  if (first?.received === true && daily?.received === true) {
    return { action: null, status: "already", message: "今日福利已领取。" };
  }
  if (first?.quotaExhausted === true || daily?.quotaExhausted === true) {
    return { action: null, status: "skipped", message: "今日福利名额已用完。" };
  }
  return { action: null, status: "skipped", message: "当前暂不可领取今日福利。" };
}

/**
 * Run check-in for a single account with a per-account in-memory mutex lock.
 * When allowCasRelogin is true and the account has saved encrypted CAS credentials,
 * silently re-authenticates once if the token is expiring soon or rejected as expired.
 */
export async function runCheckinForAccount({
  client,
  store,
  account,
  now = new Date(),
  logger = null,
  allowCasRelogin = false,
  allowKickout = true,
  reauthLeadSec = DEFAULT_REAUTH_LEAD_SEC,
}) {
  const qq = String(account?.qq ?? "").trim();
  const qqMasked = maskQq(qq);
  const dateStr = shanghaiDateKey(now);
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  const locks = getLockMap(store);
  const lockKey = `${qq || account?.uid || "unknown"}|${dateStr}`;

  const existing = locks.get(lockKey);
  if (existing) return existing;

  const task = (async () => {
    const finish = async (result) => {
      const entry = {
        qqMasked,
        status: result.status,
        ...(typeof result.credit === "number" && Number.isFinite(result.credit) ? { credit: result.credit } : {}),
        ...(result.message ? { message: redactText(result.message).slice(0, 200) } : {}),
      };
      try {
        await store?.recordCheckinAudit?.(dateStr, entry);
      } catch (err) {
        logger?.warn?.("failed to record checkin audit", { qqMasked, error: err?.message });
      }
      return entry;
    };

    let current = account;
    let reloginAttempted = false;
    let lastReloginFailureMessage = "";

    const tryReloginOnce = async () => {
      if (!allowCasRelogin || reloginAttempted || !hasCasCredentials(current)) {
        return false;
      }
      reloginAttempted = true;
      const reauth = await reauthAccountWithCas({ client, store, account: current, allowKickout, logger });
      if (reauth.ok && reauth.account) {
        current = reauth.account;
        return true;
      }
      lastReloginFailureMessage = reauth.message || "登录已失效，请私聊重新登录。";
      return false;
    };

    if (!current?.accessToken || !current?.macKey || isAccountExpiringSoon(current, { nowMs, leadSec: reauthLeadSec })) {
      await tryReloginOnce();
    }

    if (!current?.accessToken || !current?.macKey) {
      return finish({
        status: "auth_expired",
        message: lastReloginFailureMessage || "登录凭据缺失或已失效。",
      });
    }

    let summary = await client.getActivitySummary(current);
    if (summary.authExpired && (await tryReloginOnce())) {
      summary = await client.getActivitySummary(current);
    }
    if (summary.authExpired) {
      return finish({
        status: "auth_expired",
        message: lastReloginFailureMessage || "登录已失效，请私聊重新登录。",
      });
    }
    if (!summary.ok && !summary.eligibility) {
      return finish({ status: "failed", message: "读取活动资格失败，请稍后重试。" });
    }

    const decision = evaluateCheckin({
      config: summary.config,
      eligibility: summary.eligibility,
      nowMs,
    });
    if (decision.status !== "claim" || !decision.action) {
      return finish({ status: decision.status, message: decision.message });
    }

    const compactDate = dateStr.replace(/-/g, "");
    const ownerId = String(current.uid || "user").trim() || "user";
    const idempotencyKey = `${ownerId}-${decision.action}-${compactDate}`;
    let claim = await client.receiveGift(current, decision.action, idempotencyKey);
    if (claim.authExpired && (await tryReloginOnce())) {
      claim = await client.receiveGift(current, decision.action, idempotencyKey);
    }
    if (claim.authExpired) {
      return finish({
        status: "auth_expired",
        message: lastReloginFailureMessage || "登录已失效，请私聊重新登录。",
      });
    }
    const rawAmount = claim.credit ?? decision.fallbackAmount;
    const credit =
      claim.outcome === "claimed" && Number.isFinite(Number(rawAmount)) && Number(rawAmount) > 0
        ? Number(rawAmount)
        : undefined;
    return finish({
      status: claim.outcome,
      ...(credit !== undefined ? { credit } : {}),
      message: claim.message,
    });
  })().finally(() => {
    if (locks.get(lockKey) === task) locks.delete(lockKey);
  });

  locks.set(lockKey, task);
  return task;
}

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Run daily check-in for all accounts with autoCheckin enabled.
 */
export async function runDailyCheckinBatch({
  client,
  store,
  now = new Date(),
  jitterSec = 0,
  logger = null,
  sleepImpl = defaultSleep,
  allowCasRelogin = true,
  allowKickout = true,
  reauthLeadSec = DEFAULT_REAUTH_LEAD_SEC,
  skipReloginQqs = null,
}) {
  const date = shanghaiDateKey(now);
  const accounts = await store.listAccounts();
  const active = accounts.filter((acc) => acc && acc.autoCheckin !== false);
  const entries = [];
  const counts = {
    claimed: 0,
    already: 0,
    authExpired: 0,
    failed: 0,
    skipped: 0,
  };

  const maxJitterMs = Math.max(0, Number(jitterSec) || 0) * 1000;
  for (let i = 0; i < active.length; i += 1) {
    if (i > 0 && maxJitterMs > 0) {
      const delay = Math.floor(Math.random() * maxJitterMs);
      if (delay > 0) await sleepImpl(delay);
    }
    const account = active[i];
    let result;
    try {
      const skipRelogin = skipReloginQqs instanceof Set && skipReloginQqs.has(String(account?.qq ?? "").trim());
      result = await runCheckinForAccount({
        client,
        store,
        account,
        now,
        logger,
        allowCasRelogin: allowCasRelogin && !skipRelogin,
        allowKickout,
        reauthLeadSec,
      });
    } catch (error) {
      const qqMasked = maskQq(account?.qq);
      logger?.warn?.("checkin batch item error", { qqMasked, error: error?.message });
      result = { qqMasked, status: "failed", message: "签到执行异常。" };
      try {
        await store?.recordCheckinAudit?.(date, result);
      } catch {}
    }
    entries.push(result);
    if (result.status === "claimed") counts.claimed += 1;
    else if (result.status === "already") counts.already += 1;
    else if (result.status === "auth_expired") counts.authExpired += 1;
    else if (result.status === "skipped") counts.skipped += 1;
    else counts.failed += 1;
  }

  return {
    date,
    total: active.length,
    ...counts,
    entries,
  };
}

function formatCredit(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return "";
  if (n >= 10_000) return `${Math.round((n / 10_000) * 100) / 100}万`;
  return String(Math.round(n * 100) / 100);
}

const STATUS_LABELS = {
  claimed: "已领取",
  already: "今日已领",
  auth_expired: "登录失效",
  skipped: "已跳过",
  failed: "失败",
};

/**
 * Format a concise, group-safe Chinese QQ report using masked QQ IDs only.
 */
export function formatCheckinReport(dateStr, entries) {
  const date = String(dateStr ?? "").trim() || shanghaiDateKey();
  const list = Array.isArray(entries) ? entries : [];
  if (list.length === 0) {
    return `【厦小智每日签到｜${date}】\n暂无签到记录。`;
  }
  const counts = { claimed: 0, already: 0, auth_expired: 0, skipped: 0, failed: 0 };
  for (const item of list) {
    if (Object.prototype.hasOwnProperty.call(counts, item?.status)) counts[item.status] += 1;
    else counts.failed += 1;
  }
  const lines = [
    `【厦小智每日签到｜${date}】`,
    `总计 ${list.length}｜新领 ${counts.claimed}｜已领 ${counts.already}｜失效 ${counts.auth_expired}｜跳过 ${counts.skipped}｜失败 ${counts.failed}`,
  ];
  for (const item of list) {
    const rawMasked = String(item?.qqMasked ?? "").trim();
    const masked = /^\d{5,16}$/.test(rawMasked) ? maskQq(rawMasked) : rawMasked || "***";
    const label = STATUS_LABELS[item?.status] ?? "失败";
    const creditText = item?.status === "claimed" ? formatCredit(item?.credit) : "";
    lines.push(`- ${masked}：${label}${creditText ? ` +${creditText}` : ""}`);
  }
  return lines.join("\n");
}
