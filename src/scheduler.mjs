// SPDX-License-Identifier: AGPL-3.0-only
// Lightweight daily Asia/Shanghai scheduler using setTimeout (zero external cron deps),
// plus optional silent XMU CAS auto-relogin helpers for expired/expiring opted-in accounts.

import { maskQq, redactText } from "./redact.mjs";
import { CAS_TGC_FIELD, hasCasCredentials, loginWithCas } from "./xiaxiaozhi/cas.mjs";

const CST_OFFSET_MS = 8 * 3_600_000;
const DAY_MS = 24 * 3_600_000;
export const DEFAULT_REAUTH_LEAD_SEC = 600;

function parseExpiryMs(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return value < 1e11 ? Math.round(value * 1000) : Math.round(value);
  }
  const text = String(value).trim();
  if (!text) return null;
  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    if (Number.isFinite(n) && n > 0) return n < 1e11 ? Math.round(n * 1000) : Math.round(n);
  }
  const ts = Date.parse(text);
  return Number.isFinite(ts) ? ts : null;
}

/**
 * Return true if an account is missing tokens or its expiresAt is within leadSec of nowMs.
 */
export function isAccountExpiringSoon(account, { nowMs = Date.now(), leadSec = DEFAULT_REAUTH_LEAD_SEC } = {}) {
  if (!account || typeof account !== "object") return true;
  if (!account.accessToken || !account.macKey) return true;
  const expiryMs = parseExpiryMs(account.expiresAt);
  if (expiryMs === null) return false;
  const leadMs = Math.max(0, Number(leadSec) || 0) * 1000;
  return expiryMs <= nowMs + leadMs;
}

const REAUTH_FAILURE_MESSAGES = {
  NEED_PHONE: "登录已失效，需私聊完成首次手机绑定（请发送 /xxz sso 或 /xxz sso qr）。",
  CAPTCHA_REQUIRED: "登录已失效，统一身份认证触发验证码或二次认证，请私聊使用 /xxz sso 授权。",
  AUTH_FAILED: "登录已失效，自动重新认证未通过，请私聊重新登录。",
  ERROR: "登录已失效，自动重新认证暂不可用，请稍后重试。",
};

/**
 * Silently re-authenticate a single account using its saved encrypted CAS TGC / password.
 * Never logs credentials or emits plaintext secrets in returned messages.
 */
export async function reauthAccountWithCas({
  client,
  store = null,
  account,
  allowKickout = true,
  logger = null,
} = {}) {
  if (!client || !account || !hasCasCredentials(account)) {
    return { ok: false, status: "NO_CREDENTIALS", message: "登录已失效，请私聊重新登录。" };
  }
  const qq = String(account.qq ?? "").trim();
  const qqMasked = maskQq(qq);

  const params = {
    tenantId: account.tenantId,
    casStudentId: account.casStudentId,
    casPassword: account.casPassword,
    [CAS_TGC_FIELD]: account[CAS_TGC_FIELD],
    allowKickout,
    logger,
  };

  let res;
  try {
    res =
      typeof client.loginWithCas === "function"
        ? await client.loginWithCas(params)
        : await loginWithCas({ ...params, client });
  } catch (error) {
    logger?.warn?.("cas silent reauth threw", {
      qqMasked,
      error: redactText(error?.message || "reauth_error"),
    });
    return { ok: false, status: "ERROR", message: REAUTH_FAILURE_MESSAGES.ERROR };
  }

  if (res?.status === "OK" && res.account?.accessToken && res.account.macKey) {
    const nextRecord = {
      ...res.account,
      qq: qq || account.qq,
      autoCheckin: account.autoCheckin,
      ...(res[CAS_TGC_FIELD] ? { [CAS_TGC_FIELD]: res[CAS_TGC_FIELD] } : {}),
    };
    let saved = { ...account, ...nextRecord };
    if (store?.saveAccount && qq) {
      saved = await store.saveAccount(qq, nextRecord);
    }
    logger?.info?.("cas silent reauth succeeded", { qqMasked });
    return { ok: true, status: "OK", account: saved, message: "自动重新认证成功。" };
  }

  if (res?.status === "NEED_PHONE" && res.attempt) {
    await client.cancelEnterpriseSso?.(res.attempt).catch(() => {});
  }

  const status =
    res?.status === "NEED_PHONE" ||
    res?.status === "CAPTCHA_REQUIRED" ||
    res?.status === "AUTH_FAILED"
      ? res.status
      : "ERROR";
  const message = REAUTH_FAILURE_MESSAGES[status];
  logger?.warn?.("cas silent reauth failed", { qqMasked, status });
  return { ok: false, status, message };
}

function shanghaiDateStr(nowMs) {
  const shifted = new Date(nowMs + CST_OFFSET_MS);
  const y = shifted.getUTCFullYear();
  const m = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const d = String(shifted.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

/**
 * Scan opted-in (autoCheckin !== false) accounts and silently refresh any whose token
 * is expired or expiring within leadSec, using saved encrypted CAS credentials.
 */
export async function refreshExpiringAccounts({
  client,
  store,
  nowMs = Date.now(),
  leadSec = DEFAULT_REAUTH_LEAD_SEC,
  allowKickout = true,
  recordAudit = false,
  logger = null,
} = {}) {
  const summary = { checked: 0, refreshed: 0, failed: 0, skipped: 0, results: [], failedQqs: [] };
  if (!client || !store?.listAccounts) return summary;
  const accounts = await store.listAccounts();
  const dateStr = shanghaiDateStr(nowMs);

  for (const account of accounts) {
    if (!account || account.autoCheckin === false) continue;
    summary.checked += 1;
    if (!hasCasCredentials(account) || !isAccountExpiringSoon(account, { nowMs, leadSec })) {
      summary.skipped += 1;
      continue;
    }
    const outcome = await reauthAccountWithCas({ client, store, account, allowKickout, logger });
    const qqMasked = maskQq(account.qq);
    summary.results.push({ qqMasked, ok: outcome.ok, status: outcome.status });
    if (outcome.ok) {
      summary.refreshed += 1;
    } else {
      summary.failed += 1;
      if (account.qq !== undefined && account.qq !== null) {
        summary.failedQqs.push(String(account.qq).trim());
      }
      if (recordAudit && store?.recordCheckinAudit) {
        try {
          await store.recordCheckinAudit(dateStr, {
            qqMasked,
            status: "auth_expired",
            message: outcome.message,
          });
        } catch {}
      }
    }
  }
  return summary;
}

/**
 * Compute the next UTC epoch millisecond strictly after nowMs matching hour:minute in Asia/Shanghai.
 */
export function computeNextRunMs({ hour, minute, nowMs = Date.now() }) {
  const h = Math.min(23, Math.max(0, Number(hour) || 0));
  const m = Math.min(59, Math.max(0, Number(minute) || 0));
  const shiftedNow = nowMs + CST_OFFSET_MS;
  const shiftedDate = new Date(shiftedNow);
  const candidateShifted = Date.UTC(
    shiftedDate.getUTCFullYear(),
    shiftedDate.getUTCMonth(),
    shiftedDate.getUTCDate(),
    h,
    m,
    0,
    0,
  );
  const targetShifted = candidateShifted > shiftedNow ? candidateShifted : candidateShifted + DAY_MS;
  return targetShifted - CST_OFFSET_MS;
}

/**
 * Create a daily scheduler running once per day at Asia/Shanghai hour:minute.
 * When optional client + store are supplied without onRun (or with refreshBeforeRun: true),
 * proactively refreshes expiring opted-in CAS-backed accounts before invoking onRun.
 * Defaulting refreshBeforeRun to !onRun prevents double-reauth when onRun calls
 * runDailyCheckinBatch (which performs its own single-pass proactive/reactive refresh).
 */
export function createScheduler({
  hour = 8,
  minute = 10,
  jitterSec = 0,
  onRun,
  client = null,
  store = null,
  refreshLeadSec = DEFAULT_REAUTH_LEAD_SEC,
  allowKickout = true,
  refreshBeforeRun = undefined,
  logger = null,
  nowImpl = () => Date.now(),
} = {}) {
  const shouldRefreshBeforeRun = refreshBeforeRun === undefined ? !onRun : Boolean(refreshBeforeRun);
  let timer = null;
  let running = false;
  let active = false;
  let nextMs = null;

  function scheduleNext() {
    if (!active) return;
    const nowMs = nowImpl();
    const baseMs = computeNextRunMs({ hour, minute, nowMs });
    // Small top-level jitter is optional; per-user jitter is handled inside runDailyCheckinBatch.
    nextMs = baseMs;
    const delay = Math.max(1000, baseMs - nowMs);
    timer = setTimeout(async () => {
      timer = null;
      if (!active) return;
      if (running) {
        logger?.warn?.("scheduler tick skipped because previous run is still active");
        scheduleNext();
        return;
      }
      running = true;
      try {
        const failedReauthQqs = new Set();
        if (client && store && shouldRefreshBeforeRun) {
          const summary = await refreshExpiringAccounts({
            client,
            store,
            nowMs: nowImpl(),
            leadSec: refreshLeadSec,
            allowKickout,
            recordAudit: !onRun,
            logger,
          });
          for (const item of summary.failedQqs ?? []) failedReauthQqs.add(item);
        }
        await onRun?.({ jitterSec, allowKickout, refreshLeadSec, failedReauthQqs });
      } catch (error) {
        logger?.error?.("scheduled checkin run failed", { error: error?.message });
      } finally {
        running = false;
        scheduleNext();
      }
    }, delay);
    timer.unref?.();
  }

  return {
    start() {
      if (active) return;
      active = true;
      scheduleNext();
    },
    stop() {
      active = false;
      nextMs = null;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
    nextRunAt() {
      return nextMs ? new Date(nextMs).toISOString() : null;
    },
  };
}
