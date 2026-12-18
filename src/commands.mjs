// SPDX-License-Identifier: AGPL-3.0-only
import { maskQq as defaultMaskQq, redactText as defaultRedactText } from "./redact.mjs";
import { reauthAccountWithCas as defaultReauthAccountWithCas } from "./scheduler.mjs";
import { CAS_TGC_FIELD, hasCasCredentials } from "./xiaxiaozhi/cas.mjs";
import {
  formatCheckinReport as defaultFormatCheckinReport,
  runCheckinForAccount as defaultRunCheckinForAccount,
  shanghaiDateKey as defaultShanghaiDateKey,
} from "./xiaxiaozhi/checkin.mjs";

const SMS_TTL_MS = 5 * 60_000;
const SSO_DEFAULT_TTL_MS = 5 * 60_000;
const QR_DEFAULT_TTL_MS = 2 * 60_000;
const DEFAULT_QR_POLL_INTERVAL_MS = 3_000;
const QR_POLL_MAX_DURATION_MS = 5 * 60_000;
const QR_POLL_MAX_CONSECUTIVE_ERRORS = 5;
const MAX_SMS_CODE_ATTEMPTS = 3;
const DEFAULT_HANGYAN_BASE_URL = "https://ai.soho.komect.com/ai/llm/gw/v1";

const QR_WAIT_STATUSES = new Set(["WAITING", "WAIT", "PENDING", "PROCESSING"]);
const QR_SCANNED_STATUSES = new Set(["SCANNED", "CONFIRMING"]);
const QR_EXPIRED_STATUSES = new Set(["EXPIRED", "CANCELLED", "CANCELED", "REJECTED"]);
const QR_CONSUMED_STATUSES = new Set(["CONSUMED"]);

const SENSITIVE_SUBCOMMANDS = new Set([
  "login",
  "loginpwd",
  "clearpwd",
  "sso",
  "qr",
  "refresh",
  "bind",
  "cancel",
  "sms",
  "code",
  "status",
  "on",
  "off",
  "logout",
  "hangyan",
]);

function noopLogger() {
  return { info() {}, warn() {}, error() {}, debug() {} };
}

async function safeReply(reply, text) {
  if (typeof reply !== "function" || !text) return;
  try {
    await reply(text);
  } catch {}
}

function stripCqCodes(raw) {
  return String(raw ?? "")
    .replace(/\[CQ:[^\]]*\]/g, " ")
    .replace(/[\r\n\t]+/g, " ")
    .trim();
}

function unescapeCqText(value) {
  return String(value ?? "")
    .replaceAll("&#91;", "[")
    .replaceAll("&#93;", "]")
    .replaceAll("&#44;", ",")
    .replaceAll("&amp;", "&");
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseLoginPwdArgs(cleaned, trigger, commandWord = "loginpwd") {
  const re = new RegExp(`^${escapeRegExp(trigger)}\\s+${escapeRegExp(commandWord)}(?:\\s+(.*))?$`);
  const match = re.exec(cleaned);
  if (!match || !match[1]) return null;
  const rest = match[1];
  const sepIdx = rest.search(/\s/);
  if (sepIdx === -1) return { studentId: rest, password: "" };
  const studentId = rest.slice(0, sepIdx);
  const password = unescapeCqText(rest.slice(sepIdx).replace(/^\s+/, ""));
  return { studentId, password };
}

function extractCompletion(raw) {
  const trimmed = unescapeCqText(raw).trim();
  if (!trimmed) return "";
  if (trimmed.includes("://")) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
      const fromQuery = parsed.searchParams.get("completion")?.trim() ?? "";
      if (fromQuery) return fromQuery;
      if (parsed.hash && parsed.hash.length > 1) {
        const hashParams = new URLSearchParams(parsed.hash.slice(1).replace(/^\?/, ""));
        const fromHash = hashParams.get("completion")?.trim() ?? "";
        if (fromHash) return fromHash;
      }
      return null;
    } catch {
      return null;
    }
  }
  if (trimmed.startsWith("?") || trimmed.includes("completion=")) {
    const params = new URLSearchParams(trimmed.replace(/^\?/, ""));
    const val = params.get("completion")?.trim() ?? "";
    return val || null;
  }
  if (/[\s\r\n]/.test(trimmed)) return null;
  return trimmed;
}

function cleanBase64Image(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return "";
  return text.replace(/^data:image\/[a-z0-9.+-]+;base64,/i, "").replace(/\s+/g, "");
}

function formatShortTtl(expiresAt, nowMs, fallbackMs) {
  const ms = parseExpiryMs(expiresAt, nowMs + fallbackMs);
  const diffSec = Math.max(15, Math.round((ms - nowMs) / 1000));
  if (diffSec >= 120) return `约 ${Math.round(diffSec / 60)} 分钟`;
  return `约 ${diffSec} 秒`;
}

function parseExpiryMs(value, fallbackMs) {
  if (value === undefined || value === null || value === "") return fallbackMs;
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
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallbackMs;
}

function formatExpiry(expiresAt, nowMs, { liveOk = false } = {}) {
  const ms = parseExpiryMs(expiresAt, 0);
  if (!ms) return liveOk ? "当前有效（未返回精确过期时间）" : "未知";
  const diffMs = ms - nowMs;
  if (diffMs <= 0) return liveOk ? "当前有效" : "已过期";
  const hours = diffMs / 3_600_000;
  const shifted = new Date(ms + 8 * 3_600_000);
  const yyyy = shifted.getUTCFullYear();
  const mm = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(shifted.getUTCDate()).padStart(2, "0");
  const hh = String(shifted.getUTCHours()).padStart(2, "0");
  const mi = String(shifted.getUTCMinutes()).padStart(2, "0");
  const rel = hours >= 48 ? `约 ${Math.round(hours / 24)} 天` : `约 ${Math.max(1, Math.round(hours))} 小时`;
  return `${yyyy}-${mm}-${dd} ${hh}:${mi} (CST, ${rel})`;
}

function formatNumber(val) {
  if (val === undefined || val === null || val === "") return "未知";
  const n = Number(val);
  return Number.isFinite(n) ? n.toLocaleString("en-US") : String(val);
}

function groupHelp(prefix) {
  const p = `${prefix}xxz`;
  return [
    "厦小智（fxz.cmfj-ai.com）群聊命令：",
    `${p} / ${p} sign — 查看今日脱敏签到汇总`,
    `登录与个人管理请私聊发送 ${p} help。`,
  ].join("\n");
}

function privateHelp(prefix) {
  const p = `${prefix}xxz`;
  return [
    "厦小智（fxz.cmfj-ai.com）命令：",
    `${p} — 查看余额、用量与签到状态（群聊发 ${p} 查看今日汇总）`,
    `${p} login — 登录绑定（私聊发 ${p} login 查看账密 / 浏览器方式）`,
    `${p} sign — 立即手动签到一次`,
    `${p} on / ${p} off — 开启或关闭每日自动签到`,
    `${p} logout — 退出并清除本地全部加密凭据`,
    `${p} hangyan — 获取航研个人付费包直连凭证`,
  ].join("\n");
}

function buildAccountRecord(qq, incoming, existing, defaultTenantId, nowMs) {
  const record = {
    qq,
    accessToken: incoming.accessToken,
    macKey: incoming.macKey,
    tenantId: incoming.tenantId || defaultTenantId || "10",
    autoCheckin: existing?.autoCheckin ?? true,
    updatedAt: new Date(nowMs).toISOString(),
  };
  if (incoming.refreshToken) record.refreshToken = incoming.refreshToken;
  if (incoming.expiresAt !== undefined && incoming.expiresAt !== null) {
    record.expiresAt = incoming.expiresAt;
  }
  if (incoming.uid) record.uid = incoming.uid;
  return record;
}

function formatGiftState(gift, label) {
  if (!gift || typeof gift !== "object") return null;
  const amt = gift.amount != null ? `（${formatNumber(gift.amount)}）` : "";
  if (gift.receivedToday === true) return `${label}：今日已领`;
  if (gift.received === true && gift.canReceive !== true) return `${label}：已领`;
  if (gift.canReceive === true) return `${label}：可领${amt}`;
  if (gift.blockReason === "FIRST_GIFT_RECEIVED_TODAY") return `${label}：今日已领新人礼`;
  if (gift.blockReason === "DAILY_GIFT_RECEIVED_TODAY") return `${label}：明日可领（今日已领每日礼）`;
  if (gift.blockReason) return `${label}：暂不可领（${gift.blockReason}）`;
  return `${label}：暂不可领`;
}

function formatEligibilityLine(eligibility) {
  if (!eligibility || typeof eligibility !== "object") return "未知";
  const parts = [
    formatGiftState(eligibility.firstGift, "新人"),
    formatGiftState(eligibility.dailyGift, "每日"),
  ].filter(Boolean);
  if (parts.length > 0) return parts.join("；");
  if (eligibility.blockReason) return `暂不可领取（${eligibility.blockReason}）`;
  return "暂不可领取";
}

function formatCheckinSingle(result) {
  const status = result?.status ?? "failed";
  const credit = result?.credit !== undefined && result?.credit !== null ? `（+${result.credit}）` : "";
  const detail = result?.message ? `：${result.message}` : "";
  switch (status) {
    case "claimed":
      return `厦小智签到成功${credit}${detail}`;
    case "already":
      return `今日已完成签到${detail}`;
    case "auth_expired":
      return `登录会话已过期，请重新登录后再试${detail}`;
    case "skipped":
      return `本次签到已跳过${detail}`;
    default:
      return `签到失败${detail || "：请稍后重试"}`;
  }
}

export function createCommandHandler({
  config = {},
  store,
  client,
  logger = noopLogger(),
  now = () => Date.now(),
  qrPollIntervalMs = DEFAULT_QR_POLL_INTERVAL_MS,
  maskQq = defaultMaskQq,
  redactText = defaultRedactText,
  shanghaiDateKey = defaultShanghaiDateKey,
  runCheckinForAccount = defaultRunCheckinForAccount,
  formatCheckinReport = defaultFormatCheckinReport,
  reauthAccountWithCas = defaultReauthAccountWithCas,
} = {}) {
  const prefix = typeof config.commandPrefix === "string" && config.commandPrefix.length > 0
    ? config.commandPrefix
    : "/";
  const trigger = `${prefix}xxz`;
  const defaultTenantId = config.xxzTenantId || "10";
  const allowedGroupIds = config.allowedGroupIds instanceof Set ? config.allowedGroupIds : new Set();
  const pollIntervalMs =
    typeof qrPollIntervalMs === "number" && Number.isFinite(qrPollIntervalMs)
      ? Math.max(0, qrPollIntervalMs)
      : DEFAULT_QR_POLL_INTERVAL_MS;

  const pendingSms = new Map();
  const pendingSso = new Map();
  const activePollers = new Map();
  const bindingQqs = new Set();
  let pollerSeq = 0;
  let disposed = false;

  function stopQrPoller(qq) {
    const entry = activePollers.get(qq);
    if (!entry) return;
    activePollers.delete(qq);
    if (entry.timer) clearTimeout(entry.timer);
    try {
      entry.controller.abort();
    } catch {}
  }

  function disposeAllPollers() {
    disposed = true;
    for (const qq of [...activePollers.keys()]) {
      stopQrPoller(qq);
    }
  }

  function pruneExpired(nowMs) {
    for (const [k, v] of pendingSms.entries()) {
      if (v.expiresAt <= nowMs) pendingSms.delete(k);
    }
    for (const [k, v] of pendingSso.entries()) {
      if (v.expiresAt <= nowMs) {
        stopQrPoller(k);
        pendingSso.delete(k);
      } else if (v.bindSms && v.bindSms.expiresAt <= nowMs) {
        v.bindSms = null;
      }
    }
  }

  async function handleReport(nowMs, reply) {
    const dateStr = shanghaiDateKey(new Date(nowMs));
    const entries = (await store.getCheckinAudit(dateStr)) ?? [];
    await reply(formatCheckinReport(dateStr, entries));
  }

  async function handleGroup({ userId, groupId, sub, reply, nowMs }) {
    if (allowedGroupIds.size > 0 && !allowedGroupIds.has(String(groupId ?? ""))) {
      return;
    }

    if (sub === "help") {
      await reply(groupHelp(prefix));
      return;
    }

    if (sub === "" || sub === "sign" || sub === "checkin" || sub === "report") {
      logger.info("command group report", {
        sub: sub || "summary",
        user: maskQq(userId),
      });
      await handleReport(nowMs, reply);
      return;
    }

    if (SENSITIVE_SUBCOMMANDS.has(sub)) {
      logger.info("command group redirected to dm", {
        sub,
        user: maskQq(userId),
      });
      await reply(
        `为保护账号与隐私，请私聊机器人执行 ${trigger} ${sub}（若消息含密码、手机号或验证码请立即撤回）。`,
      );
      return;
    }

    await reply(
      `不支持该子命令。群聊仅支持 ${trigger} 和 ${trigger} sign（查看今日脱敏汇总）；其他操作请私聊。`,
    );
  }

  async function handleStatus(qq, nowMs, reply) {
    let account = await store.getAccount(qq);
    if (!account) {
      await reply(
        `尚未绑定厦小智（fxz.cmfj-ai.com）账号，请发送 ${trigger} login 进行登录。`,
      );
      return;
    }

    let res = await client.getActivitySummary(account);
    if (res?.authExpired && account.autoCheckin !== false && hasCasCredentials(account)) {
      const reauth = await reauthAccountWithCas({
        client,
        store,
        account,
        allowKickout: config.casAllowKickout !== false,
        logger,
      });
      if (reauth?.ok) {
        account = reauth.account ?? (await store.getAccount(qq)) ?? account;
        res = await client.getActivitySummary(account);
      } else if (reauth?.message) {
        await reply(`厦小智（fxz.cmfj-ai.com）${reauth.message}`);
        return;
      }
    }

    if (res?.authExpired) {
      await reply(
        `厦小智（fxz.cmfj-ai.com）登录会话已过期，请发送 ${trigger} login 重新登录。`,
      );
      return;
    }
    if (!res?.ok) {
      await reply(
        `查询厦小智（fxz.cmfj-ai.com）状态失败（${res?.code ?? "ERR"}）：${res?.message || "请稍后重试"}`,
      );
      return;
    }

    const sum = res.summary ?? {};
    const acc = res.tokenAccount ?? {};
    const unit = acc.quotaDisplayUnit ?? acc.quotaUnit ?? "";
    const used = acc.tokenUsedMonthly ?? acc.usedQuota;
    const limit = acc.tokenLimitMonthly ?? acc.totalQuota;
    const remaining = acc.tokenRemainingMonthly ?? acc.remainingQuota;
    const unitSuffix = unit ? ` ${unit}` : "";
    const remainingText =
      remaining !== undefined && remaining !== null
        ? `（剩余 ${formatNumber(remaining)}${unitSuffix}）`
        : "";

    const lines = [
      "厦小智（fxz.cmfj-ai.com）账号状态：",
      `- 租户：${account.tenantId || defaultTenantId}`,
      `- 自动签到：${account.autoCheckin ? "已开启" : "已关闭"}`,
      `- 活动余额：${formatNumber(sum.balance)}（累计领取 ${formatNumber(sum.totalReceived)} / 已消耗 ${formatNumber(sum.totalConsumed)}）`,
      `- 福利状态：${formatEligibilityLine(res.eligibility)}`,
      `- 本月用量：${formatNumber(used)} / ${formatNumber(limit)}${unitSuffix}${remainingText}`,
      `- 会话有效期：${formatExpiry(account.expiresAt, nowMs, { liveOk: true })}`,
    ];

    if (res.hangyanBalance !== undefined && res.hangyanBalance !== null) {
      lines.push(`- 航研个人包：已开通可私聊 ${trigger} hangyan 获取直连凭证（不经 VPS 代理）`);
    }

    await reply(lines.join("\n"));
  }

  async function requirePendingSso(qq, nowMs, reply) {
    const pending = pendingSso.get(qq);
    if (!pending || pending.expiresAt <= nowMs) {
      stopQrPoller(qq);
      pendingSso.delete(qq);
      await reply(`没有有效或未过期的 SSO 登录会话，请重新发送 ${trigger} login sso。`);
      return null;
    }
    return pending;
  }

  async function maybeRunFirstBindCheckin({ qq, existedBefore, record, nowMs }) {
    if (existedBefore) return "";
    try {
      const result = await runCheckinForAccount({
        client,
        store,
        account: record,
        now: new Date(nowMs),
        logger,
        allowCasRelogin: false,
      });
      const status = result?.status ?? "failed";
      const credit =
        result?.credit !== undefined && result?.credit !== null ? ` +${result.credit}` : "";
      if (status === "claimed") return `今日顺手签到：已领取${credit}`;
      if (status === "already") return "今日顺手签到：今日已签过";
      if (status === "skipped") {
        return `今日顺手签到：已跳过${result?.message ? `（${result.message}）` : ""}`;
      }
      return `今日顺手签到暂未成功，稍后可发 ${trigger} sign 重试。`;
    } catch (err) {
      logger.warn("first-bind checkin failed", {
        user: maskQq(qq),
        error: err?.message ?? String(err),
      });
      return `今日顺手签到暂未成功，稍后可发 ${trigger} sign 重试。`;
    }
  }

  async function saveSsoAccount(qq, account, nowMs, extraCasCreds = null) {
    stopQrPoller(qq);
    const pending = pendingSso.get(qq);
    const casCreds = extraCasCreds ?? pending?.casCreds ?? null;
    const existing = await store.getAccount(qq);
    const existedBefore = Boolean(existing);
    const record = buildAccountRecord(qq, account, existing, defaultTenantId, nowMs);
    if (casCreds) {
      if (casCreds.casStudentId) record.casStudentId = casCreds.casStudentId;
      if (casCreds.casPassword) record.casPassword = casCreds.casPassword;
      if (casCreds[CAS_TGC_FIELD]) record[CAS_TGC_FIELD] = casCreds[CAS_TGC_FIELD];
    }
    await store.saveAccount(qq, record);
    pendingSso.delete(qq);
    const checkinLine = await maybeRunFirstBindCheckin({ qq, existedBefore, record, nowMs });
    return { record, savedCas: Boolean(casCreds), existedBefore, checkinLine };
  }

  async function executeBindQr(qq, pending, qrSession, nowMs, reply, { isAuto = false } = {}) {
    if (bindingQqs.has(qq)) {
      if (!isAuto) {
        await safeReply(reply, "正在完成微信绑定，请稍候片刻…");
      }
      return "busy";
    }
    if (pendingSso.get(qq) !== pending || pending.qrSession?.scene !== qrSession.scene) {
      return "stale";
    }

    bindingQqs.add(qq);
    try {
      const bound = await client.bindPhoneQr(pending.attempt, qrSession);
      if (pendingSso.get(qq) !== pending || pending.qrSession?.scene !== qrSession.scene) {
        return "stale";
      }
      if (bound?.account) {
        const { record, savedCas, checkinLine } = await saveSsoAccount(qq, bound.account, nowMs);
        const casNote = savedCas ? "（含加密保存的 CAS 凭据，用于自动续期）" : "";
        const suffix = checkinLine ? `\n${checkinLine}` : "";
        await safeReply(
          reply,
          `厦小智（fxz.cmfj-ai.com）微信扫码绑定并登录成功！会话已加密保存${casNote}，每日自动签到已${record.autoCheckin ? "开启" : "关闭"}。${suffix}`,
        );
        return "bound";
      }
      if (bound?.ok) {
        await safeReply(
          reply,
          `微信绑定已提交（状态：${bound.status || "RESULT_READY"}），请稍候发送 ${trigger} sso done 领取会话。`,
        );
        return "submitted";
      }
      await safeReply(
        reply,
        `微信绑定尚未完成（${bound?.status || bound?.code || "ERR"}）：${bound?.message || `请确认已在微信中授权后重试 ${trigger} sso bind`}`,
      );
      return "failed";
    } catch {
      if (!isAuto) {
        await safeReply(reply, `微信绑定请求异常，请稍后重试 ${trigger} sso bind。`);
      }
      return "error";
    } finally {
      bindingQqs.delete(qq);
    }
  }

  function startQrPoller(qq, pending, qrSession, reply) {
    stopQrPoller(qq);
    if (disposed || !(pollIntervalMs > 0)) return;
    if (typeof client.getWechatQrStatus !== "function") return;
    if (!qrSession?.scene || !qrSession?.pollToken) return;

    const startedAtMs = now();
    const qrExpiresAtMs = parseExpiryMs(qrSession.expiresAt, startedAtMs + QR_POLL_MAX_DURATION_MS);
    const deadlineMs = Math.min(qrExpiresAtMs, startedAtMs + QR_POLL_MAX_DURATION_MS);
    const scene = qrSession.scene;
    const gen = ++pollerSeq;
    const controller = new AbortController();
    const entry = { gen, scene, timer: null, controller };
    activePollers.set(qq, entry);

    let scannedNotified = false;
    let consecutiveErrors = 0;

    const isStillActive = () => {
      if (disposed || controller.signal.aborted) return false;
      const cur = activePollers.get(qq);
      if (!cur || cur.gen !== gen || cur.scene !== scene) return false;
      const curPending = pendingSso.get(qq);
      return Boolean(curPending && curPending === pending && curPending.qrSession?.scene === scene);
    };

    const notifyExpiredAndStop = async () => {
      const shouldNotify = isStillActive();
      if (shouldNotify) {
        pending.qrSession = null;
        pending.hadQr = true;
      }
      if (activePollers.get(qq)?.gen === gen) {
        stopQrPoller(qq);
      }
      if (shouldNotify) {
        await safeReply(
          reply,
          `二维码已过期，如需绑定请重新发 ${trigger} sso refresh 或重新登录。`,
        );
      }
    };

    const stopSelf = () => {
      if (activePollers.get(qq)?.gen === gen) {
        stopQrPoller(qq);
      }
    };

    const scheduleNext = () => {
      if (!isStillActive()) {
        stopSelf();
        return;
      }
      const remaining = deadlineMs - now();
      if (remaining <= 0) {
        void notifyExpiredAndStop();
        return;
      }
      const delay = Math.min(pollIntervalMs, remaining);
      const timer = setTimeout(() => {
        entry.timer = null;
        void tick();
      }, delay);
      timer.unref?.();
      entry.timer = timer;
    };

    const tick = async () => {
      if (!isStillActive()) {
        stopSelf();
        return;
      }
      if (now() >= deadlineMs) {
        await notifyExpiredAndStop();
        return;
      }
      if (bindingQqs.has(qq)) {
        scheduleNext();
        return;
      }

      let qrStatus;
      try {
        qrStatus = await client.getWechatQrStatus(qrSession);
      } catch {
        consecutiveErrors += 1;
        if (consecutiveErrors >= QR_POLL_MAX_CONSECUTIVE_ERRORS) {
          stopSelf();
          return;
        }
        scheduleNext();
        return;
      }

      if (!isStillActive()) {
        stopSelf();
        return;
      }

      if (!qrStatus?.ok) {
        consecutiveErrors += 1;
        if (consecutiveErrors >= QR_POLL_MAX_CONSECUTIVE_ERRORS) {
          stopSelf();
          return;
        }
        scheduleNext();
        return;
      }

      const st = String(qrStatus.status ?? "UNKNOWN").toUpperCase();
      if (st === "UNKNOWN") {
        consecutiveErrors += 1;
        if (consecutiveErrors >= QR_POLL_MAX_CONSECUTIVE_ERRORS) {
          stopSelf();
          return;
        }
        scheduleNext();
        return;
      }

      consecutiveErrors = 0;
      qrSession.status = st;

      if (QR_WAIT_STATUSES.has(st)) {
        scheduleNext();
        return;
      }

      if (QR_SCANNED_STATUSES.has(st)) {
        if (!scannedNotified) {
          scannedNotified = true;
          await safeReply(reply, "已扫码，请在微信中点击确认绑定…");
        }
        scheduleNext();
        return;
      }

      if (QR_EXPIRED_STATUSES.has(st)) {
        await notifyExpiredAndStop();
        return;
      }

      if (QR_CONSUMED_STATUSES.has(st)) {
        const shouldNotify = isStillActive();
        if (shouldNotify) {
          pending.qrSession = null;
          pending.hadQr = true;
        }
        stopSelf();
        if (shouldNotify) {
          await safeReply(
            reply,
            `二维码已被使用，若尚未完成登录请发送 ${trigger} sso done 或重新发 ${trigger} refresh。`,
          );
        }
        return;
      }

      // Ready statuses (e.g. AUTHORIZED / DELIVERING / CONFIRMED) trigger bind
      stopSelf();
      await executeBindQr(qq, pending, qrSession, now(), reply, { isAuto: true });
    };

    scheduleNext();
  }

  async function handleSso(qq, action, arg, nowMs, reply) {
    if (action && !/^[a-z]+$/.test(action)) {
      await reply(
        `用法错误：${trigger} sso 仅支持小写子命令（无参数、done、qr、refresh、bind、sms、code、cancel）。`,
      );
      return;
    }

    if (action === "cancel") {
      stopQrPoller(qq);
      const pending = pendingSso.get(qq);
      pendingSso.delete(qq);
      if (!pending) {
        await reply("当前没有进行中的厦小智 SSO 登录。");
        return;
      }
      await client.cancelEnterpriseSso(pending.attempt).catch(() => {});
      await reply("已取消本次厦小智 SSO 登录。");
      return;
    }

    if (action === "done") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;

      let completion = "";
      if (arg) {
        const extracted = extractCompletion(arg);
        if (extracted === null) {
          await reply(
            `未能从参数中解析到 completion，请发送 ${trigger} sso done（无参数）或粘贴包含 completion 参数的完整回调链接/令牌。`,
          );
          return;
        }
        completion = extracted;
      }

      const poll = completion
        ? await client.pollEnterpriseSso(pending.attempt, { completion })
        : await client.pollEnterpriseSso(pending.attempt);
      if (poll?.account) {
        const { record, checkinLine } = await saveSsoAccount(qq, poll.account, nowMs);
        const suffix = checkinLine ? `\n${checkinLine}` : "";
        await reply(
          `厦小智（fxz.cmfj-ai.com）SSO 登录成功，会话已加密保存。每日自动签到已${record.autoCheckin ? "开启" : "关闭"}（发送 ${trigger} off / on 可切换）。${suffix}`,
        );
        return;
      }

      const status = String(poll?.status ?? "PENDING").toUpperCase();
      if (poll?.needPhone || status === "NEED_PHONE") {
        await reply(
          [
            "已完成统一身份认证，首次使用需绑定手机号：",
            `- 推荐（适用于非移动及移动号码）：发送 ${trigger} sso qr 获取微信扫码绑定二维码。`,
            `- 中国移动号码备选：发送 ${trigger} sso sms <手机号> 接收绑定短信验证码。`,
          ].join("\n"),
        );
        return;
      }

      if (status === "EXPIRED" || status === "CANCELLED" || status === "FAILED" || status === "INTERRUPTED") {
        stopQrPoller(qq);
        pendingSso.delete(qq);
        await reply(
          `本次 SSO 登录已结束（${status}）${poll?.message ? `：${poll.message}` : ""}，请重新发送 ${trigger} login。`,
        );
        return;
      }

      await reply(
        `尚未完成授权（状态：${status}）。请在浏览器完成登录后再发送 ${trigger} sso done（若页面跳转含 completion 参数，也可发送 ${trigger} sso done <回调链接或令牌>），或发送 ${trigger} sso cancel 取消。`,
      );
      return;
    }

    if (action === "qr") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;
      stopQrPoller(qq);

      const res = await client.startPhoneQr(pending.attempt);
      if (pendingSso.get(qq) !== pending) return;
      if (!res?.ok || !res.qr?.scene) {
        await reply(
          `生成微信绑定二维码失败（${res?.code ?? "ERR"}）：${res?.message || `请先完成 SSO 授权并发送 ${trigger} sso done 确认状态`}`,
        );
        return;
      }

      const b64 = cleanBase64Image(res.qr.qrCodeBase64);
      if (!b64) {
        await reply(`生成微信绑定二维码失败：未返回有效图片数据，请稍后重试 ${trigger} sso qr。`);
        return;
      }

      const qrSession = {
        scene: res.qr.scene,
        pollToken: res.qr.pollToken,
        status: res.qr.status,
        expiresAt: res.qr.expiresAt,
      };
      pending.qrSession = qrSession;
      const ttlText = formatShortTtl(res.qr.expiresAt, nowMs, QR_DEFAULT_TTL_MS);
      await reply(
        [
          `[CQ:image,file=base64://${b64}]`,
          `请使用微信扫描上方二维码并确认授权（${ttlText}内有效，仅限本私聊会话）。`,
          `扫码并在微信确认后会自动完成绑定（如未自动完成，可手动发送 ${trigger} sso bind 或 ${trigger} bind）；若过期请发送 ${trigger} sso refresh。`,
        ].join("\n"),
      );
      if (pendingSso.get(qq) === pending && pending.qrSession?.scene === qrSession.scene) {
        startQrPoller(qq, pending, qrSession, reply);
      }
      return;
    }

    if (action === "refresh") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;
      if (!pending.qrSession && !pending.hadQr) {
        await reply(`当前没有可刷新的微信二维码，请先发送 ${trigger} sso qr。`);
        return;
      }
      stopQrPoller(qq);

      const res = pending.qrSession
        ? await client.refreshPhoneQr(pending.attempt, pending.qrSession)
        : await client.startPhoneQr(pending.attempt);
      if (pendingSso.get(qq) !== pending) return;
      if (!res?.ok || !res.qr?.scene) {
        await reply(
          `刷新微信绑定二维码失败（${res?.code ?? "ERR"}）：${res?.message || `请尝试重新发送 ${trigger} sso qr`}`,
        );
        return;
      }

      const b64 = cleanBase64Image(res.qr.qrCodeBase64);
      if (!b64) {
        await reply(`刷新微信绑定二维码失败：未返回有效图片数据，请稍后重试 ${trigger} sso qr。`);
        return;
      }

      const qrSession = {
        scene: res.qr.scene,
        pollToken: res.qr.pollToken,
        status: res.qr.status,
        expiresAt: res.qr.expiresAt,
      };
      pending.qrSession = qrSession;
      const ttlText = formatShortTtl(res.qr.expiresAt, nowMs, QR_DEFAULT_TTL_MS);
      await reply(
        [
          `[CQ:image,file=base64://${b64}]`,
          `微信绑定二维码已刷新（${ttlText}内有效）。`,
          `扫码并在微信确认后会自动完成绑定（如未自动完成，可手动发送 ${trigger} sso bind 或 ${trigger} bind）。`,
        ].join("\n"),
      );
      if (pendingSso.get(qq) === pending && pending.qrSession?.scene === qrSession.scene) {
        startQrPoller(qq, pending, qrSession, reply);
      }
      return;
    }

    if (action === "bind") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;
      const qrSession = pending.qrSession;
      if (!qrSession) {
        await reply(`当前没有进行中的微信二维码会话，请先发送 ${trigger} sso qr。`);
        return;
      }
      stopQrPoller(qq);
      if (bindingQqs.has(qq)) {
        await reply("正在完成微信绑定，请稍候片刻…");
        return;
      }

      if (typeof client.getWechatQrStatus === "function") {
        const qrStatus = await client.getWechatQrStatus(qrSession);
        if (pendingSso.get(qq) !== pending || pending.qrSession?.scene !== qrSession.scene) {
          return;
        }
        if (!qrStatus?.ok) {
          await reply(
            `查询微信二维码状态失败（${qrStatus?.code ?? "ERR"}）：${qrStatus?.message || "请稍后重试或发送 " + trigger + " sso refresh"}`,
          );
          return;
        }
        const st = String(qrStatus.status ?? "UNKNOWN").toUpperCase();
        qrSession.status = st;
        if (QR_SCANNED_STATUSES.has(st)) {
          await reply(`已检测到扫码，请在微信中点击确认授权后再发送 ${trigger} sso bind。`);
          return;
        }
        if (st === "PROCESSING") {
          await reply(`正在校验微信绑定信息，请稍候片刻后再发送 ${trigger} bind。`);
          return;
        }
        if (QR_WAIT_STATUSES.has(st)) {
          await reply(`尚未检测到微信扫码（状态：${st}），请先扫码确认后再发送 ${trigger} bind。`);
          return;
        }
        if (QR_CONSUMED_STATUSES.has(st)) {
          pending.qrSession = null;
          pending.hadQr = true;
          await reply(`微信二维码已被使用，若尚未完成登录请发送 ${trigger} sso done 或重新发 ${trigger} refresh。`);
          return;
        }
        if (QR_EXPIRED_STATUSES.has(st)) {
          pending.hadQr = true;
          await reply(`微信二维码已失效（状态：${st}），请发送 ${trigger} sso refresh 重新生成。`);
          return;
        }
      }

      await executeBindQr(qq, pending, qrSession, now(), reply, { isAuto: false });
      return;
    }

    if (action === "sms") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;

      const phone = String(arg ?? "").trim();
      if (!/^1[3-9]\d{9}$/.test(phone)) {
        await reply(`请输入正确的 11 位中国大陆手机号，例如：${trigger} sso sms 138xxxxxxxx`);
        return;
      }

      const res = await client.sendBindSms(pending.attempt, phone);
      if (!res?.ok) {
        const code = String(res?.code ?? "");
        if (res?.isNonCmcc || code === "40109" || code === "104102") {
          await reply(
            `该号码不支持短信绑定（错误码 ${code || "40109"}）：当前仅支持中国移动号码。请改用 ${trigger} sso qr 进行微信扫码绑定。`,
          );
          return;
        }
        await reply(`绑定验证码发送失败（${code || "ERR"}）：${res?.message || "请稍后重试"}`);
        return;
      }

      pending.bindSms = {
        phone,
        expiresAt: Math.min(pending.expiresAt, nowMs + SMS_TTL_MS),
        attempts: 0,
      };
      await reply(
        `绑定验证码已发送（手机号仅暂存内存，不会写入磁盘）。请私聊发送 ${trigger} sso code <6位数字> 完成绑定。`,
      );
      return;
    }

    if (action === "code") {
      const pending = await requirePendingSso(qq, nowMs, reply);
      if (!pending) return;

      const code = String(arg ?? "").trim();
      if (!/^\d{6}$/.test(code)) {
        await reply(`请输入 6 位数字绑定验证码，例如：${trigger} sso code 123456`);
        return;
      }

      if (!pending.bindSms || pending.bindSms.expiresAt <= nowMs) {
        pending.bindSms = null;
        await reply(`请先发送 ${trigger} sso sms <手机号> 获取绑定验证码（或验证码已过期）。`);
        return;
      }

      pending.bindSms.attempts += 1;
      const res = await client.bindPhoneSms(pending.attempt, pending.bindSms.phone, code);
      if (res?.account) {
        const { record, savedCas, checkinLine } = await saveSsoAccount(qq, res.account, nowMs);
        const casNote = savedCas ? "，并已加密保存 CAS 凭据" : "";
        const suffix = checkinLine ? `\n${checkinLine}` : "";
        await reply(
          `厦小智（fxz.cmfj-ai.com）手机号绑定并登录成功！会话已加密保存（未保存手机号${casNote}），每日自动签到已${record.autoCheckin ? "开启" : "关闭"}。${suffix}`,
        );
        return;
      }
      if (!res?.ok) {
        const errCode = String(res?.code ?? "");
        if (pending.bindSms.attempts >= MAX_SMS_CODE_ATTEMPTS || errCode === "40109" || errCode === "104102") {
          pending.bindSms = null;
        }
        if (errCode === "40109" || errCode === "104102") {
          await reply(
            `短信绑定失败（${errCode}）：仅支持中国移动号码，请改用 ${trigger} sso qr 进行微信扫码绑定。`,
          );
          return;
        }
        await reply(`短信绑定失败（${errCode || "ERR"}）：${res?.message || "请检查验证码后重试"}`);
        return;
      }

      pending.bindSms = null;
      await reply(
        `短信绑定已提交（状态：${res.status || "RESULT_READY"}），请发送 ${trigger} sso done 领取会话。`,
      );
      return;
    }

    if (action !== "") {
      await reply(
        `用法错误：${trigger} sso 仅支持无参数、done、qr、refresh、bind、sms、code、cancel。`,
      );
      return;
    }

    stopQrPoller(qq);
    const prev = pendingSso.get(qq);
    if (prev) {
      pendingSso.delete(qq);
      await client.cancelEnterpriseSso(prev.attempt).catch(() => {});
    }

    const started = await client.startEnterpriseSso(defaultTenantId);
    if (!started?.ok || !started.attempt?.authorizeUrl) {
      await reply(
        `无法发起厦小智 SSO 登录（${started?.code ?? "ERR"}）：${started?.message || "请稍后重试"}`,
      );
      return;
    }

    const expiresAt = parseExpiryMs(started.attempt.expiresAt, nowMs + SSO_DEFAULT_TTL_MS);
    pendingSso.set(qq, {
      attempt: started.attempt,
      expiresAt,
      qrSession: null,
      bindSms: null,
      casCreds: null,
    });
    const ttlMin = Math.max(1, Math.round((expiresAt - nowMs) / 60_000));

    await reply(
      [
        "已创建厦小智（fxz.cmfj-ai.com）企业 SSO 登录会话（约 " + ttlMin + " 分钟内有效）：",
        started.attempt.authorizeUrl,
        "请在同一个浏览器窗口打开并完成统一身份认证（保留重定向 Cookie）。",
        `完成后请私聊发送 ${trigger} sso done 领取会话（若跳转链接含 completion 参数，可发送 ${trigger} sso done <回调链接或令牌>）。`,
        `若提示首次需绑定，可直接使用 ${trigger} sso qr（微信扫码，支持非移动）或 ${trigger} sso sms <手机号>（仅中国移动）；取消请发送 ${trigger} sso cancel。`,
      ].join("\n"),
    );
  }

  async function handleSms(qq, rawPhone, nowMs, reply) {
    const phone = String(rawPhone ?? "").trim();
    if (!/^1[3-9]\d{9}$/.test(phone)) {
      await reply(`请输入正确的 11 位中国大陆手机号，例如：${trigger} sms 138xxxxxxxx`);
      return;
    }

    const res = await client.sendSmsCode(phone);
    if (!res?.ok) {
      const code = String(res?.code ?? "");
      if (res?.isNonCmcc || code === "40109" || code === "104102") {
        await reply(
          `该号码无法通过短信登录（错误码 ${code || "40109"}）：当前短信登录仅支持中国移动号码。非移动用户请先在官方厦小智使用微信扫码绑定，再使用 ${trigger} login（SSO）登录。`,
        );
        return;
      }
      await reply(`短信验证码发送失败（${code || "ERR"}）：${res?.message || "请稍后重试"}`);
      return;
    }

    pendingSms.set(qq, { phone, expiresAt: nowMs + SMS_TTL_MS, attempts: 0 });
    await reply(
      `验证码已发送（5 分钟内有效）。请私聊发送 ${trigger} code <6位数字> 完成登录。手机号仅暂存内存，不会写入磁盘。`,
    );
  }

  async function handleCode(qq, rawCode, nowMs, reply) {
    const code = String(rawCode ?? "").trim();
    if (!/^\d{6}$/.test(code)) {
      await reply(`请输入 6 位数字短信验证码，例如：${trigger} code 123456`);
      return;
    }

    const pending = pendingSms.get(qq);
    if (!pending || pending.expiresAt <= nowMs) {
      pendingSms.delete(qq);
      await reply(`请先发送 ${trigger} sms <手机号> 获取验证码（或验证码已过期）。`);
      return;
    }

    pending.attempts += 1;
    const res = await client.loginBySms(pending.phone, code);
    if (!res?.ok || !res.account) {
      const errCode = String(res?.code ?? "");
      if (pending.attempts >= MAX_SMS_CODE_ATTEMPTS || errCode === "40109" || errCode === "104102") {
        pendingSms.delete(qq);
      }
      if (errCode === "40109" || errCode === "104102") {
        await reply(
          `短信登录失败（${errCode}）：仅支持中国移动号码，非移动用户请先通过官方厦小智微信扫码绑定。`,
        );
        return;
      }
      await reply(`短信登录失败（${errCode || "ERR"}）：${res?.message || "请检查验证码后重试"}`);
      return;
    }

    pendingSms.delete(qq);
    const existing = await store.getAccount(qq);
    const existedBefore = Boolean(existing);
    const record = buildAccountRecord(qq, res.account, existing, defaultTenantId, nowMs);
    await store.saveAccount(qq, record);
    const checkinLine = await maybeRunFirstBindCheckin({ qq, existedBefore, record, nowMs });
    const suffix = checkinLine ? `\n${checkinLine}` : "";
    await reply(
      `厦小智（fxz.cmfj-ai.com）登录成功！会话已加密保存（未保存手机号），每日自动签到已${record.autoCheckin ? "开启" : "关闭"}。${suffix}`,
    );
  }

  async function handleToggle(qq, enabled, reply) {
    const updated = await store.setAutoCheckin(qq, enabled);
    if (!updated) {
      await reply(`尚未绑定厦小智账号，请先使用 ${trigger} login 或 ${trigger} sms <手机号> 登录。`);
      return;
    }
    await reply(`已${enabled ? "开启" : "关闭"}每日自动签到。`);
  }

  async function handleCheckin(qq, nowMs, reply) {
    const account = await store.getAccount(qq);
    if (!account) {
      await reply(`尚未绑定厦小智账号，请先使用 ${trigger} login 或 ${trigger} sms <手机号> 登录。`);
      return;
    }
    const result = await runCheckinForAccount({
      client,
      store,
      account,
      now: new Date(nowMs),
      logger,
    });
    await reply(formatCheckinSingle(result));
  }

  async function handleHangyan(qq, reply) {
    const account = await store.getAccount(qq);
    if (!account) {
      await reply(`尚未绑定厦小智账号，请先使用 ${trigger} login 或 ${trigger} sms <手机号> 登录。`);
      return;
    }
    const res = await client.getHangyanToken(account);
    if (res?.authExpired) {
      await reply(`登录会话已过期，请重新发送 ${trigger} login 或 ${trigger} sms <手机号>。`);
      return;
    }
    if (!res?.ok || !res.token) {
      await reply(
        `未能获取航研个人包凭证（${res?.code ?? "N/A"}）：${res?.message || "可能未开通个人付费包或接口暂不可用"}。`,
      );
      return;
    }
    const baseUrl = res.baseUrl || DEFAULT_HANGYAN_BASE_URL;
    await reply(
      [
        "航研个人付费包直连配置（OpenAI 兼容）：",
        `Base URL: ${baseUrl}`,
        `API Key: ${res.token}`,
        "安全提示：此为个人付费包直连凭证，不经过 VPS 代理，请妥善保管并切勿转发到群聊。",
      ].join("\n"),
    );
  }

  async function handleLoginPwd(qq, cleaned, nowMs, reply, commandWord = "loginpwd") {
    const parsed = parseLoginPwdArgs(cleaned, trigger, commandWord);
    if (!parsed) {
      await reply(
        [
          `用法：${trigger} login <学工号> <密码>（推荐，AES-256-GCM 加密保存以支持自动续期）`,
          `或发送 ${trigger} login sso（免存密码，浏览器完成授权）`,
        ].join("\n"),
      );
      return;
    }

    const { studentId, password } = parsed;
    if (!/^[A-Za-z0-9]+$/.test(studentId) || !password) {
      await reply(`参数格式无效。用法：${trigger} login <学工号> <密码>（学工号仅含 ASCII 字母或数字，密码不能为空）。`);
      return;
    }

    const allowKickout = config.casAllowKickout !== false;
    const res = await client.loginWithCas({
      tenantId: defaultTenantId,
      casStudentId: studentId,
      casPassword: password,
      allowKickout,
    });

    const status = String(res?.status ?? "ERROR").toUpperCase();
    const casCreds = {
      casStudentId: studentId,
      casPassword: password,
      ...(res?.[CAS_TGC_FIELD] ? { [CAS_TGC_FIELD]: res[CAS_TGC_FIELD] } : {}),
    };

    if (status === "OK" && res?.account) {
      const prev = pendingSso.get(qq);
      if (prev) {
        pendingSso.delete(qq);
        await client.cancelEnterpriseSso(prev.attempt).catch(() => {});
      }
      const { record, checkinLine } = await saveSsoAccount(qq, res.account, nowMs, casCreds);
      const lines = [
        "厦小智（fxz.cmfj-ai.com）CAS 登录成功！",
        `会话与 CAS 凭据已加密保存（AES-256-GCM，0600），每日自动签到已${record.autoCheckin ? "开启" : "关闭"}。`,
        `建议立即撤回上方包含密码的私聊消息；发送 ${trigger} logout 可清除全部数据（${trigger} clearpwd 可仅清除 CAS 凭据）。`,
      ];
      if (checkinLine) lines.push(checkinLine);
      await reply(lines.join("\n"));
      return;
    }

    if (status === "NEED_PHONE" && res?.attempt) {
      const prev = pendingSso.get(qq);
      if (prev) {
        pendingSso.delete(qq);
        await client.cancelEnterpriseSso(prev.attempt).catch(() => {});
      }
      const expiresAt = Math.min(
        parseExpiryMs(res.attempt.expiresAt, nowMs + SSO_DEFAULT_TTL_MS),
        nowMs + SSO_DEFAULT_TTL_MS,
      );
      const pendingEntry = {
        attempt: res.attempt,
        expiresAt,
        qrSession: null,
        bindSms: null,
        casCreds,
      };
      pendingSso.set(qq, pendingEntry);

      let qrLine = "";
      let ttlText = "";
      try {
        const qrRes = await client.startPhoneQr(res.attempt);
        if (pendingSso.get(qq) !== pendingEntry) return;
        const b64 = qrRes?.ok && qrRes.qr?.scene ? cleanBase64Image(qrRes.qr.qrCodeBase64) : "";
        if (b64) {
          pendingEntry.qrSession = {
            scene: qrRes.qr.scene,
            pollToken: qrRes.qr.pollToken,
            status: qrRes.qr.status,
            expiresAt: qrRes.qr.expiresAt,
          };
          ttlText = formatShortTtl(qrRes.qr.expiresAt, nowMs, QR_DEFAULT_TTL_MS);
          qrLine = `[CQ:image,file=base64://${b64}]`;
        }
      } catch {}

      if (qrLine) {
        await reply(
          [
            qrLine,
            `已完成厦大统一身份认证，首次使用需绑定手机号（二维码${ttlText}内有效）。`,
            `请使用微信扫描上方二维码并确认授权，确认后会自动完成绑定（如未自动完成可手动发送 ${trigger} bind）。`,
            "绑定完成前 CAS 凭据仅暂存内存，不会写入磁盘；建议撤回上方包含密码的消息。",
          ].join("\n"),
        );
        if (pendingSso.get(qq) === pendingEntry && pendingEntry.qrSession) {
          startQrPoller(qq, pendingEntry, pendingEntry.qrSession, reply);
        }
      } else {
        await reply(
          [
            "已完成厦大统一身份认证，首次使用需绑定手机号（自动拉取二维码失败）。",
            `请稍后发送 ${trigger} qr 重试微信扫码（如未自动完成可手动发 ${trigger} bind）；中国移动号码也可作为备选发送 ${trigger} sso sms <手机号>。`,
            "绑定完成前 CAS 凭据仅暂存内存，不会写入磁盘；建议撤回上方包含密码的消息。",
          ].join("\n"),
        );
      }
      return;
    }

    if (status === "CAPTCHA_REQUIRED") {
      await reply(
        `统一身份认证触发了验证码或二次验证（未保存密码）。请改用 ${trigger} login sso 在浏览器中完成登录。`,
      );
      return;
    }

    const safeMsg = redactText(
      res?.message || (status === "AUTH_FAILED" ? "学工号或密码错误" : "统一身份认证失败，请稍后重试"),
      [studentId, password],
    );
    await reply(`厦大 CAS 登录失败（未保存密码）：${safeMsg}`);
  }

  async function handleLogin(qq, cleaned, parts, nowMs, reply) {
    const loginUsage = () =>
      reply(
        [
          `请发送 ${trigger} login <学工号> <密码>（推荐，支持自动续期与首次自动发微信二维码）`,
          `或发送 ${trigger} login sso（免存密码，浏览器完成授权）`,
        ].join("\n"),
      );

    if (parts.length === 2) {
      await loginUsage();
      return;
    }

    const firstArg = parts[2] ?? "";
    if (firstArg === "sso") {
      await handleSso(qq, parts[3] ?? "", parts[4] ?? "", nowMs, reply);
      return;
    }

    if (parts.length >= 4) {
      await handleLoginPwd(qq, cleaned, nowMs, reply, "login");
      return;
    }

    // Exactly 1 token after /xxz login
    const pending = pendingSso.get(qq);
    const hasActiveSso = Boolean(pending && pending.expiresAt > nowMs);
    if (firstArg === "done" || firstArg === "cancel") {
      await handleSso(qq, firstArg, "", nowMs, reply);
      return;
    }
    if (firstArg === "qr" || firstArg === "refresh" || firstArg === "bind") {
      await handleSso(qq, firstArg, "", nowMs, reply);
      return;
    }
    if (hasActiveSso) {
      await handleSso(qq, "done", firstArg, nowMs, reply);
      return;
    }
    const unescaped = unescapeCqText(firstArg);
    if (unescaped.includes("://") || unescaped.includes("completion=")) {
      await reply(`没有有效或未过期的 SSO 登录会话，请重新发送 ${trigger} login sso。`);
      return;
    }
    await loginUsage();
  }

  async function handleClearPwd(qq, reply) {
    const pending = pendingSso.get(qq);
    if (pending) pending.casCreds = null;
    if (typeof store.clearCasCredentials !== "function") {
      await reply("当前存储后端不支持单独清除 CAS 凭据，请使用 logout 清除全部会话。");
      return;
    }
    const updated = await store.clearCasCredentials(qq);
    await reply(
      updated
        ? "已清除本地加密保存的 CAS 学工号、密码与会话票据（当前厦小智会话已保留）。"
        : "本地未找到已保存的账号记录。",
    );
  }

  async function handleLogout(qq, reply) {
    stopQrPoller(qq);
    pendingSms.delete(qq);
    const pending = pendingSso.get(qq);
    if (pending) {
      pendingSso.delete(qq);
      await client.cancelEnterpriseSso(pending.attempt).catch(() => {});
    }
    const deleted = await store.deleteAccount(qq);
    await reply(
      deleted
        ? "已删除本地加密保存的厦小智会话与全部 CAS 凭据，并清理临时登录状态。"
        : "本地未找到已保存的厦小智会话（已清理临时登录状态）。",
    );
  }

  async function handleMessage({ messageType, userId, groupId, rawMessage, reply }) {
    const cleaned = stripCqCodes(rawMessage);
    if (!cleaned) return;

    const parts = cleaned.split(/\s+/);
    if (parts[0] !== trigger) return;

    const qq = String(userId ?? "").trim();
    if (!qq) return;

    const sub = parts[1] ?? "";
    const nowMs = now();
    pruneExpired(nowMs);

    if (messageType === "group") {
      await handleGroup({ userId: qq, groupId, sub, reply, nowMs });
      return;
    }

    if (messageType !== "private") return;

    if (sub && !/^[a-z]+$/.test(sub)) {
      await reply(`不支持该子命令，请发送 ${trigger} help 查看可用小写命令。`);
      return;
    }

    logger.info("command private", {
      sub: sub || "status",
      user: maskQq(qq),
    });

    switch (sub) {
      case "":
      case "status":
        await handleStatus(qq, nowMs, reply);
        return;
      case "loginpwd":
        await handleLoginPwd(qq, cleaned, nowMs, reply);
        return;
      case "clearpwd":
        await handleClearPwd(qq, reply);
        return;
      case "login":
        await handleLogin(qq, cleaned, parts, nowMs, reply);
        return;
      case "sso":
        await handleSso(qq, parts[2] ?? "", parts[3] ?? "", nowMs, reply);
        return;
      case "qr":
      case "refresh":
      case "bind":
      case "cancel":
        await handleSso(qq, sub, parts[2] ?? "", nowMs, reply);
        return;
      case "sms":
        await handleSms(qq, parts[2] ?? "", nowMs, reply);
        return;
      case "code":
        await handleCode(qq, parts[2] ?? "", nowMs, reply);
        return;
      case "on":
        await handleToggle(qq, true, reply);
        return;
      case "off":
        await handleToggle(qq, false, reply);
        return;
      case "sign":
      case "checkin":
        await handleCheckin(qq, nowMs, reply);
        return;
      case "report":
        await handleReport(nowMs, reply);
        return;
      case "hangyan":
        await handleHangyan(qq, reply);
        return;
      case "logout":
        await handleLogout(qq, reply);
        return;
      case "help":
        await reply(privateHelp(prefix));
        return;
      default:
        await reply(`不支持该子命令，请发送 ${trigger} help 查看可用命令。`);
    }
  }

  handleMessage.close = disposeAllPollers;
  handleMessage.dispose = disposeAllPollers;
  return handleMessage;
}
