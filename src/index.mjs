// SPDX-License-Identifier: AGPL-3.0-only
import { createServer } from "node:http";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createCommandHandler } from "./commands.mjs";
import { loadConfig } from "./config.mjs";
import { createStore } from "./crypto-store.mjs";
import { createOneBotClient } from "./onebot.mjs";
import { createLogger, maskQq } from "./redact.mjs";
import { createScheduler } from "./scheduler.mjs";
import {
  formatCheckinReport,
  runCheckinForAccount,
  runDailyCheckinBatch,
  shanghaiDateKey,
} from "./xiaxiaozhi/checkin.mjs";
import { createXxzClient } from "./xiaxiaozhi/client.mjs";

function toNumericOrString(id) {
  const s = String(id ?? "").trim();
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  return s;
}

function formatPrivateDailyResult(dateStr, result, commandPrefix = "/") {
  const trigger = `${commandPrefix || "/"}xxz`;
  const status = result?.status ?? "failed";
  const credit =
    typeof result?.credit === "number" && Number.isFinite(result.credit) && result.credit > 0
      ? `（+${result.credit}）`
      : "";
  const detail = result?.message ? `：${result.message}` : "";
  switch (status) {
    case "claimed":
      return `厦小智（${dateStr}）每日自动签到成功${credit}`;
    case "already":
      return `厦小智（${dateStr}）今日已完成签到`;
    case "auth_expired":
      return `厦小智（${dateStr}）每日自动签到失败：登录已过期，请私聊发送 ${trigger} login 重新登录。`;
    case "skipped":
      return `厦小智（${dateStr}）每日自动签到已跳过${detail}`;
    default:
      return `厦小智（${dateStr}）每日自动签到失败${detail || `，稍后可发 ${trigger} sign 重试。`}`;
  }
}

export async function runScheduledCheckin({
  config,
  client,
  store,
  onebot,
  logger,
  now = new Date(),
  sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
  runBatch = runDailyCheckinBatch,
  runSingle = runCheckinForAccount,
}) {
  const notifyGroups = Array.isArray(config.checkinNotifyGroups) ? config.checkinNotifyGroups : [];
  let summary;

  if (notifyGroups.length > 0) {
    summary = await runBatch({
      client,
      store,
      now,
      jitterSec: config.checkinJitterSec,
      reauthLeadSec: config.casReauthLeadSec,
      allowKickout: config.casAllowKickout,
      logger,
      sleepImpl,
    });
    if (summary.entries.length > 0) {
      const report = formatCheckinReport(summary.date, summary.entries);
      for (const groupId of notifyGroups) {
        try {
          await onebot.callApi("send_group_msg", {
            group_id: toNumericOrString(groupId),
            message: report,
          });
        } catch (err) {
          logger?.error?.("failed to send checkin report to group", {
            error: err?.message ?? String(err),
          });
        }
      }
    }
  } else {
    // No CHECKIN_NOTIFY_GROUPS configured: iterate active accounts directly so each
    // processed user's raw QQ stays paired 1:1 with its own result for a private DM
    // without putting raw QQ IDs into checkin-audit.json.
    const date = shanghaiDateKey(now);
    const accounts = await store.listAccounts();
    const active = accounts.filter((acc) => acc && acc.autoCheckin !== false && acc.qq);
    const counts = { claimed: 0, already: 0, authExpired: 0, failed: 0, skipped: 0 };
    const entries = [];
    const maxJitterMs = Math.max(0, Number(config.checkinJitterSec) || 0) * 1000;

    for (let i = 0; i < active.length; i += 1) {
      if (i > 0 && maxJitterMs > 0) {
        const delay = Math.floor(Math.random() * maxJitterMs);
        if (delay > 0) await sleepImpl(delay);
      }
      const account = active[i];
      let result;
      try {
        result = await runSingle({
          client,
          store,
          account,
          now,
          logger,
          allowCasRelogin: true,
          reauthLeadSec: config.casReauthLeadSec,
          allowKickout: config.casAllowKickout,
        });
      } catch (err) {
        const qqMasked = maskQq(account.qq);
        logger?.warn?.("checkin batch item error", {
          qqMasked,
          error: err?.message ?? String(err),
        });
        result = { qqMasked, status: "failed", message: "签到执行异常。" };
        try {
          await store.recordCheckinAudit?.(date, result);
        } catch {}
      }
      entries.push(result);
      if (result.status === "claimed") counts.claimed += 1;
      else if (result.status === "already") counts.already += 1;
      else if (result.status === "auth_expired") counts.authExpired += 1;
      else if (result.status === "skipped") counts.skipped += 1;
      else counts.failed += 1;

      try {
        await onebot.callApi("send_private_msg", {
          user_id: toNumericOrString(account.qq),
          message: formatPrivateDailyResult(date, result, config.commandPrefix),
        });
      } catch (err) {
        logger?.error?.("failed to send private checkin result", {
          qqMasked: result.qqMasked ?? maskQq(account.qq),
          error: err?.message ?? String(err),
        });
      }
    }

    summary = { date, total: active.length, ...counts, entries };
  }

  logger?.info?.("daily checkin batch finished", {
    date: summary.date,
    total: summary.total,
    claimed: summary.claimed,
    already: summary.already,
    authExpired: summary.authExpired,
    skipped: summary.skipped,
    failed: summary.failed,
  });

  return summary;
}

function startHealthServer(port, getStatus, logger) {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      if (req.method === "GET" && req.url === "/health") {
        const body = JSON.stringify({ status: "ok", ...getStatus() });
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(body);
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
      res.end('{"error":"not_found"}');
    });

    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      logger.info("health server listening", {
        host: "127.0.0.1",
        port: typeof addr === "object" && addr ? addr.port : port,
      });
      resolve(server);
    });
  });
}

async function main() {
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);

  logger.info("starting xiaxiaozhi-autosign-bot", {
    onebotMode: config.onebotMode,
    commandPrefix: config.commandPrefix,
    xxzBaseUrl: config.xxzBaseUrl,
    xxzTenantId: config.xxzTenantId,
    xxzNetworkProfile: config.xxzNetworkProfile,
    xxzMacMode: config.xxzMacMode,
    xmuSocks5Configured: Boolean(config.xmuSocks5Proxy),
    checkinScheduleCst: `${String(config.checkinCronHour).padStart(2, "0")}:${String(config.checkinCronMinute).padStart(2, "0")}`,
    checkinJitterSec: config.checkinJitterSec,
    notifyGroupCount: config.checkinNotifyGroups.length,
    allowedGroupCount: config.allowedGroupIds.size,
  });

  const store = createStore({
    dataDir: config.dataDir,
    masterKey: config.masterKey,
    logger,
  });

  const client = createXxzClient({
    baseUrl: config.xxzBaseUrl,
    tenantId: config.xxzTenantId,
    networkProfile: config.xxzNetworkProfile,
    macMode: config.xxzMacMode,
    socks5Proxy: config.xmuSocks5Proxy,
    timeoutMs: config.requestTimeoutMs,
    logger,
  });

  const handleMessage = createCommandHandler({
    config,
    store,
    client,
    logger,
  });

  const onebot = createOneBotClient({
    mode: config.onebotMode,
    wsUrl: config.onebotWsUrl,
    listenHost: config.onebotListenHost,
    listenPort: config.onebotListenPort,
    accessToken: config.onebotAccessToken,
    onMessage: handleMessage,
    logger,
  });

  const scheduler = createScheduler({
    hour: config.checkinCronHour,
    minute: config.checkinCronMinute,
    jitterSec: config.checkinJitterSec,
    client,
    store,
    refreshLeadSec: config.casReauthLeadSec,
    allowKickout: config.casAllowKickout,
    logger,
    onRun: async () => {
      await runScheduledCheckin({
        config,
        client,
        store,
        onebot,
        logger,
      });
    },
  });

  let healthServer = null;
  if (config.healthPort > 0) {
    healthServer = await startHealthServer(
      config.healthPort,
      () => {
        const next = scheduler.nextRunAt?.();
        return {
          onebotMode: config.onebotMode,
          onebotConnected: onebot.isConnected(),
          nextCheckinAt: next instanceof Date ? next.toISOString() : next ?? null,
        };
      },
      logger,
    );
  }

  await onebot.start();
  scheduler.start();

  const next = scheduler.nextRunAt?.();
  if (next) {
    logger.info("scheduler started", {
      nextCheckinAt: next instanceof Date ? next.toISOString() : String(next),
    });
  }

  let shuttingDown = false;
  async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info("shutting down", { signal });
    try {
      handleMessage.close?.();
    } catch {}
    try {
      scheduler.stop();
    } catch {}
    const tasks = [onebot.stop()];
    if (healthServer) {
      tasks.push(new Promise((resolve) => healthServer.close(() => resolve())));
    }
    await Promise.allSettled(tasks);
    process.exit(0);
  }

  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
}

const isMain = Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMain) {
  main().catch((err) => {
    console.error(
      JSON.stringify({
        level: "error",
        msg: "fatal startup error",
        error: err?.message ?? String(err),
      }),
    );
    process.exit(1);
  });
}
