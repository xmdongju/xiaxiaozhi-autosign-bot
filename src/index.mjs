// SPDX-License-Identifier: AGPL-3.0-only
import { createServer } from "node:http";
import { createCommandHandler } from "./commands.mjs";
import { loadConfig } from "./config.mjs";
import { createStore } from "./crypto-store.mjs";
import { createOneBotClient } from "./onebot.mjs";
import { createLogger } from "./redact.mjs";
import { createScheduler } from "./scheduler.mjs";
import { formatCheckinReport, runDailyCheckinBatch } from "./xiaxiaozhi/checkin.mjs";
import { createXxzClient } from "./xiaxiaozhi/client.mjs";

function toNumericOrString(id) {
  const s = String(id ?? "").trim();
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  return s;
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
      const summary = await runDailyCheckinBatch({
        client,
        store,
        jitterSec: config.checkinJitterSec,
        reauthLeadSec: config.casReauthLeadSec,
        allowKickout: config.casAllowKickout,
        logger,
      });
      logger.info("daily checkin batch finished", {
        date: summary.date,
        total: summary.total,
        claimed: summary.claimed,
        already: summary.already,
        authExpired: summary.authExpired,
        skipped: summary.skipped,
        failed: summary.failed,
      });
      if (summary.entries.length > 0 && config.checkinNotifyGroups.length > 0) {
        const report = formatCheckinReport(summary.date, summary.entries);
        for (const groupId of config.checkinNotifyGroups) {
          try {
            await onebot.callApi("send_group_msg", {
              group_id: toNumericOrString(groupId),
              message: report,
            });
          } catch (err) {
            logger.error("failed to send checkin report to group", {
              error: err?.message ?? String(err),
            });
          }
        }
      }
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
