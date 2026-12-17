#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
/**
 * CLI entrypoint for the optional standalone XiaXiaoZhi local OpenAI-compatible proxy.
 */

import { loadConfig } from "./config.mjs";
import { createProxyServer } from "./server.mjs";

function writeLog(entry) {
  process.stderr.write(`${JSON.stringify(entry)}\n`);
}

function main() {
  let config;
  try {
    config = loadConfig(process.env);
  } catch (error) {
    writeLog({
      ts: new Date().toISOString(),
      level: "error",
      event: "config_error",
      message: String(error?.message || "Invalid configuration."),
    });
    process.exitCode = 1;
    return;
  }

  if (!config.hostIsLoopback) {
    writeLog({
      ts: new Date().toISOString(),
      level: "warn",
      event: "non_loopback_bind_enabled",
      host: config.host,
      authEnabled: Boolean(config.apiKeyHash),
      message:
        "WARNING: Binding to a non-loopback address exposes a strictly single-user proxy to the network. Set LOCAL_PROXY_API_KEY and restrict firewall access immediately.",
    });
  }

  if (config.mode === "hangyan" && !config.hangyan.apiKey) {
    writeLog({
      ts: new Date().toISOString(),
      level: "warn",
      event: "hangyan_key_missing",
      message: "LOCAL_PROXY_MODE=hangyan without HANGYAN_API_KEY/HANGYAN_TOKEN; chat requests will return 503.",
    });
  }

  const server = createProxyServer(config, { log: writeLog });

  server.on("error", (error) => {
    writeLog({
      ts: new Date().toISOString(),
      level: "error",
      event: "server_error",
      code: String(error?.code || "ERR_SERVER"),
      message: config.redact(String(error?.message || "Server failed to start."), 200),
    });
    process.exitCode = 1;
  });

  server.listen(config.port, config.host, () => {
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : config.port;
    writeLog({
      ts: new Date().toISOString(),
      level: "info",
      event: "listening",
      host: config.host,
      port,
      mode: config.mode,
      authEnabled: Boolean(config.apiKeyHash),
      singleUserOnly: true,
    });
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    writeLog({ ts: new Date().toISOString(), level: "info", event: "shutdown", signal });
    const forceTimer = setTimeout(() => {
      process.exit(0);
    }, 5_000);
    forceTimer.unref?.();
    server.close(() => {
      clearTimeout(forceTimer);
    });
  };

  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));
}

main();
