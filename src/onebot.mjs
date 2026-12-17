// SPDX-License-Identifier: AGPL-3.0-only
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { WebSocket, WebSocketServer } from "ws";

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_HEARTBEAT_MS = 30_000;
const DEFAULT_RECONNECT_BASE_MS = 1_000;
const DEFAULT_RECONNECT_MAX_MS = 30_000;
const MAX_PAYLOAD_BYTES = 1024 * 1024;

function noopLogger() {
  return { info() {}, warn() {}, error() {}, debug() {} };
}

function toIdParam(id) {
  const s = String(id ?? "").trim();
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  return s;
}

function extractTextFromSegments(segments) {
  if (!Array.isArray(segments)) return "";
  const parts = [];
  for (const seg of segments) {
    if (seg && seg.type === "text" && typeof seg.data?.text === "string") {
      parts.push(seg.data.text);
    }
  }
  return parts.join("");
}

function sha256(value) {
  return createHash("sha256").update(String(value), "utf8").digest();
}

function verifyBearerHeader(authHeader, expectedToken) {
  if (!expectedToken) return true;
  if (typeof authHeader !== "string") return false;
  if (!authHeader.startsWith("Bearer ")) return false;
  const provided = authHeader.slice(7);
  if (!provided) return false;
  return timingSafeEqual(sha256(provided), sha256(expectedToken));
}

export function createOneBotClient({
  mode = "forward",
  wsUrl = "",
  listenHost = "127.0.0.1",
  listenPort = 8081,
  accessToken = "",
  onMessage = null,
  onConnect = null,
  onDisconnect = null,
  logger = noopLogger(),
  heartbeatIntervalMs = DEFAULT_HEARTBEAT_MS,
  reconnectBaseMs = DEFAULT_RECONNECT_BASE_MS,
  reconnectMaxMs = DEFAULT_RECONNECT_MAX_MS,
} = {}) {
  if (mode !== "forward" && mode !== "reverse") {
    throw new Error(`Unsupported OneBot mode: ${mode}`);
  }
  if (mode === "forward" && !wsUrl) {
    throw new Error("wsUrl is required when OneBot mode is 'forward'");
  }

  let activeSocket = null;
  let httpServer = null;
  let wss = null;
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let reconnectAttempt = 0;
  let started = false;
  let stopped = false;
  const pendingCalls = new Map();

  function clearHeartbeat() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
  }

  function clearReconnect() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function rejectAllPending(reason) {
    for (const [echo, entry] of pendingCalls.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      pendingCalls.delete(echo);
    }
  }

  function startHeartbeat(ws) {
    clearHeartbeat();
    if (!(heartbeatIntervalMs > 0)) return;
    let alive = true;
    ws.on("pong", () => {
      alive = true;
    });
    heartbeatTimer = setInterval(() => {
      if (ws !== activeSocket || ws.readyState !== WebSocket.OPEN) {
        clearHeartbeat();
        return;
      }
      if (!alive) {
        logger.warn("onebot heartbeat timeout; terminating socket", { mode });
        ws.terminate();
        return;
      }
      alive = false;
      try {
        ws.ping();
      } catch {
        ws.terminate();
      }
    }, heartbeatIntervalMs);
    heartbeatTimer.unref?.();
  }

  function callApi(action, params = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
    const ws = activeSocket;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error("OneBot WebSocket is not connected"));
    }
    const echo = randomUUID();
    const payload = JSON.stringify({ action, params, echo });

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingCalls.delete(echo);
        reject(new Error(`OneBot API '${action}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();

      pendingCalls.set(echo, { resolve, reject, timer });

      ws.send(payload, (err) => {
        if (err) {
          clearTimeout(timer);
          pendingCalls.delete(echo);
          reject(new Error(`OneBot API '${action}' send failed: ${err.message}`));
        }
      });
    });
  }

  function sendPrivateMsg(userId, message, timeoutMs) {
    return callApi(
      "send_private_msg",
      { user_id: toIdParam(userId), message: String(message) },
      timeoutMs,
    );
  }

  function sendGroupMsg(groupId, message, timeoutMs) {
    return callApi(
      "send_group_msg",
      { group_id: toIdParam(groupId), message: String(message) },
      timeoutMs,
    );
  }

  function handleFrame(raw) {
    let data;
    try {
      const text = Buffer.isBuffer(raw) ? raw.toString("utf8") : String(raw);
      data = JSON.parse(text);
    } catch {
      logger.warn("onebot received non-JSON frame; ignored", { mode });
      return;
    }
    if (!data || typeof data !== "object") return;

    if (data.echo !== undefined && data.echo !== null) {
      const key = String(data.echo);
      const pending = pendingCalls.get(key);
      if (pending) {
        clearTimeout(pending.timer);
        pendingCalls.delete(key);
        const ok =
          data.status === "ok" ||
          data.status === "async" ||
          (data.status === undefined && data.retcode === 0);
        if (ok) {
          pending.resolve(data.data ?? data);
        } else {
          pending.reject(
            new Error(
              `OneBot API failed (status=${String(data.status ?? "unknown")}, retcode=${String(data.retcode ?? "unknown")})`,
            ),
          );
        }
        return;
      }
    }

    if (data.post_type === "meta_event") {
      logger.debug("onebot meta_event", {
        mode,
        metaEventType: String(data.meta_event_type ?? ""),
      });
      return;
    }

    if (data.post_type !== "message" || typeof onMessage !== "function") return;

    const messageType = data.message_type === "private" || data.message_type === "group"
      ? data.message_type
      : null;
    if (!messageType) return;

    const userId =
      data.user_id !== undefined && data.user_id !== null ? String(data.user_id).trim() : "";
    const groupId =
      messageType === "group" && data.group_id !== undefined && data.group_id !== null
        ? String(data.group_id).trim()
        : null;
    const rawMessage =
      typeof data.raw_message === "string"
        ? data.raw_message
        : typeof data.message === "string"
          ? data.message
          : extractTextFromSegments(data.message);

    if (!userId || (messageType === "group" && !groupId)) return;

    const reply = async (text) => {
      if (text === undefined || text === null || String(text).length === 0) return;
      try {
        if (messageType === "private") {
          await sendPrivateMsg(userId, text);
        } else {
          await sendGroupMsg(groupId, text);
        }
      } catch (err) {
        logger.error("onebot reply failed", {
          mode,
          messageType,
          error: err?.message ?? String(err),
        });
      }
    };

    Promise.resolve(
      onMessage({ messageType, userId, groupId, rawMessage, reply }),
    ).catch((err) => {
      logger.error("onebot message handler error", {
        mode,
        messageType,
        error: err?.message ?? String(err),
      });
    });
  }

  function attachSocket(ws) {
    if (activeSocket && activeSocket !== ws) {
      const prev = activeSocket;
      activeSocket = ws;
      try {
        prev.close(1000, "replaced by newer connection");
      } catch {
        prev.terminate();
      }
    } else {
      activeSocket = ws;
    }

    startHeartbeat(ws);

    ws.on("message", handleFrame);

    ws.on("error", (err) => {
      logger.warn("onebot socket error", {
        mode,
        error: err?.message ?? String(err),
      });
    });

    ws.on("close", (code) => {
      if (activeSocket === ws) {
        activeSocket = null;
        clearHeartbeat();
        rejectAllPending(`OneBot WebSocket closed (code=${code})`);
        logger.info("onebot disconnected", { mode, code });
        if (typeof onDisconnect === "function") {
          try {
            onDisconnect(code);
          } catch {}
        }
      }
      if (mode === "forward" && !stopped) {
        scheduleReconnect();
      }
    });

    if (typeof onConnect === "function") {
      try {
        onConnect();
      } catch {}
    }
  }

  function scheduleReconnect() {
    if (stopped || reconnectTimer) return;
    const exp = Math.min(reconnectBaseMs * 2 ** reconnectAttempt, reconnectMaxMs);
    reconnectAttempt += 1;
    const jitter = 0.8 + Math.random() * 0.4;
    const delayMs = Math.max(50, Math.round(exp * jitter));
    logger.info("onebot scheduling reconnect", { mode, delayMs, attempt: reconnectAttempt });
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!stopped) connectForward();
    }, delayMs);
  }

  function connectForward() {
    if (stopped) return;
    const headers = {};
    if (accessToken) {
      headers.Authorization = `Bearer ${accessToken}`;
    }

    let safeTarget = wsUrl;
    try {
      const parsed = new URL(wsUrl);
      safeTarget = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    } catch {}

    logger.info("onebot connecting", { mode: "forward", target: safeTarget });
    const ws = new WebSocket(wsUrl, {
      headers,
      maxPayload: MAX_PAYLOAD_BYTES,
      handshakeTimeout: DEFAULT_TIMEOUT_MS,
    });

    ws.on("open", () => {
      if (stopped) {
        ws.close(1000, "shutdown");
        return;
      }
      reconnectAttempt = 0;
      logger.info("onebot connected", { mode: "forward", target: safeTarget });
      attachSocket(ws);
    });

    ws.on("error", (err) => {
      if (activeSocket !== ws) {
        logger.warn("onebot connection error", {
          mode: "forward",
          error: err?.message ?? String(err),
        });
      }
    });

    ws.on("close", () => {
      if (activeSocket !== ws && !stopped) {
        scheduleReconnect();
      }
    });
  }

  async function startReverse() {
    httpServer = createServer((_req, res) => {
      res.writeHead(426, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Upgrade Required");
    });

    wss = new WebSocketServer({
      noServer: true,
      maxPayload: MAX_PAYLOAD_BYTES,
    });

    httpServer.on("upgrade", (req, socket, head) => {
      const authHeader = req.headers.authorization;
      if (!verifyBearerHeader(authHeader, accessToken)) {
        logger.warn("onebot reverse upgrade rejected: unauthorized");
        socket.write(
          "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nUnauthorized",
        );
        socket.destroy();
        return;
      }

      wss.handleUpgrade(req, socket, head, (ws) => {
        logger.info("onebot reverse client connected");
        attachSocket(ws);
      });
    });

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        httpServer?.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        httpServer?.off("error", onError);
        resolve();
      };
      httpServer.once("error", onError);
      httpServer.once("listening", onListening);
      httpServer.listen(listenPort, listenHost);
    });

    const addr = httpServer.address();
    logger.info("onebot reverse server listening", {
      host: typeof addr === "object" && addr ? addr.address : listenHost,
      port: typeof addr === "object" && addr ? addr.port : listenPort,
      authEnabled: Boolean(accessToken),
    });
  }

  async function start() {
    if (started) return;
    started = true;
    stopped = false;
    if (mode === "forward") {
      connectForward();
    } else {
      await startReverse();
    }
  }

  async function stop() {
    if (stopped) return;
    stopped = true;
    started = false;
    clearReconnect();
    clearHeartbeat();
    rejectAllPending("OneBot client stopped");

    const closePromises = [];
    if (activeSocket) {
      const ws = activeSocket;
      activeSocket = null;
      closePromises.push(
        new Promise((resolve) => {
          if (ws.readyState === WebSocket.CLOSED) return resolve();
          const t = setTimeout(() => {
            try {
              ws.terminate();
            } catch {}
            resolve();
          }, 1_500);
          t.unref?.();
          ws.once("close", () => {
            clearTimeout(t);
            resolve();
          });
          try {
            ws.close(1000, "shutdown");
          } catch {
            ws.terminate();
            clearTimeout(t);
            resolve();
          }
        }),
      );
    }

    if (wss) {
      const server = wss;
      wss = null;
      for (const client of server.clients) {
        try {
          client.terminate();
        } catch {}
      }
      closePromises.push(
        new Promise((resolve) => {
          server.close(() => resolve());
        }),
      );
    }

    if (httpServer) {
      const server = httpServer;
      httpServer = null;
      closePromises.push(
        new Promise((resolve) => {
          server.close(() => resolve());
        }),
      );
    }

    await Promise.allSettled(closePromises);
    logger.info("onebot stopped", { mode });
  }

  return {
    start,
    stop,
    callApi,
    sendPrivateMsg,
    sendGroupMsg,
    isConnected() {
      return Boolean(activeSocket && activeSocket.readyState === WebSocket.OPEN);
    },
    address() {
      return httpServer ? httpServer.address() : null;
    },
  };
}
