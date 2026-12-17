// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Standalone, single-user OpenAI-compatible HTTP proxy server (Node.js >= 20 built-ins).
 * Supports Mode C: local (127.0.0.1:18530) | hangyan (direct HTTPS) | auto.
 *
 * Security invariants:
 * - Never logs request prompts, response bodies, API keys, or upstream tokens.
 * - Never follows HTTP redirects when forwarding upstream requests (redirect: "error").
 * - Uses SHA-256 + timingSafeEqual for optional LOCAL_PROXY_API_KEY verification.
 * - Keeps zero shared module-level mutable state (no cross-request catalog or session cache).
 */

import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import {
  FALLBACK_MODELS,
  HANGYAN_MODEL_PREFIX,
  LOCAL_BLOCK_PATH,
  LOCAL_MODELS_PATH,
  LOCAL_STREAM_PATH,
  adaptLocalBlockPayload,
  buildHangyanPayload,
  buildLocalChatPayload,
  buildLocalMessages,
  buildSseChunk,
  extractLocalChunk,
  extractModelIdsFromPayload,
  isHangyanModelId,
  isPlainObject,
  mapUpstreamError,
  openAiErrorBody,
  parseSseStream,
  resolveConversationId,
  resolveRoute,
  safeJsonParse,
} from "./adapter.mjs";
import { isLoopbackHost, verifyBearerToken } from "./config.mjs";

const MAX_ERROR_BODY_BYTES = 64 * 1024;
const MAX_JSON_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_MODELS_RESPONSE_BYTES = 2 * 1024 * 1024;

function defaultLog(entry) {
  process.stderr.write(`${JSON.stringify(entry)}\n`);
}

function parseLoopbackOrigin(originHeader) {
  const raw = Array.isArray(originHeader) ? originHeader[0] : originHeader;
  if (typeof raw !== "string" || !raw.trim()) return { present: false, allowed: true, origin: "" };
  try {
    const parsed = new URL(raw.trim());
    if (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      isLoopbackHost(parsed.hostname)
    ) {
      return { present: true, allowed: true, origin: parsed.origin };
    }
    return { present: true, allowed: false, origin: "" };
  } catch {
    return { present: true, allowed: false, origin: "" };
  }
}

function corsHeadersFor(originInfo) {
  if (!originInfo.present || !originInfo.allowed) return {};
  return {
    "access-control-allow-origin": originInfo.origin,
    vary: "Origin",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers":
      "Authorization, Content-Type, X-Session-Id, X-Conversation-Id, X-Thread-Id, X-XiaXiaoZhi-Session-Id",
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (status, code, message) => {
      if (settled) return;
      settled = true;
      req.pause();
      reject(Object.assign(new Error(message), { httpStatus: status, errorCode: code }));
    };

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        fail(413, "payload_too_large", `Request body exceeds maximum size of ${maxBytes} bytes.`);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", () => {
      fail(400, "request_read_error", "Failed to read request body.");
    });
    req.on("aborted", () => {
      fail(499, "request_aborted", "Client aborted request.");
    });
  });
}

async function readStreamLimited(stream, maxBytes) {
  if (!stream || typeof stream.getReader !== "function") {
    return { text: "", truncated: false };
  }
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (total + value.byteLength > maxBytes) {
        const remain = maxBytes - total;
        if (remain > 0) chunks.push(Buffer.from(value.subarray(0, remain)));
        truncated = true;
        break;
      }
      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    if (truncated) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {}
  }
  return { text: Buffer.concat(chunks).toString("utf8"), truncated };
}

function isAbortError(error) {
  return (
    error?.name === "AbortError" ||
    error?.name === "TimeoutError" ||
    error?.code === "ABORT_ERR"
  );
}

function createTimedController(timeoutMs, res) {
  const controller = new AbortController();
  let timedOut = false;
  let clientClosed = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new Error("Upstream request timed out."));
  }, timeoutMs);
  timer.unref?.();

  const onClose = () => {
    if (!res.writableEnded) {
      clientClosed = true;
      controller.abort(new Error("Client disconnected."));
    }
  };
  res.on("close", onClose);

  return {
    signal: controller.signal,
    wasTimedOut: () => timedOut,
    wasClientClosed: () => clientClosed,
    cleanup() {
      clearTimeout(timer);
      res.off("close", onClose);
    },
  };
}

function writeSseChunk(res, data) {
  if (res.writableEnded || res.destroyed) return Promise.resolve(false);
  if (res.write(data)) return Promise.resolve(true);
  return new Promise((resolve) => {
    const onDrain = () => {
      res.off("close", onClose);
      resolve(true);
    };
    const onClose = () => {
      res.off("drain", onDrain);
      resolve(false);
    };
    res.once("drain", onDrain);
    res.once("close", onClose);
  });
}

async function fetchModelCatalog(url, headers, timeoutMs, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      headers: { accept: "application/json", ...headers },
      redirect: "error",
      signal: controller.signal,
    });
    if (!response.ok) {
      await response.body?.cancel?.().catch(() => {});
      return null;
    }
    const { text, truncated } = await readStreamLimited(response.body, MAX_MODELS_RESPONSE_BYTES);
    if (truncated) return null;
    return safeJsonParse(text);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export function createProxyServer(config, { fetchImpl = globalThis.fetch, log = defaultLog } = {}) {
  if (!config || typeof config !== "object") {
    throw new Error("createProxyServer requires a valid config object from loadConfig().");
  }
  const redact = typeof config.redact === "function" ? config.redact : (s) => String(s ?? "");

  function emitLog(level, event, fields = {}) {
    const safeFields = {};
    for (const [k, v] of Object.entries(fields)) {
      if (v === undefined) continue;
      safeFields[k] = typeof v === "string" ? redact(v, 200) : v;
    }
    log({ ts: new Date().toISOString(), level, event, ...safeFields });
  }

  function handleHealth(res, corsHeaders) {
    sendJson(
      res,
      200,
      {
        status: "ok",
        mode: config.mode,
        bind: `${config.host}:${config.port}`,
        singleUserOnly: true,
        authEnabled: Boolean(config.apiKeyHash),
        upstreamConfigured: {
          local: config.mode === "local" || config.mode === "auto",
          hangyan: (config.mode === "hangyan" || config.mode === "auto") && Boolean(config.hangyan.apiKey),
        },
        upstreamKeyConfigured: {
          local: Boolean(config.local.apiKey),
          hangyan: Boolean(config.hangyan.apiKey),
        },
      },
      corsHeaders,
    );
    return 200;
  }

  async function handleModels(res, corsHeaders) {
    const combined = [];
    const includeLocal = config.mode === "local" || config.mode === "auto";
    const includeHangyan =
      (config.mode === "hangyan" || config.mode === "auto") && Boolean(config.hangyan.apiKey);

    if (includeLocal) {
      const headers = config.local.apiKey ? { authorization: `Bearer ${config.local.apiKey}` } : {};
      const payload = await fetchModelCatalog(
        `${config.local.baseUrl}${LOCAL_MODELS_PATH}`,
        headers,
        config.modelsTimeoutMs,
        fetchImpl,
      );
      const discovered = payload ? extractModelIdsFromPayload(payload, { defaultRoute: "local" }) : [];
      const localItems = discovered.filter((m) => config.mode === "local" || m.route === "local");
      if (localItems.length) {
        combined.push(...localItems);
      } else {
        combined.push(...FALLBACK_MODELS.filter((m) => m.route === "local"));
      }
    }

    if (includeHangyan) {
      const payload = await fetchModelCatalog(
        config.hangyan.modelsUrl,
        { authorization: `Bearer ${config.hangyan.apiKey}` },
        config.modelsTimeoutMs,
        fetchImpl,
      );
      const discovered = payload ? extractModelIdsFromPayload(payload, { defaultRoute: "hangyan" }) : [];
      if (discovered.length) {
        for (const item of discovered) {
          const exposedId =
            config.mode === "auto" &&
            config.hangyan.stripPrefix &&
            !isHangyanModelId(item.id)
              ? `${HANGYAN_MODEL_PREFIX}${item.id}`
              : item.id;
          combined.push({ id: exposedId, route: "hangyan" });
        }
      } else {
        combined.push(...FALLBACK_MODELS.filter((m) => m.route === "hangyan"));
      }
    } else if (config.mode === "hangyan") {
      combined.push(...FALLBACK_MODELS.filter((m) => m.route === "hangyan"));
    }

    for (const id of config.extraModels) {
      combined.push({
        id,
        route: config.mode === "hangyan" || (config.mode === "auto" && isHangyanModelId(id)) ? "hangyan" : "local",
      });
    }

    const seen = new Set();
    const data = [];
    for (const entry of combined) {
      if (seen.has(entry.id)) continue;
      seen.add(entry.id);
      data.push({
        id: entry.id,
        object: "model",
        created: 0,
        owned_by: "xiaxiaozhi",
        x_route: entry.route,
      });
    }

    sendJson(res, 200, { object: "list", data }, corsHeaders);
    return 200;
  }

  async function handleLocalChat(req, res, body, route, stream, corsHeaders) {
    const { conversationId, hasExplicitSession } = resolveConversationId({
      headers: req.headers,
      body,
      upstreamOrigin: config.local.origin,
    });

    let messages;
    try {
      messages = buildLocalMessages(body.messages, {
        historyMode: config.historyMode,
        hasExplicitSession,
      });
    } catch (error) {
      sendJson(
        res,
        400,
        openAiErrorBody(error.message, { type: "invalid_request_error", code: "invalid_messages" }),
        corsHeaders,
      );
      return 400;
    }

    const upstreamPayload = buildLocalChatPayload({
      model: route.upstreamModel,
      messages,
      conversationId,
      stream,
    });

    const url = `${config.local.baseUrl}${stream ? LOCAL_STREAM_PATH : LOCAL_BLOCK_PATH}`;
    const headers = {
      accept: stream ? "text/event-stream" : "application/json",
      "content-type": "application/json",
    };
    if (config.local.apiKey) {
      headers.authorization = `Bearer ${config.local.apiKey}`;
    }

    const timed = createTimedController(config.timeoutMs, res);
    try {
      const upstreamRes = await fetchImpl(url, {
        method: "POST",
        headers,
        body: JSON.stringify(upstreamPayload),
        redirect: "error",
        signal: timed.signal,
      });

      if (!upstreamRes.ok) {
        const { text } = await readStreamLimited(upstreamRes.body, MAX_ERROR_BODY_BYTES);
        const mapped = mapUpstreamError(upstreamRes.status, text, { target: "local", redact });
        sendJson(res, mapped.status, mapped.body, corsHeaders);
        return mapped.status;
      }

      if (!stream) {
        const { text, truncated } = await readStreamLimited(upstreamRes.body, MAX_JSON_RESPONSE_BYTES);
        if (truncated) {
          sendJson(
            res,
            502,
            openAiErrorBody("Local XiaXiaoZhi response exceeded size limit.", {
              type: "upstream_error",
              code: "response_too_large",
            }),
            corsHeaders,
          );
          return 502;
        }
        const adapted = adaptLocalBlockPayload(text, route.requestedModel, { redact });
        sendJson(res, adapted.status, adapted.body, corsHeaders);
        return adapted.status;
      }

      const id = `chatcmpl-${randomUUID()}`;
      const created = Math.floor(Date.now() / 1000);
      let headersSent = false;
      let finishReason = null;

      const ensureSseHeaders = async () => {
        if (headersSent) return true;
        if (res.writableEnded || res.destroyed) return false;
        res.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache, no-transform",
          connection: "keep-alive",
          "x-accel-buffering": "no",
          "x-content-type-options": "nosniff",
          ...corsHeaders,
        });
        headersSent = true;
        return writeSseChunk(
          res,
          buildSseChunk({ id, created, model: route.requestedModel, delta: { role: "assistant" } }),
        );
      };

      for await (const rawEvent of parseSseStream(upstreamRes.body, { signal: timed.signal })) {
        const trimmed = rawEvent.trim();
        if (!trimmed) continue;
        if (trimmed === "[DONE]") break;
        const parsed = safeJsonParse(trimmed);
        if (parsed === null) continue;
        const chunk = extractLocalChunk(parsed);
        if (chunk.finishReason) finishReason = chunk.finishReason;
        if (chunk.error) {
          if (!headersSent) {
            const mapped = mapUpstreamError(502, JSON.stringify({ message: chunk.error }), {
              target: "local",
              redact,
            });
            sendJson(res, mapped.status, mapped.body, corsHeaders);
            return mapped.status;
          }
          await writeSseChunk(
            res,
            buildSseChunk({
              id,
              created,
              model: route.requestedModel,
              delta: { content: `\n\n[stream interrupted: ${redact(chunk.error, 160)}]` },
            }),
          );
          break;
        }
        if (chunk.content || chunk.reasoning) {
          const ok = await ensureSseHeaders();
          if (!ok) return 499;
          const delta = {};
          if (chunk.content) delta.content = chunk.content;
          if (chunk.reasoning) delta.reasoning_content = chunk.reasoning;
          const wrote = await writeSseChunk(
            res,
            buildSseChunk({ id, created, model: route.requestedModel, delta }),
          );
          if (!wrote) return 499;
        }
      }

      if (timed.wasClientClosed()) return 499;
      if (!headersSent) {
        sendJson(
          res,
          502,
          openAiErrorBody("Local XiaXiaoZhi backend returned an empty stream.", {
            type: "upstream_error",
            code: "empty_response",
          }),
          corsHeaders,
        );
        return 502;
      }
      await writeSseChunk(
        res,
        buildSseChunk({
          id,
          created,
          model: route.requestedModel,
          delta: {},
          finishReason: finishReason || "stop",
        }),
      );
      if (!res.writableEnded && !res.destroyed) {
        res.end("data: [DONE]\n\n");
      }
      return 200;
    } catch (error) {
      if (timed.wasClientClosed()) return 499;
      const status = timed.wasTimedOut() || isAbortError(error) ? 504 : 502;
      const message =
        status === 504
          ? "Local XiaXiaoZhi backend timed out."
          : "Unable to reach local XiaXiaoZhi backend. Ensure the desktop app is running on the configured loopback URL.";
      if (!res.headersSent) {
        sendJson(
          res,
          status,
          openAiErrorBody(message, {
            type: "upstream_error",
            code: status === 504 ? "upstream_timeout" : "upstream_unreachable",
          }),
          corsHeaders,
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end("data: [DONE]\n\n");
      }
      return status;
    } finally {
      timed.cleanup();
    }
  }

  async function handleHangyanChat(res, body, route, stream, corsHeaders) {
    let upstreamPayload;
    try {
      upstreamPayload = buildHangyanPayload(body, route.upstreamModel);
    } catch (error) {
      sendJson(
        res,
        400,
        openAiErrorBody(error.message, { type: "invalid_request_error", code: "invalid_messages" }),
        corsHeaders,
      );
      return 400;
    }

    const timed = createTimedController(config.timeoutMs, res);
    try {
      const upstreamRes = await fetchImpl(config.hangyan.chatUrl, {
        method: "POST",
        headers: {
          accept: stream ? "text/event-stream" : "application/json",
          "content-type": "application/json",
          authorization: `Bearer ${config.hangyan.apiKey}`,
        },
        body: JSON.stringify(upstreamPayload),
        redirect: "error",
        signal: timed.signal,
      });

      if (!upstreamRes.ok) {
        const { text } = await readStreamLimited(upstreamRes.body, MAX_ERROR_BODY_BYTES);
        const mapped = mapUpstreamError(upstreamRes.status, text, { target: "hangyan", redact });
        sendJson(res, mapped.status, mapped.body, corsHeaders);
        return mapped.status;
      }

      const contentType = String(upstreamRes.headers.get("content-type") || "").toLowerCase();
      const isSse = stream || contentType.includes("text/event-stream");

      if (isSse) {
        res.writeHead(upstreamRes.status, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache, no-transform",
          connection: "keep-alive",
          "x-accel-buffering": "no",
          "x-content-type-options": "nosniff",
          ...corsHeaders,
        });
        if (upstreamRes.body && typeof upstreamRes.body.getReader === "function") {
          const reader = upstreamRes.body.getReader();
          try {
            while (!timed.signal.aborted) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value && value.byteLength > 0) {
                const ok = await writeSseChunk(res, Buffer.from(value));
                if (!ok) break;
              }
            }
          } finally {
            await reader.cancel().catch(() => {});
            try {
              reader.releaseLock();
            } catch {}
          }
        }
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        return timed.wasClientClosed() ? 499 : upstreamRes.status;
      }

      const { text, truncated } = await readStreamLimited(upstreamRes.body, MAX_JSON_RESPONSE_BYTES);
      if (truncated) {
        sendJson(
          res,
          502,
          openAiErrorBody("Hangyan gateway response exceeded size limit.", {
            type: "upstream_error",
            code: "response_too_large",
          }),
          corsHeaders,
        );
        return 502;
      }
      const parsed = safeJsonParse(text);
      if (parsed === null) {
        sendJson(
          res,
          502,
          openAiErrorBody("Hangyan gateway returned malformed JSON.", {
            type: "upstream_error",
            code: "invalid_response",
          }),
          corsHeaders,
        );
        return 502;
      }
      sendJson(res, upstreamRes.status, parsed, corsHeaders);
      return upstreamRes.status;
    } catch (error) {
      if (timed.wasClientClosed()) return 499;
      const status = timed.wasTimedOut() || isAbortError(error) ? 504 : 502;
      const message =
        status === 504
          ? "Hangyan gateway timed out."
          : "Unable to reach Hangyan gateway. Check HANGYAN_BASE_URL and network connectivity.";
      if (!res.headersSent) {
        sendJson(
          res,
          status,
          openAiErrorBody(message, {
            type: "upstream_error",
            code: status === 504 ? "upstream_timeout" : "upstream_unreachable",
          }),
          corsHeaders,
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
      return status;
    } finally {
      timed.cleanup();
    }
  }

  async function handleChatCompletions(req, res, corsHeaders) {
    let rawBody;
    try {
      rawBody = await readRequestBody(req, config.maxBodyBytes);
    } catch (error) {
      const status = error.httpStatus || 400;
      if (status !== 499) {
        sendJson(
          res,
          status,
          openAiErrorBody(error.message, {
            type: "invalid_request_error",
            code: error.errorCode || "invalid_request",
          }),
          corsHeaders,
        );
      }
      return { status, route: "none", stream: false };
    }

    const body = safeJsonParse(rawBody);
    if (!isPlainObject(body)) {
      sendJson(
        res,
        400,
        openAiErrorBody("Request body must be a valid JSON object.", {
          type: "invalid_request_error",
          code: "invalid_json",
        }),
        corsHeaders,
      );
      return { status: 400, route: "none", stream: false };
    }

    const route = resolveRoute(body.model, config);
    if (!route.ok) {
      sendJson(res, route.status, route.error, corsHeaders);
      return { status: route.status, route: "none", stream: false };
    }

    const stream = body.stream === true;
    const status =
      route.target === "hangyan"
        ? await handleHangyanChat(res, body, route, stream, corsHeaders)
        : await handleLocalChat(req, res, body, route, stream, corsHeaders);
    return { status, route: route.target, stream };
  }

  const server = createServer(async (req, res) => {
    const startedAt = Date.now();
    const method = String(req.method || "GET").toUpperCase();
    let pathname = "/";
    try {
      pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    } catch {
      sendJson(res, 400, openAiErrorBody("Invalid request URL.", { type: "invalid_request_error", code: "bad_url" }));
      return;
    }

    const originInfo = parseLoopbackOrigin(req.headers.origin);
    const corsHeaders = corsHeadersFor(originInfo);

    let status = 500;
    let route = "none";
    let stream = false;
    try {
      if (method === "OPTIONS") {
        if (originInfo.present && !originInfo.allowed) {
          sendJson(
            res,
            403,
            openAiErrorBody("Cross-origin preflight from non-loopback origin is not allowed.", {
              type: "permission_error",
              code: "cors_forbidden",
            }),
          );
          status = 403;
          return;
        }
        res.writeHead(204, corsHeaders);
        res.end();
        status = 204;
        return;
      }

      if (pathname === "/health") {
        if (method !== "GET") {
          sendJson(res, 405, openAiErrorBody("Method not allowed.", { type: "invalid_request_error", code: "method_not_allowed" }), {
            ...corsHeaders,
            allow: "GET, OPTIONS",
          });
          status = 405;
          return;
        }
        status = handleHealth(res, corsHeaders);
        return;
      }

      if (pathname === "/v1/models" || pathname === "/v1/chat/completions") {
        const authHeader = Array.isArray(req.headers.authorization)
          ? req.headers.authorization[0]
          : req.headers.authorization;
        if (!verifyBearerToken(authHeader, config.apiKeyHash)) {
          sendJson(
            res,
            401,
            openAiErrorBody("Invalid or missing Bearer token.", {
              type: "authentication_error",
              code: "invalid_api_key",
            }),
            { ...corsHeaders, "www-authenticate": "Bearer" },
          );
          status = 401;
          return;
        }

        if (pathname === "/v1/models") {
          if (method !== "GET") {
            sendJson(res, 405, openAiErrorBody("Method not allowed.", { type: "invalid_request_error", code: "method_not_allowed" }), {
              ...corsHeaders,
              allow: "GET, OPTIONS",
            });
            status = 405;
            return;
          }
          status = await handleModels(res, corsHeaders);
          return;
        }

        if (method !== "POST") {
          sendJson(res, 405, openAiErrorBody("Method not allowed.", { type: "invalid_request_error", code: "method_not_allowed" }), {
            ...corsHeaders,
            allow: "POST, OPTIONS",
          });
          status = 405;
          return;
        }
        const outcome = await handleChatCompletions(req, res, corsHeaders);
        status = outcome.status;
        route = outcome.route;
        stream = outcome.stream;
        return;
      }

      sendJson(
        res,
        404,
        openAiErrorBody("Not found.", { type: "invalid_request_error", code: "not_found" }),
        corsHeaders,
      );
      status = 404;
    } catch {
      status = 500;
      if (!res.headersSent) {
        sendJson(
          res,
          500,
          openAiErrorBody("Internal proxy error.", { type: "api_error", code: "internal_error" }),
          corsHeaders,
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    } finally {
      emitLog("info", "http_request", {
        method,
        path: pathname,
        status,
        route,
        stream,
        durationMs: Date.now() - startedAt,
      });
    }
  });

  server.requestTimeout = config.timeoutMs + 10_000;
  server.headersTimeout = 30_000;

  return server;
}
