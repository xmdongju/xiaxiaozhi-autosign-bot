// SPDX-License-Identifier: AGPL-3.0-only
/**
 * OpenAI-compatible protocol adapters for:
 *   1. Local Windows XiaXiaoZhi desktop backend (/api/local/chat/{stream,block})
 *   2. Direct Hangyan gateway (/ai/llm/gw/v1/chat/completions)
 *
 * Clean-room implementation referencing protocol conventions documented in
 * Nana7mi0721/xiaxiaozhi (MIT), without global mutable state or first-message
 * conversation ID hashing collisions.
 */

import { createHash, randomUUID } from "node:crypto";

export const HANGYAN_MODEL_PREFIX = "lingxi-hangyan-";
export const PLATFORM_MODEL_PREFIX = "aq-gateway-";
export const LOCAL_STREAM_PATH = "/api/local/chat/stream";
export const LOCAL_BLOCK_PATH = "/api/local/chat/block";
export const LOCAL_MODELS_PATH = "/api/desktop/models/options";
export const LOCAL_HEALTH_PATH = "/api/desktop/health";

export const MAX_SSE_BUFFER_BYTES = 8 * 1024 * 1024;

const SUCCESS_CODES = new Set(["0", "1", "200", "0000", "SUCCESS", "OK"]);

const SESSION_HEADERS = [
  "x-session-id",
  "x-conversation-id",
  "x-thread-id",
  "x-xiaxiaozhi-session-id",
];

const HANGYAN_ALLOWED_FIELDS = [
  "messages",
  "stream",
  "stream_options",
  "temperature",
  "top_p",
  "top_k",
  "n",
  "stop",
  "presence_penalty",
  "frequency_penalty",
  "seed",
  "logit_bias",
  "logprobs",
  "top_logprobs",
  "max_tokens",
  "max_completion_tokens",
  "response_format",
  "tools",
  "tool_choice",
  "parallel_tool_calls",
  "reasoning_effort",
  "thinking",
  "enable_thinking",
  "chat_template_kwargs",
  "modalities",
  "audio",
  "prediction",
  "user",
];

/**
 * Fallback model catalog used when upstream model discovery is unavailable
 * (e.g., local 18530 /api/desktop/models/options requires desktop MAC auth).
 */
export const FALLBACK_MODELS = Object.freeze([
  Object.freeze({ id: "aq-gateway-deepseek-v4-flash_xiamendx", route: "local" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-minimax-m4", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-glm-5.4", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-deepseek-v4.1-flash", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-deepseek-v4-pro", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-qwen3.7-max", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-ydy-kimi-k3", route: "hangyan" }),
  Object.freeze({ id: "lingxi-hangyan-auto-balanced", route: "hangyan" }),
]);

export function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function safeJsonParse(text) {
  if (typeof text !== "string" || !text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function openAiErrorBody(message, { type = "api_error", code = "error" } = {}) {
  return {
    error: {
      message: String(message || "Upstream request failed."),
      type,
      code,
    },
  };
}

export function normalizeModelId(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return "";
  const segments = trimmed.split("/").filter(Boolean);
  return segments.length ? segments[segments.length - 1] : trimmed;
}

export function isHangyanModelId(modelId) {
  return normalizeModelId(modelId).startsWith(HANGYAN_MODEL_PREFIX);
}

export function toHangyanUpstreamModel(modelId, stripPrefix = true) {
  const id = normalizeModelId(modelId);
  if (stripPrefix && id.startsWith(HANGYAN_MODEL_PREFIX)) {
    return id.slice(HANGYAN_MODEL_PREFIX.length);
  }
  return id;
}

/**
 * Selects upstream target ("local" or "hangyan") for a request.
 */
export function resolveRoute(rawModel, config) {
  const requestedModel = normalizeModelId(rawModel);
  if (!requestedModel) {
    return {
      ok: false,
      status: 400,
      error: openAiErrorBody("Missing required field: model.", {
        type: "invalid_request_error",
        code: "invalid_model",
      }),
    };
  }

  let target = "local";
  if (config.mode === "hangyan") {
    target = "hangyan";
  } else if (config.mode === "auto") {
    target = isHangyanModelId(requestedModel) ? "hangyan" : "local";
  } else {
    target = "local";
  }

  if (target === "hangyan" && !config.hangyan.apiKey) {
    return {
      ok: false,
      status: 503,
      error: openAiErrorBody(
        "Hangyan upstream is not configured. Set HANGYAN_API_KEY (or HANGYAN_TOKEN) to call Hangyan models.",
        {
          type: "configuration_error",
          code: "hangyan_not_configured",
        },
      ),
    };
  }

  const upstreamModel =
    target === "hangyan"
      ? toHangyanUpstreamModel(requestedModel, config.hangyan.stripPrefix)
      : requestedModel;

  return { ok: true, target, requestedModel, upstreamModel };
}

/**
 * Resolves a conversationId for XiaXiaoZhi local /api/local/chat/{stream,block}.
 *
 * Unlike Nana7mi0721/xiaxiaozhi, we NEVER hash the first user/system message text
 * (which caused unrelated chats starting with "你好" to collide). A deterministic
 * ID is derived ONLY when the caller explicitly passes a session header or
 * body.conversation_id; otherwise a fresh UUID is generated per request.
 */
export function resolveConversationId({ headers = {}, body = {}, upstreamOrigin = "" }) {
  let explicit = "";
  for (const name of SESSION_HEADERS) {
    const val = headers[name];
    const str = Array.isArray(val) ? val[0] : val;
    if (typeof str === "string" && str.trim()) {
      explicit = `${name}:${str.trim()}`;
      break;
    }
  }
  if (!explicit && typeof body?.conversation_id === "string" && body.conversation_id.trim()) {
    explicit = `body:${body.conversation_id.trim()}`;
  }
  if (!explicit) {
    return {
      conversationId: `xxz-lp-${randomUUID()}`,
      hasExplicitSession: false,
    };
  }
  const digest = createHash("sha256")
    .update(`xxz-lp-v1\0${upstreamOrigin}\0${explicit}`, "utf8")
    .digest("hex")
    .slice(0, 32);
  return {
    conversationId: `xxz-lp-s-${digest}`,
    hasExplicitSession: true,
  };
}

function contentToText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts = [];
    for (const item of content) {
      if (typeof item === "string") {
        if (item) parts.push(item);
      } else if (isPlainObject(item)) {
        if (typeof item.text === "string" && item.text) parts.push(item.text);
        else if (typeof item.content === "string" && item.content) parts.push(item.content);
      }
    }
    return parts.join("\n");
  }
  if (isPlainObject(content)) {
    if (typeof content.text === "string") return content.text;
    if (typeof content.content === "string") return content.content;
  }
  return "";
}

function normalizeImagePart(item) {
  let url = "";
  if (typeof item.url === "string") url = item.url.trim();
  else if (typeof item.image_url === "string") url = item.image_url.trim();
  else if (isPlainObject(item.image_url) && typeof item.image_url.url === "string") {
    url = item.image_url.url.trim();
  }
  if (!url) return null;
  const part = { type: "image_url", image_url: { url } };
  const detail = item.detail ?? item.image_url?.detail;
  if (typeof detail === "string" && detail.trim()) {
    part.image_url.detail = detail.trim();
  }
  return part;
}

function normalizeContent(content) {
  if (typeof content === "string") return content;
  if (content === null || content === undefined) return "";
  if (!Array.isArray(content)) return contentToText(content);

  const parts = [];
  let hasImage = false;
  for (const item of content) {
    if (typeof item === "string") {
      if (item) parts.push({ type: "text", text: item });
      continue;
    }
    if (!isPlainObject(item)) continue;
    const type = String(item.type ?? "").trim().toLowerCase();
    if (type === "image_url" || type === "input_image" || type === "image") {
      const img = normalizeImagePart(item);
      if (img) {
        parts.push(img);
        hasImage = true;
      }
      continue;
    }
    const text =
      typeof item.text === "string"
        ? item.text
        : typeof item.content === "string"
          ? item.content
          : "";
    if (text) parts.push({ type: "text", text });
  }
  if (!hasImage) {
    return parts.map((p) => p.text).join("\n");
  }
  return parts;
}

function normalizeRole(role) {
  const value = String(role ?? "").trim().toLowerCase();
  if (value === "developer") return "system";
  if (value === "system" || value === "user" || value === "assistant" || value === "tool" || value === "function") {
    return value;
  }
  return "user";
}

function isEmptyContent(content) {
  if (typeof content === "string") return !content.trim();
  if (Array.isArray(content)) return content.length === 0;
  return true;
}

/**
 * Builds the `messages` array sent to 127.0.0.1:18530 /api/local/chat/{stream,block}.
 * - historyMode === "full" (or "auto" without explicit session header):
 *   preserves full normalized conversation history so stateless OpenAI clients work.
 * - historyMode === "last_user" (or "auto" with explicit session header):
 *   sends merged system prompt + latest user turn (or trailing tool outputs) so the
 *   local backend appends to its stored session without duplicating prior turns.
 */
export function buildLocalMessages(rawMessages, { historyMode = "auto", hasExplicitSession = false } = {}) {
  if (!Array.isArray(rawMessages) || rawMessages.length === 0) {
    throw new Error("messages must be a non-empty array.");
  }
  const normalized = [];
  for (const entry of rawMessages) {
    if (!isPlainObject(entry)) continue;
    const role = normalizeRole(entry.role);
    normalized.push({
      role,
      content: entry.content,
      name: typeof entry.name === "string" ? entry.name.trim() : "",
      toolCallId: typeof entry.tool_call_id === "string" ? entry.tool_call_id.trim() : "",
    });
  }
  if (!normalized.length) {
    throw new Error("messages must contain at least one message object.");
  }

  const useLastUserOnly = historyMode === "last_user" || (historyMode === "auto" && hasExplicitSession);
  if (useLastUserOnly) {
    let lastUserIdx = -1;
    for (let i = normalized.length - 1; i >= 0; i -= 1) {
      if (normalized[i].role === "user") {
        lastUserIdx = i;
        break;
      }
    }
    if (lastUserIdx < 0) {
      throw new Error("messages must include at least one user message.");
    }
    const systemText = normalized
      .filter((m) => m.role === "system")
      .map((m) => contentToText(m.content).trim())
      .filter(Boolean)
      .join("\n\n");

    const trailingTools = normalized
      .slice(lastUserIdx + 1)
      .filter((m) => m.role === "tool" || m.role === "function");

    const userContent = trailingTools.length
      ? trailingTools
          .map((m, idx) => {
            const label = m.name || m.toolCallId || `tool-${idx + 1}`;
            return `[tool:${label}]\n${contentToText(m.content)}`.trim();
          })
          .join("\n\n")
      : normalizeContent(normalized[lastUserIdx].content);

    if (isEmptyContent(userContent)) {
      throw new Error("The latest user message content must not be empty.");
    }
    const out = [];
    if (systemText) out.push({ role: "system", content: systemText });
    out.push({ role: "user", content: userContent });
    return out;
  }

  const out = [];
  for (let i = 0; i < normalized.length; i += 1) {
    const m = normalized[i];
    if (m.role === "tool" || m.role === "function") {
      const label = m.name || m.toolCallId || `tool-${i + 1}`;
      const text = contentToText(m.content).trim();
      if (text) out.push({ role: "user", content: `[tool:${label}]\n${text}` });
      continue;
    }
    const content = m.role === "system" ? contentToText(m.content).trim() : normalizeContent(m.content);
    if (isEmptyContent(content)) continue;
    out.push({ role: m.role, content });
  }
  if (!out.some((m) => m.role === "user")) {
    throw new Error("messages must include at least one non-empty user message.");
  }
  return out;
}

export function buildLocalChatPayload({ model, messages, conversationId, stream }) {
  return {
    model,
    conversationId,
    messages,
    ...(stream ? { stream: true } : {}),
  };
}

export function buildHangyanPayload(body, upstreamModel) {
  if (!Array.isArray(body?.messages) || body.messages.length === 0) {
    throw new Error("messages must be a non-empty array.");
  }
  const out = { model: upstreamModel };
  for (const field of HANGYAN_ALLOWED_FIELDS) {
    if (body[field] !== undefined) {
      out[field] = body[field];
    }
  }
  if (body.stream !== undefined) {
    out.stream = body.stream === true;
  }
  return out;
}

export function extractErrorMessage(payload, fallback = "Upstream request failed.") {
  if (typeof payload === "string") return payload.trim() || fallback;
  if (!isPlainObject(payload)) return fallback;
  if (typeof payload.error === "string" && payload.error.trim()) return payload.error.trim();
  if (isPlainObject(payload.error) && typeof payload.error.message === "string" && payload.error.message.trim()) {
    return payload.error.message.trim();
  }
  for (const key of ["message", "msg", "detail", "error_description"]) {
    if (typeof payload[key] === "string" && payload[key].trim()) return payload[key].trim();
  }
  return fallback;
}

export function mapUpstreamError(status, rawText, { target = "local", redact = (s) => s } = {}) {
  const parsed = safeJsonParse(rawText);
  const rawMessage = extractErrorMessage(parsed ?? rawText, `Upstream HTTP ${status}`);
  const clean = redact(rawMessage, 240);

  if (status === 401 || /invalid[_\s-]?api[_\s-]?key|api\s*密钥无效/i.test(rawMessage)) {
    const hint =
      target === "local"
        ? "Local XiaXiaoZhi backend rejected authentication. Set or refresh LOCAL_PROXY_UPSTREAM_KEY from XiaXiaoZhi (我的空间 > 令牌管理)."
        : "Hangyan gateway rejected authentication. Check HANGYAN_API_KEY / HANGYAN_TOKEN.";
    return {
      status: 401,
      body: openAiErrorBody(hint, { type: "authentication_error", code: "upstream_unauthorized" }),
    };
  }
  if (status === 403 || /quota[_\s-]?(?:exceeded|exhausted)|余额不足|额度不足|算力.*用完/i.test(rawMessage)) {
    return {
      status: 403,
      body: openAiErrorBody(clean || "Upstream quota exceeded or access denied.", {
        type: "permission_error",
        code: "upstream_forbidden",
      }),
    };
  }
  if (status === 429 || /rate[_\s-]?limit|too many requests|请求过于频繁|限流/i.test(rawMessage)) {
    return {
      status: 429,
      body: openAiErrorBody(clean || "Upstream rate limit exceeded.", {
        type: "rate_limit_error",
        code: "rate_limit_exceeded",
      }),
    };
  }
  if (status === 400 || status === 422) {
    return {
      status: 400,
      body: openAiErrorBody(clean || "Upstream rejected the request.", {
        type: "invalid_request_error",
        code: "invalid_request",
      }),
    };
  }
  return {
    status: 502,
    body: openAiErrorBody(
      status >= 500
        ? "Upstream model service returned a server error."
        : clean || "Upstream model service returned an unexpected error.",
      { type: "upstream_error", code: "upstream_error" },
    ),
  };
}

export function extractLocalChunk(payload) {
  if (!isPlainObject(payload)) {
    return { content: "", reasoning: "", finishReason: null, error: "" };
  }
  let error = "";
  if (payload.error !== undefined) {
    error = extractErrorMessage(payload, "Upstream stream error.");
  } else if (
    payload.code !== undefined &&
    !SUCCESS_CODES.has(String(payload.code).trim().toUpperCase()) &&
    !payload.choices
  ) {
    error = extractErrorMessage(payload, `Upstream code ${payload.code}`);
  }

  const choice = Array.isArray(payload.choices) && payload.choices.length ? payload.choices[0] : null;
  const delta = isPlainObject(choice?.delta)
    ? choice.delta
    : isPlainObject(choice?.message)
      ? choice.message
      : {};

  const content =
    contentToText(delta.content) ||
    (typeof choice?.text === "string" ? choice.text : "") ||
    (!choice ? contentToText(payload.content) : "");

  const reasoning =
    typeof delta.reasoning_content === "string"
      ? delta.reasoning_content
      : typeof delta.reasoning === "string"
        ? delta.reasoning
        : typeof payload.reasoning_content === "string"
          ? payload.reasoning_content
          : typeof payload.reasoning === "string"
            ? payload.reasoning
            : "";

  const finishReason =
    typeof choice?.finish_reason === "string" && choice.finish_reason ? choice.finish_reason : null;

  return { content, reasoning, finishReason, error };
}

function collectBlockParts(value, acc) {
  if (value === null || value === undefined) return;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "[DONE]") return;
    const body = trimmed.startsWith("data:") ? trimmed.slice(5).trim() : trimmed;
    if (!body || body === "[DONE]") return;
    if (body.startsWith("{") || body.startsWith("[")) {
      const parsed = safeJsonParse(body);
      if (parsed !== null) {
        collectBlockParts(parsed, acc);
        return;
      }
    }
    acc.content.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectBlockParts(item, acc);
    return;
  }
  if (!isPlainObject(value)) return;
  const chunk = extractLocalChunk(value);
  if (chunk.error) {
    acc.error = acc.error || chunk.error;
    return;
  }
  if (chunk.content) acc.content.push(chunk.content);
  if (chunk.reasoning) acc.reasoning.push(chunk.reasoning);
  if (chunk.finishReason) acc.finishReason = chunk.finishReason;
}

export function adaptLocalBlockPayload(rawText, requestedModel, { redact = (s) => s } = {}) {
  const parsed = safeJsonParse(rawText);
  if (parsed === null) {
    return {
      ok: false,
      status: 502,
      body: openAiErrorBody("Local XiaXiaoZhi backend returned malformed JSON.", {
        type: "upstream_error",
        code: "invalid_response",
      }),
    };
  }
  const acc = { content: [], reasoning: [], finishReason: null, error: "" };
  collectBlockParts(parsed, acc);
  if (acc.error) {
    return {
      ok: false,
      ...mapUpstreamError(502, JSON.stringify({ message: acc.error }), { target: "local", redact }),
    };
  }
  const content = acc.content.join("");
  const reasoning = acc.reasoning.join("");
  return {
    ok: true,
    status: 200,
    body: {
      id: `chatcmpl-${randomUUID()}`,
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model: requestedModel,
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            content: content || reasoning,
            ...(reasoning ? { reasoning_content: reasoning } : {}),
          },
          finish_reason: acc.finishReason || "stop",
        },
      ],
    },
  };
}

export async function* parseSseStream(readableStream, { signal } = {}) {
  if (!readableStream || typeof readableStream.getReader !== "function") return;
  const reader = readableStream.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let dataLines = [];
  let doneNormally = false;

  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  if (signal) {
    if (signal.aborted) {
      onAbort();
      reader.releaseLock();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
  }

  const flush = () => {
    if (!dataLines.length) return null;
    const data = dataLines.join("\n");
    dataLines = [];
    return data;
  };

  try {
    while (!signal?.aborted) {
      const { done, value } = await reader.read();
      if (done) {
        doneNormally = true;
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      let nl = buffer.indexOf("\n");
      while (nl >= 0) {
        let line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line === "") {
          const event = flush();
          if (event !== null) yield event;
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).replace(/^ /, ""));
        }
        nl = buffer.indexOf("\n");
      }
      if (buffer.length > MAX_SSE_BUFFER_BYTES) {
        throw new Error("Upstream SSE event exceeded buffer limit.");
      }
    }
    if (!signal?.aborted) {
      buffer += decoder.decode();
      if (buffer) {
        const line = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
        if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
      }
      const tail = flush();
      if (tail !== null) yield tail;
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    if (!doneNormally) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {}
  }
}

export function buildSseChunk({ id, created, model, delta, finishReason = null }) {
  return `data: ${JSON.stringify({
    id,
    object: "chat.completion.chunk",
    created,
    model,
    choices: [{ index: 0, delta, finish_reason: finishReason }],
  })}\n\n`;
}

export function extractModelIdsFromPayload(payload, { defaultRoute = "local" } = {}) {
  const unwrapped = isPlainObject(payload?.data) || Array.isArray(payload?.data) ? payload.data : payload;
  const list = Array.isArray(unwrapped)
    ? unwrapped
    : Array.isArray(unwrapped?.models)
      ? unwrapped.models
      : Array.isArray(unwrapped?.options)
        ? unwrapped.options
        : Array.isArray(unwrapped?.list)
          ? unwrapped.list
          : [];

  const out = [];
  for (const item of list) {
    if (typeof item === "string" && item.trim()) {
      const id = normalizeModelId(item);
      if (id) out.push({ id, route: isHangyanModelId(id) ? "hangyan" : defaultRoute });
      continue;
    }
    if (!isPlainObject(item) || item.enabled === false) continue;
    const rawId = item.modelCode ?? item.id ?? item.model ?? "";
    const id = normalizeModelId(rawId);
    if (!id) continue;
    const invokeMode = String(item.invokeMode ?? item.invoke_mode ?? "").trim().toUpperCase();
    const route =
      isHangyanModelId(id) || invokeMode === "CLIENT_DIRECT" || item.clientDirect === true
        ? "hangyan"
        : defaultRoute;
    out.push({ id, route });
  }
  return out;
}
